//! Runs the tunnel: capture thread, decoupled TX voice-priority crypto worker,
//! batched inbound tunnel-receive thread, flow-owner tracker, and timer thread.

use crate::config::WgConfig;
use crate::lineage::{DEFAULT_EXCLUDED_HELPERS, MAX_LINEAGE_DEPTH};
use crate::packet::{self, SplitScratch, PROTO_TCP, PROTO_UDP};
use crate::router::{Action, Owners, Router, RouterConfig};
use crate::rules::AppRules;
use crate::scheduler::{OutboundScheduler, TrafficClass};
use crate::win::{
    self, Address, Divert, FlowOwnerIndex, OwnerTable, Proto, WinDivertLib, FLAG_RECV_ONLY,
    FLAG_SNIFF, LAYER_FLOW, PARAM_QUEUE_LENGTH, PARAM_QUEUE_SIZE, PARAM_QUEUE_TIME,
};
use anyhow::{Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const BUF: usize = 65535 + 256;
/// S3: maximum packets pulled per `WinDivertRecvEx` / inbound `WinDivertSendEx` batch syscall.
const RECV_BATCH_MAX: usize = 32;
/// S3: batch buffer sized to hold a full burst (up to 32 typical frames or multiple jumbo LSO frames).
const RECV_BATCH_BUF: usize = 512 * 1024;
/// S4: maximum flows inspected per incremental timer tick.
const SWEEP_BUDGET_PER_TICK: usize = 64;

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub handshake_age: Option<Duration>,
    pub rtt_ms: Option<u32>,
    pub tx_bytes: usize,
    pub rx_bytes: usize,
    pub flows: usize,
    pub tunnelled_flows: usize,
    pub packets_tunnelled: u64,
    pub voice_bytes: u64,
    pub bulk_bytes: u64,
    pub voice_preempted_pkts: u64,
    pub max_queue_delay_us: u32,
    pub last_error: Option<String>,
    pub endpoint: Option<SocketAddr>,
    pub tunnel_ip: Option<Ipv4Addr>,
}

#[derive(Clone)]
struct LivePolicy {
    rules: Arc<AppRules>,
    protect_child_processes: bool,
    voice_apps_lower: HashSet<String>,
    excluded_helpers_lower: HashSet<String>,
}

impl LivePolicy {
    fn new(rules: AppRules, protect_child_processes: bool, voice_priority_apps: &[String]) -> Self {
        Self {
            rules: Arc::new(rules),
            protect_child_processes,
            voice_apps_lower: voice_priority_apps.iter().map(|s| s.to_ascii_lowercase()).collect(),
            excluded_helpers_lower: DEFAULT_EXCLUDED_HELPERS.iter().map(|s| (*s).to_string()).collect(),
        }
    }
}

struct Shared {
    tunn: Mutex<Tunn>,
    router: Mutex<Router>,
    sock: UdpSocket,
    endpoint: SocketAddr,
    mtu: usize,
    inject: Divert,
    capture: Divert,
    flow_track: Option<Divert>,
    flow_index: Mutex<FlowOwnerIndex>,
    /// Live hot-swappable policy (adding/removing apps, lineage, or voice priority never reconnects).
    policy_gen: AtomicU64,
    policy: Mutex<LivePolicy>,
    /// Decoupled 2-tier outbound voice priority scheduler + condvar for `tx_loop`.
    tx_sched: Mutex<OutboundScheduler<(Vec<u8>, u32)>>,
    tx_cv: Condvar,
    /// When true, outbound TCP 1.1.1.1:443 from our own PID is steered through
    /// the live WireGuard tunnel for exact exit IP/city/datacenter verification.
    probe_own_pid: AtomicBool,
    stop: AtomicBool,
    stop_mu: Mutex<bool>,
    stop_cv: Condvar,
    packets_tunnelled: AtomicU64,
    voice_bytes: AtomicU64,
    bulk_bytes: AtomicU64,
    voice_preempted_pkts: AtomicU64,
    max_queue_delay_us: AtomicU64,
    last_error: Mutex<Option<String>>,
}

impl Shared {
    fn error(&self, msg: impl Into<String>) {
        *self.last_error.lock().unwrap() = Some(msg.into());
    }

    fn send_udp(&self, data: &[u8]) {
        if let Err(e) = self.sock.send_to(data, self.endpoint) {
            self.error(format!("send to peer: {e}"));
        }
    }
}

#[derive(Clone)]
struct CachedPidDecision {
    creation_time: u64,
    selected: bool,
    app_name: String,
    is_voice: bool,
}

/// Resolves socket owners to `(selected, app_name, is_voice)`:
/// - Prefers O(1) `WINDIVERT_LAYER_FLOW` index (S5) with `OwnerTable` fallback.
/// - Keyed by `(pid, creation_time)` so OS PID recycling causes 0% misattribution.
/// - Evaluates timestamp-verified ancestor lineage when `protect_child_processes` is on.
struct OsOwners {
    flow_index: Arc<Shared>,
    table: OwnerTable,
    policy: LivePolicy,
    policy_gen: u64,
    pid_cache: HashMap<u32, CachedPidDecision>,
    last_app: Option<String>,
    last_voice: bool,
}

impl OsOwners {
    fn sync_policy(&mut self) {
        let cur_gen = self.flow_index.policy_gen.load(Ordering::Acquire);
        if cur_gen != self.policy_gen {
            self.policy = self.flow_index.policy.lock().unwrap().clone();
            self.policy_gen = cur_gen;
            self.pid_cache.clear();
        }
    }

    fn resolve_pid(&mut self, pid: u32) -> (bool, Option<String>, bool) {
        self.sync_policy();
        let Some((ct, parent_pid, path)) = win::process_identity_with_parent(pid) else {
            return (false, None, false);
        };
        if let Some(hit) = self.pid_cache.get(&pid)
            && hit.creation_time == ct
        {
            return (hit.selected, Some(hit.app_name.clone()), hit.is_voice);
        }

        let app_name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "App".into());
        let app_lower = app_name.to_ascii_lowercase();
        let mut selected = self.policy.rules.matches(&path);

        // Live timestamp-verified parent-launcher inheritance (skipping anti-cheat/crash helpers).
        if !selected
            && self.policy.protect_child_processes
            && !self.policy.excluded_helpers_lower.contains(&app_lower)
        {
            let mut cur_parent = parent_pid;
            let mut child_ct = ct;
            let mut visited = [0u32; MAX_LINEAGE_DEPTH];
            let mut vis_len = 0usize;
            for _ in 0..MAX_LINEAGE_DEPTH {
                if cur_parent == 0 || cur_parent == 4 || visited[..vis_len].contains(&cur_parent) {
                    break;
                }
                visited[vis_len] = cur_parent;
                vis_len += 1;
                let Some((p_ct, next_p, p_path)) = win::process_identity_with_parent(cur_parent) else {
                    break;
                };
                if p_ct > child_ct {
                    break; // Recycled PID cannot be a real ancestor.
                }
                if self.policy.rules.matches(&p_path) {
                    selected = true;
                    break;
                }
                child_ct = p_ct;
                cur_parent = next_p;
            }
        }

        let is_voice = self.policy.voice_apps_lower.contains(&app_lower);
        if self.pid_cache.len() >= 4096 {
            self.pid_cache.clear();
        }
        self.pid_cache.insert(
            pid,
            CachedPidDecision {
                creation_time: ct,
                selected,
                app_name: app_name.clone(),
                is_voice,
            },
        );
        (selected, Some(app_name), is_voice)
    }
}

fn proto(p: u8) -> Option<Proto> {
    match p {
        PROTO_TCP => Some(Proto::Tcp),
        PROTO_UDP => Some(Proto::Udp),
        _ => None,
    }
}

impl Owners for OsOwners {
    fn selected_v4(&mut self, p: u8, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16)) -> Option<bool> {
        self.last_app = None;
        self.last_voice = false;
        let from_flow = self.flow_index.flow_index.lock().unwrap().lookup_v4(p, local, remote);
        let pid = from_flow.or_else(|| self.table.pid_v4(proto(p)?, local, remote))?;
        if p == PROTO_TCP
            && remote == (Ipv4Addr::new(1, 1, 1, 1), 443)
            && pid == std::process::id()
            && self.flow_index.probe_own_pid.load(Ordering::Acquire)
        {
            self.last_app = Some("SplitVPN Check".into());
            return Some(true);
        }
        let (sel, name, voice) = self.resolve_pid(pid);
        self.last_app = name;
        self.last_voice = voice;
        Some(sel)
    }

    fn selected_v6(&mut self, p: u8, local_port: u16) -> Option<bool> {
        self.last_app = None;
        self.last_voice = false;
        let from_flow = self.flow_index.flow_index.lock().unwrap().lookup_v6(p, local_port);
        let pid = from_flow.or_else(|| self.table.pid_v6(proto(p)?, local_port))?;
        let (sel, name, voice) = self.resolve_pid(pid);
        self.last_app = name;
        self.last_voice = voice;
        Some(sel)
    }

    fn last_app_name(&self) -> Option<&str> {
        self.last_app.as_deref()
    }

    fn last_is_voice(&self) -> bool {
        self.last_voice
    }
}

/// Detect DSCP Expedited Forwarding (46) / CS4-CS5 (32, 40) interactive voice/media QoS tags
/// OR small pure TCP ACKs (to prevent upload saturation from choking downloads).
#[inline]
fn classify_packet(pkt: &[u8], owner_is_voice: bool) -> TrafficClass {
    if owner_is_voice {
        return TrafficClass::VoiceInteractive;
    }
    if pkt.len() >= 20 {
        let dscp = pkt[1] >> 2;
        // EF (46), CS5 (40), CS4 (32) are standard WebRTC/VoIP/Discord DSCP markings.
        if matches!(dscp, 46 | 40 | 32) {
            return TrafficClass::VoiceInteractive;
        }
        // Prioritize pure zero-payload TCP ACKs (<= 52 bytes, no payload) to prevent bufferbloat.
        if pkt[9] == PROTO_TCP && pkt.len() <= 52 {
            let ihl = ((pkt[0] & 0x0f) as usize) * 4;
            if pkt.len() >= ihl + 14 {
                let tcp_hdr = ((pkt[ihl + 12] >> 4) as usize) * 4;
                if pkt.len() == ihl + tcp_hdr {
                    return TrafficClass::VoiceInteractive;
                }
            }
        }
    }
    TrafficClass::Bulk
}

/// Adaptive timer cadence (S6): 250 ms while handshaking or servicing active
/// flows, relaxing to 1000 ms while established and idle.
pub fn timer_wait_interval(handshake_established: bool, active_flows: usize) -> Duration {
    if !handshake_established || active_flows > 0 {
        Duration::from_millis(250)
    } else {
        Duration::from_millis(1000)
    }
}

pub struct Engine {
    shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
}

/// Every outbound IPv4/IPv6 TCP/UDP packet except our own traffic to the peer.
pub fn capture_filter(ep_ip: Ipv4Addr, ep_port: u16) -> String {
    format!(
        "outbound and !loopback and (ip or ipv6) and (tcp or udp) and \
         (ipv6 or !udp or udp.DstPort != {ep_port} or ip.DstAddr != {ep_ip})"
    )
}

pub fn exe_dir() -> PathBuf {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

impl Engine {
    pub fn start(cfg: &WgConfig, rules: AppRules, tunnel_dns: bool, windivert_dir: &Path) -> Result<Engine> {
        Self::start_with_policy(cfg, rules, tunnel_dns, false, &[], windivert_dir)
    }

    pub fn start_with_policy(
        cfg: &WgConfig,
        rules: AppRules,
        tunnel_dns: bool,
        protect_child_processes: bool,
        voice_priority_apps: &[String],
        windivert_dir: &Path,
    ) -> Result<Engine> {
        if !win::is_elevated() {
            anyhow::bail!("splitvpn must run as administrator");
        }
        let endpoint = cfg.resolve_endpoint()?;
        let tunnel_ip = cfg.tunnel_ipv4().context("no IPv4 tunnel address")?;
        let IpAddr::V4(ep_ip) = endpoint.ip() else { unreachable!() };

        let lib = Arc::new(WinDivertLib::load(windivert_dir)?);
        let filter = capture_filter(ep_ip, endpoint.port());
        lib.check_filter(&filter)?;
        let capture = Divert::open(lib.clone(), &filter, 0, 0)?;
        let _ = capture.set_param(PARAM_QUEUE_LENGTH, 16_384);
        let _ = capture.set_param(PARAM_QUEUE_TIME, 4_000);
        let _ = capture.set_param(PARAM_QUEUE_SIZE, 16 * 1024 * 1024);

        let inject = Divert::open(lib.clone(), "false", 0, win::FLAG_SEND_ONLY)?;
        let flow_track = Divert::open_layer(
            lib,
            "outbound and (tcp or udp)",
            LAYER_FLOW,
            0,
            FLAG_SNIFF | FLAG_RECV_ONLY,
        )
        .ok();

        let sock = UdpSocket::bind("0.0.0.0:0").context("bind UDP socket")?;
        let _ = win::tune_udp_socket_buffers(&sock, 4 * 1024 * 1024);
        let _ = win::disable_udp_connreset(&sock);
        sock.set_read_timeout(None)?;

        let tunn = Tunn::new(
            StaticSecret::from(cfg.private_key),
            PublicKey::from(cfg.peer_public_key),
            cfg.preshared_key,
            cfg.persistent_keepalive,
            rand_index(),
            None,
        );

        let allowed = cfg.clone();
        let router = Router::new(RouterConfig {
            tunnel_ip,
            dns: if tunnel_dns { cfg.dns_ipv4() } else { None },
            mtu: cfg.mtu,
            allows: Box::new(move |ip| allowed.allows_v4(ip)),
        });

        let initial_policy = LivePolicy::new(rules, protect_child_processes, voice_priority_apps);
        let shared = Arc::new(Shared {
            tunn: Mutex::new(tunn),
            router: Mutex::new(router),
            sock,
            endpoint,
            mtu: cfg.mtu as usize,
            inject,
            capture,
            flow_track,
            flow_index: Mutex::new(FlowOwnerIndex::default()),
            policy_gen: AtomicU64::new(1),
            policy: Mutex::new(initial_policy.clone()),
            tx_sched: Mutex::new(OutboundScheduler::default()),
            tx_cv: Condvar::new(),
            probe_own_pid: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            stop_mu: Mutex::new(false),
            stop_cv: Condvar::new(),
            packets_tunnelled: AtomicU64::new(0),
            voice_bytes: AtomicU64::new(0),
            bulk_bytes: AtomicU64::new(0),
            voice_preempted_pkts: AtomicU64::new(0),
            max_queue_delay_us: AtomicU64::new(0),
            last_error: Mutex::new(None),
        });

        let owners = OsOwners {
            flow_index: shared.clone(),
            table: OwnerTable::default(),
            policy: initial_policy,
            policy_gen: 1,
            pid_cache: HashMap::new(),
            last_app: None,
            last_voice: false,
        };

        let mut threads = Vec::new();
        if shared.flow_track.is_some() {
            let s = shared.clone();
            threads.push(std::thread::Builder::new().name("flow-track".into()).spawn(move || flow_track_loop(s))?);
        }
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("capture".into()).spawn(move || capture_loop(s, owners))?);
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("tunnel-tx".into()).spawn(move || tx_loop(s))?);
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("tunnel-rx".into()).spawn(move || rx_loop(s))?);
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("timers".into()).spawn(move || timer_loop(s))?);

        // Start the handshake now instead of on the first packet.
        {
            let mut out = vec![0u8; 256];
            let mut t = shared.tunn.lock().unwrap();
            if let TunnResult::WriteToNetwork(p) = t.format_handshake_initiation(&mut out, false) {
                shared.send_udp(p);
            }
        }
        Ok(Engine { shared, threads })
    }

    pub fn stats(&self) -> Stats {
        let (hs, tx, rx, _, rtt_ms) = self.shared.tunn.lock().unwrap().stats();
        let r = self.shared.router.lock().unwrap();
        let max_q = self.shared.max_queue_delay_us.swap(0, Ordering::Relaxed) as u32;
        Stats {
            handshake_age: hs,
            rtt_ms,
            tx_bytes: tx,
            rx_bytes: rx,
            flows: r.flows.len(),
            tunnelled_flows: r.flows.tunnelled(),
            packets_tunnelled: self.shared.packets_tunnelled.load(Ordering::Relaxed),
            voice_bytes: self.shared.voice_bytes.load(Ordering::Relaxed),
            bulk_bytes: self.shared.bulk_bytes.load(Ordering::Relaxed),
            voice_preempted_pkts: self.shared.voice_preempted_pkts.load(Ordering::Relaxed),
            max_queue_delay_us: max_q,
            last_error: self.shared.last_error.lock().unwrap().clone(),
            endpoint: Some(self.shared.endpoint),
            tunnel_ip: Some(r.cfg.tunnel_ip),
        }
    }

    pub fn receipts(&self) -> Vec<crate::receipts::DecisionReceipt> {
        self.shared.router.lock().unwrap().receipts.snapshot(Instant::now())
    }

    /// Hot-swap protected app rules in place with zero tunnel disconnect or re-handshake.
    pub fn update_rules(&self, new_rules: AppRules) {
        let mut pol = self.shared.policy.lock().unwrap();
        pol.rules = Arc::new(new_rules);
        self.shared.policy_gen.fetch_add(1, Ordering::Release);
    }

    /// Hot-swap rules, child-launcher lineage policy, and voice priority list with zero reconnect.
    pub fn update_policy(
        &self,
        new_rules: AppRules,
        protect_child_processes: bool,
        voice_priority_apps: &[String],
    ) {
        let mut pol = self.shared.policy.lock().unwrap();
        *pol = LivePolicy::new(new_rules, protect_child_processes, voice_priority_apps);
        self.shared.policy_gen.fetch_add(1, Ordering::Release);
    }

    /// Return a lightweight handle that can temporarily steer our own PID's
    /// HTTPS trace request to `1.1.1.1:443` through this live tunnel from a
    /// background thread (never blocks packet processing).
    pub fn probe_handle(&self) -> TunnelProbeHandle {
        TunnelProbeHandle { shared: self.shared.clone() }
    }

    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        {
            let mut stopped = self.shared.stop_mu.lock().unwrap();
            *stopped = true;
            self.shared.stop_cv.notify_all();
        }
        self.shared.tx_cv.notify_all();
        self.shared.capture.shutdown();
        if let Some(ft) = &self.shared.flow_track {
            ft.shutdown();
        }
        // S6: wake blocking `rx_loop` UDP recv immediately via loopback poke.
        if let Ok(local) = self.shared.sock.local_addr()
            && let Ok(poker) = UdpSocket::bind("127.0.0.1:0")
        {
            let dst = SocketAddr::from((Ipv4Addr::LOCALHOST, local.port()));
            let _ = poker.send_to(&[0u8], dst);
        }
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.halt();
    }
}

/// Cloneable handle for running a single in-tunnel `1.1.1.1/cdn-cgi/trace`
/// geolocation check on a background thread while the live tunnel is active.
#[derive(Clone)]
pub struct TunnelProbeHandle {
    shared: Arc<Shared>,
}

impl TunnelProbeHandle {
    pub fn fetch_exit_trace(&self, timeout: Duration) -> Result<crate::geo::TraceInfo> {
        struct Guard(Arc<Shared>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.probe_own_pid.store(false, Ordering::Release);
            }
        }
        self.shared.probe_own_pid.store(true, Ordering::Release);
        let _guard = Guard(self.shared.clone());
        crate::geo::fetch_cloudflare_trace(timeout)
    }
}

fn rand_index() -> u32 {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable");
    u32::from_ne_bytes(bytes) >> 8
}

/// S5: consume `WINDIVERT_LAYER_FLOW` established/deleted events in batches.
fn flow_track_loop(s: Arc<Shared>) {
    let Some(ft) = &s.flow_track else { return };
    let mut addrs = [Address::default(); RECV_BATCH_MAX];
    while !s.stop.load(Ordering::Relaxed) {
        match ft.recv_ex(&mut [], &mut addrs) {
            Ok((_, count)) => {
                if count > 0 {
                    let mut idx = s.flow_index.lock().unwrap();
                    for a in &addrs[..count] {
                        idx.apply(a.flow_info());
                    }
                }
            }
            Err(_) => {
                if s.stop.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

fn capture_loop(s: Arc<Shared>, mut owners: OsOwners) {
    win::raise_current_thread_priority();
    let mut batch_buf = vec![0u8; RECV_BATCH_BUF];
    let mut addrs = [Address::default(); RECV_BATCH_MAX];
    let mut pass_buf = Vec::with_capacity(RECV_BATCH_BUF);
    let mut pass_addrs = Vec::with_capacity(RECV_BATCH_MAX);
    let mut tunnel_items: Vec<(Vec<u8>, u32, TrafficClass)> = Vec::with_capacity(RECV_BATCH_MAX);

    while !s.stop.load(Ordering::Relaxed) {
        let (bytes, count) = match s.capture.recv_ex(&mut batch_buf, &mut addrs) {
            Ok(v) => v,
            Err(e) => {
                if s.stop.load(Ordering::Relaxed) {
                    break;
                }
                if e.raw_os_error() != Some(122) {
                    s.error(format!("capture: {e}"));
                    std::thread::sleep(Duration::from_millis(50));
                }
                continue;
            }
        };
        if bytes == 0 || count == 0 {
            continue;
        }
        let slices = win::split_batch_packets(&batch_buf[..bytes], count);
        pass_buf.clear();
        pass_addrs.clear();
        tunnel_items.clear();

        let now = Instant::now();
        {
            let mut router = s.router.lock().unwrap();
            for (i, &(start, end)) in slices.iter().enumerate() {
                let addr = addrs[i];
                let p = &mut batch_buf[start..end];
                match router.outbound(p, addr.if_idx(), addr.sub_if_idx(), &mut owners, now) {
                    Action::Pass => {
                        pass_buf.extend_from_slice(p);
                        pass_addrs.push(addr);
                    }
                    Action::Drop => {}
                    Action::Tunnel => {
                        let cls = classify_packet(p, owners.last_is_voice());
                        tunnel_items.push((p.to_vec(), addr.if_idx(), cls));
                    }
                }
            }
        }

        // Reinject all direct non-VPN traffic immediately in 1 syscall before queuing tunnel crypto.
        if !pass_addrs.is_empty()
            && let Err(e) = s.capture.send_ex(&pass_buf, &pass_addrs)
        {
            s.error(format!("reinject: {e}"));
        }

        // Enqueue tunnelled packets into the decoupled 2-tier voice priority scheduler.
        if !tunnel_items.is_empty() {
            s.packets_tunnelled.fetch_add(tunnel_items.len() as u64, Ordering::Relaxed);
            let mut sched = s.tx_sched.lock().unwrap();
            for (pkt, if_idx, cls) in tunnel_items.drain(..) {
                let len = pkt.len();
                sched.enqueue(cls, (pkt, if_idx), len, now);
            }
            drop(sched);
            s.tx_cv.notify_one();
        }
    }
}

/// Decoupled TX crypto worker: drains `OutboundScheduler` (voice preempts bulk),
/// splits oversized LSO packets via zero-alloc `SplitScratch`, encrypts, and sends.
fn tx_loop(s: Arc<Shared>) {
    win::raise_current_thread_priority();
    let mut scratch = SplitScratch::default();
    let mut out = vec![0u8; BUF + 32];

    while !s.stop.load(Ordering::Relaxed) {
        let item = {
            let mut sched = s.tx_sched.lock().unwrap();
            loop {
                if let Some(d) = sched.dequeue(Instant::now()) {
                    break Some(d);
                }
                if s.stop.load(Ordering::Relaxed) {
                    break None;
                }
                sched = s.tx_cv.wait(sched).unwrap();
            }
        };
        let Some(deq) = item else { break };
        let delay_us = deq.sojourn.as_micros().min(u32::MAX as u128) as u64;
        s.max_queue_delay_us.fetch_max(delay_us, Ordering::Relaxed);
        match deq.class {
            TrafficClass::VoiceInteractive => {
                s.voice_bytes.fetch_add(deq.bytes as u64, Ordering::Relaxed);
                if deq.preempted_bulk {
                    s.voice_preempted_pkts.fetch_add(1, Ordering::Relaxed);
                }
            }
            TrafficClass::Bulk => {
                s.bulk_bytes.fetch_add(deq.bytes as u64, Ordering::Relaxed);
            }
        }

        let (pkt, if_idx) = deq.payload;
        trace("OUT tun", &pkt, if_idx);
        let mut encrypt_and_send = |piece: &[u8]| {
            let wire_len = {
                let mut t = s.tunn.lock().unwrap();
                match t.encapsulate(piece, &mut out) {
                    TunnResult::WriteToNetwork(d) => Some(d.len()),
                    TunnResult::Err(e) => {
                        s.error(format!("encrypt: {e:?}"));
                        None
                    }
                    _ => None,
                }
            };
            if let Some(len) = wire_len {
                s.send_udp(&out[..len]);
            }
        };

        if packet::split_v4_into(&pkt, s.mtu, &mut scratch) {
            for &(start, end) in &scratch.ranges {
                encrypt_and_send(&scratch.buf[start..end]);
            }
        } else {
            encrypt_and_send(&pkt);
        }
    }
}

/// Batched inbound WireGuard receive loop: blocks on first UDP packet (0 idle CPU),
/// drains up to 31 more queued datagrams non-blockingly, and reinjects all decrypted
/// IPv4 frames in a single `WinDivertSendEx` syscall.
fn rx_loop(s: Arc<Shared>) {
    win::raise_current_thread_priority();
    let mut buf = vec![0u8; BUF];
    let mut out = vec![0u8; BUF];
    let mut inject_buf = Vec::with_capacity(RECV_BATCH_BUF);
    let mut inject_addrs = Vec::with_capacity(RECV_BATCH_MAX);
    let mut nonblocking = false;

    while !s.stop.load(Ordering::Relaxed) {
        if nonblocking {
            let _ = s.sock.set_nonblocking(false);
            nonblocking = false;
        }
        let first_pkt = match s.sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
            Err(e) => {
                s.error(format!("receive: {e}"));
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        if s.stop.load(Ordering::Acquire) {
            break;
        }

        inject_buf.clear();
        inject_addrs.clear();
        let now = Instant::now();

        let mut batch_count = 0usize;
        let mut process_one = |len_in: usize, from: SocketAddr, raw: &[u8]| -> bool {
            if from != s.endpoint {
                return false;
            }
            let mut added = false;
            let mut first = true;
            loop {
                enum Step {
                    SendNet(usize),
                    DeliverV4(usize),
                    LogV6(usize),
                    Done,
                }
                let step = {
                    let mut t = s.tunn.lock().unwrap();
                    let res = if first {
                        t.decapsulate(Some(from.ip()), &raw[..len_in], &mut out)
                    } else {
                        t.decapsulate(None, &[], &mut out)
                    };
                    first = false;
                    match res {
                        TunnResult::WriteToNetwork(d) => Step::SendNet(d.len()),
                        TunnResult::WriteToTunnelV4(p, _) => Step::DeliverV4(p.len()),
                        TunnResult::WriteToTunnelV6(p, _) => Step::LogV6(p.len()),
                        TunnResult::Done => Step::Done,
                        TunnResult::Err(e) => {
                            s.error(format!("decrypt: {e:?}"));
                            Step::Done
                        }
                    }
                };
                match step {
                    Step::SendNet(len) => {
                        s.send_udp(&out[..len]);
                        continue;
                    }
                    Step::DeliverV4(len) => {
                        trace("IN  raw", &out[..len], 0);
                        let target = s.router.lock().unwrap().inbound(&mut out[..len], now);
                        if let Some((if_idx, sub)) = target {
                            trace("IN  inject", &out[..len], if_idx);
                            inject_buf.extend_from_slice(&out[..len]);
                            inject_addrs.push(Address::inbound(if_idx, sub));
                            added = true;
                        } else {
                            trace("IN  no-NAT drop", &out[..len], 0);
                        }
                        break;
                    }
                    Step::LogV6(len) => {
                        trace("IN  v6 (ignored)", &out[..len], 0);
                        break;
                    }
                    Step::Done => break,
                }
            }
            added
        };

        if process_one(first_pkt.0, first_pkt.1, &buf) {
            batch_count += 1;
        }

        // Drain up to 31 more ready datagrams without blocking to batch WinDivertSendEx.
        if s.sock.set_nonblocking(true).is_ok() {
            nonblocking = true;
            while batch_count < RECV_BATCH_MAX && !s.stop.load(Ordering::Relaxed) {
                match s.sock.recv_from(&mut buf) {
                    Ok((n, from)) => {
                        if process_one(n, from, &buf) {
                            batch_count += 1;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => continue,
                    Err(_) => break,
                }
            }
        }
        drop(process_one);

        if !inject_addrs.is_empty()
            && let Err(e) = s.inject.send_ex(&inject_buf, &inject_addrs)
        {
            s.error(format!("inject: {e}"));
        }
    }
}

fn timer_loop(s: Arc<Shared>) {
    let mut out = vec![0u8; 256];
    let mut last_trace_flush = Instant::now();
    while !s.stop.load(Ordering::Relaxed) {
        let wait = {
            let hs_ok = s.tunn.lock().unwrap().stats().0.is_some();
            let flows = s.router.lock().unwrap().flows.len();
            timer_wait_interval(hs_ok, flows)
        };
        let guard = s.stop_mu.lock().unwrap();
        if *guard {
            break;
        }
        let (guard, _) = s.stop_cv.wait_timeout(guard, wait).unwrap();
        if *guard || s.stop.load(Ordering::Relaxed) {
            break;
        }
        drop(guard);

        let wire_len = {
            let mut t = s.tunn.lock().unwrap();
            match t.update_timers(&mut out) {
                TunnResult::WriteToNetwork(d) => Some(d.len()),
                TunnResult::Err(boringtun::noise::errors::WireGuardError::ConnectionExpired) => None,
                TunnResult::Err(e) => {
                    s.error(format!("timers: {e:?}"));
                    None
                }
                _ => None,
            }
        };
        if let Some(len) = wire_len {
            s.send_udp(&out[..len]);
        }

        s.router.lock().unwrap().sweep_incremental(Instant::now(), SWEEP_BUDGET_PER_TICK);
        if last_trace_flush.elapsed() >= Duration::from_secs(10) {
            flush_trace();
            last_trace_flush = Instant::now();
        }
    }
    flush_trace();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_filter_compiles() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = [manifest.join("target").join("debug"), manifest.join("..").join("..").join("target").join("debug")]
            .into_iter()
            .find(|d| d.join("WinDivert.dll").exists());
        let Some(dir) = dir else { return };
        let lib = WinDivertLib::load(&dir).expect("load WinDivert.dll");
        let f = capture_filter(Ipv4Addr::new(162, 159, 192, 1), 2408);
        lib.check_filter(&f).expect("filter syntax");
    }

    #[test]
    fn rand_index_produces_high_entropy_24_bit_values() {
        let mut seen = HashSet::new();
        for _ in 0..64 {
            let v = rand_index();
            assert!(v < (1 << 24), "must fit in 24-bit WireGuard index range");
            seen.insert(v);
        }
        assert!(seen.len() >= 60, "CSPRNG indices unexpectedly collided: {}", seen.len());
    }

    #[test]
    fn timer_cadence_relaxes_when_established_and_idle() {
        assert_eq!(timer_wait_interval(false, 0), Duration::from_millis(250));
        assert_eq!(timer_wait_interval(true, 3), Duration::from_millis(250));
        assert_eq!(timer_wait_interval(true, 0), Duration::from_millis(1000));
    }

    #[test]
    fn classify_packet_recognizes_voice_owner_dscp_ef_and_pure_tcp_ack() {
        // DSCP EF (46 << 2 = 184)
        let mut ef = vec![0u8; 40];
        ef[0] = 0x45;
        ef[1] = 46 << 2;
        ef[9] = PROTO_UDP;
        assert_eq!(classify_packet(&ef, false), TrafficClass::VoiceInteractive);

        // Pure 40-byte TCP ACK
        let mut ack = vec![0u8; 40];
        ack[0] = 0x45;
        ack[9] = PROTO_TCP;
        ack[32] = 0x50; // 20-byte TCP header
        assert_eq!(classify_packet(&ack, false), TrafficClass::VoiceInteractive);

        // Large bulk TCP data packet
        let mut bulk = vec![0u8; 1200];
        bulk[0] = 0x45;
        bulk[9] = PROTO_TCP;
        bulk[32] = 0x50;
        assert_eq!(classify_packet(&bulk, false), TrafficClass::Bulk);
        assert_eq!(classify_packet(&bulk, true), TrafficClass::VoiceInteractive);
    }
}

static TRACE: Mutex<Option<std::io::BufWriter<std::fs::File>>> = Mutex::new(None);

fn trace(dir: &str, p: &[u8], if_idx: u32) {
    if !matches!(std::env::var("SPLITVPN_TRACE").as_deref(), Ok("1")) {
        return;
    }
    let Some(h) = crate::packet::parse_v4(p) else { return };
    let (sp, dp) = h.ports.unwrap_or((0, 0));
    let mut g = TRACE.lock().unwrap();
    let w = g.get_or_insert_with(|| {
        let path = exe_dir().join("trace.log");
        let f = std::fs::OpenOptions::new().create(true).append(true).open(path).unwrap();
        std::io::BufWriter::new(f)
    });
    use std::io::Write;
    let _ = writeln!(
        w,
        "{dir} if={if_idx} proto={} {}:{} -> {}:{} len={} flags={:#x}",
        h.proto, h.src, sp, h.dst, dp, h.total_len, h.tcp_flags
    );
}

fn flush_trace() {
    if let Ok(mut g) = TRACE.lock()
        && let Some(w) = g.as_mut()
    {
        use std::io::Write;
        let _ = w.flush();
    }
}

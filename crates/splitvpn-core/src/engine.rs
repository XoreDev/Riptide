//! Runs the tunnel: capture thread, tunnel-receive thread, timer thread.

use crate::config::WgConfig;
use crate::packet::{PROTO_TCP, PROTO_UDP};
use crate::router::{Action, Owners, Router, RouterConfig};
use crate::rules::AppRules;
use crate::win::{
    self, Address, Divert, FlowOwnerIndex, OwnerTable, PidRuleCache, Proto, WinDivertLib,
    FLAG_RECV_ONLY, FLAG_SNIFF, LAYER_FLOW, PARAM_QUEUE_LENGTH, PARAM_QUEUE_SIZE, PARAM_QUEUE_TIME,
};
use anyhow::{Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const BUF: usize = 65535 + 256;
/// S3: maximum packets pulled per `WinDivertRecvEx` batch syscall.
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
    pub last_error: Option<String>,
    pub endpoint: Option<SocketAddr>,
    pub tunnel_ip: Option<Ipv4Addr>,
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
    /// Live hot-swappable app rules (adding/removing apps never restarts WireGuard).
    rules_gen: AtomicU64,
    rules: Mutex<Arc<AppRules>>,
    /// When true, outbound TCP 1.1.1.1:443 from our own PID is steered through
    /// the live WireGuard tunnel for exact exit IP/city/datacenter verification.
    probe_own_pid: AtomicBool,
    stop: AtomicBool,
    stop_mu: Mutex<bool>,
    stop_cv: Condvar,
    packets_tunnelled: AtomicU64,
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

/// Resolves socket owners to "selected or not": prefers O(1) `WINDIVERT_LAYER_FLOW`
/// index (S5) with `OwnerTable` fallback, and caches rules by `(pid, creation_time)`
/// so OS PID recycling causes 0% misattribution.
struct OsOwners {
    flow_index: Arc<Shared>,
    table: OwnerTable,
    rules: Arc<AppRules>,
    rules_gen: u64,
    pid_cache: PidRuleCache,
}

impl OsOwners {
    fn sync_rules(&mut self) {
        let cur_gen = self.flow_index.rules_gen.load(Ordering::Acquire);
        if cur_gen != self.rules_gen {
            self.rules = self.flow_index.rules.lock().unwrap().clone();
            self.rules_gen = cur_gen;
            self.pid_cache = PidRuleCache::default();
        }
    }

    fn pid_selected(&mut self, pid: u32) -> bool {
        self.sync_rules();
        self.pid_cache.is_selected(pid, &self.rules, win::process_identity)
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
        let from_flow = self.flow_index.flow_index.lock().unwrap().lookup_v4(p, local, remote);
        let pid = from_flow.or_else(|| self.table.pid_v4(proto(p)?, local, remote))?;
        if p == PROTO_TCP
            && remote == (Ipv4Addr::new(1, 1, 1, 1), 443)
            && pid == std::process::id()
            && self.flow_index.probe_own_pid.load(Ordering::Acquire)
        {
            return Some(true);
        }
        Some(self.pid_selected(pid))
    }
    fn selected_v6(&mut self, p: u8, local_port: u16) -> Option<bool> {
        let from_flow = self.flow_index.flow_index.lock().unwrap().lookup_v6(p, local_port);
        let pid = from_flow.or_else(|| self.table.pid_v6(proto(p)?, local_port))?;
        Some(self.pid_selected(pid))
    }
}

/// Adaptive timer cadence (S6): 250 ms while handshaking or servicing active
/// flows (for incremental expiry & WireGuard handshake retries), relaxing to
/// 1000 ms while established and idle so background wakeups drop sharply.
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
/// WinDivert has no `!( … )`, so the exclusion is written out, with `ipv6` /
/// `!udp` first so the ip/udp fields are only tested when present.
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
        // S3: tune WinDivert kernel queue capacities to avoid burst drops.
        let _ = capture.set_param(PARAM_QUEUE_LENGTH, 16_384);
        let _ = capture.set_param(PARAM_QUEUE_TIME, 4_000);
        let _ = capture.set_param(PARAM_QUEUE_SIZE, 16 * 1024 * 1024);

        let inject = Divert::open(lib.clone(), "false", 0, win::FLAG_SEND_ONLY)?;
        // S5: open lightweight FLOW-layer monitor for O(1) owner attribution.
        let flow_track = Divert::open_layer(
            lib,
            "outbound and (tcp or udp)",
            LAYER_FLOW,
            0,
            FLAG_SNIFF | FLAG_RECV_ONLY,
        )
        .ok();

        let sock = UdpSocket::bind("0.0.0.0:0").context("bind UDP socket")?;
        // S3: raise socket buffers to 4 MiB; S6: blocking read (0 idle wakeups/sec),
        // woken cleanly on shutdown via loopback poke.
        let _ = win::tune_udp_socket_buffers(&sock, 4 * 1024 * 1024);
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

        let initial_rules = Arc::new(rules);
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
            rules_gen: AtomicU64::new(1),
            rules: Mutex::new(initial_rules.clone()),
            probe_own_pid: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            stop_mu: Mutex::new(false),
            stop_cv: Condvar::new(),
            packets_tunnelled: AtomicU64::new(0),
            last_error: Mutex::new(None),
        });

        let owners = OsOwners {
            flow_index: shared.clone(),
            table: OwnerTable::default(),
            rules: initial_rules,
            rules_gen: 1,
            pid_cache: PidRuleCache::default(),
        };

        let mut threads = Vec::new();
        if shared.flow_track.is_some() {
            let s = shared.clone();
            threads.push(std::thread::Builder::new().name("flow-track".into()).spawn(move || flow_track_loop(s))?);
        }
        let s = shared.clone();
        threads.push(std::thread::Builder::new().name("capture".into()).spawn(move || capture_loop(s, owners))?);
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
        Stats {
            handshake_age: hs,
            rtt_ms,
            tx_bytes: tx,
            rx_bytes: rx,
            flows: r.flows.len(),
            tunnelled_flows: r.flows.tunnelled(),
            packets_tunnelled: self.shared.packets_tunnelled.load(Ordering::Relaxed),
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
        *self.shared.rules.lock().unwrap() = Arc::new(new_rules);
        self.shared.rules_gen.fetch_add(1, Ordering::Release);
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

/// S5: consume `WINDIVERT_LAYER_FLOW` established/deleted events in batches
/// to keep `FlowOwnerIndex` fresh with zero per-flow `iphlpapi` table scans.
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
    let mut batch_buf = vec![0u8; RECV_BATCH_BUF];
    let mut addrs = [Address::default(); RECV_BATCH_MAX];
    let mut pass_buf = Vec::with_capacity(RECV_BATCH_BUF);
    let mut pass_addrs = Vec::with_capacity(RECV_BATCH_MAX);
    let mut tunnel_ranges: Vec<(usize, usize, u32)> = Vec::with_capacity(RECV_BATCH_MAX);
    let mut out = vec![0u8; BUF + 32];

    while !s.stop.load(Ordering::Relaxed) {
        let (bytes, count) = match s.capture.recv_ex(&mut batch_buf, &mut addrs) {
            Ok(v) => v,
            Err(e) => {
                if s.stop.load(Ordering::Relaxed) {
                    break;
                }
                // 122 = buffer too small: packet(s) dropped, keep going.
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
        tunnel_ranges.clear();

        // S3: acquire `router` lock ONCE per received batch instead of per packet.
        {
            let now = Instant::now();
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
                        tunnel_ranges.push((start, end, addr.if_idx()));
                    }
                }
            }
        }

        // S3: reinject all direct packets in a single `WinDivertSendEx` syscall.
        if !pass_addrs.is_empty()
            && let Err(e) = s.capture.send_ex(&pass_buf, &pass_addrs)
        {
            s.error(format!("reinject: {e}"));
        }

        // S2: encrypt and send tunnelled packets with `router` unlocked and
        // `tunn` released before each Winsock `send_udp`.
        if !tunnel_ranges.is_empty() {
            s.packets_tunnelled.fetch_add(tunnel_ranges.len() as u64, Ordering::Relaxed);
            for (start, end, if_idx) in &tunnel_ranges {
                let p = &batch_buf[*start..*end];
                trace("OUT tun", p, *if_idx);
                let pieces = crate::packet::split_v4(p, s.mtu);
                let mut send = |piece: &[u8]| {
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
                match &pieces {
                    Some(list) => list.iter().for_each(|x| send(x)),
                    None => send(p),
                }
            }
        }
    }
}

fn rx_loop(s: Arc<Shared>) {
    let mut buf = vec![0u8; BUF];
    let mut out = vec![0u8; BUF];
    while !s.stop.load(Ordering::Relaxed) {
        let (n, from) = match s.sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => continue,
            // Windows reports ICMP port-unreachable as ConnectionReset on UDP.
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
        if from != s.endpoint {
            continue;
        }
        // S2: NEVER hold `s.tunn` lock while calling `deliver()` (`s.router` +
        // `WinDivertSend`) or `s.send_udp()`. Each step unlocks before I/O.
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
                    t.decapsulate(Some(from.ip()), &buf[..n], &mut out)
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
                    continue; // flush queued packets
                }
                Step::DeliverV4(len) => {
                    trace("IN  raw", &out[..len], 0);
                    deliver(&s, &mut out[..len]);
                    break;
                }
                Step::LogV6(len) => {
                    trace("IN  v6 (ignored)", &out[..len], 0);
                    break;
                }
                Step::Done => break,
            }
        }
    }
}

fn deliver(s: &Shared, p: &mut [u8]) {
    let target = s.router.lock().unwrap().inbound(p, Instant::now());
    match target {
        Some((i, _)) => trace("IN  inject", p, i),
        None => trace("IN  no-NAT drop", p, 0),
    }
    if let Some((if_idx, sub)) = target
        && let Err(e) = s.inject.send(p, &Address::inbound(if_idx, sub)) {
            s.error(format!("inject: {e}"));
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
        // S6: condvar wait wakes in < 1 ms on shutdown instead of sleeping.
        let guard = s.stop_mu.lock().unwrap();
        if *guard {
            break;
        }
        let (guard, _) = s.stop_cv.wait_timeout(guard, wait).unwrap();
        if *guard || s.stop.load(Ordering::Relaxed) {
            break;
        }
        drop(guard);

        // S2: unlock `tunn` before sending timer-generated keepalive/rekey UDP.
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

        // S4: incremental bounded flow expiry (max 64 entries/tick, no 10s hitch).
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

    /// Compiles the real capture filter with WinDivert.dll (no admin needed).
    /// Skipped when the DLL has not been placed in target\debug.
    #[test]
    fn capture_filter_compiles() {
        let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
        let dir = [manifest.join("target").join("debug"), manifest.join("..").join("..").join("target").join("debug")]
            .into_iter()
            .find(|d| d.join("WinDivert.dll").exists())
            .unwrap_or_else(|| manifest.join("target").join("debug"));
        let Ok(lib) = WinDivertLib::load(&dir) else {
            eprintln!("WinDivert.dll not in target\\debug; skipping");
            return;
        };
        lib.check_filter(&capture_filter(Ipv4Addr::new(162, 159, 192, 1), 2408)).unwrap();
        assert!(lib.check_filter("outbound and bogus.field == 1").is_err());
    }

    #[test]
    fn rand_index_produces_high_entropy_24_bit_values() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let idx = rand_index();
            assert!(idx < (1 << 24), "boringtun expects a 24-bit sender index, got {idx:#x}");
            seen.insert(idx);
        }
        assert!(
            seen.len() >= 60,
            "expected high-entropy CSPRNG sender indices in tight loop, got only {} distinct values",
            seen.len()
        );
    }

    #[test]
    fn timer_cadence_relaxes_when_established_and_idle() {
        assert_eq!(timer_wait_interval(false, 0), Duration::from_millis(250));
        assert_eq!(timer_wait_interval(true, 4), Duration::from_millis(250));
        assert_eq!(timer_wait_interval(true, 0), Duration::from_millis(1000));
    }
}

type TraceFile = Mutex<std::io::BufWriter<std::fs::File>>;

/// SPLITVPN_TRACE=<file> turns on per-packet tracing to that file. A file, not
/// stderr: console writes take milliseconds and capped the tunnel at ~2 Mbit/s.
fn trace_file() -> Option<&'static TraceFile> {
    static FILE: std::sync::OnceLock<Option<TraceFile>> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        let path = std::env::var_os("SPLITVPN_TRACE")?;
        let f = std::fs::File::create(path).ok()?;
        Some(Mutex::new(std::io::BufWriter::new(f)))
    })
    .as_ref()
}

fn trace(tag: &str, p: &[u8], if_idx: u32) {
    use std::io::Write;
    let Some(f) = trace_file() else { return };
    let mut w = f.lock().unwrap();
    let _ = match crate::packet::parse_v4(p) {
        Some(h) => {
            let (sp, dp) = h.ports.unwrap_or((0, 0));
            writeln!(
                w,
                "{tag} proto {} {}:{} -> {}:{} len {} flags {:#04x} frag {} if {}",
                h.proto, h.src, sp, h.dst, dp, h.total_len, h.tcp_flags, h.fragment, if_idx
            )
        }
        None => writeln!(w, "{tag} non-ipv4 len {}", p.len()),
    };
}

/// Write out buffered trace lines (called by the timer thread and on stop).
fn flush_trace() {
    if let Some(f) = trace_file() {
        use std::io::Write;
        let _ = f.lock().unwrap().flush();
    }
}
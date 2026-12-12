//! Runs the tunnel: capture thread, tunnel-receive thread, timer thread.

use crate::config::WgConfig;
use crate::packet::{PROTO_TCP, PROTO_UDP};
use crate::router::{Action, Owners, Router, RouterConfig};
use crate::rules::AppRules;
use crate::win::{self, Address, Divert, OwnerTable, Proto, WinDivertLib};
use anyhow::{Context, Result};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const BUF: usize = 65535 + 256;

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub handshake_age: Option<Duration>,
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
    stop: AtomicBool,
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

/// Resolves socket owners to "selected or not", caching exe paths per PID.
struct OsOwners {
    table: OwnerTable,
    rules: AppRules,
    pid_cache: HashMap<u32, bool>,
    last_flush: Instant,
}

impl OsOwners {
    fn pid_selected(&mut self, pid: u32) -> bool {
        if self.last_flush.elapsed() > Duration::from_secs(10) {
            self.pid_cache.clear();
            self.last_flush = Instant::now();
        }
        let rules = &self.rules;
        *self
            .pid_cache
            .entry(pid)
            .or_insert_with(|| win::process_path(pid).map(|p| rules.matches(&p)).unwrap_or(false))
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
        let pid = self.table.pid_v4(proto(p)?, local, remote)?;
        Some(self.pid_selected(pid))
    }
    fn selected_v6(&mut self, p: u8, local_port: u16) -> Option<bool> {
        let pid = self.table.pid_v6(proto(p)?, local_port)?;
        Some(self.pid_selected(pid))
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
        let inject = Divert::open(lib, "false", 0, win::FLAG_SEND_ONLY)?;

        let sock = UdpSocket::bind("0.0.0.0:0").context("bind UDP socket")?;
        sock.set_read_timeout(Some(Duration::from_millis(250)))?;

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

        let shared = Arc::new(Shared {
            tunn: Mutex::new(tunn),
            router: Mutex::new(router),
            sock,
            endpoint,
            mtu: cfg.mtu as usize,
            inject,
            capture,
            stop: AtomicBool::new(false),
            packets_tunnelled: AtomicU64::new(0),
            last_error: Mutex::new(None),
        });

        let owners = OsOwners {
            table: OwnerTable::default(),
            rules,
            pid_cache: HashMap::new(),
            last_flush: Instant::now(),
        };

        let mut threads = Vec::new();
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
        let (hs, tx, rx, _, _) = self.shared.tunn.lock().unwrap().stats();
        let r = self.shared.router.lock().unwrap();
        Stats {
            handshake_age: hs,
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

    pub fn stop(mut self) {
        self.halt();
    }

    fn halt(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.capture.shutdown();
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

fn rand_index() -> u32 {
    let mut bytes = [0u8; 4];
    getrandom::fill(&mut bytes).expect("OS CSPRNG unavailable");
    u32::from_ne_bytes(bytes) >> 8
}

fn capture_loop(s: Arc<Shared>, mut owners: OsOwners) {
    let mut pkt = vec![0u8; BUF];
    let mut out = vec![0u8; BUF + 32];
    let mut addr = Address::default();
    while !s.stop.load(Ordering::Relaxed) {
        let n = match s.capture.recv(&mut pkt, &mut addr) {
            Ok(n) => n,
            Err(e) => {
                if s.stop.load(Ordering::Relaxed) {
                    break;
                }
                // 122 = buffer too small: the packet is dropped, keep going.
                if e.raw_os_error() != Some(122) {
                    s.error(format!("capture: {e}"));
                    std::thread::sleep(Duration::from_millis(50));
                }
                continue;
            }
        };
        let p = &mut pkt[..n];
        let action = s.router.lock().unwrap().outbound(p, addr.if_idx(), addr.sub_if_idx(), &mut owners, Instant::now());
        match action {
            Action::Pass => {
                if let Err(e) = s.capture.send(p, &addr) {
                    s.error(format!("reinject: {e}"));
                }
            }
            Action::Drop => {}
            Action::Tunnel => {
                s.packets_tunnelled.fetch_add(1, Ordering::Relaxed);
                trace("OUT tun", p, addr.if_idx());
                let pieces = crate::packet::split_v4(p, s.mtu);
                // S2: release `tunn` lock BEFORE calling Winsock `send_udp` so
                // outbound kernel I/O never blocks `rx_loop` decryption.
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
    let mut last_sweep = Instant::now();
    while !s.stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
        {
            let mut t = s.tunn.lock().unwrap();
            match t.update_timers(&mut out) {
                TunnResult::WriteToNetwork(d) => s.send_udp(d),
                TunnResult::Err(boringtun::noise::errors::WireGuardError::ConnectionExpired) => {}
                TunnResult::Err(e) => s.error(format!("timers: {e:?}")),
                _ => {}
            }
        }
        if last_sweep.elapsed() > Duration::from_secs(10) {
            s.router.lock().unwrap().sweep(Instant::now());
            last_sweep = Instant::now();
            flush_trace();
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
//! FGE-1 Feasibility Gate Runner (requires elevation for WFP + WinDivert).
//!
//! Measures:
//!   Gate A: Cold-start first-packet leaks over 50 trials with WFP ALE dynamic
//!           block + WINDIVERT_LAYER_SOCKET (FLAG_SNIFF | FLAG_RECV_ONLY) wakeup.
//!   Gate B: Unselected-app throughput overhead & continuity (11 alternating
//!           paired trials: baseline vs WFP ALE + SOCKET(SNIFF) idle guard).
//!   Gate C: Dynamic WFP filter cleanup verification (fixture_selected connects
//!           cleanly once guard is dropped).

use anyhow::{Context, Result};
use splitvpn_core::win::{self, wfp::WfpAppBlocker, Address, Divert, WinDivertLib};
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

fn local_lan_ipv4() -> Ipv4Addr {
    if let Ok(s) = UdpSocket::bind("0.0.0.0:0")
        && s.connect("1.1.1.1:80").is_ok()
        && let Ok(SocketAddr::V4(v4)) = s.local_addr()
    {
        return *v4.ip();
    }
    Ipv4Addr::LOCALHOST
}

fn find_example_exe(name: &str) -> Result<PathBuf> {
    let me = std::env::current_exe()?;
    let dir = me.parent().context("no parent dir")?;
    let p = dir.join(format!("{name}.exe"));
    if !p.exists() {
        anyhow::bail!("missing fixture binary {}; run `cargo build --examples` first", p.display());
    }
    Ok(p)
}

fn find_windivert_dir() -> Result<PathBuf> {
    let me = std::env::current_exe()?;
    for cand in [
        me.parent().and_then(Path::parent).map(Path::to_path_buf),
        me.parent().map(Path::to_path_buf),
    ]
    .into_iter()
    .flatten()
    {
        if cand.join("WinDivert.dll").exists() && cand.join("WinDivert64.sys").exists() {
            return Ok(cand);
        }
    }
    anyhow::bail!("WinDivert.dll + WinDivert64.sys not found near target/debug or target/release");
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    if n == 0 {
        0.0
    } else if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

fn run_direct_trial(exe: &Path, addr: SocketAddr, ms: u64) -> Result<(f64, u64)> {
    let out = Command::new(exe)
        .arg(addr.to_string())
        .arg(ms.to_string())
        .output()
        .with_context(|| format!("spawn {}", exe.display()))?;
    let s = String::from_utf8_lossy(&out.stdout);
    let mut mbps = 0.0;
    let mut errors = 1;
    for tok in s.split_whitespace() {
        if let Some(v) = tok.strip_prefix("MBPS=") {
            mbps = v.parse().unwrap_or(0.0);
        } else if let Some(v) = tok.strip_prefix("ERRORS=") {
            errors = v.parse().unwrap_or(1);
        }
    }
    Ok((mbps, errors))
}

fn main() -> Result<()> {
    if !win::is_elevated() {
        anyhow::bail!("fge1_gate must be run elevated (Administrator) to test WFP ALE + WinDivert");
    }
    let selected_exe = find_example_exe("fixture_selected")?;
    let direct_exe = find_example_exe("fixture_direct")?;
    let wd_dir = find_windivert_dir()?;
    let lan_ip = local_lan_ipv4();
    println!("=== FGE-1 Feasibility Gate ===");
    println!("LAN IP:          {lan_ip}");
    println!("fixture_selected: {}", selected_exe.display());
    println!("fixture_direct:   {}", direct_exe.display());
    println!("WinDivert dir:    {}", wd_dir.display());

    // Direct-path observers (TCP + UDP sinks on LAN IP).
    let tcp_obs = TcpListener::bind((IpAddr::V4(lan_ip), 0))?;
    let tcp_obs_addr = tcp_obs.local_addr()?;
    let udp_obs = UdpSocket::bind((IpAddr::V4(lan_ip), 0))?;
    let udp_obs_addr = udp_obs.local_addr()?;
    udp_obs.set_read_timeout(Some(std::time::Duration::from_millis(50)))?;
    tcp_obs.set_nonblocking(true)?;

    let stop = Arc::new(AtomicBool::new(false));
    let tcp_leaks = Arc::new(AtomicU64::new(0));
    let udp_leaks = Arc::new(AtomicU64::new(0));

    let s1 = stop.clone();
    let tl = tcp_leaks.clone();
    let t_tcp = std::thread::spawn(move || {
        while !s1.load(Ordering::Relaxed) {
            if let Ok((_stream, _)) = tcp_obs.accept() {
                tl.fetch_add(1, Ordering::SeqCst);
            } else {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    });
    let s2 = stop.clone();
    let ul = udp_leaks.clone();
    let t_udp = std::thread::spawn(move || {
        let mut buf = [0u8; 256];
        while !s2.load(Ordering::Relaxed) {
            if udp_obs.recv_from(&mut buf).is_ok() {
                ul.fetch_add(1, Ordering::SeqCst);
            }
        }
    });

    // Separate TCP sink for fixture_direct throughput measurement.
    let direct_sink = TcpListener::bind((IpAddr::V4(lan_ip), 0))?;
    let direct_sink_addr = direct_sink.local_addr()?;
    direct_sink.set_nonblocking(true)?;
    let s3 = stop.clone();
    let t_sink = std::thread::spawn(move || {
        let mut buf = vec![0u8; 128 * 1024];
        while !s3.load(Ordering::Relaxed) {
            if let Ok((mut stream, _)) = direct_sink.accept() {
                let _ = stream.set_nonblocking(false);
                while let Ok(n) = stream.read(&mut buf) {
                    if n == 0 {
                        break;
                    }
                }
            } else {
                std::thread::sleep(std::time::Duration::from_millis(2));
            }
        }
    });

    // ---------------- Gate A: 50 cold starts under WFP ALE + SOCKET(SNIFF)
    let lib = Arc::new(WinDivertLib::load(&wd_dir)?);
    let sock_watch = Arc::new(Divert::open_layer(
        lib,
        "event == CONNECT or event == BIND",
        win::LAYER_SOCKET,
        0,
        win::FLAG_SNIFF | win::FLAG_RECV_ONLY,
    )?);
    let selected_norm = splitvpn_core::rules::normalize(&selected_exe);
    let sock_wakeups = Arc::new(AtomicU64::new(0));
    let sw_handle = sock_watch.clone();
    let sw_count = sock_wakeups.clone();
    let s4 = stop.clone();
    let t_sock = std::thread::spawn(move || {
        let mut addr = Address::default();
        let mut dummy = [0u8; 64];
        while !s4.load(Ordering::Relaxed) {
            if sw_handle.recv(&mut dummy, &mut addr).is_ok() {
                let pid = addr.socket_process_id();
                if let Some(p) = win::process_path(pid)
                    && splitvpn_core::rules::normalize(&p) == selected_norm
                {
                    sw_count.fetch_add(1, Ordering::SeqCst);
                }
            } else {
                break;
            }
        }
    });

    let mut blocker = WfpAppBlocker::open()?;
    blocker.block_app(&selected_exe)?;

    let trials = 50u32;
    let mut blocked_tcp_reports = 0u32;
    let mut blocked_udp_reports = 0u32;
    let gate_a_start = Instant::now();
    for _ in 0..trials {
        let out = Command::new(&selected_exe)
            .arg(tcp_obs_addr.to_string())
            .arg(udp_obs_addr.to_string())
            .output()?;
        let line = String::from_utf8_lossy(&out.stdout);
        if line.contains("TCP=ERR(") {
            blocked_tcp_reports += 1;
        }
        if line.contains("UDP=ERR(") {
            blocked_udp_reports += 1;
        }
    }
    let gate_a_ms = gate_a_start.elapsed().as_millis();
    std::thread::sleep(std::time::Duration::from_millis(50));
    let leaked_tcp = tcp_leaks.load(Ordering::SeqCst);
    let leaked_udp = udp_leaks.load(Ordering::SeqCst);
    let wakeups = sock_wakeups.load(Ordering::SeqCst);
    println!("\n[Gate A] 50 cold-start trials ({gate_a_ms} ms total):");
    println!("  Direct-path observer leaks: TCP={leaked_tcp}/{trials}, UDP={leaked_udp}/{trials}");
    println!("  Fixture reported blocked:   TCP={blocked_tcp_reports}/{trials}, UDP={blocked_udp_reports}/{trials}");
    println!("  SOCKET(SNIFF) wakeups seen: {wakeups}");

    // ---------------- Gate B: 11 alternating paired trials (Pure Baseline vs WFP + SOCKET(SNIFF))
    // Shut down Gate A's handles first so baseline trials have ZERO WinDivert or WFP handles open.
    drop(blocker);
    sock_watch.shutdown();
    let _ = t_sock.join();
    drop(sock_watch);

    let lib_b = Arc::new(WinDivertLib::load(&wd_dir)?);
    let mut base_mbps = Vec::new();
    let mut guard_mbps = Vec::new();
    let mut direct_errors = 0u64;
    for pair in 0..11 {
        let guard_first = pair % 2 == 1;
        let run_guarded = |direct_errors: &mut u64| -> Result<f64> {
            let mut b = WfpAppBlocker::open()?;
            b.block_app(&selected_exe)?;
            let sw = Divert::open_layer(
                lib_b.clone(),
                "event == CONNECT or event == BIND",
                win::LAYER_SOCKET,
                0,
                win::FLAG_SNIFF | win::FLAG_RECV_ONLY,
            )?;
            let (m, e) = run_direct_trial(&direct_exe, direct_sink_addr, 300)?;
            *direct_errors += e;
            sw.shutdown();
            drop(sw);
            drop(b);
            Ok(m)
        };
        if guard_first {
            guard_mbps.push(run_guarded(&mut direct_errors)?);
            let (m, e) = run_direct_trial(&direct_exe, direct_sink_addr, 300)?;
            base_mbps.push(m);
            direct_errors += e;
        } else {
            let (m, e) = run_direct_trial(&direct_exe, direct_sink_addr, 300)?;
            base_mbps.push(m);
            direct_errors += e;
            guard_mbps.push(run_guarded(&mut direct_errors)?);
        }
    }
    let med_base = median(base_mbps);
    let med_guard = median(guard_mbps);
    let delta_pct = if med_base > 0.0 { ((med_guard - med_base) / med_base) * 100.0 } else { 0.0 };
    println!("\n[Gate B] Unselected app throughput (11 paired 300ms trials, pure baseline vs WFP+SOCKET):");
    println!("  Baseline median:   {med_base:.1} Mbit/s");
    println!("  Idle-guard median: {med_guard:.1} Mbit/s (delta {delta_pct:+.2}%)");
    println!("  Unselected errors: {direct_errors}");

    // ---------------- Gate C: Cleanup verification (unguarded fixture_selected succeeds)
    let out = Command::new(&selected_exe)
        .arg(tcp_obs_addr.to_string())
        .arg(udp_obs_addr.to_string())
        .output()?;
    let cleanup_line = String::from_utf8_lossy(&out.stdout).trim().to_string();
    println!("\n[Gate C] Post-drop cleanup probe: {cleanup_line}");

    stop.store(true, Ordering::SeqCst);
    let _ = t_tcp.join();
    let _ = t_udp.join();
    let _ = t_sink.join();

    if leaked_tcp == 0 && leaked_udp == 0 && direct_errors == 0 && cleanup_line.contains("TCP=CONNECTED") {
        println!("\nFGE-1 VERDICT: PASS (0/50 leaks, 0 unselected errors, dynamic cleanup confirmed)");
        Ok(())
    } else {
        anyhow::bail!("FGE-1 VERDICT: FAIL (leaks TCP={leaked_tcp} UDP={leaked_udp}, direct_errors={direct_errors}, cleanup={cleanup_line})");
    }
}

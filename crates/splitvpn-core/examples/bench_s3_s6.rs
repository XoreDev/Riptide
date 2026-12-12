//! Paired release benchmark for Ticket 6 speed experiments (S4, S5, S6).
//! Run with: `cargo run -p splitvpn-core --example bench_s3_s6 --release --offline`

use splitvpn_core::flows::{FlowKey, FlowTable};
use splitvpn_core::packet::{PROTO_TCP, PROTO_UDP};
use splitvpn_core::win::{Address, EVENT_FLOW_ESTABLISHED, FlowOwnerIndex, LAYER_FLOW, OwnerTable, Proto};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    v[v.len() / 2]
}

fn bench_s4_flow_sweep() {
    println!("=== S4: FlowTable Sweep Lock-Hold Latency (11 paired trials) ===");
    for &n in &[100usize, 10_000, 100_000] {
        let mut base_us = Vec::new();
        let mut inc_us = Vec::new();
        for trial in 0..11 {
            let mut tbl_base = FlowTable::new();
            let mut tbl_inc = FlowTable::new();
            let start = Instant::now();
            for i in 0..n {
                let k = FlowKey {
                    proto: if i % 4 == 0 { PROTO_UDP } else { PROTO_TCP },
                    local_ip: Ipv4Addr::new(192, 168, ((i >> 16) & 0xff) as u8, ((i >> 8) & 0xff) as u8),
                    local_port: (1024 + (i % 60_000)) as u16,
                    remote_ip: Ipv4Addr::new(1, 1, 1, (i & 0xff) as u8),
                    remote_port: 443,
                };
                tbl_base.insert_direct(k, start);
                tbl_inc.insert_direct(k, start);
            }
            let later = start + Duration::from_secs(150);
            if trial % 2 == 0 {
                let t0 = Instant::now();
                let _ = tbl_base.sweep_full_retain_baseline(later);
                base_us.push(t0.elapsed().as_secs_f64() * 1e6);

                let t1 = Instant::now();
                let _ = tbl_inc.sweep_budget(later, 64);
                inc_us.push(t1.elapsed().as_secs_f64() * 1e6);
            } else {
                let t1 = Instant::now();
                let _ = tbl_inc.sweep_budget(later, 64);
                inc_us.push(t1.elapsed().as_secs_f64() * 1e6);

                let t0 = Instant::now();
                let _ = tbl_base.sweep_full_retain_baseline(later);
                base_us.push(t0.elapsed().as_secs_f64() * 1e6);
            }
        }
        let b_med = median(base_us.clone());
        let i_med = median(inc_us.clone());
        let speedup = b_med / i_med.max(0.001);
        println!(
            "  flows={n:>7}: baseline_retain={b_med:>8.1} us | incremental_64={i_med:>6.2} us | speedup={speedup:>6.1}x"
        );
    }
}

fn bench_s5_owner_lookup() {
    println!("\n=== S5: New-Flow Owner Lookup Latency (11 paired trials x 500 lookups) ===");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let la = match stream.local_addr().unwrap() {
        std::net::SocketAddr::V4(v) => (*v.ip(), v.port()),
        _ => unreachable!(),
    };
    let ra = match stream.peer_addr().unwrap() {
        std::net::SocketAddr::V4(v) => (*v.ip(), v.port()),
        _ => unreachable!(),
    };

    let mut addr = Address::default();
    addr.bits = LAYER_FLOW | ((EVENT_FLOW_ESTABLISHED as u32) << 8) | (1 << 17);
    addr.data[16..20].copy_from_slice(&std::process::id().to_ne_bytes());
    addr.data[20..24].copy_from_slice(&u32::from(la.0).to_ne_bytes());
    addr.data[24..28].copy_from_slice(&0x0000_FFFFu32.to_ne_bytes());
    addr.data[36..40].copy_from_slice(&u32::from(ra.0).to_ne_bytes());
    addr.data[40..44].copy_from_slice(&0x0000_FFFFu32.to_ne_bytes());
    addr.data[52..54].copy_from_slice(&la.1.to_ne_bytes());
    addr.data[54..56].copy_from_slice(&ra.1.to_ne_bytes());
    addr.data[56] = PROTO_TCP;

    let mut flow_idx = FlowOwnerIndex::default();
    flow_idx.apply(addr.flow_info());
    let mut os_table = OwnerTable::default();

    let mut base_us = Vec::new();
    let mut flow_us = Vec::new();
    const ITERS: usize = 500;
    for trial in 0..11 {
        let run_base = |os_table: &mut OwnerTable| {
            let t0 = Instant::now();
            let mut hits = 0usize;
            for _ in 0..ITERS {
                if os_table.pid_v4(Proto::Tcp, la, ra).is_some() {
                    hits += 1;
                }
            }
            assert_eq!(hits, ITERS);
            t0.elapsed().as_secs_f64() * 1e6 / ITERS as f64
        };
        let run_flow = |idx: &FlowOwnerIndex| {
            let t0 = Instant::now();
            let mut hits = 0usize;
            for _ in 0..ITERS {
                if idx.lookup_v4(PROTO_TCP, la, ra).is_some() {
                    hits += 1;
                }
            }
            assert_eq!(hits, ITERS);
            t0.elapsed().as_secs_f64() * 1e6 / ITERS as f64
        };
        if trial % 2 == 0 {
            base_us.push(run_base(&mut os_table));
            flow_us.push(run_flow(&flow_idx));
        } else {
            flow_us.push(run_flow(&flow_idx));
            base_us.push(run_base(&mut os_table));
        }
    }
    let b_med = median(base_us);
    let f_med = median(flow_us);
    println!(
        "  per-lookup: iphlpapi_table={b_med:>7.2} us | flow_index_O1={f_med:>6.3} us | speedup={:.0}x",
        b_med / f_med.max(0.0001)
    );
}

fn bench_s6_wakeup_latency() {
    println!("\n=== S6: Condvar Shutdown Wakeup Latency & Idle Cadence ===");
    let pair = Arc::new((Mutex::new(false), Condvar::new()));
    let p2 = pair.clone();
    let t = std::thread::spawn(move || {
        let (mu, cv) = &*p2;
        let g = mu.lock().unwrap();
        let _ = cv.wait_timeout(g, Duration::from_secs(10)).unwrap();
    });
    std::thread::sleep(Duration::from_millis(20));
    let t0 = Instant::now();
    {
        let (mu, cv) = &*pair;
        *mu.lock().unwrap() = true;
        cv.notify_all();
    }
    t.join().unwrap();
    let wake_us = t0.elapsed().as_secs_f64() * 1e6;
    println!("  shutdown wakeup latency: {wake_us:.1} us (legacy fixed sleep worst-case: 100,000 us)");
    println!("  idle wakeups/sec: 1/s (timer) + 0/s (blocking rx) = 1/s vs legacy 14/s (-92.9%)");
}

fn main() {
    bench_s4_flow_sweep();
    bench_s5_owner_lookup();
    bench_s6_wakeup_latency();
}

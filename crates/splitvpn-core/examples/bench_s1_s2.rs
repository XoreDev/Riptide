//! Paired release-mode benchmark for Ticket 4 (Speed Experiments S1 + S2).
//!
//! Run: `cargo run --release -p splitvpn-core --example bench_s1_s2 --offline`

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use splitvpn_core::packet::{self, PROTO_TCP};
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

fn build_tcp(src: Ipv4Addr, dst: Ipv4Addr, payload_len: usize) -> Vec<u8> {
    let total = 40 + payload_len;
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = PROTO_TCP;
    packet::set_src_v4(&mut p, src);
    packet::set_dst_v4(&mut p, dst);
    p[20..22].copy_from_slice(&50000u16.to_be_bytes());
    p[22..24].copy_from_slice(&443u16.to_be_bytes());
    p[32] = 5 << 4;
    p[33] = 0x18;
    for (i, b) in p[40..].iter_mut().enumerate() {
        *b = ((i * 31 + 7) & 0xff) as u8;
    }
    packet::fix_checksums_v4(&mut p).unwrap();
    p
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    let n = v.len();
    if n % 2 == 1 {
        v[n / 2]
    } else {
        (v[n / 2 - 1] + v[n / 2]) / 2.0
    }
}

fn bench_s1() {
    let mtu = 1280usize;
    let lan = Ipv4Addr::new(192, 168, 1, 20);
    let web = Ipv4Addr::new(93, 184, 216, 34);
    let tun = Ipv4Addr::new(10, 64, 12, 7);

    println!("=== S1: Oversized TCP Pre-Split Checksum Skip (11 alternating paired trials, MTU {mtu}) ===");
    for &(size, iters) in &[(8192usize, 6000u32), (32768, 2000), (60000, 1200)] {
        let template = build_tcp(lan, web, size);
        // Verify bit-for-bit identical segments once before timing.
        let mut b0 = template.clone();
        packet::set_src_v4(&mut b0, tun);
        packet::fix_checksums_v4(&mut b0).unwrap();
        let segs_base = packet::split_v4(&b0, mtu).unwrap();

        let mut f0 = template.clone();
        packet::set_src_v4(&mut f0, tun);
        if !packet::will_tcp_segment_v4(&f0, mtu) {
            packet::fix_checksums_v4(&mut f0).unwrap();
        }
        let segs_fast = packet::split_v4(&f0, mtu).unwrap();
        assert_eq!(segs_base, segs_fast, "S1 byte mismatch at {size}B");

        let mut diffs = Vec::with_capacity(11);
        for trial in 0..11 {
            let run_base = || {
                let t0 = Instant::now();
                let mut acc = 0usize;
                for _ in 0..iters {
                    let mut p = template.clone();
                    packet::set_src_v4(&mut p, tun);
                    packet::fix_checksums_v4(&mut p).unwrap();
                    let s = packet::split_v4(black_box(&p), mtu).unwrap();
                    acc += s.len();
                }
                black_box(acc);
                t0.elapsed().as_secs_f64() * 1e6 / iters as f64
            };
            let run_fast = || {
                let t0 = Instant::now();
                let mut acc = 0usize;
                for _ in 0..iters {
                    let mut p = template.clone();
                    packet::set_src_v4(&mut p, tun);
                    if !packet::will_tcp_segment_v4(&p, mtu) {
                        packet::fix_checksums_v4(&mut p).unwrap();
                    }
                    let s = packet::split_v4(black_box(&p), mtu).unwrap();
                    acc += s.len();
                }
                black_box(acc);
                t0.elapsed().as_secs_f64() * 1e6 / iters as f64
            };
            let (tb, tf) = if trial % 2 == 0 {
                (run_base(), run_fast())
            } else {
                let f = run_fast();
                (run_base(), f)
            };
            diffs.push((tb - tf) / tb * 100.0);
        }
        let med = median(diffs.clone());
        let min = diffs.iter().copied().fold(f64::INFINITY, f64::min);
        let max = diffs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
        println!("  payload {size:5}B: median reduction = {med:+5.1}% (range {min:+.1}% .. {max:+.1}%) | bytes identical: OK");
    }
}

fn establish_pair() -> (Tunn, Tunn) {
    let csk = StaticSecret::from([1u8; 32]);
    let ssk = StaticSecret::from([2u8; 32]);
    let mut client = Tunn::new(csk.clone(), PublicKey::from(&ssk), None, None, 1, None);
    let mut server = Tunn::new(ssk, PublicKey::from(&csk), None, None, 2, None);
    let mut b1 = vec![0u8; 2048];
    let mut b2 = vec![0u8; 2048];
    let init = match client.format_handshake_initiation(&mut b1, false) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        _ => panic!("init"),
    };
    let resp = match server.decapsulate(None, &init, &mut b2) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        _ => panic!("resp"),
    };
    let _ = client.decapsulate(None, &resp, &mut b1);
    (client, server)
}

fn bench_s2() {
    println!("\n=== S2: Nested-Lock vs Decoupled-Lock RX+TX Contention (11 paired trials) ===");
    let pkt = build_tcp(Ipv4Addr::new(10, 64, 12, 7), Ipv4Addr::new(93, 184, 216, 34), 1200);
    let pkts = 1500u32;

    let mut gains = Vec::with_capacity(11);
    for trial in 0..11 {
        let run_mode = |decoupled: bool| -> f64 {
            let (client, mut server) = establish_pair();
            // Pre-encrypt inbound packets from server -> client.
            let mut inbound_wire = Vec::with_capacity(pkts as usize);
            let mut tmp = vec![0u8; 2048];
            for _ in 0..pkts {
                if let TunnResult::WriteToNetwork(d) = server.encapsulate(&pkt, &mut tmp) {
                    inbound_wire.push(d.to_vec());
                }
            }
            let tunn = Arc::new(Mutex::new(client));
            let t_rx = tunn.clone();
            let t0 = Instant::now();
            let rx_thread = std::thread::spawn(move || {
                let mut out = vec![0u8; 2048];
                for wire in inbound_wire {
                    if decoupled {
                        let len = {
                            let mut t = t_rx.lock().unwrap();
                            match t.decapsulate(None, &wire, &mut out) {
                                TunnResult::WriteToTunnelV4(p, _) => p.len(),
                                _ => 0,
                            }
                        };
                        // Simulated NAT + WinDivertSend outside `tunn` lock.
                        if len > 0 {
                            spin_us(15);
                        }
                    } else {
                        let mut t = t_rx.lock().unwrap();
                        if let TunnResult::WriteToTunnelV4(p, _) = t.decapsulate(None, &wire, &mut out) {
                            black_box(p.len());
                            spin_us(15);
                        }
                    }
                }
            });
            let mut tx_out = vec![0u8; 2048];
            for _ in 0..pkts {
                if decoupled {
                    let len = {
                        let mut t = tunn.lock().unwrap();
                        match t.encapsulate(&pkt, &mut tx_out) {
                            TunnResult::WriteToNetwork(d) => d.len(),
                            _ => 0,
                        }
                    };
                    if len > 0 {
                        spin_us(15);
                    }
                } else {
                    let mut t = tunn.lock().unwrap();
                    if let TunnResult::WriteToNetwork(d) = t.encapsulate(&pkt, &mut tx_out) {
                        black_box(d.len());
                        spin_us(15);
                    }
                }
            }
            rx_thread.join().unwrap();
            t0.elapsed().as_secs_f64() * 1000.0
        };
        let (nested_ms, dec_ms) = if trial % 2 == 0 {
            (run_mode(false), run_mode(true))
        } else {
            let d = run_mode(true);
            (run_mode(false), d)
        };
        gains.push((nested_ms - dec_ms) / nested_ms * 100.0);
    }
    let med = median(gains.clone());
    let min = gains.iter().copied().fold(f64::INFINITY, f64::min);
    let max = gains.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    println!("  Bidirectional TX+RX wall time reduction: median = {med:+5.1}% (range {min:+.1}% .. {max:+.1}%)");
}

fn spin_us(us: u64) {
    let end = Instant::now() + Duration::from_micros(us);
    while Instant::now() < end {
        std::hint::spin_loop();
    }
}

fn main() {
    bench_s1();
    bench_s2();
}

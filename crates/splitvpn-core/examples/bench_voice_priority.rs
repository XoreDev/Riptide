//! Controlled interactive queue-delay benchmark for Ticket 9 ("Let the Call Borrow the Line").
//! Compares single FIFO queue vs 2-tier `OutboundScheduler` under a saturated
//! 20 Mbit/s uplink with 200 queued 1280-byte bulk frames and 20 ms Opus voice frames.
//! Run with: `cargo run -p splitvpn-core --example bench_voice_priority --release --offline`

use splitvpn_core::scheduler::{OutboundScheduler, TrafficClass};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

fn percentile(mut v: Vec<f64>, p: f64) -> f64 {
    v.sort_by(|a, b| a.total_cmp(b));
    let idx = ((v.len() - 1) as f64 * p).round() as usize;
    v[idx]
}

fn simulate_fifo(link_bytes_per_sec: f64) -> Vec<f64> {
    let base = Instant::now();
    let mut q: VecDeque<(bool, usize, u64)> = VecDeque::new();
    // Pre-fill uplink with 200 bulk packets (256 KB burst = ~102 ms of serialization at 20 Mbit/s).
    for _ in 0..200 {
        q.push_back((false, 1280, 0));
    }
    let mut now_us: u64 = 0;
    let mut next_voice_us: u64 = 1_000;
    let mut voice_delays_ms = Vec::new();
    let mut voices_sent = 0usize;

    while let Some((is_voice, bytes, enq_us)) = q.pop_front() {
        let ser_us = ((bytes as f64 / link_bytes_per_sec) * 1e6).round() as u64;
        now_us += ser_us;
        if is_voice {
            voice_delays_ms.push((now_us - enq_us) as f64 / 1000.0);
        }
        while voices_sent < 50 && next_voice_us <= now_us {
            q.push_back((true, 160, next_voice_us));
            // Keep uplink saturated with continuous bulk uploads.
            for _ in 0..10 {
                q.push_back((false, 1280, next_voice_us));
            }
            next_voice_us += 20_000;
            voices_sent += 1;
        }
    }
    let _ = base;
    voice_delays_ms
}

fn simulate_priority(link_bytes_per_sec: f64) -> Vec<f64> {
    let base = Instant::now();
    let mut sched: OutboundScheduler<u32> = OutboundScheduler::with_limits(512, 4096);
    for i in 0..200u32 {
        sched.enqueue(TrafficClass::Bulk, i, 1280, base);
    }
    let mut now_us: u64 = 0;
    let mut next_voice_us: u64 = 1_000;
    let mut voice_delays_ms = Vec::new();
    let mut voices_sent = 0usize;

    while let Some(item) = sched.dequeue(base + Duration::from_micros(now_us)) {
        let ser_us = ((item.bytes as f64 / link_bytes_per_sec) * 1e6).round() as u64;
        now_us += ser_us;
        if item.class == TrafficClass::VoiceInteractive {
            let total_us = item.sojourn.as_micros() as u64 + ser_us;
            voice_delays_ms.push(total_us as f64 / 1000.0);
        }
        while voices_sent < 50 && next_voice_us <= now_us {
            let enq = base + Duration::from_micros(next_voice_us);
            sched.enqueue(TrafficClass::VoiceInteractive, voices_sent as u32, 160, enq);
            for b in 0..10u32 {
                sched.enqueue(TrafficClass::Bulk, b, 1280, enq);
            }
            next_voice_us += 20_000;
            voices_sent += 1;
        }
    }
    voice_delays_ms
}

fn main() {
    let link_bps = 20_000_000.0 / 8.0; // 20 Mbit/s tunnel uplink
    let fifo = simulate_fifo(link_bps);
    let prio = simulate_priority(link_bps);
    println!("=== Ticket 9: Outbound Voice Queue-Delay Under 20 Mbit/s Upload Saturation (50 Opus frames) ===");
    println!(
        "  FIFO single queue:       p50 = {:>6.2} ms | p99 = {:>6.2} ms",
        percentile(fifo.clone(), 0.50),
        percentile(fifo, 0.99)
    );
    println!(
        "  2-tier Voice Priority:   p50 = {:>6.2} ms | p99 = {:>6.2} ms",
        percentile(prio.clone(), 0.50),
        percentile(prio, 0.99)
    );
}

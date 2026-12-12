//! Owned FGE-1 unselected fixture: streams TCP bytes to a local sink for a
//! fixed duration and reports delivered throughput (Mbit/s) and error count.
//!
//! Usage: fixture_direct <tcp_ip:port> <duration_ms>

use std::io::Write;
use std::net::{SocketAddr, TcpStream};
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: fixture_direct <tcp_addr> <duration_ms>");
        std::process::exit(2);
    }
    let addr: SocketAddr = args[0].parse().expect("valid tcp addr");
    let dur = Duration::from_millis(args[1].parse().expect("duration_ms"));

    let mut stream = match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
        Ok(s) => s,
        Err(e) => {
            println!("MBPS=0.00 ERRORS=1 ERR={e}");
            std::process::exit(1);
        }
    };
    let _ = stream.set_nodelay(true);
    let buf = vec![0x5Au8; 64 * 1024];
    let start = Instant::now();
    let mut bytes: u64 = 0;
    let mut errors: u64 = 0;
    while start.elapsed() < dur {
        match stream.write(&buf) {
            Ok(n) if n > 0 => bytes += n as u64,
            Ok(_) => {
                errors += 1;
                break;
            }
            Err(_) => {
                errors += 1;
                break;
            }
        }
    }
    let elapsed = start.elapsed().as_secs_f64().max(1e-6);
    let mbps = (bytes as f64 * 8.0) / (elapsed * 1e6);
    println!("MBPS={mbps:.2} BYTES={bytes} ERRORS={errors}");
}

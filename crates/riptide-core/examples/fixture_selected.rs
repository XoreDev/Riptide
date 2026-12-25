//! Owned FGE-1 fixture: immediately attempts a TCP connect + UDP send at t=0
//! of process startup to test whether an idle guard leaks the first packet.
//!
//! Usage: fixture_selected <tcp_ip:port> <udp_ip:port>

use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() != 2 {
        eprintln!("usage: fixture_selected <tcp_addr> <udp_addr>");
        std::process::exit(2);
    }
    let tcp_addr: SocketAddr = args[0].parse().expect("valid tcp addr");
    let udp_addr: SocketAddr = args[1].parse().expect("valid udp addr");

    let t0 = Instant::now();
    let tcp_res = TcpStream::connect_timeout(&tcp_addr, Duration::from_millis(300));
    let tcp_us = t0.elapsed().as_micros();

    let t1 = Instant::now();
    let udp_res = UdpSocket::bind("0.0.0.0:0").and_then(|s| s.send_to(b"fge1-probe", udp_addr));
    let udp_us = t1.elapsed().as_micros();

    let tcp_str = match &tcp_res {
        Ok(_) => "CONNECTED".to_string(),
        Err(e) => format!("ERR({:?})", e.raw_os_error()),
    };
    let udp_str = match &udp_res {
        Ok(n) => format!("SENT({n})"),
        Err(e) => format!("ERR({:?})", e.raw_os_error()),
    };
    println!("TCP={tcp_str} ({tcp_us}us) UDP={udp_str} ({udp_us}us)");
}

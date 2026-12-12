//! Talk to the WireGuard peer directly (no WinDivert, no admin) and check that
//! data comes back: a DNS query and a TCP SYN sent from the tunnel address.
//!
//! cargo run --example probe -- <file.conf>

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use splitvpn_core::config::WgConfig;
use splitvpn_core::packet::{self, PROTO_TCP, PROTO_UDP};
use std::net::{Ipv4Addr, UdpSocket};
use std::time::{Duration, Instant};

fn ipv4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, l4: &[u8]) -> Vec<u8> {
    let mut p = vec![0u8; 20];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&((20 + l4.len()) as u16).to_be_bytes());
    p[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
    p[6] = 0x40;
    p[8] = 64;
    p[9] = proto;
    packet::set_src_v4(&mut p, src);
    packet::set_dst_v4(&mut p, dst);
    p.extend_from_slice(l4);
    packet::fix_checksums_v4(&mut p).unwrap();
    p
}

fn dns_query(src: Ipv4Addr, dst: Ipv4Addr, name: &str) -> Vec<u8> {
    let mut q = vec![0xab, 0xcd, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    let mut u = vec![0u8; 8];
    u[0..2].copy_from_slice(&40053u16.to_be_bytes());
    u[2..4].copy_from_slice(&53u16.to_be_bytes());
    u[4..6].copy_from_slice(&((8 + q.len()) as u16).to_be_bytes());
    u.extend_from_slice(&q);
    ipv4(PROTO_UDP, src, dst, &u)
}

fn tcp_syn(src: Ipv4Addr, dst: Ipv4Addr, port: u16) -> Vec<u8> {
    let mut t = vec![0u8; 24];
    t[0..2].copy_from_slice(&40443u16.to_be_bytes());
    t[2..4].copy_from_slice(&port.to_be_bytes());
    t[4..8].copy_from_slice(&0x01020304u32.to_be_bytes());
    t[12] = 6 << 4;
    t[13] = 0x02;
    t[14..16].copy_from_slice(&64240u16.to_be_bytes());
    t[20..24].copy_from_slice(&[2, 4, 0x04, 0xd8]); // MSS 1240
    ipv4(PROTO_TCP, src, dst, &t)
}

fn describe(p: &[u8]) -> String {
    match packet::parse_v4(p) {
        Some(h) => {
            let (sp, dp) = h.ports.unwrap_or((0, 0));
            let what = match (h.proto, h.tcp_flags) {
                (PROTO_TCP, f) if f & 0x12 == 0x12 => "TCP SYN-ACK".to_string(),
                (PROTO_TCP, f) if f & 0x04 != 0 => "TCP RST".to_string(),
                (PROTO_TCP, f) => format!("TCP flags {f:#04x}"),
                (PROTO_UDP, _) if sp == 53 => {
                    let dns = &p[h.ihl + 8..h.total_len];
                    let answers = u16::from_be_bytes([dns[6], dns[7]]);
                    format!("DNS reply, rcode {}, {answers} answer(s)", dns[3] & 0x0f)
                }
                (proto, _) => format!("proto {proto}"),
            };
            format!("{what}  {}:{sp} -> {}:{dp}  len {}", h.src, h.dst, h.total_len)
        }
        None => format!("non-IPv4 packet, len {}", p.len()),
    }
}

fn main() -> anyhow::Result<()> {
    let path = std::env::args().nth(1).expect("usage: probe <file.conf>");
    let mut cfg = WgConfig::parse(&std::fs::read_to_string(path)?)?;
    if let Some(ep) = std::env::args().nth(2) {
        cfg.endpoint = ep; // try another endpoint
    }
    let ep = cfg.resolve_endpoint()?;
    let me = cfg.tunnel_ipv4().unwrap();
    println!("endpoint {} -> {ep}, tunnel address {me}, MTU {}", cfg.endpoint, cfg.mtu);

    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_read_timeout(Some(Duration::from_millis(200)))?;
    let mut tunn = Tunn::new(
        StaticSecret::from(cfg.private_key),
        PublicKey::from(cfg.peer_public_key),
        cfg.preshared_key,
        None,
        7,
        None,
    );

    let probes = vec![
        ("DNS A cloudflare.com via 1.1.1.1", dns_query(me, Ipv4Addr::new(1, 1, 1, 1), "cloudflare.com")),
        ("DNS A example.com via 8.8.8.8", dns_query(me, Ipv4Addr::new(8, 8, 8, 8), "example.com")),
        ("TCP SYN 1.1.1.1:443", tcp_syn(me, Ipv4Addr::new(1, 1, 1, 1), 443)),
        ("TCP SYN 104.16.132.229:80", tcp_syn(me, Ipv4Addr::new(104, 16, 132, 229), 80)),
    ];
    let mut out = vec![0u8; 2048];
    let mut buf = vec![0u8; 65536];

    for (name, pkt) in &probes {
        if let TunnResult::WriteToNetwork(d) = tunn.encapsulate(pkt, &mut out) {
            sock.send_to(d, ep)?;
        }
        println!("sent: {name}");
    }

    let start = Instant::now();
    let mut handshake_done = false;
    let mut replies = 0;
    while start.elapsed() < Duration::from_secs(6) {
        let (n, from) = match sock.recv_from(&mut buf) {
            Ok(v) => v,
            Err(_) => {
                if let TunnResult::WriteToNetwork(d) = tunn.update_timers(&mut out) {
                    sock.send_to(d, ep)?;
                }
                continue;
            }
        };
        let mut first = true;
        loop {
            let r = if first {
                tunn.decapsulate(Some(from.ip()), &buf[..n], &mut out)
            } else {
                tunn.decapsulate(None, &[], &mut out)
            };
            first = false;
            match r {
                TunnResult::WriteToNetwork(d) => {
                    if !handshake_done {
                        println!("handshake OK after {} ms (queued probes now sent)", start.elapsed().as_millis());
                        handshake_done = true;
                    }
                    sock.send_to(d, ep)?;
                    continue;
                }
                TunnResult::WriteToTunnelV4(p, _) => {
                    replies += 1;
                    println!("recv: {}", describe(p));
                }
                TunnResult::WriteToTunnelV6(p, _) => println!("recv: IPv6 packet len {}", p.len()),
                TunnResult::Err(e) => println!("error: {e:?}"),
                TunnResult::Done => {}
            }
            break;
        }
    }
    let (_, tx, rx, _, _) = tunn.stats();
    println!("done: {replies} replies, tunnel tx {tx} B rx {rx} B, handshake {}", if handshake_done { "ok" } else { "FAILED" });
    Ok(())
}

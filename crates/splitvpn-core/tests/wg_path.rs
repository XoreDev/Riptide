//! End-to-end data path without the OS: router rewrite -> boringtun client ->
//! boringtun "server" -> reply -> client -> router restore.

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use splitvpn_core::packet;
use splitvpn_core::router::{Action, Owners, Router, RouterConfig};
use std::net::Ipv4Addr;
use std::time::Instant;

const LAN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
const WEB: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const TUN: Ipv4Addr = Ipv4Addr::new(10, 64, 12, 7);

struct All;
impl Owners for All {
    fn selected_v4(&mut self, _: u8, _: (Ipv4Addr, u16), _: (Ipv4Addr, u16)) -> Option<bool> {
        Some(true)
    }
    fn selected_v6(&mut self, _: u8, _: u16) -> Option<bool> {
        Some(true)
    }
}

/// Deliver every datagram `from` emits to `to` until both go quiet; returns
/// IPv4 packets that came out of `to`'s tunnel side.
fn pump(from_out: Vec<Vec<u8>>, to: &mut Tunn, back: &mut Tunn) -> Vec<Vec<u8>> {
    let mut queue: Vec<(bool, Vec<u8>)> = from_out.into_iter().map(|d| (true, d)).collect();
    let mut delivered = Vec::new();
    let mut buf = vec![0u8; 65536];
    while let Some((to_side, d)) = queue.pop() {
        let t: &mut Tunn = if to_side { to } else { back };
        let mut first = true;
        loop {
            let r = if first { t.decapsulate(None, &d, &mut buf) } else { t.decapsulate(None, &[], &mut buf) };
            first = false;
            match r {
                TunnResult::WriteToNetwork(p) => {
                    queue.push((!to_side, p.to_vec()));
                    continue;
                }
                TunnResult::WriteToTunnelV4(p, _) if to_side => delivered.push(p.to_vec()),
                TunnResult::Err(e) => panic!("wireguard error {e:?}"),
                _ => {}
            }
            break;
        }
    }
    delivered
}

#[test]
fn packet_survives_full_tunnel_round_trip() {
    let client_sk = StaticSecret::from([1u8; 32]);
    let server_sk = StaticSecret::from([2u8; 32]);
    let mut client = Tunn::new(client_sk.clone(), PublicKey::from(&server_sk), None, None, 1, None);
    let mut server = Tunn::new(server_sk, PublicKey::from(&client_sk), None, None, 2, None);

    let mut router = Router::new(RouterConfig { tunnel_ip: TUN, dns: None, mtu: 1420, allows: Box::new(|_| true) });
    let now = Instant::now();

    // App sends a SYN; router rewrites it for the tunnel.
    let mut syn = packet_tcp(LAN, 50123, WEB, 443);
    assert_eq!(router.outbound(&mut syn, 3, 0, &mut All, now), Action::Tunnel);

    // First encapsulate triggers the handshake; the packet is queued.
    let mut out = vec![0u8; 2048];
    let first = match client.encapsulate(&syn, &mut out) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        other => panic!("expected handshake, got {:?}", std::mem::discriminant(&other)),
    };
    let at_server = pump(vec![first], &mut server, &mut client);
    assert_eq!(at_server.len(), 1, "queued SYN delivered after handshake");
    let h = packet::parse_v4(&at_server[0]).unwrap();
    assert_eq!((h.src, h.dst, h.ports), (TUN, WEB, Some((50123, 443))));

    // Server replies (SYN-ACK addressed to the tunnel IP).
    let reply = packet_tcp(WEB, 443, TUN, 50123);
    let mut out2 = vec![0u8; 2048];
    let d = match server.encapsulate(&reply, &mut out2) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        _ => panic!("server has a session; expected data"),
    };
    let mut at_client = pump(vec![d], &mut client, &mut server);
    assert_eq!(at_client.len(), 1);
    let iface = router.inbound(&mut at_client[0], now);
    assert_eq!(iface, Some((3, 0)));
    let h = packet::parse_v4(&at_client[0]).unwrap();
    assert_eq!((h.src, h.dst), (WEB, LAN), "app sees a normal reply to its LAN address");
}

/// IPv4 TCP SYN with an MSS option and valid checksums.
fn packet_tcp(src: Ipv4Addr, sp: u16, dst: Ipv4Addr, dp: u16) -> Vec<u8> {
    let mut p = vec![0u8; 48];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&48u16.to_be_bytes());
    p[8] = 64;
    p[9] = packet::PROTO_TCP;
    packet::set_src_v4(&mut p, src);
    packet::set_dst_v4(&mut p, dst);
    p[20..22].copy_from_slice(&sp.to_be_bytes());
    p[22..24].copy_from_slice(&dp.to_be_bytes());
    p[32] = 7 << 4;
    p[33] = 0x02;
    p[40..44].copy_from_slice(&[2, 4, 0x05, 0xb4]);
    packet::fix_checksums_v4(&mut p).unwrap();
    p
}

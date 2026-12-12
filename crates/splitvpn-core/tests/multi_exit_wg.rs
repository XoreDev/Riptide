//! End-to-end two-peer WireGuard multiplexing integration test (Ticket 8):
//! App A routes concurrently through Peer 0 (Amsterdam) while App B routes
//! concurrently through Peer 1 (Tokyo) and App C stays zero-touch Direct.

use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use splitvpn_core::multi_exit::{ExitId, ExitOwners, MultiExitAction, MultiExitRouter};
use splitvpn_core::packet;
use splitvpn_core::router::RouterConfig;
use std::net::Ipv4Addr;
use std::time::Instant;

const LAN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
const WEB_A: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const WEB_B: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const TUN_0: Ipv4Addr = Ipv4Addr::new(10, 64, 1, 2);
const TUN_1: Ipv4Addr = Ipv4Addr::new(10, 65, 2, 9);

struct SplitOwners;
impl ExitOwners for SplitOwners {
    fn exit_for_v4(&mut self, _: u8, local: (Ipv4Addr, u16), _: (Ipv4Addr, u16)) -> Option<Option<ExitId>> {
        match local.1 {
            51001 => Some(Some(ExitId(0))),
            52002 => Some(Some(ExitId(1))),
            _ => Some(None),
        }
    }
    fn exit_for_v6(&mut self, _: u8, _: u16) -> Option<Option<ExitId>> {
        Some(None)
    }
}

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

fn make_tcp_syn(src: Ipv4Addr, sp: u16, dst: Ipv4Addr, dp: u16) -> Vec<u8> {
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

#[test]
fn two_peers_run_concurrently_for_two_apps_while_game_stays_direct() {
    let c0_sk = StaticSecret::from([11u8; 32]);
    let s0_sk = StaticSecret::from([12u8; 32]);
    let mut c0 = Tunn::new(c0_sk.clone(), PublicKey::from(&s0_sk), None, None, 10, None);
    let mut s0 = Tunn::new(s0_sk, PublicKey::from(&c0_sk), None, None, 11, None);

    let c1_sk = StaticSecret::from([21u8; 32]);
    let s1_sk = StaticSecret::from([22u8; 32]);
    let mut c1 = Tunn::new(c1_sk.clone(), PublicKey::from(&s1_sk), None, None, 20, None);
    let mut s1 = Tunn::new(s1_sk, PublicKey::from(&c1_sk), None, None, 21, None);

    let mut mux = MultiExitRouter::new(vec![
        ("Amsterdam (NL)".into(), RouterConfig { tunnel_ip: TUN_0, dns: None, mtu: 1420, allows: Box::new(|_| true) }),
        ("Tokyo (JP)".into(), RouterConfig { tunnel_ip: TUN_1, dns: None, mtu: 1420, allows: Box::new(|_| true) }),
    ]);

    let now = Instant::now();
    let mut owners = SplitOwners;

    let mut pkt_a = make_tcp_syn(LAN, 51001, WEB_A, 443);
    let mut pkt_b = make_tcp_syn(LAN, 52002, WEB_B, 443);
    let mut pkt_game = make_tcp_syn(LAN, 53003, WEB_B, 7777);

    assert_eq!(mux.outbound(&mut pkt_a, 3, 0, &mut owners, now), MultiExitAction::Tunnel(ExitId(0)));
    assert_eq!(mux.outbound(&mut pkt_b, 4, 0, &mut owners, now), MultiExitAction::Tunnel(ExitId(1)));
    assert_eq!(mux.outbound(&mut pkt_game, 5, 0, &mut owners, now), MultiExitAction::Pass);

    let mut out0 = vec![0u8; 2048];
    let wire_a = match c0.encapsulate(&pkt_a, &mut out0) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        _ => panic!("expected peer 0 handshake"),
    };
    let mut out1 = vec![0u8; 2048];
    let wire_b = match c1.encapsulate(&pkt_b, &mut out1) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        _ => panic!("expected peer 1 handshake"),
    };

    let at_s0 = pump(vec![wire_a], &mut s0, &mut c0);
    let at_s1 = pump(vec![wire_b], &mut s1, &mut c1);
    assert_eq!(at_s0.len(), 1);
    assert_eq!(at_s1.len(), 1);
    assert_eq!(packet::parse_v4(&at_s0[0]).unwrap().src, TUN_0);
    assert_eq!(packet::parse_v4(&at_s1[0]).unwrap().src, TUN_1);

    // Concurrent replies from both peers return and reverse-NAT independently.
    let rep_a = make_tcp_syn(WEB_A, 443, TUN_0, 51001);
    let rep_b = make_tcp_syn(WEB_B, 443, TUN_1, 52002);
    let d0 = match s0.encapsulate(&rep_a, &mut out0) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        _ => panic!("expected peer 0 data"),
    };
    let d1 = match s1.encapsulate(&rep_b, &mut out1) {
        TunnResult::WriteToNetwork(d) => d.to_vec(),
        _ => panic!("expected peer 1 data"),
    };

    let mut back_a = pump(vec![d0], &mut c0, &mut s0);
    let mut back_b = pump(vec![d1], &mut c1, &mut s1);
    assert_eq!(mux.inbound(ExitId(0), &mut back_a[0], now), Some((3, 0)));
    assert_eq!(mux.inbound(ExitId(1), &mut back_b[0], now), Some((4, 0)));
    assert_eq!(packet::parse_v4(&back_a[0]).unwrap().dst, LAN);
    assert_eq!(packet::parse_v4(&back_b[0]).unwrap().dst, LAN);
}

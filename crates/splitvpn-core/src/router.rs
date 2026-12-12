//! The routing decision and NAT rewrite, free of any OS calls so it can be
//! unit-tested. The engine supplies "is this socket owned by a selected app".

use crate::flows::{FlowKey, FlowTable, ReverseKey, Route};
use crate::packet::{self, Parsed, PROTO_TCP, PROTO_UDP};
use crate::receipts::{DecisionReason, Disposition, ReceiptRing};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

#[derive(Debug, PartialEq, Eq)]
pub enum Action {
    /// Reinject unchanged.
    Pass,
    /// Swallow (IPv6 from a selected app).
    Drop,
    /// Packet was rewritten in place; encrypt and send it.
    Tunnel,
}

pub struct RouterConfig {
    pub tunnel_ip: Ipv4Addr,
    /// Redirect port-53 traffic here through the tunnel (None = DNS direct).
    pub dns: Option<Ipv4Addr>,
    pub mtu: u16,
    /// Destination filter from AllowedIPs.
    pub allows: Box<dyn Fn(Ipv4Addr) -> bool + Send>,
}

/// Answers "is the socket behind this packet owned by a selected app?".
/// `None` = owner unknown (treated as not selected).
pub trait Owners {
    fn selected_v4(&mut self, proto: u8, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16)) -> Option<bool>;
    fn selected_v6(&mut self, proto: u8, local_port: u16) -> Option<bool>;
    /// Optional human/executable name of the last resolved socket owner for Traffic Log receipts.
    fn last_app_name(&self) -> Option<&str> {
        None
    }
    /// Optional priority-voice flag for the last resolved socket owner.
    fn last_is_voice(&self) -> bool {
        false
    }
}

pub struct Router {
    pub cfg: RouterConfig,
    pub flows: FlowTable,
    pub receipts: ReceiptRing,
    v6_cache: HashMap<(u8, u16), (bool, Instant)>,
}

const V6_TTL: Duration = Duration::from_secs(30);

impl Router {
    pub fn new(cfg: RouterConfig) -> Self {
        Router {
            cfg,
            flows: FlowTable::new(),
            receipts: ReceiptRing::default(),
            v6_cache: HashMap::new(),
        }
    }

    fn mss(&self) -> u16 {
        self.cfg.mtu - 40
    }

    /// Decide what to do with an outbound packet captured on interface
    /// (`if_idx`, `sub_if_idx`). On `Action::Tunnel` the packet has already
    /// been rewritten to come from the tunnel address.
    pub fn outbound(
        &mut self,
        pkt: &mut [u8],
        if_idx: u32,
        sub_if_idx: u32,
        owners: &mut dyn Owners,
        now: Instant,
    ) -> Action {
        let h = match packet::parse(pkt) {
            Some(Parsed::V4(h)) => h,
            Some(Parsed::V6(h)) => return self.outbound_v6(h, owners, now),
            None => return Action::Pass,
        };
        let Some((sp, dp)) = h.ports else { return Action::Pass };
        if h.proto != PROTO_TCP && h.proto != PROTO_UDP {
            return Action::Pass;
        }
        let key = FlowKey { proto: h.proto, local_ip: h.src, local_port: sp, remote_ip: h.dst, remote_port: dp };

        let route = match self.flows.touch(&key, h.is_fin_or_rst(), now) {
            Some(r) => r,
            None => {
                let proto_label = if h.proto == PROTO_TCP { "TCP" } else { "UDP" };
                // A TCP packet without SYN for an unknown flow belongs to a
                // connection opened before we started: leave it alone.
                if h.proto == PROTO_TCP && !h.is_syn() {
                    self.flows.insert_direct(key, now);
                    self.receipts.record(
                        now,
                        "Existing session",
                        proto_label,
                        Disposition::Direct,
                        DecisionReason::PreExistingTcpDirect,
                    );
                    return Action::Pass;
                }
                let dns_redirect = self.cfg.dns.filter(|_| dp == 53);
                if let Some(dns) = dns_redirect {
                    self.flows.insert_tunnel(key, dns, if_idx, sub_if_idx, now);
                    self.receipts.record(
                        now,
                        "System DNS",
                        proto_label,
                        Disposition::Tunnel,
                        DecisionReason::DnsRedirectedToTunnel,
                    );
                    Route::Tunnel
                } else {
                    match owners.selected_v4(h.proto, (h.src, sp), (h.dst, dp)) {
                        Some(true) if (self.cfg.allows)(h.dst) => {
                            let label = owners.last_app_name().unwrap_or("Protected app").to_string();
                            self.flows.insert_tunnel(key, h.dst, if_idx, sub_if_idx, now);
                            self.receipts.record(
                                now,
                                label,
                                proto_label,
                                Disposition::Tunnel,
                                DecisionReason::MatchedRuleTunnel,
                            );
                            Route::Tunnel
                        }
                        Some(true) => {
                            let label = owners.last_app_name().unwrap_or("Protected app").to_string();
                            self.flows.insert_direct(key, now);
                            self.receipts.record(
                                now,
                                label,
                                proto_label,
                                Disposition::Direct,
                                DecisionReason::MatchedRuleOutsideAllowedIps,
                            );
                            Route::Direct
                        }
                        Some(false) => {
                            let label = owners.last_app_name().unwrap_or("Unselected app").to_string();
                            self.flows.insert_direct(key, now);
                            self.receipts.record(
                                now,
                                label,
                                proto_label,
                                Disposition::Direct,
                                DecisionReason::UnselectedAppDirect,
                            );
                            Route::Direct
                        }
                        None => {
                            self.flows.insert_direct(key, now);
                            self.receipts.record(
                                now,
                                "Unknown",
                                proto_label,
                                Disposition::Direct,
                                DecisionReason::UnknownOwnerDirect,
                            );
                            Route::Direct
                        }
                    }
                }
            }
        };
        if route == Route::Direct {
            return Action::Pass;
        }
        packet::set_src_v4(pkt, self.cfg.tunnel_ip);
        if let Some(dns) = self.cfg.dns.filter(|_| dp == 53) {
            packet::set_dst_v4(pkt, dns);
        }
        packet::clamp_mss_v4(pkt, self.mss());
        // S1: skip redundant pre-segmentation checksum ONLY for oversized
        // unfragmented TCP (split_v4 recomputes per-segment checksums). Keep
        // pre-checksum for all fitting packets and all fragmented UDP packets.
        if !packet::will_tcp_segment_v4(pkt, self.cfg.mtu as usize) {
            packet::fix_checksums_v4(pkt);
        }
        Action::Tunnel
    }

    fn outbound_v6(&mut self, h: packet::V6, owners: &mut dyn Owners, now: Instant) -> Action {
        let Some((sp, _)) = h.ports else { return Action::Pass };
        let k = (h.next_header, sp);
        let selected = match self.v6_cache.get(&k) {
            Some(&(sel, t)) if now.saturating_duration_since(t) < V6_TTL => sel,
            _ => {
                let sel = owners.selected_v6(h.next_header, sp).unwrap_or(false);
                self.v6_cache.insert(k, (sel, now));
                if sel {
                    self.receipts.record(
                        now,
                        "Protected app",
                        "IPv6",
                        Disposition::Blocked,
                        DecisionReason::MatchedRuleIpv6Blocked,
                    );
                }
                sel
            }
        };
        if selected { Action::Drop } else { Action::Pass }
    }

    /// Rewrite a packet that came out of the tunnel back to what the app
    /// expects. Returns the interface to inject it on, or None to drop it.
    pub fn inbound(&mut self, pkt: &mut [u8], now: Instant) -> Option<(u32, u32)> {
        let h = packet::parse_v4(pkt)?;
        if h.dst != self.cfg.tunnel_ip {
            return None;
        }
        let (sp, dp) = h.ports?;
        let rk = ReverseKey { proto: h.proto, remote_ip: h.src, remote_port: sp, local_port: dp };
        let e = self.flows.reverse(&rk, h.is_fin_or_rst(), now)?;
        let new_src = (e.orig_remote_ip != h.src).then_some(e.orig_remote_ip);
        if h.is_syn() && packet::clamp_mss_v4(pkt, self.mss()) {
            packet::set_dst_v4(pkt, e.local_ip);
            if let Some(ns) = new_src {
                packet::set_src_v4(pkt, ns);
            }
            packet::fix_checksums_v4(pkt)?;
        } else {
            // Fast path: O(1) RFC 1624 incremental checksum update (zero payload scan).
            packet::rewrite_ips_incremental_v4(pkt, new_src, Some(e.local_ip))?;
        }
        Some((e.if_idx, e.sub_if_idx))
    }

    pub fn sweep(&mut self, now: Instant) {
        self.flows.sweep(now);
        self.v6_cache.retain(|_, (_, t)| now.saturating_duration_since(*t) < V6_TTL);
    }

    /// Bounded incremental sweep (S4) for timer ticks without O(N) lock hitches.
    pub fn sweep_incremental(&mut self, now: Instant, budget: usize) -> usize {
        let removed = self.flows.sweep_budget(now, budget);
        if !self.v6_cache.is_empty() {
            self.v6_cache.retain(|_, (_, t)| now.saturating_duration_since(*t) < V6_TTL);
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::test_packets::{tcp, udp};

    const LAN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
    const WEB: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const TUN: Ipv4Addr = Ipv4Addr::new(10, 64, 12, 7);
    const VPN_DNS: Ipv4Addr = Ipv4Addr::new(10, 64, 0, 1);
    const HOME_DNS: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    /// Selected sockets are those with a local port in `ports`.
    struct Fake {
        ports: Vec<u16>,
        calls: usize,
    }
    impl Owners for Fake {
        fn selected_v4(&mut self, _: u8, local: (Ipv4Addr, u16), _: (Ipv4Addr, u16)) -> Option<bool> {
            self.calls += 1;
            Some(self.ports.contains(&local.1))
        }
        fn selected_v6(&mut self, _: u8, port: u16) -> Option<bool> {
            self.calls += 1;
            Some(self.ports.contains(&port))
        }
    }

    fn router(dns: bool) -> Router {
        Router::new(RouterConfig {
            tunnel_ip: TUN,
            dns: dns.then_some(VPN_DNS),
            mtu: 1420,
            allows: Box::new(|_| true),
        })
    }

    #[test]
    fn selected_app_goes_through_tunnel_and_back() {
        let mut r = router(false);
        let mut o = Fake { ports: vec![50000], calls: 0 };
        let now = Instant::now();

        let mut syn = tcp(LAN, 50000, WEB, 443, true, b"");
        assert_eq!(r.outbound(&mut syn, 7, 1, &mut o, now), Action::Tunnel);
        let h = packet::parse_v4(&syn).unwrap();
        assert_eq!(h.src, TUN);
        assert_eq!(&syn[42..44], &1380u16.to_be_bytes(), "MSS clamped to MTU-40");
        assert!(packet::verify_checksums_v4(&syn));

        // Reply from the server inside the tunnel.
        let mut reply = tcp(WEB, 443, TUN, 50000, true, b"");
        assert_eq!(r.inbound(&mut reply, now), Some((7, 1)));
        assert_eq!(packet::parse_v4(&reply).unwrap().dst, LAN);
        assert!(packet::verify_checksums_v4(&reply));

        // Later packets reuse the cached decision.
        let mut data = tcp(LAN, 50000, WEB, 443, false, b"hi");
        assert_eq!(r.outbound(&mut data, 7, 1, &mut o, now), Action::Tunnel);
        assert_eq!(o.calls, 1);
    }

    #[test]
    fn other_apps_pass_untouched() {
        let mut r = router(false);
        let mut o = Fake { ports: vec![], calls: 0 };
        let mut p = tcp(LAN, 40000, WEB, 443, true, b"");
        let before = p.clone();
        assert_eq!(r.outbound(&mut p, 7, 1, &mut o, Instant::now()), Action::Pass);
        assert_eq!(p, before);
    }

    #[test]
    fn existing_connections_stay_direct_without_lookup() {
        let mut r = router(false);
        let mut o = Fake { ports: vec![50000], calls: 0 };
        let mut p = tcp(LAN, 50000, WEB, 443, false, b"mid-stream");
        assert_eq!(r.outbound(&mut p, 7, 1, &mut o, Instant::now()), Action::Pass);
        assert_eq!(o.calls, 0);
    }

    #[test]
    fn dns_is_redirected_to_vpn_resolver_and_restored() {
        let mut r = router(true);
        let mut o = Fake { ports: vec![], calls: 0 };
        let now = Instant::now();
        let mut q = udp(LAN, 61000, HOME_DNS, 53, b"query");
        assert_eq!(r.outbound(&mut q, 7, 1, &mut o, now), Action::Tunnel);
        let h = packet::parse_v4(&q).unwrap();
        assert_eq!((h.src, h.dst), (TUN, VPN_DNS));

        let mut ans = udp(VPN_DNS, 53, TUN, 61000, b"answer");
        assert!(r.inbound(&mut ans, now).is_some());
        let h = packet::parse_v4(&ans).unwrap();
        assert_eq!((h.src, h.dst), (HOME_DNS, LAN), "app sees the resolver it asked");
        assert!(packet::verify_checksums_v4(&ans));
    }

    #[test]
    fn dns_direct_when_disabled() {
        let mut r = router(false);
        let mut o = Fake { ports: vec![], calls: 0 };
        let mut q = udp(LAN, 61000, HOME_DNS, 53, b"query");
        assert_eq!(r.outbound(&mut q, 7, 1, &mut o, Instant::now()), Action::Pass);
    }

    #[test]
    fn allowed_ips_limit_what_enters_the_tunnel() {
        let mut r = router(false);
        r.cfg.allows = Box::new(|ip| ip.octets()[0] == 10);
        let mut o = Fake { ports: vec![50000], calls: 0 };
        let mut p = tcp(LAN, 50000, WEB, 443, true, b"");
        assert_eq!(r.outbound(&mut p, 7, 1, &mut o, Instant::now()), Action::Pass);
    }

    #[test]
    fn unknown_inbound_is_dropped() {
        let mut r = router(false);
        let mut stray = tcp(WEB, 443, TUN, 55555, false, b"x");
        assert_eq!(r.inbound(&mut stray, Instant::now()), None);
        let mut wrong_dst = tcp(WEB, 443, LAN, 55555, false, b"x");
        assert_eq!(r.inbound(&mut wrong_dst, Instant::now()), None);
    }

    #[test]
    fn ipv6_from_selected_app_is_dropped() {
        let mut r = router(false);
        let mut o = Fake { ports: vec![50000], calls: 0 };
        let mut v6 = vec![0u8; 60];
        v6[0] = 0x60;
        v6[6] = PROTO_TCP;
        v6[40..42].copy_from_slice(&50000u16.to_be_bytes());
        assert_eq!(r.outbound(&mut v6, 7, 1, &mut o, Instant::now()), Action::Drop);
        v6[40..42].copy_from_slice(&40000u16.to_be_bytes());
        assert_eq!(r.outbound(&mut v6, 7, 1, &mut o, Instant::now()), Action::Pass);
    }

    #[test]
    fn ipv6_with_extension_headers_from_selected_app_is_dropped() {
        let mut r = router(false);
        let mut o = Fake { ports: vec![50000], calls: 0 };
        // IPv6 + Destination Options (60, 8 bytes) + TCP
        let mut v6 = vec![0u8; 40 + 8 + 20];
        v6[0] = 0x60;
        v6[6] = 60; // Destination Options
        v6[40] = PROTO_TCP;
        v6[41] = 0; // 8 bytes
        v6[48..50].copy_from_slice(&50000u16.to_be_bytes());
        let now = Instant::now();
        assert_eq!(r.outbound(&mut v6, 7, 1, &mut o, now), Action::Drop);
        let snap = r.receipts.snapshot(now);
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].reason, DecisionReason::MatchedRuleIpv6Blocked);
    }

    #[test]
    fn router_records_content_free_receipts_only_on_new_flows() {
        let mut r = router(false);
        r.cfg.allows = Box::new(|ip| ip.octets()[0] == 93);
        let mut o = Fake { ports: vec![50000], calls: 0 };
        let now = Instant::now();

        let mut syn = tcp(LAN, 50000, WEB, 443, true, b"");
        assert_eq!(r.outbound(&mut syn, 7, 1, &mut o, now), Action::Tunnel);
        let mut data = tcp(LAN, 50000, WEB, 443, false, b"more");
        assert_eq!(r.outbound(&mut data, 7, 1, &mut o, now), Action::Tunnel);
        // Only 1 receipt recorded for the flow, not 2!
        assert_eq!(r.receipts.len(), 1);

        // Selected app outside AllowedIPs records explicit receipt.
        let mut lan_syn = tcp(LAN, 50000, Ipv4Addr::new(192, 168, 1, 50), 9100, true, b"");
        assert_eq!(r.outbound(&mut lan_syn, 7, 1, &mut o, now), Action::Pass);
        let snap = r.receipts.snapshot(now);
        assert_eq!(snap[0].reason, DecisionReason::MatchedRuleOutsideAllowedIps);
        assert_eq!(snap[1].reason, DecisionReason::MatchedRuleTunnel);
    }
}

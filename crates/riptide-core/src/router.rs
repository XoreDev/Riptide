//! The routing decision and NAT rewrite, free of any OS calls so it can be
//! unit-tested. The engine supplies "is this socket owned by a selected app".

use crate::dns_filter;
use crate::flows::{FlowKey, FlowTable, ReverseKey, Route};
use crate::packet::{self, Parsed, PROTO_TCP, PROTO_UDP};
use crate::receipts::{DecisionReason, Disposition, ReceiptRing};
use crate::rules::DnsFilterMode;
use crate::sni::DomainBypassCache;
use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct ReverseKeyV6 {
    proto: u8,
    remote_ip: Ipv6Addr,
    remote_port: u16,
    local_port: u16,
}

#[derive(Clone, Copy, Debug)]
struct NatEntryV6 {
    local_ip: Ipv6Addr,
    if_idx: u32,
    sub_if_idx: u32,
    last_seen: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// Native Dual-Stack IPv6 tunnel address (None = fail-closed drop IPv6 for protected apps).
    pub tunnel_ipv6: Option<Ipv6Addr>,
    /// Dual-Stack IPv6 NAT table for inbound return packets (`TunnResult::WriteToTunnelV6`).
    v6_nat: HashMap<ReverseKeyV6, NatEntryV6>,
    /// Bypass local LAN / RFC1918 / link-local / multicast / broadcast traffic (B-4 fix).
    pub bypass_lan: bool,
    /// Redirect port-53 DNS queries from PROTECTED apps to this resolver even when
    /// machine-wide `cfg.dns` is None (standard-user safe, B-16 fix).
    pub per_app_dns: Option<Ipv4Addr>,
    /// Current live policy generation so active UDP/QUIC flows hot-swap immediately (B-3 fix).
    pub policy_gen: u64,
    /// Built-in zero-latency local DNS ad/tracker/malware filter mode.
    pub dns_filter_mode: DnsFilterMode,
    /// Learned IPv4 cache for user-configured domain bypass patterns.
    pub domain_bypass: DomainBypassCache,
    /// Instant local synthetic replies (e.g. NXDOMAIN for blocked ad/tracker domains)
    /// queued for immediate inbound WinDivert injection.
    pending_local_replies: Vec<(Vec<u8>, u32, u32)>,
}

const V6_TTL: Duration = Duration::from_secs(30);
const V6_CACHE_CAP: usize = 4096;

/// Returns true for local LAN (RFC1918), link-local (APIPA), multicast, and
/// broadcast destinations so printers, Chromecast, NAS, and LAN games keep working.
#[inline]
pub fn is_lan_or_multicast_v4(ip: Ipv4Addr) -> bool {
    ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_loopback()
}

/// Outbound routing decision carrying per-flow voice metadata (eliminates B-1 stale flag).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutboundDecision {
    pub action: Action,
    pub is_voice: bool,
}

impl Router {
    pub fn new(cfg: RouterConfig) -> Self {
        Router {
            cfg,
            flows: FlowTable::new(),
            receipts: ReceiptRing::default(),
            v6_cache: HashMap::new(),
            tunnel_ipv6: None,
            v6_nat: HashMap::new(),
            bypass_lan: true,
            per_app_dns: None,
            policy_gen: 1,
            dns_filter_mode: DnsFilterMode::Off,
            domain_bypass: DomainBypassCache::default(),
            pending_local_replies: Vec::new(),
        }
    }

    pub fn drain_local_replies(&mut self) -> Vec<(Vec<u8>, u32, u32)> {
        std::mem::take(&mut self.pending_local_replies)
    }

    pub fn set_dns_filter(&mut self, mode: DnsFilterMode) {
        self.dns_filter_mode = mode;
    }

    pub fn set_bypass_domains(&mut self, domains: Vec<String>) {
        self.domain_bypass.set_patterns(domains);
    }

    pub fn with_lan_bypass(mut self, enabled: bool) -> Self {
        self.bypass_lan = enabled;
        self
    }

    pub fn with_per_app_dns(mut self, dns: Option<Ipv4Addr>) -> Self {
        self.per_app_dns = dns;
        self
    }

    /// Enable native Dual-Stack IPv6 tunneling when the WireGuard profile assigns an IPv6 address.
    pub fn with_tunnel_ipv6(mut self, v6: Option<Ipv6Addr>) -> Self {
        self.tunnel_ipv6 = v6;
        self
    }

    /// Notify router of a live policy hot-swap: clears IPv6 cache and advances
    /// `policy_gen` so active UDP/QUIC flows re-evaluate on their very next packet (B-3).
    pub fn on_policy_changed(&mut self, new_gen: u64) {
        self.policy_gen = new_gen;
        self.v6_cache.clear();
    }

    fn mss(&self) -> u16 {
        self.cfg.mtu.saturating_sub(40)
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
        self.outbound_with_meta(pkt, if_idx, sub_if_idx, owners, now).action
    }

    /// Outbound decision returning both `Action` and the flow's persisted
    /// `is_voice` classification so packets #2..#N never lose voice QoS (B-1).
    pub fn outbound_with_meta(
        &mut self,
        pkt: &mut [u8],
        if_idx: u32,
        sub_if_idx: u32,
        owners: &mut dyn Owners,
        now: Instant,
    ) -> OutboundDecision {
        let pkt_len = pkt.len();
        let h = match packet::parse(pkt) {
            Some(Parsed::V4(h)) => h,
            Some(Parsed::V6(h)) => {
                return self.outbound_v6(pkt, h, if_idx, sub_if_idx, owners, now);
            }
            None => return OutboundDecision { action: Action::Pass, is_voice: false },
        };
        let Some((sp, dp)) = h.ports else {
            return OutboundDecision { action: Action::Pass, is_voice: false };
        };
        if h.proto != PROTO_TCP && h.proto != PROTO_UDP {
            return OutboundDecision { action: Action::Pass, is_voice: false };
        }
        let key = FlowKey { proto: h.proto, local_ip: h.src, local_port: sp, remote_ip: h.dst, remote_port: dp };

        // On hot-swapped policy, re-evaluate stateless UDP/QUIC flows immediately
        // instead of pinning them to the old route for 120 seconds (B-3 fix).
        let cached = self.flows.touch_meta(&key, h.is_fin_or_rst(), pkt_len, now).filter(|hit| {
            !(h.proto == PROTO_UDP && hit.policy_gen != self.policy_gen)
        });

        let (route, is_voice, dns_target) = match cached {
            Some(hit) => {
                let dns_dst = if dp == 53 && hit.route == Route::Tunnel {
                    self.cfg.dns.or(self.per_app_dns)
                } else {
                    None
                };
                (hit.route, hit.is_voice, dns_dst)
            }
            None => {
                let proto_label = if h.proto == PROTO_TCP { "TCP" } else { "UDP" };
                // A TCP packet without SYN for an unknown flow belongs to a
                // connection opened before we started: leave it alone.
                if h.proto == PROTO_TCP && !h.is_syn() {
                    self.flows.insert_direct_with_gen(key, self.policy_gen, now);
                    self.receipts.record(
                        now,
                        "Existing session",
                        proto_label,
                        Disposition::Direct,
                        DecisionReason::PreExistingTcpDirect,
                    );
                    return OutboundDecision { action: Action::Pass, is_voice: false };
                }
                let global_dns = self.cfg.dns.filter(|_| dp == 53);
                if let Some(dns) = global_dns {
                    let app_id = self.flows.intern_app("System DNS");
                    self.flows.insert_tunnel_meta(
                        key,
                        dns,
                        if_idx,
                        sub_if_idx,
                        false,
                        app_id,
                        self.policy_gen,
                        pkt_len,
                        now,
                    );
                    self.receipts.record(
                        now,
                        "System DNS",
                        proto_label,
                        Disposition::Tunnel,
                        DecisionReason::DnsRedirectedToTunnel,
                    );
                    (Route::Tunnel, false, Some(dns))
                } else {
                    match owners.selected_v4(h.proto, (h.src, sp), (h.dst, dp)) {
                        Some(true) => {
                            let label = owners.last_app_name().unwrap_or("Protected app").to_string();
                            let owner_voice = owners.last_is_voice();
                            // Built-in zero-latency DNS Ad/Tracker/Malware blocker for protected apps.
                            if dp == 53
                                && h.proto == PROTO_UDP
                                && self.dns_filter_mode != DnsFilterMode::Off
                                && let Some(qname) = dns_filter::extract_v4_udp_dns_qname(pkt)
                                && dns_filter::is_blocked_domain(&qname, self.dns_filter_mode)
                            {
                                if let Some(reply) = dns_filter::build_nxdomain_reply_v4(pkt)
                                    && self.pending_local_replies.len() < 64
                                {
                                    self.pending_local_replies.push((reply, if_idx, sub_if_idx));
                                }
                                self.receipts.record(
                                    now,
                                    label,
                                    "DNS",
                                    Disposition::Blocked,
                                    DecisionReason::DnsAdBlocked,
                                );
                                return OutboundDecision { action: Action::Drop, is_voice: false };
                            }
                            // Per-app DNS protection (standard-user safe, B-16): redirect port-53
                            // queries from protected apps to the VPN DNS resolver.
                            if dp == 53
                                && let Some(dns) = self.per_app_dns
                            {
                                let app_id = self.flows.intern_app(&label);
                                self.flows.insert_tunnel_meta(
                                    key,
                                    dns,
                                    if_idx,
                                    sub_if_idx,
                                    owner_voice,
                                    app_id,
                                    self.policy_gen,
                                    pkt_len,
                                    now,
                                );
                                self.receipts.record(
                                    now,
                                    label,
                                    proto_label,
                                    Disposition::Tunnel,
                                    DecisionReason::PerAppDnsTunnel,
                                );
                                (Route::Tunnel, owner_voice, Some(dns))
                            } else if !self.domain_bypass.is_empty()
                                && self.domain_bypass.should_bypass_ip(h.dst, now)
                            {
                                self.flows.insert_direct_with_gen(key, self.policy_gen, now);
                                self.receipts.record(
                                    now,
                                    label,
                                    proto_label,
                                    Disposition::Direct,
                                    DecisionReason::DomainBypassDirect,
                                );
                                (Route::Direct, false, None)
                            } else if self.bypass_lan
                                && is_lan_or_multicast_v4(h.dst)
                                && Some(h.dst) != self.cfg.dns
                                && Some(h.dst) != self.per_app_dns
                            {
                                // Keep LAN, printers, Chromecast, NAS, and local dev servers working (B-4).
                                self.flows.insert_direct_with_gen(key, self.policy_gen, now);
                                self.receipts.record(
                                    now,
                                    label,
                                    proto_label,
                                    Disposition::Direct,
                                    DecisionReason::LanBypassDirect,
                                );
                                (Route::Direct, false, None)
                            } else if (self.cfg.allows)(h.dst) {
                                let app_id = self.flows.intern_app(&label);
                                self.flows.insert_tunnel_meta(
                                    key,
                                    h.dst,
                                    if_idx,
                                    sub_if_idx,
                                    owner_voice,
                                    app_id,
                                    self.policy_gen,
                                    pkt_len,
                                    now,
                                );
                                self.receipts.record(
                                    now,
                                    label,
                                    proto_label,
                                    Disposition::Tunnel,
                                    DecisionReason::MatchedRuleTunnel,
                                );
                                (Route::Tunnel, owner_voice, None)
                            } else {
                                self.flows.insert_direct_with_gen(key, self.policy_gen, now);
                                self.receipts.record(
                                    now,
                                    label,
                                    proto_label,
                                    Disposition::Direct,
                                    DecisionReason::MatchedRuleOutsideAllowedIps,
                                );
                                (Route::Direct, false, None)
                            }
                        }
                        Some(false) => {
                            let label = owners.last_app_name().unwrap_or("Unselected app").to_string();
                            self.flows.insert_direct_with_gen(key, self.policy_gen, now);
                            self.receipts.record(
                                now,
                                label,
                                proto_label,
                                Disposition::Direct,
                                DecisionReason::UnselectedAppDirect,
                            );
                            (Route::Direct, false, None)
                        }
                        None => {
                            self.flows.insert_direct_with_gen(key, self.policy_gen, now);
                            self.receipts.record(
                                now,
                                "Unknown",
                                proto_label,
                                Disposition::Direct,
                                DecisionReason::UnknownOwnerDirect,
                            );
                            (Route::Direct, false, None)
                        }
                    }
                }
            }
        };
        if route == Route::Direct {
            return OutboundDecision { action: Action::Pass, is_voice: false };
        }
        packet::set_src_v4(pkt, self.cfg.tunnel_ip);
        if let Some(dns) = dns_target {
            packet::set_dst_v4(pkt, dns);
        }
        packet::clamp_mss_v4(pkt, self.mss());
        // S1: skip redundant pre-segmentation checksum ONLY for oversized
        // unfragmented TCP (split_v4 recomputes per-segment checksums). Keep
        // pre-checksum for all fitting packets and all fragmented UDP packets.
        if !packet::will_tcp_segment_v4(pkt, self.cfg.mtu as usize) {
            packet::fix_checksums_v4(pkt);
        }
        OutboundDecision { action: Action::Tunnel, is_voice }
    }

    fn outbound_v6(
        &mut self,
        pkt: &mut [u8],
        h: packet::V6,
        if_idx: u32,
        sub_if_idx: u32,
        owners: &mut dyn Owners,
        now: Instant,
    ) -> OutboundDecision {
        let Some((sp, dp)) = h.ports else {
            return OutboundDecision { action: Action::Pass, is_voice: false };
        };
        // Keep IPv6 link-local (fe80::/10), multicast (ff00::/8), and ULA LAN (fc00::/7) direct.
        if self.bypass_lan
            && (h.dst.is_unicast_link_local()
                || h.dst.is_multicast()
                || h.dst.is_loopback()
                || (h.dst.segments()[0] & 0xfe00) == 0xfc00)
        {
            return OutboundDecision { action: Action::Pass, is_voice: false };
        }
        let k = (h.next_header, sp);
        let mut is_voice = false;
        let selected = match self.v6_cache.get(&k) {
            Some(&(sel, t)) if now.saturating_duration_since(t) < V6_TTL => sel,
            _ => {
                let sel = owners.selected_v6(h.next_header, sp).unwrap_or(false);
                is_voice = owners.last_is_voice();
                if self.v6_cache.len() >= V6_CACHE_CAP {
                    self.v6_cache.clear();
                }
                self.v6_cache.insert(k, (sel, now));
                if sel {
                    let label = owners.last_app_name().unwrap_or("Protected app").to_string();
                    let (disp, reason) = if self.tunnel_ipv6.is_some() {
                        (Disposition::Tunnel, DecisionReason::MatchedRuleTunnel)
                    } else {
                        (Disposition::Blocked, DecisionReason::MatchedRuleIpv6Blocked)
                    };
                    self.receipts.record(now, label, "IPv6", disp, reason);
                }
                sel
            }
        };
        if !selected {
            return OutboundDecision { action: Action::Pass, is_voice: false };
        }
        let Some(tun_v6) = self.tunnel_ipv6 else {
            return OutboundDecision { action: Action::Drop, is_voice: false };
        };
        // Pre-existing non-SYN IPv6 TCP flows stay direct.
        let rk = ReverseKeyV6 { proto: h.next_header, remote_ip: h.dst, remote_port: dp, local_port: sp };
        if h.next_header == PROTO_TCP && !h.is_syn() && !self.v6_nat.contains_key(&rk) {
            return OutboundDecision { action: Action::Pass, is_voice: false };
        }
        if self.v6_nat.len() >= V6_CACHE_CAP {
            self.v6_nat.retain(|_, e| now.saturating_duration_since(e.last_seen) < Duration::from_secs(120));
        }
        self.v6_nat.insert(rk, NatEntryV6 { local_ip: h.src, if_idx, sub_if_idx, last_seen: now });
        if packet::rewrite_ips_incremental_v6(pkt, Some(tun_v6), None).is_some() {
            OutboundDecision { action: Action::Tunnel, is_voice }
        } else {
            OutboundDecision { action: Action::Drop, is_voice: false }
        }
    }

    /// Reverse-NAT an inbound Dual-Stack IPv6 packet decrypted from the tunnel.
    pub fn inbound_v6(&mut self, pkt: &mut [u8], now: Instant) -> Option<(u32, u32)> {
        let tun_v6 = self.tunnel_ipv6?;
        let h = packet::parse_v6(pkt)?;
        if h.dst != tun_v6 {
            return None;
        }
        let (sp, dp) = h.ports?;
        let rk = ReverseKeyV6 { proto: h.next_header, remote_ip: h.src, remote_port: sp, local_port: dp };
        let entry = self.v6_nat.get_mut(&rk)?;
        entry.last_seen = now;
        let (local_ip, if_idx, sub_if_idx) = (entry.local_ip, entry.if_idx, entry.sub_if_idx);
        packet::rewrite_ips_incremental_v6(pkt, None, Some(local_ip))?;
        Some((if_idx, sub_if_idx))
    }

    /// Rewrite a packet that came out of the tunnel back to what the app
    /// expects. Returns the interface to inject it on, or None to drop it.
    pub fn inbound(&mut self, pkt: &mut [u8], now: Instant) -> Option<(u32, u32)> {
        let pkt_len = pkt.len();
        let h = packet::parse_v4(pkt)?;
        if h.dst != self.cfg.tunnel_ip {
            return None;
        }
        let (sp, dp) = h.ports?;
        // Learn IPv4 A records from inbound DNS responses matching user bypass domains.
        if sp == 53
            && h.proto == PROTO_UDP
            && !self.domain_bypass.is_empty()
            && !h.fragment
            && h.total_len >= h.ihl + 8 + 12
            && let Some((qname, ips)) = dns_filter::extract_dns_response_a_records(&pkt[h.ihl + 8..h.total_len])
            && self.domain_bypass.matches_domain(&qname)
        {
            for ip in ips {
                self.domain_bypass.learn_ip(ip, now);
            }
        }
        let rk = ReverseKey { proto: h.proto, remote_ip: h.src, remote_port: sp, local_port: dp };
        let e = self.flows.reverse_with_bytes(&rk, h.is_fin_or_rst(), pkt_len, now)?;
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
        self.v6_nat.retain(|_, e| now.saturating_duration_since(e.last_seen) < Duration::from_secs(120));
    }

    /// Bounded incremental sweep (S4) for timer ticks without O(N) lock hitches.
    pub fn sweep_incremental(&mut self, now: Instant, budget: usize) -> usize {
        let removed = self.flows.sweep_budget(now, budget);
        if !self.v6_cache.is_empty() {
            self.v6_cache.retain(|_, (_, t)| now.saturating_duration_since(*t) < V6_TTL);
        }
        if !self.v6_nat.is_empty() {
            self.v6_nat.retain(|_, e| now.saturating_duration_since(e.last_seen) < Duration::from_secs(120));
        }
        self.domain_bypass.sweep(now);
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
        let mut outside_syn = tcp(LAN, 50000, Ipv4Addr::new(8, 8, 8, 8), 443, true, b"");
        assert_eq!(r.outbound(&mut outside_syn, 7, 1, &mut o, now), Action::Pass);
        let snap = r.receipts.snapshot(now);
        assert_eq!(snap[0].reason, DecisionReason::MatchedRuleOutsideAllowedIps);
        assert_eq!(snap[1].reason, DecisionReason::MatchedRuleTunnel);
    }

    #[test]
    fn voice_priority_persists_on_subsequent_packets_of_existing_flow() {
        struct VoiceFake {
            voice_port: u16,
            last_voice: bool,
        }
        impl Owners for VoiceFake {
            fn selected_v4(&mut self, _: u8, local: (Ipv4Addr, u16), _: (Ipv4Addr, u16)) -> Option<bool> {
                self.last_voice = local.1 == self.voice_port;
                Some(true)
            }
            fn selected_v6(&mut self, _: u8, _: u16) -> Option<bool> {
                self.last_voice = false;
                Some(false)
            }
            fn last_app_name(&self) -> Option<&str> {
                Some(if self.last_voice { "Discord.exe" } else { "chrome.exe" })
            }
            fn last_is_voice(&self) -> bool {
                self.last_voice
            }
        }
        let mut r = router(false);
        let mut o = VoiceFake { voice_port: 50001, last_voice: false };
        let now = Instant::now();

        // Packet 1 of Discord voice flow -> is_voice = true
        let mut v1 = udp(LAN, 50001, WEB, 5000, b"voice1");
        let d1 = r.outbound_with_meta(&mut v1, 7, 1, &mut o, now);
        assert_eq!(d1, OutboundDecision { action: Action::Tunnel, is_voice: true });

        // Packet 1 of bulk Chrome flow overwrites owners.last_voice = false
        let mut b1 = tcp(LAN, 50002, WEB, 443, true, b"");
        let db1 = r.outbound_with_meta(&mut b1, 7, 1, &mut o, now);
        assert_eq!(db1, OutboundDecision { action: Action::Tunnel, is_voice: false });

        // Packet 2 of Discord voice flow MUST STILL return is_voice = true (B-1 fix)!
        let mut v2 = udp(LAN, 50001, WEB, 5000, b"voice2");
        let d2 = r.outbound_with_meta(&mut v2, 7, 1, &mut o, now);
        assert_eq!(d2, OutboundDecision { action: Action::Tunnel, is_voice: true });
    }

    #[test]
    fn udp_and_v6_flows_hot_swap_immediately_on_policy_change() {
        let mut r = router(false);
        let mut o = Fake { ports: vec![], calls: 0 };
        let now = Instant::now();

        // Initially unselected -> Direct
        let mut q1 = udp(LAN, 51000, WEB, 443, b"quic-1");
        assert_eq!(r.outbound(&mut q1, 7, 1, &mut o, now), Action::Pass);

        // User adds app live: policy_gen advances -> VERY NEXT UDP packet tunnels immediately (B-3)!
        o.ports.push(51000);
        r.on_policy_changed(2);
        let mut q2 = udp(LAN, 51000, WEB, 443, b"quic-2");
        assert_eq!(r.outbound(&mut q2, 7, 1, &mut o, now), Action::Tunnel);

        // User removes app live: policy_gen advances -> VERY NEXT UDP packet goes Direct!
        o.ports.clear();
        r.on_policy_changed(3);
        let mut q3 = udp(LAN, 51000, WEB, 443, b"quic-3");
        assert_eq!(r.outbound(&mut q3, 7, 1, &mut o, now), Action::Pass);
    }

    #[test]
    fn lan_and_multicast_bypass_tunnel_while_per_app_dns_tunnels() {
        let mut r = router(false).with_per_app_dns(Some(VPN_DNS));
        let mut o = Fake { ports: vec![50000], calls: 0 };
        let now = Instant::now();

        // Local printer / NAS on 192.168.1.50 stays Direct (B-4).
        let mut lan_pkt = tcp(LAN, 50000, Ipv4Addr::new(192, 168, 1, 50), 9100, true, b"");
        assert_eq!(r.outbound(&mut lan_pkt, 7, 1, &mut o, now), Action::Pass);

        // Protected app DNS query to home router 192.168.1.1:53 redirects to VPN_DNS (B-16)!
        let mut app_dns = udp(LAN, 50000, HOME_DNS, 53, b"query");
        assert_eq!(r.outbound(&mut app_dns, 7, 1, &mut o, now), Action::Tunnel);
        assert_eq!(packet::parse_v4(&app_dns).unwrap().dst, VPN_DNS);

        // Unselected app DNS query stays Direct!
        let mut other_dns = udp(LAN, 40000, HOME_DNS, 53, b"query");
        assert_eq!(r.outbound(&mut other_dns, 7, 1, &mut o, now), Action::Pass);
    }

    #[test]
    fn dual_stack_ipv6_tunnels_and_reverse_nats_cleanly() {
        let local_v6: Ipv6Addr = "2001:db8:1::10".parse().unwrap();
        let tun_v6: Ipv6Addr = "2606:4700:110::2".parse().unwrap();
        let remote_v6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
        let mut r = router(false).with_tunnel_ipv6(Some(tun_v6));
        let mut o = Fake { ports: vec![52000], calls: 0 };
        let now = Instant::now();

        let mut pkt = vec![0u8; 40 + 8 + 4];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&12u16.to_be_bytes());
        pkt[6] = PROTO_UDP;
        pkt[7] = 64;
        pkt[8..24].copy_from_slice(&local_v6.octets());
        pkt[24..40].copy_from_slice(&remote_v6.octets());
        pkt[40..42].copy_from_slice(&52000u16.to_be_bytes());
        pkt[42..44].copy_from_slice(&443u16.to_be_bytes());
        pkt[44..46].copy_from_slice(&12u16.to_be_bytes());
        pkt[46..48].copy_from_slice(&0x1234u16.to_be_bytes());

        assert_eq!(r.outbound(&mut pkt, 9, 2, &mut o, now), Action::Tunnel);
        assert_eq!(packet::parse_v6(&pkt).unwrap().src, tun_v6);

        // Return packet from remote_v6 -> tun_v6 must reverse-NAT back to local_v6 on (9, 2).
        let mut reply = vec![0u8; 40 + 8 + 4];
        reply[0] = 0x60;
        reply[4..6].copy_from_slice(&12u16.to_be_bytes());
        reply[6] = PROTO_UDP;
        reply[7] = 64;
        reply[8..24].copy_from_slice(&remote_v6.octets());
        reply[24..40].copy_from_slice(&tun_v6.octets());
        reply[40..42].copy_from_slice(&443u16.to_be_bytes());
        reply[42..44].copy_from_slice(&52000u16.to_be_bytes());
        reply[44..46].copy_from_slice(&12u16.to_be_bytes());
        reply[46..48].copy_from_slice(&0x5678u16.to_be_bytes());

        assert_eq!(r.inbound_v6(&mut reply, now), Some((9, 2)));
        assert_eq!(packet::parse_v6(&reply).unwrap().dst, local_v6);
    }
}

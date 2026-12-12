//! Per-flow routing decisions and the NAT state for tunnelled flows.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FlowKey {
    pub proto: u8,
    pub local_ip: Ipv4Addr,
    pub local_port: u16,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Direct,
    Tunnel,
}

/// What we need to turn a packet coming out of the tunnel back into the
/// packet the app expects.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NatEntry {
    pub local_ip: Ipv4Addr,
    /// The address the app originally sent to (differs from the tunnel-side
    /// remote only for the DNS redirect).
    pub orig_remote_ip: Ipv4Addr,
    pub if_idx: u32,
    pub sub_if_idx: u32,
}

/// Key of a packet arriving from the tunnel: (proto, remote ip, remote port, our port).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReverseKey {
    pub proto: u8,
    pub remote_ip: Ipv4Addr,
    pub remote_port: u16,
    pub local_port: u16,
}

struct Flow {
    route: Route,
    last_seen: Instant,
    closing: bool,
    reverse: Option<ReverseKey>,
}

pub struct Timeouts {
    pub tcp: Duration,
    pub tcp_closing: Duration,
    pub udp: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            tcp: Duration::from_secs(2 * 60 * 60),
            tcp_closing: Duration::from_secs(30),
            udp: Duration::from_secs(120),
        }
    }
}

#[derive(Default)]
pub struct FlowTable {
    flows: HashMap<FlowKey, Flow>,
    nat: HashMap<ReverseKey, (NatEntry, FlowKey)>,
    /// Round-robin cursor for S4 incremental bounded expiry so sweeping never
    /// causes a stop-the-world O(N) hitch at 10k-100k flows.
    expiry_ring: VecDeque<FlowKey>,
    pub timeouts: Timeouts,
}

impl FlowTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn tunnelled(&self) -> usize {
        self.nat.len()
    }

    /// Look up a known flow and mark it as seen.
    pub fn touch(&mut self, key: &FlowKey, closing: bool, now: Instant) -> Option<Route> {
        let f = self.flows.get_mut(key)?;
        f.last_seen = now;
        f.closing |= closing;
        Some(f.route)
    }

    pub fn insert_direct(&mut self, key: FlowKey, now: Instant) {
        let is_new = self
            .flows
            .insert(key, Flow { route: Route::Direct, last_seen: now, closing: false, reverse: None })
            .is_none();
        if is_new {
            self.expiry_ring.push_back(key);
        }
    }

    /// Record a tunnelled flow. `tunnel_remote` is where the packet is
    /// actually sent inside the tunnel (the DNS server when redirected).
    pub fn insert_tunnel(
        &mut self,
        key: FlowKey,
        tunnel_remote: Ipv4Addr,
        if_idx: u32,
        sub_if_idx: u32,
        now: Instant,
    ) {
        let rk = ReverseKey {
            proto: key.proto,
            remote_ip: tunnel_remote,
            remote_port: key.remote_port,
            local_port: key.local_port,
        };
        // A different flow holding the same reverse key loses it.
        if let Some((_, old)) = self.nat.get(&rk)
            && *old != key
                && let Some(f) = self.flows.get_mut(old) {
                    f.reverse = None;
                }
        let entry = NatEntry { local_ip: key.local_ip, orig_remote_ip: key.remote_ip, if_idx, sub_if_idx };
        self.nat.insert(rk, (entry, key));
        let is_new = self
            .flows
            .insert(key, Flow { route: Route::Tunnel, last_seen: now, closing: false, reverse: Some(rk) })
            .is_none();
        if is_new {
            self.expiry_ring.push_back(key);
        }
    }

    /// Find the NAT entry for a packet that came out of the tunnel.
    pub fn reverse(&mut self, rk: &ReverseKey, closing: bool, now: Instant) -> Option<NatEntry> {
        let (entry, key) = *self.nat.get(rk)?;
        if let Some(f) = self.flows.get_mut(&key) {
            f.last_seen = now;
            f.closing |= closing;
        }
        Some(entry)
    }

    /// Incrementally inspect up to `max_inspect` flows in round-robin order and
    /// drop expired entries (S4). Bounds worst-case lock hold time to O(budget)
    /// regardless of total flow-table size.
    pub fn sweep_budget(&mut self, now: Instant, max_inspect: usize) -> usize {
        let steps = max_inspect.min(self.expiry_ring.len());
        let mut removed = 0usize;
        for _ in 0..steps {
            let Some(k) = self.expiry_ring.pop_front() else {
                break;
            };
            let Some(f) = self.flows.get(&k) else {
                continue;
            };
            let limit = match (k.proto, f.closing) {
                (crate::packet::PROTO_TCP, true) => self.timeouts.tcp_closing,
                (crate::packet::PROTO_TCP, false) => self.timeouts.tcp,
                _ => self.timeouts.udp,
            };
            if now.saturating_duration_since(f.last_seen) >= limit {
                if let Some(dead) = self.flows.remove(&k)
                    && let Some(rk) = dead.reverse
                    && self.nat.get(&rk).map(|(_, owner)| *owner == k).unwrap_or(false)
                {
                    self.nat.remove(&rk);
                }
                removed += 1;
            } else {
                self.expiry_ring.push_back(k);
            }
        }
        removed
    }

    /// Drop all expired flows (used in tests and full-flush paths).
    pub fn sweep(&mut self, now: Instant) -> usize {
        let len = self.expiry_ring.len();
        self.sweep_budget(now, len)
    }

    /// Legacy O(N) full-table `retain` sweep kept strictly for A/B benchmark
    /// comparison in `examples/bench_s3_s6.rs`.
    pub fn sweep_full_retain_baseline(&mut self, now: Instant) -> usize {
        let before = self.flows.len();
        let t = &self.timeouts;
        let mut dead_reverse = Vec::new();
        self.flows.retain(|k, f| {
            let limit = match (k.proto, f.closing) {
                (crate::packet::PROTO_TCP, true) => t.tcp_closing,
                (crate::packet::PROTO_TCP, false) => t.tcp,
                _ => t.udp,
            };
            let alive = now.saturating_duration_since(f.last_seen) < limit;
            if !alive
                && let Some(rk) = f.reverse
            {
                dead_reverse.push((rk, *k));
            }
            alive
        });
        for (rk, k) in dead_reverse {
            if self.nat.get(&rk).map(|(_, owner)| *owner == k).unwrap_or(false) {
                self.nat.remove(&rk);
            }
        }
        self.expiry_ring.retain(|k| self.flows.contains_key(k));
        before - self.flows.len()
    }

    pub fn clear(&mut self) {
        self.flows.clear();
        self.nat.clear();
        self.expiry_ring.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::{PROTO_TCP, PROTO_UDP};

    fn key(proto: u8, lport: u16) -> FlowKey {
        FlowKey {
            proto,
            local_ip: Ipv4Addr::new(192, 168, 1, 20),
            local_port: lport,
            remote_ip: Ipv4Addr::new(1, 1, 1, 1),
            remote_port: 443,
        }
    }

    #[test]
    fn tunnel_flow_round_trip() {
        let mut t = FlowTable::new();
        let now = Instant::now();
        let k = key(PROTO_TCP, 50000);
        t.insert_tunnel(k, k.remote_ip, 7, 0, now);
        assert_eq!(t.touch(&k, false, now), Some(Route::Tunnel));
        let rk = ReverseKey { proto: PROTO_TCP, remote_ip: k.remote_ip, remote_port: 443, local_port: 50000 };
        let e = t.reverse(&rk, false, now).unwrap();
        assert_eq!((e.local_ip, e.if_idx), (k.local_ip, 7));
    }

    #[test]
    fn dns_redirect_restores_original_remote() {
        let mut t = FlowTable::new();
        let now = Instant::now();
        let mut k = key(PROTO_UDP, 60000);
        k.remote_ip = Ipv4Addr::new(192, 168, 1, 1);
        k.remote_port = 53;
        let dns = Ipv4Addr::new(10, 64, 0, 1);
        t.insert_tunnel(k, dns, 7, 0, now);
        let rk = ReverseKey { proto: PROTO_UDP, remote_ip: dns, remote_port: 53, local_port: 60000 };
        assert_eq!(t.reverse(&rk, false, now).unwrap().orig_remote_ip, k.remote_ip);
    }

    #[test]
    fn sweep_respects_timeouts() {
        let mut t = FlowTable::new();
        let start = Instant::now();
        let udp = key(PROTO_UDP, 1000);
        let tcp = key(PROTO_TCP, 2000);
        let closing = key(PROTO_TCP, 3000);
        t.insert_tunnel(udp, udp.remote_ip, 1, 0, start);
        t.insert_direct(tcp, start);
        t.insert_tunnel(closing, closing.remote_ip, 1, 0, start);
        t.touch(&closing, true, start);

        assert_eq!(t.sweep(start + Duration::from_secs(60)), 1, "closing TCP gone after 30s");
        assert_eq!(t.sweep(start + Duration::from_secs(150)), 1, "UDP gone after 120s");
        assert_eq!(t.len(), 1);
        assert_eq!(t.tunnelled(), 0, "NAT entries removed with their flows");
    }

    #[test]
    fn reused_reverse_key_moves_to_new_flow() {
        let mut t = FlowTable::new();
        let now = Instant::now();
        let a = key(PROTO_TCP, 50000);
        let mut b = a;
        b.local_ip = Ipv4Addr::new(10, 0, 0, 5);
        t.insert_tunnel(a, a.remote_ip, 1, 0, now);
        t.insert_tunnel(b, b.remote_ip, 2, 0, now);
        let rk = ReverseKey { proto: PROTO_TCP, remote_ip: a.remote_ip, remote_port: 443, local_port: 50000 };
        assert_eq!(t.reverse(&rk, false, now).unwrap().local_ip, b.local_ip);
        // Expiring the old flow must not delete the new owner's NAT entry.
        t.timeouts.tcp = Duration::from_secs(1);
        t.touch(&b, false, now + Duration::from_secs(5));
        t.sweep(now + Duration::from_secs(5));
        assert!(t.reverse(&rk, false, now).is_some());
    }

    #[test]
    fn incremental_sweep_budget_bounds_work_and_eventually_clears_all() {
        let mut t = FlowTable::new();
        let start = Instant::now();
        for p in 1000u16..1200u16 {
            t.insert_tunnel(key(PROTO_UDP, p), Ipv4Addr::new(1, 1, 1, 1), 1, 0, start);
        }
        assert_eq!(t.len(), 200);
        let later = start + Duration::from_secs(180);
        let r1 = t.sweep_budget(later, 64);
        assert_eq!(r1, 64);
        assert_eq!(t.len(), 136);
        let r2 = t.sweep_budget(later, 64);
        assert_eq!(r2, 64);
        assert_eq!(t.len(), 72);
        let r3 = t.sweep_budget(later, 64);
        assert_eq!(r3, 64);
        let r4 = t.sweep_budget(later, 64);
        assert_eq!(r4, 8);
        assert_eq!(t.len(), 0);
        assert_eq!(t.tunnelled(), 0);
    }
}

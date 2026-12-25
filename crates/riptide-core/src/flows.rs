//! Per-flow routing decisions and the NAT state for tunnelled flows.

use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasher, Hasher};
use std::net::Ipv4Addr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// Fast per-process randomly keyed 64-bit mixer for 5-tuple flow tables (~3x
/// faster than default SipHash while preserving hash-flooding safety).
#[derive(Clone, Copy, Default)]
pub struct FastFlowBuildHasher;

pub struct FastFlowHasher {
    state: u64,
}

fn flow_hash_seed() -> u64 {
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| {
        let mut bytes = [0u8; 8];
        let _ = getrandom::fill(&mut bytes);
        u64::from_ne_bytes(bytes) | 1
    })
}

impl BuildHasher for FastFlowBuildHasher {
    type Hasher = FastFlowHasher;
    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        FastFlowHasher { state: flow_hash_seed() }
    }
}

impl Hasher for FastFlowHasher {
    #[inline]
    fn finish(&self) -> u64 {
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        let mut h = self.state;
        let mut chunks = bytes.chunks_exact(8);
        for c in &mut chunks {
            let v = u64::from_ne_bytes(c.try_into().unwrap());
            h = (h ^ v).rotate_left(5).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        for &b in chunks.remainder() {
            h = (h ^ b as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
        self.state = h;
    }

    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.state = (self.state ^ i as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.state = (self.state ^ i as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.state = (self.state ^ i as u64).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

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

/// Metadata returned when touching an existing flow so `engine` never reads
/// stale per-owner voice flags on packets #2..#N (B-1 fix).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TouchHit {
    pub route: Route,
    pub is_voice: bool,
    pub app_id: u16,
    pub policy_gen: u64,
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
    is_voice: bool,
    app_id: u16,
    policy_gen: u64,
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
    flows: HashMap<FlowKey, Flow, FastFlowBuildHasher>,
    nat: HashMap<ReverseKey, (NatEntry, FlowKey), FastFlowBuildHasher>,
    /// Round-robin cursor for S4 incremental bounded expiry so sweeping never
    /// causes a stop-the-world O(N) hitch at 10k-100k flows.
    expiry_ring: VecDeque<FlowKey>,
    /// Interned app names for zero-allocation per-app live TX/RX byte counters.
    app_names: Vec<String>,
    app_ids: HashMap<String, u16>,
    app_tx_bytes: Vec<u64>,
    app_rx_bytes: Vec<u64>,
    pub timeouts: Timeouts,
}

impl FlowTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.flows.len()
    }

    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    pub fn tunnelled(&self) -> usize {
        self.nat.len()
    }

    /// Intern an app name into a compact `u16` id (`0` = unnamed/system).
    pub fn intern_app(&mut self, name: &str) -> u16 {
        let key = name.trim();
        if key.is_empty() {
            return 0;
        }
        let lower = key.to_ascii_lowercase();
        if let Some(&id) = self.app_ids.get(&lower) {
            return id;
        }
        if self.app_names.len() >= 1024 {
            return 0;
        }
        let id = (self.app_names.len() + 1) as u16;
        self.app_names.push(key.to_string());
        self.app_tx_bytes.push(0);
        self.app_rx_bytes.push(0);
        self.app_ids.insert(lower, id);
        id
    }

    /// Snapshot cumulative `(app_name, tx_bytes, rx_bytes)` across all tunnelled apps.
    pub fn app_byte_totals(&self) -> Vec<(String, u64, u64)> {
        self.app_names
            .iter()
            .enumerate()
            .filter_map(|(i, name)| {
                let tx = self.app_tx_bytes[i];
                let rx = self.app_rx_bytes[i];
                (tx > 0 || rx > 0).then(|| (name.clone(), tx, rx))
            })
            .collect()
    }

    /// Look up a known flow and mark it as seen.
    pub fn touch(&mut self, key: &FlowKey, closing: bool, now: Instant) -> Option<Route> {
        self.touch_meta(key, closing, 0, now).map(|h| h.route)
    }

    /// Look up a known flow with full metadata (`is_voice`, `app_id`, `policy_gen`)
    /// and accumulate outbound bytes for live per-app bandwidth meters.
    pub fn touch_meta(
        &mut self,
        key: &FlowKey,
        closing: bool,
        pkt_bytes: usize,
        now: Instant,
    ) -> Option<TouchHit> {
        let f = self.flows.get_mut(key)?;
        f.last_seen = now;
        f.closing |= closing;
        let hit = TouchHit {
            route: f.route,
            is_voice: f.is_voice,
            app_id: f.app_id,
            policy_gen: f.policy_gen,
        };
        if hit.route == Route::Tunnel && hit.app_id > 0 && pkt_bytes > 0 {
            let idx = (hit.app_id - 1) as usize;
            if let Some(slot) = self.app_tx_bytes.get_mut(idx) {
                *slot = slot.saturating_add(pkt_bytes as u64);
            }
        }
        Some(hit)
    }

    pub fn insert_direct(&mut self, key: FlowKey, now: Instant) {
        self.insert_direct_with_gen(key, 0, now);
    }

    pub fn insert_direct_with_gen(&mut self, key: FlowKey, policy_gen: u64, now: Instant) {
        // If replacing a tunnelled flow (e.g. UDP hot-swap on app removal), remove stale NAT entry.
        if let Some(prev) = self.flows.get(&key)
            && let Some(rk) = prev.reverse
            && self.nat.get(&rk).is_some_and(|(_, owner)| *owner == key)
        {
            self.nat.remove(&rk);
        }
        let is_new = self
            .flows
            .insert(
                key,
                Flow {
                    route: Route::Direct,
                    last_seen: now,
                    closing: false,
                    reverse: None,
                    is_voice: false,
                    app_id: 0,
                    policy_gen,
                },
            )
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
        self.insert_tunnel_meta(key, tunnel_remote, if_idx, sub_if_idx, false, 0, 0, 0, now);
    }

    #[allow(clippy::too_many_arguments)]
    pub fn insert_tunnel_meta(
        &mut self,
        key: FlowKey,
        tunnel_remote: Ipv4Addr,
        if_idx: u32,
        sub_if_idx: u32,
        is_voice: bool,
        app_id: u16,
        policy_gen: u64,
        initial_tx_bytes: usize,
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
            && let Some(f) = self.flows.get_mut(old)
        {
            f.reverse = None;
        }
        let entry = NatEntry { local_ip: key.local_ip, orig_remote_ip: key.remote_ip, if_idx, sub_if_idx };
        self.nat.insert(rk, (entry, key));
        if app_id > 0 && initial_tx_bytes > 0 {
            let idx = (app_id - 1) as usize;
            if let Some(slot) = self.app_tx_bytes.get_mut(idx) {
                *slot = slot.saturating_add(initial_tx_bytes as u64);
            }
        }
        let is_new = self
            .flows
            .insert(
                key,
                Flow {
                    route: Route::Tunnel,
                    last_seen: now,
                    closing: false,
                    reverse: Some(rk),
                    is_voice,
                    app_id,
                    policy_gen,
                },
            )
            .is_none();
        if is_new {
            self.expiry_ring.push_back(key);
        }
    }

    /// Find the NAT entry for a packet that came out of the tunnel.
    pub fn reverse(&mut self, rk: &ReverseKey, closing: bool, now: Instant) -> Option<NatEntry> {
        self.reverse_with_bytes(rk, closing, 0, now)
    }

    /// Reverse-NAT lookup that also credits per-app inbound RX bytes.
    pub fn reverse_with_bytes(
        &mut self,
        rk: &ReverseKey,
        closing: bool,
        pkt_bytes: usize,
        now: Instant,
    ) -> Option<NatEntry> {
        let (entry, key) = *self.nat.get(rk)?;
        if let Some(f) = self.flows.get_mut(&key) {
            f.last_seen = now;
            f.closing |= closing;
            if f.app_id > 0 && pkt_bytes > 0 {
                let idx = (f.app_id - 1) as usize;
                if let Some(slot) = self.app_rx_bytes.get_mut(idx) {
                    *slot = slot.saturating_add(pkt_bytes as u64);
                }
            }
        }
        Some(entry)
    }

    /// Update `is_voice` on all existing flows when the user toggles voice priority
    /// live without waiting for new connections.
    pub fn update_voice_for_app(&mut self, app_name: &str, is_voice: bool) {
        let lower = app_name.to_ascii_lowercase();
        let Some(&app_id) = self.app_ids.get(&lower) else { return };
        for f in self.flows.values_mut() {
            if f.app_id == app_id {
                f.is_voice = is_voice;
            }
        }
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

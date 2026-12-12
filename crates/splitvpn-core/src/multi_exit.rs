//! Multi-exit per-app WireGuard multiplexing.
//!
//! Routes different applications concurrently through N distinct named
//! WireGuard peer tunnels (each with its own `Router`, `FlowTable`, NAT table,
//! tunnel IP, and MTU) while keeping unselected and direct-pinned apps on the
//! normal zero-touch direct path.

use crate::flows::FlowKey;
use crate::packet;
use crate::router::{Action, Owners, Router, RouterConfig};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::Instant;

/// Index of a named WireGuard peer exit inside [`MultiExitRouter`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ExitId(pub usize);

/// Public summary of a configured named exit exposed via IPC and rendered on
/// the offline multi-arc globe.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExitSummary {
    pub name: String,
    pub endpoint: String,
    pub tunnel_ip: String,
    pub active_apps: Vec<String>,
    pub rtt_ms: Option<u32>,
    pub protected: bool,
    pub blocked: bool,
}

/// Per-packet routing decision returned by [`MultiExitRouter::outbound`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MultiExitAction {
    /// Reinject unmodified on the normal OS interface (zero-touch direct).
    Pass,
    /// Drop fail-closed (e.g., IPv6 from a protected app on an IPv4-only exit).
    Drop,
    /// Encrypt and transmit through the specified WireGuard peer exit.
    Tunnel(ExitId),
}

/// Owner policy lookup returning which named exit (if any) owns a new flow.
pub trait ExitOwners {
    /// Return `Some(Some(exit))` to route via `exit`, `Some(None)` to pass direct,
    /// or `None` when socket owner is unknown.
    fn exit_for_v4(&mut self, proto: u8, local: (Ipv4Addr, u16), remote: (Ipv4Addr, u16)) -> Option<Option<ExitId>>;
    fn exit_for_v6(&mut self, proto: u8, local_port: u16) -> Option<Option<ExitId>>;
}

/// Single-flow adapter bridging an already-resolved decision into a peer `Router`.
struct FixedOwner(Option<bool>);
impl Owners for FixedOwner {
    fn selected_v4(&mut self, _: u8, _: (Ipv4Addr, u16), _: (Ipv4Addr, u16)) -> Option<bool> {
        self.0
    }
    fn selected_v6(&mut self, _: u8, _: u16) -> Option<bool> {
        self.0
    }
}

pub struct NamedExit {
    pub name: String,
    pub router: Router,
}

/// Multiplexes N isolated per-peer [`Router`] instances with sticky per-flow
/// exit binding so active flows never flip exits mid-connection.
pub struct MultiExitRouter {
    exits: Vec<NamedExit>,
    /// Sticky mapping from active IPv4 5-tuple to the exit that owns it
    /// (`None` means pinned direct for this flow's lifetime).
    flow_exit: HashMap<FlowKey, Option<ExitId>>,
}

impl MultiExitRouter {
    pub fn new(exits: Vec<(String, RouterConfig)>) -> Self {
        let exits = exits
            .into_iter()
            .map(|(name, cfg)| NamedExit { name, router: Router::new(cfg) })
            .collect();
        Self { exits, flow_exit: HashMap::new() }
    }

    pub fn exit_count(&self) -> usize {
        self.exits.len()
    }

    pub fn exit_name(&self, id: ExitId) -> Option<&str> {
        self.exits.get(id.0).map(|e| e.name.as_str())
    }

    /// Route an outbound IPv4 or IPv6 packet across all configured exits.
    pub fn outbound(
        &mut self,
        pkt: &mut [u8],
        if_idx: u32,
        sub_if_idx: u32,
        owners: &mut dyn ExitOwners,
        now: Instant,
    ) -> MultiExitAction {
        if let Some(h6) = packet::parse_v6(pkt) {
            let Some((sp, _)) = h6.ports else { return MultiExitAction::Pass };
            return match owners.exit_for_v6(h6.next_header, sp) {
                Some(Some(_)) => MultiExitAction::Drop,
                _ => MultiExitAction::Pass,
            };
        }

        let Some(h) = packet::parse_v4(pkt) else { return MultiExitAction::Pass };
        let Some((sp, dp)) = h.ports else { return MultiExitAction::Pass };
        let key = FlowKey {
            proto: h.proto,
            local_ip: h.src,
            local_port: sp,
            remote_ip: h.dst,
            remote_port: dp,
        };

        let assigned = if let Some(&cached) = self.flow_exit.get(&key) {
            cached
        } else {
            // Preserve pre-existing non-SYN TCP connections on direct path.
            if h.proto == packet::PROTO_TCP && !h.is_syn() {
                self.flow_exit.insert(key, None);
                None
            } else {
                let target = match owners.exit_for_v4(h.proto, (h.src, sp), (h.dst, dp)) {
                    Some(Some(id)) if id.0 < self.exits.len() => Some(id),
                    _ => None,
                };
                self.flow_exit.insert(key, target);
                target
            }
        };

        let Some(exit_id) = assigned else {
            return MultiExitAction::Pass;
        };
        let mut fixed = FixedOwner(Some(true));
        match self.exits[exit_id.0].router.outbound(pkt, if_idx, sub_if_idx, &mut fixed, now) {
            Action::Tunnel => MultiExitAction::Tunnel(exit_id),
            Action::Drop => MultiExitAction::Drop,
            Action::Pass => MultiExitAction::Pass,
        }
    }

    /// Reverse-NAT an inbound IPv4 packet decrypted from peer `exit_id`.
    /// Returns `None` if the packet does not match a NAT flow owned by `exit_id`,
    /// guaranteeing strict cross-peer isolation.
    pub fn inbound(&mut self, exit_id: ExitId, pkt: &mut [u8], now: Instant) -> Option<(u32, u32)> {
        self.exits.get_mut(exit_id.0)?.router.inbound(pkt, now)
    }

    /// Incrementally expire flows across every exit and prune stale sticky entries.
    pub fn sweep_incremental(&mut self, now: Instant, budget_per_exit: usize) {
        let mut total_removed = 0usize;
        for exit in &mut self.exits {
            total_removed += exit.router.sweep_incremental(now, budget_per_exit);
        }
        if total_removed > 0 && self.flow_exit.len() > 4096 {
            let exits = &self.exits;
            self.flow_exit.retain(|k, opt_id| match opt_id {
                Some(id) => exits[id.0].router.flows.len() > 0 && k.local_port != 0,
                None => false,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::test_packets::tcp;

    const LAN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
    const WEB: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
    const TUN_NL: Ipv4Addr = Ipv4Addr::new(10, 64, 1, 2);
    const TUN_JP: Ipv4Addr = Ipv4Addr::new(10, 65, 1, 2);

    struct PortExitMap;
    impl ExitOwners for PortExitMap {
        fn exit_for_v4(&mut self, _: u8, local: (Ipv4Addr, u16), _: (Ipv4Addr, u16)) -> Option<Option<ExitId>> {
            match local.1 {
                50001 => Some(Some(ExitId(0))),
                50002 => Some(Some(ExitId(1))),
                _ => Some(None),
            }
        }
        fn exit_for_v6(&mut self, _: u8, port: u16) -> Option<Option<ExitId>> {
            if port == 50001 { Some(Some(ExitId(0))) } else { Some(None) }
        }
    }

    #[test]
    fn routes_apps_concurrently_to_distinct_exits_with_cross_peer_isolation() {
        let mut mux = MultiExitRouter::new(vec![
            (
                "Amsterdam (NL)".into(),
                RouterConfig { tunnel_ip: TUN_NL, dns: None, mtu: 1420, allows: Box::new(|_| true) },
            ),
            (
                "Tokyo (JP)".into(),
                RouterConfig { tunnel_ip: TUN_JP, dns: None, mtu: 1420, allows: Box::new(|_| true) },
            ),
        ]);
        let now = Instant::now();
        let mut owners = PortExitMap;

        let mut app_a = tcp(LAN, 50001, WEB, 443, true, &[]);
        let mut app_b = tcp(LAN, 50002, WEB, 443, true, &[]);
        let mut game_c = tcp(LAN, 50003, WEB, 443, true, &[]);

        assert_eq!(mux.outbound(&mut app_a, 7, 0, &mut owners, now), MultiExitAction::Tunnel(ExitId(0)));
        assert_eq!(mux.outbound(&mut app_b, 7, 0, &mut owners, now), MultiExitAction::Tunnel(ExitId(1)));
        assert_eq!(mux.outbound(&mut game_c, 7, 0, &mut owners, now), MultiExitAction::Pass);

        assert_eq!(packet::parse_v4(&app_a).unwrap().src, TUN_NL);
        assert_eq!(packet::parse_v4(&app_b).unwrap().src, TUN_JP);
        assert_eq!(packet::parse_v4(&game_c).unwrap().src, LAN);

        // Cross-peer isolation: reply addressed to TUN_NL must be rejected on Exit 1, accepted on Exit 0.
        let mut reply_a = tcp(WEB, 443, TUN_NL, 50001, false, b"ack");
        assert_eq!(mux.inbound(ExitId(1), &mut reply_a, now), None);
        assert_eq!(mux.inbound(ExitId(0), &mut reply_a, now), Some((7, 0)));
        assert_eq!(packet::parse_v4(&reply_a).unwrap().dst, LAN);
    }
}

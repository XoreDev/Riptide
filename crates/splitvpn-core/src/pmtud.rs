//! Dynamic Path MTU Discovery (PMTUD) for WireGuard tunnels.
//!
//! Safely probes the physical UDP path toward the WireGuard peer using the
//! Windows IPv4 Don't-Fragment socket option (`IP_DONTFRAGMENT`) so SplitVPN
//! can upgrade conservative 1280-byte tunnels up to 1420 bytes (+10-15%
//! throughput and fewer ChaCha20-Poly1305 calls) without fragmenting on PPPoE
//! or mobile hotspots.

use std::net::{SocketAddr, UdpSocket};

/// WireGuard IPv4+UDP+WG overhead = 20 (IPv4) + 8 (UDP) + 32 (WG header+tag) = 60 bytes,
/// rounded to 80 bytes margin to account for IPv6 outer/VLAN headers.
pub const WG_OVERHEAD_BYTES: u16 = 80;
pub const MTU_LADDER: &[u16] = &[1280, 1340, 1380, 1420];

/// Pure state machine for stepping safely up/down the tunnel MTU ladder.
#[derive(Clone, Debug)]
pub struct PmtudLadder {
    ceiling: u16,
    current: u16,
}

impl PmtudLadder {
    pub fn new(initial: u16, ceiling: u16) -> Self {
        let clamped_ceil = ceiling.clamp(1280, 1420);
        let clamped_init = initial.clamp(1280, clamped_ceil);
        Self { ceiling: clamped_ceil, current: clamped_init }
    }

    pub fn current(&self) -> u16 {
        self.current
    }

    /// Return the next larger candidate MTU to test, or `None` if already at ceiling.
    pub fn next_probe(&self) -> Option<u16> {
        MTU_LADDER.iter().copied().find(|&m| m > self.current && m <= self.ceiling)
    }

    /// Record whether probing `candidate_mtu` succeeded with DF set.
    pub fn record_probe(&mut self, candidate_mtu: u16, ok: bool) -> u16 {
        if ok && candidate_mtu > self.current && candidate_mtu <= self.ceiling {
            self.current = candidate_mtu;
        } else if !ok && candidate_mtu <= self.ceiling {
            self.ceiling = candidate_mtu.saturating_sub(20).max(1280);
            if self.current > self.ceiling {
                self.current = self.ceiling;
            }
        }
        self.current
    }
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const i8, optlen: i32) -> i32;
}

/// Enable `IP_DONTFRAGMENT` on an IPv4 Windows UDP socket.
pub fn set_ipv4_dont_fragment(sock: &UdpSocket, enable: bool) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    const IPPROTO_IP: i32 = 0;
    const IP_DONTFRAGMENT: i32 = 14;
    let val: i32 = if enable { 1 } else { 0 };
    let rc = unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            IPPROTO_IP,
            IP_DONTFRAGMENT,
            (&val as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Probe the maximum non-fragmenting WireGuard tunnel MTU to `endpoint` within
/// `[min_mtu, max_mtu]` by sending DF-marked UDP keepalive-sized probes and
/// checking whether the OS kernel rejects any size with `WSAEMSGSIZE` (10040).
pub fn discover_local_path_mtu(endpoint: SocketAddr, min_mtu: u16, max_mtu: u16) -> u16 {
    let mut ladder = PmtudLadder::new(min_mtu, max_mtu);
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return ladder.current();
    };
    if set_ipv4_dont_fragment(&sock, true).is_err() {
        return ladder.current();
    }
    while let Some(cand) = ladder.next_probe() {
        let outer_udp_payload = (cand + WG_OVERHEAD_BYTES).saturating_sub(28) as usize;
        // Zero-filled probe (non-WireGuard magic header so peer cleanly ignores it).
        let buf = vec![0u8; outer_udp_payload];
        let ok = sock.send_to(&buf, endpoint).is_ok();
        ladder.record_probe(cand, ok);
        if !ok {
            break;
        }
    }
    ladder.current()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pmtud_ladder_climbs_and_backs_off_cleanly() {
        let mut l = PmtudLadder::new(1280, 1420);
        assert_eq!(l.next_probe(), Some(1340));
        assert_eq!(l.record_probe(1340, true), 1340);
        assert_eq!(l.next_probe(), Some(1380));
        assert_eq!(l.record_probe(1380, true), 1380);
        assert_eq!(l.next_probe(), Some(1420));
        assert_eq!(l.record_probe(1420, false), 1380);
        assert_eq!(l.next_probe(), None);
    }

    #[test]
    fn ipv4_dont_fragment_setsockopt_succeeds_on_windows() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        set_ipv4_dont_fragment(&sock, true).unwrap();
    }
}

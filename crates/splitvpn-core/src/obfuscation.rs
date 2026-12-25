//! AmneziaWG (AWG) WireGuard DPI obfuscation layer.
//!
//! Supports standard AmneziaWG `[Interface]` keys (`Jc`, `Jmin`, `Jmax`, `S1`,
//! `S2`, `H1`, `H2`, `H3`, `H4`) so SplitVPN profiles bypass strict ISP/country
//! WireGuard Deep Packet Inspection (DPI) while keeping zero overhead on
//! standard WireGuard configs.

use anyhow::{bail, Result};

/// Standard WireGuard handshake packet lengths (without AWG padding).
const WG_INIT_LEN: usize = 148;
const WG_RESP_LEN: usize = 92;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AwgParams {
    /// Number of random junk UDP datagrams sent prior to each handshake initiation (0..=128).
    pub jc: u16,
    /// Minimum junk packet payload length in bytes.
    pub jmin: u16,
    /// Maximum junk packet payload length in bytes (<= 1280).
    pub jmax: u16,
    /// Random prefix byte count prepended to handshake initiation (type 1) frames.
    pub s1: u16,
    /// Random prefix byte count prepended to handshake response (type 2) frames.
    pub s2: u16,
    /// Replacement 32-bit LE message type for Handshake Initiation (standard = 1).
    pub h1: u32,
    /// Replacement 32-bit LE message type for Handshake Response (standard = 2).
    pub h2: u32,
    /// Replacement 32-bit LE message type for Cookie Reply (standard = 3).
    pub h3: u32,
    /// Replacement 32-bit LE message type for Transport Data (standard = 4).
    pub h4: u32,
}

impl Default for AwgParams {
    fn default() -> Self {
        Self { jc: 0, jmin: 0, jmax: 0, s1: 0, s2: 0, h1: 1, h2: 2, h3: 3, h4: 4 }
    }
}

impl AwgParams {
    /// True when any obfuscation parameter differs from plain WireGuard.
    pub fn is_active(&self) -> bool {
        self.jc > 0
            || self.s1 > 0
            || self.s2 > 0
            || self.h1 != 1
            || self.h2 != 2
            || self.h3 != 3
            || self.h4 != 4
    }

    pub fn validate(&self) -> Result<()> {
        if self.jc > 128 {
            bail!("AmneziaWG Jc={} exceeds safe maximum 128", self.jc);
        }
        if self.jc > 0 && (self.jmin > self.jmax || self.jmax > 1280) {
            bail!("AmneziaWG Jmin/Jmax ({}..={}) out of bounds", self.jmin, self.jmax);
        }
        if self.s1 > 1132 || self.s2 > 1188 {
            bail!("AmneziaWG S1/S2 padding exceeds safe MTU headroom");
        }
        if self.s1 > 0 && self.s2 > 0 && (WG_INIT_LEN + self.s1 as usize == WG_RESP_LEN + self.s2 as usize) {
            bail!("AmneziaWG S1 and S2 produce colliding handshake lengths");
        }
        let hs = [self.h1, self.h2, self.h3, self.h4];
        for i in 0..4 {
            for j in (i + 1)..4 {
                if hs[i] == hs[j] {
                    bail!("AmneziaWG H1..H4 magic headers must all be distinct");
                }
            }
        }
        Ok(())
    }

    /// Generate `jc` CSPRNG junk UDP packets to precede a WireGuard handshake initiation.
    pub fn generate_junk_packets(&self) -> Vec<Vec<u8>> {
        if self.jc == 0 {
            return Vec::new();
        }
        let lo = self.jmin.max(1) as usize;
        let hi = self.jmax.max(self.jmin.max(1)) as usize;
        let span = hi.saturating_sub(lo).saturating_add(1);
        let mut out = Vec::with_capacity(self.jc as usize);
        let mut rng = [0u8; 4];
        for _ in 0..self.jc {
            let _ = getrandom::fill(&mut rng);
            let len = lo + (u32::from_ne_bytes(rng) as usize % span);
            let mut pkt = vec![0u8; len];
            let _ = getrandom::fill(&mut pkt);
            // Avoid accidentally starting with one of our own valid H1..H4 headers.
            if pkt.len() >= 4 {
                let first = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
                if [self.h1, self.h2, self.h3, self.h4].contains(&first) {
                    pkt[0] ^= 0xFF;
                }
            }
            out.push(pkt);
        }
        out
    }

    /// Transform a standard WireGuard datagram produced by `boringtun` into its
    /// AmneziaWG on-wire representation.
    pub fn transform_outbound<'a>(&self, wg_pkt: &'a [u8], scratch: &'a mut Vec<u8>) -> &'a [u8] {
        if !self.is_active() || wg_pkt.len() < 4 {
            return wg_pkt;
        }
        let msg_type = u32::from_le_bytes([wg_pkt[0], wg_pkt[1], wg_pkt[2], wg_pkt[3]]);
        let (pad_len, new_hdr) = match msg_type {
            1 => (self.s1 as usize, self.h1),
            2 => (self.s2 as usize, self.h2),
            3 => (0usize, self.h3),
            4 => (0usize, self.h4),
            _ => return wg_pkt,
        };
        scratch.clear();
        scratch.resize(pad_len + wg_pkt.len(), 0);
        if pad_len > 0 {
            let _ = getrandom::fill(&mut scratch[..pad_len]);
        }
        scratch[pad_len..].copy_from_slice(wg_pkt);
        scratch[pad_len..pad_len + 4].copy_from_slice(&new_hdr.to_le_bytes());
        &scratch[..]
    }

    /// Reverse-transform an incoming AmneziaWG wire datagram back into standard
    /// WireGuard framing for `boringtun`. Returns `None` for junk/unrecognized frames.
    pub fn transform_inbound<'a>(&self, wire_pkt: &'a [u8], scratch: &'a mut Vec<u8>) -> Option<&'a [u8]> {
        if !self.is_active() {
            return Some(wire_pkt);
        }
        // Check padded handshake initiation (len == S1 + 148)
        let s1 = self.s1 as usize;
        if wire_pkt.len() == s1 + WG_INIT_LEN
            && u32::from_le_bytes(wire_pkt[s1..s1 + 4].try_into().ok()?) == self.h1
        {
            scratch.clear();
            scratch.extend_from_slice(&wire_pkt[s1..]);
            scratch[0..4].copy_from_slice(&1u32.to_le_bytes());
            return Some(&scratch[..]);
        }
        // Check padded handshake response (len == S2 + 92)
        let s2 = self.s2 as usize;
        if wire_pkt.len() == s2 + WG_RESP_LEN
            && u32::from_le_bytes(wire_pkt[s2..s2 + 4].try_into().ok()?) == self.h2
        {
            scratch.clear();
            scratch.extend_from_slice(&wire_pkt[s2..]);
            scratch[0..4].copy_from_slice(&2u32.to_le_bytes());
            return Some(&scratch[..]);
        }
        if wire_pkt.len() < 4 {
            return None;
        }
        let hdr = u32::from_le_bytes(wire_pkt[0..4].try_into().ok()?);
        let std_type = if hdr == self.h3 {
            3u32
        } else if hdr == self.h4 {
            4u32
        } else {
            return None; // Junk packet or unrelated noise
        };
        scratch.clear();
        scratch.extend_from_slice(wire_pkt);
        scratch[0..4].copy_from_slice(&std_type.to_le_bytes());
        Some(&scratch[..])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amneziawg_outbound_and_inbound_round_trip_all_packet_types() {
        let awg = AwgParams {
            jc: 4,
            jmin: 30,
            jmax: 90,
            s1: 24,
            s2: 36,
            h1: 1001,
            h2: 2002,
            h3: 3003,
            h4: 4004,
        };
        awg.validate().unwrap();
        assert!(awg.is_active());

        let junk = awg.generate_junk_packets();
        assert_eq!(junk.len(), 4);
        assert!(junk.iter().all(|j| (30..=90).contains(&j.len())));

        let mut tx = Vec::new();
        let mut rx = Vec::new();

        // Type 1: Handshake Init (148 bytes)
        let mut init = vec![0xAA; WG_INIT_LEN];
        init[0..4].copy_from_slice(&1u32.to_le_bytes());
        let wire = awg.transform_outbound(&init, &mut tx);
        assert_eq!(wire.len(), WG_INIT_LEN + 24);
        let decoded = awg.transform_inbound(wire, &mut rx).unwrap();
        assert_eq!(decoded, init.as_slice());

        // Type 2: Handshake Response (92 bytes)
        let mut resp = vec![0xBB; WG_RESP_LEN];
        resp[0..4].copy_from_slice(&2u32.to_le_bytes());
        let wire = awg.transform_outbound(&resp, &mut tx);
        assert_eq!(wire.len(), WG_RESP_LEN + 36);
        let decoded = awg.transform_inbound(wire, &mut rx).unwrap();
        assert_eq!(decoded, resp.as_slice());

        // Type 4: Transport Data
        let mut data = vec![0xCC; 120];
        data[0..4].copy_from_slice(&4u32.to_le_bytes());
        let wire = awg.transform_outbound(&data, &mut tx);
        assert_eq!(wire.len(), 120);
        assert_eq!(u32::from_le_bytes(wire[0..4].try_into().unwrap()), 4004);
        let decoded = awg.transform_inbound(wire, &mut rx).unwrap();
        assert_eq!(decoded, data.as_slice());

        // Junk packet is cleanly dropped as None.
        assert!(awg.transform_inbound(&junk[0], &mut rx).is_none());
    }
}

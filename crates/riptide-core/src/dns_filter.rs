//! Built-in zero-latency local DNS Ad/Tracker/Malware filter and DNS wire helpers.
//!
//! Parses standard RFC 1035 DNS queries from IPv4/UDP port-53 packets and
//! synthesizes instant local `NXDOMAIN` replies (< 0.1 ms, zero external round
//! trips) for blocked ad, tracker, telemetry, or malware domains. Also extracts
//! IPv4 A records from inbound DNS responses so Domain Bypass rules route whole
//! TCP/QUIC connections direct from the very first SYN packet.

use crate::packet::{self, PROTO_UDP};
use crate::rules::DnsFilterMode;
use std::net::Ipv4Addr;

/// Curated high-signal malware/phishing/cryptojacking suffixes.
const MALWARE_SUFFIXES: &[&str] = &[
    "coinhive.com",
    "coin-hive.com",
    "cryptoloot.pro",
    "jsecoin.com",
    "minero.cc",
    "authedmine.com",
    "malware.testcategory.com",
    "phishing.testcategory.com",
    "eicar.org",
];

/// Curated ad, telemetry, and tracker domain suffixes chosen to never break
/// core apps (Discord voice/chat, YouTube playback, Windows Update, gaming).
const AD_TRACKER_SUFFIXES: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "ads-twitter.com",
    "analytics.tiktok.com",
    "ads.tiktok.com",
    "log-va.tiktokv.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "criteo.net",
    "scorecardresearch.com",
    "quantserve.com",
    "adnxs.com",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "amazon-adsystem.com",
    "advertising.com",
    "moatads.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "amplitude.com",
    "bugsnag.com",
    "app-measurement.com",
    "flurry.com",
    "adsrvr.org",
    "casalemedia.com",
    "demdex.net",
    "krxd.net",
    "branch.io",
    "appsflyer.com",
    "adjust.com",
    "telemetry.nvidia.com",
    "events.gfe.nvidia.com",
];

/// Match `host` against a suffix or wildcard pattern (case-insensitive).
pub fn domain_matches_suffix(host: &str, suffix: &str) -> bool {
    let h = host.trim_end_matches('.').to_ascii_lowercase();
    let s = suffix.trim().trim_start_matches("*.").trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || h.is_empty() {
        return false;
    }
    h == s || (h.len() > s.len() && h.ends_with(&s) && h.as_bytes()[h.len() - s.len() - 1] == b'.')
}

/// Returns true if `domain` should be blocked locally under `mode`.
pub fn is_blocked_domain(domain: &str, mode: DnsFilterMode) -> bool {
    match mode {
        DnsFilterMode::Off => false,
        DnsFilterMode::Malware => MALWARE_SUFFIXES.iter().any(|s| domain_matches_suffix(domain, s)),
        DnsFilterMode::AdsAndTrackers => {
            MALWARE_SUFFIXES.iter().any(|s| domain_matches_suffix(domain, s))
                || AD_TRACKER_SUFFIXES.iter().any(|s| domain_matches_suffix(domain, s))
        }
    }
}

/// Extract the lowercase query domain name from a raw DNS message payload (UDP payload).
pub fn extract_dns_qname(dns: &[u8]) -> Option<String> {
    if dns.len() < 13 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut off = 12usize;
    let mut out = String::with_capacity(64);
    for _ in 0..64 {
        let len = *dns.get(off)? as usize;
        if len == 0 {
            return (!out.is_empty()).then_some(out);
        }
        // Reject compression pointers in the question section.
        if (len & 0xC0) != 0 || off + 1 + len > dns.len() {
            return None;
        }
        let label = std::str::from_utf8(&dns[off + 1..off + 1 + len]).ok()?;
        if !out.is_empty() {
            out.push('.');
        }
        out.push_str(&label.to_ascii_lowercase());
        off += 1 + len;
    }
    None
}

/// Extract the query domain from a full IPv4/UDP port-53 packet.
pub fn extract_v4_udp_dns_qname(pkt: &[u8]) -> Option<String> {
    let h = packet::parse_v4(pkt)?;
    if h.proto != PROTO_UDP || h.fragment {
        return None;
    }
    let (_, dp) = h.ports?;
    if dp != 53 || h.total_len < h.ihl + 8 + 13 {
        return None;
    }
    extract_dns_qname(&pkt[h.ihl + 8..h.total_len])
}

/// Synthesize a valid RFC-compliant IPv4/UDP `NXDOMAIN` response packet ready for
/// immediate WinDivert inbound injection back to the querying local app.
pub fn build_nxdomain_reply_v4(query_pkt: &[u8]) -> Option<Vec<u8>> {
    let h = packet::parse_v4(query_pkt)?;
    if h.proto != PROTO_UDP || h.fragment {
        return None;
    }
    let (sp, dp) = h.ports?;
    if dp != 53 || h.total_len < h.ihl + 8 + 13 {
        return None;
    }
    let q = &query_pkt[h.ihl + 8..h.total_len];
    // Find end of first question (QNAME + QTYPE(2) + QCLASS(2)).
    let mut off = 12usize;
    while off < q.len() {
        let len = q[off] as usize;
        if len == 0 {
            off += 1;
            break;
        }
        if (len & 0xC0) != 0 || off + 1 + len >= q.len() {
            return None;
        }
        off += 1 + len;
    }
    if off + 4 > q.len() {
        return None;
    }
    let q_end = off + 4;
    let mut dns_resp = Vec::with_capacity(q_end);
    dns_resp.extend_from_slice(&q[..q_end]);
    // Set QR=1 (response), preserve RD, set RA=1, RCODE=3 (NXDOMAIN).
    dns_resp[2] = 0x80 | (q[2] & 0x01);
    dns_resp[3] = 0x83;
    // QDCOUNT = 1, ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0.
    dns_resp[4..12].copy_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]);

    let total_len = 20 + 8 + dns_resp.len();
    let mut resp = vec![0u8; 28];
    resp[0] = 0x45;
    resp[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    resp[6] = 0x40;
    resp[8] = 64;
    resp[9] = PROTO_UDP;
    // Swap src and dst IPs and UDP ports.
    packet::set_src_v4(&mut resp, h.dst);
    packet::set_dst_v4(&mut resp, h.src);
    resp[20..22].copy_from_slice(&dp.to_be_bytes());
    resp[22..24].copy_from_slice(&sp.to_be_bytes());
    resp[24..26].copy_from_slice(&((8 + dns_resp.len()) as u16).to_be_bytes());
    resp.extend_from_slice(&dns_resp);
    packet::fix_checksums_v4(&mut resp)?;
    Some(resp)
}

/// Extract `(qname, Vec<Ipv4Addr>)` A-record answers from a standard DNS response
/// payload so `DomainBypassCache` learns IP addresses for bypassed domains.
pub fn extract_dns_response_a_records(dns: &[u8]) -> Option<(String, Vec<Ipv4Addr>)> {
    if dns.len() < 12 || (dns[2] & 0x80) == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]) as usize;
    let ancount = u16::from_be_bytes([dns[6], dns[7]]) as usize;
    if qdcount == 0 || ancount == 0 {
        return None;
    }
    let qname = extract_dns_qname(dns)?;
    let mut off = 12usize;
    for _ in 0..qdcount {
        off = skip_dns_name(dns, off)?;
        off = off.checked_add(4)?;
        if off > dns.len() {
            return None;
        }
    }
    let mut ips = Vec::new();
    for _ in 0..ancount.min(32) {
        off = skip_dns_name(dns, off)?;
        if off + 10 > dns.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns[off], dns[off + 1]]);
        let rclass = u16::from_be_bytes([dns[off + 2], dns[off + 3]]);
        let rdlen = u16::from_be_bytes([dns[off + 8], dns[off + 9]]) as usize;
        off += 10;
        if off + rdlen > dns.len() {
            break;
        }
        if rtype == 1 && rclass == 1 && rdlen == 4 {
            ips.push(Ipv4Addr::new(dns[off], dns[off + 1], dns[off + 2], dns[off + 3]));
        }
        off += rdlen;
    }
    Some((qname, ips))
}

fn skip_dns_name(dns: &[u8], mut off: usize) -> Option<usize> {
    for _ in 0..64 {
        let len = *dns.get(off)? as usize;
        if len == 0 {
            return Some(off + 1);
        }
        if (len & 0xC0) == 0xC0 {
            return (off + 2 <= dns.len()).then_some(off + 2);
        }
        off = off.checked_add(1 + len)?;
        if off > dns.len() {
            return None;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::warp;

    #[test]
    fn extracts_qname_blocks_ad_domain_and_builds_valid_nxdomain_reply() {
        let q = warp::dns_query(
            Ipv4Addr::new(192, 168, 1, 20),
            Ipv4Addr::new(1, 1, 1, 1),
            "stats.doubleclick.net",
        );
        let name = extract_v4_udp_dns_qname(&q).unwrap();
        assert_eq!(name, "stats.doubleclick.net");
        assert!(!is_blocked_domain(&name, DnsFilterMode::Off));
        assert!(!is_blocked_domain(&name, DnsFilterMode::Malware));
        assert!(is_blocked_domain(&name, DnsFilterMode::AdsAndTrackers));
        assert!(!is_blocked_domain("discord.com", DnsFilterMode::AdsAndTrackers));

        let reply = build_nxdomain_reply_v4(&q).unwrap();
        assert!(packet::verify_checksums_v4(&reply));
        let h = packet::parse_v4(&reply).unwrap();
        assert_eq!(h.src, Ipv4Addr::new(1, 1, 1, 1));
        assert_eq!(h.dst, Ipv4Addr::new(192, 168, 1, 20));
        assert_eq!(h.ports, Some((53, 40053)));
        assert_eq!(reply[h.ihl + 8 + 3] & 0x0F, 3, "RCODE must be NXDOMAIN (3)");
    }

    #[test]
    fn extracts_a_records_from_dns_response() {
        // Minimal DNS response for "bank.example" -> 93.184.216.34
        let mut msg = vec![
            0x12, 0x34, 0x81, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        ];
        msg.extend_from_slice(&[4, b'b', b'a', b'n', b'k', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0, 0, 1, 0, 1]);
        // Answer: pointer to offset 12 (0xC00C), TYPE A, CLASS IN, TTL 60, RDLEN 4, IP
        msg.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]);
        let (q, ips) = extract_dns_response_a_records(&msg).unwrap();
        assert_eq!(q, "bank.example");
        assert_eq!(ips, vec![Ipv4Addr::new(93, 184, 216, 34)]);
    }
}

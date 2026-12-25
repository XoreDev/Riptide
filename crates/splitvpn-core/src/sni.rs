//! Zero-copy TLS ClientHello SNI extractor & domain-bypass IP learning cache.
//!
//! Enables domain-level bypass rules (e.g. `*.bank.com`, `netflix.com`) inside
//! protected browsers cleanly across TCP, TLS 1.3, and QUIC/HTTP3.

use crate::dns_filter::domain_matches_suffix;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

const BYPASS_IP_TTL: Duration = Duration::from_secs(600);
const BYPASS_IP_CAP: usize = 2048;

/// Zero-copy TLS ClientHello Server Name Indication (SNI) extractor.
/// Returns `Some(hostname)` when `tcp_payload` starts with a valid TLS Handshake
/// ClientHello containing an SNI extension (type `0x0000`).
pub fn extract_tls_sni(tcp_payload: &[u8]) -> Option<&str> {
    // TLS record header: type(1)=0x16, version(2), length(2)
    if tcp_payload.len() < 43 || tcp_payload[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([tcp_payload[3], tcp_payload[4]]) as usize;
    let body = tcp_payload.get(5..5 + rec_len.min(tcp_payload.len() - 5))?;
    // Handshake header: msg_type(1)=0x01 (ClientHello), len(3)
    if body.len() < 38 || body[0] != 0x01 {
        return None;
    }
    // Skip handshake hdr(4) + client_version(2) + random(32) = 38
    let mut off = 38usize;
    let sid_len = *body.get(off)? as usize;
    off = off.checked_add(1 + sid_len)?;
    let cs_len = u16::from_be_bytes([*body.get(off)?, *body.get(off + 1)?]) as usize;
    off = off.checked_add(2 + cs_len)?;
    let comp_len = *body.get(off)? as usize;
    off = off.checked_add(1 + comp_len)?;
    if off + 2 > body.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([body[off], body[off + 1]]) as usize;
    off += 2;
    let ext_end = (off + ext_total).min(body.len());
    while off + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[off], body[off + 1]]);
        let ext_len = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
        off += 4;
        if off + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            // ServerNameList: list_len(2), name_type(1)=0x00 (host_name), name_len(2), bytes
            let name_type = body[off + 2];
            let name_len = u16::from_be_bytes([body[off + 3], body[off + 4]]) as usize;
            if name_type == 0x00 && 5 + name_len <= ext_len {
                return std::str::from_utf8(&body[off + 5..off + 5 + name_len]).ok();
            }
        }
        off += ext_len;
    }
    None
}

/// Returns true if `host` matches any user-configured domain bypass pattern.
pub fn matches_bypass_domains(host: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|p| domain_matches_suffix(host, p))
}

/// Bounded TTL cache of IPv4 addresses learned from DNS lookups of bypassed
/// domains so TCP SYN and QUIC Initial packets route direct from packet #1.
#[derive(Default)]
pub struct DomainBypassCache {
    patterns: Vec<String>,
    ips: HashMap<Ipv4Addr, Instant>,
}

impl DomainBypassCache {
    pub fn set_patterns(&mut self, patterns: Vec<String>) {
        self.patterns = patterns;
        if self.patterns.is_empty() {
            self.ips.clear();
        }
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn matches_domain(&self, host: &str) -> bool {
        matches_bypass_domains(host, &self.patterns)
    }

    pub fn learn_ip(&mut self, ip: Ipv4Addr, now: Instant) {
        if self.ips.len() >= BYPASS_IP_CAP {
            self.ips.retain(|_, t| now.saturating_duration_since(*t) < BYPASS_IP_TTL);
            if self.ips.len() >= BYPASS_IP_CAP {
                self.ips.clear();
            }
        }
        self.ips.insert(ip, now);
    }

    pub fn should_bypass_ip(&self, ip: Ipv4Addr, now: Instant) -> bool {
        self.ips
            .get(&ip)
            .is_some_and(|&t| now.saturating_duration_since(t) < BYPASS_IP_TTL)
    }

    pub fn sweep(&mut self, now: Instant) {
        self.ips.retain(|_, t| now.saturating_duration_since(*t) < BYPASS_IP_TTL);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_sni_from_valid_tls_client_hello_and_ignores_non_tls() {
        let host = b"portal.mybank.com";
        let mut sni_ext = Vec::new();
        let list_len = (1 + 2 + host.len()) as u16;
        sni_ext.extend_from_slice(&0u16.to_be_bytes()); // ext_type = SNI
        sni_ext.extend_from_slice(&(2 + list_len).to_be_bytes());
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host);

        let mut ch = Vec::new();
        ch.extend_from_slice(&[0x03, 0x03]); // TLS 1.2 legacy version
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0); // session_id len
        ch.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        ch.extend_from_slice(&[0x13, 0x01]);
        ch.push(1); // compression len
        ch.push(0);
        ch.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        ch.extend_from_slice(&sni_ext);

        let mut hs = vec![0x01, 0x00];
        hs.extend_from_slice(&(ch.len() as u16).to_be_bytes());
        hs.extend_from_slice(&ch);

        let mut rec = vec![0x16, 0x03, 0x01];
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);

        assert_eq!(extract_tls_sni(&rec), Some("portal.mybank.com"));
        assert_eq!(extract_tls_sni(b"GET / HTTP/1.1\r\n\r\n"), None);
        assert!(matches_bypass_domains("portal.mybank.com", &["*.mybank.com".into()]));
    }

    #[test]
    fn domain_bypass_cache_learns_and_expires_ips() {
        let mut c = DomainBypassCache::default();
        c.set_patterns(vec!["*.bank.ae".into()]);
        let now = Instant::now();
        let ip = Ipv4Addr::new(93, 184, 216, 34);
        assert!(c.matches_domain("online.bank.ae"));
        c.learn_ip(ip, now);
        assert!(c.should_bypass_ip(ip, now + Duration::from_secs(10)));
        assert!(!c.should_bypass_ip(ip, now + Duration::from_secs(700)));
    }
}

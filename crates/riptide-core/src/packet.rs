//! Minimal IPv4 / IPv6 header parsing plus the rewrites the NAT needs.

use std::net::{Ipv4Addr, Ipv6Addr};

pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

const TCP_SYN: u8 = 0x02;
const TCP_FIN: u8 = 0x01;
const TCP_RST: u8 = 0x04;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4 {
    pub ihl: usize,
    pub total_len: usize,
    pub proto: u8,
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    /// True for any fragment (MF set or offset != 0).
    pub fragment: bool,
    /// (src port, dst port) for unfragmented TCP/UDP.
    pub ports: Option<(u16, u16)>,
    pub tcp_flags: u8,
}

impl V4 {
    pub fn is_syn(&self) -> bool {
        self.proto == PROTO_TCP && self.tcp_flags & TCP_SYN != 0
    }
    pub fn is_fin_or_rst(&self) -> bool {
        self.proto == PROTO_TCP && self.tcp_flags & (TCP_FIN | TCP_RST) != 0
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V6 {
    pub next_header: u8,
    pub src: Ipv6Addr,
    pub dst: Ipv6Addr,
    pub l4_offset: usize,
    /// Ports when TCP/UDP is reached cleanly (after walking any extension headers).
    pub ports: Option<(u16, u16)>,
    pub tcp_flags: u8,
}

impl V6 {
    pub fn is_syn(&self) -> bool {
        self.next_header == PROTO_TCP && self.tcp_flags & TCP_SYN != 0
    }
    pub fn is_fin_or_rst(&self) -> bool {
        self.next_header == PROTO_TCP && self.tcp_flags & (TCP_FIN | TCP_RST) != 0
    }
}

pub enum Parsed {
    V4(V4),
    V6(V6),
}

fn be16(b: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([b[at], b[at + 1]])
}

pub fn parse(pkt: &[u8]) -> Option<Parsed> {
    match pkt.first()? >> 4 {
        4 => parse_v4(pkt).map(Parsed::V4),
        6 => parse_v6(pkt).map(Parsed::V6),
        _ => None,
    }
}

pub fn parse_v4(pkt: &[u8]) -> Option<V4> {
    if pkt.len() < 20 || pkt[0] >> 4 != 4 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0f) as usize) * 4;
    let total_len = be16(pkt, 2) as usize;
    if ihl < 20 || total_len < ihl || total_len > pkt.len() {
        return None;
    }
    let frag = be16(pkt, 6);
    let fragment = frag & 0x2000 != 0 || frag & 0x1fff != 0;
    let proto = pkt[9];
    let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
    let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
    let mut ports = None;
    let mut tcp_flags = 0;
    if !fragment {
        let l4 = &pkt[ihl..total_len];
        match proto {
            PROTO_TCP if l4.len() >= 20 => {
                ports = Some((be16(l4, 0), be16(l4, 2)));
                tcp_flags = l4[13];
            }
            PROTO_UDP if l4.len() >= 8 => ports = Some((be16(l4, 0), be16(l4, 2))),
            _ => {}
        }
    }
    Some(V4 { ihl, total_len, proto, src, dst, fragment, ports, tcp_flags })
}

pub fn parse_v6(pkt: &[u8]) -> Option<V6> {
    if pkt.len() < 40 || pkt[0] >> 4 != 6 {
        return None;
    }
    let src = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[8..24]).ok()?);
    let dst = Ipv6Addr::from(<[u8; 16]>::try_from(&pkt[24..40]).ok()?);
    let mut next_header = pkt[6];
    let mut offset = 40usize;
    for _ in 0..8 {
        match next_header {
            // Hop-by-Hop (0), Routing (43), Destination Options (60): length = (hdr_ext_len + 1) * 8
            0 | 43 | 60 => {
                if offset + 8 > pkt.len() {
                    return None;
                }
                let next = pkt[offset];
                let len = (pkt[offset + 1] as usize + 1) * 8;
                if offset + len > pkt.len() {
                    return None;
                }
                next_header = next;
                offset += len;
            }
            // Fragment header (44): fixed 8 bytes; offset is top 13 bits of bytes [2..4]
            44 => {
                if offset + 8 > pkt.len() {
                    return None;
                }
                let next = pkt[offset];
                let frag_off = be16(pkt, offset + 2) >> 3;
                next_header = next;
                offset += 8;
                if frag_off != 0 {
                    return Some(V6 { next_header, src, dst, l4_offset: offset, ports: None, tcp_flags: 0 });
                }
            }
            // Authentication Header (51): length = (payload_len + 2) * 4
            51 => {
                if offset + 8 > pkt.len() {
                    return None;
                }
                let next = pkt[offset];
                let len = (pkt[offset + 1] as usize + 2) * 4;
                if offset + len > pkt.len() {
                    return None;
                }
                next_header = next;
                offset += len;
            }
            _ => break,
        }
    }
    let l4 = &pkt[offset..];
    let mut tcp_flags = 0;
    let ports = match next_header {
        PROTO_TCP if l4.len() >= 20 => {
            tcp_flags = l4[13];
            Some((be16(l4, 0), be16(l4, 2)))
        }
        PROTO_TCP | PROTO_UDP if l4.len() >= 4 => Some((be16(l4, 0), be16(l4, 2))),
        _ => None,
    };
    Some(V6 { next_header, src, dst, l4_offset: offset, ports, tcp_flags })
}

#[inline]
fn rfc1624_update_ipv6(mut old_sum: u16, old_ip: Ipv6Addr, new_ip: Ipv6Addr) -> u16 {
    let o = old_ip.octets();
    let n = new_ip.octets();
    for i in (0..16).step_by(2) {
        let ow = u16::from_be_bytes([o[i], o[i + 1]]);
        let nw = u16::from_be_bytes([n[i], n[i + 1]]);
        if ow != nw {
            old_sum = rfc1624_update_word(old_sum, ow, nw);
        }
    }
    old_sum
}

/// Rewrite IPv6 `src` and/or `dst` in place and update TCP/UDP checksum in O(1)
/// via RFC 1624 incremental math (used for native Dual-Stack IPv6 tunneling).
pub fn rewrite_ips_incremental_v6(
    pkt: &mut [u8],
    new_src: Option<Ipv6Addr>,
    new_dst: Option<Ipv6Addr>,
) -> Option<()> {
    let h = parse_v6(pkt)?;
    let csum_off = match h.next_header {
        PROTO_TCP if pkt.len() >= h.l4_offset + 18 => Some(h.l4_offset + 16),
        PROTO_UDP if pkt.len() >= h.l4_offset + 8 => Some(h.l4_offset + 6),
        _ => None,
    };
    let mut l4_sum = csum_off.map(|off| be16(pkt, off));
    if let Some(ns) = new_src {
        if let Some(ref mut s) = l4_sum {
            *s = rfc1624_update_ipv6(*s, h.src, ns);
        }
        pkt[8..24].copy_from_slice(&ns.octets());
    }
    if let Some(nd) = new_dst {
        if let Some(ref mut s) = l4_sum {
            *s = rfc1624_update_ipv6(*s, h.dst, nd);
        }
        pkt[24..40].copy_from_slice(&nd.octets());
    }
    if let (Some(off), Some(mut s)) = (csum_off, l4_sum) {
        if h.next_header == PROTO_UDP && s == 0 {
            s = 0xffff;
        }
        pkt[off..off + 2].copy_from_slice(&s.to_be_bytes());
    }
    Some(())
}

/// One's-complement sum of 16-bit words (not folded).
fn sum16(data: &[u8], mut acc: u32) -> u32 {
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        acc += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        acc += (*last as u32) << 8;
    }
    acc
}

fn fold(mut acc: u32) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    !(acc as u16)
}

/// Recompute the IPv4 header checksum and, for unfragmented TCP/UDP, the
/// transport checksum.
pub fn fix_checksums_v4(pkt: &mut [u8]) -> Option<()> {
    let h = parse_v4(pkt)?;
    pkt[10] = 0;
    pkt[11] = 0;
    let c = fold(sum16(&pkt[..h.ihl], 0));
    pkt[10..12].copy_from_slice(&c.to_be_bytes());

    if h.fragment {
        return Some(());
    }
    let off = match h.proto {
        PROTO_TCP => 16,
        PROTO_UDP => 6,
        _ => return Some(()),
    };
    let l4_len = h.total_len - h.ihl;
    if l4_len < off + 2 {
        return None;
    }
    let l4 = &mut pkt[h.ihl..h.total_len];
    l4[off] = 0;
    l4[off + 1] = 0;
    let mut acc = sum16(&h.src.octets(), 0);
    acc = sum16(&h.dst.octets(), acc);
    acc += h.proto as u32;
    acc += l4_len as u32;
    acc = sum16(l4, acc);
    let mut c = fold(acc);
    if h.proto == PROTO_UDP && c == 0 {
        c = 0xffff;
    }
    l4[off..off + 2].copy_from_slice(&c.to_be_bytes());
    Some(())
}

pub fn set_src_v4(pkt: &mut [u8], ip: Ipv4Addr) {
    pkt[12..16].copy_from_slice(&ip.octets());
}

pub fn set_dst_v4(pkt: &mut [u8], ip: Ipv4Addr) {
    pkt[16..20].copy_from_slice(&ip.octets());
}

/// RFC 1624 O(1) incremental 16-bit one's-complement checksum adjustment for
/// replacing `old_w` with `new_w` in a packet with valid checksum `old_sum`.
#[inline]
fn rfc1624_update_word(old_sum: u16, old_w: u16, new_w: u16) -> u16 {
    let mut sum = (!old_sum as u32) + ((!old_w as u32) & 0xffff) + (new_w as u32);
    sum = (sum & 0xffff) + (sum >> 16);
    sum = (sum & 0xffff) + (sum >> 16);
    !(sum as u16)
}

#[inline]
fn rfc1624_update_ipv4(old_sum: u16, old_ip: Ipv4Addr, new_ip: Ipv4Addr) -> u16 {
    let o = old_ip.octets();
    let n = new_ip.octets();
    let s1 = rfc1624_update_word(old_sum, u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([n[0], n[1]]));
    rfc1624_update_word(s1, u16::from_be_bytes([o[2], o[3]]), u16::from_be_bytes([n[2], n[3]]))
}

/// Rewrite IPv4 `src` and/or `dst` and update IPv4 + TCP/UDP checksums in O(1)
/// using RFC 1624 incremental math (zero payload scan). Caller guarantees the
/// input packet already has RFC-valid checksums (true for all inbound tunnel
/// packets coming off the remote wire).
pub fn rewrite_ips_incremental_v4(
    pkt: &mut [u8],
    new_src: Option<Ipv4Addr>,
    new_dst: Option<Ipv4Addr>,
) -> Option<()> {
    let h = parse_v4(pkt)?;
    let mut ip_sum = be16(pkt, 10);
    let mut l4_delta: Option<(usize, u16)> = if !h.fragment {
        match h.proto {
            PROTO_TCP if h.total_len - h.ihl >= 18 => {
                let off = h.ihl + 16;
                Some((off, be16(pkt, off)))
            }
            PROTO_UDP if h.total_len - h.ihl >= 8 => {
                let off = h.ihl + 6;
                let cur = be16(pkt, off);
                if cur == 0 { None } else { Some((off, cur)) }
            }
            _ => None,
        }
    } else {
        None
    };

    if let Some(ns) = new_src
        && ns != h.src
    {
        pkt[12..16].copy_from_slice(&ns.octets());
        ip_sum = rfc1624_update_ipv4(ip_sum, h.src, ns);
        if let Some((_, ref mut s)) = l4_delta {
            *s = rfc1624_update_ipv4(*s, h.src, ns);
        }
    }
    if let Some(nd) = new_dst
        && nd != h.dst
    {
        pkt[16..20].copy_from_slice(&nd.octets());
        ip_sum = rfc1624_update_ipv4(ip_sum, h.dst, nd);
        if let Some((_, ref mut s)) = l4_delta {
            *s = rfc1624_update_ipv4(*s, h.dst, nd);
        }
    }

    pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());
    if let Some((off, mut s)) = l4_delta {
        if h.proto == PROTO_UDP && s == 0 {
            s = 0xffff;
        }
        pkt[off..off + 2].copy_from_slice(&s.to_be_bytes());
    }
    Some(())
}

/// Reusable zero-allocation scratch slab for [`split_v4_into`] on the hot TX path.
#[derive(Default)]
pub struct SplitScratch {
    pub buf: Vec<u8>,
    pub ranges: Vec<(usize, usize)>,
}

/// Zero-allocation version of [`split_v4`]: writes segmented/fragmented packets
/// into `scratch.buf` and records each `(start, end)` slice in `scratch.ranges`.
pub fn split_v4_into(pkt: &[u8], mtu: usize, scratch: &mut SplitScratch) -> bool {
    scratch.buf.clear();
    scratch.ranges.clear();
    let Some(h) = parse_v4(pkt) else { return false };
    if h.total_len <= mtu {
        return false;
    }
    if h.proto == PROTO_TCP && !h.fragment {
        let l4 = &pkt[h.ihl..h.total_len];
        if l4.len() < 20 {
            return false;
        }
        let data_off = ((l4[12] >> 4) as usize) * 4;
        let hdr = h.ihl + data_off;
        let Some(mss) = mtu.checked_sub(hdr).filter(|m| *m >= 8) else { return false };
        if hdr >= h.total_len {
            return false;
        }
        let payload = &pkt[hdr..h.total_len];
        let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
        let id = be16(pkt, 4);
        let flags = l4[13];
        let total_chunks = payload.len().div_ceil(mss);
        let last = total_chunks - 1;
        for (i, c) in payload.chunks(mss).enumerate() {
            let start = scratch.buf.len();
            scratch.buf.extend_from_slice(&pkt[..hdr]);
            scratch.buf.extend_from_slice(c);
            let end = scratch.buf.len();
            let p = &mut scratch.buf[start..end];
            p[2..4].copy_from_slice(&((hdr + c.len()) as u16).to_be_bytes());
            p[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
            let t = h.ihl;
            let s = seq.wrapping_add((i * mss) as u32);
            p[t + 4..t + 8].copy_from_slice(&s.to_be_bytes());
            p[t + 13] = if i == last { flags } else { flags & !(TCP_FIN | 0x08) };
            if fix_checksums_v4(p).is_none() {
                scratch.buf.clear();
                scratch.ranges.clear();
                return false;
            }
            scratch.ranges.push((start, end));
        }
        return true;
    }

    let Some(avail) = mtu.checked_sub(h.ihl) else { return false };
    let step = (avail / 8) * 8;
    if step == 0 {
        return false;
    }
    let frag = be16(pkt, 6);
    let base_off = ((frag & 0x1fff) as usize) * 8;
    let orig_mf = frag & 0x2000 != 0;
    let body = &pkt[h.ihl..h.total_len];
    let total_chunks = body.len().div_ceil(step);
    let last = total_chunks - 1;
    for (i, c) in body.chunks(step).enumerate() {
        let start = scratch.buf.len();
        scratch.buf.extend_from_slice(&pkt[..h.ihl]);
        scratch.buf.extend_from_slice(c);
        let end = scratch.buf.len();
        let p = &mut scratch.buf[start..end];
        p[2..4].copy_from_slice(&((h.ihl + c.len()) as u16).to_be_bytes());
        let off = (base_off + i * step) / 8;
        let mf = i != last || orig_mf;
        let f = (off as u16 & 0x1fff) | if mf { 0x2000 } else { 0 };
        p[6..8].copy_from_slice(&f.to_be_bytes());
        p[10] = 0;
        p[11] = 0;
        let csum = fold(sum16(&p[..h.ihl], 0));
        p[10..12].copy_from_slice(&csum.to_be_bytes());
        scratch.ranges.push((start, end));
    }
    true
}

/// Lower the MSS option of a TCP SYN to `max_mss`. Returns true when changed.
/// The caller must fix checksums afterwards.
pub fn clamp_mss_v4(pkt: &mut [u8], max_mss: u16) -> bool {
    let Some(h) = parse_v4(pkt) else { return false };
    if !h.is_syn() || h.fragment {
        return false;
    }
    let l4 = &mut pkt[h.ihl..h.total_len];
    let data_off = ((l4[12] >> 4) as usize) * 4;
    if data_off < 20 || data_off > l4.len() {
        return false;
    }
    let mut i = 20;
    while i < data_off {
        match l4[i] {
            0 => break,
            1 => i += 1,
            kind => {
                if i + 1 >= data_off {
                    break;
                }
                let len = l4[i + 1] as usize;
                if len < 2 || i + len > data_off {
                    break;
                }
                if kind == 2 && len == 4 {
                    let mss = be16(l4, i + 2);
                    if mss > max_mss {
                        l4[i + 2..i + 4].copy_from_slice(&max_mss.to_be_bytes());
                        return true;
                    }
                    return false;
                }
                i += len;
            }
        }
    }
    false
}

/// Returns `true` iff `split_v4(pkt, mtu)` is guaranteed to take the TCP
/// segmentation path (which recomputes IPv4 + TCP checksums on every emitted
/// segment). Always returns `false` for UDP (whose transport checksum must be
/// computed BEFORE IP fragmentation so it travels in fragment 0).
pub fn will_tcp_segment_v4(pkt: &[u8], mtu: usize) -> bool {
    let Some(h) = parse_v4(pkt) else { return false };
    if h.total_len <= mtu || h.proto != PROTO_TCP || h.fragment {
        return false;
    }
    let l4 = &pkt[h.ihl..h.total_len];
    if l4.len() < 20 {
        return false;
    }
    let data_off = ((l4[12] >> 4) as usize) * 4;
    if data_off < 20 || data_off > l4.len() {
        return false;
    }
    let hdr = h.ihl + data_off;
    mtu.checked_sub(hdr).is_some_and(|mss| mss >= 8) && h.total_len > hdr
}

/// Split an IPv4 packet larger than `mtu` into packets that fit.
/// Windows hands WinDivert TCP "super-packets" (segmentation offload) much
/// larger than the MTU; the tunnel peer drops those. TCP is re-segmented
/// (sequence numbers advanced, FIN/PSH only on the last piece); anything else
/// is IP-fragmented. Returns None when the packet already fits.
/// Expects valid checksums on input; every output has valid checksums.
pub fn split_v4(pkt: &[u8], mtu: usize) -> Option<Vec<Vec<u8>>> {
    let h = parse_v4(pkt)?;
    if h.total_len <= mtu {
        return None;
    }
    if h.proto == PROTO_TCP && !h.fragment {
        let l4 = &pkt[h.ihl..h.total_len];
        let data_off = ((l4[12] >> 4) as usize) * 4;
        let hdr = h.ihl + data_off;
        let mss = mtu.checked_sub(hdr).filter(|m| *m >= 8)?;
        let payload = &pkt[hdr..h.total_len];
        let seq = u32::from_be_bytes(l4[4..8].try_into().ok()?);
        let id = be16(pkt, 4);
        let flags = l4[13];
        let chunks: Vec<&[u8]> = payload.chunks(mss).collect();
        let last = chunks.len() - 1;
        let mut out = Vec::with_capacity(chunks.len());
        for (i, c) in chunks.into_iter().enumerate() {
            let mut p = Vec::with_capacity(hdr + c.len());
            p.extend_from_slice(&pkt[..hdr]);
            p.extend_from_slice(c);
            p[2..4].copy_from_slice(&((hdr + c.len()) as u16).to_be_bytes());
            p[4..6].copy_from_slice(&id.wrapping_add(i as u16).to_be_bytes());
            let t = h.ihl;
            let s = seq.wrapping_add((i * mss) as u32);
            p[t + 4..t + 8].copy_from_slice(&s.to_be_bytes());
            p[t + 13] = if i == last { flags } else { flags & !(TCP_FIN | 0x08) };
            fix_checksums_v4(&mut p)?;
            out.push(p);
        }
        return Some(out);
    }
    // IP fragmentation (fragment payloads are multiples of 8 bytes).
    let step = (mtu.checked_sub(h.ihl)? / 8) * 8;
    if step == 0 {
        return None;
    }
    let frag = be16(pkt, 6);
    let base_off = ((frag & 0x1fff) as usize) * 8;
    let orig_mf = frag & 0x2000 != 0;
    let body = &pkt[h.ihl..h.total_len];
    let chunks: Vec<&[u8]> = body.chunks(step).collect();
    let last = chunks.len() - 1;
    let mut out = Vec::with_capacity(chunks.len());
    for (i, c) in chunks.into_iter().enumerate() {
        let mut p = Vec::with_capacity(h.ihl + c.len());
        p.extend_from_slice(&pkt[..h.ihl]);
        p.extend_from_slice(c);
        p[2..4].copy_from_slice(&((h.ihl + c.len()) as u16).to_be_bytes());
        let off = (base_off + i * step) / 8;
        let mf = i != last || orig_mf;
        let f = (off as u16 & 0x1fff) | if mf { 0x2000 } else { 0 };
        p[6..8].copy_from_slice(&f.to_be_bytes());
        // Header checksum only; the transport checksum travels in fragment 0.
        p[10] = 0;
        p[11] = 0;
        let c = fold(sum16(&p[..h.ihl], 0));
        p[10..12].copy_from_slice(&c.to_be_bytes());
        out.push(p);
    }
    Some(out)
}

#[cfg(test)]
pub fn verify_checksums_v4(pkt: &[u8]) -> bool {
    let mut copy = pkt.to_vec();
    if fix_checksums_v4(&mut copy).is_none() {
        return false;
    }
    copy == pkt
}

#[cfg(test)]
pub mod test_packets {
    use super::*;

    /// Build a valid IPv4 TCP packet with an MSS option when `syn` is set.
    pub fn tcp(src: Ipv4Addr, sp: u16, dst: Ipv4Addr, dp: u16, syn: bool, payload: &[u8]) -> Vec<u8> {
        let opts: &[u8] = if syn { &[2, 4, 0x05, 0xb4, 1, 1, 4, 2] } else { &[] };
        let tcp_len = 20 + opts.len() + payload.len();
        let mut p = vec![0u8; 20 + tcp_len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + tcp_len) as u16).to_be_bytes());
        p[6] = 0x40; // DF
        p[8] = 64;
        p[9] = PROTO_TCP;
        set_src_v4(&mut p, src);
        set_dst_v4(&mut p, dst);
        let t = &mut p[20..];
        t[0..2].copy_from_slice(&sp.to_be_bytes());
        t[2..4].copy_from_slice(&dp.to_be_bytes());
        t[12] = (((20 + opts.len()) / 4) as u8) << 4;
        t[13] = if syn { TCP_SYN } else { 0x18 };
        t[14..16].copy_from_slice(&64240u16.to_be_bytes());
        t[20..20 + opts.len()].copy_from_slice(opts);
        t[20 + opts.len()..].copy_from_slice(payload);
        fix_checksums_v4(&mut p).unwrap();
        p
    }

    pub fn udp(src: Ipv4Addr, sp: u16, dst: Ipv4Addr, dp: u16, payload: &[u8]) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let mut p = vec![0u8; 20 + udp_len];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&((20 + udp_len) as u16).to_be_bytes());
        p[8] = 64;
        p[9] = PROTO_UDP;
        set_src_v4(&mut p, src);
        set_dst_v4(&mut p, dst);
        let u = &mut p[20..];
        u[0..2].copy_from_slice(&sp.to_be_bytes());
        u[2..4].copy_from_slice(&dp.to_be_bytes());
        u[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        u[8..].copy_from_slice(payload);
        fix_checksums_v4(&mut p).unwrap();
        p
    }
}

#[cfg(test)]
mod tests {
    use super::test_packets::*;
    use super::*;

    const A: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 20);
    const B: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
    const T: Ipv4Addr = Ipv4Addr::new(10, 64, 12, 7);

    #[test]
    fn known_ipv4_header_checksum() {
        // Classic example header from RFC 1071 discussions (checksum 0xb861).
        let mut h = [
            0x45, 0x00, 0x00, 0x73, 0x00, 0x00, 0x40, 0x00, 0x40, 0x11, 0x00, 0x00, 0xc0, 0xa8,
            0x00, 0x01, 0xc0, 0xa8, 0x00, 0xc7,
        ]
        .to_vec();
        h.resize(0x73, 0);
        // make UDP length sane so transport fix does not fail
        h[24..26].copy_from_slice(&((0x73 - 20) as u16).to_be_bytes());
        fix_checksums_v4(&mut h).unwrap();
        assert_eq!(&h[10..12], &[0xb8, 0x61]);
    }

    #[test]
    fn parse_tcp_and_udp() {
        let p = tcp(A, 50000, B, 443, true, b"");
        let h = parse_v4(&p).unwrap();
        assert_eq!((h.src, h.dst, h.ports), (A, B, Some((50000, 443))));
        assert!(h.is_syn());
        let u = udp(A, 5353, B, 53, b"hello");
        assert_eq!(parse_v4(&u).unwrap().ports, Some((5353, 53)));
    }

    #[test]
    fn rewrite_keeps_checksums_valid() {
        for mut p in [tcp(A, 50000, B, 443, false, b"GET / HTTP/1.1\r\n"), udp(A, 6000, B, 53, b"abc")] {
            assert!(verify_checksums_v4(&p));
            set_src_v4(&mut p, T);
            assert!(!verify_checksums_v4(&p));
            fix_checksums_v4(&mut p).unwrap();
            assert!(verify_checksums_v4(&p));
            assert_eq!(parse_v4(&p).unwrap().src, T);
        }
    }

    #[test]
    fn odd_length_payload_checksum() {
        let p = udp(A, 1, B, 2, b"odd");
        assert!(verify_checksums_v4(&p));
    }

    #[test]
    fn mss_clamp() {
        let mut p = tcp(A, 50000, B, 443, true, b"");
        assert!(clamp_mss_v4(&mut p, 1340));
        fix_checksums_v4(&mut p).unwrap();
        assert_eq!(&p[42..44], &1340u16.to_be_bytes());
        assert!(!clamp_mss_v4(&mut p, 1400), "already lower: unchanged");
        let mut data = tcp(A, 50000, B, 443, false, b"x");
        assert!(!clamp_mss_v4(&mut data, 1340), "non-SYN untouched");
    }

    #[test]
    fn splits_tcp_superpacket_into_mss_segments() {
        let payload: Vec<u8> = (0..3000u32).map(|i| i as u8).collect();
        let mut big = tcp(A, 50000, B, 443, false, &payload);
        big[20 + 13] |= TCP_FIN; // PSH|ACK|FIN on the original
        fix_checksums_v4(&mut big).unwrap();
        let seq0 = u32::from_be_bytes(big[24..28].try_into().unwrap());

        let parts = split_v4(&big, 1280).unwrap();
        assert_eq!(parts.len(), 3); // 1240 + 1240 + 520
        let mut joined = Vec::new();
        for (i, p) in parts.iter().enumerate() {
            assert!(p.len() <= 1280);
            assert!(verify_checksums_v4(p), "segment {i} checksum");
            let seq = u32::from_be_bytes(p[24..28].try_into().unwrap());
            assert_eq!(seq, seq0 + (i * 1240) as u32);
            let fin = p[33] & TCP_FIN != 0;
            assert_eq!(fin, i == 2, "FIN only on last");
            joined.extend_from_slice(&p[40..]);
        }
        assert_eq!(joined, payload);
        assert!(split_v4(&parts[0], 1280).is_none(), "fitting packet untouched");
    }

    #[test]
    fn fragments_big_udp() {
        let payload = vec![7u8; 2000];
        let big = udp(A, 5000, B, 6000, &payload);
        let parts = split_v4(&big, 1280).unwrap();
        assert_eq!(parts.len(), 2);
        let h0 = parse_v4(&parts[0]).unwrap();
        assert!(h0.fragment);
        assert_eq!(be16(&parts[0], 6) & 0x2000, 0x2000, "MF on first");
        assert_eq!((be16(&parts[1], 6) & 0x1fff) as usize * 8, parts[0].len() - 20);
        let body: Vec<u8> = parts.iter().flat_map(|p| p[20..].to_vec()).collect();
        assert_eq!(body, big[20..].to_vec(), "reassembles to the original");
        for p in &parts {
            let mut c = p.clone();
            c[10] = 0;
            c[11] = 0;
            assert_eq!(fold(sum16(&c[..20], 0)).to_be_bytes(), [p[10], p[11]]);
        }
    }

    #[test]
    fn rejects_truncated() {
        let p = tcp(A, 1, B, 2, false, b"");
        assert!(parse_v4(&p[..19]).is_none());
        let mut bad = p.clone();
        bad[2..4].copy_from_slice(&9000u16.to_be_bytes());
        assert!(parse_v4(&bad).is_none());
    }

    #[test]
    fn parse_v6_walks_extension_headers() {
        // IPv6 (40) + Hop-by-Hop (0, len=8) + Routing (43, len=8) + TCP (6, src=50000, dst=443)
        let mut pkt = vec![0u8; 40 + 8 + 8 + 20];
        pkt[0] = 0x60;
        pkt[4..6].copy_from_slice(&(8 + 8 + 20u16).to_be_bytes());
        pkt[6] = 0; // Hop-by-Hop
        // Hop-by-Hop at 40..48: next=43 (Routing), hdr_ext_len=0 -> 8 bytes
        pkt[40] = 43;
        pkt[41] = 0;
        // Routing at 48..56: next=6 (TCP), hdr_ext_len=0 -> 8 bytes
        pkt[48] = PROTO_TCP;
        pkt[49] = 0;
        // TCP ports at 56..60
        pkt[56..58].copy_from_slice(&50000u16.to_be_bytes());
        pkt[58..60].copy_from_slice(&443u16.to_be_bytes());

        let v6 = parse_v6(&pkt).expect("valid v6 with extension headers");
        assert_eq!(v6.next_header, PROTO_TCP);
        assert_eq!(v6.ports, Some((50000, 443)));

        // Fragment header (44, fixed 8 bytes) with offset=0 -> UDP (17)
        let mut frag0 = vec![0u8; 40 + 8 + 8];
        frag0[0] = 0x60;
        frag0[6] = 44; // Fragment
        frag0[40] = PROTO_UDP;
        frag0[42..44].copy_from_slice(&0x0001u16.to_be_bytes()); // offset=0, M=1
        frag0[48..50].copy_from_slice(&5353u16.to_be_bytes());
        frag0[50..52].copy_from_slice(&53u16.to_be_bytes());
        let f0 = parse_v6(&frag0).expect("valid v6 first fragment");
        assert_eq!(f0.next_header, PROTO_UDP);
        assert_eq!(f0.ports, Some((5353, 53)));

        // Non-initial fragment (offset > 0) has no L4 ports
        let mut frag1 = frag0.clone();
        frag1[42..44].copy_from_slice(&0x0010u16.to_be_bytes()); // offset=2 (16 bytes)
        let f1 = parse_v6(&frag1).expect("valid v6 non-initial fragment");
        assert_eq!(f1.ports, None);

        // Truncated extension header rejected
        let mut bad = vec![0u8; 44];
        bad[0] = 0x60;
        bad[6] = 60; // Destination Options (needs at least 8 bytes)
        assert!(parse_v6(&bad).is_none());
    }

    /// Independent RFC 791/793/768/1071 checksum oracle (does not share code with
    /// `packet::fix_checksums_v4`) used to verify S1 across all sizes and edge cases.
    fn independent_oracle_valid_v4(pkt: &[u8]) -> bool {
        fn ones_comp(bytes: &[u8], init: u32) -> u16 {
            let mut sum = init;
            let mut i = 0;
            while i + 1 < bytes.len() {
                sum += u16::from_be_bytes([bytes[i], bytes[i + 1]]) as u32;
                i += 2;
            }
            if i < bytes.len() {
                sum += (bytes[i] as u32) << 8;
            }
            while (sum >> 16) != 0 {
                sum = (sum & 0xffff) + (sum >> 16);
            }
            !(sum as u16)
        }
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0f) as usize) * 4;
        let total_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
        if ihl < 20 || total_len < ihl || total_len > pkt.len() {
            return false;
        }
        // IPv4 header checksum over header bytes (including checksum field) must fold to 0.
        if ones_comp(&pkt[..ihl], 0) != 0 {
            return false;
        }
        let frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (frag & 0x2000) != 0 || (frag & 0x1fff) != 0 {
            return true; // Fragmented IPv4: transport checksum verified after reassembly
        }
        let proto = pkt[9];
        if proto != PROTO_TCP && proto != PROTO_UDP {
            return true;
        }
        let l4 = &pkt[ihl..total_len];
        let mut pseudo = u32::from(u16::from_be_bytes([pkt[12], pkt[13]]))
            + u32::from(u16::from_be_bytes([pkt[14], pkt[15]]))
            + u32::from(u16::from_be_bytes([pkt[16], pkt[17]]))
            + u32::from(u16::from_be_bytes([pkt[18], pkt[19]]))
            + u32::from(proto)
            + (l4.len() as u32);
        let mut i = 0;
        while i + 1 < l4.len() {
            pseudo += u16::from_be_bytes([l4[i], l4[i + 1]]) as u32;
            i += 2;
        }
        if i < l4.len() {
            pseudo += (l4[i] as u32) << 8;
        }
        while (pseudo >> 16) != 0 {
            pseudo = (pseudo & 0xffff) + (pseudo >> 16);
        }
        !(pseudo as u16) == 0
    }

    #[test]
    fn s1_skip_pre_checksum_matches_baseline_bit_for_bit_across_sizes() {
        let mtu = 1280usize;
        // Test fitting, boundary, odd, multi-segment, and near-64KiB TSO sizes.
        for &payload_len in &[1usize, 17, 1239, 1240, 1241, 2481, 8192, 32768, 60000, 65495] {
            let payload: Vec<u8> = (0..payload_len).map(|i| ((i * 131 + 17) & 0xff) as u8).collect();
            let orig = tcp(A, 51234, B, 443, false, &payload);
            let mut baseline = orig.clone();
            let mut fast = orig;

            // Baseline: rewrite src + full pre-checksum + split.
            set_src_v4(&mut baseline, T);
            fix_checksums_v4(&mut baseline).unwrap();
            let base_segs = split_v4(&baseline, mtu).unwrap_or_else(|| vec![baseline.clone()]);

            // S1 fast path: rewrite src + skip pre-checksum iff will_tcp_segment_v4 + split.
            set_src_v4(&mut fast, T);
            if !will_tcp_segment_v4(&fast, mtu) {
                fix_checksums_v4(&mut fast).unwrap();
            }
            let fast_segs = split_v4(&fast, mtu).unwrap_or_else(|| vec![fast.clone()]);

            assert_eq!(fast_segs, base_segs, "S1 output bytes diverged at payload_len={payload_len}");
            let mut reassembled = Vec::with_capacity(payload_len);
            let seq0 = u32::from_be_bytes(orig_seq(&base_segs[0]));
            for (i, seg) in fast_segs.iter().enumerate() {
                assert!(seg.len() <= mtu);
                assert!(independent_oracle_valid_v4(seg), "oracle checksum failed at len={payload_len} seg={i}");
                let seq = u32::from_be_bytes(orig_seq(seg));
                assert_eq!(seq, seq0.wrapping_add(reassembled.len() as u32));
                let psh_fin = seg[33] & (TCP_FIN | 0x08);
                if i + 1 < fast_segs.len() {
                    assert_eq!(psh_fin, 0, "PSH/FIN must only appear on final segment");
                }
                reassembled.extend_from_slice(&seg[40..]);
            }
            assert_eq!(reassembled, payload);
        }

        // Oversized UDP MUST NOT skip pre-checksum (transport checksum travels in fragment 0).
        let big_udp = udp(A, 5000, B, 6000, &vec![0xAB; 4096]);
        assert!(!will_tcp_segment_v4(&big_udp, mtu));
    }

    fn orig_seq(seg: &[u8]) -> [u8; 4] {
        seg[24..28].try_into().unwrap()
    }

    #[test]
    fn rfc1624_incremental_checksum_matches_full_recompute_bit_for_bit() {
        let src_old = Ipv4Addr::new(10, 64, 12, 7);
        let dst_old = Ipv4Addr::new(192, 168, 1, 50);
        let src_new = Ipv4Addr::new(1, 1, 1, 1);
        let dst_new = Ipv4Addr::new(198, 51, 100, 99);

        for len in [0usize, 1, 2, 7, 63, 64, 511, 1200, 1459] {
            let payload: Vec<u8> = (0..len).map(|i| ((i * 73 + 19) & 0xff) as u8).collect();
            for is_tcp in [true, false] {
                let base = if is_tcp {
                    test_packets::tcp(src_old, 443, dst_old, 54321, false, &payload)
                } else {
                    test_packets::udp(src_old, 53, dst_old, 51000, &payload)
                };
                for (ns, nd) in [
                    (Some(src_new), None),
                    (None, Some(dst_new)),
                    (Some(src_new), Some(dst_new)),
                ] {
                    let mut fast = base.clone();
                    rewrite_ips_incremental_v4(&mut fast, ns, nd).unwrap();

                    let mut oracle = base.clone();
                    if let Some(s) = ns {
                        set_src_v4(&mut oracle, s);
                    }
                    if let Some(d) = nd {
                        set_dst_v4(&mut oracle, d);
                    }
                    fix_checksums_v4(&mut oracle).unwrap();
                    assert_eq!(fast, oracle, "mismatch for is_tcp={is_tcp} len={len} ns={ns:?} nd={nd:?}");
                }
            }
        }
    }

    #[test]
    fn split_v4_into_matches_split_v4_with_zero_extra_allocations() {
        let payload: Vec<u8> = (0..4000).map(|i| (i & 0xff) as u8).collect();
        let pkt = test_packets::tcp(
            Ipv4Addr::new(10, 0, 0, 2),
            50000,
            Ipv4Addr::new(1, 1, 1, 1),
            443,
            false,
            &payload,
        );
        let expected = split_v4(&pkt, 1280).unwrap();
        let mut scratch = SplitScratch::default();
        assert!(split_v4_into(&pkt, 1280, &mut scratch));
        assert_eq!(scratch.ranges.len(), expected.len());
        for (i, &(s, e)) in scratch.ranges.iter().enumerate() {
            assert_eq!(&scratch.buf[s..e], expected[i].as_slice());
        }
    }
}

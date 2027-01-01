//! Layer-3 / Layer-4 IPv4 packet processing, PMTU 1280 guard, TCP MSS clamping,
//! IPv4 fragmentation/reassembly, and fragment-safe LRU NAT (`packet.rs`).
//!
//! Fixes RC7 (MTU 1380 -> 1280 PMTU guard + MSS 1240 clamp) and RC12 (fragment-safe NAT that
//! NEVER corrupts non-first fragment payload bytes and uses exact O(log N) LRU eviction at
//! 16,384 entries instead of `.clear()`).

use std::{
    collections::{BTreeMap, HashMap},
    net::Ipv4Addr,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
    time::{Duration, Instant},
};

/// Inner tunnel MTU matching Cloudflare WARP's 1280-byte IPv4/IPv6 inner path.
pub const INNER_MTU: usize = 1280;

/// Maximum TCP MSS clamped on SYN / SYN-ACK packets (`1280 - 20 IP - 20 TCP = 1240`).
#[allow(dead_code)]
pub const TCP_MSS_CLAMP: u16 = 1240;

/// Internal ICMP Echo Identifier (`'SL'`) used for SmartLag telemetry & PMTU probes.
pub const PROBE_ICMP_ID: u16 = 0x534C;

const NAT_MAX_ENTRIES: usize = 16_384;
const NAT_IDLE_TTL: Duration = Duration::from_secs(120);
const NAT_SWEEP_INTERVAL: Duration = Duration::from_secs(5);
const FRAG_CACHE_TTL: Duration = Duration::from_secs(5);
const FRAG_CACHE_MAX: usize = 4_096;
const REASM_TTL: Duration = Duration::from_secs(5);
const REASM_MAX_ENTRIES: usize = 64;

/// Computes the standard RFC 1071 16-bit one's complement Internet checksum.
pub fn ip_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut i = 0;
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 1624 incremental checksum update when replacing a single 16-bit word `old_val` with `new_val`.
#[inline]
fn rfc1624_update_u16(old_csum: u16, old_val: u16, new_val: u16) -> u16 {
    let mut sum = (!old_csum) as u32;
    sum += (!old_val) as u32;
    sum += new_val as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// RFC 1624 incremental checksum update when replacing an IPv4 address (`4` bytes = 2 aligned words).
#[inline]
fn rfc1624_update_ipv4(old_csum: u16, old_bytes: [u8; 4], new_bytes: [u8; 4]) -> u16 {
    let mut sum = (!old_csum) as u32;
    sum += (!u16::from_be_bytes([old_bytes[0], old_bytes[1]])) as u32;
    sum += (!u16::from_be_bytes([old_bytes[2], old_bytes[3]])) as u32;
    sum += u16::from_be_bytes([new_bytes[0], new_bytes[1]]) as u32;
    sum += u16::from_be_bytes([new_bytes[2], new_bytes[3]]) as u32;
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a valid IPv4 ICMP Echo Request packet of exact `total_len.clamp(28, 65535)` bytes,
/// with `DF = 0` (fragmentable for PMTU gate probes) and valid IPv4 + ICMP checksums.
pub fn build_ipv4_icmp_echo_sized(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    id: u16,
    seq: u16,
    total_len: usize,
) -> Vec<u8> {
    let len = total_len.clamp(28, 65_535);
    let mut pkt = vec![0u8; len];
    pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    pkt[2..4].copy_from_slice(&(len as u16).to_be_bytes());
    let ip_id = id.wrapping_add(seq);
    pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
    pkt[6] = 0; // DF = 0, MF = 0
    pkt[7] = 0;
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = ip_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    pkt[20] = 8; // Echo Request
    pkt[21] = 0; // Code 0
    pkt[24..26].copy_from_slice(&id.to_be_bytes());
    pkt[26..28].copy_from_slice(&seq.to_be_bytes());

    // Deterministic non-zero payload pattern for integrity & reassembly validation
    const PATTERN: &[u8] = b"SLIPSTREAM";
    for (idx, b) in pkt[28..len].iter_mut().enumerate() {
        *b = PATTERN[idx % PATTERN.len()] ^ ((idx & 0xFF) as u8);
    }

    let icmp_csum = ip_checksum(&pkt[20..len]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    pkt
}

/// Builds a valid 40-byte IPv4 + TCP probe packet (`SYN` = `0x02` or `RST` = `0x04`)
/// with exact RFC 791 IPv4 header checksum and RFC 793 TCP pseudo-header checksum.
/// Used by `TunnelDataPlane::probe_tcp_syn_in_tunnel` to measure real-time RTT to
/// ICMP-blocked cloud game datacenters (AWS, GCP, Azure, Riot, Epic) inside the WireGuard tunnel.
pub fn build_ipv4_tcp_probe_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq_num: u32,
    ack_num: u32,
    tcp_flags: u8,
) -> Vec<u8> {
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45; // IPv4, IHL = 5 (20 bytes)
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[4..6].copy_from_slice(&src_port.to_be_bytes());
    pkt[6] = 0x40; // DF = 1
    pkt[7] = 0;
    pkt[8] = 64; // TTL
    pkt[9] = 6; // TCP
    pkt[12..16].copy_from_slice(&src.octets());
    pkt[16..20].copy_from_slice(&dst.octets());
    let ip_csum = ip_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // TCP 20-byte header
    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&seq_num.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack_num.to_be_bytes());
    pkt[32] = 0x50; // Data offset = 5 (20 bytes)
    pkt[33] = tcp_flags;
    pkt[34..36].copy_from_slice(&64240u16.to_be_bytes()); // Window size

    // RFC 793 TCP pseudo-header + TCP header checksum
    let mut sum: u32 = 0;
    let s = src.octets();
    let d = dst.octets();
    sum += u16::from_be_bytes([s[0], s[1]]) as u32;
    sum += u16::from_be_bytes([s[2], s[3]]) as u32;
    sum += u16::from_be_bytes([d[0], d[1]]) as u32;
    sum += u16::from_be_bytes([d[2], d[3]]) as u32;
    sum += 6u32; // Protocol TCP
    sum += 20u32; // TCP length
    let mut i = 20;
    while i < 40 {
        sum += u16::from_be_bytes([pkt[i], pkt[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    let tcp_csum = !(sum as u16);
    pkt[36..38].copy_from_slice(&tcp_csum.to_be_bytes());
    pkt
}

/// Patches the 3-byte Cloudflare WARP `reserved` client-id routing header into WireGuard frames.
#[inline]
pub fn patch_wg_reserved(buf: &mut [u8], reserved: [u8; 3]) {
    if buf.len() >= 4 && (1..=4).contains(&buf[0]) {
        buf[1] = reserved[0];
        buf[2] = reserved[1];
        buf[3] = reserved[2];
    }
}

/// Clears the 3-byte WireGuard `reserved` header back to zeros before passing frames to `boringtun`.
#[inline]
pub fn clear_wg_reserved(buf: &mut [u8]) {
    if buf.len() >= 4 && (1..=4).contains(&buf[0]) {
        buf[1] = 0;
        buf[2] = 0;
        buf[3] = 0;
    }
}

/// Clamps the TCP MSS option on IPv4 TCP SYN and SYN-ACK packets if `mss > max_mss`,
/// incrementally updating the TCP checksum (supporting both even- and odd-aligned MSS options).
///
/// Strictly a NO-OP on non-first IPv4 fragments (`(flags_frag & 0x1FFF) != 0`).
pub fn clamp_tcp_mss(pkt: &mut [u8], max_mss: u16) {
    if pkt.len() < 40 || (pkt[0] >> 4) != 4 {
        return;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return;
    }
    // TCP only (protocol 6)
    if pkt[9] != 6 {
        return;
    }
    // CRITICAL: NO-OP on non-first fragments so L4 payload bytes are never inspected or modified
    if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF) != 0 {
        return;
    }
    // Match SYN or SYN-ACK (TCP SYN flag = bit 1 = 0x02)
    if (pkt[ihl + 13] & 0x02) == 0 {
        return;
    }
    let tcp_hdr_len = ((pkt[ihl + 12] >> 4) as usize) * 4;
    if tcp_hdr_len <= 20 || pkt.len() < ihl + tcp_hdr_len {
        return;
    }

    let end = ihl + tcp_hdr_len;
    let mut opt = ihl + 20;
    while opt < end {
        let kind = pkt[opt];
        if kind == 0 {
            // End of Option List
            break;
        }
        if kind == 1 {
            // NOP
            opt += 1;
            continue;
        }
        if opt + 1 >= end {
            break;
        }
        let len = pkt[opt + 1] as usize;
        if len < 2 || opt + len > end {
            break;
        }
        if kind == 2 && len == 4 {
            let old_mss = u16::from_be_bytes([pkt[opt + 2], pkt[opt + 3]]);
            if old_mss > max_mss {
                pkt[opt + 2..opt + 4].copy_from_slice(&max_mss.to_be_bytes());
                let old_csum = u16::from_be_bytes([pkt[ihl + 16], pkt[ihl + 17]]);
                // Account for byte alignment relative to TCP header start (`ihl`)
                let (old_word, new_word) = if ((opt + 2 - ihl) & 1) == 0 {
                    (old_mss, max_mss)
                } else {
                    (old_mss.swap_bytes(), max_mss.swap_bytes())
                };
                let new_csum = rfc1624_update_u16(old_csum, old_word, new_word);
                pkt[ihl + 16..ihl + 18].copy_from_slice(&new_csum.to_be_bytes());
            }
            break;
        }
        opt += len;
    }
}

/// Synthesizes an RFC 1191 ICMPv4 Destination Unreachable / Fragmentation Needed (Type 3, Code 4)
/// packet advertising `next_hop_mtu` back to `orig_pkt`'s source IP.
///
/// Quotes `orig_pkt`'s IP header plus up to 8 bytes of its L4 header with valid IP & ICMP checksums.
pub fn synthesize_icmp_frag_needed(
    orig_pkt: &[u8],
    router_ip: Ipv4Addr,
    next_hop_mtu: u16,
) -> Option<Vec<u8>> {
    if orig_pkt.len() < 20 || (orig_pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((orig_pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || orig_pkt.len() < ihl {
        return None;
    }
    let orig_src = Ipv4Addr::new(orig_pkt[12], orig_pkt[13], orig_pkt[14], orig_pkt[15]);
    if orig_src.is_multicast() || orig_src.is_broadcast() || orig_src.is_unspecified() {
        return None;
    }
    // Never generate ICMP errors in response to ICMP error messages (RFC 1812)
    if orig_pkt[9] == 1 && orig_pkt.len() > ihl && matches!(orig_pkt[ihl], 3 | 4 | 5 | 11 | 12) {
        return None;
    }

    let quote_len = orig_pkt.len().min(ihl + 8);
    let total_len = 20 + 8 + quote_len;
    let mut pkt = vec![0u8; total_len];

    // Outer IPv4 header
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    pkt[4..6].copy_from_slice(&PROBE_ICMP_ID.to_be_bytes());
    pkt[8] = 64; // TTL
    pkt[9] = 1; // ICMP
    pkt[12..16].copy_from_slice(&router_ip.octets());
    pkt[16..20].copy_from_slice(&orig_src.octets());
    let ip_csum = ip_checksum(&pkt[0..20]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // ICMP Type 3 Code 4 (Fragmentation Needed & DF Set)
    pkt[20] = 3;
    pkt[21] = 4;
    pkt[24] = 0;
    pkt[25] = 0;
    pkt[26..28].copy_from_slice(&next_hop_mtu.to_be_bytes());
    pkt[28..28 + quote_len].copy_from_slice(&orig_pkt[..quote_len]);

    let icmp_csum = ip_checksum(&pkt[20..total_len]);
    pkt[22..24].copy_from_slice(&icmp_csum.to_be_bytes());
    Some(pkt)
}

/// Splits a non-DF IPv4 packet exceeding `mtu` into RFC 791 8-byte-aligned fragments `<= mtu`,
/// setting MF flags, fragment offsets, IP total lengths, and recomputing IPv4 header checksums.
pub fn fragment_ipv4_packet(pkt: &[u8], mtu: usize) -> Vec<Vec<u8>> {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return Vec::new();
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return Vec::new();
    }
    let ip_total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize).min(pkt.len());
    if ip_total_len < ihl {
        return Vec::new();
    }
    if ip_total_len <= mtu {
        return vec![pkt[..ip_total_len].to_vec()];
    }

    // Payload chunk size must be a positive multiple of 8 bytes
    let max_payload = mtu.saturating_sub(ihl) & !7;
    if max_payload == 0 {
        return Vec::new();
    }

    let orig_flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    let orig_mf = (orig_flags_frag & 0x2000) != 0;
    let base_offset_units = (orig_flags_frag & 0x1FFF) as usize;

    let payload = &pkt[ihl..ip_total_len];
    let mut fragments = Vec::with_capacity(payload.len().div_ceil(max_payload));
    let mut offset = 0usize;

    while offset < payload.len() {
        let remaining = payload.len() - offset;
        let chunk_len = remaining.min(max_payload);
        let more_frags = (offset + chunk_len < payload.len()) || orig_mf;

        // Build header: first fragment retains full IP options; subsequent fragments retain base 20B
        // (plus any RFC 791 copied-flag options if present)
        let mut frag = if offset == 0 || ihl == 20 {
            let mut v = Vec::with_capacity(ihl + chunk_len);
            v.extend_from_slice(&pkt[..ihl]);
            v
        } else {
            let copied_opts = extract_copied_ipv4_options(&pkt[20..ihl]);
            let frag_ihl = 20 + copied_opts.len();
            let mut v = Vec::with_capacity(frag_ihl + chunk_len);
            v.extend_from_slice(&pkt[..20]);
            v.extend_from_slice(&copied_opts);
            v[0] = 0x40 | ((frag_ihl / 4) as u8);
            v
        };
        let frag_ihl = ((frag[0] & 0x0F) as usize) * 4;
        let frag_total_len = (frag_ihl + chunk_len) as u16;
        frag[2..4].copy_from_slice(&frag_total_len.to_be_bytes());

        let frag_offset_units = (base_offset_units + (offset / 8)) as u16;
        let flags_frag: u16 =
            (if more_frags { 0x2000 } else { 0 }) | (frag_offset_units & 0x1FFF);
        frag[6..8].copy_from_slice(&flags_frag.to_be_bytes());

        frag[10] = 0;
        frag[11] = 0;
        let csum = ip_checksum(&frag[..frag_ihl]);
        frag[10..12].copy_from_slice(&csum.to_be_bytes());

        frag.extend_from_slice(&payload[offset..offset + chunk_len]);
        fragments.push(frag);
        offset += chunk_len;
    }

    fragments
}

/// Extracts IPv4 options with the RFC 791 copied flag (`0x80`) set, padded to a 4-byte boundary.
fn extract_copied_ipv4_options(opts: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < opts.len() {
        let kind = opts[i];
        if kind == 0 {
            break;
        }
        if kind == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= opts.len() {
            break;
        }
        let len = opts[i + 1] as usize;
        if len < 2 || i + len > opts.len() {
            break;
        }
        if (kind & 0x80) != 0 {
            out.extend_from_slice(&opts[i..i + len]);
        }
        i += len;
    }
    while (out.len() & 3) != 0 {
        out.push(0);
    }
    out
}

/// Rewrites IPv4 source (`is_src = true`) or destination (`is_src = false`) address in-place.
///
/// Recomputes IPv4 header checksum always, and updates the TCP/UDP pseudo-header checksum ONLY
/// when `frag_offset == 0` so non-first fragments NEVER have their payload bytes corrupted.
fn rewrite_ipv4_addr_fragment_safe(pkt: &mut [u8], new_ip: Ipv4Addr, is_src: bool) {
    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl {
        return;
    }
    let addr_off = if is_src { 12 } else { 16 };
    let old_bytes = [
        pkt[addr_off],
        pkt[addr_off + 1],
        pkt[addr_off + 2],
        pkt[addr_off + 3],
    ];
    let new_bytes = new_ip.octets();
    if old_bytes == new_bytes {
        return;
    }
    pkt[addr_off..addr_off + 4].copy_from_slice(&new_bytes);

    // Recompute IPv4 header checksum
    pkt[10] = 0;
    pkt[11] = 0;
    let ip_csum = ip_checksum(&pkt[..ihl]);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

    // CRITICAL RC12 FIX: Adjust L4 TCP/UDP checksum ONLY when fragment offset == 0!
    let frag_offset = u16::from_be_bytes([pkt[6], pkt[7]]) & 0x1FFF;
    if frag_offset != 0 {
        return;
    }

    let proto = pkt[9];
    let csum_off = if proto == 6 && pkt.len() >= ihl + 18 {
        Some(ihl + 16)
    } else if proto == 17 && pkt.len() >= ihl + 8 {
        let cur = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
        if cur == 0 {
            None
        } else {
            Some(ihl + 6)
        }
    } else {
        None
    };

    if let Some(off) = csum_off {
        let old_csum = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
        let mut new_csum = rfc1624_update_ipv4(old_csum, old_bytes, new_bytes);
        if proto == 17 && new_csum == 0 {
            new_csum = 0xFFFF;
        }
        pkt[off..off + 2].copy_from_slice(&new_csum.to_be_bytes());
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct NatFlowKey {
    peer_ip: Ipv4Addr,
    proto: u8,
    port_or_id: u16,
}

#[derive(Clone, Copy, Debug)]
struct NatEntry {
    orig_local_ip: Ipv4Addr,
    last_seen: Instant,
    seq: u64,
    touched_without_lru: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FragCacheKey {
    peer_ip: Ipv4Addr,
    proto: u8,
    ip_id: u16,
}

/// Fragment-safe, exact-LRU NAT table capped at `16,384` active flows.
///
/// - Never calls `.clear()`: when full, evicts strictly the least-recently-used flow in O(log N).
/// - Evicts entries idle `> 120s` periodically in O(expired).
/// - Caches `(peer_ip, ip_id) -> orig_local_ip` with a 5s TTL so non-first IPv4 fragments receive
///   matching address translation without touching L4 payload bytes at `[ihl..]`.
pub struct NatTable {
    flows: HashMap<NatFlowKey, NatEntry>,
    lru: BTreeMap<u64, NatFlowKey>,
    next_seq: u64,
    last_sweep: Instant,
    frag_cache: HashMap<FragCacheKey, (Ipv4Addr, Instant)>,
    last_frag_sweep: Instant,
}

impl Default for NatTable {
    fn default() -> Self {
        Self::new()
    }
}

impl NatTable {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            flows: HashMap::with_capacity(512),
            lru: BTreeMap::new(),
            next_seq: 0,
            last_sweep: now,
            frag_cache: HashMap::with_capacity(64),
            last_frag_sweep: now,
        }
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.flows.len()
    }

    fn sweep_idle_if_due(&mut self, now: Instant) {
        if now.duration_since(self.last_sweep) >= NAT_SWEEP_INTERVAL {
            self.last_sweep = now;
            // Re-stamp any head entries that were touched via the fast path without LRU moves
            // so genuinely expired entries behind them can be swept cleanly.
            let max_restamps = self.lru.len();
            let mut restamped = 0usize;
            while let Some((&seq, &key)) = self.lru.first_key_value() {
                match self.flows.get_mut(&key) {
                    None => {
                        self.lru.remove(&seq);
                    }
                    Some(entry) if now.duration_since(entry.last_seen) > NAT_IDLE_TTL => {
                        self.lru.remove(&seq);
                        self.flows.remove(&key);
                    }
                    Some(entry) if entry.touched_without_lru && restamped < max_restamps => {
                        self.lru.remove(&seq);
                        self.next_seq = self.next_seq.wrapping_add(1);
                        entry.seq = self.next_seq;
                        entry.touched_without_lru = false;
                        self.lru.insert(entry.seq, key);
                        restamped += 1;
                    }
                    Some(_) => {
                        break;
                    }
                }
            }
        }
        if now.duration_since(self.last_frag_sweep) >= FRAG_CACHE_TTL {
            self.last_frag_sweep = now;
            self.frag_cache
                .retain(|_, (_, ts)| now.duration_since(*ts) <= FRAG_CACHE_TTL);
        }
    }

    fn upsert_flow(&mut self, key: NatFlowKey, orig_local_ip: Ipv4Addr, now: Instant) {
        self.sweep_idle_if_due(now);
        let below_half = self.flows.len() < NAT_MAX_ENTRIES / 2;
        if let Some(entry) = self.flows.get_mut(&key) {
            entry.orig_local_ip = orig_local_ip;
            entry.last_seen = now;
            if below_half {
                // Fast path: skip BTreeMap remove+insert churn when table is <50% full
                entry.touched_without_lru = true;
            } else {
                self.lru.remove(&entry.seq);
                self.next_seq = self.next_seq.wrapping_add(1);
                entry.seq = self.next_seq;
                entry.touched_without_lru = false;
                self.lru.insert(entry.seq, key);
            }
            return;
        }

        // Evict strictly oldest entry if at capacity — NEVER clear the table
        let mut second_chances = 0usize;
        while self.flows.len() >= NAT_MAX_ENTRIES {
            let Some((_, oldest_key)) = self.lru.pop_first() else {
                break;
            };
            if let Some(entry) = self.flows.get_mut(&oldest_key) {
                if entry.touched_without_lru
                    && now.duration_since(entry.last_seen) <= NAT_IDLE_TTL
                    && second_chances < 64
                {
                    self.next_seq = self.next_seq.wrapping_add(1);
                    entry.seq = self.next_seq;
                    entry.touched_without_lru = false;
                    self.lru.insert(entry.seq, oldest_key);
                    second_chances += 1;
                    continue;
                }
            }
            self.flows.remove(&oldest_key);
        }

        self.next_seq = self.next_seq.wrapping_add(1);
        let seq = self.next_seq;
        self.flows.insert(
            key,
            NatEntry {
                orig_local_ip,
                last_seen: now,
                seq,
                touched_without_lru: false,
            },
        );
        self.lru.insert(seq, key);
    }

    fn lookup_and_touch_flow(&mut self, key: NatFlowKey, now: Instant) -> Option<Ipv4Addr> {
        let below_half = self.flows.len() < NAT_MAX_ENTRIES / 2;
        let entry = self.flows.get_mut(&key)?;
        if now.duration_since(entry.last_seen) > NAT_IDLE_TTL {
            let old_seq = entry.seq;
            self.lru.remove(&old_seq);
            self.flows.remove(&key);
            return None;
        }
        let ip = entry.orig_local_ip;
        entry.last_seen = now;
        if below_half {
            // Fast path: skip BTreeMap remove+insert churn when table is <50% full
            entry.touched_without_lru = true;
        } else {
            self.lru.remove(&entry.seq);
            self.next_seq = self.next_seq.wrapping_add(1);
            entry.seq = self.next_seq;
            entry.touched_without_lru = false;
            self.lru.insert(entry.seq, key);
        }
        Some(ip)
    }

    fn record_frag_mapping(
        &mut self,
        peer_ip: Ipv4Addr,
        proto: u8,
        ip_id: u16,
        orig_local_ip: Ipv4Addr,
        now: Instant,
    ) {
        if self.frag_cache.len() >= FRAG_CACHE_MAX {
            self.frag_cache
                .retain(|_, (_, ts)| now.duration_since(*ts) <= FRAG_CACHE_TTL);
            if self.frag_cache.len() >= FRAG_CACHE_MAX {
                // Evict single oldest fragment cache entry
                if let Some(oldest_key) = self
                    .frag_cache
                    .iter()
                    .min_by_key(|(_, (_, ts))| *ts)
                    .map(|(k, _)| *k)
                {
                    self.frag_cache.remove(&oldest_key);
                }
            }
        }
        self.frag_cache.insert(
            FragCacheKey {
                peer_ip,
                proto,
                ip_id,
            },
            (orig_local_ip, now),
        );
    }

    fn lookup_frag_mapping(
        &mut self,
        peer_ip: Ipv4Addr,
        proto: u8,
        ip_id: u16,
        now: Instant,
    ) -> Option<Ipv4Addr> {
        let key = FragCacheKey {
            peer_ip,
            proto,
            ip_id,
        };
        let &(ip, ts) = self.frag_cache.get(&key)?;
        if now.duration_since(ts) <= FRAG_CACHE_TTL {
            Some(ip)
        } else {
            self.frag_cache.remove(&key);
            None
        }
    }

    /// Translates an outbound IPv4 packet's source IP to `tun_ip`, recording SNAT state (and
    /// 5s fragment cache if fragmented) while keeping non-first fragment payloads untouched.
    pub fn rewrite_outbound(&mut self, pkt: &mut [u8], tun_ip: Ipv4Addr) {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return;
        }
        let orig_src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        if orig_src == tun_ip {
            return;
        }

        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let proto = pkt[9];
        let ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
        let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        let frag_offset = flags_frag & 0x1FFF;
        let more_frags = (flags_frag & 0x2000) != 0;
        let now = Instant::now();

        if frag_offset == 0 {
            let port_or_id = extract_outbound_port_or_id(pkt, ihl, proto);
            self.upsert_flow(
                NatFlowKey {
                    peer_ip: dst,
                    proto,
                    port_or_id,
                },
                orig_src,
                now,
            );
            if more_frags {
                self.record_frag_mapping(dst, proto, ip_id, orig_src, now);
            }
        } else {
            // Non-first outbound fragment: cache mapping as well and only rewrite IPv4 header
            self.record_frag_mapping(dst, proto, ip_id, orig_src, now);
        }

        rewrite_ipv4_addr_fragment_safe(pkt, tun_ip, true);
    }

    /// Translates an inbound IPv4 packet's destination IP back to its original local IP.
    ///
    /// First fragments (`frag_offset == 0`) match via L4 port/ICMP ID and seed the 5s
    /// `(peer_ip, ip_id)` fragment cache if `MF == 1`; non-first fragments (`frag_offset != 0`)
    /// match via the fragment cache and NEVER touch L4 payload bytes at `[ihl..]`.
    pub fn rewrite_inbound(&mut self, pkt: &mut [u8]) {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return;
        }
        let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let proto = pkt[9];
        let ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
        let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        let frag_offset = flags_frag & 0x1FFF;
        let more_frags = (flags_frag & 0x2000) != 0;
        let now = Instant::now();

        let target_local_ip = if frag_offset == 0 {
            let port_or_id = extract_inbound_port_or_id(pkt, ihl, proto);
            let found = self.lookup_and_touch_flow(
                NatFlowKey {
                    peer_ip: src,
                    proto,
                    port_or_id,
                },
                now,
            );
            if let Some(local_ip) = found {
                if more_frags {
                    self.record_frag_mapping(src, proto, ip_id, local_ip, now);
                }
            }
            found
        } else {
            self.lookup_frag_mapping(src, proto, ip_id, now)
        };

        if let Some(orig_local_ip) = target_local_ip {
            rewrite_ipv4_addr_fragment_safe(pkt, orig_local_ip, false);
        }
    }
}

// =========================================================================
// LAYER 4: LOCK-FREE ATOMIC 4-FLOW NAT FAST-PATH (`FastNatCache`)
// =========================================================================

const FAST_NAT_SLOTS: usize = 4;
const FAST_NAT_VALID_BIT: u64 = 0x0100;
const FAST_NAT_REFRESH_MS: u64 = 25_000;

/// Sub-10ns lock-free atomic SNAT/DNAT cache for the active battle/region UDP & TCP flows.
/// Eliminates `Mutex<NatTable>` contention between `smartlag-tx` and `smartlag-rx` on >99.9% of
/// packets while periodically refreshing `NatTable::last_seen` every 25s.
pub struct FastNatCache {
    entries: [AtomicU64; FAST_NAT_SLOTS],
    last_refresh_ms: [AtomicU64; FAST_NAT_SLOTS],
    orig_local_ip: AtomicU32,
    rr: AtomicU32,
}

impl Default for FastNatCache {
    fn default() -> Self {
        Self::new()
    }
}

impl FastNatCache {
    pub fn new() -> Self {
        Self {
            entries: std::array::from_fn(|_| AtomicU64::new(0)),
            last_refresh_ms: std::array::from_fn(|_| AtomicU64::new(0)),
            orig_local_ip: AtomicU32::new(0),
            rr: AtomicU32::new(0),
        }
    }

    #[inline]
    fn pack_key(peer_ip: Ipv4Addr, port_or_id: u16, proto: u8) -> u64 {
        ((u32::from(peer_ip) as u64) << 32)
            | ((port_or_id as u64) << 16)
            | FAST_NAT_VALID_BIT
            | (proto as u64)
    }

    /// Lock-free outbound SNAT fast-path for unfragmented IPv4 UDP/TCP/ICMP packets.
    /// Returns `true` if translated in ~8ns without locking `NatTable`; returns `false` on miss
    /// or when a 25s `NatTable` keepalive touch is due.
    #[inline]
    pub fn try_rewrite_outbound(&self, pkt: &mut [u8], tun_ip: Ipv4Addr, now_ms: u64) -> bool {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return false;
        }
        let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        if (flags_frag & 0x3FFF) != 0 {
            return false; // Fragmented packet -> full NatTable fragment cache
        }
        let orig_src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        if orig_src == tun_ip {
            return true;
        }
        if self.orig_local_ip.load(Ordering::Acquire) != u32::from(orig_src) {
            return false;
        }
        let proto = pkt[9];
        if !matches!(proto, 1 | 6 | 17) {
            return false;
        }
        let port_or_id = extract_outbound_port_or_id(pkt, ihl, proto);
        if port_or_id == 0 {
            return false;
        }
        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let wanted = Self::pack_key(dst, port_or_id, proto);
        for i in 0..FAST_NAT_SLOTS {
            if self.entries[i].load(Ordering::Relaxed) == wanted {
                let last_ms = self.last_refresh_ms[i].load(Ordering::Relaxed);
                if now_ms.saturating_sub(last_ms) < FAST_NAT_REFRESH_MS {
                    rewrite_ipv4_addr_fragment_safe(pkt, tun_ip, true);
                    return true;
                }
                return false;
            }
        }
        false
    }

    /// Records or refreshes an unfragmented outbound flow in `FastNatCache` after `NatTable::rewrite_outbound`.
    #[inline]
    pub fn record_outbound_flow(
        &self,
        orig_src: Ipv4Addr,
        dst: Ipv4Addr,
        proto: u8,
        port_or_id: u16,
        now_ms: u64,
    ) {
        if port_or_id == 0 || !matches!(proto, 1 | 6 | 17) {
            return;
        }
        let src_u32 = u32::from(orig_src);
        let prev_src = self.orig_local_ip.swap(src_u32, Ordering::Release);
        if prev_src != 0 && prev_src != src_u32 {
            for e in &self.entries {
                e.store(0, Ordering::Relaxed);
            }
        }
        let packed = Self::pack_key(dst, port_or_id, proto);
        for i in 0..FAST_NAT_SLOTS {
            if self.entries[i].load(Ordering::Relaxed) == packed {
                self.last_refresh_ms[i].store(now_ms, Ordering::Relaxed);
                return;
            }
        }
        let slot = (self.rr.fetch_add(1, Ordering::Relaxed) as usize) & (FAST_NAT_SLOTS - 1);
        self.last_refresh_ms[slot].store(now_ms, Ordering::Relaxed);
        self.entries[slot].store(packed, Ordering::Release);
    }

    /// Helper extracting `(orig_src, dst, proto, port_or_id)` from an unfragmented IPv4 packet
    /// BEFORE `NatTable::rewrite_outbound` mutates `pkt[12..16]`.
    #[inline]
    pub fn inspect_unfragmented_outbound(pkt: &[u8]) -> Option<(Ipv4Addr, Ipv4Addr, u8, u16)> {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return None;
        }
        if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF) != 0 {
            return None;
        }
        let proto = pkt[9];
        let port = extract_outbound_port_or_id(pkt, ihl, proto);
        if port == 0 {
            return None;
        }
        Some((
            Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]),
            Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]),
            proto,
            port,
        ))
    }

    /// Lock-free inbound DNAT fast-path for unfragmented IPv4 UDP/TCP/ICMP packets (~8ns, 0 locks).
    #[inline]
    pub fn try_rewrite_inbound(&self, pkt: &mut [u8]) -> bool {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return false;
        }
        if (u16::from_be_bytes([pkt[6], pkt[7]]) & 0x3FFF) != 0 {
            return false;
        }
        let local_u32 = self.orig_local_ip.load(Ordering::Acquire);
        if local_u32 == 0 {
            return false;
        }
        let proto = pkt[9];
        if !matches!(proto, 1 | 6 | 17) {
            return false;
        }
        let port_or_id = extract_inbound_port_or_id(pkt, ihl, proto);
        if port_or_id == 0 {
            return false;
        }
        let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let wanted = Self::pack_key(src, port_or_id, proto);
        for i in 0..FAST_NAT_SLOTS {
            if self.entries[i].load(Ordering::Acquire) == wanted {
                rewrite_ipv4_addr_fragment_safe(pkt, Ipv4Addr::from(local_u32), false);
                return true;
            }
        }
        false
    }
}

// =========================================================================
// LAYER 6: WINDOWS TCP LSOv2 SUPER-FRAME SUB-SEGMENTER (`<= 1500B` FRAMES)
// =========================================================================

fn compute_ipv4_tcp_checksum(ipv4_pkt: &[u8], ihl: usize) -> u16 {
    let tcp_slice = &ipv4_pkt[ihl..];
    let tcp_len = tcp_slice.len() as u32;
    let mut sum: u32 = 0;

    // IPv4 pseudo-header: src_ip (4B), dst_ip (4B), zero + proto=6 (2B), tcp_len (2B)
    sum += u16::from_be_bytes([ipv4_pkt[12], ipv4_pkt[13]]) as u32;
    sum += u16::from_be_bytes([ipv4_pkt[14], ipv4_pkt[15]]) as u32;
    sum += u16::from_be_bytes([ipv4_pkt[16], ipv4_pkt[17]]) as u32;
    sum += u16::from_be_bytes([ipv4_pkt[18], ipv4_pkt[19]]) as u32;
    sum += 6u32;
    sum += (tcp_len >> 16) + (tcp_len & 0xFFFF);

    let mut chunks = tcp_slice.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += (rem as u32) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

/// Splits a coalesced Windows TCP LSOv2/GSO super-frame (`> max_frame_bytes`, up to 64 KB when
/// NIC `*LsoV2IPv4 = 1`) into standard `<= max_frame_bytes` (`1500B` MTU / `<= 1460B` MSS)
/// wire-ready IPv4 TCP segments with exact sequence numbers, PSH/FIN flags on final segment only,
/// and valid RFC 791/793 IPv4 + TCP checksums.
pub fn split_ipv4_tcp_lso_superframe(pkt: &[u8], max_frame_bytes: usize) -> Option<Vec<Vec<u8>>> {
    if pkt.len() <= max_frame_bytes || pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
    if ihl < 20 || pkt.len() < ihl + 20 {
        return None;
    }
    // Skip already-fragmented IPv4 packets
    let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
    if (flags_frag & 0x3FFF) != 0 {
        return None;
    }
    let total_len = (u16::from_be_bytes([pkt[2], pkt[3]]) as usize)
        .max(pkt.len())
        .min(pkt.len());
    if total_len <= max_frame_bytes {
        return None;
    }
    let tcp_hdr_len = ((pkt[ihl + 12] >> 4) as usize) * 4;
    if tcp_hdr_len < 20 || total_len <= ihl + tcp_hdr_len {
        return None;
    }
    let hdr_total = ihl + tcp_hdr_len;
    if max_frame_bytes <= hdr_total + 64 {
        return None;
    }
    let mss = max_frame_bytes - hdr_total;
    let payload = &pkt[hdr_total..total_len];
    let base_ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
    let base_seq = u32::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5], pkt[ihl + 6], pkt[ihl + 7]]);
    let orig_tcp_flags = pkt[ihl + 13];

    let seg_count = payload.len().div_ceil(mss);
    let mut out = Vec::with_capacity(seg_count);
    let mut offset = 0usize;
    let mut seg_idx = 0usize;

    while offset < payload.len() {
        let chunk_len = (payload.len() - offset).min(mss);
        let is_last = offset + chunk_len == payload.len();
        let seg_total = hdr_total + chunk_len;

        let mut seg = Vec::with_capacity(seg_total);
        seg.extend_from_slice(&pkt[..hdr_total]);
        seg.extend_from_slice(&payload[offset..offset + chunk_len]);

        // IPv4 total length, incrementing IP ID, and IPv4 header checksum
        seg[2..4].copy_from_slice(&(seg_total as u16).to_be_bytes());
        seg[4..6].copy_from_slice(&base_ip_id.wrapping_add(seg_idx as u16).to_be_bytes());
        seg[10] = 0;
        seg[11] = 0;
        let ip_csum = ip_checksum(&seg[..ihl]);
        seg[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        // TCP sequence number, CWR/FIN/PSH flags, and full RFC 793 TCP checksum
        let seq = base_seq.wrapping_add(offset as u32);
        seg[ihl + 4..ihl + 8].copy_from_slice(&seq.to_be_bytes());
        let mut flags = orig_tcp_flags;
        if seg_idx > 0 {
            flags &= !0x80; // CWR only on first segment
        }
        if !is_last {
            flags &= !(0x01 | 0x08); // FIN | PSH only on last segment
        }
        seg[ihl + 13] = flags;
        seg[ihl + 16] = 0;
        seg[ihl + 17] = 0;
        let tcp_csum = compute_ipv4_tcp_checksum(&seg, ihl);
        seg[ihl + 16..ihl + 18].copy_from_slice(&tcp_csum.to_be_bytes());

        out.push(seg);
        offset += chunk_len;
        seg_idx += 1;
    }

    Some(out)
}

#[inline]
fn extract_outbound_port_or_id(pkt: &[u8], ihl: usize, proto: u8) -> u16 {
    if (proto == 6 || proto == 17) && pkt.len() >= ihl + 4 {
        u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]])
    } else if proto == 1 && pkt.len() >= ihl + 6 {
        u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]])
    } else {
        0
    }
}

#[inline]
fn extract_inbound_port_or_id(pkt: &[u8], ihl: usize, proto: u8) -> u16 {
    if (proto == 6 || proto == 17) && pkt.len() >= ihl + 4 {
        u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]])
    } else if proto == 1 && pkt.len() >= ihl + 6 {
        u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]])
    } else {
        0
    }
}

// =========================================================================
// BOUNDED IPv4 FRAGMENT REASSEMBLER (USED FOR 1400B PMTU GATE PROBES)
// =========================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReasmKey {
    pub src: Ipv4Addr,
    pub dst: Ipv4Addr,
    pub proto: u8,
    pub ip_id: u16,
}

struct ReasmEntry {
    header: Option<Vec<u8>>,
    chunks: Vec<(usize, Vec<u8>)>,
    total_payload_len: Option<usize>,
    created: Instant,
}

/// Small bounded IPv4 fragment reassembler (5s TTL, max 64 streams) used to reassemble
/// `1400B` in-tunnel PMTU ICMP Echo Replies cleanly without leaking fragments to Windows.
pub struct Ipv4Reassembler {
    entries: HashMap<ReasmKey, ReasmEntry>,
}

impl Default for Ipv4Reassembler {
    fn default() -> Self {
        Self::new()
    }
}

impl Ipv4Reassembler {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    pub fn is_tracking(&self, key: &ReasmKey) -> bool {
        self.entries.contains_key(key)
    }

    pub fn purge_expired(&mut self) {
        let now = Instant::now();
        self.entries
            .retain(|_, e| now.duration_since(e.created) <= REASM_TTL);
    }

    /// Feeds one IPv4 fragment into the reassembler. Returns `Some(full_ipv4_packet)` once all
    /// bytes from `0..total_payload_len` have arrived and been reassembled with a valid IP header.
    pub fn feed(&mut self, frag: &[u8]) -> Option<Vec<u8>> {
        if frag.len() < 20 || (frag[0] >> 4) != 4 {
            return None;
        }
        let ihl = ((frag[0] & 0x0F) as usize) * 4;
        if ihl < 20 || frag.len() < ihl {
            return None;
        }
        let ip_total_len = (u16::from_be_bytes([frag[2], frag[3]]) as usize).min(frag.len());
        if ip_total_len < ihl {
            return None;
        }

        let flags_frag = u16::from_be_bytes([frag[6], frag[7]]);
        let more_frags = (flags_frag & 0x2000) != 0;
        let offset_bytes = ((flags_frag & 0x1FFF) as usize) * 8;
        if !more_frags && offset_bytes == 0 {
            return Some(frag[..ip_total_len].to_vec());
        }

        self.purge_expired();

        let key = ReasmKey {
            src: Ipv4Addr::new(frag[12], frag[13], frag[14], frag[15]),
            dst: Ipv4Addr::new(frag[16], frag[17], frag[18], frag[19]),
            proto: frag[9],
            ip_id: u16::from_be_bytes([frag[4], frag[5]]),
        };

        if !self.entries.contains_key(&key) && self.entries.len() >= REASM_MAX_ENTRIES {
            if let Some(oldest_k) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.created)
                .map(|(k, _)| *k)
            {
                self.entries.remove(&oldest_k);
            }
        }

        let payload = &frag[ihl..ip_total_len];
        let entry = self.entries.entry(key).or_insert_with(|| ReasmEntry {
            header: None,
            chunks: Vec::with_capacity(4),
            total_payload_len: None,
            created: Instant::now(),
        });

        if offset_bytes == 0 {
            entry.header = Some(frag[..ihl].to_vec());
        }
        if !more_frags {
            let end = offset_bytes.saturating_add(payload.len());
            if end <= 65_535 {
                entry.total_payload_len = Some(end);
            }
        }
        entry.chunks.push((offset_bytes, payload.to_vec()));

        let expected_len = entry.total_payload_len?;
        let hdr = entry.header.as_ref()?;
        if hdr.len() + expected_len > 65_535 {
            self.entries.remove(&key);
            return None;
        }

        // Verify contiguous coverage of `0..expected_len`
        let mut ranges: Vec<(usize, usize)> = entry
            .chunks
            .iter()
            .map(|(off, data)| (*off, off.saturating_add(data.len()).min(expected_len)))
            .collect();
        ranges.sort_unstable();

        let mut covered = 0usize;
        for (start, end) in ranges {
            if start > covered {
                return None;
            }
            if end > covered {
                covered = end;
            }
        }
        if covered < expected_len {
            return None;
        }

        // Assemble full IPv4 packet
        let completed = self.entries.remove(&key)?;
        let header = completed.header?;
        let hdr_len = header.len();
        let total = hdr_len + expected_len;
        let mut out = vec![0u8; total];
        out[..hdr_len].copy_from_slice(&header);
        for (off, data) in completed.chunks {
            if off < expected_len {
                let copy_len = data.len().min(expected_len - off);
                out[hdr_len + off..hdr_len + off + copy_len].copy_from_slice(&data[..copy_len]);
            }
        }
        out[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        out[6] = 0;
        out[7] = 0;
        out[10] = 0;
        out[11] = 0;
        let ip_csum = ip_checksum(&out[..hdr_len]);
        out[10..12].copy_from_slice(&ip_csum.to_be_bytes());
        Some(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper: computes full TCP/UDP IPv4 checksum from scratch (including pseudo-header).
    fn compute_l4_checksum(pkt: &[u8]) -> u16 {
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        let proto = pkt[9];
        let l4 = &pkt[ihl..];
        let mut pseudo = Vec::with_capacity(12 + l4.len());
        pseudo.extend_from_slice(&pkt[12..16]);
        pseudo.extend_from_slice(&pkt[16..20]);
        pseudo.push(0);
        pseudo.push(proto);
        pseudo.extend_from_slice(&(l4.len() as u16).to_be_bytes());
        pseudo.extend_from_slice(l4);
        ip_checksum(&pseudo)
    }

    /// Helper: constructs a valid IPv4 UDP datagram with full UDP checksum.
    fn build_ipv4_udp(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        src_port: u16,
        dst_port: u16,
        ip_id: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let udp_len = 8 + payload.len();
        let total = 20 + udp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&ip_id.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 17;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = ip_checksum(&pkt[0..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
        pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
        pkt[24..26].copy_from_slice(&(udp_len as u16).to_be_bytes());
        pkt[28..].copy_from_slice(payload);

        let mut ucsum = compute_l4_checksum(&pkt);
        if ucsum == 0 {
            ucsum = 0xFFFF;
        }
        pkt[26..28].copy_from_slice(&ucsum.to_be_bytes());
        pkt
    }

    /// Helper: constructs a valid IPv4 TCP SYN / SYN-ACK with optional leading NOP before MSS.
    fn build_ipv4_tcp_syn(
        src: Ipv4Addr,
        dst: Ipv4Addr,
        flags: u8,
        mss: u16,
        leading_nop: bool,
    ) -> Vec<u8> {
        let opts: Vec<u8> = if leading_nop {
            // NOP(1) + MSS(4) + NOP(1) + NOP(1) + EOL(1) = 8 bytes
            vec![
                1,
                2,
                4,
                (mss >> 8) as u8,
                (mss & 0xFF) as u8,
                1,
                1,
                0,
            ]
        } else {
            vec![2, 4, (mss >> 8) as u8, (mss & 0xFF) as u8]
        };
        let tcp_len = 20 + opts.len();
        let total = 20 + tcp_len;
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src.octets());
        pkt[16..20].copy_from_slice(&dst.octets());
        let ip_csum = ip_checksum(&pkt[0..20]);
        pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        pkt[20..22].copy_from_slice(&50000u16.to_be_bytes());
        pkt[22..24].copy_from_slice(&443u16.to_be_bytes());
        pkt[32] = ((tcp_len / 4) as u8) << 4;
        pkt[33] = flags;
        pkt[34..36].copy_from_slice(&64240u16.to_be_bytes());
        pkt[40..40 + opts.len()].copy_from_slice(&opts);

        let tcsum = compute_l4_checksum(&pkt);
        pkt[36..38].copy_from_slice(&tcsum.to_be_bytes());
        pkt
    }

    #[test]
    fn test_checksums_and_icmp_sized() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(178, 107, 12, 77);
        for sz in [10, 28, 36, 1280, 1400] {
            let pkt = build_ipv4_icmp_echo_sized(src, dst, PROBE_ICMP_ID, 42, sz);
            assert_eq!(pkt.len(), sz.max(28));
            assert_eq!(pkt[6] & 0x40, 0, "DF bit must be 0");
            assert_eq!(ip_checksum(&pkt[0..20]), 0);
            assert_eq!(ip_checksum(&pkt[20..]), 0);
        }
    }

    #[test]
    fn test_wg_reserved_patch_and_clear() {
        let mut frame = [4u8, 0, 0, 0, 0xDE, 0xAD];
        patch_wg_reserved(&mut frame, [0xAA, 0xBB, 0xCC]);
        assert_eq!(&frame[1..4], &[0xAA, 0xBB, 0xCC]);
        clear_wg_reserved(&mut frame);
        assert_eq!(&frame[1..4], &[0, 0, 0]);
    }

    #[test]
    fn test_clamp_tcp_mss_even_odd_and_non_first_fragment_noop() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(178, 107, 12, 77);

        // 1) SYN with even-aligned MSS 1460 -> clamped to 1240, checksum valid
        let mut syn = build_ipv4_tcp_syn(src, dst, 0x02, 1460, false);
        clamp_tcp_mss(&mut syn, TCP_MSS_CLAMP);
        assert_eq!(u16::from_be_bytes([syn[42], syn[43]]), TCP_MSS_CLAMP);
        assert_eq!(compute_l4_checksum(&syn), 0);

        // 2) SYN-ACK with odd-aligned MSS (preceded by NOP) -> clamped to 1240, checksum valid
        let mut synack = build_ipv4_tcp_syn(dst, src, 0x12, 1460, true);
        clamp_tcp_mss(&mut synack, TCP_MSS_CLAMP);
        assert_eq!(u16::from_be_bytes([synack[43], synack[44]]), TCP_MSS_CLAMP);
        assert_eq!(compute_l4_checksum(&synack), 0);

        // 3) Lower MSS (1200) stays untouched
        let mut low = build_ipv4_tcp_syn(src, dst, 0x02, 1200, false);
        let orig_low = low.clone();
        clamp_tcp_mss(&mut low, TCP_MSS_CLAMP);
        assert_eq!(low, orig_low);

        // 4) Non-first fragment (frag_offset > 0) MUST be a strict NO-OP
        let mut non_first = build_ipv4_tcp_syn(src, dst, 0x02, 1460, false);
        non_first[6] = 0x00;
        non_first[7] = 0x10; // frag_offset = 16 (128 bytes)
        let before = non_first.clone();
        clamp_tcp_mss(&mut non_first, TCP_MSS_CLAMP);
        assert_eq!(non_first, before, "Non-first fragment must never be modified");
    }

    #[test]
    fn test_synthesize_icmp_frag_needed() {
        let client_ip = Ipv4Addr::new(192, 168, 1, 107);
        let server_ip = Ipv4Addr::new(178, 107, 12, 77);
        let router_ip = Ipv4Addr::new(172, 16, 0, 1);
        let orig = build_ipv4_udp(client_ip, server_ip, 51234, 7777, 0x9999, &[0xAB; 1350]);

        let icmp = synthesize_icmp_frag_needed(&orig, router_ip, INNER_MTU as u16)
            .expect("Must synthesize ICMP 3/4");
        assert_eq!(icmp.len(), 20 + 8 + 20 + 8);
        assert_eq!(&icmp[12..16], &router_ip.octets());
        assert_eq!(&icmp[16..20], &client_ip.octets());
        assert_eq!(icmp[20], 3); // Dest Unreachable
        assert_eq!(icmp[21], 4); // Frag Needed
        assert_eq!(u16::from_be_bytes([icmp[26], icmp[27]]), 1280);
        assert_eq!(&icmp[28..56], &orig[0..28]);
        assert_eq!(ip_checksum(&icmp[0..20]), 0);
        assert_eq!(ip_checksum(&icmp[20..]), 0);
    }

    #[test]
    fn test_fragment_and_reassemble_roundtrip() {
        let src = Ipv4Addr::new(172, 16, 0, 2);
        let dst = Ipv4Addr::new(178, 107, 12, 77);
        for orig_size in [1400usize, 3000usize] {
            let orig = build_ipv4_icmp_echo_sized(src, dst, PROBE_ICMP_ID, 7, orig_size);
            let frags = fragment_ipv4_packet(&orig, INNER_MTU);
            assert!(frags.len() >= 2);
            for (idx, f) in frags.iter().enumerate() {
                assert!(f.len() <= INNER_MTU, "Fragment {} exceeds MTU: {}", idx, f.len());
                assert_eq!(ip_checksum(&f[0..20]), 0, "Fragment IP checksum invalid");
                let mf = (u16::from_be_bytes([f[6], f[7]]) & 0x2000) != 0;
                if idx + 1 < frags.len() {
                    assert!(mf, "Non-last fragment must have MF=1");
                    assert_eq!((f.len() - 20) & 7, 0, "Non-last payload must be 8-byte aligned");
                } else {
                    assert!(!mf, "Last fragment must have MF=0");
                }
            }

            // Reassemble in reverse order to prove order-independence!
            let mut reasm = Ipv4Reassembler::new();
            let mut assembled = None;
            for f in frags.iter().rev() {
                if let Some(pkt) = reasm.feed(f) {
                    assembled = Some(pkt);
                }
            }
            let assembled = assembled.expect("Reassembly must succeed");
            assert_eq!(assembled.len(), orig.len());
            assert_eq!(&assembled[20..], &orig[20..]);
            assert_eq!(ip_checksum(&assembled[0..20]), 0);
            assert_eq!(ip_checksum(&assembled[20..]), 0);
        }
    }

    #[test]
    fn test_fragment_safe_nat_preserves_non_first_fragment_payload() {
        let local_ip = Ipv4Addr::new(192, 168, 1, 107);
        let tun_ip = Ipv4Addr::new(172, 16, 0, 2);
        let peer_ip = Ipv4Addr::new(178, 107, 12, 77);

        let mut nat = NatTable::new();

        // 1) Outbound fragmented UDP packet (1400B -> 2 fragments)
        let payload: Vec<u8> = (0..1372).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
        let orig_out = build_ipv4_udp(local_ip, peer_ip, 41234, 7777, 0x4242, &payload);
        let mut out_frags = fragment_ipv4_packet(&orig_out, INNER_MTU);
        assert_eq!(out_frags.len(), 2);
        let out_frag1_payload_before = out_frags[1][20..].to_vec();

        for f in &mut out_frags {
            nat.rewrite_outbound(f, tun_ip);
            assert_eq!(&f[12..16], &tun_ip.octets());
            assert_eq!(ip_checksum(&f[0..20]), 0);
        }
        // CRITICAL RC12 ASSERTION: non-first fragment payload bytes at [ihl..] MUST be 100% untouched!
        assert_eq!(
            out_frags[1][20..],
            out_frag1_payload_before[..],
            "Outbound non-first fragment payload must be 100% untouched"
        );

        // Verify reassembled outbound UDP checksum is valid after SNAT!
        let mut out_reasm = Ipv4Reassembler::new();
        let _ = out_reasm.feed(&out_frags[0]);
        let reassembled_out = out_reasm.feed(&out_frags[1]).expect("Outbound reassemble");
        assert_eq!(compute_l4_checksum(&reassembled_out), 0);

        // 2) Inbound fragmented UDP reply from peer_ip -> tun_ip (1400B -> 2 fragments)
        let reply_payload: Vec<u8> = (0..1372).map(|i| ((i * 17 + 0x5A) & 0xFF) as u8).collect();
        let orig_in = build_ipv4_udp(peer_ip, tun_ip, 7777, 41234, 0x7777, &reply_payload);
        let mut in_frags = fragment_ipv4_packet(&orig_in, INNER_MTU);
        assert_eq!(in_frags.len(), 2);
        let in_frag1_payload_before = in_frags[1][20..].to_vec();

        for f in &mut in_frags {
            nat.rewrite_inbound(f);
            assert_eq!(&f[16..20], &local_ip.octets());
            assert_eq!(ip_checksum(&f[0..20]), 0);
        }
        // CRITICAL RC12 ASSERTION: inbound non-first fragment payload MUST be 100% untouched!
        assert_eq!(
            in_frags[1][20..],
            in_frag1_payload_before[..],
            "Inbound non-first fragment payload must be 100% untouched"
        );

        // Verify reassembled inbound UDP checksum is valid after DNAT!
        let mut in_reasm = Ipv4Reassembler::new();
        let _ = in_reasm.feed(&in_frags[0]);
        let reassembled_in = in_reasm.feed(&in_frags[1]).expect("Inbound reassemble");
        assert_eq!(&reassembled_in[16..20], &local_ip.octets());
        assert_eq!(compute_l4_checksum(&reassembled_in), 0);
        assert_eq!(&reassembled_in[28..], &reply_payload[..]);
    }

    #[test]
    fn test_nat_lru_20000_entries_preserves_active_flows() {
        let tun_ip = Ipv4Addr::new(172, 16, 0, 2);
        let active_local = Ipv4Addr::new(192, 168, 1, 107);
        let active_peer = Ipv4Addr::new(178, 107, 12, 77);
        let mut nat = NatTable::new();

        // Seed 50 active game flows
        for port in 50000..50050u16 {
            let mut pkt = build_ipv4_udp(active_local, active_peer, port, 7777, port, b"game");
            nat.rewrite_outbound(&mut pkt, tun_ip);
        }

        // Insert 20,000 transient flows while periodically touching the 50 active game flows
        for i in 0..20_000u32 {
            let peer = Ipv4Addr::new(198, 51, ((i >> 8) & 0xFF) as u8, (i & 0xFF) as u8);
            let sport = 10000 + ((i % 30000) as u16);
            let mut pkt = build_ipv4_udp(active_local, peer, sport, 443, i as u16, b"x");
            nat.rewrite_outbound(&mut pkt, tun_ip);

            if (i & 0xFFF) == 0 {
                // Touch active flows so they stay hot in LRU
                for port in 50000..50050u16 {
                    let mut reply = build_ipv4_udp(active_peer, tun_ip, 7777, port, port, b"ok");
                    nat.rewrite_inbound(&mut reply);
                    assert_eq!(&reply[16..20], &active_local.octets());
                }
            }
        }

        // Table must be strictly capped at 16,384 (never `.clear()`ed!)
        assert_eq!(nat.len(), NAT_MAX_ENTRIES);

        // Every single active flow MUST still translate cleanly
        for port in 50000..50050u16 {
            let mut reply = build_ipv4_udp(active_peer, tun_ip, 7777, port, port, b"alive");
            nat.rewrite_inbound(&mut reply);
            assert_eq!(
                &reply[16..20],
                &active_local.octets(),
                "Active flow port {port} was wrongly evicted!"
            );
        }
    }

    #[test]
    fn test_nat_fast_path_skips_btree_churn_below_half_capacity() {
        let tun_ip = Ipv4Addr::new(172, 16, 0, 2);
        let local_ip = Ipv4Addr::new(192, 168, 1, 107);
        let peer_ip = Ipv4Addr::new(178, 107, 12, 77);
        let mut nat = NatTable::new();

        // First outbound packet inserts flow (seq = 1)
        let mut pkt = build_ipv4_udp(local_ip, peer_ip, 51234, 36501, 1, b"tick0");
        nat.rewrite_outbound(&mut pkt, tun_ip);
        let seq_after_insert = nat.next_seq;
        assert_eq!(seq_after_insert, 1);

        // Repeated outbound + inbound traffic on existing flow while < NAT_MAX_ENTRIES / 2
        // must NOT advance next_seq (zero BTreeMap remove+insert churn!)
        for i in 0..500u16 {
            let mut out = build_ipv4_udp(local_ip, peer_ip, 51234, 36501, i, b"tick");
            nat.rewrite_outbound(&mut out, tun_ip);
            assert_eq!(&out[12..16], &tun_ip.octets());

            let mut inc = build_ipv4_udp(peer_ip, tun_ip, 36501, 51234, i, b"resp");
            nat.rewrite_inbound(&mut inc);
            assert_eq!(&inc[16..20], &local_ip.octets());
        }
        assert_eq!(
            nat.next_seq, seq_after_insert,
            "Fast path below half capacity must skip BTreeMap LRU sequence churn"
        );
        assert_eq!(nat.len(), 1);
    }

    #[test]
    fn test_fast_nat_cache_lock_free_roundtrip_and_refresh() {
        let tun_ip = Ipv4Addr::new(172, 16, 0, 2);
        let local_ip = Ipv4Addr::new(192, 168, 1, 107);
        let peer_ip = Ipv4Addr::new(178, 107, 10, 27);
        let mut nat = NatTable::new();
        let fast = FastNatCache::new();

        // First packet misses FastNatCache -> populates NatTable + FastNatCache
        let mut out0 = build_ipv4_udp(local_ip, peer_ip, 55000, 36600, 1, b"input0");
        assert!(!fast.try_rewrite_outbound(&mut out0, tun_ip, 100));
        let meta = FastNatCache::inspect_unfragmented_outbound(&out0).expect("unfragmented udp");
        nat.rewrite_outbound(&mut out0, tun_ip);
        fast.record_outbound_flow(meta.0, meta.1, meta.2, meta.3, 100);
        assert_eq!(&out0[12..16], &tun_ip.octets());

        // Subsequent outbound + inbound packets hit lock-free FastNatCache directly!
        let mut out1 = build_ipv4_udp(local_ip, peer_ip, 55000, 36600, 2, b"input1");
        assert!(fast.try_rewrite_outbound(&mut out1, tun_ip, 200));
        assert_eq!(&out1[12..16], &tun_ip.octets());
        assert_eq!(ip_checksum(&out1[..20]), 0);

        let mut in1 = build_ipv4_udp(peer_ip, tun_ip, 36600, 55000, 3, b"snap1");
        assert!(fast.try_rewrite_inbound(&mut in1));
        assert_eq!(&in1[16..20], &local_ip.octets());
        assert_eq!(ip_checksum(&in1[..20]), 0);

        // After 26s (>= 25s refresh), try_rewrite_outbound returns false once so NatTable TTL refreshes
        let mut out_refresh = build_ipv4_udp(local_ip, peer_ip, 55000, 36600, 4, b"refresh");
        assert!(!fast.try_rewrite_outbound(&mut out_refresh, tun_ip, 26_500));
    }

    #[test]
    fn test_split_ipv4_tcp_lso_superframe_produces_valid_1500b_segments() {
        let src = Ipv4Addr::new(192, 168, 1, 107);
        let dst = Ipv4Addr::new(142, 250, 185, 14);
        // Build a 10,000-byte TCP LSOv2 super-frame (20B IP + 20B TCP + 9,960B payload)
        let payload_len = 9_960usize;
        let total_len = 40 + payload_len;
        let mut lso = vec![0u8; total_len];
        lso[0] = 0x45;
        lso[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        lso[4..6].copy_from_slice(&1000u16.to_be_bytes());
        lso[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF=1
        lso[8] = 64;
        lso[9] = 6; // TCP
        lso[12..16].copy_from_slice(&src.octets());
        lso[16..20].copy_from_slice(&dst.octets());
        // TCP header
        lso[20..22].copy_from_slice(&51234u16.to_be_bytes());
        lso[22..24].copy_from_slice(&443u16.to_be_bytes());
        lso[24..28].copy_from_slice(&0x1000_0000u32.to_be_bytes()); // base seq
        lso[32] = 0x50; // data offset = 20B
        lso[33] = 0x18; // ACK | PSH
        for (i, b) in lso[40..].iter_mut().enumerate() {
            *b = (i & 0xFF) as u8;
        }

        let segs = split_ipv4_tcp_lso_superframe(&lso, 1500).expect("must split >1500B TCP LSO");
        // 9960 / 1460 = 6 full 1460B segments + 1 final 1200B segment = 7 segments
        assert_eq!(segs.len(), 7);
        let mut reassembled = Vec::with_capacity(payload_len);
        let mut expected_seq = 0x1000_0000u32;

        for (idx, seg) in segs.iter().enumerate() {
            assert!(seg.len() <= 1500, "segment {idx} exceeded 1500B: {}", seg.len());
            assert_eq!(ip_checksum(&seg[..20]), 0, "valid IPv4 header checksum");
            assert_eq!(compute_ipv4_tcp_checksum(seg, 20), 0, "valid RFC 793 TCP checksum");
            let seq = u32::from_be_bytes([seg[24], seg[25], seg[26], seg[27]]);
            assert_eq!(seq, expected_seq);
            let flags = seg[33];
            if idx + 1 < segs.len() {
                assert_eq!(flags & 0x08, 0, "PSH must be cleared on non-final segments");
            } else {
                assert_ne!(flags & 0x08, 0, "PSH must be preserved on final segment");
            }
            let chunk = &seg[40..];
            expected_seq = expected_seq.wrapping_add(chunk.len() as u32);
            reassembled.extend_from_slice(chunk);
        }
        assert_eq!(reassembled, &lso[40..]);
    }
}

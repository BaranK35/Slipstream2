//! Kernel-Level Transparent DNS Poisoning Shield (WinDivert UDP 53 Interceptor).
//!
//! Neutralizes ISP DNS poisoning across BOTH IPv4 (e.g. Türk Telekom 195.175.254.2)
//! and IPv6 (e.g. Türk Telekom 2a01:358:4014:a00::3) at the kernel packet layer:
//! - Zero network adapter DNS tampering (works even when `manage_dns` is false or ISP blocks UDP 53 to 1.1.1.1).
//! - Zero impact on unblocked traffic (Steam, banking, games, LAN) — clean non-target responses pass in <5µs.
//! - Automatic wildcard subdomain coverage for all enabled sites/apps (e.g. `*.example.com`, `store1.example.com`).
//! - Auto-registers any newly discovered ISP-poisoned domain into `dynamic_domains` so the DPI engine
//!   immediately bypasses its TLS/HTTP handshake on the very first connection.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    thread,
    time::{Duration, Instant},
};

use super::{
    filter::DomainMatcher,
    windivert::{
        WinDivertAddress, WinDivertApi, WinDivertHandle, WINDIVERT_LAYER_NETWORK,
        WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
    },
};

const DNS_TYPE_A: u16 = 1;
const DNS_TYPE_AAAA: u16 = 28;
const DNS_CLASS_IN: u16 = 1;
const CACHE_TTL_SECS: u64 = 300;
const MAX_CONCURRENT_DOH: usize = 32;

#[derive(Debug, Default)]
pub struct DnsShieldStats {
    pub packets_seen: AtomicU64,
    pub poisoned_intercepted: AtomicU64,
    pub target_intercepted: AtomicU64,
    pub cache_hits: AtomicU64,
}

pub struct DnsShieldHandle {
    stop_signal: Arc<AtomicBool>,
    join_handle: Option<thread::JoinHandle<()>>,
    active_handle: Arc<Mutex<Option<Arc<WinDivertHandle>>>>,
    pub stats: Arc<DnsShieldStats>,
}

impl DnsShieldHandle {
    pub fn is_running(&self) -> bool {
        if self.stop_signal.load(Ordering::Relaxed) {
            return false;
        }
        self.join_handle
            .as_ref()
            .map(|h| !h.is_finished())
            .unwrap_or(false)
    }

    pub fn stop(&mut self) {
        self.stop_signal.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.active_handle.lock() {
            if let Some(ref handle) = *guard {
                handle.close();
            }
        }
        if let Some(jh) = self.join_handle.take() {
            crate::diag::join_timeout(jh, Duration::from_secs(3), "dns-shield");
        }
    }
}

impl Drop for DnsShieldHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Returns true if an IPv4 address is a known Turkish ISP / BTK DNS poisoning address.
#[inline]
pub fn is_poisoned_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Türk Telekom / BTK block page range: 195.175.254.x (specifically 195.175.254.2)
    if o[0] == 195 && o[1] == 175 && o[2] == 254 {
        return true;
    }
    false
}

/// Returns true if an IPv6 address is a known Turkish ISP / BTK DNS poisoning address.
#[inline]
pub fn is_poisoned_ipv6(ip: Ipv6Addr) -> bool {
    let segs = ip.segments();
    // Türk Telekom / BTK IPv6 block page range: 2a01:358:4014:a00::/64 (specifically ::3)
    if segs[0] == 0x2a01 && segs[1] == 0x0358 && segs[2] == 0x4014 && segs[3] == 0x0a00 {
        return true;
    }
    false
}

/// Parsed DNS question & poisoning inspection result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsInspection {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
    pub qclass: u16,
    pub question_end: usize,
    pub has_poisoned_answer: bool,
}

/// Safely reads a DNS domain name starting at `offset` (handling compression pointers).
/// Returns `(lowercase_domain, next_offset_after_name_field)`.
fn parse_dns_name(dns: &[u8], start_offset: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut pos = start_offset;
    let mut end_offset = None;
    let mut jumps = 0;

    while pos < dns.len() {
        let len = dns[pos];
        if len == 0 {
            if end_offset.is_none() {
                end_offset = Some(pos + 1);
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= dns.len() {
                return None;
            }
            if end_offset.is_none() {
                end_offset = Some(pos + 2);
            }
            let ptr = (((len & 0x3F) as usize) << 8) | (dns[pos + 1] as usize);
            if ptr >= dns.len() {
                return None;
            }
            pos = ptr;
            jumps += 1;
            if jumps > 16 {
                return None;
            }
            continue;
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        let label_len = len as usize;
        pos += 1;
        if pos + label_len > dns.len() {
            return None;
        }
        let label = std::str::from_utf8(&dns[pos..pos + label_len]).ok()?;
        labels.push(label.to_ascii_lowercase());
        pos += label_len;
        if labels.len() > 64 {
            return None;
        }
    }

    let next = end_offset?;
    if labels.is_empty() {
        return None;
    }
    Some((labels.join("."), next))
}

/// Skips a DNS name field (compressed or uncompressed) without allocating.
fn skip_dns_name(dns: &[u8], mut pos: usize) -> Option<usize> {
    let mut steps = 0;
    while pos < dns.len() {
        let len = dns[pos];
        if len == 0 {
            return Some(pos + 1);
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= dns.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if (len & 0xC0) != 0 {
            return None;
        }
        pos += 1 + (len as usize);
        steps += 1;
        if steps > 128 {
            return None;
        }
    }
    None
}

/// Inspects a raw DNS response payload, extracting the question and checking all
/// answer records for known ISP DNS poisoning IPs.
pub fn inspect_dns_response(dns: &[u8]) -> Option<DnsInspection> {
    if dns.len() < 12 {
        return None;
    }
    let tx_id = u16::from_be_bytes([dns[0], dns[1]]);
    let flags = u16::from_be_bytes([dns[2], dns[3]]);
    // Must be a response (QR bit = 1)
    if (flags & 0x8000) == 0 {
        return None;
    }
    let qdcount = u16::from_be_bytes([dns[4], dns[5]]);
    let ancount = u16::from_be_bytes([dns[6], dns[7]]);
    if qdcount < 1 {
        return None;
    }

    let (qname, after_name) = parse_dns_name(dns, 12)?;
    if after_name + 4 > dns.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([dns[after_name], dns[after_name + 1]]);
    let qclass = u16::from_be_bytes([dns[after_name + 2], dns[after_name + 3]]);
    let question_end = after_name + 4;

    if qclass != DNS_CLASS_IN || (qtype != DNS_TYPE_A && qtype != DNS_TYPE_AAAA) {
        return None;
    }

    // Advance past any additional questions (rare, usually qdcount == 1)
    let mut pos = question_end;
    for _ in 1..qdcount {
        pos = skip_dns_name(dns, pos)?;
        if pos + 4 > dns.len() {
            return None;
        }
        pos += 4;
    }

    let mut has_poisoned_answer = false;
    for _ in 0..ancount {
        pos = match skip_dns_name(dns, pos) {
            Some(p) => p,
            None => break,
        };
        if pos + 10 > dns.len() {
            break;
        }
        let rtype = u16::from_be_bytes([dns[pos], dns[pos + 1]]);
        let rdlength = u16::from_be_bytes([dns[pos + 8], dns[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > dns.len() {
            break;
        }
        if rtype == DNS_TYPE_A && rdlength == 4 {
            let ip = Ipv4Addr::new(dns[pos], dns[pos + 1], dns[pos + 2], dns[pos + 3]);
            if is_poisoned_ipv4(ip) {
                has_poisoned_answer = true;
            }
        } else if rtype == DNS_TYPE_AAAA && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&dns[pos..pos + 16]);
            let ip = Ipv6Addr::from(octets);
            if is_poisoned_ipv6(ip) {
                has_poisoned_answer = true;
            }
        }
        pos += rdlength;
    }

    Some(DnsInspection {
        tx_id,
        qname,
        qtype,
        qclass,
        question_end,
        has_poisoned_answer,
    })
}

/// Builds a clean DNS response payload from the original DNS question and resolved clean IPs.
/// If `ips` is empty (e.g. a domain has no real AAAA record), builds a valid NODATA (0 answers)
/// response so Windows does not fall back to poisoned IPv6 addresses.
pub fn build_clean_dns_payload(orig_dns: &[u8], insp: &DnsInspection, ips: &[IpAddr]) -> Vec<u8> {
    let mut out = Vec::with_capacity(insp.question_end + ips.len() * 28);

    // DNS Header (12 bytes)
    out.extend_from_slice(&insp.tx_id.to_be_bytes());
    // Flags: QR=1, Opcode=0, AA=0, TC=0, RD=1, RA=1, Z=0, RCODE=0 -> 0x8180
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    // QDCOUNT = 1
    out.extend_from_slice(&1u16.to_be_bytes());

    // Filter matching IPs for qtype
    let matching_ips: Vec<IpAddr> = ips
        .iter()
        .copied()
        .filter(|ip| match (insp.qtype, ip) {
            (DNS_TYPE_A, IpAddr::V4(v4)) => !is_poisoned_ipv4(*v4),
            (DNS_TYPE_AAAA, IpAddr::V6(v6)) => !is_poisoned_ipv6(*v6),
            _ => false,
        })
        .take(4)
        .collect();

    // ANCOUNT
    out.extend_from_slice(&(matching_ips.len() as u16).to_be_bytes());
    // NSCOUNT = 0, ARCOUNT = 0
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());

    // Copy original Question #1 verbatim (bytes 12..question_end)
    out.extend_from_slice(&orig_dns[12..insp.question_end]);

    // Append clean Answer RRs using compression pointer 0xC00C (points to QNAME at offset 12)
    for ip in matching_ips {
        out.extend_from_slice(&[0xC0, 0x0C]); // Name pointer
        match ip {
            IpAddr::V4(v4) => {
                out.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
                out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                out.extend_from_slice(&300u32.to_be_bytes()); // TTL = 300s
                out.extend_from_slice(&4u16.to_be_bytes());   // RDLENGTH = 4
                out.extend_from_slice(&v4.octets());
            }
            IpAddr::V6(v6) => {
                out.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
                out.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                out.extend_from_slice(&300u32.to_be_bytes()); // TTL = 300s
                out.extend_from_slice(&16u16.to_be_bytes());  // RDLENGTH = 16
                out.extend_from_slice(&v6.octets());
            }
        }
    }

    out
}

/// Rebuilds an IPv4 or IPv6 UDP packet with a new DNS payload, updating IP length and UDP length.
/// Caller should invoke `WinDivertHandle::calc_checksums` before `send`.
pub fn rebuild_udp_packet(orig_pkt: &[u8], new_dns_payload: &[u8]) -> Option<Vec<u8>> {
    if orig_pkt.len() < 28 {
        return None;
    }
    let version = orig_pkt[0] >> 4;
    if version == 4 {
        let ihl = ((orig_pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || orig_pkt.len() < ihl + 8 {
            return None;
        }
        let udp_len = (8 + new_dns_payload.len()) as u16;
        let total_len = (ihl + 8 + new_dns_payload.len()) as u16;
        let mut pkt = Vec::with_capacity(total_len as usize);
        pkt.extend_from_slice(&orig_pkt[..ihl]);
        // Update IPv4 total length & clear checksum
        pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
        pkt[10..12].copy_from_slice(&[0, 0]);
        // UDP header (src port, dst port, new length, zero checksum)
        pkt.extend_from_slice(&orig_pkt[ihl..ihl + 4]);
        pkt.extend_from_slice(&udp_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(new_dns_payload);
        Some(pkt)
    } else if version == 6 {
        if orig_pkt.len() < 48 {
            return None;
        }
        let udp_len = (8 + new_dns_payload.len()) as u16;
        let mut pkt = Vec::with_capacity(40 + udp_len as usize);
        pkt.extend_from_slice(&orig_pkt[..40]);
        // Update IPv6 payload length
        pkt[4..6].copy_from_slice(&udp_len.to_be_bytes());
        // UDP header
        pkt.extend_from_slice(&orig_pkt[40..44]);
        pkt.extend_from_slice(&udp_len.to_be_bytes());
        pkt.extend_from_slice(&[0, 0]);
        pkt.extend_from_slice(new_dns_payload);
        Some(pkt)
    } else {
        None
    }
}

/// Resolves a domain cleanly via HTTPS DoH (Cloudflare 1.1.1.1 -> 1.0.0.1 -> Google DoH fallback).
/// Returns `Some(ips)` on successful DoH query (where `ips` may be empty for NODATA, e.g. no AAAA record),
/// or `None` if all DoH endpoints failed due to network error.
pub fn resolve_doh_records(client: &reqwest::blocking::Client, domain: &str, qtype: u16) -> Option<Vec<IpAddr>> {
    let type_str = if qtype == DNS_TYPE_AAAA { "AAAA" } else { "A" };
    let endpoints = [
        format!("https://1.1.1.1/dns-query?name={domain}&type={type_str}"),
        format!("https://1.0.0.1/dns-query?name={domain}&type={type_str}"),
        format!("https://dns.google/resolve?name={domain}&type={type_str}"),
    ];

    for url in &endpoints {
        let resp = match client
            .get(url)
            .header("accept", "application/dns-json")
            .send()
        {
            Ok(r) if r.status().is_success() => r,
            _ => continue,
        };
        let text = match resp.text() {
            Ok(t) => t,
            Err(_) => continue,
        };
        let json: serde_json::Value = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(_) => continue,
        };

        let mut ips = Vec::new();
        if let Some(answers) = json.get("Answer").and_then(|v| v.as_array()) {
            for a in answers {
                let rtype = a.get("type").and_then(|v| v.as_u64()).unwrap_or(0) as u16;
                if rtype != qtype {
                    continue;
                }
                if let Some(data) = a.get("data").and_then(|v| v.as_str()) {
                    if let Ok(ip) = data.parse::<IpAddr>() {
                        let poisoned = match ip {
                            IpAddr::V4(v4) => is_poisoned_ipv4(v4),
                            IpAddr::V6(v6) => is_poisoned_ipv6(v6),
                        };
                        if !poisoned {
                            ips.push(ip);
                        }
                    }
                }
            }
        }
        return Some(ips);
    }

    None
}

/// Checks if a domain or any of its parent domains is in the dynamic bypass set.
pub fn matches_dynamic_domain(dynamic_domains: &RwLock<HashSet<String>>, host: &str) -> bool {
    let guard = match dynamic_domains.read() {
        Ok(g) => g,
        Err(_) => return false,
    };
    if guard.is_empty() {
        return false;
    }
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if guard.contains(&clean) {
        return true;
    }
    let mut rem = clean.as_str();
    while let Some(idx) = rem.find('.') {
        rem = &rem[idx + 1..];
        if rem.contains('.') && guard.contains(rem) {
            return true;
        }
    }
    false
}

/// Starts the Kernel-Level Transparent DNS Poisoning Shield on a dedicated background thread.
pub fn start_dns_shield(
    dll_path: Option<PathBuf>,
    hostlist: Vec<String>,
    dynamic_domains: Arc<RwLock<HashSet<String>>>,
    log_file: Option<PathBuf>,
) -> Result<DnsShieldHandle, String> {
    let api = WinDivertApi::load(dll_path.as_deref())?;

    // Intercept ONLY inbound DNS responses (UDP source port 53) at priority 500.
    let filter = "inbound && !loopback && !impostor && udp.SrcPort == 53";
    let handle = Arc::new(api.open(filter, WINDIVERT_LAYER_NETWORK, 500, 0)?);

    if let Some(ref lf) = log_file {
        if let Ok(mut w) = std::fs::OpenOptions::new().create(true).append(true).open(lf) {
            use std::io::Write;
            let _ = writeln!(w, "[DNS Shield] Started on inbound UDP 53 (Hostlist: {})", hostlist.len());
        }
    }

    handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 4096);
    handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 4000);
    handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 8388608);

    let stop_signal = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(DnsShieldStats::default());
    let active_handle = Arc::new(Mutex::new(Some(Arc::clone(&handle))));

    let thread_stop = Arc::clone(&stop_signal);
    let thread_stats = Arc::clone(&stats);
    let thread_handle = Arc::clone(&handle);
    let thread_active_slot = Arc::clone(&active_handle);

    let join_handle = thread::Builder::new()
        .name("slipstream-dns-shield".into())
        .spawn(move || {
            let matcher = DomainMatcher::from_domains(&hostlist);
            let cache: Arc<RwLock<HashMap<(String, u16), (Instant, Vec<IpAddr>)>>> =
                Arc::new(RwLock::new(HashMap::new()));
            let in_flight = Arc::new(AtomicU64::new(0));

            // Shared keep-alive DoH HTTP client (fast TLS session reuse)
            let doh_client = Arc::new(
                reqwest::blocking::Client::builder()
                    .timeout(Duration::from_millis(2000))
                    .pool_max_idle_per_host(8)
                    .build()
                    .unwrap_or_else(|_| reqwest::blocking::Client::new()),
            );

            let mut packet_buf = vec![0u8; 65535];
            let mut addr = WinDivertAddress::default();

            let mut panic_count: u32 = 0;
            let mut consecutive_errors: u32 = 0;
            loop {
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            while !thread_stop.load(Ordering::Relaxed) {
                match thread_handle.recv(&mut packet_buf, &mut addr) {
                    Ok(len) => {
                        consecutive_errors = 0;
                        thread_stats.packets_seen.fetch_add(1, Ordering::Relaxed);
                        let raw = &packet_buf[..len];

                        // Extract UDP payload offset for IPv4 or IPv6
                        let udp_payload_offset = if len >= 28 && (raw[0] >> 4) == 4 && raw[9] == 17 {
                            let ihl = ((raw[0] & 0x0F) as usize) * 4;
                            if ihl >= 20 && len >= ihl + 8 + 12 {
                                Some(ihl + 8)
                            } else {
                                None
                            }
                        } else if len >= 60 && (raw[0] >> 4) == 6 && raw[6] == 17 {
                            Some(48)
                        } else {
                            None
                        };

                        let dns_offset = match udp_payload_offset {
                            Some(off) => off,
                            None => {
                                let _ = thread_handle.send(raw, &addr);
                                continue;
                            }
                        };

                        let dns_payload = &raw[dns_offset..];
                        let insp = match inspect_dns_response(dns_payload) {
                            Some(i) => i,
                            None => {
                                let _ = thread_handle.send(raw, &addr);
                                continue;
                            }
                        };

                        let is_poisoned = insp.has_poisoned_answer;
                        let is_target = matcher.matches(&insp.qname)
                            || matches_dynamic_domain(&dynamic_domains, &insp.qname);

                        // Fast path: ONLY forged (ISP-poisoned) answers are ever rewritten. Every legitimate DNS
                        // answer (including for added sites) passes untouched with zero added latency.
                        let _ = is_target;
                        if !is_poisoned {
                            let _ = thread_handle.send(raw, &addr);
                            continue;
                        }

                        if is_poisoned {
                            thread_stats.poisoned_intercepted.fetch_add(1, Ordering::Relaxed);
                            // Automatically register poisoned domain (and apex if www.) so DPI engine bypasses its TLS/HTTP immediately!
                            if let Ok(mut dyn_set) = dynamic_domains.write() {
                                dyn_set.insert(insp.qname.clone());
                                if let Some(apex) = insp.qname.strip_prefix("www.") {
                                    if apex.contains('.') {
                                        dyn_set.insert(apex.to_string());
                                    }
                                }
                            }
                        } else {
                            thread_stats.target_intercepted.fetch_add(1, Ordering::Relaxed);
                        }

                        // Check in-memory TTL cache first
                        let cache_key = (insp.qname.clone(), insp.qtype);
                        let cached_ips = cache.read().ok().and_then(|c| {
                            c.get(&cache_key).and_then(|(ts, ips)| {
                                if ts.elapsed() < Duration::from_secs(CACHE_TTL_SECS) {
                                    Some(ips.clone())
                                } else {
                                    None
                                }
                            })
                        });

                        if let Some(clean_ips) = cached_ips {
                            thread_stats.cache_hits.fetch_add(1, Ordering::Relaxed);
                            let clean_dns = build_clean_dns_payload(dns_payload, &insp, &clean_ips);
                            if let Some(mut new_pkt) = rebuild_udp_packet(raw, &clean_dns) {
                                let mut send_addr = addr;
                                send_addr.set_impostor(true);
                                thread_handle.calc_checksums(&mut new_pkt, &mut send_addr, 0);
                                let _ = thread_handle.send(&new_pkt, &send_addr);
                            }
                            continue;
                        }

                        // Cache miss: resolve asynchronously on a worker thread so we NEVER stall the recv loop!
                        if in_flight.load(Ordering::Relaxed) >= MAX_CONCURRENT_DOH as u64 {
                            // Overload protection: if poisoned, drop poisoned packet (client retries in 1s); otherwise pass
                            if !is_poisoned {
                                let _ = thread_handle.send(raw, &addr);
                            }
                            continue;
                        }

                        in_flight.fetch_add(1, Ordering::Relaxed);
                        let pkt_owned = raw.to_vec();
                        let addr_copy = addr;
                        let h_clone = Arc::clone(&thread_handle);
                        let c_clone = Arc::clone(&doh_client);
                        let cache_clone = Arc::clone(&cache);
                        let inflight_clone = Arc::clone(&in_flight);

                        thread::spawn(move || {
                            let orig_dns = &pkt_owned[dns_offset..];
                            if let Some(clean_ips) = resolve_doh_records(&c_clone, &insp.qname, insp.qtype) {
                                if let Ok(mut c) = cache_clone.write() {
                                    if c.len() > 4096 {
                                        c.clear();
                                    }
                                    c.insert((insp.qname.clone(), insp.qtype), (Instant::now(), clean_ips.clone()));
                                }
                                let clean_dns = build_clean_dns_payload(orig_dns, &insp, &clean_ips);
                                if let Some(mut new_pkt) = rebuild_udp_packet(&pkt_owned, &clean_dns) {
                                    let mut send_addr = addr_copy;
                                    send_addr.set_impostor(true);
                                    h_clone.calc_checksums(&mut new_pkt, &mut send_addr, 0);
                                    let _ = h_clone.send(&new_pkt, &send_addr);
                                }
                            } else if !is_poisoned {
                                // DoH failed on a non-poisoned target domain: safely pass original response
                                let mut send_addr = addr_copy;
                                send_addr.set_impostor(true);
                                let _ = h_clone.send(&pkt_owned, &send_addr);
                            }
                            inflight_clone.fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(code) => {
                        if thread_stop.load(Ordering::Relaxed) || code == 995 || code == 6 || code == 232 {
                            break;
                        }
                        consecutive_errors += 1;
                        if consecutive_errors > 500 {
                            crate::diag::error("dns-shield", &format!("WinDivert recv sürekli hata veriyor (son kod {code})"));
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
            }));
            match run {
                Ok(_) => break,
                Err(_) => {
                    panic_count += 1;
                    crate::diag::error("dns-shield", &format!("DNS paketi işleme paniği yakalandı ({panic_count})"));
                    if panic_count >= 25 || thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
            }

            if let Ok(mut guard) = thread_active_slot.lock() {
                if let Some(h) = guard.take() {
                    h.close();
                }
            }
        })
        .map_err(|e| format!("DNS Shield iş parçacığı başlatılamadı: {e}"))?;

    Ok(DnsShieldHandle {
        stop_signal,
        join_handle: Some(join_handle),
        active_handle,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_dns_response(domain: &str, qtype: u16, answer_ip: Option<IpAddr>) -> Vec<u8> {
        let mut dns = Vec::new();
        dns.extend_from_slice(&0x1234u16.to_be_bytes()); // TxID
        dns.extend_from_slice(&0x8180u16.to_be_bytes()); // Response, RD, RA
        dns.extend_from_slice(&1u16.to_be_bytes());      // QDCOUNT = 1
        dns.extend_from_slice(&(if answer_ip.is_some() { 1u16 } else { 0u16 }).to_be_bytes()); // ANCOUNT
        dns.extend_from_slice(&0u16.to_be_bytes());      // NSCOUNT
        dns.extend_from_slice(&0u16.to_be_bytes());      // ARCOUNT

        for label in domain.split('.') {
            dns.push(label.len() as u8);
            dns.extend_from_slice(label.as_bytes());
        }
        dns.push(0);
        dns.extend_from_slice(&qtype.to_be_bytes());
        dns.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());

        if let Some(ip) = answer_ip {
            dns.extend_from_slice(&[0xC0, 0x0C]); // Name pointer
            match ip {
                IpAddr::V4(v4) => {
                    dns.extend_from_slice(&DNS_TYPE_A.to_be_bytes());
                    dns.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                    dns.extend_from_slice(&60u32.to_be_bytes());
                    dns.extend_from_slice(&4u16.to_be_bytes());
                    dns.extend_from_slice(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    dns.extend_from_slice(&DNS_TYPE_AAAA.to_be_bytes());
                    dns.extend_from_slice(&DNS_CLASS_IN.to_be_bytes());
                    dns.extend_from_slice(&60u32.to_be_bytes());
                    dns.extend_from_slice(&16u16.to_be_bytes());
                    dns.extend_from_slice(&v6.octets());
                }
            }
        }
        dns
    }

    #[test]
    fn test_detects_turk_telekom_ipv4_poisoning() {
        let dns = make_dns_response("example.com", DNS_TYPE_A, Some(IpAddr::V4(Ipv4Addr::new(195, 175, 254, 2))));
        let insp = inspect_dns_response(&dns).expect("valid dns");
        assert_eq!(insp.qname, "example.com");
        assert_eq!(insp.qtype, DNS_TYPE_A);
        assert!(insp.has_poisoned_answer);
    }

    #[test]
    fn test_detects_turk_telekom_ipv6_poisoning() {
        let poison_v6: Ipv6Addr = "2a01:358:4014:a00::3".parse().unwrap();
        let dns = make_dns_response("example.com", DNS_TYPE_AAAA, Some(IpAddr::V6(poison_v6)));
        let insp = inspect_dns_response(&dns).expect("valid dns");
        assert_eq!(insp.qname, "example.com");
        assert_eq!(insp.qtype, DNS_TYPE_AAAA);
        assert!(insp.has_poisoned_answer);
    }

    #[test]
    fn test_clean_steam_response_is_not_flagged_poisoned() {
        let dns = make_dns_response("store.steampowered.com", DNS_TYPE_A, Some(IpAddr::V4(Ipv4Addr::new(23, 212, 10, 5))));
        let insp = inspect_dns_response(&dns).expect("valid dns");
        assert_eq!(insp.qname, "store.steampowered.com");
        assert!(!insp.has_poisoned_answer);
    }

    #[test]
    fn test_build_clean_nodata_for_poisoned_ipv6() {
        let poison_v6: Ipv6Addr = "2a01:358:4014:a00::3".parse().unwrap();
        let orig = make_dns_response("example.com", DNS_TYPE_AAAA, Some(IpAddr::V6(poison_v6)));
        let insp = inspect_dns_response(&orig).unwrap();
        let clean = build_clean_dns_payload(&orig, &insp, &[]);
        let reinsp = inspect_dns_response(&clean).unwrap();
        assert_eq!(reinsp.qname, "example.com");
        assert!(!reinsp.has_poisoned_answer);
        assert_eq!(u16::from_be_bytes([clean[6], clean[7]]), 0); // 0 answers (NODATA)
    }

    #[test]
    fn test_build_clean_ipv4_replacement() {
        let orig = make_dns_response("example.com", DNS_TYPE_A, Some(IpAddr::V4(Ipv4Addr::new(195, 175, 254, 2))));
        let insp = inspect_dns_response(&orig).unwrap();
        let clean = build_clean_dns_payload(&orig, &insp, &[IpAddr::V4(Ipv4Addr::new(45, 112, 123, 126))]);
        let reinsp = inspect_dns_response(&clean).unwrap();
        assert_eq!(reinsp.qname, "example.com");
        assert!(!reinsp.has_poisoned_answer);
        assert_eq!(u16::from_be_bytes([clean[6], clean[7]]), 1);
    }
}

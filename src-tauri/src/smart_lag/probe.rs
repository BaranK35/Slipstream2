//! Source-bound physical egress detection, `IcmpSendEcho2Ex` unpoisoned physical ICMP probing,
//! hardened Win32 physical UDP socket creation, rate-limited backbone identity management,
//! and strict `< 35 ms` Istanbul POP selector (`probe.rs`).
//!
//! Fixes RC6 (removes distant `188.114.x.x` EU POPs, enforces `< 35 ms` ingress RTT, disables
//! `SIO_UDP_CONNRESET` / `SIO_UDP_NETRESET`, uses deadline loops instead of breaking on transient
//! socket errors) and RC9 (always binds `IcmpSendEcho2Ex` to `SourceAddress = physical_ip` so
//! direct ISP baselines are never poisoned by active Wintun routes).

use crate::smart_lag::fec::{
    unwrap_fec_frame, wrap_fec_frame, FecDedupWindow, FecRxDecision, FEC_HDR_LEN,
    TRVPS_INNER_MTU, WARP_INNER_MTU,
};
use crate::smart_lag::packet::{
    build_ipv4_icmp_echo_sized, clear_wg_reserved, patch_wg_reserved, PROBE_ICMP_ID,
};
use crate::smart_lag::wintun::WintunSession;
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use boringtun::noise::{Tunn, TunnResult};
use boringtun::x25519::{PublicKey, StaticSecret};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
use socket2::{Domain, Protocol, Socket, Type};
use std::{
    ffi::c_void,
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    os::windows::io::AsRawSocket,
    path::Path,
    sync::{
        atomic::{AtomicU32, Ordering},
        Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

/// Dedicated Private Single-Tenant TR-VPS Telemetry & Kernel WireGuard Gaming Backbone (`wg-smartlag`).
pub const TRVPS_PUBLIC_IPV4: Ipv4Addr = Ipv4Addr::new(89, 144, 10, 75);
pub const TRVPS_FEC_ENDPOINT_STR: &str = "89.144.10.75:27090";
pub const TRVPS_WG_ENDPOINT_STR: &str = "89.144.10.75:27089";
pub const TRVPS_TELEMETRY_BASE: &str = "http://89.144.10.75:27088";
pub const TRVPS_API_KEY: &str = "slp-smartlag-2026-v2";

/// Verified Istanbul Anycast WireGuard (`:2408`) ingress candidates ONLY.
/// Strictly excludes distant EU `188.114.x.x` POPs (RC6).
pub const BACKBONE_CANDIDATES: &[&str] = &[
    "162.159.193.13:2408",
    "162.159.193.12:2408",
    "162.159.193.4:2408",
    "162.159.193.2:2408",
    "162.159.193.5:2408",
    "162.159.193.8:2408",
    "162.159.193.10:2408",
    "162.159.195.1:2408",
    "162.159.195.4:2408",
    "162.159.195.2:2408",
    "162.159.195.5:2408",
    "162.159.195.3:2408",
    "162.159.192.14:2408",
    "162.159.192.10:2408",
    "162.159.192.11:2408",
    "162.159.192.2:2408",
    "162.159.192.8:2408",
];

const MAX_INGRESS_RTT_MS: u32 = 35;
const MAX_HANDSHAKE_RTT_MS: u32 = 55;
const MAX_INGRESS_JITTER_MS: f32 = 5.0;
const IDENTITY_REFRESH_COOLDOWN_SECS: u64 = 600; // 10 minutes
const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
const SIO_UDP_NETRESET: u32 = 0x9800_000F;
const FALLBACK_EU_PROBE_IP: Ipv4Addr = Ipv4Addr::new(178, 107, 12, 77);
const SECONDARY_EU_PROBE_IP: Ipv4Addr = Ipv4Addr::new(178, 107, 10, 199);

static NEXT_TUNN_INDEX: AtomicU32 = AtomicU32::new(1);
static LAST_IDENTITY_REFRESH: Mutex<Option<Instant>> = Mutex::new(None);
static LAST_STANDBY_IDENTITY_REFRESH: Mutex<Option<Instant>> = Mutex::new(None);

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BackboneIdentity {
    pub private_key_b64: String,
    pub peer_public_key_b64: String,
    pub client_id_b64: String,
    pub tun_ipv4: String,
}

impl BackboneIdentity {
    /// Decodes the 3-byte Cloudflare WARP `reserved` routing header from `client_id_b64`.
    pub fn reserved_bytes(&self) -> Option<[u8; 3]> {
        let cid = B64.decode(&self.client_id_b64).ok()?;
        if cid.len() >= 3 {
            Some([cid[0], cid[1], cid[2]])
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct PingStats {
    pub median_ms: u32,
    pub jitter_ms: f32,
    pub loss_pct: u8,
    pub samples: usize,
}

pub struct SelectedPopSlot {
    pub endpoint: SocketAddr,
    pub tun_ip: Ipv4Addr,
    pub provider: &'static str,
    pub ingress_rtt_ms: u32,
    pub game_rtt_ms: u32,
    pub jitter_ms: f32,
    pub tunn: Tunn,
    pub sock: UdpSocket,
    pub reserved: [u8; 3],
    pub fec_enabled: bool,
    pub fec_initial_tx_seq: u32,
    pub fec_dedup: FecDedupWindow,
    pub inner_mtu: u16,
}

#[repr(C)]
#[allow(dead_code)]
struct IcmpEchoReplyHeader {
    address: u32,
    status: u32,
    round_trip_time: u32,
    data_size: u16,
    reserved: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
#[allow(dead_code)]
struct MibIpAddrRow {
    dw_addr: u32,
    dw_index: u32,
    dw_mask: u32,
    dw_bcast_addr: u32,
    dw_reasm_size: u32,
    unused1: u16,
    w_type: u16,
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetBestInterface(dwDestAddr: u32, pdwBestIfIndex: *mut u32) -> u32;
    fn GetIpAddrTable(pIpAddrTable: *mut u8, pdwSize: *mut u32, bOrder: i32) -> u32;
    fn IcmpCreateFile() -> isize;
    fn IcmpCloseHandle(IcmpHandle: isize) -> i32;
    fn IcmpSendEcho2Ex(
        IcmpHandle: isize,
        Event: isize,
        ApcRoutine: *const c_void,
        ApcContext: *const c_void,
        SourceAddress: u32,
        DestinationAddress: u32,
        RequestData: *const u8,
        RequestSize: u16,
        RequestOptions: *const c_void,
        ReplyBuffer: *mut u8,
        ReplySize: u32,
        Timeout: u32,
    ) -> u32;
}

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
    fn WSAIoctl(
        s: usize,
        dwIoControlCode: u32,
        lpvInBuffer: *const c_void,
        cbInBuffer: u32,
        lpvOutBuffer: *mut c_void,
        cbOutBuffer: u32,
        lpcbBytesReturned: *mut u32,
        lpOverlapped: *mut c_void,
        lpCompletionRoutine: *const c_void,
    ) -> i32;
}

/// Computes median RTT, half-spread jitter, and loss percentage from collected RTT samples.
pub(crate) fn compute_ping_stats(rtts_ms: &[f32], sent: usize) -> Option<PingStats> {
    if sent == 0 || rtts_ms.is_empty() {
        return None;
    }
    let mut sorted = rtts_ms.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let median_ms = sorted[sorted.len() / 2].round().max(1.0) as u32;
    let raw_jitter = if sorted.len() >= 2 {
        (sorted[sorted.len() - 1] - sorted[0]) * 0.5
    } else {
        0.0
    };
    let jitter_ms = (raw_jitter * 10.0).round() / 10.0;
    let lost = sent.saturating_sub(sorted.len());
    let loss_pct = ((lost * 100) / sent).min(100) as u8;
    Some(PingStats {
        median_ms,
        jitter_ms,
        loss_pct,
        samples: sorted.len(),
    })
}

fn is_wintun_or_invalid_physical_ip(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    // Exclude Wintun ranges (172.16.x.x, 10.77.x.x), loopback, link-local, unspecified, multicast
    (o[0] == 172 && o[1] == 16)
        || (o[0] == 10 && o[1] == 77)
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_multicast()
}

/// Detects the host's physical IPv4 address and interface index, strictly avoiding the Wintun
/// virtual adapter (`172.16.x.x` / `SlipstreamSmartRoute`).
pub fn detect_physical_egress() -> Result<(Ipv4Addr, u32), String> {
    let wintun_if = WintunSession::find_existing_if_index();
    // Targets guaranteed NEVER to be routed into Wintun
    let probe_targets: [(Ipv4Addr, u16); 3] = [
        (Ipv4Addr::new(162, 159, 193, 13), 2408),
        (Ipv4Addr::new(1, 1, 1, 1), 443),
        (Ipv4Addr::new(8, 8, 8, 8), 53),
    ];

    for (dst_ip, port) in probe_targets {
        let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
            continue;
        };
        if sock.connect(SocketAddrV4::new(dst_ip, port)).is_err() {
            continue;
        }
        let Ok(local_addr) = sock.local_addr() else {
            continue;
        };
        let IpAddr::V4(local_ip) = local_addr.ip() else {
            continue;
        };
        if is_wintun_or_invalid_physical_ip(local_ip) {
            continue;
        }
        let mut best_if: u32 = 0;
        let dest_be = u32::from_ne_bytes(dst_ip.octets());
        let rc = unsafe { GetBestInterface(dest_be, &mut best_if) };
        if rc == 0 && best_if != 0 && wintun_if != Some(best_if) {
            return Ok((local_ip, best_if));
        }
    }

    // Fallback: inspect Windows IPv4 address table for any non-Wintun, non-loopback physical NIC
    if let Some(found) = fallback_physical_from_ip_table(wintun_if) {
        return Ok(found);
    }

    Err("Fiziksel IPv4 ağ çıkışı tespit edilemedi".into())
}

fn fallback_physical_from_ip_table(wintun_if: Option<u32>) -> Option<(Ipv4Addr, u32)> {
    let mut size: u32 = 0;
    unsafe {
        GetIpAddrTable(std::ptr::null_mut(), &mut size, 0);
    }
    if size < 4 {
        return None;
    }
    let mut buf = vec![0u8; size as usize];
    let rc = unsafe { GetIpAddrTable(buf.as_mut_ptr(), &mut size, 0) };
    if rc != 0 {
        return None;
    }
    let count = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MibIpAddrRow>();
    let max_rows = (buf.len().saturating_sub(4)) / row_size;
    let n = count.min(max_rows);

    for i in 0..n {
        let row = unsafe {
            std::ptr::read_unaligned(buf.as_ptr().add(4 + i * row_size) as *const MibIpAddrRow)
        };
        if row.dw_index == 0 || wintun_if == Some(row.dw_index) {
            continue;
        }
        let ip = Ipv4Addr::from(row.dw_addr.to_ne_bytes());
        if !is_wintun_or_invalid_physical_ip(ip) {
            return Some((ip, row.dw_index));
        }
    }
    None
}

/// Creates a physical-NIC-bound UDP socket with:
/// - `IP_UNICAST_IF` (31) pinned to `if_index` (prevents outer WireGuard packets looping into Wintun)
/// - 4 MiB `SO_RCVBUF` / 2 MiB `SO_SNDBUF` (absorbs LAN bursts while preventing non-paged kernel
///   pool `WSAENOBUFS 10055` pressure on custom Windows builds with 1 MB AFD defaults)
/// - `SIO_UDP_CONNRESET` (`0x9800000C`) and `SIO_UDP_NETRESET` (`0x9800000F`) disabled so stray
///   ICMP Port/Net Unreachable replies NEVER terminate `recv_from`
/// - Explicit `IP_TOS = 0` (`DSCP CS0`) so Turkish ISP BRAS policers never add CS4 re-marking jitter.
pub fn create_bound_physical_udp_socket(
    local_ip: Ipv4Addr,
    if_index: u32,
) -> Result<UdpSocket, String> {
    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
        .map_err(|e| format!("UDP soket oluşturulamadı: {e}"))?;
    let _ = sock.set_recv_buffer_size(4 * 1024 * 1024);
    let _ = sock.set_send_buffer_size(2 * 1024 * 1024);

    let raw = sock.as_raw_socket() as usize;
    let if_be = if_index.to_be_bytes();
    let tos_cs0: u32 = 0;
    unsafe {
        // IPPROTO_IP (0), IP_UNICAST_IF (31): takes interface index in network byte order
        setsockopt(raw, 0, 31, if_be.as_ptr(), 4);
        // IPPROTO_IP (0), IP_TOS (3): strictly enforce pure DSCP CS0 (0)
        setsockopt(raw, 0, 3, (&tos_cs0 as *const u32).cast::<u8>(), 4);

        let disable: u32 = 0;
        let mut bytes_ret: u32 = 0;
        WSAIoctl(
            raw,
            SIO_UDP_CONNRESET,
            (&disable as *const u32).cast::<c_void>(),
            4,
            std::ptr::null_mut(),
            0,
            &mut bytes_ret,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
        WSAIoctl(
            raw,
            SIO_UDP_NETRESET,
            (&disable as *const u32).cast::<c_void>(),
            4,
            std::ptr::null_mut(),
            0,
            &mut bytes_ret,
            std::ptr::null_mut(),
            std::ptr::null(),
        );
    }

    sock.bind(&SocketAddrV4::new(local_ip, 0).into())
        .map_err(|e| format!("Fiziksel NIC soket bağlama hatası ({local_ip}): {e}"))?;
    Ok(sock.into())
}

/// Measures true physical-path ICMP RTT using `iphlpapi::IcmpSendEcho2Ex` strictly bound to
/// `SourceAddress = physical_ip`, preventing route-table baseline poisoning even while Wintun
/// routes are active (RC9).
pub fn ping_physical(
    physical_ip: Ipv4Addr,
    target: Ipv4Addr,
    count: usize,
    timeout_ms: u32,
) -> Option<PingStats> {
    if count == 0 {
        return None;
    }
    let h = unsafe { IcmpCreateFile() };
    if h == 0 || h == -1 {
        return None;
    }

    let src_be = u32::from_ne_bytes(physical_ip.octets());
    let dst_be = u32::from_ne_bytes(target.octets());
    // Windows tcpip.sys sweeps ICMP timeouts on a 500ms coarse timer; Timeout < 1000ms can
    // fire IP_REQ_TIMED_OUT (11010) prematurely in 40-80ms. Healthy replies still return immediately.
    let effective_timeout = timeout_ms.max(1000);
    let payload = *b"SLIPPING";
    // 256 bytes, 8-byte aligned — safely exceeds both ICMP_ECHO_REPLY and ICMP_ECHO_REPLY32 + data + 8B
    let mut reply_buf = [0u64; 32];
    let mut rtts = Vec::with_capacity(count);

    for i in 0..count {
        let t0 = Instant::now();
        let n = unsafe {
            IcmpSendEcho2Ex(
                h,
                0,
                std::ptr::null(),
                std::ptr::null(),
                src_be,
                dst_be,
                payload.as_ptr(),
                payload.len() as u16,
                std::ptr::null(),
                reply_buf.as_mut_ptr().cast::<u8>(),
                (reply_buf.len() * 8) as u32,
                effective_timeout,
            )
        };
        if n > 0 {
            let rep = unsafe { &*reply_buf.as_ptr().cast::<IcmpEchoReplyHeader>() };
            if rep.status == 0 {
                // Kernel RTT is integer ms; combine with sub-ms elapsed when RTT == 0
                let ms = if rep.round_trip_time > 0 {
                    rep.round_trip_time as f32
                } else {
                    (t0.elapsed().as_secs_f32() * 1000.0).max(0.5)
                };
                rtts.push(ms);
            }
        }
        if i + 1 < count {
            thread::sleep(Duration::from_millis(65));
        }
    }

    unsafe {
        IcmpCloseHandle(h);
    }

    compute_ping_stats(&rtts, count)
}

/// Measures true physical-path TCP SYN-ACK (or RST) RTT strictly bound to `physical_ip`,
/// allowing accurate latency measurement to ICMP-blocked cloud game datacenters (AWS, GCP,
/// Azure, Riot, Epic) without route-table poisoning even while Wintun routes are active.
pub fn tcp_ping_physical(
    physical_ip: Ipv4Addr,
    target: Ipv4Addr,
    port: u16,
    count: usize,
    timeout_ms: u32,
) -> Option<PingStats> {
    if count == 0 || port == 0 {
        return None;
    }
    let timeout = Duration::from_millis(timeout_ms.max(400) as u64);
    let bind_addr = SocketAddr::from((physical_ip, 0));
    let dst_addr = SocketAddr::from((target, port));
    let mut rtts = Vec::with_capacity(count);

    for i in 0..count {
        let Ok(sock) = Socket::new(Domain::IPV4, Type::STREAM, Some(Protocol::TCP)) else {
            continue;
        };
        let _ = sock.set_nodelay(true);
        if sock.bind(&bind_addr.into()).is_err() {
            continue;
        }
        let t0 = Instant::now();
        match sock.connect_timeout(&dst_addr.into(), timeout) {
            Ok(()) => {
                rtts.push((t0.elapsed().as_secs_f32() * 1000.0).max(0.5));
            }
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                // Active TCP RST from destination host still proves exact round-trip RTT!
                rtts.push((t0.elapsed().as_secs_f32() * 1000.0).max(0.5));
            }
            Err(_) => {}
        }
        drop(sock);
        if i + 1 < count {
            thread::sleep(Duration::from_millis(55));
        }
    }

    compute_ping_stats(&rtts, count)
}

fn identity_is_valid(id: &BackboneIdentity) -> bool {
    let priv_ok = B64
        .decode(&id.private_key_b64)
        .map(|v| v.len() == 32)
        .unwrap_or(false);
    let pub_ok = B64
        .decode(&id.peer_public_key_b64)
        .map(|v| v.len() == 32)
        .unwrap_or(false);
    let cid_ok = B64
        .decode(&id.client_id_b64)
        .map(|v| v.len() >= 3)
        .unwrap_or(false);
    let ip_ok = id.tun_ipv4.parse::<Ipv4Addr>().is_ok();
    priv_ok && pub_ok && cid_ok && ip_ok
}

fn refresh_is_rate_limited(
    identity_file: &Path,
    last_refresh: &Mutex<Option<Instant>>,
) -> bool {
    let mem_limited = last_refresh
        .lock()
        .ok()
        .and_then(|g| *g)
        .map(|t| t.elapsed() < Duration::from_secs(IDENTITY_REFRESH_COOLDOWN_SECS))
        .unwrap_or(false);
    if mem_limited {
        return true;
    }
    fs::metadata(identity_file)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|mtime| SystemTime::now().duration_since(mtime).ok())
        .map(|age| age < Duration::from_secs(IDENTITY_REFRESH_COOLDOWN_SECS))
        .unwrap_or(false)
}

fn register_new_backbone_identity(
    identity_file: &Path,
    last_refresh: &Mutex<Option<Instant>>,
) -> Result<BackboneIdentity, String> {
    let secret = StaticSecret::random_from_rng(OsRng);
    let public = PublicKey::from(&secret);
    let priv_b64 = B64.encode(secret.to_bytes());
    let pub_b64 = B64.encode(public.as_bytes());

    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .user_agent("okhttp/3.12.1")
        .build()
        .map_err(|e| e.to_string())?;

    let body = serde_json::json!({
        "key": pub_b64,
        "install_id": "",
        "fcm_token": "",
        "tos": "2020-09-01T00:00:00.000Z",
        "model": "PC",
        "locale": "en_US"
    });

    let resp: serde_json::Value = client
        .post("https://api.cloudflareclient.com/v0a2158/reg")
        .json(&body)
        .send()
        .map_err(|e| format!("Akıllı omurga kaydı başarısız: {e}"))?
        .json()
        .map_err(|e| format!("Omurga yanıtı okunamadı: {e}"))?;

    let peer_pub = resp["config"]["peers"][0]["public_key"]
        .as_str()
        .ok_or("Omurga peer anahtarı eksik")?
        .to_string();
    let client_id = resp["config"]["client_id"]
        .as_str()
        .ok_or("Omurga client_id eksik")?
        .to_string();
    let tun_ipv4 = resp["config"]["interface"]["addresses"]["v4"]
        .as_str()
        .unwrap_or("172.16.0.2")
        .to_string();

    let id = BackboneIdentity {
        private_key_b64: priv_b64,
        peer_public_key_b64: peer_pub,
        client_id_b64: client_id,
        tun_ipv4,
    };
    if !identity_is_valid(&id) {
        return Err("Alınan omurga kimliği geçersiz".into());
    }
    if let Some(parent) = identity_file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(
        identity_file,
        serde_json::to_string_pretty(&id).unwrap_or_default(),
    );
    if let Ok(mut g) = last_refresh.lock() {
        *g = Some(Instant::now());
    }
    Ok(id)
}

fn ensure_identity_at_path(
    file: &Path,
    force_refresh: bool,
    last_refresh: &Mutex<Option<Instant>>,
) -> Result<BackboneIdentity, String> {
    let cached = fs::read_to_string(file)
        .ok()
        .and_then(|raw| serde_json::from_str::<BackboneIdentity>(&raw).ok())
        .filter(identity_is_valid);

    if let Some(id) = cached {
        if !force_refresh || refresh_is_rate_limited(file, last_refresh) {
            return Ok(id);
        }
    }

    register_new_backbone_identity(file, last_refresh)
}

/// Loads `smart_route_identity.json` from `data_dir` or registers a fresh WireGuard backbone
/// identity if missing/corrupt. Rate-limits `force_refresh` to at most once every 10 minutes
/// when a valid cached identity already exists (RC11).
#[allow(dead_code)]
pub fn ensure_backbone_identity(
    data_dir: &Path,
    force_refresh: bool,
) -> Result<BackboneIdentity, String> {
    let file = data_dir.join("smart_route_identity.json");
    ensure_identity_at_path(&file, force_refresh, &LAST_IDENTITY_REFRESH)
}

/// Loads or registers two distinct WireGuard backbone identities (`smart_route_identity.json` and
/// `smart_route_standby_identity.json`) so active, warm-standby, and rescan slots NEVER share a
/// single Cloudflare WARP X25519 peer session.
pub fn ensure_backbone_identity_pair(
    data_dir: &Path,
) -> Result<(BackboneIdentity, BackboneIdentity), String> {
    ensure_backbone_identity_pair_with_refresh(data_dir, false)
}

/// Variant of [`ensure_backbone_identity_pair`] supporting rate-limited `force_refresh`.
pub fn ensure_backbone_identity_pair_with_refresh(
    data_dir: &Path,
    force_refresh: bool,
) -> Result<(BackboneIdentity, BackboneIdentity), String> {
    let primary_file = data_dir.join("smart_route_identity.json");
    let standby_file = data_dir.join("smart_route_standby_identity.json");

    let primary = ensure_identity_at_path(&primary_file, force_refresh, &LAST_IDENTITY_REFRESH)?;
    let mut standby = ensure_identity_at_path(
        &standby_file,
        force_refresh,
        &LAST_STANDBY_IDENTITY_REFRESH,
    )?;

    // Guarantee both identities have distinct X25519 keys & WARP client IDs
    if standby.private_key_b64 == primary.private_key_b64
        || standby.client_id_b64 == primary.client_id_b64
    {
        standby = register_new_backbone_identity(&standby_file, &LAST_STANDBY_IDENTITY_REFRESH)?;
    }

    Ok((primary, standby))
}

/// Pure Stage-A candidate filter & ranking helper (unit-tested).
///
/// Rejects `188.114.x.x`, `median_ms >= 35`, and `jitter_ms > 5.0`. Prefers `0%` loss
/// (falling back to `<= 20%` only if zero candidates achieved `0%`), sorts ascending by
/// `median_ms + 2.0 * jitter_ms`, and returns up to 4 candidates.
pub(crate) fn filter_and_rank_stage_a(
    results: Vec<(SocketAddr, PingStats)>,
) -> Vec<(SocketAddr, PingStats)> {
    let eligible: Vec<(SocketAddr, PingStats)> = results
        .into_iter()
        .filter(|(ep, st)| {
            let not_188 = match ep.ip() {
                IpAddr::V4(v4) => !(v4.octets()[0] == 188 && v4.octets()[1] == 114),
                IpAddr::V6(_) => false,
            };
            not_188
                && st.samples > 0
                && st.median_ms < MAX_INGRESS_RTT_MS
                && st.jitter_ms <= MAX_INGRESS_JITTER_MS
        })
        .collect();

    let mut chosen: Vec<(SocketAddr, PingStats)> = eligible
        .iter()
        .copied()
        .filter(|(_, st)| st.loss_pct == 0)
        .collect();

    if chosen.is_empty() {
        chosen = eligible
            .into_iter()
            .filter(|(_, st)| st.loss_pct <= 20)
            .collect();
    }

    chosen.sort_by(|(_, a), (_, b)| {
        let sa = (a.median_ms as f32) + 2.0 * a.jitter_ms;
        let sb = (b.median_ms as f32) + 2.0 * b.jitter_ms;
        sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
    });
    chosen.truncate(4);
    chosen
}

fn next_tunn_index() -> u32 {
    loop {
        let v = NEXT_TUNN_INDEX.fetch_add(1, Ordering::Relaxed);
        if v != 0 {
            return v;
        }
    }
}

#[derive(Clone, Copy)]
struct WgKeyMaterial {
    priv_bytes: [u8; 32],
    pub_bytes: [u8; 32],
    reserved: [u8; 3],
}

#[inline]
fn send_probe_wg_frame(
    sock: &UdpSocket,
    ep: SocketAddr,
    wg_bytes: &[u8],
    fec_enabled: bool,
    fec_seq: &mut u32,
    fec_buf: &mut Vec<u8>,
) {
    if fec_enabled {
        let seq = *fec_seq;
        *fec_seq = fec_seq.wrapping_add(1);
        wrap_fec_frame(seq, false, wg_bytes, fec_buf);
        let _ = sock.send_to(fec_buf, ep);
    } else {
        let _ = sock.send_to(wg_bytes, ep);
    }
}

#[inline]
fn decode_probe_wg_frame<'a>(
    raw: &'a mut [u8],
    fec_enabled: bool,
    dedup: &mut FecDedupWindow,
) -> Option<&'a mut [u8]> {
    if fec_enabled {
        let (seq, is_dup, _) = unwrap_fec_frame(raw)?;
        if dedup.accept(seq, is_dup) == FecRxDecision::DropDuplicate {
            return None;
        }
        Some(&mut raw[FEC_HDR_LEN..])
    } else {
        Some(raw)
    }
}

/// Stage B helper: completes a WireGuard handshake on `ep` within a strict deadline loop
/// (ignoring transient `WouldBlock`/`ConnectionReset`). Measures wire RTT immediately on
/// `recv_from` BEFORE Curve25519 `decapsulate()` CPU work, enforces `< 55 ms` handshake ceiling
/// (Stage A already enforces `< 35 ms` physical ICMP), and reports Stage A's `ingress_stats.median_ms`.
fn handshake_pop_slot(
    ep: SocketAddr,
    ingress_stats: PingStats,
    keys: WgKeyMaterial,
    local_ip: Ipv4Addr,
    if_index: u32,
    fec_enabled: bool,
) -> Option<(SocketAddr, u32, Tunn, UdpSocket, u32, FecDedupWindow)> {
    let sock = create_bound_physical_udp_socket(local_ip, if_index).ok()?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(75)));

    let mut tunn = Tunn::new(
        StaticSecret::from(keys.priv_bytes),
        PublicKey::from(keys.pub_bytes),
        None,
        Some(25),
        next_tunn_index(),
        None,
    )
    .ok()?;

    let mut out = [0u8; 2048];
    let mut inp = [0u8; 2048];
    let mut dec = [0u8; 2048];
    let mut fec_buf = Vec::with_capacity(2048);
    let mut fec_seq: u32 = 1;
    let mut fec_dedup = FecDedupWindow::new();

    if let TunnResult::WriteToNetwork(b) = tunn.format_handshake_initiation(&mut out, false) {
        patch_wg_reserved(b, keys.reserved);
        send_probe_wg_frame(&sock, ep, b, fec_enabled, &mut fec_seq, &mut fec_buf);
    } else {
        return None;
    }

    let mut hs_start = Instant::now();
    let deadline = hs_start + Duration::from_millis(450);
    let mut hs_rtt_ms: Option<u32> = None;

    while Instant::now() < deadline {
        match sock.recv_from(&mut inp) {
            Ok((n, src)) => {
                // Capture wire RTT immediately BEFORE Curve25519 decapsulate() CPU time
                let recv_elapsed_ms = (hs_start.elapsed().as_millis() as u32).max(1);
                if n < 4 || src != ep {
                    continue;
                }
                let Some(wg_slice) = decode_probe_wg_frame(&mut inp[..n], fec_enabled, &mut fec_dedup)
                else {
                    continue;
                };
                if wg_slice.len() < 4 {
                    continue;
                }
                let msg_type = wg_slice[0];
                clear_wg_reserved(wg_slice);
                match tunn.decapsulate(None, wg_slice, &mut dec) {
                    TunnResult::WriteToNetwork(b) => {
                        patch_wg_reserved(b, keys.reserved);
                        send_probe_wg_frame(&sock, ep, b, fec_enabled, &mut fec_seq, &mut fec_buf);
                        while let TunnResult::WriteToNetwork(b2) =
                            tunn.decapsulate(None, &[], &mut dec)
                        {
                            patch_wg_reserved(b2, keys.reserved);
                            send_probe_wg_frame(&sock, ep, b2, fec_enabled, &mut fec_seq, &mut fec_buf);
                        }
                        if msg_type == 2 {
                            hs_rtt_ms = Some(recv_elapsed_ms);
                            break;
                        }
                    }
                    TunnResult::Done => {
                        if msg_type == 2 {
                            hs_rtt_ms = Some(recv_elapsed_ms);
                            break;
                        } else if msg_type == 3 {
                            // Cookie Reply: re-initiate with freshly learned cookie
                            if let TunnResult::WriteToNetwork(b) =
                                tunn.format_handshake_initiation(&mut out, false)
                            {
                                patch_wg_reserved(b, keys.reserved);
                                hs_start = Instant::now();
                                send_probe_wg_frame(
                                    &sock,
                                    ep,
                                    b,
                                    fec_enabled,
                                    &mut fec_seq,
                                    &mut fec_buf,
                                );
                            }
                        }
                    }
                    _ => {}
                }
            }
            Err(_) => {
                // Deadline loop: never abort on WouldBlock / TimedOut / ConnectionReset / Interrupted
            }
        }
    }

    let rtt = hs_rtt_ms?;
    if rtt >= MAX_HANDSHAKE_RTT_MS {
        crate::diag::warn(
            "smartlag",
            &format!("WireGuard el sıkışma gecikmesi yüksek ({ep}: {rtt}ms >= {MAX_HANDSHAKE_RTT_MS}ms); düğüm atlandı"),
        );
        return None;
    }

    // Initialize boringtun internal timer state (`TimeCurrent > 0`) immediately after handshake
    // before Stage C probes so warm standby slots never start with uninitialized timer epochs.
    if let TunnResult::WriteToNetwork(b) = tunn.update_timers(&mut out) {
        patch_wg_reserved(b, keys.reserved);
        send_probe_wg_frame(&sock, ep, b, fec_enabled, &mut fec_seq, &mut fec_buf);
    }

    Some((ep, ingress_stats.median_ms.max(1), tunn, sock, fec_seq, fec_dedup))
}

/// Stage C helper: sends `probe_count` in-tunnel ICMP Echo probes (`PROBE_ICMP_ID`, exact IPv4
/// size `total_ip_len`) over a pre-handshaked WireGuard slot and computes RTT/jitter/loss.
#[allow(clippy::too_many_arguments)]
fn probe_handshaked_slot_icmp_sized(
    tunn: &mut Tunn,
    sock: &UdpSocket,
    ep: SocketAddr,
    reserved: [u8; 3],
    tun_ip: Ipv4Addr,
    target: Ipv4Addr,
    fec_enabled: bool,
    fec_seq: &mut u32,
    fec_dedup: &mut FecDedupWindow,
    total_ip_len: usize,
    probe_count: usize,
) -> Option<PingStats> {
    let _ = sock.set_read_timeout(Some(Duration::from_millis(60)));
    let mut out = [0u8; 2048];
    let mut inp = [0u8; 2048];
    let mut dec = [0u8; 2048];
    let mut fec_buf = Vec::with_capacity(2048);
    let mut rtts = Vec::with_capacity(probe_count);

    for seq in 1..=(probe_count as u16) {
        let icmp = build_ipv4_icmp_echo_sized(tun_ip, target, PROBE_ICMP_ID, seq, total_ip_len);
        let t0 = Instant::now();
        if let TunnResult::WriteToNetwork(b) = tunn.encapsulate(&icmp, &mut out) {
            patch_wg_reserved(b, reserved);
            send_probe_wg_frame(sock, ep, b, fec_enabled, fec_seq, &mut fec_buf);
        } else {
            continue;
        }

        let deadline = t0 + Duration::from_millis(350);
        while Instant::now() < deadline {
            match sock.recv_from(&mut inp) {
                Ok((n, src)) => {
                    let recv_ms = t0.elapsed().as_secs_f32() * 1000.0;
                    if n < 4 || src != ep {
                        continue;
                    }
                    let Some(wg_slice) =
                        decode_probe_wg_frame(&mut inp[..n], fec_enabled, fec_dedup)
                    else {
                        continue;
                    };
                    if wg_slice.len() < 4 {
                        continue;
                    }
                    clear_wg_reserved(wg_slice);
                    match tunn.decapsulate(None, wg_slice, &mut dec) {
                        TunnResult::WriteToNetwork(b) => {
                            patch_wg_reserved(b, reserved);
                            send_probe_wg_frame(sock, ep, b, fec_enabled, fec_seq, &mut fec_buf);
                        }
                        TunnResult::WriteToTunnelV4(ip_pkt, _)
                            if ip_pkt.len() >= 28 && (ip_pkt[0] >> 4) == 4 && ip_pkt[9] == 1 =>
                        {
                            let ihl = ((ip_pkt[0] & 0x0F) as usize) * 4;
                            if ihl >= 20 && ip_pkt.len() >= ihl + 8 && ip_pkt[ihl] == 0 {
                                let r_id = u16::from_be_bytes([ip_pkt[ihl + 4], ip_pkt[ihl + 5]]);
                                let r_seq = u16::from_be_bytes([ip_pkt[ihl + 6], ip_pkt[ihl + 7]]);
                                if r_id == PROBE_ICMP_ID && r_seq == seq && ip_pkt.len() >= total_ip_len {
                                    rtts.push(recv_ms);
                                    break;
                                }
                            }
                        }
                        _ => {}
                    }
                }
                Err(_) => {
                    // Continue until deadline
                }
            }
        }
        if seq < probe_count as u16 {
            thread::sleep(Duration::from_millis(55));
        }
    }

    compute_ping_stats(&rtts, probe_count)
}

#[allow(clippy::too_many_arguments)]
fn probe_handshaked_slot_icmp(
    tunn: &mut Tunn,
    sock: &UdpSocket,
    ep: SocketAddr,
    reserved: [u8; 3],
    tun_ip: Ipv4Addr,
    target: Ipv4Addr,
    fec_enabled: bool,
    fec_seq: &mut u32,
    fec_dedup: &mut FecDedupWindow,
) -> Option<PingStats> {
    probe_handshaked_slot_icmp_sized(
        tunn,
        sock,
        ep,
        reserved,
        tun_ip,
        target,
        fec_enabled,
        fec_seq,
        fec_dedup,
        36,
        5,
    )
}

fn decode_identity_keys(id: &BackboneIdentity) -> Result<(WgKeyMaterial, Ipv4Addr), String> {
    let priv_bytes: [u8; 32] = B64
        .decode(&id.private_key_b64)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "Geçersiz özel anahtar boyutu")?;
    let pub_bytes: [u8; 32] = B64
        .decode(&id.peer_public_key_b64)
        .map_err(|e| e.to_string())?
        .try_into()
        .map_err(|_| "Geçersiz sunucu anahtar boyutu")?;
    let cid = B64.decode(&id.client_id_b64).map_err(|e| e.to_string())?;
    if cid.len() < 3 {
        return Err("Geçersiz client_id boyutu".into());
    }
    let tun_ip: Ipv4Addr = id
        .tun_ipv4
        .parse()
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
    Ok((
        WgKeyMaterial {
            priv_bytes,
            pub_bytes,
            reserved: [cid[0], cid[1], cid[2]],
        },
        tun_ip,
    ))
}

/// Registers or syncs a dedicated private WireGuard X25519 peer on TR-VPS (`89.144.10.75:27088/api/wg-peer`).
/// Fast 1.8s timeout so SmartLag startup is never delayed if TR-VPS is offline.
fn sync_or_register_trvps_identity(
    file: &Path,
    slot_tag: &str,
    force_repost: bool,
) -> Option<BackboneIdentity> {
    let existing = fs::read_to_string(file)
        .ok()
        .and_then(|raw| serde_json::from_str::<BackboneIdentity>(&raw).ok())
        .filter(identity_is_valid);

    if let Some(ref id) = existing {
        if !force_repost {
            return Some(id.clone());
        }
    }

    let (priv_b64, pub_b64) = if let Some(ref id) = existing {
        let priv_bytes: [u8; 32] = B64.decode(&id.private_key_b64).ok()?.try_into().ok()?;
        let secret = StaticSecret::from(priv_bytes);
        let public = PublicKey::from(&secret);
        (id.private_key_b64.clone(), B64.encode(public.as_bytes()))
    } else {
        let secret = StaticSecret::random_from_rng(OsRng);
        let public = PublicKey::from(&secret);
        (
            B64.encode(secret.to_bytes()),
            B64.encode(public.as_bytes()),
        )
    };

    let client = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_millis(1400))
        .timeout(Duration::from_millis(2200))
        .no_proxy()
        .build()
        .ok()?;

    let machine_id = crate::get_system_identity().short_machine_id;
    let body = serde_json::json!({
        "public_key": pub_b64,
        "machine_id": machine_id,
        "slot": slot_tag,
    });

    let resp: serde_json::Value = client
        .post(format!("{TRVPS_TELEMETRY_BASE}/api/wg-peer"))
        .header("X-Slipstream-Key", TRVPS_API_KEY)
        .json(&body)
        .send()
        .ok()?
        .json()
        .ok()?;

    if resp.get("ok").and_then(|v| v.as_bool()) != Some(true) {
        return None;
    }

    let server_pub = resp.get("server_public_key")?.as_str()?.to_string();
    let tun_ipv4 = resp.get("tun_ipv4")?.as_str()?.to_string();

    let id = BackboneIdentity {
        private_key_b64: priv_b64,
        peer_public_key_b64: server_pub,
        client_id_b64: B64.encode([0u8, 0, 0]),
        tun_ipv4,
    };
    if !identity_is_valid(&id) {
        return None;
    }
    if let Some(parent) = file.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(file, serde_json::to_string_pretty(&id).unwrap_or_default());
    Some(id)
}

/// Probes the Dedicated Private Single-Tenant TR-VPS Kernel WireGuard Backbone:
/// 1) Prefers Zero-Latency UDP FEC Relay (`89.144.10.75:27090`) so ISP micro-drops are recovered
///    in +4ms with 0.000ms added latency, and verifies `1400B` ENet PMTU (falling back to `1280B`
///    automatically on constrained ISPs).
/// 2) Seamlessly falls back to direct WireGuard (`89.144.10.75:27089`) if port `27090` is blocked.
pub fn probe_private_trvps_slot(
    data_dir: &Path,
    slot_tag: &str,
    local_ip: Ipv4Addr,
    if_index: u32,
    probe_targets: &[Ipv4Addr],
) -> Option<(u8, SelectedPopSlot)> {
    let ingress_stats = match ping_physical(local_ip, TRVPS_PUBLIC_IPV4, 4, 400) {
        Some(s) => s,
        None => {
            crate::diag::warn("smartlag", "TR-VPS fiziksel ICMP yoklaması yanıt vermedi");
            return None;
        }
    };
    if ingress_stats.samples == 0
        || ingress_stats.median_ms >= MAX_INGRESS_RTT_MS
        || ingress_stats.jitter_ms > MAX_INGRESS_JITTER_MS
    {
        crate::diag::warn(
            "smartlag",
            &format!(
                "TR-VPS ingress filtresine takıldı: med={}ms jit={:.1}ms samples={}",
                ingress_stats.median_ms, ingress_stats.jitter_ms, ingress_stats.samples
            ),
        );
        return None;
    }

    let id_file = data_dir.join(format!("smart_route_trvps_{slot_tag}.json"));
    let mut id = sync_or_register_trvps_identity(&id_file, slot_tag, false)?;
    let (mut keys, mut tun_ip) = decode_identity_keys(&id).ok()?;
    let mut already_reposted = false;

    // Prefer Zero-Latency FEC Relay (`:27090`); fall back cleanly to raw WG (`:27089`) if unreachable.
    let candidates = [
        (TRVPS_FEC_ENDPOINT_STR, true),
        (TRVPS_WG_ENDPOINT_STR, false),
    ];

    for (ep_str, fec_enabled) in candidates {
        let Ok(ep) = ep_str.parse::<SocketAddr>() else {
            continue;
        };
        let hs = match handshake_pop_slot(ep, ingress_stats, keys, local_ip, if_index, fec_enabled)
        {
            Some(ok) => Some(ok),
            None if !already_reposted => {
                // Peer table on TR-VPS may have been reset; re-sync peer once and retry handshake
                already_reposted = true;
                if let Some(refreshed) = sync_or_register_trvps_identity(&id_file, slot_tag, true) {
                    if let Ok(decoded) = decode_identity_keys(&refreshed) {
                        id = refreshed;
                        keys = decoded.0;
                        tun_ip = decoded.1;
                        handshake_pop_slot(ep, ingress_stats, keys, local_ip, if_index, fec_enabled)
                    } else {
                        None
                    }
                } else {
                    None
                }
            }
            None => None,
        };

        let Some((ep, ingress_rtt_ms, mut tunn, sock, mut fec_seq, mut fec_dedup)) = hs else {
            continue;
        };

        let try_targets = |cur_tunn: &mut Tunn,
                           cur_reserved: [u8; 3],
                           cur_tun_ip: Ipv4Addr,
                           cur_fec_seq: &mut u32,
                           cur_dedup: &mut FecDedupWindow|
         -> Option<(PingStats, Ipv4Addr)> {
            for &target in probe_targets {
                if let Some(st) = probe_handshaked_slot_icmp(
                    cur_tunn,
                    &sock,
                    ep,
                    cur_reserved,
                    cur_tun_ip,
                    target,
                    fec_enabled,
                    cur_fec_seq,
                    cur_dedup,
                ) {
                    return Some((st, target));
                }
            }
            None
        };

        let mut measured = try_targets(
            &mut tunn,
            keys.reserved,
            tun_ip,
            &mut fec_seq,
            &mut fec_dedup,
        );

        // Cryptokey IP mismatch recovery: handshake succeeded with cached key, yet in-tunnel ICMP
        // got zero replies because TR-VPS reallocated a different `allowed-ips` /32 for this peer.
        if measured.is_none() && !already_reposted {
            already_reposted = true;
            if let Some(refreshed) = sync_or_register_trvps_identity(&id_file, slot_tag, true) {
                if let Ok((new_keys, new_tun_ip)) = decode_identity_keys(&refreshed) {
                    if new_tun_ip != tun_ip {
                        crate::diag::info(
                            "smartlag",
                            &format!(
                                "TR-VPS tünel IP senkronize edildi ({tun_ip} -> {new_tun_ip}); tekrar deneniyor"
                            ),
                        );
                        id = refreshed;
                        keys = new_keys;
                        tun_ip = new_tun_ip;
                        measured = try_targets(
                            &mut tunn,
                            keys.reserved,
                            tun_ip,
                            &mut fec_seq,
                            &mut fec_dedup,
                        );
                    }
                }
            }
        }

        if let Some((st, ok_target)) = measured {
            // Auto-probe 1400B full ENet MTU (`1400B` IPv4 <= `1476B` outer <= `1492B` PPPoE);
            // falls back automatically to `1280B` on constrained links.
            let pmtu_1400_ok = probe_handshaked_slot_icmp_sized(
                &mut tunn,
                &sock,
                ep,
                keys.reserved,
                tun_ip,
                ok_target,
                fec_enabled,
                &mut fec_seq,
                &mut fec_dedup,
                TRVPS_INNER_MTU as usize,
                2,
            )
            .map(|p| p.samples > 0)
            .unwrap_or(false);
            let inner_mtu = if pmtu_1400_ok {
                TRVPS_INNER_MTU
            } else {
                WARP_INNER_MTU
            };
            let _ = &id;
            return Some((
                st.loss_pct,
                SelectedPopSlot {
                    endpoint: ep,
                    tun_ip,
                    provider: "TR-VPS Özel",
                    ingress_rtt_ms,
                    game_rtt_ms: st.median_ms,
                    jitter_ms: st.jitter_ms,
                    tunn,
                    sock,
                    reserved: keys.reserved,
                    fec_enabled,
                    fec_initial_tx_seq: fec_seq,
                    fec_dedup,
                    inner_mtu,
                },
            ));
        }
    }

    crate::diag::warn(
        "smartlag",
        &format!("TR-VPS tünel içi ICMP testi başarısız (targets={probe_targets:?}, tun_ip={tun_ip})"),
    );
    None
}

/// Three-stage Istanbul POP selector (Cloudflare IST only wrapper).
#[allow(dead_code)]
pub fn select_istanbul_pops(
    primary_id: &BackboneIdentity,
    standby_id: Option<&BackboneIdentity>,
    local_ip: Ipv4Addr,
    if_index: u32,
    eu_probe_ip: Ipv4Addr,
) -> Result<Vec<SelectedPopSlot>, String> {
    select_istanbul_pops_multi_backbone(
        None,
        "primary",
        true,
        primary_id,
        standby_id,
        local_ip,
        if_index,
        eu_probe_ip,
    )
}

/// Multi-backbone selector racing **Private Single-Tenant TR-VPS (`89.144.10.75:27089`)**
/// head-to-head against **17 Verified Cloudflare Istanbul POPs (`162.159.19x.x:2408`)**.
///
/// Returns `[best_active, diverse_warm_standby]` so SmartLag always picks the fastest route
/// and maintains an instant `<1ms` failover standby on a distinct session/backbone!
#[allow(clippy::too_many_arguments)]
pub fn select_istanbul_pops_multi_backbone(
    trvps_data_dir: Option<&Path>,
    trvps_slot_tag: &str,
    allow_trvps: bool,
    primary_id: &BackboneIdentity,
    standby_id: Option<&BackboneIdentity>,
    local_ip: Ipv4Addr,
    if_index: u32,
    eu_probe_ip: Ipv4Addr,
) -> Result<Vec<SelectedPopSlot>, String> {
    let (primary_keys, primary_tun_ip) = decode_identity_keys(primary_id)?;
    let standby_decoded = match standby_id {
        Some(sb)
            if sb.private_key_b64 != primary_id.private_key_b64
                && sb.client_id_b64 != primary_id.client_id_b64 =>
        {
            Some(decode_identity_keys(sb)?)
        }
        _ => None,
    };

    // Stage A: Parallel source-bound physical ICMP across Istanbul candidate pool
    let stage_a_raw: Vec<(SocketAddr, PingStats)> = thread::scope(|s| {
        let mut handles = Vec::with_capacity(BACKBONE_CANDIDATES.len());
        for &ep_str in BACKBONE_CANDIDATES {
            let Ok(ep) = ep_str.parse::<SocketAddr>() else {
                continue;
            };
            let IpAddr::V4(ip) = ep.ip() else {
                continue;
            };
            handles.push(s.spawn(move || {
                ping_physical(local_ip, ip, 5, 400).map(|st| (ep, st))
            }));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok().flatten())
            .collect()
    });

    let stage_a_winners = filter_and_rank_stage_a(stage_a_raw);

    let mut probe_targets = Vec::with_capacity(3);
    probe_targets.push(eu_probe_ip);
    if !probe_targets.contains(&FALLBACK_EU_PROBE_IP) {
        probe_targets.push(FALLBACK_EU_PROBE_IP);
    }
    if !probe_targets.contains(&SECONDARY_EU_PROBE_IP) {
        probe_targets.push(SECONDARY_EU_PROBE_IP);
    }

    let mut ranked: Vec<(u8, SelectedPopSlot)> = Vec::with_capacity(3);
    let mut used_primary_ep: Option<SocketAddr> = None;
    let mut any_handshake_succeeded = false;

    // Candidate Pool 0: Dedicated Single-Tenant Private TR-VPS Kernel WireGuard (`89.144.10.75:27089`)
    if allow_trvps {
        if let Some(dir) = trvps_data_dir {
            if let Some((loss, trvps_slot)) =
                probe_private_trvps_slot(dir, trvps_slot_tag, local_ip, if_index, &probe_targets)
            {
                any_handshake_succeeded = true;
                ranked.push((loss, trvps_slot));
            }
        }
    }

    if stage_a_winners.is_empty() && ranked.is_empty() {
        return Err("Yakın İstanbul POP (<35ms) bulunamadı".into());
    }

    // Slot 0 (Cloudflare IST): probe top Stage A candidates sequentially using `primary_id` until 1 passes B+C
    for &(ep, ingress_stats) in &stage_a_winners {
        if let Some((ep, ingress_rtt_ms, mut tunn, sock, mut fec_seq, mut fec_dedup)) =
            handshake_pop_slot(ep, ingress_stats, primary_keys, local_ip, if_index, false)
        {
            any_handshake_succeeded = true;
            let mut measured = None;
            for &target in &probe_targets {
                if let Some(st) = probe_handshaked_slot_icmp(
                    &mut tunn,
                    &sock,
                    ep,
                    primary_keys.reserved,
                    primary_tun_ip,
                    target,
                    false,
                    &mut fec_seq,
                    &mut fec_dedup,
                ) {
                    measured = Some(st);
                    break;
                }
            }
            if let Some(st) = measured {
                used_primary_ep = Some(ep);
                ranked.push((
                    st.loss_pct,
                    SelectedPopSlot {
                        endpoint: ep,
                        tun_ip: primary_tun_ip,
                        provider: "Cloudflare IST",
                        ingress_rtt_ms,
                        game_rtt_ms: st.median_ms,
                        jitter_ms: st.jitter_ms,
                        tunn,
                        sock,
                        reserved: primary_keys.reserved,
                        fec_enabled: false,
                        fec_initial_tx_seq: 1,
                        fec_dedup: FecDedupWindow::new(),
                        inner_mtu: WARP_INNER_MTU,
                    },
                ));
                break;
            }
        }
    }

    // Slot 1 (optional second Cloudflare IST): ONLY when a distinct `standby_id` is supplied AND
    // we don't already have 2 diverse candidates (e.g. TR-VPS + Cloudflare IST).
    if ranked.len() < 2 {
        if let Some((standby_keys, standby_tun_ip)) = standby_decoded {
            for &(ep, ingress_stats) in &stage_a_winners {
                if used_primary_ep == Some(ep) {
                    continue;
                }
                if let Some((ep, ingress_rtt_ms, mut tunn, sock, mut fec_seq, mut fec_dedup)) =
                    handshake_pop_slot(ep, ingress_stats, standby_keys, local_ip, if_index, false)
                {
                    any_handshake_succeeded = true;
                    let mut measured = None;
                    for &target in &probe_targets {
                        if let Some(st) = probe_handshaked_slot_icmp(
                            &mut tunn,
                            &sock,
                            ep,
                            standby_keys.reserved,
                            standby_tun_ip,
                            target,
                            false,
                            &mut fec_seq,
                            &mut fec_dedup,
                        ) {
                            measured = Some(st);
                            break;
                        }
                    }
                    if let Some(st) = measured {
                        ranked.push((
                            st.loss_pct,
                            SelectedPopSlot {
                                endpoint: ep,
                                tun_ip: standby_tun_ip,
                                provider: "Cloudflare IST",
                                ingress_rtt_ms,
                                game_rtt_ms: st.median_ms,
                                jitter_ms: st.jitter_ms,
                                tunn,
                                sock,
                                reserved: standby_keys.reserved,
                                fec_enabled: false,
                                fec_initial_tx_seq: 1,
                                fec_dedup: FecDedupWindow::new(),
                                inner_mtu: WARP_INNER_MTU,
                            },
                        ));
                        break;
                    }
                }
            }
        }
    }

    if ranked.is_empty() {
        return Err(if any_handshake_succeeded {
            "Tünel içi EU oyun sunucusu probe yanıt vermedi".into()
        } else {
            "İstanbul POP WireGuard el sıkışması tamamlanamadı".into()
        });
    }

    ranked.sort_by(|(loss_a, a), (loss_b, b)| {
        let zero_a = *loss_a == 0;
        let zero_b = *loss_b == 0;
        zero_b
            .cmp(&zero_a)
            .then_with(|| {
                let sa = backbone_sort_score(a.provider, *loss_a, a.game_rtt_ms, a.jitter_ms);
                let sb = backbone_sort_score(b.provider, *loss_b, b.game_rtt_ms, b.jitter_ms);
                sa.partial_cmp(&sb).unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| loss_a.cmp(loss_b))
    });

    Ok(ranked.into_iter().take(2).map(|(_, slot)| slot).collect())
}

/// Priority bonus (ms) awarded to the dedicated single-tenant `TR-VPS Özel` kernel WireGuard
/// (`fq_codel` + `16MB` socket buffers + `CS4` QoS) when loss is `0%`.
/// Prevents free shared consumer Cloudflare WARP Anycast POPs (which answer idle ICMP fast
/// but throttle/queue sustained 60-100 pkt/s UDP game streams up to 85ms) from beating TR-VPS
/// on a 1-2ms idle ping tie, unless TR-VPS is genuinely >12ms slower or experiencing loss.
pub(crate) const TRVPS_SINGLE_TENANT_BONUS_MS: f32 = 12.0;

#[inline]
pub(crate) fn backbone_sort_score(
    provider: &str,
    loss_pct: u8,
    game_rtt_ms: u32,
    jitter_ms: f32,
) -> f32 {
    let bonus = if provider == "TR-VPS Özel" && loss_pct == 0 {
        -TRVPS_SINGLE_TENANT_BONUS_MS
    } else {
        0.0
    };
    (game_rtt_ms as f32) + 2.0 * jitter_ms + bonus
}

/// RAII handle for an optional Windows QWAVE (`qwave.dll`) non-adaptive Audio/Video (`CS4`/WMM)
/// socket QoS flow attached to SmartLag's physical WireGuard UDP socket.
#[allow(dead_code)]
pub struct QwaveFlowGuard {
    #[cfg(target_os = "windows")]
    handle: isize,
}

impl Drop for QwaveFlowGuard {
    fn drop(&mut self) {
        #[cfg(target_os = "windows")]
        win_qwave::close_qwave_handle(self.handle);
    }
}

/// Best-effort attachment of SmartLag's physical WireGuard UDP socket to Windows QWAVE
/// (`QOSTrafficTypeAudioVideo` + `QOS_NON_ADAPTIVE_FLOW = 2`, zero extra wire probes) so local
/// Windows Wi-Fi WMM / NDIS schedulers prioritize tunnel game packets ahead of bulk uploads
/// (e.g. 15 Mbps Discord screen sharing). Gracefully returns `None` if QWAVE service is stopped.
#[allow(dead_code)]
pub fn attach_qwave_realtime_flow(
    sock: &UdpSocket,
    remote_ep: SocketAddr,
) -> Option<QwaveFlowGuard> {
    #[cfg(target_os = "windows")]
    {
        let SocketAddr::V4(v4) = remote_ep else {
            return None;
        };
        win_qwave::attach_socket_v4(sock.as_raw_socket() as usize, v4)
            .map(|handle| QwaveFlowGuard { handle })
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (sock, remote_ep);
        None
    }
}

#[cfg(target_os = "windows")]
#[allow(dead_code)]
mod win_qwave {
    use std::{
        ffi::{c_char, c_void, CString},
        net::SocketAddrV4,
        sync::OnceLock,
    };

    const AF_INET: u16 = 2;
    const QOS_TRAFFIC_TYPE_AUDIO_VIDEO: u32 = 3; // DSCP CS4 / 802.1p Video-Voice queue (no ISP EF drop)
    const QOS_NON_ADAPTIVE_FLOW: u32 = 0x0000_0002; // Zero QWAVE wire probe packets!

    #[repr(C)]
    struct QosVersion {
        major: u16,
        minor: u16,
    }

    #[repr(C)]
    struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    type FnQosCreateHandle = unsafe extern "system" fn(*const QosVersion, *mut isize) -> i32;
    type FnQosAddSocketToFlow = unsafe extern "system" fn(
        isize,
        usize,
        *const SockAddrIn,
        u32,
        u32,
        *mut u32,
    ) -> i32;
    type FnQosCloseHandle = unsafe extern "system" fn(isize) -> i32;

    struct QwaveApi {
        create: FnQosCreateHandle,
        add_socket: FnQosAddSocketToFlow,
        close: FnQosCloseHandle,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lpLibFileName: *const u16) -> isize;
        fn GetProcAddress(hModule: isize, lpProcName: *const c_char) -> *const c_void;
        fn GetLastError() -> u32;
    }

    static QWAVE_API: OnceLock<Option<QwaveApi>> = OnceLock::new();

    fn api() -> Option<&'static QwaveApi> {
        QWAVE_API
            .get_or_init(|| {
                let dll: Vec<u16> = "qwave.dll\0".encode_utf16().collect();
                let h = unsafe { LoadLibraryW(dll.as_ptr()) };
                if h == 0 {
                    return None;
                }
                let s_create = CString::new("QOSCreateHandle").ok()?;
                let s_add = CString::new("QOSAddSocketToFlow").ok()?;
                let s_close = CString::new("QOSCloseHandle").ok()?;
                let p_create = unsafe { GetProcAddress(h, s_create.as_ptr()) };
                let p_add = unsafe { GetProcAddress(h, s_add.as_ptr()) };
                let p_close = unsafe { GetProcAddress(h, s_close.as_ptr()) };
                if p_create.is_null() || p_add.is_null() || p_close.is_null() {
                    return None;
                }
                unsafe {
                    Some(QwaveApi {
                        create: std::mem::transmute::<*const c_void, FnQosCreateHandle>(p_create),
                        add_socket: std::mem::transmute::<*const c_void, FnQosAddSocketToFlow>(
                            p_add,
                        ),
                        close: std::mem::transmute::<*const c_void, FnQosCloseHandle>(p_close),
                    })
                }
            })
            .as_ref()
    }

    pub(super) fn attach_socket_v4(raw_sock: usize, ep: SocketAddrV4) -> Option<isize> {
        let q = api()?;
        let ver = QosVersion { major: 1, minor: 0 };
        let mut handle: isize = 0;
        let ok = unsafe { (q.create)(&ver, &mut handle) };
        if ok == 0 || handle == 0 {
            let err = unsafe { GetLastError() };
            crate::diag::warn(
                "smartlag",
                &format!("QWAVE QOSCreateHandle başarısız ({ep}, Win32={err})"),
            );
            return None;
        }
        let dst = SockAddrIn {
            sin_family: AF_INET,
            sin_port: ep.port().to_be(),
            sin_addr: ep.ip().octets(),
            sin_zero: [0; 8],
        };
        let mut flow_id: u32 = 0;
        let added = unsafe {
            (q.add_socket)(
                handle,
                raw_sock,
                &dst,
                QOS_TRAFFIC_TYPE_AUDIO_VIDEO,
                QOS_NON_ADAPTIVE_FLOW,
                &mut flow_id,
            )
        };
        if added == 0 {
            let err = unsafe { GetLastError() };
            crate::diag::warn(
                "smartlag",
                &format!("QWAVE QOSAddSocketToFlow başarısız ({ep}, Win32={err})"),
            );
            unsafe {
                let _ = (q.close)(handle);
            }
            return None;
        }
        crate::diag::info(
            "smartlag",
            &format!("QWAVE AudioVideo/CS4 akışı eklendi ({ep}, flow_id={flow_id})"),
        );
        Some(handle)
    }

    pub(super) fn close_qwave_handle(handle: isize) {
        if handle == 0 {
            return;
        }
        if let Some(q) = api() {
            unsafe {
                let _ = (q.close)(handle);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_backbone_candidates_strictly_exclude_188_114() {
        assert!(!BACKBONE_CANDIDATES.is_empty());
        for &ep_str in BACKBONE_CANDIDATES {
            assert!(
                !ep_str.starts_with("188.114."),
                "Distant EU endpoint must NEVER be in BACKBONE_CANDIDATES: {ep_str}"
            );
            let ep: SocketAddr = ep_str.parse().expect("Valid SocketAddr");
            assert_eq!(ep.port(), 2408);
            match ep.ip() {
                IpAddr::V4(v4) => {
                    assert_eq!(v4.octets()[0], 162);
                    assert_eq!(v4.octets()[1], 159);
                }
                IpAddr::V6(_) => panic!("Expected IPv4 candidate"),
            }
        }
    }

    #[test]
    fn test_stage_a_filter_rejects_ge_35ms_and_188_114() {
        let inputs = vec![
            (
                "188.114.96.1:2408".parse().unwrap(),
                PingStats {
                    median_ms: 19,
                    jitter_ms: 0.5,
                    loss_pct: 0,
                    samples: 5,
                },
            ),
            (
                "162.159.193.13:2408".parse().unwrap(),
                PingStats {
                    median_ms: 35, // Exactly 35ms -> must be rejected (<35 required)
                    jitter_ms: 0.5,
                    loss_pct: 0,
                    samples: 5,
                },
            ),
            (
                "162.159.193.12:2408".parse().unwrap(),
                PingStats {
                    median_ms: 62, // Distant POP -> must be rejected
                    jitter_ms: 1.0,
                    loss_pct: 0,
                    samples: 5,
                },
            ),
            (
                "162.159.193.4:2408".parse().unwrap(),
                PingStats {
                    median_ms: 21,
                    jitter_ms: 6.0, // Jitter > 5.0 -> rejected
                    loss_pct: 0,
                    samples: 5,
                },
            ),
            (
                "162.159.193.2:2408".parse().unwrap(),
                PingStats {
                    median_ms: 22,
                    jitter_ms: 1.5, // Score: 25.0
                    loss_pct: 0,
                    samples: 5,
                },
            ),
            (
                "162.159.195.1:2408".parse().unwrap(),
                PingStats {
                    median_ms: 19,
                    jitter_ms: 0.5, // Score: 20.0 (best!)
                    loss_pct: 0,
                    samples: 5,
                },
            ),
            (
                "162.159.192.14:2408".parse().unwrap(),
                PingStats {
                    median_ms: 18,
                    jitter_ms: 0.5,
                    loss_pct: 20, // Non-zero loss -> excluded when 0%-loss POPs exist
                    samples: 4,
                },
            ),
        ];

        let winners = filter_and_rank_stage_a(inputs);
        assert_eq!(winners.len(), 2);
        assert_eq!(winners[0].0, "162.159.195.1:2408".parse().unwrap());
        assert_eq!(winners[1].0, "162.159.193.2:2408".parse().unwrap());
    }

    #[test]
    fn test_stage_a_filter_empty_when_all_ge_35ms() {
        let inputs = vec![
            (
                "162.159.193.13:2408".parse().unwrap(),
                PingStats {
                    median_ms: 35,
                    jitter_ms: 0.5,
                    loss_pct: 0,
                    samples: 5,
                },
            ),
            (
                "188.114.97.1:2408".parse().unwrap(),
                PingStats {
                    median_ms: 20,
                    jitter_ms: 0.2,
                    loss_pct: 0,
                    samples: 5,
                },
            ),
        ];
        assert!(filter_and_rank_stage_a(inputs).is_empty());
    }

    #[test]
    fn test_stage_a_filter_20pct_loss_fallback() {
        let inputs = vec![(
            "162.159.193.13:2408".parse().unwrap(),
            PingStats {
                median_ms: 20,
                jitter_ms: 1.0,
                loss_pct: 20,
                samples: 4,
            },
        )];
        let winners = filter_and_rank_stage_a(inputs);
        assert_eq!(winners.len(), 1);
        assert_eq!(winners[0].0, "162.159.193.13:2408".parse().unwrap());
    }

    #[test]
    fn test_compute_ping_stats() {
        let st = compute_ping_stats(&[18.0, 20.0, 19.0, 22.0], 5).unwrap();
        assert_eq!(st.median_ms, 20);
        assert_eq!(st.jitter_ms, 2.0);
        assert_eq!(st.loss_pct, 20);
        assert_eq!(st.samples, 4);
        assert!(compute_ping_stats(&[], 5).is_none());
    }

    #[test]
    fn test_trvps_single_tenant_priority_beats_close_cloudflare_warp() {
        // Exact v0.7.0 incident reproduction (#E60A6A5C):
        // Cloudflare IST idle ICMP = 46ms (jitter 0.5ms), TR-VPS Özel = 48ms (jitter 0.5ms).
        // Dedicated single-tenant TR-VPS MUST win over shared consumer Cloudflare WARP.
        let trvps_score = backbone_sort_score("TR-VPS Özel", 0, 48, 0.5);
        let cf_score = backbone_sort_score("Cloudflare IST", 0, 46, 0.5);
        assert!(
            trvps_score < cf_score,
            "TR-VPS Özel ({trvps_score}) must beat close idle Cloudflare IST ({cf_score})"
        );

        // If TR-VPS is genuinely >12ms slower (e.g. degraded route 65ms vs 46ms), Cloudflare wins.
        let degraded_trvps = backbone_sort_score("TR-VPS Özel", 0, 65, 1.0);
        assert!(degraded_trvps > cf_score);

        // Lossy TR-VPS gets zero bonus.
        let lossy_trvps = backbone_sort_score("TR-VPS Özel", 20, 48, 0.5);
        assert!((lossy_trvps - 49.0).abs() < 0.01);
    }

    #[test]
    fn test_identity_cache_and_force_refresh_rate_limit() {
        let tmp = std::env::temp_dir().join(format!(
            "slipstream_id_ratelimit_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();

        let id = BackboneIdentity {
            private_key_b64: B64.encode([7u8; 32]),
            peer_public_key_b64: B64.encode([9u8; 32]),
            client_id_b64: B64.encode([1u8, 2, 3]),
            tun_ipv4: "172.16.0.2".into(),
        };
        fs::write(
            tmp.join("smart_route_identity.json"),
            serde_json::to_string_pretty(&id).unwrap(),
        )
        .unwrap();

        // Both normal load and immediate force_refresh must return cached identity without network
        let loaded = ensure_backbone_identity(&tmp, false).expect("cached load");
        assert_eq!(loaded.private_key_b64, id.private_key_b64);
        assert_eq!(loaded.reserved_bytes(), Some([1, 2, 3]));
        let rate_limited = ensure_backbone_identity(&tmp, true).expect("rate-limited refresh");
        assert_eq!(rate_limited.private_key_b64, id.private_key_b64);

        // Dual-identity pair loads distinct primary + standby identities cleanly from disk
        let standby = BackboneIdentity {
            private_key_b64: B64.encode([8u8; 32]),
            peer_public_key_b64: B64.encode([9u8; 32]),
            client_id_b64: B64.encode([4u8, 5, 6]),
            tun_ipv4: "172.16.0.2".into(),
        };
        fs::write(
            tmp.join("smart_route_standby_identity.json"),
            serde_json::to_string_pretty(&standby).unwrap(),
        )
        .unwrap();

        let (p, s) = ensure_backbone_identity_pair(&tmp).expect("cached dual pair");
        assert_eq!(p.reserved_bytes(), Some([1, 2, 3]));
        assert_eq!(s.reserved_bytes(), Some([4, 5, 6]));
        assert_ne!(p.private_key_b64, s.private_key_b64);

        let _ = fs::remove_dir_all(&tmp);
    }
}

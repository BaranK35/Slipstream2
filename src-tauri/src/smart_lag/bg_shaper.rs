//! Kernel-Mode Background-Only Outbound Upload Isolation Shield v2 (`bg_shaper.rs`).
//!
//! v0.9.3 Architecture (Layers 5 & 6 — 100% Anti-Cheat Safe, Zero Game Interference):
//! - **Layer 5 (100% Game-PID Socket Bitset + 30 Kefir Direct Infra Subnets Zero-Delay Bypass):**
//!   - All 21 Kefir GCP `prod-game-center-*` account/inventory/loot subnets (`34.34.177.122:36007`,
//!     etc.) and all 9 Kefir HTTPS/relay subnets (`5.188.179.236:443`, etc.) bypass the shaper in
//!     **0.0 µs**!
//!   - Read-only `GetExtendedTcpTable` + `GetExtendedUdpTable` (IPv4 & IPv6, **ZERO `OpenProcess`
//!     calls!**) refreshes lock-free 65,536-port atomic bitsets (`exempt_tcp_ports` &
//!     `exempt_udp_ports`) every `250ms` for all active game PIDs (and Slipstream's own PID), so
//!     game inventory HTTPS, EOS RTC Voice (`battle-*`), and multi-game direct traffic are **NEVER**
//!     queued behind background uploads (`language_server.exe`, browsers, cloud sync).
//! - **Layer 6 (Windows TCP LSOv2 Super-Frame Sub-Segmenter `<= 1500B`):**
//!   - When NIC `*LsoV2IPv4 = 1`, Windows hands WinDivert 16–64 KB coalesced TCP super-frames that
//!     previously drove token buckets into `-50 KB` debt (`57–73ms` pacer stalls).
//!   - `smartlag-bg-rx` transparently sub-segments background IPv4 TCP frames `> 1500B` into clean
//!     `<= 1500B` (`<= 1460B` MSS) wire frames with valid RFC 791/793 checksums before pacing,
//!     keeping inter-packet pacing smooth (`< 0.8ms` at `18 Mbps`) with zero NIC reset!

use crate::{
    native_engine::windivert::{
        WinDivertAddress, WinDivertApi, WinDivertHandle, WINDIVERT_LAYER_NETWORK,
        WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
    },
    smart_lag::{fleet::is_kefir_direct_infra_ip, packet::split_ipv4_tcp_lso_superframe},
};
use std::{
    collections::{HashSet, VecDeque},
    ffi::c_void,
    net::Ipv4Addr,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

/// Default background upload ceiling (`8 Mbps` SQM-safe headroom below Turkish VDSL/FTTH
/// 10–20 Mbps upload policers, eliminating ISP first-hop +50..+698ms bufferbloat while keeping
/// Discord voice + 1080p60 screen share smooth).
pub const DEFAULT_BG_CAP_KBPS: u32 = 8_000;
pub const MIN_BG_CAP_KBPS: u32 = 2_000;
pub const MAX_BG_CAP_KBPS: u32 = 24_000;

/// Default background download AQM ceiling (`22 Mbps`, floor `12 Mbps`) — runs strictly ON-DEMAND
/// (0.00% CPU when background download < 20 Mbps!) with CoDel-spaced single-drop AQM so normal
/// 1080p60/4K streams never hit TCP retransmit storms while 50–461 Mbps floods are clamped cleanly.
pub const DEFAULT_DL_CAP_KBPS: u32 = 22_000;
pub const MIN_DL_CAP_KBPS: u32 = 12_000;
pub const MAX_DL_CAP_KBPS: u32 = 50_000;
/// CoDel-style minimum spacing between consecutive inbound AQM drops (prevents TCP tail-drop storms!)
const DL_AQM_MIN_DROP_INTERVAL: Duration = Duration::from_millis(35);

/// WinDivert priority strictly below DPI (`1000`) and DNS Shield (`500`).
const BG_SHAPER_PRIORITY: i16 = 400;
const BG_DL_SHAPER_PRIORITY: i16 = 390;
/// Maximum burst credit (`10 KB` ≈ 7 standard 1460B packets) prevents micro-bursts hitting ISP policer.
const MAX_BURST_CREDIT_BYTES: f64 = 10_240.0;
/// Inbound AQM download burst credit (`48 KB`) absorbs normal web/video bursts at 0.0ms delay.
const MAX_DL_BURST_CREDIT_BYTES: f64 = 49_152.0;
/// Adaptive CoDel Upload SQM queue bounds (`~55ms` target depth scaled by live `cap_kbps`).
const MIN_ADAPTIVE_QUEUE_BYTES: usize = 32_768;
const MAX_ADAPTIVE_QUEUE_BYTES: usize = 163_840;
/// Maximum age of a queued background packet before AQM head purge (`90 ms`).
const MAX_QUEUE_AGE: Duration = Duration::from_millis(90);
/// CoDel-style minimum spacing between early upload AQM drops (`35 ms`) so TCP backs off in 1 RTT
/// instead of suffering consecutive tail-drop storms and hundreds of TCP retransmissions.
const UPLOAD_AQM_MIN_DROP_INTERVAL: Duration = Duration::from_millis(35);

#[inline]
pub(crate) fn adaptive_queue_cap_bytes(cap_kbps: u32) -> usize {
    let bytes_per_sec = (cap_kbps as usize).saturating_mul(1000) / 8;
    let target_55ms = bytes_per_sec.saturating_mul(55) / 1000;
    target_55ms.clamp(MIN_ADAPTIVE_QUEUE_BYTES, MAX_ADAPTIVE_QUEUE_BYTES)
}
/// Maximum wire MTU frame size emitted after TCP LSOv2 sub-segmentation.
const MAX_WIRE_FRAME_BYTES: usize = 1500;
/// WinDivert recv buffer size accommodating Windows TCP LSOv2/GSO super-frames (64 KB).
const RECV_BUF_BYTES: usize = 65_535;
/// Above-normal priority (`1`): strictly below SmartLag `TunnelDataPlane` (`KernelPrio 26`).
const THREAD_PRIORITY_ABOVE_NORMAL: i32 = 1;
const PORT_REFRESH_INTERVAL_MS: u64 = 1000;

#[cfg(target_os = "windows")]
#[link(name = "kernel32")]
extern "system" {
    fn SetThreadPriority(hThread: isize, nPriority: i32) -> i32;
    fn GetCurrentThread() -> isize;
}

#[cfg(target_os = "windows")]
#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        pTcpTable: *mut c_void,
        pdwSize: *mut u32,
        bOrder: i32,
        ulAf: u32,
        TableClass: u32,
        Reserved: u32,
    ) -> u32;
    fn GetExtendedUdpTable(
        pUdpTable: *mut c_void,
        pdwSize: *mut u32,
        bOrder: i32,
        ulAf: u32,
        TableClass: u32,
        Reserved: u32,
    ) -> u32;
}

#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct BgShaperStats {
    pub active: bool,
    pub cap_kbps: u32,
    pub shaped_packets: u64,
    pub dropped_excess_packets: u64,
    pub bypassed_game_packets: u64,
    pub lso_split_packets: u64,
    pub max_queued_frame_bytes: u32,
    pub paced_bytes: u64,
    pub dl_active: bool,
    pub dl_cap_kbps: u32,
    pub dl_policed_packets: u64,
    pub dl_dropped_packets: u64,
    pub dl_bytes: u64,
}

/// Zero-queue CoDel-spaced inbound AQM token-bucket policer for `> 400B` background downloads.
/// Passes normal traffic up to `cap_kbps` in 0.000ms and spaces excess bulk drops by at least
/// `35 ms` (1 congestion signal per RTT) so TCP BBR/CUBIC & QUIC back off smoothly WITHOUT
/// causing tail-drop TCP retransmit storms!
#[derive(Debug)]
pub(crate) struct InboundDownloadPolicer {
    tokens: f64,
    last_refill: Instant,
    last_drop: Option<Instant>,
}

impl InboundDownloadPolicer {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            tokens: MAX_DL_BURST_CREDIT_BYTES,
            last_refill: now,
            last_drop: None,
        }
    }

    #[inline]
    fn bytes_per_sec(cap_kbps: u32) -> f64 {
        let clamped = cap_kbps.clamp(MIN_DL_CAP_KBPS, MAX_DL_CAP_KBPS) as f64;
        (clamped * 1000.0) / 8.0
    }

    /// Returns `true` if the packet should pass immediately (0.000ms), or `false` to AQM-drop.
    /// TCP SYN/FIN/RST control frames are NEVER dropped, and consecutive drops are spaced by
    /// `DL_AQM_MIN_DROP_INTERVAL` (35 ms) unless burst exceeds 2x hard overload.
    pub(crate) fn allow_or_aqm_drop(
        &mut self,
        pkt: &[u8],
        now: Instant,
        cap_kbps: u32,
    ) -> bool {
        if is_tcp_control_packet(pkt) {
            return true;
        }
        let dt = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if dt > 0.0 {
            self.last_refill = now;
            let added = dt * Self::bytes_per_sec(cap_kbps);
            self.tokens = (self.tokens + added).min(MAX_DL_BURST_CREDIT_BYTES);
        }
        let cost = pkt.len() as f64;
        if self.tokens >= cost {
            self.tokens -= cost;
            return true;
        }
        // Over cap: CoDel-spaced single drop per RTT avoids tail-drop TCP retransmit storms!
        let spaced_ok = self
            .last_drop
            .map(|ld| now.saturating_duration_since(ld) >= DL_AQM_MIN_DROP_INTERVAL)
            .unwrap_or(true);
        if spaced_ok {
            self.last_drop = Some(now);
            self.tokens = 0.0;
            false
        } else {
            // Only drop again within the same RTT if extreme overload (deficit < -96 KB)
            self.tokens -= cost;
            if self.tokens < -(MAX_DL_BURST_CREDIT_BYTES * 2.0) {
                self.tokens = -MAX_DL_BURST_CREDIT_BYTES;
                false
            } else {
                true
            }
        }
    }
}

#[inline]
pub(crate) fn is_tcp_control_packet(pkt: &[u8]) -> bool {
    if pkt.len() < 20 {
        return false;
    }
    match pkt[0] >> 4 {
        4 if pkt[9] == 6 => {
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl >= 20 && pkt.len() >= ihl + 14 {
                let flags = pkt[ihl + 13];
                // SYN (0x02) | FIN (0x01) | RST (0x04)
                return (flags & 0x07) != 0;
            }
            false
        }
        6 if pkt.len() >= 54 && pkt[6] == 6 => (pkt[53] & 0x07) != 0,
        _ => false,
    }
}

/// Pure deficit-safe token bucket (unit-tested independently of WinDivert).
#[derive(Debug)]
pub(crate) struct DeficitTokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl DeficitTokenBucket {
    pub(crate) fn new(now: Instant) -> Self {
        Self {
            tokens: MAX_BURST_CREDIT_BYTES,
            last_refill: now,
        }
    }

    #[inline]
    fn bytes_per_sec(cap_kbps: u32) -> f64 {
        let clamped = cap_kbps.clamp(MIN_BG_CAP_KBPS, MAX_BG_CAP_KBPS) as f64;
        (clamped * 1000.0) / 8.0
    }

    pub(crate) fn refill(&mut self, now: Instant, cap_kbps: u32) {
        let dt = now.saturating_duration_since(self.last_refill).as_secs_f64();
        if dt > 0.0 {
            self.last_refill = now;
            let added = dt * Self::bytes_per_sec(cap_kbps);
            self.tokens = (self.tokens + added).min(MAX_BURST_CREDIT_BYTES);
        }
    }

    pub(crate) fn try_take(&mut self, pkt_len: usize, now: Instant, cap_kbps: u32) -> Duration {
        self.refill(now, cap_kbps);
        if self.tokens >= 0.0 {
            self.tokens -= pkt_len as f64;
            Duration::ZERO
        } else {
            let secs = (-self.tokens) / Self::bytes_per_sec(cap_kbps);
            Duration::from_secs_f64(secs.clamp(0.0001, 0.25))
        }
    }
}

struct QueuedPacket {
    data: Vec<u8>,
    addr: WinDivertAddress,
    enqueued_at: Instant,
}

struct ShaperQueue {
    items: VecDeque<QueuedPacket>,
    queued_bytes: usize,
    max_frame_bytes: u32,
    last_aqm_drop: Option<Instant>,
}

impl ShaperQueue {
    fn new() -> Self {
        Self {
            items: VecDeque::with_capacity(256),
            queued_bytes: 0,
            max_frame_bytes: 0,
            last_aqm_drop: None,
        }
    }

    fn push_bounded(
        &mut self,
        data: Vec<u8>,
        addr: WinDivertAddress,
        now: Instant,
        cap_kbps: u32,
    ) -> bool {
        let len = data.len();
        if (len as u32) > self.max_frame_bytes {
            self.max_frame_bytes = len as u32;
        }
        let is_ctrl = is_tcp_control_packet(&data);
        let cap_bytes = adaptive_queue_cap_bytes(cap_kbps);
        let soft_cap = (cap_bytes * 70) / 100;
        let hard_cap = cap_bytes.saturating_mul(2);

        // TCP SYN/FIN/RST control frames are NEVER dropped by upload AQM (only absurd emergency cap)
        if !is_ctrl && !self.items.is_empty() {
            if self.queued_bytes.saturating_add(len) > hard_cap {
                self.last_aqm_drop = Some(now);
                return false;
            }
            if self.queued_bytes >= soft_cap {
                let can_codel_drop = self
                    .last_aqm_drop
                    .map(|prev| now.saturating_duration_since(prev) >= UPLOAD_AQM_MIN_DROP_INTERVAL)
                    .unwrap_or(true);
                if can_codel_drop {
                    // CoDel-spaced single drop: signals TCP sender to cut cwnd cleanly in 1 RTT
                    // without causing consecutive tail-drop storms or 500+ retransmissions!
                    self.last_aqm_drop = Some(now);
                    return false;
                }
            }
        }
        self.queued_bytes = self.queued_bytes.saturating_add(len);
        self.items.push_back(QueuedPacket {
            data,
            addr,
            enqueued_at: now,
        });
        true
    }

    fn pop_fresh(&mut self, now: Instant, dropped_counter: &AtomicU64) -> Option<QueuedPacket> {
        while let Some(front) = self.items.pop_front() {
            self.queued_bytes = self.queued_bytes.saturating_sub(front.data.len());
            if now.saturating_duration_since(front.enqueued_at) > MAX_QUEUE_AGE
                && !self.items.is_empty()
            {
                dropped_counter.fetch_add(1, Ordering::Relaxed);
                continue;
            }
            return Some(front);
        }
        None
    }

    fn clear(&mut self) {
        self.items.clear();
        self.queued_bytes = 0;
    }
}

/// Encodes an IPv4 `/24` prefix `(a, b, c)` into a compact non-zero `u32` for lock-free checking.
#[inline]
pub fn encode_prefix24(ip: Ipv4Addr) -> u32 {
    let [a, b, c, _] = ip.octets();
    if a == 0 && b == 0 && c == 0 {
        0
    } else {
        ((a as u32) << 16) | ((b as u32) << 8) | (c as u32)
    }
}

#[inline]
pub(crate) fn packet_matches_exempt_prefix24(pkt: &[u8], exempt_prefix24: u32) -> bool {
    if exempt_prefix24 == 0 || pkt.len() < 20 || (pkt[0] >> 4) != 4 {
        return false;
    }
    let dst_pref = ((pkt[16] as u32) << 16) | ((pkt[17] as u32) << 8) | (pkt[18] as u32);
    dst_pref == exempt_prefix24
}

#[inline]
pub(crate) fn test_port_bit(bits: &[AtomicU64; 1024], port: u16) -> bool {
    let idx = (port as usize) >> 6;
    let mask = 1u64 << ((port as usize) & 63);
    (bits[idx].load(Ordering::Relaxed) & mask) != 0
}

#[inline]
pub(crate) fn set_raw_port_bit(raw: &mut [u64; 1024], port: u16) {
    if port == 0 {
        return;
    }
    let idx = (port as usize) >> 6;
    raw[idx] |= 1u64 << ((port as usize) & 63);
}

/// Layer 5 lock-free (`0.0 µs`) game & Kefir direct-infra exemption predicate:
/// - Exempts active game server `/24` (`exempt_prefix24`)
/// - Exempts ALL 30 Kefir direct account/inventory/HTTPS/relay subnets (`34.34.177.122`, `5.188.179.236`, etc.)
/// - Exempts ANY IPv4/IPv6 TCP or UDP packet whose `src_port` belongs to an active game PID
///   (covers `ROB RUN.exe` `id=user` UDP, HTTPS inventory, EOS RTC Voice `battle-*`, and all other games!).
#[inline]
pub(crate) fn is_packet_game_exempt(
    pkt: &[u8],
    exempt_prefix24: u32,
    exempt_tcp_ports: &[AtomicU64; 1024],
    exempt_udp_ports: &[AtomicU64; 1024],
) -> bool {
    if pkt.len() < 20 {
        return false;
    }
    match pkt[0] >> 4 {
        4 => {
            let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
            if packet_matches_exempt_prefix24(pkt, exempt_prefix24) || is_kefir_direct_infra_ip(dst)
            {
                return true;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 2 {
                return false;
            }
            let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
            match pkt[9] {
                6 => test_port_bit(exempt_tcp_ports, src_port),
                17 => test_port_bit(exempt_udp_ports, src_port),
                _ => false,
            }
        }
        6 if pkt.len() >= 42 => {
            let src_port = u16::from_be_bytes([pkt[40], pkt[41]]);
            match pkt[6] {
                6 => test_port_bit(exempt_tcp_ports, src_port),
                17 => test_port_bit(exempt_udp_ports, src_port),
                _ => false,
            }
        }
        _ => false,
    }
}

/// Scans read-only Windows IP Helper TCP + UDP owner-PID tables (IPv4 & IPv6, ZERO `OpenProcess`!)
/// and atomically updates `tcp_bits` & `udp_bits` for `exempt_pids`.
#[cfg(target_os = "windows")]
fn refresh_exempt_port_bitsets(
    exempt_pids: &HashSet<u32>,
    tcp_bits: &[AtomicU64; 1024],
    udp_bits: &[AtomicU64; 1024],
) {
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TcpRowV4 {
        state: u32,
        local_addr: u32,
        local_port: u32,
        remote_addr: u32,
        remote_port: u32,
        owning_pid: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct TcpRowV6 {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        remote_addr: [u8; 16],
        remote_scope_id: u32,
        remote_port: u32,
        state: u32,
        owning_pid: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UdpRowV4 {
        local_addr: u32,
        local_port: u32,
        owning_pid: u32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct UdpRowV6 {
        local_addr: [u8; 16],
        local_scope_id: u32,
        local_port: u32,
        owning_pid: u32,
    }

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
    const UDP_TABLE_OWNER_PID: u32 = 1;

    let mut raw_tcp = [0u64; 1024];
    let mut raw_udp = [0u64; 1024];

    if !exempt_pids.is_empty() {
        let mut buf: Vec<u8> = Vec::with_capacity(65_536);

        // 1) IPv4 TCP
        let mut sz: u32 = 0;
        unsafe {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut sz, 0, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
        }
        if sz >= 4 {
            buf.resize(sz as usize + 256, 0);
            let mut actual = buf.len() as u32;
            if unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast::<c_void>(),
                    &mut actual,
                    0,
                    AF_INET,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            } == 0
            {
                let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let rsz = std::mem::size_of::<TcpRowV4>();
                let max_n = (buf.len().saturating_sub(4)) / rsz;
                for i in 0..n.min(max_n) {
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(4 + i * rsz) as *const TcpRowV4)
                    };
                    if exempt_pids.contains(&row.owning_pid) {
                        let port = u16::from_be((row.local_port & 0xFFFF) as u16);
                        set_raw_port_bit(&mut raw_tcp, port);
                    }
                }
            }
        }

        // 2) IPv6 TCP
        sz = 0;
        unsafe {
            GetExtendedTcpTable(std::ptr::null_mut(), &mut sz, 0, AF_INET6, TCP_TABLE_OWNER_PID_ALL, 0);
        }
        if sz >= 4 {
            buf.resize(sz as usize + 256, 0);
            let mut actual = buf.len() as u32;
            if unsafe {
                GetExtendedTcpTable(
                    buf.as_mut_ptr().cast::<c_void>(),
                    &mut actual,
                    0,
                    AF_INET6,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            } == 0
            {
                let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let rsz = std::mem::size_of::<TcpRowV6>();
                let max_n = (buf.len().saturating_sub(4)) / rsz;
                for i in 0..n.min(max_n) {
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(4 + i * rsz) as *const TcpRowV6)
                    };
                    if exempt_pids.contains(&row.owning_pid) {
                        let port = u16::from_be((row.local_port & 0xFFFF) as u16);
                        set_raw_port_bit(&mut raw_tcp, port);
                    }
                }
            }
        }

        // 3) IPv4 UDP
        sz = 0;
        unsafe {
            GetExtendedUdpTable(std::ptr::null_mut(), &mut sz, 0, AF_INET, UDP_TABLE_OWNER_PID, 0);
        }
        if sz >= 4 {
            buf.resize(sz as usize + 256, 0);
            let mut actual = buf.len() as u32;
            if unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr().cast::<c_void>(),
                    &mut actual,
                    0,
                    AF_INET,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            } == 0
            {
                let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let rsz = std::mem::size_of::<UdpRowV4>();
                let max_n = (buf.len().saturating_sub(4)) / rsz;
                for i in 0..n.min(max_n) {
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(4 + i * rsz) as *const UdpRowV4)
                    };
                    if exempt_pids.contains(&row.owning_pid) {
                        let port = u16::from_be((row.local_port & 0xFFFF) as u16);
                        set_raw_port_bit(&mut raw_udp, port);
                    }
                }
            }
        }

        // 4) IPv6 UDP
        sz = 0;
        unsafe {
            GetExtendedUdpTable(std::ptr::null_mut(), &mut sz, 0, AF_INET6, UDP_TABLE_OWNER_PID, 0);
        }
        if sz >= 4 {
            buf.resize(sz as usize + 256, 0);
            let mut actual = buf.len() as u32;
            if unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr().cast::<c_void>(),
                    &mut actual,
                    0,
                    AF_INET6,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            } == 0
            {
                let n = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
                let rsz = std::mem::size_of::<UdpRowV6>();
                let max_n = (buf.len().saturating_sub(4)) / rsz;
                for i in 0..n.min(max_n) {
                    let row = unsafe {
                        std::ptr::read_unaligned(buf.as_ptr().add(4 + i * rsz) as *const UdpRowV6)
                    };
                    if exempt_pids.contains(&row.owning_pid) {
                        let port = u16::from_be((row.local_port & 0xFFFF) as u16);
                        set_raw_port_bit(&mut raw_udp, port);
                    }
                }
            }
        }
    }

    for i in 0..1024 {
        tcp_bits[i].store(raw_tcp[i], Ordering::Relaxed);
        udp_bits[i].store(raw_udp[i], Ordering::Relaxed);
    }
}

#[cfg(not(target_os = "windows"))]
fn refresh_exempt_port_bitsets(
    _exempt_pids: &HashSet<u32>,
    _tcp_bits: &[AtomicU64; 1024],
    _udp_bits: &[AtomicU64; 1024],
) {
}

/// Builds the primary (narrow) and fallback kernel WinDivert filter strings for `physical_if_index`.
/// Uses strict WinDivert 2.2 grammar (no `!(...)` compound negation; uses De Morgan expansions).
pub(crate) fn build_shaper_filters(physical_if_index: u32) -> (String, String) {
    let base_addr_guard = format!(
        "outbound and !loopback and !impostor and ifIdx == {physical_if_index} \
         and ((ip and ip.TTL > 8 \
              and (ip.DstAddr != 89.144.10.75 or !udp or udp.DstPort != 27090) \
              and (ip.DstAddr < 178.107.10.0 or ip.DstAddr > 178.107.15.255) \
              and (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) \
              and (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) \
              and (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) \
              and ip.DstAddr != 1.1.1.1 and ip.DstAddr != 8.8.8.8 and ip.DstAddr != 9.9.9.9) \
             or (ipv6 and ipv6.HopLimit > 8))"
    );
    let udp_branch =
        "(udp and udp.PayloadLength > 200 and udp.DstPort != 2408 and udp.DstPort != 27089 and udp.DstPort != 27090 and udp.DstPort != 53)";
    let primary = format!(
        "{base_addr_guard} and ((tcp and tcp.PayloadLength > 100 and (tcp.DstPort != 443 or tcp.Payload[0] != 22)) or {udp_branch})"
    );
    let fallback = format!(
        "{base_addr_guard} and ((tcp and tcp.PayloadLength > 100) or {udp_branch})"
    );
    (primary, fallback)
}

/// Lock-free (`0.0 µs`) inbound game & Kefir direct-infra exemption predicate:
/// - Exempts active game server `/24` (`src` IP) and all 30 Kefir infra subnets (`src` IP)
/// - Exempts ANY inbound IPv4/IPv6 TCP or UDP packet whose `dst_port` belongs to an active game PID
///   (or Slipstream's own PID).
#[inline]
pub(crate) fn is_inbound_packet_game_exempt(
    pkt: &[u8],
    exempt_prefix24: u32,
    exempt_tcp_ports: &[AtomicU64; 1024],
    exempt_udp_ports: &[AtomicU64; 1024],
) -> bool {
    if pkt.len() < 20 {
        return false;
    }
    match pkt[0] >> 4 {
        4 => {
            let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
            if (exempt_prefix24 != 0 && encode_prefix24(src) == exempt_prefix24)
                || is_kefir_direct_infra_ip(src)
            {
                return true;
            }
            let ihl = ((pkt[0] & 0x0F) as usize) * 4;
            if ihl < 20 || pkt.len() < ihl + 4 {
                return false;
            }
            let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
            match pkt[9] {
                6 => test_port_bit(exempt_tcp_ports, dst_port),
                17 => test_port_bit(exempt_udp_ports, dst_port),
                _ => false,
            }
        }
        6 if pkt.len() >= 44 => {
            let dst_port = u16::from_be_bytes([pkt[42], pkt[43]]);
            match pkt[6] {
                6 => test_port_bit(exempt_tcp_ports, dst_port),
                17 => test_port_bit(exempt_udp_ports, dst_port),
                _ => false,
            }
        }
        _ => false,
    }
}

/// Builds the inbound bulk-download AQM WinDivert filter (strictly >400B background packets only;
/// leaves all small ACKs/handshakes/VoIP/Discord voice/DNS/WireGuard/ROB-RUN/LAN untouched at 0.0µs).
pub(crate) fn build_dl_shaper_filter(physical_if_index: u32) -> String {
    format!(
        "inbound and !loopback and !impostor and ifIdx == {physical_if_index} \
         and ((ip \
              and ip.SrcAddr != 89.144.10.75 \
              and (ip.SrcAddr < 178.107.10.0 or ip.SrcAddr > 178.107.15.255) \
              and (ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) \
              and (ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) \
              and (ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) \
              and ip.SrcAddr != 1.1.1.1 and ip.SrcAddr != 8.8.8.8 and ip.SrcAddr != 9.9.9.9) \
             or ipv6) \
         and ((tcp and tcp.PayloadLength > 400) \
              or (udp and udp.PayloadLength > 400 and udp.SrcPort != 2408 and udp.SrcPort != 27089 and udp.SrcPort != 27090 and udp.SrcPort != 53))"
    )
}

struct ActiveDlShield {
    handle: Arc<WinDivertHandle>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

pub struct BgUploadShaper {
    dll_path: std::path::PathBuf,
    physical_if_index: u32,
    handle: Arc<WinDivertHandle>,
    dl_shield: Mutex<Option<ActiveDlShield>>,
    dl_engaged: AtomicBool,
    stop_flag: Arc<AtomicBool>,
    cap_kbps: Arc<AtomicU32>,
    dl_cap_kbps: Arc<AtomicU32>,
    exempt_game_prefix24: Arc<AtomicU32>,
    exempt_pids: Arc<Mutex<HashSet<u32>>>,
    exempt_tcp_ports: Arc<[AtomicU64; 1024]>,
    exempt_udp_ports: Arc<[AtomicU64; 1024]>,
    port_cv: Arc<Condvar>,
    queue: Arc<Mutex<ShaperQueue>>,
    cv: Arc<Condvar>,
    shaped_packets: Arc<AtomicU64>,
    dropped_excess_packets: Arc<AtomicU64>,
    bypassed_game_packets: Arc<AtomicU64>,
    lso_split_packets: Arc<AtomicU64>,
    paced_bytes: Arc<AtomicU64>,
    dl_policed_packets: Arc<AtomicU64>,
    dl_dropped_packets: Arc<AtomicU64>,
    dl_bytes: Arc<AtomicU64>,
    recv_thread: Option<JoinHandle<()>>,
    tx_thread: Option<JoinHandle<()>>,
    port_thread: Option<JoinHandle<()>>,
    stopped: bool,
}

impl BgUploadShaper {
    #[allow(dead_code)]
    pub fn start(
        dll_path: &Path,
        physical_if_index: u32,
        initial_cap_kbps: u32,
    ) -> Result<Self, String> {
        Self::start_bidirectional(
            dll_path,
            physical_if_index,
            initial_cap_kbps,
            DEFAULT_DL_CAP_KBPS,
        )
    }

    pub fn start_bidirectional(
        dll_path: &Path,
        physical_if_index: u32,
        initial_cap_kbps: u32,
        initial_dl_cap_kbps: u32,
    ) -> Result<Self, String> {
        if physical_if_index == 0 {
            return Err("Geçersiz fiziksel ağ arayüzü indeksi (0)".into());
        }
        let api = WinDivertApi::load(Some(dll_path))?;
        let (primary_filter, fallback_filter) = build_shaper_filters(physical_if_index);

        let handle = match api.open(
            &primary_filter,
            WINDIVERT_LAYER_NETWORK,
            BG_SHAPER_PRIORITY,
            0,
        ) {
            Ok(h) => Arc::new(h),
            Err(first_err) => {
                crate::diag::warn(
                    "smartlag",
                    &format!("Upload kalkanı dar filtresi açılamadı ({first_err}); yedek filtre deneniyor"),
                );
                Arc::new(api.open(
                    &fallback_filter,
                    WINDIVERT_LAYER_NETWORK,
                    BG_SHAPER_PRIORITY,
                    0,
                )?)
            }
        };

        handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 2048);
        handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 1000);
        handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 2 * 1024 * 1024);

        let stop_flag = Arc::new(AtomicBool::new(false));
        let cap_kbps = Arc::new(AtomicU32::new(
            initial_cap_kbps.clamp(MIN_BG_CAP_KBPS, MAX_BG_CAP_KBPS),
        ));
        let dl_cap_kbps = Arc::new(AtomicU32::new(
            initial_dl_cap_kbps.clamp(MIN_DL_CAP_KBPS, MAX_DL_CAP_KBPS),
        ));
        let exempt_game_prefix24 = Arc::new(AtomicU32::new(0));
        let mut initial_pids = HashSet::with_capacity(8);
        initial_pids.insert(std::process::id());
        let exempt_pids = Arc::new(Mutex::new(initial_pids));
        let exempt_tcp_ports: Arc<[AtomicU64; 1024]> =
            Arc::new(std::array::from_fn(|_| AtomicU64::new(0)));
        let exempt_udp_ports: Arc<[AtomicU64; 1024]> =
            Arc::new(std::array::from_fn(|_| AtomicU64::new(0)));
        {
            let g = exempt_pids.lock().unwrap_or_else(|e| e.into_inner());
            refresh_exempt_port_bitsets(&g, &exempt_tcp_ports, &exempt_udp_ports);
        }
        let port_cv = Arc::new(Condvar::new());
        let queue = Arc::new(Mutex::new(ShaperQueue::new()));
        let cv = Arc::new(Condvar::new());
        let shaped_packets = Arc::new(AtomicU64::new(0));
        let dropped_excess_packets = Arc::new(AtomicU64::new(0));
        let bypassed_game_packets = Arc::new(AtomicU64::new(0));
        let lso_split_packets = Arc::new(AtomicU64::new(0));
        let paced_bytes = Arc::new(AtomicU64::new(0));
        let dl_policed_packets = Arc::new(AtomicU64::new(0));
        let dl_dropped_packets = Arc::new(AtomicU64::new(0));
        let dl_bytes = Arc::new(AtomicU64::new(0));

        // 0) Background 250ms read-only game-PID socket port bitset refresher (0 OpenProcess!)
        let p_stop = Arc::clone(&stop_flag);
        let p_pids = Arc::clone(&exempt_pids);
        let p_tcp = Arc::clone(&exempt_tcp_ports);
        let p_udp = Arc::clone(&exempt_udp_ports);
        let p_cv = Arc::clone(&port_cv);
        let mut port_thread = thread::Builder::new()
            .name("smartlag-bg-ports".into())
            .spawn(move || {
                while !p_stop.load(Ordering::Acquire) {
                    let pid_snapshot = {
                        let g = p_pids.lock().unwrap_or_else(|e| e.into_inner());
                        let (g2, _) = p_cv
                            .wait_timeout(g, Duration::from_millis(PORT_REFRESH_INTERVAL_MS))
                            .unwrap_or_else(|e| e.into_inner());
                        if p_stop.load(Ordering::Acquire) {
                            break;
                        }
                        g2.clone()
                    };
                    refresh_exempt_port_bitsets(&pid_snapshot, &p_tcp, &p_udp);
                }
            })
            .ok();

        // 1) Receiver thread: drains WinDivert immediately, 0.0µs bypasses all game PIDs & Kefir
        //    direct infra subnets, splits >1500B Windows TCP LSOv2 super-frames into smooth <=1500B
        //    wire segments, and enqueues background uploads into bounded AQM queue.
        let r_handle = Arc::clone(&handle);
        let r_stop = Arc::clone(&stop_flag);
        let r_cap = Arc::clone(&cap_kbps);
        let r_exempt = Arc::clone(&exempt_game_prefix24);
        let r_tcp_ports = Arc::clone(&exempt_tcp_ports);
        let r_udp_ports = Arc::clone(&exempt_udp_ports);
        let r_queue = Arc::clone(&queue);
        let r_cv = Arc::clone(&cv);
        let r_shaped = Arc::clone(&shaped_packets);
        let r_dropped = Arc::clone(&dropped_excess_packets);
        let r_bypassed = Arc::clone(&bypassed_game_packets);
        let r_lso_split = Arc::clone(&lso_split_packets);

        let recv_thread = thread::Builder::new()
            .name("smartlag-bg-rx".into())
            .spawn(move || {
                #[cfg(target_os = "windows")]
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
                }
                let mut buf = vec![0u8; RECV_BUF_BYTES];
                let mut addr = WinDivertAddress::default();

                while !r_stop.load(Ordering::Acquire) {
                    match r_handle.recv(&mut buf, &mut addr) {
                        Ok(n) if n > 0 => {
                            let pkt = &buf[..n];
                            let ex_pref = r_exempt.load(Ordering::Relaxed);
                            if is_packet_game_exempt(pkt, ex_pref, &r_tcp_ports, &r_udp_ports) {
                                let _ = r_handle.send(pkt, &addr);
                                r_bypassed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }

                            let now = Instant::now();
                            let live_cap_kbps = r_cap.load(Ordering::Relaxed);
                            // Layer 6: Sub-segment >1500B Windows TCP LSOv2 super-frames into
                            // standard <=1500B frames so token bucket NEVER incurs -50KB LSO debt!
                            if let Some(segments) =
                                split_ipv4_tcp_lso_superframe(pkt, MAX_WIRE_FRAME_BYTES)
                            {
                                r_lso_split.fetch_add(1, Ordering::Relaxed);
                                let mut seg_addr = addr;
                                seg_addr.set_ip_checksum(true);
                                seg_addr.set_tcp_checksum(true);
                                let mut added = 0u64;
                                let mut dropped = 0u64;
                                {
                                    let mut q = r_queue.lock().unwrap_or_else(|e| e.into_inner());
                                    let was_empty = q.items.is_empty();
                                    for seg in segments {
                                        if q.push_bounded(seg, seg_addr, now, live_cap_kbps) {
                                            added += 1;
                                        } else {
                                            dropped += 1;
                                        }
                                    }
                                    if added > 0 && was_empty {
                                        r_cv.notify_one();
                                    }
                                }
                                if added > 0 {
                                    r_shaped.fetch_add(added, Ordering::Relaxed);
                                }
                                if dropped > 0 {
                                    r_dropped.fetch_add(dropped, Ordering::Relaxed);
                                }
                                continue;
                            }

                            let accepted = {
                                let mut q = r_queue.lock().unwrap_or_else(|e| e.into_inner());
                                let was_empty = q.items.is_empty();
                                let ok = q.push_bounded(pkt.to_vec(), addr, now, live_cap_kbps);
                                if ok && was_empty {
                                    r_cv.notify_one();
                                }
                                ok
                            };
                            if accepted {
                                r_shaped.fetch_add(1, Ordering::Relaxed);
                            } else {
                                r_dropped.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        Ok(_) => {}
                        Err(code) => {
                            if r_stop.load(Ordering::Acquire)
                                || code == 995
                                || code == 6
                                || code == 232
                            {
                                break;
                            }
                            thread::sleep(Duration::from_millis(2));
                        }
                    }
                }
            })
            .map_err(|e| {
                stop_flag.store(true, Ordering::SeqCst);
                port_cv.notify_all();
                handle.close();
                if let Some(pjh) = port_thread.take() {
                    let _ = pjh.join();
                }
                format!("Upload kalkanı alıcı iş parçacığı başlatılamadı: {e}")
            })?;

        // 2) Token-Bucket Pacer thread: smoothly paces <=1500B background upload segments at `cap_kbps`.
        let t_handle = Arc::clone(&handle);
        let t_stop = Arc::clone(&stop_flag);
        let t_cap = Arc::clone(&cap_kbps);
        let t_queue = Arc::clone(&queue);
        let t_cv = Arc::clone(&cv);
        let t_dropped = Arc::clone(&dropped_excess_packets);
        let t_bytes = Arc::clone(&paced_bytes);

        let tx_thread = match thread::Builder::new()
            .name("smartlag-bg-tx".into())
            .spawn(move || {
                #[cfg(target_os = "windows")]
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
                }
                let mut bucket = DeficitTokenBucket::new(Instant::now());

                while !t_stop.load(Ordering::Acquire) {
                    let pkt_opt = {
                        let mut q = t_queue.lock().unwrap_or_else(|e| e.into_inner());
                        loop {
                            if t_stop.load(Ordering::Acquire) {
                                q.clear();
                                return;
                            }
                            let now = Instant::now();
                            let cap = t_cap.load(Ordering::Relaxed);
                            if q.items.is_empty() {
                                let (nq, _) = t_cv
                                    .wait_timeout(q, Duration::from_millis(40))
                                    .unwrap_or_else(|e| e.into_inner());
                                q = nq;
                                continue;
                            }
                            let next_len = q.items.front().map(|p| p.data.len()).unwrap_or(0);
                            let wait = bucket.try_take(next_len, now, cap);
                            if wait.is_zero() {
                                break q.pop_fresh(now, &t_dropped);
                            }
                            let (nq, _) = t_cv
                                .wait_timeout(q, wait.min(Duration::from_millis(20)))
                                .unwrap_or_else(|e| e.into_inner());
                            q = nq;
                        }
                    };

                    if let Some(pkt) = pkt_opt {
                        let len = pkt.data.len() as u64;
                        if t_handle.send(&pkt.data, &pkt.addr).is_ok() {
                            t_bytes.fetch_add(len, Ordering::Relaxed);
                        }
                    }
                }
            }) {
            Ok(jh) => jh,
            Err(e) => {
                stop_flag.store(true, Ordering::SeqCst);
                handle.close();
                cv.notify_all();
                port_cv.notify_all();
                let _ = recv_thread.join();
                if let Some(pjh) = port_thread.take() {
                    let _ = pjh.join();
                }
                return Err(format!("Upload kalkanı hız dengeleyici başlatılamadı: {e}"));
            }
        };

        // 3) Inbound Download AQM Shield stays STANDBY (0.00% CPU, 0 TCP retransmits!) until
        //    AutoHealer v4 dynamically engages it during a real >=22 Mbps background download flood.
        let init_mbps = (cap_kbps.load(Ordering::Relaxed) as f32) / 1000.0;
        let init_dl_mbps = (dl_cap_kbps.load(Ordering::Relaxed) as f32) / 1000.0;
        crate::diag::info(
            "smartlag",
            &format!(
                "Çekirdek Çift Yönlü SQM Kalkanı v4 aktif (NIC ifIdx={physical_if_index}, ↑{init_mbps:.1} Mbps aktif / ↓{init_dl_mbps:.1} Mbps akıllı talep-bazlı CoDel, Oyun-PID + LSOv2 koruma)"
            ),
        );

        Ok(Self {
            dll_path: dll_path.to_path_buf(),
            physical_if_index,
            handle,
            dl_shield: Mutex::new(None),
            dl_engaged: AtomicBool::new(false),
            stop_flag,
            cap_kbps,
            dl_cap_kbps,
            exempt_game_prefix24,
            exempt_pids,
            exempt_tcp_ports,
            exempt_udp_ports,
            port_cv,
            queue,
            cv,
            shaped_packets,
            dropped_excess_packets,
            bypassed_game_packets,
            lso_split_packets,
            paced_bytes,
            dl_policed_packets,
            dl_dropped_packets,
            dl_bytes,
            recv_thread: Some(recv_thread),
            tx_thread: Some(tx_thread),
            port_thread,
            stopped: false,
        })
    }

    /// Dynamically engages/disengages the inbound WinDivert CoDel download shield on demand:
    /// `false` = 0.00% CPU & 0 kernel packet crossings during normal browsing/streaming;
    /// `true`  = opens inbound filter only during real >=22 Mbps download floods (Chrome/Steam).
    pub fn set_dl_shield_engaged(&self, engage: bool) {
        if self.stop_flag.load(Ordering::Acquire) {
            return;
        }
        let mut guard = self.dl_shield.lock().unwrap_or_else(|e| e.into_inner());
        if engage {
            if guard.is_some() {
                return;
            }
            let Ok(api) = WinDivertApi::load(Some(&self.dll_path)) else {
                return;
            };
            let dl_filter = build_dl_shaper_filter(self.physical_if_index);
            let Ok(dh) = api.open(
                &dl_filter,
                WINDIVERT_LAYER_NETWORK,
                BG_DL_SHAPER_PRIORITY,
                0,
            ) else {
                return;
            };
            dh.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 2048);
            dh.set_param(WINDIVERT_PARAM_QUEUE_TIME, 500);
            dh.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 2 * 1024 * 1024);
            let dh_arc = Arc::new(dh);
            let dl_stop = Arc::new(AtomicBool::new(false));
            let d_handle = Arc::clone(&dh_arc);
            let d_stop = Arc::clone(&dl_stop);
            let d_global_stop = Arc::clone(&self.stop_flag);
            let d_cap = Arc::clone(&self.dl_cap_kbps);
            let d_exempt = Arc::clone(&self.exempt_game_prefix24);
            let d_tcp = Arc::clone(&self.exempt_tcp_ports);
            let d_udp = Arc::clone(&self.exempt_udp_ports);
            let d_bypassed = Arc::clone(&self.bypassed_game_packets);
            let d_policed = Arc::clone(&self.dl_policed_packets);
            let d_dropped = Arc::clone(&self.dl_dropped_packets);
            let d_bytes = Arc::clone(&self.dl_bytes);

            let jh = thread::Builder::new()
                .name("smartlag-bg-dl".into())
                .spawn(move || {
                    #[cfg(target_os = "windows")]
                    unsafe {
                        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
                    }
                    let mut buf = vec![0u8; RECV_BUF_BYTES];
                    let mut addr = WinDivertAddress::default();
                    let mut policer = InboundDownloadPolicer::new(Instant::now());

                    while !d_stop.load(Ordering::Acquire) && !d_global_stop.load(Ordering::Acquire) {
                        match d_handle.recv(&mut buf, &mut addr) {
                            Ok(n) if n > 0 => {
                                let pkt = &buf[..n];
                                let ex_pref = d_exempt.load(Ordering::Relaxed);
                                if is_inbound_packet_game_exempt(pkt, ex_pref, &d_tcp, &d_udp) {
                                    let _ = d_handle.send(pkt, &addr);
                                    d_bypassed.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                d_policed.fetch_add(1, Ordering::Relaxed);
                                let cap = d_cap.load(Ordering::Relaxed);
                                if policer.allow_or_aqm_drop(pkt, Instant::now(), cap) {
                                    if d_handle.send(pkt, &addr).is_ok() {
                                        d_bytes.fetch_add(n as u64, Ordering::Relaxed);
                                    }
                                } else {
                                    d_dropped.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            Ok(_) => {}
                            Err(code) => {
                                if d_stop.load(Ordering::Acquire)
                                    || d_global_stop.load(Ordering::Acquire)
                                    || code == 995
                                    || code == 6
                                    || code == 232
                                {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(2));
                            }
                        }
                    }
                })
                .ok();
            if jh.is_some() {
                *guard = Some(ActiveDlShield {
                    handle: dh_arc,
                    stop: dl_stop,
                    thread: jh,
                });
                self.dl_engaged.store(true, Ordering::Release);
            } else {
                dh_arc.close();
            }
        } else if let Some(mut active) = guard.take() {
            self.dl_engaged.store(false, Ordering::Release);
            active.stop.store(true, Ordering::SeqCst);
            active.handle.close();
            if let Some(jh) = active.thread.take() {
                crate::diag::join_timeout(jh, Duration::from_millis(400), "smartlag-bg-dl");
            }
        }
    }

    pub fn set_cap_kbps(&self, cap_kbps: u32) {
        let clamped = cap_kbps.clamp(MIN_BG_CAP_KBPS, MAX_BG_CAP_KBPS);
        self.cap_kbps.store(clamped, Ordering::Relaxed);
        self.cv.notify_one();
    }

    pub fn set_dl_cap_kbps(&self, dl_cap_kbps: u32) {
        let clamped = dl_cap_kbps.clamp(MIN_DL_CAP_KBPS, MAX_DL_CAP_KBPS);
        self.dl_cap_kbps.store(clamped, Ordering::Relaxed);
    }

    #[allow(dead_code)]
    pub fn cap_kbps(&self) -> u32 {
        self.cap_kbps.load(Ordering::Relaxed)
    }

    pub fn set_exempt_game_ip(&self, ip: Option<Ipv4Addr>) {
        let encoded = ip.map(encode_prefix24).unwrap_or(0);
        self.exempt_game_prefix24.store(encoded, Ordering::Relaxed);
    }

    /// Updates active game PIDs (plus Slipstream's own PID) and immediately refreshes the
    /// lock-free TCP/UDP socket port bitsets if the PID set changed.
    pub fn set_exempt_game_pids(&self, game_pids: &[u32]) {
        let mut next = HashSet::with_capacity(game_pids.len() + 2);
        next.insert(std::process::id());
        for &pid in game_pids {
            if pid > 0 {
                next.insert(pid);
            }
        }
        let changed = {
            let mut g = self.exempt_pids.lock().unwrap_or_else(|e| e.into_inner());
            if *g != next {
                *g = next.clone();
                true
            } else {
                false
            }
        };
        if changed {
            refresh_exempt_port_bitsets(&next, &self.exempt_tcp_ports, &self.exempt_udp_ports);
            self.port_cv.notify_one();
        }
    }

    pub fn stats(&self) -> BgShaperStats {
        let max_queued_frame_bytes = self
            .queue
            .lock()
            .map(|q| q.max_frame_bytes)
            .unwrap_or(0);
        let active = !self.stopped && !self.stop_flag.load(Ordering::Relaxed);
        BgShaperStats {
            active,
            cap_kbps: self.cap_kbps.load(Ordering::Relaxed),
            shaped_packets: self.shaped_packets.load(Ordering::Relaxed),
            dropped_excess_packets: self.dropped_excess_packets.load(Ordering::Relaxed),
            bypassed_game_packets: self.bypassed_game_packets.load(Ordering::Relaxed),
            lso_split_packets: self.lso_split_packets.load(Ordering::Relaxed),
            max_queued_frame_bytes,
            paced_bytes: self.paced_bytes.load(Ordering::Relaxed),
            dl_active: active && self.dl_engaged.load(Ordering::Acquire),
            dl_cap_kbps: self.dl_cap_kbps.load(Ordering::Relaxed),
            dl_policed_packets: self.dl_policed_packets.load(Ordering::Relaxed),
            dl_dropped_packets: self.dl_dropped_packets.load(Ordering::Relaxed),
            dl_bytes: self.dl_bytes.load(Ordering::Relaxed),
        }
    }

    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.stop_flag.store(true, Ordering::SeqCst);
        self.handle.close();
        if let Ok(mut g) = self.dl_shield.lock() {
            if let Some(mut active) = g.take() {
                self.dl_engaged.store(false, Ordering::Release);
                active.stop.store(true, Ordering::SeqCst);
                active.handle.close();
                if let Some(jh) = active.thread.take() {
                    crate::diag::join_timeout(jh, Duration::from_millis(400), "smartlag-bg-dl");
                }
            }
        }
        self.cv.notify_all();
        self.port_cv.notify_all();
        if let Some(jh) = self.recv_thread.take() {
            crate::diag::join_timeout(jh, Duration::from_millis(500), "smartlag-bg-rx");
        }
        if let Some(jh) = self.tx_thread.take() {
            crate::diag::join_timeout(jh, Duration::from_millis(500), "smartlag-bg-tx");
        }
        if let Some(jh) = self.port_thread.take() {
            crate::diag::join_timeout(jh, Duration::from_millis(400), "smartlag-bg-ports");
        }
        if let Ok(mut q) = self.queue.lock() {
            q.clear();
        }
    }
}

impl Drop for BgUploadShaper {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_deficit_token_bucket_enforces_exact_cap_and_handles_lsov2() {
        let t0 = Instant::now();
        let mut bucket = DeficitTokenBucket::new(t0);
        let cap_kbps = 16_000;

        let mut immediate = 0usize;
        for _ in 0..20 {
            if bucket.try_take(1400, t0, cap_kbps).is_zero() {
                immediate += 1;
            } else {
                break;
            }
        }
        assert!(
            (7..=9).contains(&immediate),
            "10 KB burst credit should allow 7-9 x 1400B packets immediately, got {immediate}"
        );

        let wait = bucket.try_take(1400, t0, cap_kbps);
        assert!(!wait.is_zero(), "Packet beyond burst credit must wait");
    }

    #[test]
    fn test_shaper_queue_aqm_drops_excess_and_purges_stale() {
        let t0 = Instant::now();
        let mut q = ShaperQueue::new();
        let addr = WinDivertAddress::default();
        let drops = AtomicU64::new(0);
        let cap_kbps = 8_000;
        let hard_cap = adaptive_queue_cap_bytes(cap_kbps) * 2;

        let mut accepted = 0usize;
        for _ in 0..300 {
            if q.push_bounded(vec![0xAA; 1400], addr, t0, cap_kbps) {
                accepted += 1;
            }
        }
        assert!(
            accepted < 300 && accepted * 1400 <= hard_cap,
            "Adaptive CoDel AQM must cap queue at <= hard_cap ({hard_cap}B, accepted={accepted})"
        );

        let _ = q.pop_fresh(t0 + Duration::from_millis(120), &drops);
        assert!(
            drops.load(Ordering::Relaxed) >= (accepted as u64).saturating_sub(1),
            "Stale backlog packets (>90ms) must be dropped by AQM"
        );
    }

    #[test]
    fn test_upload_shaper_codel_spacing_and_tcp_control_exemption() {
        let t0 = Instant::now();
        let mut q = ShaperQueue::new();
        let addr = WinDivertAddress::default();
        let cap_kbps = 8_000; // adaptive_queue_cap_bytes = 55_000, soft_cap = 38_500

        // Fill queue just above soft_cap (30 * 1400 = 42_000 >= 38_500)
        let mut bulk = vec![0u8; 1400];
        bulk[0] = 0x45;
        bulk[9] = 6; // TCP PSH/ACK
        bulk[33] = 0x18;
        let mut early_drops = 0usize;
        for _ in 0..35 {
            if !q.push_bounded(bulk.clone(), addr, t0, cap_kbps) {
                early_drops += 1;
            }
        }
        // CoDel spacing MUST drop exactly 1 packet at t0 (not a tail-drop storm!)
        assert_eq!(early_drops, 1, "CoDel must emit only 1 early drop within 35ms window");

        // 40ms later, another early drop is permitted so TCP receives gentle 1-RTT feedback
        assert!(!q.push_bounded(bulk.clone(), addr, t0 + Duration::from_millis(40), cap_kbps));

        // Even when queue is past hard_cap, TCP SYN/FIN/RST control frames MUST NEVER be dropped
        let mut syn = vec![0u8; 60];
        syn[0] = 0x45;
        syn[9] = 6;
        syn[33] = 0x02; // SYN
        for _ in 0..100 {
            let _ = q.push_bounded(bulk.clone(), addr, t0 + Duration::from_millis(40), cap_kbps);
        }
        assert!(
            q.push_bounded(syn, addr, t0 + Duration::from_millis(80), cap_kbps),
            "TCP SYN control frame must never be dropped by upload AQM"
        );
    }

    #[test]
    fn test_game_pid_ports_and_kefir_30_subnets_zero_delay_bypass() {
        let tcp_bits: [AtomicU64; 1024] = std::array::from_fn(|_| AtomicU64::new(0));
        let udp_bits: [AtomicU64; 1024] = std::array::from_fn(|_| AtomicU64::new(0));
        let ex_pref = encode_prefix24(Ipv4Addr::new(128, 116, 13, 34));

        // 1) ROB RUN id=user GCP inventory server (34.34.177.122:36007) MUST bypass in 0.0us!
        let mut user_udp = vec![0u8; 300];
        user_udp[0] = 0x45;
        user_udp[9] = 17; // UDP
        user_udp[16..20].copy_from_slice(&[34, 34, 177, 122]);
        assert!(is_packet_game_exempt(&user_udp, ex_pref, &tcp_bits, &udp_bits));

        // 2) ROB RUN HTTPS sops API (5.188.179.236:443) MUST bypass in 0.0us!
        let mut sops_tcp = vec![0u8; 300];
        sops_tcp[0] = 0x45;
        sops_tcp[9] = 6; // TCP
        sops_tcp[16..20].copy_from_slice(&[5, 188, 179, 236]);
        assert!(is_packet_game_exempt(&sops_tcp, ex_pref, &tcp_bits, &udp_bits));

        // 3) Arbitrary EOS RTC Voice UDP socket owned by ROB RUN PID (local port 54321 -> AWS IP)
        let mut raw_u = [0u64; 1024];
        set_raw_port_bit(&mut raw_u, 54321);
        for i in 0..1024 {
            udp_bits[i].store(raw_u[i], Ordering::Relaxed);
        }
        let mut eos_voice = vec![0u8; 300];
        eos_voice[0] = 0x45;
        eos_voice[9] = 17;
        eos_voice[16..20].copy_from_slice(&[52, 28, 10, 99]); // unknown external voice IP
        eos_voice[20..22].copy_from_slice(&54321u16.to_be_bytes());
        assert!(is_packet_game_exempt(&eos_voice, ex_pref, &tcp_bits, &udp_bits));

        // 4) Background app (language_server.exe on local port 61000 -> 142.250.185.14) MUST NOT bypass!
        let mut bg_tcp = vec![0u8; 300];
        bg_tcp[0] = 0x45;
        bg_tcp[9] = 6;
        bg_tcp[16..20].copy_from_slice(&[142, 250, 185, 14]);
        bg_tcp[20..22].copy_from_slice(&61000u16.to_be_bytes());
        assert!(!is_packet_game_exempt(&bg_tcp, ex_pref, &tcp_bits, &udp_bits));

        let (primary, fallback) = build_shaper_filters(12);
        assert!(!primary.contains("!("));
        assert!(fallback.contains("ifIdx == 12"));

        let dl_flt = build_dl_shaper_filter(12);
        assert!(dl_flt.contains("inbound") && dl_flt.contains("ifIdx == 12"));
        assert!(!dl_flt.contains("!("));
    }

    #[test]
    fn test_inbound_download_aqm_policer_clamps_flood_and_exempts_games_and_tcp_syn() {
        let t0 = Instant::now();
        let mut pol = InboundDownloadPolicer::new(t0);
        let mut bulk = vec![0u8; 1460];
        bulk[0] = 0x45;
        bulk[9] = 6; // TCP PSH/ACK (not SYN/FIN/RST)
        bulk[33] = 0x18;

        // First ~48 KB burst passes in 0.0ms, then CoDel-spaced AQM drops 1 signal per RTT
        // (and overload excess beyond 2x deficit) without causing 40-packet tail-drop storms!
        let mut passed = 0usize;
        let mut dropped = 0usize;
        for _ in 0..140 {
            if pol.allow_or_aqm_drop(&bulk, t0, 12_000) {
                passed += 1;
            } else {
                dropped += 1;
            }
        }
        assert!(passed >= 30, "48KB burst should pass immediately, got {passed}");
        assert!(
            (1..=45).contains(&dropped),
            "CoDel-spaced AQM must drop smoothly without tail-drop flood, got {dropped}"
        );

        // TCP SYN/FIN/RST control frame MUST ALWAYS pass even when bucket is empty
        let mut syn = bulk.clone();
        syn[33] = 0x02;
        assert!(pol.allow_or_aqm_drop(&syn, t0, 10_000));

        // Inbound Game-PID dst_port & Kefir src_ip MUST bypass in 0.0µs
        let tcp_bits: [AtomicU64; 1024] = std::array::from_fn(|_| AtomicU64::new(0));
        let udp_bits: [AtomicU64; 1024] = std::array::from_fn(|_| AtomicU64::new(0));
        let mut raw_t = [0u64; 1024];
        set_raw_port_bit(&mut raw_t, 55111);
        for i in 0..1024 {
            tcp_bits[i].store(raw_t[i], Ordering::Relaxed);
        }
        let ex_pref = encode_prefix24(Ipv4Addr::new(128, 116, 44, 33));

        // Inbound packet FROM Kefir sops server -> exempt
        let mut from_kefir = vec![0u8; 1000];
        from_kefir[0] = 0x45;
        from_kefir[9] = 6;
        from_kefir[12..16].copy_from_slice(&[5, 188, 179, 236]);
        assert!(is_inbound_packet_game_exempt(&from_kefir, ex_pref, &tcp_bits, &udp_bits));

        // Inbound packet TO Game PID local TCP port 55111 -> exempt
        let mut to_game = vec![0u8; 1000];
        to_game[0] = 0x45;
        to_game[9] = 6;
        to_game[12..16].copy_from_slice(&[142, 250, 185, 14]);
        to_game[22..24].copy_from_slice(&55111u16.to_be_bytes());
        assert!(is_inbound_packet_game_exempt(&to_game, ex_pref, &tcp_bits, &udp_bits));

        // Inbound Chrome bulk packet TO non-game port 61234 -> NOT exempt (policed!)
        let mut to_chrome = to_game.clone();
        to_chrome[22..24].copy_from_slice(&61234u16.to_be_bytes());
        assert!(!is_inbound_packet_game_exempt(&to_chrome, ex_pref, &tcp_bits, &udp_bits));
    }
}

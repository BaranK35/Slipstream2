//! High-performance Layer-3 WireGuard tunnel data plane (`tunnel.rs`).
//!
//! Architecture (SmartLag v2):
//! - **Hot-Swappable `PeerSlot`s (`active` + warm `standby`):** Zero Wintun teardown on rescan;
//!   retired slots continue draining inbound replies for 3s so in-flight packets are never lost.
//! - **TX Thread (`WaitForMultipleObjects([wintun_read_ev, stop_ev], 100)`):**
//!   - Elevated to `THREAD_PRIORITY_TIME_CRITICAL` -> `AvSetMmThreadCharacteristicsW("Games")` ->
//!     `AvSetMmThreadPriority(AVRT_PRIORITY_CRITICAL)` (`KernelPrio = 26`).
//!   - Drains up to 64 packets per wakeup in **strict FIFO order** so ENet unreliable-sequenced
//!     flows and IPv4 fragment chains are NEVER reordered.
//!   - Enforces EU-Only silent UDP/ICMP sinkhole (works even in direct-fallback / no-tunnel mode).
//!   - Records per-`/24` `last_tx_ms` timestamps for Flow Pinning.
//!   - Enforces PMTU `1280` guard (DF -> ICMP Type 3 Code 4 synth; non-DF -> IPv4 fragmenter),
//!     TCP MSS `1240` clamping, fragment-safe LRU SNAT, and lock-free `send_to()` encapsulation.
//! - **Per-Slot RX Thread + Zero-Latency 16 MB Inbound Micro-Burst Shock Absorber:**
//!   - Intercepts internal `PROBE_ICMP_ID` replies (with `Ipv4Reassembler` for `1400 B` PMTU
//!     replies) so probes never leak into Windows.
//!   - Delivers inbound game packets at `<= 32 KB / 1 ms` (`256 Mbps`) in **0.0 µs immediately**
//!     via a lock-free atomic fast-path when the burst queue is empty; absorbs sudden server
//!     world-state micro-bursts exceeding `32 KB/ms` into a `16 MB` FIFO shock absorber paced
//!     cleanly at `32 KB/ms` by a high-priority pacer thread.
//! - **Timer Thread (`250 ms`):** Drives `boringtun::Tunn::update_timers` on both `active` and
//!   `standby` slots, recovers `WireGuardError::ConnectionExpired` via forced re-handshake, and
//!   sends a 90s in-tunnel keepalive probe on `standby` so warm standby stays rekeyed forever.

use crate::smart_lag::{
    fec::{
        unwrap_fec_frame, wrap_fec_frame_with_flags, FecFastAction, FecResequencer,
        FecStaggerPacer, FEC_FLAG_STORM, FEC_HDR_LEN, WARP_INNER_MTU,
    },
    packet::{
        build_ipv4_icmp_echo_sized, build_ipv4_tcp_probe_packet, clamp_tcp_mss, clear_wg_reserved,
        fragment_ipv4_packet,
        ip_checksum, patch_wg_reserved, synthesize_icmp_frag_needed, FastNatCache,
        Ipv4Reassembler, NatTable, ReasmKey, INNER_MTU, PROBE_ICMP_ID,
    },
    probe::{compute_ping_stats, PingStats, SelectedPopSlot},
    wintun::WintunSession,
};
use boringtun::noise::{errors::WireGuardError, Tunn, TunnResult};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::{c_char, c_void, CString, OsStr},
    io::ErrorKind,
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    os::windows::ffi::OsStrExt,
    sync::{
        atomic::{AtomicBool, AtomicI32, AtomicU16, AtomicU32, AtomicU64, Ordering},
        Arc, Condvar, Mutex, OnceLock, RwLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const TX_BATCH_CAP: usize = 64;
const RETIRED_SLOT_DRAIN_MS: u64 = 3_000;
const FAILOVER_TX_ACTIVE_WINDOW_MS: u64 = 2_000;
const FAILOVER_RX_SILENCE_MS: u64 = 5_000;
const STANDBY_KEEPALIVE_INTERVAL_MS: u64 = 90_000;
const BURST_WINDOW_US: u64 = 1_000; // 1 ms slice
const BURST_BYTES_PER_MS: usize = 32_768; // 32 KB / 1 ms (256 Mbps)
const SHOCK_ABSORBER_CAP_BYTES: usize = 16 * 1024 * 1024; // 16 MB micro-burst shock absorber
const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;
const AVRT_PRIORITY_CRITICAL: i32 = 2;
const ORPHAN_FRAG_MAX: usize = 16;
const ORPHAN_FRAG_TTL: Duration = Duration::from_secs(2);

#[link(name = "kernel32")]
extern "system" {
    fn CreateEventW(
        lpEventAttributes: *const c_void,
        bManualReset: i32,
        bInitialState: i32,
        lpName: *const u16,
    ) -> isize;
    fn SetEvent(hEvent: isize) -> i32;
    fn CloseHandle(hObject: isize) -> i32;
    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
    fn WaitForMultipleObjects(
        nCount: u32,
        lpHandles: *const isize,
        bWaitAll: i32,
        dwMilliseconds: u32,
    ) -> u32;
    fn SetThreadPriority(hThread: isize, nPriority: i32) -> i32;
    fn GetCurrentThread() -> isize;
    fn LoadLibraryW(lpLibFileName: *const u16) -> isize;
    fn GetProcAddress(hModule: isize, lpProcName: *const c_char) -> *const c_void;
}

type FnAvSetMmThreadCharacteristicsW = unsafe extern "system" fn(*const u16, *mut u32) -> isize;
type FnAvSetMmThreadPriority = unsafe extern "system" fn(isize, i32) -> i32;
type FnAvRevertMmThreadCharacteristics = unsafe extern "system" fn(isize) -> i32;

struct AvrtFns {
    set_char: FnAvSetMmThreadCharacteristicsW,
    set_prio: Option<FnAvSetMmThreadPriority>,
    revert_char: Option<FnAvRevertMmThreadCharacteristics>,
}

static AVRT_FNS: OnceLock<Option<AvrtFns>> = OnceLock::new();

fn load_avrt() -> Option<&'static AvrtFns> {
    AVRT_FNS
        .get_or_init(|| {
            let wide: Vec<u16> = OsStr::new("avrt.dll")
                .encode_wide()
                .chain(Some(0))
                .collect();
            let h_mod = unsafe { LoadLibraryW(wide.as_ptr()) };
            if h_mod == 0 {
                return None;
            }
            let set_name = CString::new("AvSetMmThreadCharacteristicsW").ok()?;
            let set_ptr = unsafe { GetProcAddress(h_mod, set_name.as_ptr()) };
            if set_ptr.is_null() {
                return None;
            }
            let prio_ptr = CString::new("AvSetMmThreadPriority")
                .ok()
                .map(|c| unsafe { GetProcAddress(h_mod, c.as_ptr()) })
                .filter(|p| !p.is_null());
            let rev_ptr = CString::new("AvRevertMmThreadCharacteristics")
                .ok()
                .map(|c| unsafe { GetProcAddress(h_mod, c.as_ptr()) })
                .filter(|p| !p.is_null());
            unsafe {
                Some(AvrtFns {
                    set_char: std::mem::transmute::<*const c_void, FnAvSetMmThreadCharacteristicsW>(
                        set_ptr,
                    ),
                    set_prio: prio_ptr.map(|p| {
                        std::mem::transmute::<*const c_void, FnAvSetMmThreadPriority>(p)
                    }),
                    revert_char: rev_ptr.map(|p| {
                        std::mem::transmute::<*const c_void, FnAvRevertMmThreadCharacteristics>(p)
                    }),
                })
            }
        })
        .as_ref()
}

pub(crate) struct MmcssGuard(isize);

impl Drop for MmcssGuard {
    fn drop(&mut self) {
        if self.0 == 0 {
            return;
        }
        if let Some(revert) = load_avrt().and_then(|a| a.revert_char) {
            unsafe {
                revert(self.0);
            }
        }
    }
}

/// Elevates the calling data-plane thread to Windows MMCSS "Games" + `AVRT_PRIORITY_CRITICAL`
/// (`KernelPrio = 26`). Order is critical: `SetThreadPriority(15)` runs BEFORE MMCSS because
/// calling `SetThreadPriority` after MMCSS demotes `KernelPrio` from `24/26` back down to `15`.
pub(crate) fn elevate_realtime_thread() -> MmcssGuard {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    }
    let handle = if let Some(avrt) = load_avrt() {
        let task_w: Vec<u16> = OsStr::new("Games").encode_wide().chain(Some(0)).collect();
        let mut task_idx: u32 = 0;
        let h = unsafe { (avrt.set_char)(task_w.as_ptr(), &mut task_idx) };
        if h != 0 {
            if let Some(set_prio) = avrt.set_prio {
                unsafe {
                    let _ = set_prio(h, AVRT_PRIORITY_CRITICAL);
                }
            }
        }
        h
    } else {
        0
    };
    MmcssGuard(handle)
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DataPlaneStats {
    pub packets_accelerated: u64,
    pub blocked_non_eu_packets: u64,
    pub burst_absorbed_packets: u64,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct DataPlaneMicroTelemetry {
    pub elapsed_ms: u64,
    pub tx_packets: u64,
    pub tx_bytes: u64,
    pub rx_packets: u64,
    pub rx_bytes: u64,
    pub last_tx_ms: u64,
    pub last_rx_ms: u64,
    pub peak_burst_queue_bytes: u64,
    pub peak_rx_iat_ms: u32,
    pub rx_jitter_ms: u16,
    pub auto_failovers: u64,
    pub tx_send_errors: u64,
    pub tx_send_last_os_err: i32,
    pub wintun_send_drops: u64,
    pub wg_handshake_age_s: Option<u64>,
    pub wg_estimated_loss_pct: f32,
    pub wg_estimated_rtt_ms: Option<u32>,
    pub fec_enabled: bool,
    pub storm_mode: bool,
    pub fec_recovered_rx: u64,
    pub fec_reordered_rx: u64,
    pub fec_unrecovered_gaps: u64,
    pub fec_dups_suppressed_rx: u64,
    pub max_tx_pkt_bytes: u16,
    pub max_rx_pkt_bytes: u16,
    pub peak_tx_iat_ms: u32,
    pub peak_move_tx_iat_ms: u32,
    pub move_tx_packets: u64,
    pub active_inner_mtu: u16,
}

/// Lock-free 16-slot atomic `/24` prefix timestamp tracker replacing `Mutex<HashMap<[u8; 3], u64>>`.
/// Packs `((p0 as u64) << 56) | ((p1 as u64) << 48) | ((p2 as u64) << 40) | (now_ms & 0xFF_FFFF_FFFF)`.
struct AtomicPrefixTracker {
    slots: [AtomicU64; 16],
    rr: AtomicU32,
}

impl AtomicPrefixTracker {
    fn new() -> Self {
        Self {
            slots: std::array::from_fn(|_| AtomicU64::new(0)),
            rr: AtomicU32::new(0),
        }
    }

    #[inline]
    fn record(&self, prefix: [u8; 3], now_ms: u64) {
        let tag = ((prefix[0] as u64) << 56)
            | ((prefix[1] as u64) << 48)
            | ((prefix[2] as u64) << 40);
        let packed = tag | ((now_ms.max(1)) & 0xFF_FFFF_FFFF);
        for s in &self.slots {
            let cur = s.load(Ordering::Relaxed);
            if cur != 0 && (cur & 0xFFFF_FF00_0000_0000) == tag {
                s.store(packed, Ordering::Relaxed);
                return;
            }
        }
        let idx = (self.rr.fetch_add(1, Ordering::Relaxed) as usize) & 15;
        self.slots[idx].store(packed, Ordering::Relaxed);
    }

    fn lookup(&self, prefix: [u8; 3]) -> Option<u64> {
        let tag = ((prefix[0] as u64) << 56)
            | ((prefix[1] as u64) << 48)
            | ((prefix[2] as u64) << 40);
        for s in &self.slots {
            let cur = s.load(Ordering::Relaxed);
            if cur != 0 && (cur & 0xFFFF_FF00_0000_0000) == tag {
                return Some(cur & 0xFF_FFFF_FFFF);
            }
        }
        None
    }
}

struct PeerSlot {
    endpoint: SocketAddr,
    tun_ip: Ipv4Addr,
    provider: &'static str,
    ingress_rtt_ms: u32,
    tunn: Mutex<Tunn>,
    sock: Arc<UdpSocket>,
    reserved: [u8; 3],
    fec_enabled: bool,
    fec_tx_seq: AtomicU32,
    inner_mtu: u16,
    last_rx_ms: AtomicU64,
    last_tx_ms: AtomicU64,
    retired: AtomicBool,
    retired_at_ms: AtomicU64,
}

// =========================================================================
// INTERNAL IN-TUNNEL PROBE TRACKER + 1400B PMTU FRAGMENT REASSEMBLY
// =========================================================================

struct PendingProbe {
    dst: Ipv4Addr,
    expected_min_len: usize,
    sent_at: Instant,
    reply_ms: Option<f32>,
}

struct PendingTcpProbe {
    sent_at: Instant,
    reply_ms: Option<f32>,
}

struct ProbeTrackerInner {
    pending: HashMap<u16, PendingProbe>,
    tcp_pending: HashMap<(Ipv4Addr, u16, u16), PendingTcpProbe>,
    reassembler: Ipv4Reassembler,
    orphan_frags: VecDeque<(ReasmKey, Vec<u8>, Instant)>,
}

struct ProbeTracker {
    inner: Mutex<ProbeTrackerInner>,
    cv: Condvar,
}

impl ProbeTracker {
    fn new() -> Self {
        Self {
            inner: Mutex::new(ProbeTrackerInner {
                pending: HashMap::new(),
                tcp_pending: HashMap::new(),
                reassembler: Ipv4Reassembler::new(),
                orphan_frags: VecDeque::with_capacity(ORPHAN_FRAG_MAX),
            }),
            cv: Condvar::new(),
        }
    }

    fn register_tcp(&self, dst: Ipv4Addr, dport: u16, sport: u16, sent_at: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.tcp_pending
            .retain(|_, p| p.sent_at.elapsed() < Duration::from_secs(5));
        g.tcp_pending.insert(
            (dst, dport, sport),
            PendingTcpProbe {
                sent_at,
                reply_ms: None,
            },
        );
    }

    fn wait_tcp_reply(
        &self,
        dst: Ipv4Addr,
        dport: u16,
        sport: u16,
        timeout: Duration,
        stop_flag: &AtomicBool,
    ) -> Option<f32> {
        let key = (dst, dport, sport);
        let deadline = Instant::now() + timeout;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let p = g.tcp_pending.get(&key)?;
            if let Some(ms) = p.reply_ms {
                g.tcp_pending.remove(&key);
                return Some(ms);
            }
            if stop_flag.load(Ordering::Acquire) {
                g.tcp_pending.remove(&key);
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                g.tcp_pending.remove(&key);
                return None;
            }
            let wait_for = (deadline - now).min(Duration::from_millis(50));
            let (new_g, _) = self
                .cv
                .wait_timeout(g, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            g = new_g;
        }
    }

    /// Consumes inbound TCP SYN-ACK / RST packets matching a pending in-tunnel TCP probe.
    /// Returns `Some(true)` if consumed AND a clean TCP RST should be sent (for SYN-ACK),
    /// `Some(false)` if consumed (RST received, no reply needed), or `None` if not our probe.
    fn try_consume_inbound_tcp(&self, pkt: &[u8]) -> Option<(bool, Ipv4Addr, Ipv4Addr, u16, u16, u32)> {
        if pkt.len() < 40 || (pkt[0] >> 4) != 4 || pkt[9] != 6 {
            return None;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl + 20 {
            return None;
        }
        let dst_port = u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]);
        if !(59_100..=59_999).contains(&dst_port) {
            return None;
        }
        let src_ip = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst_ip = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let src_port = u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]);
        let flags = pkt[ihl + 13];
        let ack_num = u32::from_be_bytes([
            pkt[ihl + 8],
            pkt[ihl + 9],
            pkt[ihl + 10],
            pkt[ihl + 11],
        ]);
        let is_syn_ack = (flags & 0x12) == 0x12;
        let is_rst = (flags & 0x04) != 0;
        if !is_syn_ack && !is_rst {
            return None;
        }
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let p = g.tcp_pending.get_mut(&(src_ip, src_port, dst_port))?;
        if p.reply_ms.is_none() {
            p.reply_ms = Some((p.sent_at.elapsed().as_secs_f32() * 1000.0).max(0.5));
            self.cv.notify_all();
        }
        Some((is_syn_ack, dst_ip, src_ip, dst_port, src_port, ack_num))
    }

    fn register(&self, seq: u16, dst: Ipv4Addr, expected_min_len: usize, sent_at: Instant) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pending.retain(|_, p| p.sent_at.elapsed() < Duration::from_secs(5));
        g.pending.insert(
            seq,
            PendingProbe {
                dst,
                expected_min_len,
                sent_at,
                reply_ms: None,
            },
        );
    }

    fn wait_reply(&self, seq: u16, timeout: Duration, stop_flag: &AtomicBool) -> Option<f32> {
        let deadline = Instant::now() + timeout;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let p = g.pending.get(&seq)?;
            if let Some(ms) = p.reply_ms {
                g.pending.remove(&seq);
                return Some(ms);
            }
            if stop_flag.load(Ordering::Acquire) {
                g.pending.remove(&seq);
                return None;
            }
            let now = Instant::now();
            if now >= deadline {
                g.pending.remove(&seq);
                return None;
            }
            let wait_for = (deadline - now).min(Duration::from_millis(50));
            let (new_g, _) = self
                .cv
                .wait_timeout(g, wait_for)
                .unwrap_or_else(|e| e.into_inner());
            g = new_g;
        }
    }

    /// Inspects an inbound IPv4 packet for internal `PROBE_ICMP_ID` Echo Replies (including
    /// fragmented 1400B PMTU replies). Returns `true` if the packet belongs to an internal probe
    /// and was consumed (must NOT be forwarded to Windows).
    fn try_consume_inbound_icmp(&self, pkt: &[u8]) -> bool {
        if pkt.len() < 20 || (pkt[0] >> 4) != 4 || pkt[9] != 1 {
            return false;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if ihl < 20 || pkt.len() < ihl {
            return false;
        }
        let flags_frag = u16::from_be_bytes([pkt[6], pkt[7]]);
        let frag_off = flags_frag & 0x1FFF;
        let more_frags = (flags_frag & 0x2000) != 0;
        let is_frag = more_frags || frag_off != 0;

        // Fast path: unfragmented ICMP Echo Reply
        if !is_frag {
            if pkt.len() < ihl + 8 || pkt[ihl] != 0 {
                return false;
            }
            let id = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]);
            if id != PROBE_ICMP_ID {
                return false;
            }
            let seq = u16::from_be_bytes([pkt[ihl + 6], pkt[ihl + 7]]);
            self.complete_probe(seq, pkt.len());
            return true;
        }

        // Fragmented ICMP reply (e.g. 1400B PMTU gate reply split at 1280B MTU)
        let src = Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst = Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]);
        let ip_id = u16::from_be_bytes([pkt[4], pkt[5]]);
        let key = ReasmKey {
            src,
            dst,
            proto: 1,
            ip_id,
        };

        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        while let Some(front) = g.orphan_frags.front() {
            if now.duration_since(front.2) > ORPHAN_FRAG_TTL {
                g.orphan_frags.pop_front();
            } else {
                break;
            }
        }

        if frag_off == 0 {
            if pkt.len() < ihl + 8 || pkt[ihl] != 0 {
                return false;
            }
            let id = u16::from_be_bytes([pkt[ihl + 4], pkt[ihl + 5]]);
            if id != PROBE_ICMP_ID {
                return false;
            }

            let mut assembled = g.reassembler.feed(pkt);
            // Pull any out-of-order tail fragments that arrived just before fragment 0
            if assembled.is_none() {
                let mut i = 0;
                while i < g.orphan_frags.len() {
                    if g.orphan_frags[i].0 == key {
                        if let Some((_, orphan_pkt, _)) = g.orphan_frags.remove(i) {
                            if let Some(full) = g.reassembler.feed(&orphan_pkt) {
                                assembled = Some(full);
                                break;
                            }
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            if let Some(full) = assembled {
                Self::finish_reassembled_locked(&mut g, &self.cv, &full);
            }
            return true;
        }

        // Non-first ICMP fragment (`frag_off > 0`)
        if g.reassembler.is_tracking(&key) {
            if let Some(full) = g.reassembler.feed(pkt) {
                Self::finish_reassembled_locked(&mut g, &self.cv, &full);
            }
            return true;
        }

        // Not yet tracked: if a large (>INNER_MTU) probe to `src` is active, snapshot in case
        // fragment 1 arrived before fragment 0 (without delaying normal OS fragmented ICMP!)
        let has_large_probe = g
            .pending
            .values()
            .any(|p| p.dst == src && p.expected_min_len > INNER_MTU && p.reply_ms.is_none());
        if has_large_probe {
            if g.orphan_frags.len() >= ORPHAN_FRAG_MAX {
                g.orphan_frags.pop_front();
            }
            g.orphan_frags.push_back((key, pkt.to_vec(), now));
        }
        false
    }

    fn complete_probe(&self, seq: u16, total_len: usize) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(p) = g.pending.get_mut(&seq) {
            if total_len >= p.expected_min_len && p.reply_ms.is_none() {
                p.reply_ms = Some(p.sent_at.elapsed().as_secs_f32() * 1000.0);
                self.cv.notify_all();
            }
        }
    }

    fn finish_reassembled_locked(g: &mut ProbeTrackerInner, cv: &Condvar, full: &[u8]) {
        if full.len() < 28 || (full[0] >> 4) != 4 || full[9] != 1 {
            return;
        }
        let ihl = ((full[0] & 0x0F) as usize) * 4;
        if ihl < 20 || full.len() < ihl + 8 || full[ihl] != 0 {
            return;
        }
        // Validate reassembled ICMP checksum
        if ip_checksum(&full[ihl..]) != 0 {
            return;
        }
        let id = u16::from_be_bytes([full[ihl + 4], full[ihl + 5]]);
        if id != PROBE_ICMP_ID {
            return;
        }
        let seq = u16::from_be_bytes([full[ihl + 6], full[ihl + 7]]);
        if let Some(p) = g.pending.get_mut(&seq) {
            if full.len() >= p.expected_min_len && p.reply_ms.is_none() {
                p.reply_ms = Some(p.sent_at.elapsed().as_secs_f32() * 1000.0);
                cv.notify_all();
            }
        }
    }
}

// =========================================================================
// ZERO-LATENCY 16 MB INBOUND MICRO-BURST SHOCK ABSORBER
// =========================================================================

struct BurstAbsorberState {
    window_start: Instant,
    window_bytes: usize,
    queue: VecDeque<Vec<u8>>,
    queued_bytes: usize,
    /// True while the pacer thread is delivering a drained batch outside the mutex;
    /// prevents new arrivals from taking the immediate path ahead of in-flight drained packets.
    pacer_in_flight: bool,
}

impl BurstAbsorberState {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            window_bytes: 0,
            queue: VecDeque::with_capacity(256),
            queued_bytes: 0,
            pacer_in_flight: false,
        }
    }

    /// Evaluates whether `pkt_len` fits in the current `1 ms` `32 KB` fast-path budget.
    /// Returns `true` for 0.0 µs immediate delivery, or `false` if it must be queued/paced.
    fn try_consume_immediate(&mut self, pkt_len: usize, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_micros(BURST_WINDOW_US) {
            self.window_start = now;
            self.window_bytes = 0;
        }
        if self.queue.is_empty()
            && !self.pacer_in_flight
            && self.window_bytes.saturating_add(pkt_len) <= BURST_BYTES_PER_MS
        {
            self.window_bytes += pkt_len;
            true
        } else {
            false
        }
    }

    /// Enqueues an excess burst packet into the `16 MB` FIFO ring. Returns `true` if accepted.
    fn enqueue_burst(&mut self, pkt: &[u8]) -> bool {
        if self.queued_bytes.saturating_add(pkt.len()) > SHOCK_ABSORBER_CAP_BYTES {
            return false;
        }
        self.queued_bytes += pkt.len();
        self.queue.push_back(pkt.to_vec());
        true
    }

    /// Drains one `1 ms` (`<= 32 KB`) pacing slice into `out`.
    fn drain_slice(&mut self, now: Instant, out: &mut Vec<Vec<u8>>) -> Duration {
        let elapsed = now.duration_since(self.window_start);
        if elapsed >= Duration::from_micros(BURST_WINDOW_US) {
            self.window_start = now;
            self.window_bytes = 0;
        }

        while let Some(front) = self.queue.front() {
            let next_len = front.len();
            if self.window_bytes > 0
                && self.window_bytes.saturating_add(next_len) > BURST_BYTES_PER_MS
            {
                break;
            }
            if let Some(pkt) = self.queue.pop_front() {
                self.queued_bytes = self.queued_bytes.saturating_sub(pkt.len());
                self.window_bytes += pkt.len();
                out.push(pkt);
            }
        }

        if self.queue.is_empty() {
            Duration::ZERO
        } else {
            Duration::from_micros(BURST_WINDOW_US)
                .saturating_sub(now.duration_since(self.window_start))
        }
    }
}

trait PacketSink: Send + Sync + 'static {
    fn send_packet(&self, pkt: &[u8]) -> bool;
}

impl PacketSink for Arc<WintunSession> {
    #[inline]
    fn send_packet(&self, pkt: &[u8]) -> bool {
        self.send_ip_packet(pkt)
    }
}

/// Bit 63 in `fast_window_packed`: set whenever the burst queue is non-empty OR the pacer thread
/// is actively delivering a drained batch to `sink`. Fusing this flag into the same `AtomicU64`
/// eliminates TOCTOU races and guarantees strict FIFO ordering across fast-path / pacer handovers.
const FAST_WINDOW_SLOW_ACTIVE_BIT: u64 = 1u64 << 63;
const FAST_WINDOW_MS_MASK: u64 = (1u64 << 43) - 1;

struct InboundBurstAbsorber<S: PacketSink = Arc<WintunSession>> {
    sink: S,
    started_at: Instant,
    /// Packed `(slow_active << 63) | ((window_ms & ((1<<43)-1)) << 20) | (window_bytes & 0xFFFFF)`
    /// for single-atomic lock-free 32 KB/ms fast budget with strict FIFO handover.
    fast_window_packed: AtomicU64,
    state: Mutex<BurstAbsorberState>,
    cv: Condvar,
    burst_absorbed_packets: Arc<AtomicU64>,
    peak_burst_queue_bytes: Arc<AtomicU64>,
    wintun_send_drops: Arc<AtomicU64>,
}

impl<S: PacketSink> InboundBurstAbsorber<S> {
    fn new(
        sink: S,
        burst_absorbed_packets: Arc<AtomicU64>,
        peak_burst_queue_bytes: Arc<AtomicU64>,
        wintun_send_drops: Arc<AtomicU64>,
    ) -> Self {
        let now = Instant::now();
        Self {
            sink,
            started_at: now,
            fast_window_packed: AtomicU64::new(0),
            state: Mutex::new(BurstAbsorberState::new(now)),
            cv: Condvar::new(),
            burst_absorbed_packets,
            peak_burst_queue_bytes,
            wintun_send_drops,
        }
    }

    #[inline]
    fn pack_fast_window(ms: u64, bytes: usize, slow_active: bool) -> u64 {
        let flag = if slow_active {
            FAST_WINDOW_SLOW_ACTIVE_BIT
        } else {
            0
        };
        flag | ((ms & FAST_WINDOW_MS_MASK) << 20) | ((bytes as u64) & 0xF_FFFF)
    }

    /// Lock-free single-atomic attempt to claim `pkt_len` bytes within the current 1 ms `32 KB`
    /// fast budget when the shock-absorber queue is empty and no pacer batch is in flight.
    #[inline]
    fn try_claim_fast_budget(&self, pkt_len: usize, now_ms: u64) -> bool {
        if pkt_len > BURST_BYTES_PER_MS {
            return false;
        }
        let masked_ms = now_ms & FAST_WINDOW_MS_MASK;
        let mut cur = self.fast_window_packed.load(Ordering::Acquire);
        loop {
            if (cur & FAST_WINDOW_SLOW_ACTIVE_BIT) != 0 {
                return false;
            }
            let win_ms = (cur >> 20) & FAST_WINDOW_MS_MASK;
            let win_bytes = (cur & 0xF_FFFF) as usize;
            let next_bytes = if win_ms == masked_ms {
                match win_bytes.checked_add(pkt_len) {
                    Some(b) if b <= BURST_BYTES_PER_MS => b,
                    _ => return false,
                }
            } else {
                pkt_len
            };
            let next = Self::pack_fast_window(masked_ms, next_bytes, false);
            match self.fast_window_packed.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return true,
                Err(actual) => cur = actual,
            }
        }
    }

    /// Delivers `ip_pkt` immediately in 0.0 µs via lock-free atomics when within `32 KB / 1 ms`
    /// and the burst queue/pacer is completely idle; otherwise buffers into the 16 MB micro-burst
    /// shock absorber in strict FIFO order.
    fn deliver_or_absorb(&self, ip_pkt: &[u8]) {
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        if self.try_claim_fast_budget(ip_pkt.len(), now_ms) {
            if !self.sink.send_packet(ip_pkt) {
                self.wintun_send_drops.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }

        let now = Instant::now();
        let immediate = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            // Synchronize fast-path bytes spent in the current millisecond so slow-path doesn't double-spend
            let packed = self.fast_window_packed.load(Ordering::Acquire);
            if ((packed >> 20) & FAST_WINDOW_MS_MASK) == (now_ms & FAST_WINDOW_MS_MASK) {
                let fast_bytes = (packed & 0xF_FFFF) as usize;
                if now.duration_since(st.window_start) < Duration::from_micros(BURST_WINDOW_US) {
                    st.window_bytes = st.window_bytes.max(fast_bytes);
                } else {
                    st.window_start = now;
                    st.window_bytes = fast_bytes;
                }
            }
            if st.try_consume_immediate(ip_pkt.len(), now) {
                self.fast_window_packed.store(
                    Self::pack_fast_window(now_ms, st.window_bytes, false),
                    Ordering::Release,
                );
                true
            } else {
                if st.enqueue_burst(ip_pkt) {
                    let q_bytes = st.queued_bytes as u64;
                    self.fast_window_packed
                        .fetch_or(FAST_WINDOW_SLOW_ACTIVE_BIT, Ordering::Release);
                    self.burst_absorbed_packets.fetch_add(1, Ordering::Relaxed);
                    self.peak_burst_queue_bytes
                        .fetch_max(q_bytes, Ordering::Relaxed);
                    self.cv.notify_one();
                } else {
                    self.wintun_send_drops.fetch_add(1, Ordering::Relaxed);
                }
                false
            }
        };

        if immediate && !self.sink.send_packet(ip_pkt) {
            self.wintun_send_drops.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Runs the FIFO pacer loop until `stop_flag` is set. Keeps `FAST_WINDOW_SLOW_ACTIVE_BIT`
    /// and `pacer_in_flight` raised across the entire `sink.send_packet()` flush so newer RX
    /// arrivals can NEVER overtake in-flight drained packets.
    fn run_pacer_loop(&self, stop_flag: &AtomicBool) {
        let mut drain_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
        while !stop_flag.load(Ordering::Acquire) {
            let wait_dur = {
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                while st.queue.is_empty() && !stop_flag.load(Ordering::Acquire) {
                    let (new_st, _) = self
                        .cv
                        .wait_timeout(st, Duration::from_millis(50))
                        .unwrap_or_else(|e| e.into_inner());
                    st = new_st;
                }
                if stop_flag.load(Ordering::Acquire) {
                    break;
                }
                let now = Instant::now();
                let rem = st.drain_slice(now, &mut drain_batch);
                let now_ms = self.started_at.elapsed().as_millis() as u64;
                if !drain_batch.is_empty() {
                    st.pacer_in_flight = true;
                }
                let still_slow = st.pacer_in_flight || !st.queue.is_empty();
                self.fast_window_packed.store(
                    Self::pack_fast_window(now_ms, st.window_bytes, still_slow),
                    Ordering::Release,
                );
                rem
            };

            if !drain_batch.is_empty() {
                for pkt in drain_batch.drain(..) {
                    if !self.sink.send_packet(&pkt) {
                        self.wintun_send_drops.fetch_add(1, Ordering::Relaxed);
                    }
                }
                // Release fast-path ONLY AFTER every drained packet has been delivered AND queue is empty
                let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                st.pacer_in_flight = false;
                let now = Instant::now();
                if now.duration_since(st.window_start) >= Duration::from_micros(BURST_WINDOW_US) {
                    st.window_start = now;
                    st.window_bytes = 0;
                }
                let now_ms = self.started_at.elapsed().as_millis() as u64;
                let still_slow = !st.queue.is_empty();
                self.fast_window_packed.store(
                    Self::pack_fast_window(now_ms, st.window_bytes, still_slow),
                    Ordering::Release,
                );
                if still_slow && !wait_dur.is_zero() && !stop_flag.load(Ordering::Acquire) {
                    let _ = self.cv.wait_timeout(st, wait_dur);
                }
            } else if !wait_dur.is_zero() && !stop_flag.load(Ordering::Acquire) {
                let st = self.state.lock().unwrap_or_else(|e| e.into_inner());
                if !st.queue.is_empty() {
                    let _ = self.cv.wait_timeout(st, wait_dur);
                }
            }
        }
    }

    fn wake_all(&self) {
        let _g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }
}

// =========================================================================
// STRICT FIFO OUTBOUND ORDERING (ZERO INTRA-FLOW / FRAGMENT REORDERING)
// =========================================================================

/// Returns packet indices in strict FIFO arrival order `[0, 1, ..., count - 1]`.
/// Never reorders packets by size so ENet unreliable-sequenced flows and IPv4 fragment chains
/// arrive intact without triggering rollbacks or extrapolations.
#[inline]
fn collect_outbound_fifo_indices(count: usize, out: &mut Vec<usize>) {
    out.clear();
    out.extend(0..count);
}

// =========================================================================
// TUNNEL DATA PLANE CONTROLLER
// =========================================================================

pub struct TunnelDataPlane {
    _wintun: Arc<WintunSession>,
    tun_ip: Ipv4Addr,
    started_at: Instant,
    stop_flag: Arc<AtomicBool>,
    stop_event: isize,
    active_slot: Arc<RwLock<Option<Arc<PeerSlot>>>>,
    standby_slot: Arc<RwLock<Option<Arc<PeerSlot>>>>,
    nat: Arc<Mutex<NatTable>>,
    fast_nat: Arc<FastNatCache>,
    probe_tracker: Arc<ProbeTracker>,
    probe_seq: AtomicU16,
    prefix_last_tx: Arc<AtomicPrefixTracker>,
    burst_absorber: Arc<InboundBurstAbsorber>,
    fec_pacer: Arc<FecStaggerPacer>,
    packets_accelerated: Arc<AtomicU64>,
    blocked_non_eu_packets: Arc<AtomicU64>,
    burst_absorbed_packets: Arc<AtomicU64>,
    tx_game_packets: Arc<AtomicU64>,
    tx_game_bytes: Arc<AtomicU64>,
    rx_game_packets: Arc<AtomicU64>,
    rx_game_bytes: Arc<AtomicU64>,
    last_tx_elapsed_ms: Arc<AtomicU64>,
    last_rx_elapsed_ms: Arc<AtomicU64>,
    prev_tx_us: Arc<AtomicU64>,
    peak_tx_iat_ms: Arc<AtomicU32>,
    prev_move_tx_us: Arc<AtomicU64>,
    peak_move_tx_iat_ms: Arc<AtomicU32>,
    move_tx_packets: Arc<AtomicU64>,
    prev_rx_us: Arc<AtomicU64>,
    prev_rx_iat_us: Arc<AtomicU64>,
    rx_jitter_us_x16: Arc<AtomicU64>,
    peak_rx_iat_ms: Arc<AtomicU32>,
    peak_burst_queue_bytes: Arc<AtomicU64>,
    auto_failovers: Arc<AtomicU64>,
    tx_send_errors: Arc<AtomicU64>,
    tx_send_last_os_err: Arc<AtomicI32>,
    wintun_send_drops: Arc<AtomicU64>,
    fec_recovered_rx: Arc<AtomicU64>,
    fec_reordered_rx: Arc<AtomicU64>,
    fec_unrecovered_gaps: Arc<AtomicU64>,
    fec_dups_suppressed_rx: Arc<AtomicU64>,
    storm_mode: Arc<AtomicBool>,
    max_tx_pkt_bytes: Arc<AtomicU16>,
    max_rx_pkt_bytes: Arc<AtomicU16>,
    primary_server_ip: Arc<AtomicU32>,
    /// Sentinel `u64::MAX` means no handshake yet.
    wg_handshake_age_s: Arc<AtomicU64>,
    /// Estimated WG loss percentage scaled by 100 (`0..=10000`).
    wg_estimated_loss_pct_x100: Arc<AtomicU32>,
    /// Sentinel `u32::MAX` means unknown RTT.
    wg_estimated_rtt_ms: Arc<AtomicU32>,
    tx_thread: Option<JoinHandle<()>>,
    timer_thread: Option<JoinHandle<()>>,
    pacer_thread: Option<JoinHandle<()>>,
    rx_threads: Mutex<Vec<JoinHandle<()>>>,
    stopped: bool,
}

impl TunnelDataPlane {
    pub fn start(
        wintun: Arc<WintunSession>,
        tun_ip: Ipv4Addr,
        active_seed: Option<SelectedPopSlot>,
        standby_seed: Option<SelectedPopSlot>,
        sinkhole_prefixes: Arc<RwLock<HashSet<[u8; 3]>>>,
    ) -> Result<Self, String> {
        let stop_event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if stop_event == 0 {
            return Err("Win32 stop event oluşturulamadı".into());
        }

        let started_at = Instant::now();
        let stop_flag = Arc::new(AtomicBool::new(false));
        let active_slot: Arc<RwLock<Option<Arc<PeerSlot>>>> = Arc::new(RwLock::new(None));
        let standby_slot: Arc<RwLock<Option<Arc<PeerSlot>>>> = Arc::new(RwLock::new(None));
        let nat = Arc::new(Mutex::new(NatTable::new()));
        let fast_nat = Arc::new(FastNatCache::new());
        let probe_tracker = Arc::new(ProbeTracker::new());
        let prefix_last_tx = Arc::new(AtomicPrefixTracker::new());
        let packets_accelerated = Arc::new(AtomicU64::new(0));
        let blocked_non_eu_packets = Arc::new(AtomicU64::new(0));
        let burst_absorbed_packets = Arc::new(AtomicU64::new(0));
        let tx_game_packets = Arc::new(AtomicU64::new(0));
        let tx_game_bytes = Arc::new(AtomicU64::new(0));
        let rx_game_packets = Arc::new(AtomicU64::new(0));
        let rx_game_bytes = Arc::new(AtomicU64::new(0));
        let last_tx_elapsed_ms = Arc::new(AtomicU64::new(0));
        let last_rx_elapsed_ms = Arc::new(AtomicU64::new(0));
        let prev_tx_us = Arc::new(AtomicU64::new(0));
        let peak_tx_iat_ms = Arc::new(AtomicU32::new(0));
        let prev_move_tx_us = Arc::new(AtomicU64::new(0));
        let peak_move_tx_iat_ms = Arc::new(AtomicU32::new(0));
        let move_tx_packets = Arc::new(AtomicU64::new(0));
        let prev_rx_us = Arc::new(AtomicU64::new(0));
        let prev_rx_iat_us = Arc::new(AtomicU64::new(0));
        let rx_jitter_us_x16 = Arc::new(AtomicU64::new(0));
        let peak_rx_iat_ms = Arc::new(AtomicU32::new(0));
        let peak_burst_queue_bytes = Arc::new(AtomicU64::new(0));
        let auto_failovers = Arc::new(AtomicU64::new(0));
        let tx_send_errors = Arc::new(AtomicU64::new(0));
        let tx_send_last_os_err = Arc::new(AtomicI32::new(0));
        let wintun_send_drops = Arc::new(AtomicU64::new(0));
        let fec_recovered_rx = Arc::new(AtomicU64::new(0));
        let fec_reordered_rx = Arc::new(AtomicU64::new(0));
        let fec_unrecovered_gaps = Arc::new(AtomicU64::new(0));
        let fec_dups_suppressed_rx = Arc::new(AtomicU64::new(0));
        let storm_mode = Arc::new(AtomicBool::new(false));
        let max_tx_pkt_bytes = Arc::new(AtomicU16::new(0));
        let max_rx_pkt_bytes = Arc::new(AtomicU16::new(0));
        let primary_server_ip = Arc::new(AtomicU32::new(0));
        let wg_handshake_age_s = Arc::new(AtomicU64::new(u64::MAX));
        let wg_estimated_loss_pct_x100 = Arc::new(AtomicU32::new(0));
        let wg_estimated_rtt_ms = Arc::new(AtomicU32::new(u32::MAX));
        let burst_absorber = Arc::new(InboundBurstAbsorber::new(
            Arc::clone(&wintun),
            Arc::clone(&burst_absorbed_packets),
            Arc::clone(&peak_burst_queue_bytes),
            Arc::clone(&wintun_send_drops),
        ));
        let fec_pacer = FecStaggerPacer::start(Arc::clone(&stop_flag));

        // 1) High-priority micro-burst shock-absorber pacer thread
        let pacer_absorber = Arc::clone(&burst_absorber);
        let pacer_stop = Arc::clone(&stop_flag);
        let pacer_thread = thread::Builder::new()
            .name("smartlag-pacer".into())
            .spawn(move || {
                let _mmcss = elevate_realtime_thread();
                pacer_absorber.run_pacer_loop(&pacer_stop);
            })
            .map_err(|e| {
                unsafe {
                    CloseHandle(stop_event);
                }
                format!("Pacer thread başlatılamadı: {e}")
            })?;

        // 2) TX thread: Wintun -> Strict FIFO -> Sinkhole -> Dynamic PMTU -> MSS -> Lock-Free FastNAT -> WG + FEC
        let tx_wintun = Arc::clone(&wintun);
        let tx_active = Arc::clone(&active_slot);
        let tx_nat = Arc::clone(&nat);
        let tx_fast_nat = Arc::clone(&fast_nat);
        let tx_sinkhole = Arc::clone(&sinkhole_prefixes);
        let tx_last_map = Arc::clone(&prefix_last_tx);
        let tx_stop = Arc::clone(&stop_flag);
        let tx_accel = Arc::clone(&packets_accelerated);
        let tx_blocked = Arc::clone(&blocked_non_eu_packets);
        let tx_gp = Arc::clone(&tx_game_packets);
        let tx_gb = Arc::clone(&tx_game_bytes);
        let tx_last_el = Arc::clone(&last_tx_elapsed_ms);
        let tx_prev_us = Arc::clone(&prev_tx_us);
        let tx_peak_iat = Arc::clone(&peak_tx_iat_ms);
        let tx_prev_move_us = Arc::clone(&prev_move_tx_us);
        let tx_peak_move_iat = Arc::clone(&peak_move_tx_iat_ms);
        let tx_move_pkts = Arc::clone(&move_tx_packets);
        let tx_primary_ip = Arc::clone(&primary_server_ip);
        let tx_max_bytes = Arc::clone(&max_tx_pkt_bytes);
        let tx_send_errs = Arc::clone(&tx_send_errors);
        let tx_send_os_err = Arc::clone(&tx_send_last_os_err);
        let tx_wintun_drops = Arc::clone(&wintun_send_drops);
        let tx_fec_pacer = Arc::clone(&fec_pacer);
        let tx_storm_mode = Arc::clone(&storm_mode);
        let tx_thread = match thread::Builder::new().name("smartlag-tx".into()).spawn(move || {
            let _mmcss = elevate_realtime_thread();
            let read_ev = tx_wintun.read_wait_event();
            let oct = tun_ip.octets();
            let router_ip = Ipv4Addr::new(oct[0], oct[1], oct[2], if oct[3] == 1 { 2 } else { 1 });

            let mut batch: Vec<Vec<u8>> = (0..TX_BATCH_CAP)
                .map(|_| Vec::with_capacity(2048))
                .collect();
            let mut fifo_indices = Vec::with_capacity(TX_BATCH_CAP);
            let mut enc_buf = vec![0u8; 4096];
            let mut last_recorded_prefix: ([u8; 3], u64) = ([0, 0, 0], 0);
            let mut move_streak: u32 = 0;
            let mut pending_move_gap_ms: u32 = 0;

            while !tx_stop.load(Ordering::Acquire) {
                let mut count = 0usize;
                while count < TX_BATCH_CAP && tx_wintun.try_recv_into(&mut batch[count]) {
                    count += 1;
                }
                if count == 0 {
                    let handles = [read_ev, stop_event];
                    let rc = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 100) };
                    if rc == 1 {
                        break;
                    }
                    continue;
                }

                // Strict FIFO ordering: never reorder packets within a flow or IPv4 fragment chain
                collect_outbound_fifo_indices(count, &mut fifo_indices);
                let now_ms = started_at.elapsed().as_millis() as u64;
                let active_guard = tx_active.read().ok().and_then(|g| g.clone());

                for &idx in &fifo_indices {
                    let pkt = &mut batch[idx];
                    if pkt.len() < 20 || (pkt[0] >> 4) != 4 {
                        continue;
                    }
                    let ihl = ((pkt[0] & 0x0F) as usize) * 4;
                    if ihl < 20 || pkt.len() < ihl {
                        continue;
                    }
                    let ip_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
                    if ip_len < ihl || ip_len > pkt.len() {
                        continue;
                    }
                    pkt.truncate(ip_len);

                    // Filter multicast (224.0.0.0/4) and broadcast (255.255.255.255)
                    if pkt[16] >= 224 || pkt[16..20] == [255, 255, 255, 255] {
                        continue;
                    }

                    let proto = pkt[9];
                    let dst_prefix = [pkt[16], pkt[17], pkt[18]];

                    // EU-Only Sinkhole Drop (UDP + ICMP; active even if active_slot is None)
                    if (proto == 17 || proto == 1)
                        && tx_sinkhole
                            .read()
                            .map(|s| s.contains(&dst_prefix))
                            .unwrap_or(false)
                    {
                        tx_blocked.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }

                    // Lock-free per-/24 last TX timestamp (for Flow Pinning, 0 mutex locks!)
                    if last_recorded_prefix.0 != dst_prefix
                        || now_ms.saturating_sub(last_recorded_prefix.1) >= 100
                    {
                        last_recorded_prefix = (dst_prefix, now_ms);
                        tx_last_map.record(dst_prefix, now_ms);
                    }

                    let Some(ref slot) = active_guard else {
                        continue;
                    };

                    // Record TX packet size & battle-filtered inter-arrival peak (Layer 10):
                    // 1) Skip tiny <=44B IP packets (ENet 12-14B ACKs) so stray ACKs never mask TX gaps.
                    // 2) Track >=90B active movement frames (ROB RUN 112B inputs, interleaved 25ms from
                    //    33B heartbeats) separately with stride confirmation so real >=62ms movement
                    //    rollbacks are caught without false positives from WASD release/pause!
                    tx_max_bytes.fetch_max(pkt.len().min(u16::MAX as usize) as u16, Ordering::Relaxed);
                    let pkt_dst_u32 = u32::from_be_bytes([pkt[16], pkt[17], pkt[18], pkt[19]]);
                    let filter_ip = tx_primary_ip.load(Ordering::Relaxed);
                    if (filter_ip == 0 || pkt_dst_u32 == filter_ip) && pkt.len() > 44 {
                        let tx_now_us = started_at.elapsed().as_micros() as u64;
                        let prev_u = tx_prev_us.swap(tx_now_us, Ordering::Relaxed);
                        if prev_u > 0 && tx_now_us > prev_u {
                            let iat_us = tx_now_us - prev_u;
                            if iat_us < 5_000_000 {
                                tx_peak_iat.fetch_max(
                                    (iat_us / 1_000).min(u32::MAX as u64) as u32,
                                    Ordering::Relaxed,
                                );
                            }
                        }
                        if pkt.len() >= 90 {
                            tx_move_pkts.fetch_add(1, Ordering::Relaxed);
                            let prev_m = tx_prev_move_us.swap(tx_now_us, Ordering::Relaxed);
                            if prev_m > 0 && tx_now_us > prev_m {
                                let m_iat_us = tx_now_us - prev_m;
                                if m_iat_us < 5_000_000 {
                                    let m_iat_ms =
                                        (m_iat_us / 1_000).min(u32::MAX as u64) as u32;
                                    if m_iat_ms <= 61 {
                                        if pending_move_gap_ms > 0 {
                                            tx_peak_move_iat
                                                .fetch_max(pending_move_gap_ms, Ordering::Relaxed);
                                            pending_move_gap_ms = 0;
                                        }
                                        move_streak = move_streak.saturating_add(1);
                                    } else if move_streak >= 4 && (62..=140).contains(&m_iat_ms) {
                                        pending_move_gap_ms = m_iat_ms;
                                    } else {
                                        pending_move_gap_ms = 0;
                                        move_streak = 1;
                                    }
                                } else {
                                    pending_move_gap_ms = 0;
                                    move_streak = 1;
                                }
                            } else {
                                pending_move_gap_ms = 0;
                                move_streak = 1;
                            }
                        }
                    }

                    let slot_mtu = (slot.inner_mtu as usize).clamp(INNER_MTU, 1420);
                    let slot_mss = slot_mtu.saturating_sub(40) as u16;

                    // Dynamic PMTU Guard (`1400B` on TR-VPS Özel -> zero ENet fragmentation;
                    // `1280B` on Cloudflare WARP)
                    if pkt.len() > slot_mtu {
                        let df = (pkt[6] & 0x40) != 0;
                        if df {
                            if let Some(icmp) =
                                synthesize_icmp_frag_needed(pkt, router_ip, slot_mtu as u16)
                            {
                                if !tx_wintun.send_ip_packet(&icmp) {
                                    tx_wintun_drops.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                            continue;
                        }
                        let frags = fragment_ipv4_packet(pkt, slot_mtu);
                        for mut frag in frags {
                            clamp_tcp_mss(&mut frag, slot_mss);
                            {
                                let mut nat_g = tx_nat.lock().unwrap_or_else(|e| e.into_inner());
                                nat_g.rewrite_outbound(&mut frag, slot.tun_ip);
                            }
                            if send_encapsulated_slot(
                                slot,
                                &frag,
                                &mut enc_buf,
                                now_ms,
                                &tx_accel,
                                &tx_send_errs,
                                &tx_send_os_err,
                                &tx_fec_pacer,
                                tx_storm_mode.load(Ordering::Relaxed),
                            ) {
                                tx_gp.fetch_add(1, Ordering::Relaxed);
                                tx_gb.fetch_add(frag.len() as u64, Ordering::Relaxed);
                                tx_last_el.store(now_ms, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }

                    clamp_tcp_mss(pkt, slot_mss);
                    if !tx_fast_nat.try_rewrite_outbound(pkt, slot.tun_ip, now_ms) {
                        let meta = FastNatCache::inspect_unfragmented_outbound(pkt);
                        {
                            let mut nat_g = tx_nat.lock().unwrap_or_else(|e| e.into_inner());
                            nat_g.rewrite_outbound(pkt, slot.tun_ip);
                        }
                        if let Some((orig_src, dst, pr, port)) = meta {
                            if orig_src != slot.tun_ip {
                                tx_fast_nat.record_outbound_flow(orig_src, dst, pr, port, now_ms);
                            }
                        }
                    }
                    if send_encapsulated_slot(
                        slot,
                        pkt,
                        &mut enc_buf,
                        now_ms,
                        &tx_accel,
                        &tx_send_errs,
                        &tx_send_os_err,
                        &tx_fec_pacer,
                        tx_storm_mode.load(Ordering::Relaxed),
                    ) {
                        tx_gp.fetch_add(1, Ordering::Relaxed);
                        tx_gb.fetch_add(pkt.len() as u64, Ordering::Relaxed);
                        tx_last_el.store(now_ms, Ordering::Relaxed);
                    }
                }
            }
        }) {
            Ok(jh) => jh,
            Err(e) => {
                stop_flag.store(true, Ordering::SeqCst);
                unsafe {
                    SetEvent(stop_event);
                }
                fec_pacer.wake_and_join();
                burst_absorber.wake_all();
                let _ = pacer_thread.join();
                unsafe {
                    CloseHandle(stop_event);
                }
                return Err(format!("TX thread başlatılamadı: {e}"));
            }
        };

        // 3) Timer thread (250 ms, elevated priority): keeps BOTH active and standby PeerSlots warm,
        //    always drops `slot.tunn.lock()` BEFORE `send_to()`, recovers `ConnectionExpired`,
        //    sends 90s keepalive data probes on `standby` for healthy 120s rekeys, and snapshots
        //    `boringtun::Tunn::stats()` lock-free every 1s.
        let timer_active = Arc::clone(&active_slot);
        let timer_standby = Arc::clone(&standby_slot);
        let timer_stop = Arc::clone(&stop_flag);
        let timer_wg_age = Arc::clone(&wg_handshake_age_s);
        let timer_wg_loss = Arc::clone(&wg_estimated_loss_pct_x100);
        let timer_wg_rtt = Arc::clone(&wg_estimated_rtt_ms);
        let timer_send_errs = Arc::clone(&tx_send_errors);
        let timer_send_os_err = Arc::clone(&tx_send_last_os_err);
        let timer_fec_pacer = Arc::clone(&fec_pacer);
        let timer_storm_mode = Arc::clone(&storm_mode);
        let timer_thread = match thread::Builder::new()
            .name("smartlag-timer".into())
            .spawn(move || {
                // Layer 3: MMCSS Critical (KernelPrio 26) prevents priority inversion on slot.tunn.lock()!
                let _mmcss = elevate_realtime_thread();
                let mut timer_buf = vec![0u8; 2048];
                let mut timer_ticks: u64 = 0;
                let mut last_standby_keepalive_ms: u64 = 0;
                let mut standby_keepalive_seq: u16 = 50_000;

                while !timer_stop.load(Ordering::Acquire) {
                    let rc = unsafe { WaitForSingleObject(stop_event, 250) };
                    if rc == 0 || timer_stop.load(Ordering::Acquire) {
                        break;
                    }
                    timer_ticks = timer_ticks.wrapping_add(1);
                    let now_ms = started_at.elapsed().as_millis() as u64;
                    let sample_stats = timer_ticks.is_multiple_of(4);

                    if let Some(slot) = timer_active.read().ok().and_then(|g| g.clone()) {
                        let send_range = {
                            let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                            let range = handle_tunn_timer_step(
                                &mut tg,
                                &mut timer_buf,
                                slot.reserved,
                            );
                            if sample_stats {
                                let (hs_age, _tx_b, _rx_b, loss_frac, rtt_opt) = tg.stats();
                                timer_wg_age.store(
                                    hs_age.map(|d| d.as_secs()).unwrap_or(u64::MAX),
                                    Ordering::Relaxed,
                                );
                                let loss_x100 =
                                    ((loss_frac.clamp(0.0, 1.0) * 10_000.0).round()) as u32;
                                timer_wg_loss.store(loss_x100, Ordering::Relaxed);
                                timer_wg_rtt.store(
                                    rtt_opt.unwrap_or(u32::MAX),
                                    Ordering::Relaxed,
                                );
                            }
                            range
                        };
                        if let Some((start, end)) = send_range {
                            let _ = send_wg_to_slot(
                                &slot,
                                &timer_buf[start..end],
                                true,
                                timer_storm_mode.load(Ordering::Relaxed),
                                &timer_fec_pacer,
                                Some(&timer_send_errs),
                                Some(&timer_send_os_err),
                            );
                        }
                    }

                    if let Some(slot) = timer_standby.read().ok().and_then(|g| g.clone()) {
                        if !slot.retired.load(Ordering::Acquire) {
                            let send_range = {
                                let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                                handle_tunn_timer_step(&mut tg, &mut timer_buf, slot.reserved)
                            };
                            if let Some((start, end)) = send_range {
                                let _ = send_wg_to_slot(
                                    &slot,
                                    &timer_buf[start..end],
                                    false,
                                    false,
                                    &timer_fec_pacer,
                                    None,
                                    None,
                                );
                            }

                            // Send a 1-packet in-tunnel ICMP keepalive every ~90s on warm standby
                            // so boringtun performs healthy 120s rekeys and NAT mappings never expire.
                            if now_ms.saturating_sub(last_standby_keepalive_ms)
                                >= STANDBY_KEEPALIVE_INTERVAL_MS
                            {
                                last_standby_keepalive_ms = now_ms;
                                standby_keepalive_seq = standby_keepalive_seq.wrapping_add(1);
                                let icmp = build_ipv4_icmp_echo_sized(
                                    slot.tun_ip,
                                    Ipv4Addr::new(1, 1, 1, 1),
                                    PROBE_ICMP_ID,
                                    standby_keepalive_seq,
                                    36,
                                );
                                let ka_range = {
                                    let base = timer_buf.as_ptr() as usize;
                                    let cap = timer_buf.len();
                                    let mut tg =
                                        slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                                    match tg.encapsulate(&icmp, &mut timer_buf) {
                                        TunnResult::WriteToNetwork(b) => {
                                            patch_wg_reserved(b, slot.reserved);
                                            Some(slice_range_from_base(base, cap, b))
                                        }
                                        TunnResult::Err(WireGuardError::ConnectionExpired) => {
                                            match tg.format_handshake_initiation(
                                                &mut timer_buf,
                                                true,
                                            ) {
                                                TunnResult::WriteToNetwork(b) => {
                                                    patch_wg_reserved(b, slot.reserved);
                                                    Some(slice_range_from_base(base, cap, b))
                                                }
                                                _ => None,
                                            }
                                        }
                                        _ => None,
                                    }
                                };
                                if let Some((start, end)) = ka_range {
                                    let _ = send_wg_to_slot(
                                        &slot,
                                        &timer_buf[start..end],
                                        false,
                                        false,
                                        &timer_fec_pacer,
                                        None,
                                        None,
                                    );
                                }
                            }
                        }
                    }
                }
            }) {
            Ok(jh) => jh,
            Err(e) => {
                stop_flag.store(true, Ordering::SeqCst);
                unsafe {
                    SetEvent(stop_event);
                }
                fec_pacer.wake_and_join();
                burst_absorber.wake_all();
                let _ = tx_thread.join();
                let _ = pacer_thread.join();
                unsafe {
                    CloseHandle(stop_event);
                }
                return Err(format!("Timer thread başlatılamadı: {e}"));
            }
        };

        let dp = Self {
            _wintun: wintun,
            tun_ip,
            started_at,
            stop_flag,
            stop_event,
            active_slot,
            standby_slot,
            nat,
            fast_nat,
            probe_tracker,
            probe_seq: AtomicU16::new(100),
            prefix_last_tx,
            burst_absorber,
            fec_pacer,
            packets_accelerated,
            blocked_non_eu_packets,
            burst_absorbed_packets,
            tx_game_packets,
            tx_game_bytes,
            rx_game_packets,
            rx_game_bytes,
            last_tx_elapsed_ms,
            last_rx_elapsed_ms,
            prev_tx_us,
            peak_tx_iat_ms,
            prev_move_tx_us,
            peak_move_tx_iat_ms,
            move_tx_packets,
            prev_rx_us,
            prev_rx_iat_us,
            rx_jitter_us_x16,
            peak_rx_iat_ms,
            peak_burst_queue_bytes,
            auto_failovers,
            tx_send_errors,
            tx_send_last_os_err,
            wintun_send_drops,
            fec_recovered_rx,
            fec_reordered_rx,
            fec_unrecovered_gaps,
            fec_dups_suppressed_rx,
            storm_mode,
            max_tx_pkt_bytes,
            max_rx_pkt_bytes,
            primary_server_ip,
            wg_handshake_age_s,
            wg_estimated_loss_pct_x100,
            wg_estimated_rtt_ms,
            tx_thread: Some(tx_thread),
            timer_thread: Some(timer_thread),
            pacer_thread: Some(pacer_thread),
            rx_threads: Mutex::new(Vec::new()),
            stopped: false,
        };

        if let Some(seed) = active_seed {
            let slot = dp.spawn_peer_slot(seed);
            if let Ok(mut g) = dp.active_slot.write() {
                *g = Some(slot);
            }
        }
        if let Some(seed) = standby_seed {
            let slot = dp.spawn_peer_slot(seed);
            if let Ok(mut g) = dp.standby_slot.write() {
                *g = Some(slot);
            }
        }

        Ok(dp)
    }

    #[inline]
    fn elapsed_ms(&self) -> u64 {
        self.started_at.elapsed().as_millis() as u64
    }

    fn spawn_peer_slot(&self, seed: SelectedPopSlot) -> Arc<PeerSlot> {
        let _ = seed.sock.set_read_timeout(Some(Duration::from_millis(25)));
        let now_ms = self.elapsed_ms();
        let mut fec_reseq = FecResequencer::from_dedup(seed.fec_dedup);
        let slot = Arc::new(PeerSlot {
            endpoint: seed.endpoint,
            tun_ip: seed.tun_ip,
            provider: seed.provider,
            ingress_rtt_ms: seed.ingress_rtt_ms,
            tunn: Mutex::new(seed.tunn),
            sock: Arc::new(seed.sock),
            reserved: seed.reserved,
            fec_enabled: seed.fec_enabled,
            fec_tx_seq: AtomicU32::new(seed.fec_initial_tx_seq.max(1)),
            inner_mtu: seed.inner_mtu.clamp(WARP_INNER_MTU, 1420),
            last_rx_ms: AtomicU64::new(now_ms),
            last_tx_ms: AtomicU64::new(0),
            retired: AtomicBool::new(false),
            retired_at_ms: AtomicU64::new(0),
        });

        let rx_slot = Arc::clone(&slot);
        let rx_stop = Arc::clone(&self.stop_flag);
        let rx_nat = Arc::clone(&self.nat);
        let rx_fast_nat = Arc::clone(&self.fast_nat);
        let rx_probe = Arc::clone(&self.probe_tracker);
        let rx_absorber = Arc::clone(&self.burst_absorber);
        let rx_fec_pacer = Arc::clone(&self.fec_pacer);
        let rx_accel = Arc::clone(&self.packets_accelerated);
        let rx_gp = Arc::clone(&self.rx_game_packets);
        let rx_gb = Arc::clone(&self.rx_game_bytes);
        let rx_last_el = Arc::clone(&self.last_rx_elapsed_ms);
        let rx_prev_us = Arc::clone(&self.prev_rx_us);
        let rx_prev_iat = Arc::clone(&self.prev_rx_iat_us);
        let rx_jit16 = Arc::clone(&self.rx_jitter_us_x16);
        let rx_peak_iat = Arc::clone(&self.peak_rx_iat_ms);
        let rx_max_bytes = Arc::clone(&self.max_rx_pkt_bytes);
        let rx_fec_recov = Arc::clone(&self.fec_recovered_rx);
        let rx_fec_reord = Arc::clone(&self.fec_reordered_rx);
        let rx_fec_unrec = Arc::clone(&self.fec_unrecovered_gaps);
        let rx_fec_dups = Arc::clone(&self.fec_dups_suppressed_rx);
        let rx_primary_ip = Arc::clone(&self.primary_server_ip);
        let rx_send_errs = Arc::clone(&self.tx_send_errors);
        let rx_send_os_err = Arc::clone(&self.tx_send_last_os_err);
        let rx_storm_mode = Arc::clone(&self.storm_mode);
        let started_at = self.started_at;

        if let Ok(jh) = thread::Builder::new()
            .name("smartlag-rx".into())
            .spawn(move || {
                let _mmcss = elevate_realtime_thread();
                let mut net_buf = vec![0u8; 4096];
                let mut dec_buf = vec![0u8; 4096];
                let mut rx_pkt = Vec::with_capacity(2048);
                let mut short_timeout_armed = false;
                let mut prev_unrec_local: u64 = 0;
                let rx_slot_mss = rx_slot.inner_mtu.saturating_sub(40);

                // Inline helper processing a single in-order WireGuard payload through boringtun + FastNAT
                #[allow(clippy::too_many_arguments)]
                let process_wg_datagram = |wg_bytes: &mut [u8],
                                           dec_buf: &mut [u8],
                                           rx_pkt: &mut Vec<u8>,
                                           rx_now_ms: u64| {
                    if wg_bytes.len() < 4 {
                        return;
                    }
                    clear_wg_reserved(wg_bytes);
                    let mut first_input: Option<&[u8]> = Some(wg_bytes);

                    loop {
                        let is_first = first_input.is_some();
                        let mut delivered_v4 = false;
                        let mut continue_drain = false;
                        let mut reply_range: Option<(usize, usize)> = None;
                        {
                            let base = dec_buf.as_ptr() as usize;
                            let cap = dec_buf.len();
                            let mut tg = rx_slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                            let inp_slice = first_input.take().unwrap_or(&[]);
                            match tg.decapsulate(None, inp_slice, dec_buf) {
                                TunnResult::WriteToNetwork(b) => {
                                    if !rx_slot.retired.load(Ordering::Acquire) {
                                        patch_wg_reserved(b, rx_slot.reserved);
                                        reply_range = Some(slice_range_from_base(base, cap, b));
                                    }
                                    rx_slot.last_rx_ms.store(rx_now_ms, Ordering::Relaxed);
                                    continue_drain = true;
                                }
                                TunnResult::WriteToTunnelV4(ip_pkt, _) => {
                                    rx_pkt.clear();
                                    rx_pkt.extend_from_slice(ip_pkt);
                                    rx_slot.last_rx_ms.store(rx_now_ms, Ordering::Relaxed);
                                    delivered_v4 = true;
                                }
                                TunnResult::Done => {
                                    if is_first {
                                        rx_slot.last_rx_ms.store(rx_now_ms, Ordering::Relaxed);
                                    }
                                }
                                TunnResult::WriteToTunnelV6(_, _) | TunnResult::Err(_) => {}
                            }
                        }

                        if let Some((start, end)) = reply_range {
                            let _ = send_wg_to_slot(
                                &rx_slot,
                                &dec_buf[start..end],
                                true,
                                rx_storm_mode.load(Ordering::Relaxed),
                                &rx_fec_pacer,
                                Some(&rx_send_errs),
                                Some(&rx_send_os_err),
                            );
                        }

                        if continue_drain {
                            continue;
                        }

                        if delivered_v4 {
                            if let Some((need_rst, local_ip, remote_ip, sport, dport, seq_for_rst)) =
                                rx_probe.try_consume_inbound_tcp(rx_pkt)
                            {
                                if need_rst && !rx_slot.retired.load(Ordering::Acquire) {
                                    let rst_pkt = build_ipv4_tcp_probe_packet(
                                        local_ip,
                                        remote_ip,
                                        sport,
                                        dport,
                                        seq_for_rst,
                                        0,
                                        0x04, // RST
                                    );
                                    let base = dec_buf.as_ptr() as usize;
                                    let cap = dec_buf.len();
                                    let rst_range = {
                                        let mut tg =
                                            rx_slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                                        match tg.encapsulate(&rst_pkt, dec_buf) {
                                            TunnResult::WriteToNetwork(b) => {
                                                patch_wg_reserved(b, rx_slot.reserved);
                                                Some(slice_range_from_base(base, cap, b))
                                            }
                                            _ => None,
                                        }
                                    };
                                    if let Some((s, e)) = rst_range {
                                        let _ = send_wg_to_slot(
                                            &rx_slot,
                                            &dec_buf[s..e],
                                            false,
                                            false,
                                            &rx_fec_pacer,
                                            Some(&rx_send_errs),
                                            Some(&rx_send_os_err),
                                        );
                                    }
                                }
                                break;
                            }
                        }
                        if delivered_v4 && !rx_probe.try_consume_inbound_icmp(rx_pkt) {
                            let pkt_src_u32 = if rx_pkt.len() >= 20 {
                                u32::from_be_bytes([rx_pkt[12], rx_pkt[13], rx_pkt[14], rx_pkt[15]])
                            } else {
                                0
                            };
                            if !rx_fast_nat.try_rewrite_inbound(rx_pkt) {
                                let mut nat_g = rx_nat.lock().unwrap_or_else(|e| e.into_inner());
                                nat_g.rewrite_inbound(rx_pkt);
                            }
                            clamp_tcp_mss(rx_pkt, rx_slot_mss);
                            rx_max_bytes.fetch_max(
                                rx_pkt.len().min(u16::MAX as usize) as u16,
                                Ordering::Relaxed,
                            );
                            rx_accel.fetch_add(1, Ordering::Relaxed);
                            rx_gp.fetch_add(1, Ordering::Relaxed);
                            rx_gb.fetch_add(rx_pkt.len() as u64, Ordering::Relaxed);
                            rx_last_el.store(rx_now_ms, Ordering::Relaxed);

                            // Skip tiny <=60B IP packets (ENet 12-14B ACKs) from snapshot RX IAT/jitter
                            // so interleaved ACKs never manufacture fake 14-21ms jitter (true jitter 0-3ms).
                            let filter_ip = rx_primary_ip.load(Ordering::Relaxed);
                            if (filter_ip == 0 || pkt_src_u32 == filter_ip) && rx_pkt.len() > 60 {
                                let rx_now_us = started_at.elapsed().as_micros() as u64;
                                let prev_u = rx_prev_us.swap(rx_now_us, Ordering::Relaxed);
                                if prev_u > 0 && rx_now_us > prev_u {
                                    let iat_us = rx_now_us - prev_u;
                                    if iat_us < 5_000_000 {
                                        let iat_ms = (iat_us / 1_000).min(u32::MAX as u64) as u32;
                                        rx_peak_iat.fetch_max(iat_ms, Ordering::Relaxed);
                                        let pi = rx_prev_iat.swap(iat_us, Ordering::Relaxed);
                                        if pi > 0 {
                                            let diff = iat_us.abs_diff(pi);
                                            let cur = rx_jit16.load(Ordering::Relaxed);
                                            let next =
                                                cur.saturating_sub(cur / 16).saturating_add(diff);
                                            rx_jit16.store(next, Ordering::Relaxed);
                                        }
                                    } else {
                                        rx_prev_iat.store(0, Ordering::Relaxed);
                                    }
                                }
                            }
                            rx_absorber.deliver_or_absorb(rx_pkt);
                        }
                        break;
                    }
                };

                while !rx_stop.load(Ordering::Acquire) {
                    let now_ms = started_at.elapsed().as_millis() as u64;
                    if rx_slot.retired.load(Ordering::Acquire) {
                        let ret_at = rx_slot.retired_at_ms.load(Ordering::Acquire);
                        if now_ms.saturating_sub(ret_at) >= RETIRED_SLOT_DRAIN_MS {
                            break;
                        }
                    }

                    match rx_slot.sock.recv_from(&mut net_buf) {
                        Ok((n, _src)) => {
                            if n < 4 {
                                continue;
                            }
                            let rx_now = Instant::now();
                            let rx_now_ms = started_at.elapsed().as_millis() as u64;

                            if rx_slot.fec_enabled {
                                let Some((fseq, is_dup, wg_payload)) =
                                    unwrap_fec_frame(&net_buf[..n])
                                else {
                                    continue;
                                };
                                match fec_reseq.feed(fseq, is_dup, wg_payload, rx_now) {
                                    FecFastAction::DropDuplicate => {
                                        rx_fec_dups.fetch_add(1, Ordering::Relaxed);
                                    }
                                    FecFastAction::DeliverImmediate { recovered } => {
                                        if recovered {
                                            rx_fec_recov.fetch_add(1, Ordering::Relaxed);
                                        }
                                        process_wg_datagram(
                                            &mut net_buf[FEC_HDR_LEN..n],
                                            &mut dec_buf,
                                            &mut rx_pkt,
                                            rx_now_ms,
                                        );
                                    }
                                    FecFastAction::CheckReadyQueue => {
                                        while let Some(mut ready_frame) = fec_reseq.pop_ready() {
                                            if ready_frame.recovered {
                                                rx_fec_recov.fetch_add(1, Ordering::Relaxed);
                                            }
                                            if ready_frame.reordered {
                                                rx_fec_reord.fetch_add(1, Ordering::Relaxed);
                                            }
                                            process_wg_datagram(
                                                &mut ready_frame.data,
                                                &mut dec_buf,
                                                &mut rx_pkt,
                                                rx_now_ms,
                                            );
                                        }
                                    }
                                }

                                let cur_unrec = fec_reseq.unrecovered_gaps();
                                if cur_unrec > prev_unrec_local {
                                    rx_fec_unrec.fetch_add(
                                        cur_unrec - prev_unrec_local,
                                        Ordering::Relaxed,
                                    );
                                    prev_unrec_local = cur_unrec;
                                }

                                let has_pend = fec_reseq.has_pending();
                                if has_pend != short_timeout_armed {
                                    short_timeout_armed = has_pend;
                                    let to_ms = if has_pend { 2 } else { 25 };
                                    let _ = rx_slot
                                        .sock
                                        .set_read_timeout(Some(Duration::from_millis(to_ms)));
                                }
                            } else {
                                process_wg_datagram(
                                    &mut net_buf[..n],
                                    &mut dec_buf,
                                    &mut rx_pkt,
                                    rx_now_ms,
                                );
                            }
                        }
                        Err(_) => {
                            // Flush any 4.2ms expired resequencer hold even during brief silence
                            if rx_slot.fec_enabled && fec_reseq.has_pending() {
                                if fec_reseq.flush_expired(Instant::now()) {
                                    let rx_now_ms = started_at.elapsed().as_millis() as u64;
                                    while let Some(mut ready_frame) = fec_reseq.pop_ready() {
                                        if ready_frame.recovered {
                                            rx_fec_recov.fetch_add(1, Ordering::Relaxed);
                                        }
                                        if ready_frame.reordered {
                                            rx_fec_reord.fetch_add(1, Ordering::Relaxed);
                                        }
                                        process_wg_datagram(
                                            &mut ready_frame.data,
                                            &mut dec_buf,
                                            &mut rx_pkt,
                                            rx_now_ms,
                                        );
                                    }
                                }
                                let cur_unrec = fec_reseq.unrecovered_gaps();
                                if cur_unrec > prev_unrec_local {
                                    rx_fec_unrec.fetch_add(
                                        cur_unrec - prev_unrec_local,
                                        Ordering::Relaxed,
                                    );
                                    prev_unrec_local = cur_unrec;
                                }
                                if !fec_reseq.has_pending() && short_timeout_armed {
                                    short_timeout_armed = false;
                                    let _ = rx_slot
                                        .sock
                                        .set_read_timeout(Some(Duration::from_millis(25)));
                                }
                            }
                        }
                    }
                }
            })
        {
            if let Ok(mut list) = self.rx_threads.lock() {
                list.retain(|h| !h.is_finished());
                list.push(jh);
            }
        }

        slot
    }

    fn retire_slot(&self, slot: &Arc<PeerSlot>) {
        slot.retired_at_ms
            .store(self.elapsed_ms(), Ordering::Release);
        slot.retired.store(true, Ordering::Release);
    }

    /// Hot-swaps a new POP slot into `active` (demoting old active to `standby` and retiring any
    /// previous standby) when `swap_immediately == true`, or installs it as warm `standby` when
    /// `swap_immediately == false`. Zero Wintun teardown!
    pub fn swap_or_set_standby(&self, new_seed: SelectedPopSlot, swap_immediately: bool) {
        let new_mtu = new_seed.inner_mtu;
        let new_slot = self.spawn_peer_slot(new_seed);
        if swap_immediately {
            self._wintun.set_mtu(new_mtu);
            let old_active = self
                .active_slot
                .write()
                .ok()
                .and_then(|mut g| g.replace(new_slot));
            if let Some(old_act) = old_active {
                let old_standby = self
                    .standby_slot
                    .write()
                    .ok()
                    .and_then(|mut g| g.replace(old_act));
                if let Some(old_sb) = old_standby {
                    self.retire_slot(&old_sb);
                }
            }
        } else {
            let old_standby = self
                .standby_slot
                .write()
                .ok()
                .and_then(|mut g| g.replace(new_slot));
            if let Some(old_sb) = old_standby {
                self.retire_slot(&old_sb);
            }
        }
    }

    /// Promotes the pre-handshaked warm `standby` slot to `active` in <1ms if available, retiring
    /// the prior `active` slot with a 3s drain window.
    pub fn promote_standby_if_available(&self) -> Option<SocketAddr> {
        let sb = self.standby_slot.write().ok()?.take()?;
        let ep = sb.endpoint;
        let sb_mtu = sb.inner_mtu;
        // Refresh RX grace timestamp so failover check doesn't immediately re-trigger
        sb.last_rx_ms.store(self.elapsed_ms(), Ordering::Release);
        self._wintun.set_mtu(sb_mtu);
        let old_active = self
            .active_slot
            .write()
            .ok()
            .and_then(|mut g| g.replace(sb));
        if let Some(old) = old_active {
            self.retire_slot(&old);
        }
        Some(ep)
    }

    /// Automatically promotes warm standby ONLY if the active slot sent TX packets within the
    /// last 2s, received zero valid decrypted RX packets for `> 5.0s`, AND a direct live
    /// in-tunnel liveness probe to `1.1.1.1` also fails (preventing false failovers when a game
    /// server blocks ICMP or pauses during a loading screen!).
    pub fn check_and_auto_failover(&self) -> Option<SocketAddr> {
        let active = self.active_slot.read().ok()?.clone()?;
        let now = self.elapsed_ms();
        let last_tx = active.last_tx_ms.load(Ordering::Acquire);
        let last_rx = active.last_rx_ms.load(Ordering::Acquire);

        if last_tx > 0
            && now.saturating_sub(last_tx) <= FAILOVER_TX_ACTIVE_WINDOW_MS
            && now.saturating_sub(last_rx) > FAILOVER_RX_SILENCE_MS
        {
            // Confirm backbone is genuinely unreachable before retiring TR-VPS Özel!
            if self
                .probe_in_tunnel(Ipv4Addr::new(1, 1, 1, 1), 32, 2, 500)
                .is_some_and(|st| st.samples > 0)
            {
                active.last_rx_ms.store(self.elapsed_ms(), Ordering::Release);
                return None;
            }
            if let Some(ep) = self.promote_standby_if_available() {
                self.auto_failovers.fetch_add(1, Ordering::Relaxed);
                return Some(ep);
            }
        }
        None
    }

    /// Sends `count` internal ICMP Echo probes (`PROBE_ICMP_ID`, ICMP payload = `payload_size` B,
    /// total IPv4 length = `28 + payload_size` B) through the live active tunnel slot.
    ///
    /// Automatically fragments outbound probes exceeding `INNER_MTU` (`1280` B, e.g. `1372 B`
    /// payload = `1400 B` IPv4 PMTU gate probe) and reassembles fragmented replies in the RX
    /// thread without leaking any packets to Windows.
    pub fn probe_in_tunnel(
        &self,
        dst: Ipv4Addr,
        payload_size: usize,
        count: usize,
        timeout_ms: u32,
    ) -> Option<PingStats> {
        if count == 0 || self.stop_flag.load(Ordering::Acquire) {
            return None;
        }
        let slot = self.active_slot.read().ok()?.clone()?;
        let total_ip_len = 28usize.saturating_add(payload_size).clamp(28, 65_535);
        let mut enc_buf = vec![0u8; 4096];
        let mut rtts = Vec::with_capacity(count);
        let timeout = Duration::from_millis(timeout_ms as u64);

        for i in 0..count {
            if self.stop_flag.load(Ordering::Acquire) {
                break;
            }
            let seq = self.probe_seq.fetch_add(1, Ordering::Relaxed);
            let icmp = build_ipv4_icmp_echo_sized(slot.tun_ip, dst, PROBE_ICMP_ID, seq, total_ip_len);
            let sent_at = Instant::now();
            self.probe_tracker.register(seq, dst, total_ip_len, sent_at);

            let slot_mtu = (slot.inner_mtu as usize).clamp(INNER_MTU, 1420);
            if icmp.len() > slot_mtu {
                for frag in fragment_ipv4_packet(&icmp, slot_mtu) {
                    let send_range = {
                        // Layer 3: elevate calling thread to TIME_CRITICAL across slot.tunn.lock()
                        // so a Normal-priority prober can NEVER priority-invert smartlag-tx!
                        unsafe {
                            SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
                        }
                        let base = enc_buf.as_ptr() as usize;
                        let cap = enc_buf.len();
                        let res = {
                            let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                            match tg.encapsulate(&frag, &mut enc_buf) {
                                TunnResult::WriteToNetwork(b) => {
                                    patch_wg_reserved(b, slot.reserved);
                                    Some(slice_range_from_base(base, cap, b))
                                }
                                _ => None,
                            }
                        };
                        unsafe {
                            SetThreadPriority(GetCurrentThread(), 0);
                        }
                        res
                    };
                    if let Some((start, end)) = send_range {
                        let _ = send_wg_to_slot(
                            &slot,
                            &enc_buf[start..end],
                            false,
                            false,
                            &self.fec_pacer,
                            Some(&self.tx_send_errors),
                            Some(&self.tx_send_last_os_err),
                        );
                    }
                }
            } else {
                let send_range = {
                    unsafe {
                        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
                    }
                    let base = enc_buf.as_ptr() as usize;
                    let cap = enc_buf.len();
                    let res = {
                        let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                        match tg.encapsulate(&icmp, &mut enc_buf) {
                            TunnResult::WriteToNetwork(b) => {
                                patch_wg_reserved(b, slot.reserved);
                                Some(slice_range_from_base(base, cap, b))
                            }
                            _ => None,
                        }
                    };
                    unsafe {
                        SetThreadPriority(GetCurrentThread(), 0);
                    }
                    res
                };
                if let Some((start, end)) = send_range {
                    let _ = send_wg_to_slot(
                        &slot,
                        &enc_buf[start..end],
                        false,
                        false,
                        &self.fec_pacer,
                        Some(&self.tx_send_errors),
                        Some(&self.tx_send_last_os_err),
                    );
                }
            }

            if let Some(ms) = self.probe_tracker.wait_reply(seq, timeout, &self.stop_flag) {
                rtts.push(ms);
            }
            if i + 1 < count && !self.stop_flag.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(65));
            }
        }

        compute_ping_stats(&rtts, count)
    }

    /// Sends raw IPv4 TCP SYN probes inside the live WireGuard tunnel (dedicated source ports
    /// `59100..=59999`, with automatic clean RST on SYN-ACK) to measure exact real-time RTT
    /// to ICMP-blocked cloud game datacenters (AWS, GCP, Azure, Riot, Epic).
    pub fn probe_tcp_syn_in_tunnel(
        &self,
        dst: Ipv4Addr,
        port: u16,
        count: usize,
        timeout_ms: u32,
    ) -> Option<PingStats> {
        if count == 0 || port == 0 || self.stop_flag.load(Ordering::Acquire) {
            return None;
        }
        let slot = self.active_slot.read().ok().and_then(|g| g.clone())?;
        let timeout = Duration::from_millis(timeout_ms.max(400) as u64);
        let mut enc_buf = vec![0u8; 2048];
        let mut rtts = Vec::with_capacity(count);

        for i in 0..count {
            if self.stop_flag.load(Ordering::Acquire) {
                break;
            }
            let seq = self.probe_seq.fetch_add(1, Ordering::Relaxed);
            let sport = 59_100 + (seq % 900);
            let seq_num = 0x534C_0000u32.wrapping_add(seq as u32);
            let syn_pkt = build_ipv4_tcp_probe_packet(
                slot.tun_ip,
                dst,
                sport,
                port,
                seq_num,
                0,
                0x02, // SYN
            );
            let sent_at = Instant::now();
            self.probe_tracker.register_tcp(dst, port, sport, sent_at);

            let send_range = {
                #[cfg(target_os = "windows")]
                unsafe {
                    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
                }
                let base = enc_buf.as_ptr() as usize;
                let cap = enc_buf.len();
                let res = {
                    let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                    match tg.encapsulate(&syn_pkt, &mut enc_buf) {
                        TunnResult::WriteToNetwork(b) => {
                            patch_wg_reserved(b, slot.reserved);
                            Some(slice_range_from_base(base, cap, b))
                        }
                        _ => None,
                    }
                };
                #[cfg(target_os = "windows")]
                unsafe {
                    SetThreadPriority(GetCurrentThread(), 0);
                }
                res
            };

            if let Some((start, end)) = send_range {
                let _ = send_wg_to_slot(
                    &slot,
                    &enc_buf[start..end],
                    false,
                    false,
                    &self.fec_pacer,
                    Some(&self.tx_send_errors),
                    Some(&self.tx_send_last_os_err),
                );
            }

            if let Some(ms) =
                self.probe_tracker
                    .wait_tcp_reply(dst, port, sport, timeout, &self.stop_flag)
            {
                rtts.push(ms);
            }
            if i + 1 < count && !self.stop_flag.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(55));
            }
        }

        compute_ping_stats(&rtts, count)
    }

    /// Returns milliseconds elapsed since the last TX packet was sent to `prefix24` (used for
    /// 30-second Flow Pinning, lock-free).
    pub fn last_tx_age_ms(&self, prefix24: [u8; 3]) -> Option<u64> {
        let now = self.elapsed_ms();
        let last = self.prefix_last_tx.lookup(prefix24)?;
        Some(now.saturating_sub(last))
    }

    /// Returns `true` when active bidirectional tunnel traffic occurred within `window_ms`,
    /// allowing Blackbox to skip active `probe_in_tunnel` lock acquisitions during live combat!
    pub fn has_recent_bidirectional_flow(&self, window_ms: u64) -> bool {
        let now = self.elapsed_ms();
        let ltx = self.last_tx_elapsed_ms.load(Ordering::Relaxed);
        let lrx = self.last_rx_elapsed_ms.load(Ordering::Relaxed);
        ltx > 0
            && lrx > 0
            && now.saturating_sub(ltx) <= window_ms
            && now.saturating_sub(lrx) <= window_ms
    }

    pub fn active_endpoint(&self) -> Option<SocketAddr> {
        self.active_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.endpoint))
    }

    pub fn active_ingress_ms(&self) -> Option<u32> {
        self.active_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.ingress_rtt_ms))
    }

    pub fn active_provider(&self) -> Option<&'static str> {
        self.active_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.provider))
    }

    pub fn active_fec_enabled(&self) -> bool {
        self.active_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.fec_enabled))
            .unwrap_or(false)
    }

    pub fn active_inner_mtu(&self) -> u16 {
        self.active_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.inner_mtu))
            .unwrap_or(WARP_INNER_MTU)
    }

    pub fn fec_recovered_rx(&self) -> u64 {
        self.fec_recovered_rx.load(Ordering::Relaxed)
    }

    pub fn set_storm_mode(&self, active: bool) {
        self.storm_mode.store(active, Ordering::Relaxed);
    }

    pub fn is_storm_mode(&self) -> bool {
        self.storm_mode.load(Ordering::Relaxed)
    }

    /// Non-destructive read-only snapshot for `AutoHealer` v2 — NEVER resets per-100ms peaks
    /// consumed by `BlackboxRecorder::take_micro_telemetry()`.
    /// Returns `(fec_enabled, fec_recovered_rx, fec_unrecovered_gaps, rx_game_packets, tx_send_errors)`.
    pub fn peek_auto_heal_telemetry(&self) -> (bool, u64, u64, u64, u64) {
        (
            self.active_fec_enabled(),
            self.fec_recovered_rx.load(Ordering::Relaxed),
            self.fec_unrecovered_gaps.load(Ordering::Relaxed),
            self.rx_game_packets.load(Ordering::Relaxed),
            self.tx_send_errors.load(Ordering::Relaxed),
        )
    }

    pub fn standby_provider_and_endpoint(&self) -> Option<(&'static str, SocketAddr)> {
        self.standby_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| (s.provider, s.endpoint)))
    }

    /// Updates the primary game server IP used to filter TX/RX IAT & jitter telemetry so control,
    /// voice, or `region_user` flows never mask or pollute primary battle-server input/snapshot timing.
    pub fn set_primary_server_ip(&self, ip: Ipv4Addr) {
        let raw = u32::from(ip);
        let prev = self.primary_server_ip.swap(raw, Ordering::Relaxed);
        if prev != raw {
            self.prev_tx_us.store(0, Ordering::Relaxed);
            self.prev_move_tx_us.store(0, Ordering::Relaxed);
            self.peak_move_tx_iat_ms.store(0, Ordering::Relaxed);
            self.prev_rx_us.store(0, Ordering::Relaxed);
            self.prev_rx_iat_us.store(0, Ordering::Relaxed);
            self.rx_jitter_us_x16.store(0, Ordering::Relaxed);
        }
    }

    /// Snapshots 100ms data-plane counters in O(1) with zero locks and resets per-bucket peaks.
    pub fn take_micro_telemetry(&self) -> DataPlaneMicroTelemetry {
        let _ = self.tun_ip;
        let jit_ms = ((self.rx_jitter_us_x16.load(Ordering::Relaxed) / 16) / 1_000)
            .min(u16::MAX as u64) as u16;
        let raw_hs_age = self.wg_handshake_age_s.load(Ordering::Relaxed);
        let raw_rtt = self.wg_estimated_rtt_ms.load(Ordering::Relaxed);
        DataPlaneMicroTelemetry {
            elapsed_ms: self.elapsed_ms(),
            tx_packets: self.tx_game_packets.load(Ordering::Relaxed),
            tx_bytes: self.tx_game_bytes.load(Ordering::Relaxed),
            rx_packets: self.rx_game_packets.load(Ordering::Relaxed),
            rx_bytes: self.rx_game_bytes.load(Ordering::Relaxed),
            last_tx_ms: self.last_tx_elapsed_ms.load(Ordering::Relaxed),
            last_rx_ms: self.last_rx_elapsed_ms.load(Ordering::Relaxed),
            peak_burst_queue_bytes: self.peak_burst_queue_bytes.swap(0, Ordering::Relaxed),
            peak_rx_iat_ms: self.peak_rx_iat_ms.swap(0, Ordering::Relaxed),
            rx_jitter_ms: jit_ms,
            auto_failovers: self.auto_failovers.load(Ordering::Relaxed),
            tx_send_errors: self.tx_send_errors.load(Ordering::Relaxed),
            tx_send_last_os_err: self.tx_send_last_os_err.load(Ordering::Relaxed),
            wintun_send_drops: self.wintun_send_drops.load(Ordering::Relaxed),
            wg_handshake_age_s: (raw_hs_age != u64::MAX).then_some(raw_hs_age),
            wg_estimated_loss_pct: (self.wg_estimated_loss_pct_x100.load(Ordering::Relaxed) as f32)
                / 100.0,
            wg_estimated_rtt_ms: (raw_rtt != u32::MAX).then_some(raw_rtt),
            fec_enabled: self.active_fec_enabled(),
            storm_mode: self.storm_mode.load(Ordering::Relaxed),
            fec_recovered_rx: self.fec_recovered_rx.load(Ordering::Relaxed),
            fec_reordered_rx: self.fec_reordered_rx.load(Ordering::Relaxed),
            fec_unrecovered_gaps: self.fec_unrecovered_gaps.load(Ordering::Relaxed),
            fec_dups_suppressed_rx: self.fec_dups_suppressed_rx.load(Ordering::Relaxed),
            max_tx_pkt_bytes: self.max_tx_pkt_bytes.load(Ordering::Relaxed),
            max_rx_pkt_bytes: self.max_rx_pkt_bytes.load(Ordering::Relaxed),
            peak_tx_iat_ms: self.peak_tx_iat_ms.swap(0, Ordering::Relaxed),
            peak_move_tx_iat_ms: self.peak_move_tx_iat_ms.swap(0, Ordering::Relaxed),
            move_tx_packets: self.move_tx_packets.load(Ordering::Relaxed),
            active_inner_mtu: self.active_inner_mtu(),
        }
    }

    /// Returns the 3-byte Cloudflare WARP `reserved` client-id header of the currently active
    /// WireGuard slot so `rescan()` can always probe using strictly the *inactive* identity.
    pub fn active_reserved(&self) -> Option<[u8; 3]> {
        self.active_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.reserved))
    }

    /// Retires the current `standby` slot if it uses `reserved`, preventing any 25s standby
    /// keepalive from colliding while `rescan()` probes new POPs with that inactive identity.
    pub fn retire_standby_if_reserved(&self, reserved: [u8; 3]) {
        let taken = self.standby_slot.write().ok().and_then(|mut g| {
            if g.as_ref().map(|s| s.reserved) == Some(reserved) {
                g.take()
            } else {
                None
            }
        });
        if let Some(old_sb) = taken {
            self.retire_slot(&old_sb);
        }
    }

    pub fn stats(&self) -> DataPlaneStats {
        DataPlaneStats {
            packets_accelerated: self.packets_accelerated.load(Ordering::Relaxed),
            blocked_non_eu_packets: self.blocked_non_eu_packets.load(Ordering::Relaxed),
            burst_absorbed_packets: self.burst_absorbed_packets.load(Ordering::Relaxed),
        }
    }

    /// Signals `stop_ev` via Win32 `SetEvent`, wakes the pacer & probe waiters, and joins all
    /// worker threads cleanly in `< 50 ms`.
    pub fn stop(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.stop_flag.store(true, Ordering::SeqCst);
        if self.stop_event != 0 {
            unsafe {
                SetEvent(self.stop_event);
            }
        }
        self.burst_absorber.wake_all();
        self.probe_tracker.cv.notify_all();
        self.fec_pacer.wake_and_join();

        let mut all_event_waiters_joined = true;
        if let Some(jh) = self.tx_thread.take() {
            if !crate::diag::join_timeout(jh, Duration::from_millis(500), "smartlag-tx") {
                all_event_waiters_joined = false;
            }
        }
        if let Some(jh) = self.timer_thread.take() {
            if !crate::diag::join_timeout(jh, Duration::from_millis(500), "smartlag-timer") {
                all_event_waiters_joined = false;
            }
        }
        if let Some(jh) = self.pacer_thread.take() {
            crate::diag::join_timeout(jh, Duration::from_millis(500), "smartlag-pacer");
        }
        if let Ok(mut list) = self.rx_threads.lock() {
            for jh in list.drain(..) {
                crate::diag::join_timeout(jh, Duration::from_millis(500), "smartlag-rx");
            }
        }

        if let Ok(mut g) = self.active_slot.write() {
            *g = None;
        }
        if let Ok(mut g) = self.standby_slot.write() {
            *g = None;
        }

        if all_event_waiters_joined && self.stop_event != 0 {
            unsafe {
                CloseHandle(self.stop_event);
            }
            self.stop_event = 0;
        }
    }
}

impl Drop for TunnelDataPlane {
    fn drop(&mut self) {
        self.stop();
    }
}

#[inline]
fn slice_range_from_base(base: usize, cap: usize, sub: &[u8]) -> (usize, usize) {
    let start = (sub.as_ptr() as usize).saturating_sub(base).min(cap);
    let end = start.saturating_add(sub.len()).min(cap);
    (start, end)
}

/// Maps a `TunnResult` outcome (from `update_timers` or `encapsulate`) to a transmit slice
/// range in `buf`, recovering `WireGuardError::ConnectionExpired` via a forced handshake
/// initiation (`format_handshake_initiation(..., true)`).
#[inline]
fn resolve_tunn_tx_range(
    tunn: &mut Tunn,
    result_kind: Result<Option<(usize, usize)>, WireGuardError>,
    buf: &mut [u8],
    reserved: [u8; 3],
) -> Option<(usize, usize)> {
    match result_kind {
        Ok(range) => range,
        Err(WireGuardError::ConnectionExpired) => {
            let base = buf.as_ptr() as usize;
            let cap = buf.len();
            match tunn.format_handshake_initiation(buf, true) {
                TunnResult::WriteToNetwork(b) => {
                    patch_wg_reserved(b, reserved);
                    Some(slice_range_from_base(base, cap, b))
                }
                _ => None,
            }
        }
        Err(_) => None,
    }
}

/// Executes one `update_timers` step on `tunn`, recovering `WireGuardError::ConnectionExpired`
/// with a forced handshake initiation (`format_handshake_initiation(..., true)`).
/// Returns the byte range within `buf` to transmit AFTER dropping the tunnel mutex.
#[inline]
fn handle_tunn_timer_step(
    tunn: &mut Tunn,
    buf: &mut [u8],
    reserved: [u8; 3],
) -> Option<(usize, usize)> {
    let base = buf.as_ptr() as usize;
    let cap = buf.len();
    let outcome = match tunn.update_timers(buf) {
        TunnResult::WriteToNetwork(b) => {
            patch_wg_reserved(b, reserved);
            Ok(Some(slice_range_from_base(base, cap, b)))
        }
        TunnResult::Err(e) => Err(e),
        _ => Ok(None),
    };
    resolve_tunn_tx_range(tunn, outcome, buf, reserved)
}

/// Sends an encapsulated WireGuard datagram to `slot.endpoint`:
/// - When `slot.fec_enabled` is true (TR-VPS UDP `27090`), wraps with the 8-byte Slipstream FEC
///   header, transmits Copy #1 immediately (`0.000 ms` delay), and schedules staggered Copy #2
///   (`+4 ms`) — plus Copy #3 (`+12 ms` for `<= 800B` frames) when `storm_mode` is active.
///   Setting `FEC_FLAG_STORM` on Copy #1 also instructs TR-VPS `slipstream-fec-relay` v2 to
///   engage 3x downstream protection automatically.
/// - Retries up to 3 times on transient `ErrorKind::WouldBlock` (`10035`) AND Win32 `WSAENOBUFS`
///   (`10055`) with micro-backoff (`yield -> 250us -> 500us`) before recording a real send error.
#[inline]
#[allow(clippy::too_many_arguments)]
fn send_wg_to_slot(
    slot: &PeerSlot,
    wg_pkt: &[u8],
    stagger_dup: bool,
    storm_mode: bool,
    fec_pacer: &FecStaggerPacer,
    tx_send_errors: Option<&AtomicU64>,
    tx_send_last_os_err: Option<&AtomicI32>,
) -> bool {
    const WSAENOBUFS: i32 = 10055;
    let send_with_retry = |payload: &[u8]| -> Result<usize, std::io::Error> {
        // Progressive zero-drop retry for transient WouldBlock / WSAENOBUFS (10055) under LAN bursts
        let mut last_err = None;
        for attempt in 0..6u8 {
            match slot.sock.send_to(payload, slot.endpoint) {
                Ok(n) => return Ok(n),
                Err(e)
                    if attempt < 5
                        && (e.kind() == ErrorKind::WouldBlock
                            || e.raw_os_error() == Some(WSAENOBUFS)) =>
                {
                    if attempt < 2 {
                        std::hint::spin_loop();
                    } else if attempt < 4 {
                        thread::yield_now();
                    } else {
                        thread::sleep(Duration::from_micros(250));
                    }
                    last_err = Some(e);
                }
                Err(e) => return Err(e),
            }
        }
        Err(last_err.unwrap_or_else(|| std::io::Error::from(ErrorKind::WouldBlock)))
    };

    if slot.fec_enabled {
        let seq = slot.fec_tx_seq.fetch_add(1, Ordering::Relaxed);
        let primary_flags = if storm_mode { FEC_FLAG_STORM } else { 0 };
        let mut frame = fec_pacer.alloc_frame();
        wrap_fec_frame_with_flags(seq, primary_flags, wg_pkt, &mut frame);
        let ok = match send_with_retry(&frame) {
            Ok(_) => true,
            Err(e) => {
                if let Some(errs) = tx_send_errors {
                    errs.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(os_err) = tx_send_last_os_err {
                    os_err.store(e.raw_os_error().unwrap_or(-1), Ordering::Relaxed);
                }
                false
            }
        };
        if stagger_dup {
            fec_pacer.schedule_dup_with_storm(
                Arc::clone(&slot.sock),
                slot.endpoint,
                frame,
                storm_mode,
            );
        } else {
            fec_pacer.recycle_frame(frame);
        }
        ok
    } else {
        match send_with_retry(wg_pkt) {
            Ok(_) => true,
            Err(e) => {
                if let Some(errs) = tx_send_errors {
                    errs.fetch_add(1, Ordering::Relaxed);
                }
                if let Some(os_err) = tx_send_last_os_err {
                    os_err.store(e.raw_os_error().unwrap_or(-1), Ordering::Relaxed);
                }
                false
            }
        }
    }
}

#[inline]
#[allow(clippy::too_many_arguments)]
fn send_encapsulated_slot(
    slot: &PeerSlot,
    ip_pkt: &[u8],
    enc_buf: &mut [u8],
    now_ms: u64,
    packets_accelerated: &AtomicU64,
    tx_send_errors: &AtomicU64,
    tx_send_last_os_err: &AtomicI32,
    fec_pacer: &FecStaggerPacer,
    storm_mode: bool,
) -> bool {
    let base = enc_buf.as_ptr() as usize;
    let cap = enc_buf.len();
    let (send_range, is_data_packet) = {
        let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
        match tg.encapsulate(ip_pkt, enc_buf) {
            TunnResult::WriteToNetwork(b) => {
                patch_wg_reserved(b, slot.reserved);
                (Some(slice_range_from_base(base, cap, b)), true)
            }
            TunnResult::Err(WireGuardError::ConnectionExpired) => {
                match tg.format_handshake_initiation(enc_buf, true) {
                    TunnResult::WriteToNetwork(b) => {
                        patch_wg_reserved(b, slot.reserved);
                        (Some(slice_range_from_base(base, cap, b)), false)
                    }
                    _ => (None, false),
                }
            }
            _ => (None, false),
        }
    };
    let Some((start, end)) = send_range else {
        return false;
    };
    // Perform kernel UDP send_to syscall strictly AFTER dropping `slot.tunn.lock()`
    let sent = send_wg_to_slot(
        slot,
        &enc_buf[start..end],
        true,
        storm_mode,
        fec_pacer,
        Some(tx_send_errors),
        Some(tx_send_last_os_err),
    );
    if sent && is_data_packet {
        slot.last_tx_ms.store(now_ms, Ordering::Relaxed);
        packets_accelerated.fetch_add(1, Ordering::Relaxed);
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use boringtun::x25519::{PublicKey, StaticSecret};

    #[test]
    fn test_outbound_tx_preserves_strict_fifo_order() {
        let batch = [
            vec![0x11u8; 1200], // idx 0: large ENet world-state / fragment 0
            vec![0x22u8; 64],   // idx 1: small realtime input
            vec![0x33u8; 320],  // idx 2: boundary small realtime
            vec![0x44u8; 1400], // idx 3: large fragment 1
            vec![0x55u8; 48],   // idx 4: small ACK/heartbeat
        ];
        let mut fifo = Vec::new();
        collect_outbound_fifo_indices(batch.len(), &mut fifo);
        assert_eq!(
            fifo,
            vec![0, 1, 2, 3, 4],
            "Outbound TX batch must strictly preserve FIFO order across mixed packet sizes"
        );
        let lengths: Vec<usize> = fifo.iter().map(|&i| batch[i].len()).collect();
        assert_eq!(lengths, vec![1200, 64, 320, 1400, 48]);
    }

    #[test]
    fn test_standby_timer_connection_expired_triggers_forced_rehandshake() {
        let client_secret = StaticSecret::from([1u8; 32]);
        let server_secret = StaticSecret::from([2u8; 32]);
        let server_pub = PublicKey::from(&server_secret);

        let mut tunn = Tunn::new(client_secret, server_pub, None, Some(25), 1, None)
            .expect("create boringtun Tunn");
        let mut buf = vec![0u8; 2048];
        let reserved = [0xAA, 0xBB, 0xCC];

        // 1) Directly exercise the `WireGuardError::ConnectionExpired` recovery branch:
        //    must emit a 148-byte Type-1 handshake initiation with patched reserved bytes.
        let recovered = resolve_tunn_tx_range(
            &mut tunn,
            Err(WireGuardError::ConnectionExpired),
            &mut buf,
            reserved,
        );
        let (s, e) = recovered.expect("ConnectionExpired must trigger forced 148B re-handshake");
        assert_eq!(e - s, 148);
        assert_eq!(buf[s], 1);
        assert_eq!(&buf[s + 1..s + 4], &reserved);

        // 2) Non-expired error must return None without flooding handshakes.
        assert!(resolve_tunn_tx_range(
            &mut tunn,
            Err(WireGuardError::InvalidPacket),
            &mut buf,
            reserved
        )
        .is_none());

        // 3) Passthrough WriteToNetwork range is preserved intact.
        assert_eq!(
            resolve_tunn_tx_range(&mut tunn, Ok(Some((0, 64))), &mut buf, reserved),
            Some((0, 64))
        );

        // 4) Live timer step executes cleanly without panicking.
        let _ = handle_tunn_timer_step(&mut tunn, &mut buf, reserved);
    }

    #[test]
    fn test_inbound_burst_absorber_concurrent_strict_fifo_zero_reordering() {
        struct SeqCaptureSink {
            delivered: Mutex<Vec<u32>>,
        }
        impl PacketSink for Arc<SeqCaptureSink> {
            fn send_packet(&self, pkt: &[u8]) -> bool {
                let seq = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
                // Slight artificial delay on slow-path/fast-path boundary amplifies race exposure
                if seq % 17 == 0 {
                    thread::yield_now();
                }
                self.delivered.lock().unwrap().push(seq);
                true
            }
        }

        let sink = Arc::new(SeqCaptureSink {
            delivered: Mutex::new(Vec::with_capacity(400)),
        });
        let absorbed = Arc::new(AtomicU64::new(0));
        let peak_q = Arc::new(AtomicU64::new(0));
        let drops = Arc::new(AtomicU64::new(0));
        let absorber = Arc::new(InboundBurstAbsorber::new(
            Arc::clone(&sink),
            Arc::clone(&absorbed),
            Arc::clone(&peak_q),
            Arc::clone(&drops),
        ));
        let stop = Arc::new(AtomicBool::new(false));

        let pacer_abs = Arc::clone(&absorber);
        let pacer_stop = Arc::clone(&stop);
        let pacer = thread::spawn(move || pacer_abs.run_pacer_loop(&pacer_stop));

        // Blast alternating >32 KB/ms bursts and ms-boundary trickles to stress fast<->pacer handovers
        const TOTAL_PKTS: u32 = 360;
        let mut pkt = vec![0x5Au8; 1200];
        for seq in 0..TOTAL_PKTS {
            pkt[0..4].copy_from_slice(&seq.to_be_bytes());
            absorber.deliver_or_absorb(&pkt);
            // Periodically pause 2ms so pacer finishes draining and returns to lock-free fast-path
            if seq == 80 || seq == 180 || seq == 280 {
                thread::sleep(Duration::from_millis(5));
            }
        }

        // Wait for all packets to drain
        let deadline = Instant::now() + Duration::from_secs(3);
        while sink.delivered.lock().unwrap().len() < TOTAL_PKTS as usize
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(5));
        }

        stop.store(true, Ordering::SeqCst);
        absorber.wake_all();
        pacer.join().unwrap();

        let delivered = sink.delivered.lock().unwrap();
        assert_eq!(drops.load(Ordering::Relaxed), 0, "Zero drops expected");
        assert!(
            absorbed.load(Ordering::Relaxed) > 0,
            "Stress test must exercise shock-absorber queueing & pacer handover"
        );
        assert_eq!(delivered.len(), TOTAL_PKTS as usize, "All packets must be delivered");
        for (idx, &seq) in delivered.iter().enumerate() {
            assert_eq!(
                seq, idx as u32,
                "Strict FIFO violated at position {idx}: got seq {seq} (out-of-order RX delivery!)"
            );
        }
        // After draining cleanly, SLOW_ACTIVE_BIT must be cleared so lock-free fast-path resumes
        assert_eq!(
            absorber.fast_window_packed.load(Ordering::Acquire) & FAST_WINDOW_SLOW_ACTIVE_BIT,
            0,
            "SLOW_ACTIVE_BIT must clear once pacer finishes and queue is empty"
        );
    }

    #[test]
    fn test_micro_burst_shock_absorber_immediate_and_pacing() {
        let t0 = Instant::now();
        let mut st = BurstAbsorberState::new(t0);

        // 1) Normal traffic <= 32 KB in 1 ms -> 100% immediate (0.0 us), 0 queued
        for _ in 0..32 {
            assert!(st.try_consume_immediate(1024, t0));
        }
        assert!(st.queue.is_empty());

        // 2) Packet #33 in the same 1 ms exceeds 32 KB -> absorbed into 16 MB shock absorber
        assert!(!st.try_consume_immediate(1024, t0));
        assert!(st.enqueue_burst(&[0xAA; 1024]));
        assert!(st.enqueue_burst(&[0xBB; 1024]));
        assert_eq!(st.queue.len(), 2);
        assert_eq!(st.queued_bytes, 2048);

        // 3) Once queue is non-empty, even a tiny 64B packet preserves FIFO order via queue
        assert!(!st.try_consume_immediate(64, t0 + Duration::from_millis(2)));

        // 4) Next 1 ms slice drains smoothly
        let mut out = Vec::new();
        let rem = st.drain_slice(t0 + Duration::from_millis(2), &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(rem, Duration::ZERO);
        assert_eq!(st.queued_bytes, 0);
    }

    #[test]
    fn test_probe_tracker_1400b_fragmented_reply_reassembly() {
        let tracker = ProbeTracker::new();
        let tun_ip = Ipv4Addr::new(172, 16, 0, 2);
        let server_ip = Ipv4Addr::new(178, 107, 12, 77);
        let seq = 777u16;

        tracker.register(seq, server_ip, 1400, Instant::now());

        // Build a 1400B ICMP Echo Reply (type = 0) and fragment it at 1280B MTU
        let mut reply = build_ipv4_icmp_echo_sized(server_ip, tun_ip, PROBE_ICMP_ID, seq, 1400);
        reply[20] = 0; // Echo Reply
        reply[22] = 0;
        reply[23] = 0;
        let csum = ip_checksum(&reply[20..]);
        reply[22..24].copy_from_slice(&csum.to_be_bytes());

        let frags = fragment_ipv4_packet(&reply, INNER_MTU);
        assert_eq!(frags.len(), 2);

        // Feed frag 0 then frag 1 — both must be consumed (never leaked to Windows!)
        assert!(tracker.try_consume_inbound_icmp(&frags[0]));
        assert!(tracker.try_consume_inbound_icmp(&frags[1]));

        let stop = AtomicBool::new(false);
        let ms = tracker.wait_reply(seq, Duration::from_millis(50), &stop);
        assert!(ms.is_some(), "Reassembled 1400B probe reply must complete");
    }

    #[test]
    fn test_probe_tracker_does_not_intercept_os_ping() {
        let tracker = ProbeTracker::new();
        let tun_ip = Ipv4Addr::new(172, 16, 0, 2);
        let server_ip = Ipv4Addr::new(178, 107, 12, 77);

        // Normal Windows ping uses ICMP ID = 1 (not PROBE_ICMP_ID)
        let mut os_reply = build_ipv4_icmp_echo_sized(server_ip, tun_ip, 0x0001, 1, 60);
        os_reply[20] = 0;
        os_reply[22] = 0;
        os_reply[23] = 0;
        let csum = ip_checksum(&os_reply[20..]);
        os_reply[22..24].copy_from_slice(&csum.to_be_bytes());

        assert!(
            !tracker.try_consume_inbound_icmp(&os_reply),
            "Normal OS ICMP ping must pass through to Windows"
        );
    }
}

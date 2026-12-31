//! High-performance Layer-3 WireGuard tunnel data plane (`tunnel.rs`).
//!
//! Architecture (SmartLag v2):
//! - **Hot-Swappable `PeerSlot`s (`active` + warm `standby`):** Zero Wintun teardown on rescan;
//!   retired slots continue draining inbound replies for 3s so in-flight packets are never lost.
//! - **TX Thread (`WaitForMultipleObjects([wintun_read_ev, stop_ev], 100)`):**
//!   - Elevated to `THREAD_PRIORITY_TIME_CRITICAL` + `avrt.dll` `AvSetMmThreadCharacteristicsW("Games")`.
//!   - Drains up to 64 packets per wakeup and prioritizes small realtime packets (`<= 320 B`)
//!     ahead of bulk packets (`> 320 B`) to eliminate outbound head-of-line bloat.
//!   - Enforces EU-Only silent UDP/ICMP sinkhole (works even in direct-fallback / no-tunnel mode).
//!   - Records per-`/24` `last_tx_ms` timestamps for Flow Pinning.
//!   - Enforces PMTU `1280` guard (DF -> ICMP Type 3 Code 4 synth; non-DF -> IPv4 fragmenter),
//!     TCP MSS `1240` clamping, fragment-safe LRU SNAT, and zero-allocation encapsulation.
//! - **Per-Slot RX Thread + Zero-Latency 16 MB Inbound Micro-Burst Shock Absorber:**
//!   - Intercepts internal `PROBE_ICMP_ID` replies (with `Ipv4Reassembler` for `1400 B` PMTU
//!     replies) so probes never leak into Windows.
//!   - Delivers inbound game packets at `<= 32 KB / 1 ms` (`256 Mbps`) in **0.0 µs immediately**
//!     with zero queue hops; absorbs sudden server world-state micro-bursts exceeding `32 KB/ms`
//!     into a `16 MB` FIFO shock absorber paced cleanly at `32 KB/ms` by a high-priority pacer
//!     thread — preventing `enet.dll` `256 KB` `SO_RCVBUF` overflow (`errorCode=10055`) and
//!     flat-ping rubberbanding during Unity GC pauses.
//! - **Timer Thread (`100 ms`):** Drives `boringtun::Tunn::update_timers` on both `active` and
//!   `standby` slots so warm standby stays pre-handshaked and ready for instant failover.

use crate::smart_lag::{
    packet::{
        build_ipv4_icmp_echo_sized, clamp_tcp_mss, clear_wg_reserved, fragment_ipv4_packet,
        ip_checksum, patch_wg_reserved, synthesize_icmp_frag_needed, Ipv4Reassembler, NatTable,
        ReasmKey, INNER_MTU, PROBE_ICMP_ID, TCP_MSS_CLAMP,
    },
    probe::{attach_qwave_realtime_flow, compute_ping_stats, PingStats, QwaveFlowGuard, SelectedPopSlot},
    wintun::WintunSession,
};
use boringtun::noise::{Tunn, TunnResult};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::{c_char, c_void, CString, OsStr},
    net::{Ipv4Addr, SocketAddr, UdpSocket},
    os::windows::ffi::OsStrExt,
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering},
        Arc, Condvar, Mutex, OnceLock, RwLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const TX_BATCH_CAP: usize = 64;
const SMALL_REALTIME_MAX_BYTES: usize = 320;
const RETIRED_SLOT_DRAIN_MS: u64 = 3_000;
const FAILOVER_TX_ACTIVE_WINDOW_MS: u64 = 2_000;
const FAILOVER_RX_SILENCE_MS: u64 = 5_000;
const BURST_WINDOW_US: u64 = 1_000; // 1 ms slice
const BURST_BYTES_PER_MS: usize = 32_768; // 32 KB / 1 ms (256 Mbps)
const SHOCK_ABSORBER_CAP_BYTES: usize = 16 * 1024 * 1024; // 16 MB micro-burst shock absorber
const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;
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
type FnAvRevertMmThreadCharacteristics = unsafe extern "system" fn(isize) -> i32;

struct AvrtFns {
    set_char: FnAvSetMmThreadCharacteristicsW,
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
            let rev_ptr = CString::new("AvRevertMmThreadCharacteristics")
                .ok()
                .map(|c| unsafe { GetProcAddress(h_mod, c.as_ptr()) })
                .filter(|p| !p.is_null());
            unsafe {
                Some(AvrtFns {
                    set_char: std::mem::transmute::<*const c_void, FnAvSetMmThreadCharacteristicsW>(
                        set_ptr,
                    ),
                    revert_char: rev_ptr.map(|p| {
                        std::mem::transmute::<*const c_void, FnAvRevertMmThreadCharacteristics>(p)
                    }),
                })
            }
        })
        .as_ref()
}

struct MmcssGuard(isize);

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

fn elevate_realtime_thread() -> MmcssGuard {
    unsafe {
        SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
    }
    let handle = if let Some(avrt) = load_avrt() {
        let task_w: Vec<u16> = OsStr::new("Games").encode_wide().chain(Some(0)).collect();
        let mut task_idx: u32 = 0;
        unsafe { (avrt.set_char)(task_w.as_ptr(), &mut task_idx) }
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
}

struct PeerSlot {
    endpoint: SocketAddr,
    tun_ip: Ipv4Addr,
    provider: &'static str,
    ingress_rtt_ms: u32,
    tunn: Mutex<Tunn>,
    sock: Arc<UdpSocket>,
    _qwave: Option<QwaveFlowGuard>,
    reserved: [u8; 3],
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

struct ProbeTrackerInner {
    pending: HashMap<u16, PendingProbe>,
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
                reassembler: Ipv4Reassembler::new(),
                orphan_frags: VecDeque::with_capacity(ORPHAN_FRAG_MAX),
            }),
            cv: Condvar::new(),
        }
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
}

impl BurstAbsorberState {
    fn new(now: Instant) -> Self {
        Self {
            window_start: now,
            window_bytes: 0,
            queue: VecDeque::with_capacity(256),
            queued_bytes: 0,
        }
    }

    /// Evaluates whether `pkt_len` fits in the current `1 ms` `32 KB` fast-path budget.
    /// Returns `true` for 0.0 µs immediate delivery, or `false` if it must be queued/paced.
    fn try_consume_immediate(&mut self, pkt_len: usize, now: Instant) -> bool {
        if now.duration_since(self.window_start) >= Duration::from_micros(BURST_WINDOW_US) {
            self.window_start = now;
            self.window_bytes = 0;
        }
        if self.queue.is_empty() && self.window_bytes.saturating_add(pkt_len) <= BURST_BYTES_PER_MS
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

struct InboundBurstAbsorber {
    wintun: Arc<WintunSession>,
    state: Mutex<BurstAbsorberState>,
    cv: Condvar,
    burst_absorbed_packets: Arc<AtomicU64>,
    peak_burst_queue_bytes: Arc<AtomicU64>,
}

impl InboundBurstAbsorber {
    fn new(
        wintun: Arc<WintunSession>,
        burst_absorbed_packets: Arc<AtomicU64>,
        peak_burst_queue_bytes: Arc<AtomicU64>,
    ) -> Self {
        Self {
            wintun,
            state: Mutex::new(BurstAbsorberState::new(Instant::now())),
            cv: Condvar::new(),
            burst_absorbed_packets,
            peak_burst_queue_bytes,
        }
    }

    /// Delivers `ip_pkt` immediately in 0.0 µs when within the `32 KB / 1 ms` rate limit;
    /// otherwise buffers into the 16 MB micro-burst shock absorber for smooth pacing.
    fn deliver_or_absorb(&self, ip_pkt: &[u8]) {
        let now = Instant::now();
        let immediate = {
            let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if st.try_consume_immediate(ip_pkt.len(), now) {
                true
            } else {
                if st.enqueue_burst(ip_pkt) {
                    let q_bytes = st.queued_bytes as u64;
                    self.burst_absorbed_packets.fetch_add(1, Ordering::Relaxed);
                    self.peak_burst_queue_bytes
                        .fetch_max(q_bytes, Ordering::Relaxed);
                    self.cv.notify_one();
                }
                false
            }
        };

        if immediate {
            self.wintun.send_ip_packet(ip_pkt);
        }
    }

    fn wake_all(&self) {
        self.cv.notify_all();
    }
}

// =========================================================================
// OUTBOUND PRIORITY PARTITIONING (<= 320 B REALTIME FIRST)
// =========================================================================

fn partition_outbound_priority(
    batch: &[Vec<u8>],
    count: usize,
    small_indices: &mut Vec<usize>,
    large_indices: &mut Vec<usize>,
) {
    small_indices.clear();
    large_indices.clear();
    for (idx, pkt) in batch.iter().enumerate().take(count) {
        if pkt.len() <= SMALL_REALTIME_MAX_BYTES {
            small_indices.push(idx);
        } else {
            large_indices.push(idx);
        }
    }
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
    probe_tracker: Arc<ProbeTracker>,
    probe_seq: AtomicU16,
    prefix_last_tx: Arc<Mutex<HashMap<[u8; 3], u64>>>,
    burst_absorber: Arc<InboundBurstAbsorber>,
    packets_accelerated: Arc<AtomicU64>,
    blocked_non_eu_packets: Arc<AtomicU64>,
    burst_absorbed_packets: Arc<AtomicU64>,
    tx_game_packets: Arc<AtomicU64>,
    tx_game_bytes: Arc<AtomicU64>,
    rx_game_packets: Arc<AtomicU64>,
    rx_game_bytes: Arc<AtomicU64>,
    last_tx_elapsed_ms: Arc<AtomicU64>,
    last_rx_elapsed_ms: Arc<AtomicU64>,
    prev_rx_us: Arc<AtomicU64>,
    prev_rx_iat_us: Arc<AtomicU64>,
    rx_jitter_us_x16: Arc<AtomicU64>,
    peak_rx_iat_ms: Arc<AtomicU32>,
    peak_burst_queue_bytes: Arc<AtomicU64>,
    auto_failovers: Arc<AtomicU64>,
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
        let probe_tracker = Arc::new(ProbeTracker::new());
        let prefix_last_tx = Arc::new(Mutex::new(HashMap::new()));
        let packets_accelerated = Arc::new(AtomicU64::new(0));
        let blocked_non_eu_packets = Arc::new(AtomicU64::new(0));
        let burst_absorbed_packets = Arc::new(AtomicU64::new(0));
        let tx_game_packets = Arc::new(AtomicU64::new(0));
        let tx_game_bytes = Arc::new(AtomicU64::new(0));
        let rx_game_packets = Arc::new(AtomicU64::new(0));
        let rx_game_bytes = Arc::new(AtomicU64::new(0));
        let last_tx_elapsed_ms = Arc::new(AtomicU64::new(0));
        let last_rx_elapsed_ms = Arc::new(AtomicU64::new(0));
        let prev_rx_us = Arc::new(AtomicU64::new(0));
        let prev_rx_iat_us = Arc::new(AtomicU64::new(0));
        let rx_jitter_us_x16 = Arc::new(AtomicU64::new(0));
        let peak_rx_iat_ms = Arc::new(AtomicU32::new(0));
        let peak_burst_queue_bytes = Arc::new(AtomicU64::new(0));
        let auto_failovers = Arc::new(AtomicU64::new(0));
        let burst_absorber = Arc::new(InboundBurstAbsorber::new(
            Arc::clone(&wintun),
            Arc::clone(&burst_absorbed_packets),
            Arc::clone(&peak_burst_queue_bytes),
        ));

        // 1) High-priority micro-burst shock-absorber pacer thread
        let pacer_absorber = Arc::clone(&burst_absorber);
        let pacer_stop = Arc::clone(&stop_flag);
        let pacer_thread = thread::Builder::new()
            .name("smartlag-pacer".into())
            .spawn(move || {
                let _mmcss = elevate_realtime_thread();
                let mut drain_batch: Vec<Vec<u8>> = Vec::with_capacity(64);
                while !pacer_stop.load(Ordering::Acquire) {
                    let wait_dur = {
                        let mut st = pacer_absorber
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        while st.queue.is_empty() && !pacer_stop.load(Ordering::Acquire) {
                            let (new_st, _) = pacer_absorber
                                .cv
                                .wait_timeout(st, Duration::from_millis(50))
                                .unwrap_or_else(|e| e.into_inner());
                            st = new_st;
                        }
                        if pacer_stop.load(Ordering::Acquire) {
                            break;
                        }
                        st.drain_slice(Instant::now(), &mut drain_batch)
                    };

                    for pkt in drain_batch.drain(..) {
                        pacer_absorber.wintun.send_ip_packet(&pkt);
                    }

                    if !wait_dur.is_zero() && !pacer_stop.load(Ordering::Acquire) {
                        let st = pacer_absorber
                            .state
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if !st.queue.is_empty() {
                            let _ = pacer_absorber.cv.wait_timeout(st, wait_dur);
                        }
                    }
                }
            })
            .map_err(|e| {
                unsafe {
                    CloseHandle(stop_event);
                }
                format!("Pacer thread başlatılamadı: {e}")
            })?;

        // 2) TX thread: Wintun -> Priority De-Bloat -> Sinkhole -> PMTU 1280 -> MSS -> SNAT -> WG
        let tx_wintun = Arc::clone(&wintun);
        let tx_active = Arc::clone(&active_slot);
        let tx_nat = Arc::clone(&nat);
        let tx_sinkhole = Arc::clone(&sinkhole_prefixes);
        let tx_last_map = Arc::clone(&prefix_last_tx);
        let tx_stop = Arc::clone(&stop_flag);
        let tx_accel = Arc::clone(&packets_accelerated);
        let tx_blocked = Arc::clone(&blocked_non_eu_packets);
        let tx_gp = Arc::clone(&tx_game_packets);
        let tx_gb = Arc::clone(&tx_game_bytes);
        let tx_last_el = Arc::clone(&last_tx_elapsed_ms);
        let tx_thread = match thread::Builder::new().name("smartlag-tx".into()).spawn(move || {
            let _mmcss = elevate_realtime_thread();
            let read_ev = tx_wintun.read_wait_event();
            let oct = tun_ip.octets();
            let router_ip = Ipv4Addr::new(oct[0], oct[1], oct[2], if oct[3] == 1 { 2 } else { 1 });

            let mut batch: Vec<Vec<u8>> = (0..TX_BATCH_CAP)
                .map(|_| Vec::with_capacity(2048))
                .collect();
            let mut small_indices = Vec::with_capacity(TX_BATCH_CAP);
            let mut large_indices = Vec::with_capacity(TX_BATCH_CAP);
            let mut enc_buf = vec![0u8; 4096];
            let mut last_recorded_prefix: ([u8; 3], u64) = ([0, 0, 0], 0);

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

                // Outbound Priority De-Bloat: <=320B realtime packets sent BEFORE >320B bulk
                partition_outbound_priority(&batch, count, &mut small_indices, &mut large_indices);
                let now_ms = started_at.elapsed().as_millis() as u64;
                let active_guard = tx_active.read().ok().and_then(|g| g.clone());

                for &idx in small_indices.iter().chain(large_indices.iter()) {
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

                    // Record per-/24 last TX timestamp (for Flow Pinning)
                    if last_recorded_prefix.0 != dst_prefix
                        || now_ms.saturating_sub(last_recorded_prefix.1) >= 100
                    {
                        last_recorded_prefix = (dst_prefix, now_ms);
                        if let Ok(mut map) = tx_last_map.lock() {
                            map.insert(dst_prefix, now_ms);
                        }
                    }

                    let Some(ref slot) = active_guard else {
                        continue;
                    };

                    // PMTU 1280 Guard
                    if pkt.len() > INNER_MTU {
                        let df = (pkt[6] & 0x40) != 0;
                        if df {
                            if let Some(icmp) =
                                synthesize_icmp_frag_needed(pkt, router_ip, INNER_MTU as u16)
                            {
                                tx_wintun.send_ip_packet(&icmp);
                            }
                            continue;
                        }
                        let frags = fragment_ipv4_packet(pkt, INNER_MTU);
                        for mut frag in frags {
                            clamp_tcp_mss(&mut frag, TCP_MSS_CLAMP);
                            {
                                let mut nat_g = tx_nat.lock().unwrap_or_else(|e| e.into_inner());
                                nat_g.rewrite_outbound(&mut frag, slot.tun_ip);
                            }
                            if send_encapsulated_slot(slot, &frag, &mut enc_buf, now_ms, &tx_accel) {
                                tx_gp.fetch_add(1, Ordering::Relaxed);
                                tx_gb.fetch_add(frag.len() as u64, Ordering::Relaxed);
                                tx_last_el.store(now_ms, Ordering::Relaxed);
                            }
                        }
                        continue;
                    }

                    clamp_tcp_mss(pkt, TCP_MSS_CLAMP);
                    {
                        let mut nat_g = tx_nat.lock().unwrap_or_else(|e| e.into_inner());
                        nat_g.rewrite_outbound(pkt, slot.tun_ip);
                    }
                    if send_encapsulated_slot(slot, pkt, &mut enc_buf, now_ms, &tx_accel) {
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
                burst_absorber.wake_all();
                let _ = pacer_thread.join();
                unsafe {
                    CloseHandle(stop_event);
                }
                return Err(format!("TX thread başlatılamadı: {e}"));
            }
        };

        // 3) Timer thread (250 ms, elevated priority): keeps BOTH active and standby PeerSlots warm
        //    with minimal `slot.tunn` mutex contention against realtime TX/RX packet threads.
        let timer_active = Arc::clone(&active_slot);
        let timer_standby = Arc::clone(&standby_slot);
        let timer_stop = Arc::clone(&stop_flag);
        let timer_thread = match thread::Builder::new()
            .name("smartlag-timer".into())
            .spawn(move || {
                unsafe {
                    SetThreadPriority(GetCurrentThread(), 2); // THREAD_PRIORITY_HIGHEST
                }
                let mut timer_buf = vec![0u8; 2048];
                while !timer_stop.load(Ordering::Acquire) {
                    let rc = unsafe { WaitForSingleObject(stop_event, 250) };
                    if rc == 0 || timer_stop.load(Ordering::Acquire) {
                        break;
                    }
                    let slots = [
                        timer_active.read().ok().and_then(|g| g.clone()),
                        timer_standby.read().ok().and_then(|g| g.clone()),
                    ];
                    for slot in slots.into_iter().flatten() {
                        let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                        if let TunnResult::WriteToNetwork(b) = tg.update_timers(&mut timer_buf) {
                            patch_wg_reserved(b, slot.reserved);
                            let _ = slot.sock.send_to(b, slot.endpoint);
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
            probe_tracker,
            probe_seq: AtomicU16::new(100),
            prefix_last_tx,
            burst_absorber,
            packets_accelerated,
            blocked_non_eu_packets,
            burst_absorbed_packets,
            tx_game_packets,
            tx_game_bytes,
            rx_game_packets,
            rx_game_bytes,
            last_tx_elapsed_ms,
            last_rx_elapsed_ms,
            prev_rx_us,
            prev_rx_iat_us,
            rx_jitter_us_x16,
            peak_rx_iat_ms,
            peak_burst_queue_bytes,
            auto_failovers,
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
        let qwave = attach_qwave_realtime_flow(&seed.sock, seed.endpoint);
        let now_ms = self.elapsed_ms();
        let slot = Arc::new(PeerSlot {
            endpoint: seed.endpoint,
            tun_ip: seed.tun_ip,
            provider: seed.provider,
            ingress_rtt_ms: seed.ingress_rtt_ms,
            tunn: Mutex::new(seed.tunn),
            sock: Arc::new(seed.sock),
            _qwave: qwave,
            reserved: seed.reserved,
            last_rx_ms: AtomicU64::new(now_ms),
            last_tx_ms: AtomicU64::new(0),
            retired: AtomicBool::new(false),
            retired_at_ms: AtomicU64::new(0),
        });

        let rx_slot = Arc::clone(&slot);
        let rx_stop = Arc::clone(&self.stop_flag);
        let rx_nat = Arc::clone(&self.nat);
        let rx_probe = Arc::clone(&self.probe_tracker);
        let rx_absorber = Arc::clone(&self.burst_absorber);
        let rx_accel = Arc::clone(&self.packets_accelerated);
        let rx_gp = Arc::clone(&self.rx_game_packets);
        let rx_gb = Arc::clone(&self.rx_game_bytes);
        let rx_last_el = Arc::clone(&self.last_rx_elapsed_ms);
        let rx_prev_us = Arc::clone(&self.prev_rx_us);
        let rx_prev_iat = Arc::clone(&self.prev_rx_iat_us);
        let rx_jit16 = Arc::clone(&self.rx_jitter_us_x16);
        let rx_peak_iat = Arc::clone(&self.peak_rx_iat_ms);
        let started_at = self.started_at;

        if let Ok(jh) = thread::Builder::new()
            .name("smartlag-rx".into())
            .spawn(move || {
                let _mmcss = elevate_realtime_thread();
                let mut net_buf = vec![0u8; 4096];
                let mut dec_buf = vec![0u8; 4096];
                let mut rx_pkt = Vec::with_capacity(2048);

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
                            let rx_now_ms = started_at.elapsed().as_millis() as u64;
                            clear_wg_reserved(&mut net_buf[..n]);
                            let mut first_input: Option<&[u8]> = Some(&net_buf[..n]);

                            loop {
                                let is_first = first_input.is_some();
                                let mut delivered_v4 = false;
                                let mut continue_drain = false;
                                {
                                    let mut tg =
                                        rx_slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                                    let inp_slice = first_input.take().unwrap_or(&[]);
                                    match tg.decapsulate(None, inp_slice, &mut dec_buf) {
                                        TunnResult::WriteToNetwork(b) => {
                                            // Retired slots only drain in-flight game RX packets;
                                            // never emit WG control/rekey frames that could stomp a
                                            // newer slot reusing the same Cloudflare WARP identity.
                                            if !rx_slot.retired.load(Ordering::Acquire) {
                                                patch_wg_reserved(b, rx_slot.reserved);
                                                let _ = rx_slot.sock.send_to(b, rx_slot.endpoint);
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
                                                rx_slot
                                                    .last_rx_ms
                                                    .store(rx_now_ms, Ordering::Relaxed);
                                            }
                                        }
                                        TunnResult::WriteToTunnelV6(_, _) | TunnResult::Err(_) => {}
                                    }
                                }

                                if continue_drain {
                                    continue;
                                }

                                if delivered_v4 && !rx_probe.try_consume_inbound_icmp(&rx_pkt) {
                                    {
                                        let mut nat_g =
                                            rx_nat.lock().unwrap_or_else(|e| e.into_inner());
                                        nat_g.rewrite_inbound(&mut rx_pkt);
                                    }
                                    clamp_tcp_mss(&mut rx_pkt, TCP_MSS_CLAMP);
                                    rx_accel.fetch_add(1, Ordering::Relaxed);
                                    rx_gp.fetch_add(1, Ordering::Relaxed);
                                    rx_gb.fetch_add(rx_pkt.len() as u64, Ordering::Relaxed);
                                    rx_last_el.store(rx_now_ms, Ordering::Relaxed);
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
                                                let next = cur.saturating_sub(cur / 16).saturating_add(diff);
                                                rx_jit16.store(next, Ordering::Relaxed);
                                            }
                                        } else {
                                            rx_prev_iat.store(0, Ordering::Relaxed);
                                        }
                                    }
                                    rx_absorber.deliver_or_absorb(&rx_pkt);
                                }
                                break;
                            }
                        }
                        Err(_) => {
                            // Never exit on transient WouldBlock / TimedOut / ConnectionReset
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
        let new_slot = self.spawn_peer_slot(new_seed);
        if swap_immediately {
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
        // Refresh RX grace timestamp so failover check doesn't immediately re-trigger
        sb.last_rx_ms.store(self.elapsed_ms(), Ordering::Release);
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

            if icmp.len() > INNER_MTU {
                for frag in fragment_ipv4_packet(&icmp, INNER_MTU) {
                    let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                    if let TunnResult::WriteToNetwork(b) = tg.encapsulate(&frag, &mut enc_buf) {
                        patch_wg_reserved(b, slot.reserved);
                        let _ = slot.sock.send_to(b, slot.endpoint);
                    }
                }
            } else {
                let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
                if let TunnResult::WriteToNetwork(b) = tg.encapsulate(&icmp, &mut enc_buf) {
                    patch_wg_reserved(b, slot.reserved);
                    let _ = slot.sock.send_to(b, slot.endpoint);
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

    /// Returns milliseconds elapsed since the last TX packet was sent to `prefix24` (used for
    /// 30-second Flow Pinning).
    pub fn last_tx_age_ms(&self, prefix24: [u8; 3]) -> Option<u64> {
        let now = self.elapsed_ms();
        let last = self.prefix_last_tx.lock().ok()?.get(&prefix24).copied()?;
        Some(now.saturating_sub(last))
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

    pub fn standby_provider_and_endpoint(&self) -> Option<(&'static str, SocketAddr)> {
        self.standby_slot
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| (s.provider, s.endpoint)))
    }

    /// Snapshots 100ms data-plane counters in O(1) with zero locks and resets per-bucket peaks.
    pub fn take_micro_telemetry(&self) -> DataPlaneMicroTelemetry {
        let _ = self.tun_ip;
        let jit_ms = ((self.rx_jitter_us_x16.load(Ordering::Relaxed) / 16) / 1_000)
            .min(u16::MAX as u64) as u16;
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
fn send_encapsulated_slot(
    slot: &PeerSlot,
    ip_pkt: &[u8],
    enc_buf: &mut [u8],
    now_ms: u64,
    packets_accelerated: &AtomicU64,
) -> bool {
    let sent = {
        let mut tg = slot.tunn.lock().unwrap_or_else(|e| e.into_inner());
        match tg.encapsulate(ip_pkt, enc_buf) {
            TunnResult::WriteToNetwork(b) => {
                patch_wg_reserved(b, slot.reserved);
                slot.sock.send_to(b, slot.endpoint).is_ok()
            }
            _ => false,
        }
    };
    if sent {
        slot.last_tx_ms.store(now_ms, Ordering::Relaxed);
        packets_accelerated.fetch_add(1, Ordering::Relaxed);
    }
    sent
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_outbound_priority_debloat_small_before_large() {
        let batch = [
            vec![0u8; 1200], // idx 0: large
            vec![0u8; 64],   // idx 1: small realtime
            vec![0u8; 320],  // idx 2: boundary small realtime
            vec![0u8; 321],  // idx 3: large
            vec![0u8; 48],   // idx 4: small realtime
        ];
        let mut small = Vec::new();
        let mut large = Vec::new();
        partition_outbound_priority(&batch, batch.len(), &mut small, &mut large);
        assert_eq!(small, vec![1, 2, 4]);
        assert_eq!(large, vec![0, 3]);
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

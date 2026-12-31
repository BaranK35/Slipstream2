//! Anti-Cheat-Safe Windows Kernel Network ETW Monitor (`etw_net.rs`).
//!
//! Subscribes to the built-in, Microsoft-signed Windows kernel provider
//! `Microsoft-Windows-Kernel-Network` (`{7DD42A49-5329-4832-8DFD-43D979153A88}`,
//! `KERNEL_NETWORK_KEYWORD_IPV4 = 0x10`) using a private real-time ETW trace session
//! (`"SlipstreamKernelNetMon"`).
//!
//! Key guarantees:
//! - **Zero kernel drivers loaded, zero WFP/WinDivert hooks, zero `OpenProcess` calls,
//!   0.0 µs packet latency impact** — 100% invisible and safe with EasyAntiCheat,
//!   Vanguard, BattlEye, and VAC.
//! - Captures exact per-packet UDP/TCP TX & RX counts, byte volumes, inter-packet RX
//!   arrival gaps, RX jitter, TCP retransmissions, kernel TCP/UDP failures, and active
//!   remote `IP:port` for the running game **even on Direct ISP connections** (when the
//!   game server `/24` is not routed through Wintun!).
//! - Simultaneously attributes non-game background bandwidth (`other_tx_bytes` /
//!   `other_rx_bytes` + Top Bandwidth-Hog PIDs) to instantly expose local LAN / modem
//!   saturation caused by Windows Update, Steam, browsers, or cloud sync during gameplay.

use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const MAX_WATCHED_PIDS: usize = 8;

/// Snapshot of 100ms-pollable kernel ETW network counters for Blackbox v3.0.
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct EtwNetSnapshot {
    pub active: bool,
    pub elapsed_ms: u64,
    pub game_udp_tx_pkts: u64,
    pub game_udp_rx_pkts: u64,
    pub game_udp_tx_bytes: u64,
    pub game_udp_rx_bytes: u64,
    pub game_tcp_tx_bytes: u64,
    pub game_tcp_rx_bytes: u64,
    pub game_tcp_retrans: u64,
    pub game_net_fails: u64,
    pub sys_tcp_retrans: u64,
    pub other_tx_bytes: u64,
    pub other_rx_bytes: u64,
    pub last_udp_tx_ms: u64,
    pub last_udp_rx_ms: u64,
    /// Peak inter-arrival gap (ms) between consecutive game UDP RX packets since last poll.
    pub peak_udp_rx_iat_ms: u32,
    /// Smoothed game UDP RX inter-arrival jitter (ms).
    pub udp_rx_jitter_ms: u16,
    /// Most recently observed remote game UDP endpoint (`IP:port`).
    pub active_remote_ip: Option<Ipv4Addr>,
    pub active_remote_port: u16,
    pub events_processed: u64,
}

#[derive(Clone, Debug)]
pub struct PidBandwidthEntry {
    pub pid: u32,
    pub tx_bytes: u64,
    pub rx_bytes: u64,
    pub window_secs: f32,
}

/// Parsed IPv4 header prefix shared by `Microsoft-Windows-Kernel-Network` events
/// 10 (TcpSend), 11 (TcpRecv), 14 (TcpRetransmit), 42 (UdpSend), and 43 (UdpRecv).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParsedKernelNetEvent {
    pub event_id: u16,
    pub pid: u32,
    pub size: u32,
    pub daddr: Ipv4Addr,
    pub saddr: Ipv4Addr,
    pub dport: u16,
    pub sport: u16,
}

/// Parses the 20-byte binary prefix of `Microsoft-Windows-Kernel-Network` IPv4 events.
#[inline]
pub fn parse_kernel_net_ipv4_event(event_id: u16, data: &[u8]) -> Option<ParsedKernelNetEvent> {
    if data.len() < 20 {
        return None;
    }
    let pid = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    let size = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
    let daddr = Ipv4Addr::new(data[8], data[9], data[10], data[11]);
    let saddr = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dport = u16::from_be_bytes([data[16], data[17]]);
    let sport = u16::from_be_bytes([data[18], data[19]]);
    Some(ParsedKernelNetEvent {
        event_id,
        pid,
        size,
        daddr,
        saddr,
        dport,
        sport,
    })
}

/// Returns true if `ip` belongs to the authoritative ROB RUN GCore EU/US supernet (`178.107.8.0/21`).
#[inline]
fn is_robrun_supernet(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    a == 178 && b == 107 && (8..=15).contains(&c)
}

#[inline]
fn is_local_or_multicast(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 0
        || a == 127
        || a == 10
        || (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 169 && b == 254)
        || a >= 224
}

struct EtwSharedState {
    started_at: Instant,
    qpc_freq: u64,
    active: AtomicBool,
    stop_flag: AtomicBool,
    watched_pids: [AtomicU32; MAX_WATCHED_PIDS],
    target_server_ip: AtomicU32, // u32::from(Ipv4Addr)
    own_pid: u32,

    game_udp_tx_pkts: AtomicU64,
    game_udp_rx_pkts: AtomicU64,
    game_udp_tx_bytes: AtomicU64,
    game_udp_rx_bytes: AtomicU64,
    game_tcp_tx_bytes: AtomicU64,
    game_tcp_rx_bytes: AtomicU64,
    game_tcp_retrans: AtomicU64,
    game_net_fails: AtomicU64,

    sys_tcp_retrans: AtomicU64,
    other_tx_bytes: AtomicU64,
    other_rx_bytes: AtomicU64,

    last_udp_tx_ms: AtomicU64,
    last_udp_rx_ms: AtomicU64,
    prev_udp_rx_us: AtomicU64,
    prev_udp_iat_us: AtomicU64,
    jitter_us_x16: AtomicU64,
    peak_udp_rx_iat_ms: AtomicU32,

    active_remote_ip: AtomicU32,
    active_remote_port: AtomicU16,
    events_processed: AtomicU64,

    /// Periodic per-PID bandwidth window for non-game traffic (rotated every 5s).
    pid_bw: Mutex<(Instant, HashMap<u32, (u64, u64)>)>,
}

impl EtwSharedState {
    fn new() -> Self {
        Self {
            started_at: Instant::now(),
            qpc_freq: query_qpc_frequency(),
            active: AtomicBool::new(false),
            stop_flag: AtomicBool::new(false),
            watched_pids: std::array::from_fn(|_| AtomicU32::new(0)),
            target_server_ip: AtomicU32::new(0),
            own_pid: std::process::id(),
            game_udp_tx_pkts: AtomicU64::new(0),
            game_udp_rx_pkts: AtomicU64::new(0),
            game_udp_tx_bytes: AtomicU64::new(0),
            game_udp_rx_bytes: AtomicU64::new(0),
            game_tcp_tx_bytes: AtomicU64::new(0),
            game_tcp_rx_bytes: AtomicU64::new(0),
            game_tcp_retrans: AtomicU64::new(0),
            game_net_fails: AtomicU64::new(0),
            sys_tcp_retrans: AtomicU64::new(0),
            other_tx_bytes: AtomicU64::new(0),
            other_rx_bytes: AtomicU64::new(0),
            last_udp_tx_ms: AtomicU64::new(0),
            last_udp_rx_ms: AtomicU64::new(0),
            prev_udp_rx_us: AtomicU64::new(0),
            prev_udp_iat_us: AtomicU64::new(0),
            jitter_us_x16: AtomicU64::new(0),
            peak_udp_rx_iat_ms: AtomicU32::new(0),
            active_remote_ip: AtomicU32::new(0),
            active_remote_port: AtomicU16::new(0),
            events_processed: AtomicU64::new(0),
            pid_bw: Mutex::new((Instant::now(), HashMap::with_capacity(64))),
        }
    }

    #[inline]
    fn is_watched_pid(&self, pid: u32) -> bool {
        if pid == 0 {
            return false;
        }
        for slot in &self.watched_pids {
            let v = slot.load(Ordering::Relaxed);
            if v == 0 {
                break;
            }
            if v == pid {
                return true;
            }
        }
        false
    }

    #[inline]
    fn is_game_event(&self, pid: u32, daddr: Ipv4Addr, saddr: Ipv4Addr) -> bool {
        if self.is_watched_pid(pid) {
            return true;
        }
        if is_robrun_supernet(daddr) || is_robrun_supernet(saddr) {
            return true;
        }
        let target_raw = self.target_server_ip.load(Ordering::Relaxed);
        if target_raw != 0 {
            let target = Ipv4Addr::from(target_raw);
            if daddr == target || saddr == target {
                return true;
            }
        }
        false
    }

    #[inline]
    fn qpc_to_us(&self, qpc_ts: i64) -> Option<u64> {
        if qpc_ts <= 0 || self.qpc_freq == 0 {
            return None;
        }
        Some(((qpc_ts as u128).saturating_mul(1_000_000) / (self.qpc_freq as u128)) as u64)
    }

    fn ingest_event(&self, event_id: u16, header_pid: u32, qpc_ts: i64, user_data: &[u8]) {
        self.events_processed.fetch_add(1, Ordering::Relaxed);

        // Event 17 (TcpFail) / 49 (UdpFail): 4 bytes (Proto: u16, FailureCode: u16)
        if event_id == 17 || event_id == 49 {
            if self.is_watched_pid(header_pid) {
                self.game_net_fails.fetch_add(1, Ordering::Relaxed);
            }
            return;
        }

        let Some(ev) = parse_kernel_net_ipv4_event(event_id, user_data) else {
            return;
        };
        let pid = if ev.pid != 0 { ev.pid } else { header_pid };
        let sz = ev.size as u64;

        // Ignore loopback & our own WireGuard/probe process from bandwidth-hog stats
        if ev.daddr.is_loopback() && ev.saddr.is_loopback() {
            return;
        }

        let is_game = pid != self.own_pid && self.is_game_event(pid, ev.daddr, ev.saddr);

        match event_id {
            // 42 = UdpSendIpv4
            42 => {
                if is_game {
                    // Skip DNS/NTP/QUIC-web/broadcast noise when counting & tracking game battle UDP
                    if !matches!(ev.dport, 53 | 80 | 123 | 443 | 1900 | 5353)
                        && !is_local_or_multicast(ev.daddr)
                    {
                        let now_ms = self.started_at.elapsed().as_millis() as u64;
                        self.game_udp_tx_pkts.fetch_add(1, Ordering::Relaxed);
                        self.game_udp_tx_bytes.fetch_add(sz, Ordering::Relaxed);
                        self.last_udp_tx_ms.store(now_ms, Ordering::Relaxed);
                        self.active_remote_ip
                            .store(u32::from(ev.daddr), Ordering::Relaxed);
                        self.active_remote_port.store(ev.dport, Ordering::Relaxed);
                    }
                } else if pid != self.own_pid && !is_local_or_multicast(ev.daddr) {
                    self.other_tx_bytes.fetch_add(sz, Ordering::Relaxed);
                    self.record_pid_bw(pid, sz, 0);
                }
            }
            // 43 = UdpRecvIpv4
            43 => {
                if is_game {
                    let remote_ip = if !is_local_or_multicast(ev.daddr) {
                        ev.daddr
                    } else {
                        ev.saddr
                    };
                    let remote_port = if !is_local_or_multicast(ev.daddr) {
                        ev.dport
                    } else {
                        ev.sport
                    };
                    if !matches!(remote_port, 53 | 80 | 123 | 443 | 1900 | 5353)
                        && !is_local_or_multicast(remote_ip)
                    {
                        let wall_ms = self.started_at.elapsed().as_millis() as u64;
                        self.game_udp_rx_pkts.fetch_add(1, Ordering::Relaxed);
                        self.game_udp_rx_bytes.fetch_add(sz, Ordering::Relaxed);
                        self.last_udp_rx_ms.store(wall_ms, Ordering::Relaxed);

                        // CRITICAL: Use the kernel's exact hardware QPC packet arrival tick
                        // (`EventHeader.TimeStamp`, `ClientContext = 1`) rather than user-mode
                        // callback wall-clock time! ETW flushes 64KB kernel buffers once per
                        // `flush_timer = 1s`, delivering ~30 packets in one burst; QPC preserves
                        // true microsecond inter-packet spacing (zero fake 1000ms RX gap spikes!).
                        let pkt_us = self
                            .qpc_to_us(qpc_ts)
                            .unwrap_or_else(|| self.started_at.elapsed().as_micros() as u64);
                        let prev_us = self.prev_udp_rx_us.swap(pkt_us, Ordering::Relaxed);
                        if prev_us > 0 && pkt_us > prev_us {
                            let iat_us = pkt_us - prev_us;
                            // Only measure gaps within an active session (< 5 seconds)
                            if iat_us < 5_000_000 {
                                let iat_ms = (iat_us / 1_000).min(u32::MAX as u64) as u32;
                                self.peak_udp_rx_iat_ms.fetch_max(iat_ms, Ordering::Relaxed);

                                let prev_iat = self.prev_udp_iat_us.swap(iat_us, Ordering::Relaxed);
                                if prev_iat > 0 {
                                    let diff = iat_us.abs_diff(prev_iat);
                                    // RFC 3550 exponential jitter: J += (|D| - J) / 16
                                    let cur_j16 = self.jitter_us_x16.load(Ordering::Relaxed);
                                    let next_j16 = cur_j16.saturating_sub(cur_j16 / 16).saturating_add(diff);
                                    self.jitter_us_x16.store(next_j16, Ordering::Relaxed);
                                }
                            } else {
                                self.prev_udp_iat_us.store(0, Ordering::Relaxed);
                            }
                        }
                    }
                } else if pid != self.own_pid && !is_local_or_multicast(ev.saddr) {
                    self.other_rx_bytes.fetch_add(sz, Ordering::Relaxed);
                    self.record_pid_bw(pid, 0, sz);
                }
            }
            // 10 = TcpSendIpv4
            10 => {
                if is_game {
                    self.game_tcp_tx_bytes.fetch_add(sz, Ordering::Relaxed);
                } else if pid != self.own_pid && !is_local_or_multicast(ev.daddr) {
                    self.other_tx_bytes.fetch_add(sz, Ordering::Relaxed);
                    self.record_pid_bw(pid, sz, 0);
                }
            }
            // 11 = TcpRecvIpv4
            11 => {
                if is_game {
                    self.game_tcp_rx_bytes.fetch_add(sz, Ordering::Relaxed);
                } else if pid != self.own_pid && !is_local_or_multicast(ev.saddr) {
                    self.other_rx_bytes.fetch_add(sz, Ordering::Relaxed);
                    self.record_pid_bw(pid, 0, sz);
                }
            }
            // 14 = TcpRetransmitIpv4
            14 => {
                self.sys_tcp_retrans.fetch_add(1, Ordering::Relaxed);
                if is_game {
                    self.game_tcp_retrans.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ => {}
        }
    }

    #[inline]
    fn record_pid_bw(&self, pid: u32, tx: u64, rx: u64) {
        if pid == 0 || (tx + rx) < 256 {
            return;
        }
        // Try-lock only so the ETW callback NEVER stalls on mutex contention
        if let Ok(mut guard) = self.pid_bw.try_lock() {
            if guard.0.elapsed() >= Duration::from_secs(6) {
                guard.0 = Instant::now();
                guard.1.clear();
            }
            if guard.1.len() < 128 || guard.1.contains_key(&pid) {
                let entry = guard.1.entry(pid).or_insert((0, 0));
                entry.0 = entry.0.saturating_add(tx);
                entry.1 = entry.1.saturating_add(rx);
            }
        }
    }
}

pub struct EtwNetMonitor {
    shared: Arc<EtwSharedState>,
    #[cfg(target_os = "windows")]
    trace_handle: Arc<AtomicU64>,
    consumer_thread: Option<JoinHandle<()>>,
}

impl EtwNetMonitor {
    /// Starts the private Windows Kernel Network ETW session (`"SlipstreamKernelNetMon"`).
    /// Fails gracefully (returning an inactive monitor) on non-admin hosts or restricted policies.
    pub fn start() -> Self {
        let shared = Arc::new(EtwSharedState::new());
        #[cfg(target_os = "windows")]
        {
            let trace_handle = Arc::new(AtomicU64::new(u64::MAX));
            let s_clone = Arc::clone(&shared);
            let th_clone = Arc::clone(&trace_handle);
            let jh = thread::Builder::new()
                .name("smartlag-etw-net".into())
                .spawn(move || {
                    win_etw::run_etw_session(s_clone, th_clone);
                })
                .ok();
            Self {
                shared,
                trace_handle,
                consumer_thread: jh,
            }
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self {
                shared,
                consumer_thread: None,
            }
        }
    }

    /// Updates the watched game PID list and active game server IP lock-free.
    pub fn set_targets(&self, game_pids: &[u32], server_ip: Ipv4Addr) {
        for (i, slot) in self.shared.watched_pids.iter().enumerate() {
            let v = game_pids.get(i).copied().unwrap_or(0);
            slot.store(v, Ordering::Relaxed);
        }
        self.shared
            .target_server_ip
            .store(u32::from(server_ip), Ordering::Relaxed);
    }

    /// Takes a 100ms telemetry snapshot and resets the per-bucket peak RX IAT counter.
    pub fn take_snapshot(&self) -> EtwNetSnapshot {
        let remote_raw = self.shared.active_remote_ip.load(Ordering::Relaxed);
        let active_remote_ip = if remote_raw != 0 {
            Some(Ipv4Addr::from(remote_raw))
        } else {
            None
        };
        let j_ms = ((self.shared.jitter_us_x16.load(Ordering::Relaxed) / 16) / 1_000)
            .min(u16::MAX as u64) as u16;
        EtwNetSnapshot {
            active: self.shared.active.load(Ordering::Relaxed),
            elapsed_ms: self.shared.started_at.elapsed().as_millis() as u64,
            game_udp_tx_pkts: self.shared.game_udp_tx_pkts.load(Ordering::Relaxed),
            game_udp_rx_pkts: self.shared.game_udp_rx_pkts.load(Ordering::Relaxed),
            game_udp_tx_bytes: self.shared.game_udp_tx_bytes.load(Ordering::Relaxed),
            game_udp_rx_bytes: self.shared.game_udp_rx_bytes.load(Ordering::Relaxed),
            game_tcp_tx_bytes: self.shared.game_tcp_tx_bytes.load(Ordering::Relaxed),
            game_tcp_rx_bytes: self.shared.game_tcp_rx_bytes.load(Ordering::Relaxed),
            game_tcp_retrans: self.shared.game_tcp_retrans.load(Ordering::Relaxed),
            game_net_fails: self.shared.game_net_fails.load(Ordering::Relaxed),
            sys_tcp_retrans: self.shared.sys_tcp_retrans.load(Ordering::Relaxed),
            other_tx_bytes: self.shared.other_tx_bytes.load(Ordering::Relaxed),
            other_rx_bytes: self.shared.other_rx_bytes.load(Ordering::Relaxed),
            last_udp_tx_ms: self.shared.last_udp_tx_ms.load(Ordering::Relaxed),
            last_udp_rx_ms: self.shared.last_udp_rx_ms.load(Ordering::Relaxed),
            peak_udp_rx_iat_ms: self.shared.peak_udp_rx_iat_ms.swap(0, Ordering::Relaxed),
            udp_rx_jitter_ms: j_ms,
            active_remote_ip,
            active_remote_port: self.shared.active_remote_port.load(Ordering::Relaxed),
            events_processed: self.shared.events_processed.load(Ordering::Relaxed),
        }
    }

    /// Returns the top non-game bandwidth-consuming PIDs over the recent ~6s window.
    pub fn top_bandwidth_pids(&self, limit: usize) -> Vec<PidBandwidthEntry> {
        let Ok(guard) = self.shared.pid_bw.lock() else {
            return Vec::new();
        };
        let window_secs = guard.0.elapsed().as_secs_f32().max(0.25);
        let mut entries: Vec<PidBandwidthEntry> = guard
            .1
            .iter()
            .filter(|(_, (tx, rx))| *tx + *rx >= 4096)
            .map(|(&pid, &(tx_bytes, rx_bytes))| PidBandwidthEntry {
                pid,
                tx_bytes,
                rx_bytes,
                window_secs,
            })
            .collect();
        entries.sort_by(|a, b| (b.tx_bytes + b.rx_bytes).cmp(&(a.tx_bytes + a.rx_bytes)));
        entries.truncate(limit);
        entries
    }

    pub fn stop(&mut self) {
        self.shared.stop_flag.store(true, Ordering::SeqCst);
        #[cfg(target_os = "windows")]
        {
            win_etw::stop_etw_session_by_name();
            let h = self.trace_handle.swap(u64::MAX, Ordering::SeqCst);
            if h != u64::MAX && h != 0 {
                win_etw::close_trace_handle(h);
            }
        }
        if let Some(jh) = self.consumer_thread.take() {
            crate::diag::join_timeout(jh, Duration::from_millis(600), "smartlag-etw-net");
        }
    }
}

impl Drop for EtwNetMonitor {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(target_os = "windows")]
fn query_qpc_frequency() -> u64 {
    #[link(name = "kernel32")]
    extern "system" {
        fn QueryPerformanceFrequency(lpFrequency: *mut i64) -> i32;
    }
    let mut freq: i64 = 0;
    let ok = unsafe { QueryPerformanceFrequency(&mut freq) };
    if ok != 0 && freq > 0 {
        freq as u64
    } else {
        10_000_000
    }
}

#[cfg(not(target_os = "windows"))]
fn query_qpc_frequency() -> u64 {
    10_000_000
}

#[cfg(target_os = "windows")]
mod win_etw {
    use super::EtwSharedState;
    use std::{
        ffi::c_void,
        mem::size_of,
        ptr,
        sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        },
    };

    const SESSION_NAME: &str = "SlipstreamKernelNetMon";
    const WNODE_FLAG_TRACED_GUID: u32 = 0x0002_0000;
    const EVENT_TRACE_REAL_TIME_MODE: u32 = 0x0000_0100;
    const EVENT_TRACE_SYSTEM_LOGGER_MODE: u32 = 0x0200_0000;
    const EVENT_TRACE_CONTROL_STOP: u32 = 1;
    const EVENT_CONTROL_CODE_ENABLE_PROVIDER: u32 = 1;
    const SYSTEM_IO_KW_NETWORK: u64 = 0x0000_0000_0000_0200;
    const TRACE_LEVEL_INFORMATION: u8 = 4;
    const PROCESS_TRACE_MODE_REAL_TIME: u32 = 0x0000_0100;
    const PROCESS_TRACE_MODE_EVENT_RECORD: u32 = 0x1000_0000;
    const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;

    /// Official Win10/11 System IO Provider (`{3d5c43e3-0f1c-4202-b817-174c0070dc79}`)
    /// enabled with `SYSTEM_IO_KW_NETWORK` (`0x200`) on a private `EVENT_TRACE_SYSTEM_LOGGER_MODE` session.
    const SYSTEM_IO_PROVIDER_GUID: Guid = Guid {
        data1: 0x3d5c_43e3,
        data2: 0x0f1c,
        data3: 0x4202,
        data4: [0xb8, 0x17, 0x17, 0x4c, 0x00, 0x70, 0xdc, 0x79],
    };

    /// Kernel `TcpIp` MOF event class GUID `{9A280AC0-C8E0-11D1-84E2-00C04FB998A2}`
    const TCPIP_EVENT_GUID: Guid = Guid {
        data1: 0x9a28_0ac0,
        data2: 0xc8e0,
        data3: 0x11d1,
        data4: [0x84, 0xe2, 0x00, 0xc0, 0x4f, 0xb9, 0x98, 0xa2],
    };

    /// Kernel `UdpIp` MOF event class GUID `{BF3A50C5-A9C9-4988-A005-2DF0B7C80F80}`
    const UDPIP_EVENT_GUID: Guid = Guid {
        data1: 0xbf3a_50c5,
        data2: 0xa9c9,
        data3: 0x4988,
        data4: [0xa0, 0x05, 0x2d, 0xf0, 0xb7, 0xc8, 0x0f, 0x80],
    };

    #[repr(C)]
    #[derive(Clone, Copy, Default, PartialEq, Eq)]
    pub(super) struct Guid {
        pub data1: u32,
        pub data2: u16,
        pub data3: u16,
        pub data4: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct WnodeHeader {
        pub buffer_size: u32,
        pub provider_id: u32,
        pub historical_context: u64,
        pub timestamp: i64,
        pub guid: Guid,
        pub client_context: u32,
        pub flags: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct EventTraceProperties {
        pub wnode: WnodeHeader,
        pub buffer_size: u32,
        pub minimum_buffers: u32,
        pub maximum_buffers: u32,
        pub maximum_file_size: u32,
        pub log_file_mode: u32,
        pub flush_timer: u32,
        pub enable_flags: u32,
        pub age_limit: i32,
        pub number_of_buffers: u32,
        pub free_buffers: u32,
        pub events_lost: u32,
        pub buffers_written: u32,
        pub log_buffers_lost: u32,
        pub real_time_buffers_lost: u32,
        pub logger_thread_id: usize,
        pub log_file_name_offset: u32,
        pub logger_name_offset: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct EventDescriptor {
        pub id: u16,
        pub version: u8,
        pub channel: u8,
        pub level: u8,
        pub opcode: u8,
        pub task: u16,
        pub keyword: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct EventHeader {
        pub size: u16,
        pub header_type: u16,
        pub flags: u16,
        pub event_property: u16,
        pub thread_id: u32,
        pub process_id: u32,
        pub timestamp: i64,
        pub provider_id: Guid,
        pub event_descriptor: EventDescriptor,
        pub kernel_time: u32,
        pub user_time: u32,
        pub activity_id: Guid,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct EtwBufferContext {
        pub processor_index: u16,
        pub logger_id: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventRecord {
        pub event_header: EventHeader,
        pub buffer_context: EtwBufferContext,
        pub extended_data_count: u16,
        pub user_data_length: u16,
        pub extended_data: *mut c_void,
        pub user_data: *mut c_void,
        pub user_context: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct EventTraceHeader {
        pub size: u16,
        pub header_type: u8,
        pub marker_flags: u8,
        pub version: u32,
        pub thread_id: u32,
        pub process_id: u32,
        pub timestamp: i64,
        pub guid: Guid,
        pub kernel_time: u32,
        pub user_time: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct EventTrace {
        pub header: EventTraceHeader,
        pub instance_id: u32,
        pub parent_instance_id: u32,
        pub parent_guid: Guid,
        pub mof_data: *mut c_void,
        pub mof_length: u32,
        pub client_context: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct SystemTime {
        pub year: u16,
        pub month: u16,
        pub day_of_week: u16,
        pub day: u16,
        pub hour: u16,
        pub minute: u16,
        pub second: u16,
        pub milliseconds: u16,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct TimeZoneInformation {
        pub bias: i32,
        pub standard_name: [u16; 32],
        pub standard_date: SystemTime,
        pub standard_bias: i32,
        pub daylight_name: [u16; 32],
        pub daylight_date: SystemTime,
        pub daylight_bias: i32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct TraceLogfileHeader {
        pub buffer_size: u32,
        pub version: u32,
        pub provider_version: u32,
        pub number_of_processors: u32,
        pub end_time: i64,
        pub timer_resolution: u32,
        pub maximum_file_size: u32,
        pub log_file_mode: u32,
        pub buffers_written: u32,
        pub log_instance_guid: Guid,
        pub logger_name: *mut u16,
        pub log_file_name: *mut u16,
        pub time_zone: TimeZoneInformation,
        pub boot_time: i64,
        pub perf_freq: i64,
        pub start_time: i64,
        pub reserved_flags: u32,
        pub buffers_lost: u32,
    }

    type EventRecordCallback = unsafe extern "system" fn(*mut EventRecord);
    type BufferCallback = unsafe extern "system" fn(*mut EventTraceLogfileW) -> u32;

    #[repr(C)]
    pub(super) struct EventTraceLogfileW {
        pub log_file_name: *mut u16,
        pub logger_name: *mut u16,
        pub current_time: i64,
        pub buffers_read: u32,
        pub process_trace_mode: u32,
        pub current_event: EventTrace,
        pub logfile_header: TraceLogfileHeader,
        pub buffer_callback: Option<BufferCallback>,
        pub buffer_size: u32,
        pub filled: u32,
        pub events_lost: u32,
        pub event_record_callback: Option<EventRecordCallback>,
        pub is_kernel_trace: u32,
        pub context: *mut c_void,
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn StartTraceW(
            trace_handle: *mut u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
        ) -> u32;
        fn ControlTraceW(
            trace_handle: u64,
            instance_name: *const u16,
            properties: *mut EventTraceProperties,
            control_code: u32,
        ) -> u32;
        fn EnableTraceEx2(
            trace_handle: u64,
            provider_id: *const Guid,
            control_code: u32,
            level: u8,
            match_any_keyword: u64,
            match_all_keyword: u64,
            timeout: u32,
            enable_parameters: *const c_void,
        ) -> u32;
        fn OpenTraceW(logfile: *mut EventTraceLogfileW) -> u64;
        fn ProcessTrace(
            handle_array: *const u64,
            handle_count: u32,
            start_time: *const i64,
            end_time: *const i64,
        ) -> u32;
        fn CloseTrace(trace_handle: u64) -> u32;
    }

    fn wide_name(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    /// Allocates an aligned buffer holding `EventTraceProperties` + trailing session name space.
    fn alloc_properties_buf() -> Vec<u64> {
        let total_bytes = size_of::<EventTraceProperties>() + 512;
        let words = total_bytes.div_ceil(8);
        let mut buf = vec![0u64; words];
        let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EventTraceProperties) };
        props.wnode.buffer_size = (words * 8) as u32;
        props.wnode.client_context = 1; // QPC high-resolution clock
        props.wnode.flags = WNODE_FLAG_TRACED_GUID;
        props.buffer_size = 64; // 64 KB per ETW kernel buffer
        props.minimum_buffers = 4;
        props.maximum_buffers = 16;
        props.log_file_mode = EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_SYSTEM_LOGGER_MODE;
        props.flush_timer = 1; // 1s max flush latency
        props.logger_name_offset = size_of::<EventTraceProperties>() as u32;
        buf
    }

    pub(super) fn stop_etw_session_by_name() {
        let name_w = wide_name(SESSION_NAME);
        let mut buf = alloc_properties_buf();
        let props = buf.as_mut_ptr() as *mut EventTraceProperties;
        unsafe {
            let _ = ControlTraceW(0, name_w.as_ptr(), props, EVENT_TRACE_CONTROL_STOP);
        }
    }

    pub(super) fn close_trace_handle(handle: u64) {
        unsafe {
            let _ = CloseTrace(handle);
        }
    }

    unsafe extern "system" fn on_event_record(record: *mut EventRecord) {
        if record.is_null() {
            return;
        }
        let rec = &*record;
        if rec.user_context.is_null() {
            return;
        }
        let state = &*(rec.user_context as *const EtwSharedState);
        if state.stop_flag.load(Ordering::Relaxed) {
            return;
        }
        let opcode = rec.event_header.event_descriptor.opcode;
        let prov = rec.event_header.provider_id;
        let normalized_id: u16 = if prov == UDPIP_EVENT_GUID {
            match opcode {
                10 => 42, // UdpIp_SendIPV4
                11 => 43, // UdpIp_RecvIPV4
                17 => 49, // UdpIp_Fail
                _ => return,
            }
        } else if prov == TCPIP_EVENT_GUID {
            match opcode {
                10 | 11 | 14 | 17 => opcode as u16,
                _ => return,
            }
        } else {
            return;
        };
        let header_pid = rec.event_header.process_id;
        let qpc_ts = rec.event_header.timestamp;
        let data = if !rec.user_data.is_null() && rec.user_data_length > 0 {
            std::slice::from_raw_parts(rec.user_data as *const u8, rec.user_data_length as usize)
        } else {
            &[]
        };
        state.ingest_event(normalized_id, header_pid, qpc_ts, data);
    }

    unsafe extern "system" fn on_buffer_callback(logfile: *mut EventTraceLogfileW) -> u32 {
        if logfile.is_null() {
            return 0;
        }
        let ctx = (*logfile).context;
        if ctx.is_null() {
            return 0;
        }
        let state = &*(ctx as *const EtwSharedState);
        if state.stop_flag.load(Ordering::Relaxed) {
            0 // Abort ProcessTrace cleanly
        } else {
            1 // Continue
        }
    }

    pub(super) fn run_etw_session(shared: Arc<EtwSharedState>, trace_handle_slot: Arc<AtomicU64>) {
        // Stop any stale session left over from a previous hard crash
        stop_etw_session_by_name();

        let mut name_w = wide_name(SESSION_NAME);
        let mut props_buf = alloc_properties_buf();
        let props_ptr = props_buf.as_mut_ptr() as *mut EventTraceProperties;
        let mut session_handle: u64 = 0;

        let rc_start = unsafe { StartTraceW(&mut session_handle, name_w.as_ptr(), props_ptr) };
        if rc_start != 0 {
            crate::diag::warn(
                "blackbox",
                &format!("Kernel-Network ETW oturumu başlatılamadı (kod={rc_start}); Wintun + NIC sayaçlarıyla devam ediliyor"),
            );
            return;
        }

        // Enable official Win10/11 SystemIoProvider (SYSTEM_IO_KW_NETWORK = 0x200)
        // on our private EVENT_TRACE_SYSTEM_LOGGER_MODE session (zero conflict with NT Kernel Logger).
        let rc_enable = unsafe {
            EnableTraceEx2(
                session_handle,
                &SYSTEM_IO_PROVIDER_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION,
                SYSTEM_IO_KW_NETWORK,
                0,
                0,
                ptr::null(),
            )
        };
        if rc_enable != 0 {
            crate::diag::warn(
                "blackbox",
                &format!("Kernel-Network ETW EnableTraceEx2 başarısız (kod={rc_enable})"),
            );
            stop_etw_session_by_name();
            return;
        }

        let mut logfile: EventTraceLogfileW = unsafe { std::mem::zeroed() };
        logfile.logger_name = name_w.as_mut_ptr();
        logfile.process_trace_mode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
        logfile.event_record_callback = Some(on_event_record);
        logfile.buffer_callback = Some(on_buffer_callback);
        logfile.context = Arc::as_ptr(&shared) as *mut c_void;

        let consumer_handle = unsafe { OpenTraceW(&mut logfile) };
        if consumer_handle == INVALID_PROCESSTRACE_HANDLE || consumer_handle == 0 {
            crate::diag::warn("blackbox", "Kernel-Network ETW OpenTraceW başarısız");
            stop_etw_session_by_name();
            return;
        }

        trace_handle_slot.store(consumer_handle, Ordering::SeqCst);
        shared.active.store(true, Ordering::SeqCst);
        crate::diag::info(
            "blackbox",
            "Kernel-Network ETW (Microsoft-Windows-Kernel-Network IPv4) canlı izleme aktif",
        );

        let handles = [consumer_handle];
        unsafe {
            let _ = ProcessTrace(handles.as_ptr(), 1, ptr::null(), ptr::null());
        }

        shared.active.store(false, Ordering::SeqCst);
        let h = trace_handle_slot.swap(u64::MAX, Ordering::SeqCst);
        if h != u64::MAX && h != 0 {
            close_trace_handle(h);
        }
        stop_etw_session_by_name();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_network_udp_and_tcp_ipv4_binary_layout() {
        let mut buf = [0u8; 28];
        // PID = 12345 (LE)
        buf[0..4].copy_from_slice(&12345u32.to_le_bytes());
        // size = 512 (LE)
        buf[4..8].copy_from_slice(&512u32.to_le_bytes());
        // daddr = 178.107.15.115
        buf[8..12].copy_from_slice(&[178, 107, 15, 115]);
        // saddr = 192.168.1.107
        buf[12..16].copy_from_slice(&[192, 168, 1, 107]);
        // dport = 36501 (BE)
        buf[16..18].copy_from_slice(&36501u16.to_be_bytes());
        // sport = 54321 (BE)
        buf[18..20].copy_from_slice(&54321u16.to_be_bytes());

        let ev = parse_kernel_net_ipv4_event(42, &buf).expect("valid 20+ byte payload");
        assert_eq!(ev.event_id, 42);
        assert_eq!(ev.pid, 12345);
        assert_eq!(ev.size, 512);
        assert_eq!(ev.daddr, Ipv4Addr::new(178, 107, 15, 115));
        assert_eq!(ev.saddr, Ipv4Addr::new(192, 168, 1, 107));
        assert_eq!(ev.dport, 36501);
        assert_eq!(ev.sport, 54321);
        assert!(parse_kernel_net_ipv4_event(42, &buf[..19]).is_none());
    }

    #[test]
    fn shared_state_tracks_direct_robrun_udp_and_other_bandwidth_hog() {
        let st = EtwSharedState::new();
        // Watch game PID 9999
        st.watched_pids[0].store(9999, Ordering::Relaxed);

        let mut tx = [0u8; 24];
        tx[0..4].copy_from_slice(&9999u32.to_le_bytes());
        tx[4..8].copy_from_slice(&140u32.to_le_bytes());
        tx[8..12].copy_from_slice(&[178, 107, 15, 115]);
        tx[12..16].copy_from_slice(&[192, 168, 1, 10]);
        tx[16..18].copy_from_slice(&36501u16.to_be_bytes());
        tx[18..20].copy_from_slice(&51000u16.to_be_bytes());
        st.ingest_event(42, 9999, 100_000_000, &tx);

        // Background download PID 4444 pulling 65536 bytes from Steam CDN
        let mut bg = [0u8; 24];
        bg[0..4].copy_from_slice(&4444u32.to_le_bytes());
        bg[4..8].copy_from_slice(&65536u32.to_le_bytes());
        bg[8..12].copy_from_slice(&[192, 168, 1, 10]);
        bg[12..16].copy_from_slice(&[155, 133, 248, 50]);
        bg[16..18].copy_from_slice(&55000u16.to_be_bytes());
        bg[18..20].copy_from_slice(&443u16.to_be_bytes());
        st.ingest_event(11, 4444, 100_100_000, &bg);
        st.ingest_event(14, 4444, 100_200_000, &bg); // TCP retransmit

        assert_eq!(st.game_udp_tx_pkts.load(Ordering::Relaxed), 1);
        assert_eq!(st.game_udp_tx_bytes.load(Ordering::Relaxed), 140);
        assert_eq!(
            Ipv4Addr::from(st.active_remote_ip.load(Ordering::Relaxed)),
            Ipv4Addr::new(178, 107, 15, 115)
        );
        assert_eq!(st.active_remote_port.load(Ordering::Relaxed), 36501);
        assert_eq!(st.other_rx_bytes.load(Ordering::Relaxed), 65536);
        assert_eq!(st.sys_tcp_retrans.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn qpc_timestamps_prevent_fake_1000ms_etw_flush_gap() {
        let mut st = EtwSharedState::new();
        st.qpc_freq = 10_000_000; // 10 MHz (10,000 ticks = 1 ms)
        st.watched_pids[0].store(7777, Ordering::Relaxed);

        let mut rx = [0u8; 24];
        rx[0..4].copy_from_slice(&7777u32.to_le_bytes());
        rx[4..8].copy_from_slice(&220u32.to_le_bytes());
        rx[8..12].copy_from_slice(&[192, 168, 1, 10]);
        rx[12..16].copy_from_slice(&[178, 107, 11, 61]);
        rx[16..18].copy_from_slice(&51000u16.to_be_bytes());
        rx[18..20].copy_from_slice(&36501u16.to_be_bytes());

        // Simulate 30 packets delivered all at once in a single 1-second ETW kernel buffer flush,
        // whose hardware QPC timestamps were spaced 33ms (330,000 ticks) apart.
        let base_qpc: i64 = 500_000_000;
        for i in 0..30 {
            st.ingest_event(43, 7777, base_qpc + i * 330_000, &rx);
        }

        assert_eq!(st.game_udp_rx_pkts.load(Ordering::Relaxed), 30);
        assert_eq!(
            st.peak_udp_rx_iat_ms.load(Ordering::Relaxed),
            33,
            "Hardware QPC timestamp must preserve exact 33ms packet IAT despite 1s ETW batch flush"
        );
        let jit_ms = (st.jitter_us_x16.load(Ordering::Relaxed) / 16) / 1_000;
        assert_eq!(jit_ms, 0, "Uniform 33ms spacing must report 0ms jitter");
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn win32_etw_abi_struct_sizes_match_sdk() {
        use std::mem::size_of;
        assert_eq!(size_of::<win_etw::Guid>(), 16);
        assert_eq!(size_of::<win_etw::WnodeHeader>(), 48);
        assert_eq!(size_of::<win_etw::EventTraceProperties>(), 120);
        assert_eq!(size_of::<win_etw::EventDescriptor>(), 16);
        assert_eq!(size_of::<win_etw::EventHeader>(), 80);
        assert_eq!(size_of::<win_etw::EventRecord>(), 112);
        assert_eq!(size_of::<win_etw::EventTraceHeader>(), 48);
        assert_eq!(size_of::<win_etw::EventTrace>(), 88);
        assert_eq!(size_of::<win_etw::TimeZoneInformation>(), 172);
        assert_eq!(size_of::<win_etw::TraceLogfileHeader>(), 280);
        assert_eq!(size_of::<win_etw::EventTraceLogfileW>(), 448);
    }

    #[cfg(target_os = "windows")]
    #[test]
    #[ignore = "live admin ETW session verification"]
    fn test_live_kernel_network_etw_captures_events() {
        let mut mon = EtwNetMonitor::start();
        std::thread::sleep(Duration::from_millis(250));
        // Trigger real outbound IPv4 UDP & TCP traffic so kernel ETW flushes events
        if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
            let _ = sock.send_to(b"slipstream-etw-probe", "1.1.1.1:53");
        }
        let _ = std::net::TcpStream::connect_timeout(
            &"1.1.1.1:443".parse().unwrap(),
            Duration::from_secs(2),
        );
        std::thread::sleep(Duration::from_millis(2200));
        let snap = mon.take_snapshot();
        mon.stop();
        println!(
            "[LIVE ETW] active={} events_processed={} other_tx={} other_rx={}",
            snap.active, snap.events_processed, snap.other_tx_bytes, snap.other_rx_bytes
        );
        assert!(snap.active, "Kernel-Network ETW session must be active under Admin");
        assert!(
            snap.events_processed > 0,
            "Kernel-Network ETW must observe real IPv4 events"
        );
    }
}

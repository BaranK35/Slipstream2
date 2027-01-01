//! Full-Stack Hardware, Modem/Router, Multi-Hop ISP, Kernel Stack & OS Forensic Telemetry (`sys_telemetry.rs`).
//!
//! 100% Anti-Cheat Safe — ZERO `OpenProcess` calls on game processes!
//! Uses read-only Windows Kernel & IP Helper APIs:
//! - `GetIpForwardTable2`: discovers local Modem / Default Gateway IP (`192.168.x.1`).
//! - `IcmpSendEcho2Ex` (TTL 2..4): discovers first public ISP BRAS / OLT / DSLAM hop.
//! - `GetIfEntry2` (`MIB_IF_ROW2`): 10Hz physical NIC RX/TX Kbps, link speed, Wi-Fi vs Ethernet,
//!   and hardware `InErrors` / `InDiscards` / `OutErrors` / `OutDiscards` deltas.
//! - `GetTcpStatisticsEx` & `GetUdpStatisticsEx`: 10Hz kernel IPv4 `TcpRetransSegs`,
//!   `UdpInErrors` (kernel socket buffer overflows), and `UdpNoPorts` deltas.
//! - `GetSystemTimes`: 10Hz system-wide CPU %.
//! - `NtQuerySystemInformation(SystemProcessInformation = 5)`: zero-handle game CPU %,
//!   Working Set MB, thread count, page-fault delta, AND Top 6 CPU/RAM processes + PID name map.
//! - `CallNtPowerInformation(ProcessorInformation)`: live CPU MHz vs Max MHz thermal-throttle check.
//! - `netsh wlan show interfaces` (cached once if Wi-Fi): Signal %, Band/Channel, Radio & Link Rate.
//! - Slipstream internal runtime state snapshot (DPI mode/stats, DNS Shield stats, active interfaces).

use crate::diag::CmdTimeout;
use crate::smart_lag::etw_net::PidBandwidthEntry;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    process::Command,
    sync::{Mutex, OnceLock},
};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Snapshot of Slipstream's own DPI/DNS/Config state published by `main.rs`/`engine.rs`
/// so every Blackbox report proves exact Slipstream configuration without any guesswork.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct SlipstreamRuntimeDiag {
    pub dpi_enabled: bool,
    pub dpi_mode: String, // "WinDivert" | "UserProxy" | "Off"
    pub manage_dns: bool,
    pub doh_provider: String,
    pub gaming_mode: bool,
    pub smart_lag_enabled: bool,
    pub smart_lag_robrun_only: bool,
    pub smart_lag_eu_lock: bool,
    pub hostlist_count: usize,
    pub custom_exes: Vec<String>,
    pub dpi_packets_intercepted: u64,
    pub dpi_packets_desynced: u64,
    pub dpi_packets_bypassed: u64,
    pub dpi_errors: u64,
    pub dpi_send_errors: u64,
    pub dns_packets_seen: u64,
    pub dns_poisoned_intercepted: u64,
}

static SLIPSTREAM_DIAG_PROVIDER: OnceLock<Mutex<Option<Box<dyn Fn() -> SlipstreamRuntimeDiag + Send + Sync>>>> =
    OnceLock::new();

pub fn register_slipstream_diag_provider<F>(f: F)
where
    F: Fn() -> SlipstreamRuntimeDiag + Send + Sync + 'static,
{
    let lock = SLIPSTREAM_DIAG_PROVIDER.get_or_init(|| Mutex::new(None));
    if let Ok(mut g) = lock.lock() {
        *g = Some(Box::new(f));
    }
}

pub fn capture_slipstream_diag() -> SlipstreamRuntimeDiag {
    SLIPSTREAM_DIAG_PROVIDER
        .get()
        .and_then(|l| l.lock().ok())
        .and_then(|g| g.as_ref().map(|f| f()))
        .unwrap_or_default()
}

/// Physical NIC metadata & cumulative hardware counters from `GetIfEntry2`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NicCounterSnapshot {
    pub if_index: u32,
    pub alias: String,
    pub description: String,
    pub is_wifi: bool,
    pub mtu: u32,
    pub link_speed_mbps: u64,
    pub in_octets: u64,
    pub out_octets: u64,
    pub in_errors: u64,
    pub in_discards: u64,
    pub out_errors: u64,
    pub out_discards: u64,
}

/// Kernel IPv4 TCP/UDP stack cumulative counters (`GetTcpStatisticsEx` / `GetUdpStatisticsEx`).
#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct KernelIpStackCounters {
    pub tcp_retrans_segs: u32,
    pub tcp_in_errs: u32,
    pub udp_in_errors: u32,
    pub udp_no_ports: u32,
}

/// Static + live modem/NIC/Wi-Fi/CPU environment snapshot included in every Blackbox report.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct HostEnvironmentSnapshot {
    pub default_gateway_ip: Option<String>,
    pub isp_public_hop_ip: Option<String>,
    pub isp_public_hop_ttl: Option<u8>,
    pub nic_alias: String,
    pub nic_description: String,
    pub nic_media: String, // "Ethernet" | "Wi-Fi" | "Bilinmiyor"
    pub nic_link_mbps: u64,
    pub nic_mtu: u32,
    #[serde(default)]
    pub nic_interrupt_moderation: String,
    pub wifi_details: Option<String>,
    pub cpu_current_mhz: u32,
    pub cpu_max_mhz: u32,
    pub cpu_throttled: bool,
    pub interfaces_summary: Vec<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ProcessForensicRow {
    pub pid: u32,
    pub name: String,
    pub cpu_pct: f32,
    pub ram_mb: u32,
    pub threads: u32,
    pub page_faults: u32,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BandwidthHogRow {
    pub pid: u32,
    pub name: String,
    pub tx_kbps: u32,
    pub rx_kbps: u32,
}

#[derive(Clone, Copy, Debug, Default)]
#[allow(dead_code)]
pub struct GameProcessSample {
    pub cpu_pct: u8,
    pub ram_mb: u32,
    pub threads: u16,
    pub page_faults_delta: u32,
}

/// Stateful 10Hz sampler computing deltas for NIC Kbps/drops, kernel stack drops,
/// system CPU %, and anti-cheat-safe game process CPU/RAM/page-faults.
pub struct SysTelemetrySampler {
    physical_if_index: u32,
    prev_nic: Option<NicCounterSnapshot>,
    prev_stack: Option<KernelIpStackCounters>,
    prev_sys_times: Option<(u64, u64, u64)>, // (idle, kernel, user)
    prev_proc_cpu: HashMap<u32, (u64, u32)>, // pid -> (kernel+user 100ns, page_faults)
    last_proc_scan: std::time::Instant,
    last_game_sample: GameProcessSample,
    last_top_procs: Vec<ProcessForensicRow>,
    pid_name_cache: HashMap<u32, String>,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SysTickDelta {
    pub nic_rx_kbps: u32,
    pub nic_tx_kbps: u32,
    pub nic_drop_delta: u16,
    pub udp_err_delta: u16,
    pub tcp_retrans_delta: u16,
    pub sys_cpu_pct: u8,
    pub game_cpu_pct: u8,
    pub game_ram_mb: u32,
    pub game_pf_delta: u32,
}

impl SysTelemetrySampler {
    pub fn new(physical_if_index: u32) -> Self {
        let prev_nic = query_nic_counters(physical_if_index);
        let prev_stack = query_kernel_ip_stack();
        let prev_sys_times = query_system_cpu_times();
        Self {
            physical_if_index,
            prev_nic,
            prev_stack,
            prev_sys_times,
            prev_proc_cpu: HashMap::with_capacity(256),
            last_proc_scan: std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(2))
                .unwrap_or_else(std::time::Instant::now),
            last_game_sample: GameProcessSample::default(),
            last_top_procs: Vec::new(),
            pid_name_cache: HashMap::with_capacity(256),
        }
    }

    /// Samples 100ms deltas. Process table (`NtQuerySystemInformation`) runs every 1.0s
    /// to keep CPU overhead near 0.05%.
    pub fn sample_tick(&mut self, dt_ms: u64, game_pids: &[u32]) -> SysTickDelta {
        let dt_ms = dt_ms.max(20);
        let mut out = SysTickDelta::default();

        // 1. Physical NIC hardware counters (GetIfEntry2)
        if let Some(cur_nic) = query_nic_counters(self.physical_if_index) {
            if let Some(ref prev) = self.prev_nic {
                let d_rx_bytes = cur_nic.in_octets.saturating_sub(prev.in_octets);
                let d_tx_bytes = cur_nic.out_octets.saturating_sub(prev.out_octets);
                // Convert bytes over dt_ms -> Kbps (kilobits per second): bytes * 8 / dt_ms
                out.nic_rx_kbps = ((d_rx_bytes.saturating_mul(8)) / dt_ms).min(u32::MAX as u64) as u32;
                out.nic_tx_kbps = ((d_tx_bytes.saturating_mul(8)) / dt_ms).min(u32::MAX as u64) as u32;

                let drops = cur_nic
                    .in_errors
                    .saturating_sub(prev.in_errors)
                    .saturating_add(cur_nic.in_discards.saturating_sub(prev.in_discards))
                    .saturating_add(cur_nic.out_errors.saturating_sub(prev.out_errors))
                    .saturating_add(cur_nic.out_discards.saturating_sub(prev.out_discards));
                out.nic_drop_delta = drops.min(u16::MAX as u64) as u16;
            }
            self.prev_nic = Some(cur_nic);
        }

        // 2. Kernel IPv4 TCP/UDP stack error & retransmit deltas
        if let Some(cur_st) = query_kernel_ip_stack() {
            if let Some(prev_st) = self.prev_stack {
                out.udp_err_delta = cur_st
                    .udp_in_errors
                    .wrapping_sub(prev_st.udp_in_errors)
                    .min(u16::MAX as u32) as u16;
                out.tcp_retrans_delta = cur_st
                    .tcp_retrans_segs
                    .wrapping_sub(prev_st.tcp_retrans_segs)
                    .min(u16::MAX as u32) as u16;
            }
            self.prev_stack = Some(cur_st);
        }

        // 3. System CPU % (GetSystemTimes)
        if let Some(cur_cpu) = query_system_cpu_times() {
            if let Some(prev_cpu) = self.prev_sys_times {
                let d_idle = cur_cpu.0.saturating_sub(prev_cpu.0);
                let d_kern = cur_cpu.1.saturating_sub(prev_cpu.1);
                let d_user = cur_cpu.2.saturating_sub(prev_cpu.2);
                let total = d_kern.saturating_add(d_user);
                if total > 0 {
                    let busy = total.saturating_sub(d_idle);
                    out.sys_cpu_pct = ((busy.saturating_mul(100)) / total).min(100) as u8;
                }
            }
            self.prev_sys_times = Some(cur_cpu);
        }

        // 4. Anti-cheat-safe NtQuerySystemInformation(5) every 1.0s
        if self.last_proc_scan.elapsed() >= std::time::Duration::from_millis(1000) {
            let elapsed_100ns = (self.last_proc_scan.elapsed().as_micros() as u64) * 10;
            self.last_proc_scan = std::time::Instant::now();
            self.refresh_process_stats(elapsed_100ns.max(1_000_000), game_pids);
        }

        out.game_cpu_pct = self.last_game_sample.cpu_pct;
        out.game_ram_mb = self.last_game_sample.ram_mb;
        out.game_pf_delta = self.last_game_sample.page_faults_delta;
        out
    }

    fn refresh_process_stats(&mut self, elapsed_100ns: u64, game_pids: &[u32]) {
        let num_cpus = std::thread::available_parallelism()
            .map(|n| n.get() as f32)
            .unwrap_or(4.0)
            .max(1.0);
        let raw_procs = query_all_processes_nt();
        if raw_procs.is_empty() {
            return;
        }

        let mut next_prev: HashMap<u32, (u64, u32)> = HashMap::with_capacity(raw_procs.len());
        let mut rows: Vec<ProcessForensicRow> = Vec::with_capacity(raw_procs.len());
        let mut game_cpu_sum: f32 = 0.0;
        let mut game_ram_sum: u32 = 0;
        let mut game_thr_sum: u32 = 0;
        let mut game_pf_sum: u32 = 0;

        self.pid_name_cache.clear();

        for p in raw_procs {
            self.pid_name_cache.insert(p.pid, p.name.clone());
            let total_cpu_100ns = p.kernel_time_100ns.saturating_add(p.user_time_100ns);
            let (cpu_pct, pf_delta) = if let Some(&(prev_t, prev_pf)) = self.prev_proc_cpu.get(&p.pid) {
                let dt_cpu = total_cpu_100ns.saturating_sub(prev_t);
                let pct = ((dt_cpu as f32) / ((elapsed_100ns as f32) * num_cpus) * 100.0).clamp(0.0, 100.0);
                let dpf = p.page_faults.wrapping_sub(prev_pf);
                (pct, dpf)
            } else {
                (0.0, 0)
            };
            next_prev.insert(p.pid, (total_cpu_100ns, p.page_faults));

            if p.pid != 0 && game_pids.contains(&p.pid) {
                game_cpu_sum += cpu_pct;
                game_ram_sum = game_ram_sum.saturating_add(p.ram_mb);
                game_thr_sum = game_thr_sum.saturating_add(p.threads);
                game_pf_sum = game_pf_sum.saturating_add(pf_delta);
            }

            if p.pid != 0 && p.pid != 4 {
                rows.push(ProcessForensicRow {
                    pid: p.pid,
                    name: p.name,
                    cpu_pct: (cpu_pct * 10.0).round() / 10.0,
                    ram_mb: p.ram_mb,
                    threads: p.threads,
                    page_faults: pf_delta,
                });
            }
        }

        self.prev_proc_cpu = next_prev;
        self.last_game_sample = GameProcessSample {
            cpu_pct: game_cpu_sum.round().clamp(0.0, 100.0) as u8,
            ram_mb: game_ram_sum,
            threads: game_thr_sum.min(u16::MAX as u32) as u16,
            page_faults_delta: game_pf_sum,
        };

        rows.sort_by(|a, b| {
            b.cpu_pct
                .partial_cmp(&a.cpu_pct)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| b.ram_mb.cmp(&a.ram_mb))
        });
        rows.truncate(6);
        self.last_top_procs = rows;
    }

    pub fn top_processes(&self) -> Vec<ProcessForensicRow> {
        self.last_top_procs.clone()
    }

    pub fn resolve_bandwidth_hogs(&self, entries: &[PidBandwidthEntry]) -> Vec<BandwidthHogRow> {
        entries
            .iter()
            .map(|e| {
                let name = self
                    .pid_name_cache
                    .get(&e.pid)
                    .cloned()
                    .unwrap_or_else(|| format!("PID-{}", e.pid));
                let tx_kbps = ((e.tx_bytes as f32 * 8.0) / (e.window_secs * 1000.0)) as u32;
                let rx_kbps = ((e.rx_bytes as f32 * 8.0) / (e.window_secs * 1000.0)) as u32;
                BandwidthHogRow {
                    pid: e.pid,
                    name,
                    tx_kbps,
                    rx_kbps,
                }
            })
            .collect()
    }
}

/// Discovers the IPv4 Default Gateway (`0.0.0.0/0` next-hop) on the active physical NIC.
pub fn discover_default_gateway(physical_if_index: u32) -> Option<Ipv4Addr> {
    #[cfg(target_os = "windows")]
    {
        win_sys::discover_default_gateway_win(physical_if_index)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = physical_if_index;
        None
    }
}

/// Discovers the first non-RFC1918 public ISP hop (BRAS/OLT/DSLAM) via TTL=2..4 ICMP Echo to `1.1.1.1`.
pub fn discover_first_public_isp_hop(physical_ip: Ipv4Addr) -> Option<(Ipv4Addr, u8)> {
    #[cfg(target_os = "windows")]
    {
        win_sys::discover_first_public_isp_hop_win(physical_ip)
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = physical_ip;
        None
    }
}

/// Queries live NIC hardware counters (`GetIfEntry2`) for `if_index`.
pub fn query_nic_counters(if_index: u32) -> Option<NicCounterSnapshot> {
    if if_index == 0 {
        return None;
    }
    #[cfg(target_os = "windows")]
    {
        win_sys::query_nic_counters_win(if_index)
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Queries kernel IPv4 TCP/UDP stack error & retransmit counters.
pub fn query_kernel_ip_stack() -> Option<KernelIpStackCounters> {
    #[cfg(target_os = "windows")]
    {
        win_sys::query_kernel_ip_stack_win()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Queries `(idle_100ns, kernel_100ns, user_100ns)` via `GetSystemTimes`.
pub fn query_system_cpu_times() -> Option<(u64, u64, u64)> {
    #[cfg(target_os = "windows")]
    {
        win_sys::query_system_cpu_times_win()
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Queries live CPU frequency `(current_mhz, max_mhz, is_throttled)` via `CallNtPowerInformation`.
pub fn query_cpu_frequency_info() -> (u32, u32, bool) {
    #[cfg(target_os = "windows")]
    {
        win_sys::query_cpu_frequency_info_win()
    }
    #[cfg(not(target_os = "windows"))]
    {
        (0, 0, false)
    }
}

/// Captures concise Wi-Fi signal/channel/rate summary when on wireless adapter.
pub fn query_wifi_interface_details() -> Option<String> {
    #[cfg(target_os = "windows")]
    {
        let mut cmd = Command::new("netsh");
        cmd.args(["wlan", "show", "interfaces"]);
        cmd.creation_flags(CREATE_NO_WINDOW);
        let out = cmd.output_t().ok()?;
        if !out.status.success() {
            return None;
        }
        let text = String::from_utf8_lossy(&out.stdout);
        let mut parts: Vec<String> = Vec::new();
        for line in text.lines() {
            let trimmed = line.trim();
            let Some((lhs, rhs)) = trimmed.split_once(':') else {
                continue;
            };
            let key = lhs.trim().to_ascii_lowercase();
            let val = rhs.trim();
            if val.is_empty() {
                continue;
            }
            if key.contains("radio") || key.contains("radyo") {
                parts.push(format!("Radyo={val}"));
            } else if key.contains("band") || key.contains("bant") {
                parts.push(format!("Bant={val}"));
            } else if key.contains("channel") || key.contains("kanal") {
                parts.push(format!("Kanal={val}"));
            } else if key.contains("receive rate") || key.contains("alma hızı") {
                parts.push(format!("RX={val}Mbps"));
            } else if key.contains("transmit rate") || key.contains("iletme hızı") {
                parts.push(format!("TX={val}Mbps"));
            } else if key.contains("signal") || key.contains("sinyal") {
                parts.push(format!("Sinyal={val}"));
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" | "))
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        None
    }
}

/// Lists active Windows interfaces (Idx, MTU, Speed, State, Alias) via zero-process `GetIfTable2` FFI
/// so Blackbox forensic snapshots NEVER spawn `netsh.exe` during an active match.
pub fn query_windows_interfaces_summary() -> Vec<String> {
    #[cfg(target_os = "windows")]
    {
        win_sys::query_windows_interfaces_summary_win()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

/// Builds a complete host environment snapshot (modem, ISP hop, NIC, Wi-Fi, CPU MHz, interfaces).
pub fn build_host_environment(
    physical_if_index: u32,
    gateway_ip: Option<Ipv4Addr>,
    isp_hop: Option<(Ipv4Addr, u8)>,
    cached_wifi: Option<&str>,
) -> HostEnvironmentSnapshot {
    let nic = query_nic_counters(physical_if_index).unwrap_or_default();
    let int_mod = crate::smart_lag::tweaks::query_nic_interrupt_moderation(physical_if_index)
        .as_str()
        .to_string();
    let (cur_mhz, max_mhz, throttled) = query_cpu_frequency_info();
    let media = if nic.if_index == 0 {
        "Bilinmiyor".to_string()
    } else if nic.is_wifi {
        "Wi-Fi".to_string()
    } else {
        "Ethernet".to_string()
    };
    HostEnvironmentSnapshot {
        default_gateway_ip: gateway_ip.map(|ip| ip.to_string()),
        isp_public_hop_ip: isp_hop.map(|(ip, _)| ip.to_string()),
        isp_public_hop_ttl: isp_hop.map(|(_, ttl)| ttl),
        nic_alias: nic.alias,
        nic_description: nic.description,
        nic_media: media,
        nic_link_mbps: nic.link_speed_mbps,
        nic_mtu: nic.mtu,
        nic_interrupt_moderation: int_mod,
        wifi_details: cached_wifi.map(|s| s.to_string()),
        cpu_current_mhz: cur_mhz,
        cpu_max_mhz: max_mhz,
        cpu_throttled: throttled,
        interfaces_summary: query_windows_interfaces_summary(),
    }
}

struct NtProcessRaw {
    pid: u32,
    name: String,
    kernel_time_100ns: u64,
    user_time_100ns: u64,
    ram_mb: u32,
    threads: u32,
    page_faults: u32,
}

/// Read-only PID -> executable image name map using `NtQuerySystemInformation(5)`.
/// 100% anti-cheat safe: opens ZERO handles (`OpenProcess` is NEVER called).
pub fn query_pid_exe_map() -> HashMap<u32, String> {
    let procs = query_all_processes_nt();
    let mut map = HashMap::with_capacity(procs.len());
    for p in procs {
        if p.pid != 0 {
            map.insert(p.pid, p.name);
        }
    }
    map
}

fn query_all_processes_nt() -> Vec<NtProcessRaw> {
    #[cfg(target_os = "windows")]
    {
        win_sys::query_all_processes_nt_win()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

#[inline]
pub fn is_rfc1918_or_cgnat(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || a == 0
}

#[cfg(target_os = "windows")]
mod win_sys {
    use super::{KernelIpStackCounters, NicCounterSnapshot, NtProcessRaw};
    use std::{ffi::c_void, mem::size_of, net::Ipv4Addr, ptr};

    const AF_INET: u16 = 2;
    const IF_TYPE_IEEE80211: u32 = 71;
    const NDIS_PHYSICAL_MEDIUM_WIRELESS_LAN: u32 = 1;
    const NDIS_PHYSICAL_MEDIUM_NATIVE_802_11: u32 = 9;
    const SYSTEM_PROCESS_INFORMATION_CLASS: u32 = 5;
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004u32 as i32;
    const PROCESSOR_INFORMATION_LEVEL: u32 = 11;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct MibIfRow2 {
        pub interface_luid: u64,
        pub interface_index: u32,
        pub interface_guid: [u8; 16],
        pub alias: [u16; 257],
        pub description: [u16; 257],
        pub physical_address_length: u32,
        pub physical_address: [u8; 32],
        pub permanent_physical_address: [u8; 32],
        pub mtu: u32,
        pub if_type: u32,
        pub tunnel_type: u32,
        pub media_type: u32,
        pub physical_medium_type: u32,
        pub access_type: u32,
        pub direction_type: u32,
        pub flags: u8,
        pub oper_status: u32,
        pub admin_status: u32,
        pub media_connect_state: u32,
        pub network_guid: [u8; 16],
        pub connection_type: u32,
        pub transmit_link_speed: u64,
        pub receive_link_speed: u64,
        pub in_octets: u64,
        pub in_ucast_pkts: u64,
        pub in_nucast_pkts: u64,
        pub in_discards: u64,
        pub in_errors: u64,
        pub in_unknown_protos: u64,
        pub in_ucast_octets: u64,
        pub in_multicast_octets: u64,
        pub in_broadcast_octets: u64,
        pub out_octets: u64,
        pub out_ucast_pkts: u64,
        pub out_nucast_pkts: u64,
        pub out_discards: u64,
        pub out_errors: u64,
        pub out_ucast_octets: u64,
        pub out_multicast_octets: u64,
        pub out_broadcast_octets: u64,
        pub out_qlen: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct MibTcpStats {
        pub rto_algorithm: u32,
        pub rto_min: u32,
        pub rto_max: u32,
        pub max_conn: u32,
        pub active_opens: u32,
        pub passive_opens: u32,
        pub attempt_fails: u32,
        pub estab_resets: u32,
        pub curr_estab: u32,
        pub in_segs: u32,
        pub out_segs: u32,
        pub retrans_segs: u32,
        pub in_errs: u32,
        pub out_rsts: u32,
        pub num_conns: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    pub(super) struct MibUdpStats {
        pub in_datagrams: u32,
        pub no_ports: u32,
        pub in_errors: u32,
        pub out_datagrams: u32,
        pub num_addrs: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct SockAddrInet {
        family: u16,
        port: u16,
        addr: [u8; 4],
        pad: [u8; 20],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct IpAddressPrefix {
        prefix: SockAddrInet,
        prefix_length: u8,
        pad: [u8; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct MibIpForwardRow2 {
        interface_luid: u64,
        interface_index: u32,
        destination_prefix: IpAddressPrefix,
        next_hop: SockAddrInet,
        site_prefix_length: u8,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        metric: u32,
        protocol: u32,
        loopback: u8,
        autoconfigure_address: u8,
        publish: u8,
        immortal: u8,
        age: u32,
        origin: u32,
    }

    #[repr(C)]
    struct MibIpForwardTable2 {
        num_entries: u32,
        _pad: u32,
        table: [MibIpForwardRow2; 1],
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct FileTime {
        low: u32,
        high: u32,
    }

    impl FileTime {
        #[inline]
        fn to_u64(self) -> u64 {
            ((self.high as u64) << 32) | (self.low as u64)
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct UnicodeString {
        length: u16,
        maximum_length: u16,
        buffer: *const u16,
    }

    #[repr(C)]
    struct SystemProcessInformation {
        next_entry_offset: u32,
        number_of_threads: u32,
        working_set_private_size: i64,
        hard_fault_count: u32,
        number_of_threads_high_watermark: u32,
        cycle_time: u64,
        create_time: i64,
        user_time: i64,
        kernel_time: i64,
        image_name: UnicodeString,
        base_priority: i32,
        unique_process_id: usize,
        inherited_from_unique_process_id: usize,
        handle_count: u32,
        session_id: u32,
        unique_process_key: usize,
        peak_virtual_size: usize,
        virtual_size: usize,
        page_fault_count: u32,
        peak_working_set_size: usize,
        working_set_size: usize,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ProcessorPowerInformation {
        number: u32,
        max_mhz: u32,
        current_mhz: u32,
        mhz_limit: u32,
        max_idle_state: u32,
        current_idle_state: u32,
    }

    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut c_void,
        options: IpOptionInformation,
    }

    #[repr(C)]
    struct MibIfTable2 {
        num_entries: u32,
        _pad: u32,
        table: [MibIfRow2; 1],
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetIfEntry2(row: *mut MibIfRow2) -> u32;
        fn GetIfTable2(table: *mut *mut MibIfTable2) -> u32;
        fn GetTcpStatisticsEx(statistics: *mut MibTcpStats, family: u32) -> u32;
        fn GetUdpStatisticsEx(statistics: *mut MibUdpStats, family: u32) -> u32;
        fn GetIpForwardTable2(family: u16, table: *mut *mut MibIpForwardTable2) -> u32;
        fn FreeMibTable(memory: *mut c_void);
        fn IcmpCreateFile() -> isize;
        fn IcmpCloseHandle(handle: isize) -> i32;
        fn IcmpSendEcho2Ex(
            icmp_handle: isize,
            event: isize,
            apc_routine: *const c_void,
            apc_context: *const c_void,
            source_address: u32,
            destination_address: u32,
            request_data: *const u8,
            request_size: u16,
            request_options: *const c_void,
            reply_buffer: *mut u8,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GetSystemTimes(
            idle_time: *mut FileTime,
            kernel_time: *mut FileTime,
            user_time: *mut FileTime,
        ) -> i32;
    }

    #[link(name = "ntdll")]
    extern "system" {
        fn NtQuerySystemInformation(
            info_class: u32,
            info: *mut c_void,
            info_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    #[link(name = "powrprof")]
    extern "system" {
        fn CallNtPowerInformation(
            information_level: u32,
            input_buffer: *const c_void,
            input_buffer_length: u32,
            output_buffer: *mut c_void,
            output_buffer_length: u32,
        ) -> i32;
    }

    fn utf16z_to_string(buf: &[u16]) -> String {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16_lossy(&buf[..len])
    }

    pub(super) fn query_nic_counters_win(if_index: u32) -> Option<NicCounterSnapshot> {
        let mut row: MibIfRow2 = unsafe { std::mem::zeroed() };
        row.interface_index = if_index;
        let rc = unsafe { GetIfEntry2(&mut row) };
        if rc != 0 {
            return None;
        }
        let is_wifi = row.if_type == IF_TYPE_IEEE80211
            || row.physical_medium_type == NDIS_PHYSICAL_MEDIUM_NATIVE_802_11
            || row.physical_medium_type == NDIS_PHYSICAL_MEDIUM_WIRELESS_LAN;
        let link_bps = row.transmit_link_speed.max(row.receive_link_speed);
        Some(NicCounterSnapshot {
            if_index,
            alias: utf16z_to_string(&row.alias),
            description: utf16z_to_string(&row.description),
            is_wifi,
            mtu: row.mtu,
            link_speed_mbps: link_bps / 1_000_000,
            in_octets: row.in_octets,
            out_octets: row.out_octets,
            in_errors: row.in_errors,
            in_discards: row.in_discards,
            out_errors: row.out_errors,
            out_discards: row.out_discards,
        })
    }

    pub(super) fn query_kernel_ip_stack_win() -> Option<KernelIpStackCounters> {
        let mut tcp = MibTcpStats::default();
        let mut udp = MibUdpStats::default();
        let r1 = unsafe { GetTcpStatisticsEx(&mut tcp, AF_INET as u32) };
        let r2 = unsafe { GetUdpStatisticsEx(&mut udp, AF_INET as u32) };
        if r1 != 0 && r2 != 0 {
            return None;
        }
        Some(KernelIpStackCounters {
            tcp_retrans_segs: tcp.retrans_segs,
            tcp_in_errs: tcp.in_errs,
            udp_in_errors: udp.in_errors,
            udp_no_ports: udp.no_ports,
        })
    }

    pub(super) fn query_system_cpu_times_win() -> Option<(u64, u64, u64)> {
        let mut idle = FileTime::default();
        let mut kernel = FileTime::default();
        let mut user = FileTime::default();
        let ok = unsafe { GetSystemTimes(&mut idle, &mut kernel, &mut user) };
        if ok == 0 {
            return None;
        }
        Some((idle.to_u64(), kernel.to_u64(), user.to_u64()))
    }

    pub(super) fn discover_default_gateway_win(physical_if_index: u32) -> Option<Ipv4Addr> {
        let mut table_ptr: *mut MibIpForwardTable2 = ptr::null_mut();
        let rc = unsafe { GetIpForwardTable2(AF_INET, &mut table_ptr) };
        if rc != 0 || table_ptr.is_null() {
            return None;
        }
        let mut best: Option<(u32, Ipv4Addr)> = None;
        unsafe {
            let count = (*table_ptr).num_entries as usize;
            let rows = std::slice::from_raw_parts((*table_ptr).table.as_ptr(), count);
            for r in rows {
                if r.destination_prefix.prefix_length != 0 {
                    continue;
                }
                if physical_if_index != 0 && r.interface_index != physical_if_index {
                    continue;
                }
                let gw = Ipv4Addr::from(r.next_hop.addr);
                if gw.is_unspecified() || gw.is_loopback() {
                    continue;
                }
                match best {
                    None => best = Some((r.metric, gw)),
                    Some((m, _)) if r.metric < m => best = Some((r.metric, gw)),
                    _ => {}
                }
            }
            FreeMibTable(table_ptr as *mut c_void);
        }
        best.map(|(_, ip)| ip)
    }

    pub(super) fn discover_first_public_isp_hop_win(
        physical_ip: Ipv4Addr,
    ) -> Option<(Ipv4Addr, u8)> {
        if physical_ip.is_unspecified() {
            return None;
        }
        let handle = unsafe { IcmpCreateFile() };
        if handle == 0 || handle == -1 {
            return None;
        }
        let src_u32 = u32::from_ne_bytes(physical_ip.octets());
        let dst_u32 = u32::from_ne_bytes([1, 1, 1, 1]);
        let payload = [0x53u8; 24];
        let mut reply_buf = vec![0u8; size_of::<IcmpEchoReply>() + 128];
        let mut found = None;
        let mut fallback_cgnat = None;

        for ttl in 2u8..=5u8 {
            let opts = IpOptionInformation {
                ttl,
                tos: 0,
                flags: 0,
                options_size: 0,
                options_data: ptr::null_mut(),
            };
            let n = unsafe {
                IcmpSendEcho2Ex(
                    handle,
                    0,
                    ptr::null(),
                    ptr::null(),
                    src_u32,
                    dst_u32,
                    payload.as_ptr(),
                    payload.len() as u16,
                    &opts as *const IpOptionInformation as *const c_void,
                    reply_buf.as_mut_ptr(),
                    reply_buf.len() as u32,
                    650,
                )
            };
            if n > 0 {
                let rep = unsafe { &*(reply_buf.as_ptr() as *const IcmpEchoReply) };
                let hop_ip = Ipv4Addr::from(rep.address.to_ne_bytes());
                if !hop_ip.is_unspecified() && !hop_ip.is_loopback() && hop_ip != Ipv4Addr::new(1, 1, 1, 1) {
                    if !super::is_rfc1918_or_cgnat(hop_ip) {
                        found = Some((hop_ip, ttl));
                        break;
                    } else if fallback_cgnat.is_none() && hop_ip.octets()[0] == 100 {
                        fallback_cgnat = Some((hop_ip, ttl));
                    }
                }
            }
        }

        unsafe {
            let _ = IcmpCloseHandle(handle);
        }
        found.or(fallback_cgnat)
    }

    pub(super) fn query_all_processes_nt_win() -> Vec<NtProcessRaw> {
        let mut buf_size: u32 = 512 * 1024;
        let mut buf: Vec<u8> = vec![0u8; buf_size as usize];
        let mut ret_len: u32 = 0;

        for _ in 0..4 {
            let status = unsafe {
                NtQuerySystemInformation(
                    SYSTEM_PROCESS_INFORMATION_CLASS,
                    buf.as_mut_ptr() as *mut c_void,
                    buf.len() as u32,
                    &mut ret_len,
                )
            };
            if status == STATUS_INFO_LENGTH_MISMATCH {
                buf_size = ret_len.max(buf_size.saturating_mul(2)).min(32 * 1024 * 1024);
                buf.resize(buf_size as usize, 0);
                continue;
            }
            if status < 0 {
                return Vec::new();
            }
            break;
        }

        let mut out = Vec::with_capacity(192);
        let mut offset: usize = 0;
        let min_entry = size_of::<SystemProcessInformation>();

        while offset + min_entry <= buf.len() {
            let entry = unsafe { &*(buf.as_ptr().add(offset) as *const SystemProcessInformation) };
            let pid = entry.unique_process_id as u32;
            let name = if !entry.image_name.buffer.is_null() && entry.image_name.length > 0 {
                let slice = unsafe {
                    std::slice::from_raw_parts(
                        entry.image_name.buffer,
                        (entry.image_name.length / 2) as usize,
                    )
                };
                String::from_utf16_lossy(slice)
            } else if pid == 0 {
                "System Idle".to_string()
            } else {
                format!("PID-{pid}")
            };

            out.push(NtProcessRaw {
                pid,
                name,
                kernel_time_100ns: entry.kernel_time.max(0) as u64,
                user_time_100ns: entry.user_time.max(0) as u64,
                ram_mb: (entry.working_set_size / (1024 * 1024)) as u32,
                threads: entry.number_of_threads,
                page_faults: entry.page_fault_count,
            });

            if entry.next_entry_offset == 0 {
                break;
            }
            let next = offset.saturating_add(entry.next_entry_offset as usize);
            if next <= offset || next >= buf.len() {
                break;
            }
            offset = next;
        }
        out
    }

    pub(super) fn query_cpu_frequency_info_win() -> (u32, u32, bool) {
        let num_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(1, 256);
        let mut infos = vec![ProcessorPowerInformation::default(); num_cpus];
        let rc = unsafe {
            CallNtPowerInformation(
                PROCESSOR_INFORMATION_LEVEL,
                ptr::null(),
                0,
                infos.as_mut_ptr() as *mut c_void,
                (infos.len() * size_of::<ProcessorPowerInformation>()) as u32,
            )
        };
        if rc != 0 {
            return (0, 0, false);
        }
        let max_mhz = infos.iter().map(|i| i.max_mhz).max().unwrap_or(0);
        let cur_mhz = infos.iter().map(|i| i.current_mhz).max().unwrap_or(0);
        let lim_mhz = infos.iter().map(|i| i.mhz_limit).min().unwrap_or(max_mhz);
        let throttled = max_mhz >= 1500 && (lim_mhz < (max_mhz * 75) / 100 || cur_mhz < (max_mhz * 45) / 100);
        (cur_mhz, max_mhz, throttled)
    }

    pub(super) fn query_windows_interfaces_summary_win() -> Vec<String> {
        const IF_OPER_STATUS_UP: u32 = 1;
        const IF_TYPE_SOFTWARE_LOOPBACK: u32 = 24;

        let mut table_ptr: *mut MibIfTable2 = ptr::null_mut();
        let rc = unsafe { GetIfTable2(&mut table_ptr) };
        if rc != 0 || table_ptr.is_null() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(8);
        unsafe {
            let count = (*table_ptr).num_entries as usize;
            let rows = std::slice::from_raw_parts((*table_ptr).table.as_ptr(), count);
            for r in rows {
                if r.if_type == IF_TYPE_SOFTWARE_LOOPBACK {
                    continue;
                }
                let alias = utf16z_to_string(&r.alias);
                let is_slipstream = alias.contains("Slipstream");
                if r.oper_status != IF_OPER_STATUS_UP && !is_slipstream {
                    continue;
                }
                let desc = utf16z_to_string(&r.description);
                let mbps = r.transmit_link_speed.max(r.receive_link_speed) / 1_000_000;
                let state = if r.oper_status == IF_OPER_STATUS_UP {
                    "connected"
                } else {
                    "down"
                };
                out.push(format!(
                    "Idx={} MTU={} Speed={}Mbps State={} Name={} ({})",
                    r.interface_index, r.mtu, mbps, state, alias, desc
                ));
                if out.len() >= 12 {
                    break;
                }
            }
            FreeMibTable(table_ptr as *mut c_void);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc1918_and_cgnat_classifier() {
        assert!(is_rfc1918_or_cgnat(Ipv4Addr::new(192, 168, 1, 1)));
        assert!(is_rfc1918_or_cgnat(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(is_rfc1918_or_cgnat(Ipv4Addr::new(100, 64, 10, 1)));
        assert!(!is_rfc1918_or_cgnat(Ipv4Addr::new(88, 253, 44, 1)));
        assert!(!is_rfc1918_or_cgnat(Ipv4Addr::new(1, 1, 1, 1)));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn win32_sys_telemetry_live_reads_succeed_without_panic() {
        let stack = query_kernel_ip_stack().expect("IPv4 TCP/UDP stats must succeed");
        let _ = stack.tcp_retrans_segs;
        let cpu = query_system_cpu_times().expect("GetSystemTimes must succeed");
        assert!(cpu.1 + cpu.2 > 0);
        let procs = query_all_processes_nt();
        assert!(procs.len() >= 10, "NtQuerySystemInformation must enumerate host processes");
        let (cur, max, _) = query_cpu_frequency_info();
        assert!(max > 0 && cur > 0, "CPU frequency query must return valid MHz");
    }
}

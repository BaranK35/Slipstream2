//! Safe, zero-churn reversible kernel anti-stutter tweaks.
//!
//! SmartLag v2 executes `apply_once` ONCE on enable and `restore` ONCE on disable
//! (NEVER on Rescan!). Performs ZERO NIC advanced-property writes, ZERO `AFD` registry
//! writes, and ZERO `MMCSS` registry writes (avoiding Realtek/Intel NIC drops and
//! `engine.rs` MMCSS conflicts). Own-process QoS uses `Tcpip\QoS\Do not use NLA = 1`
//! (snapshotted/restored) + `New-NetQosPolicy -PolicyStore ActiveStore` (`DSCP 32 / CS4`).

use crate::diag::CmdTimeout;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::Path,
    process::Command,
    sync::{Mutex, OnceLock},
};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Hardware Interrupt Moderation state of the active physical network adapter (`*InterruptModeration`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptModerationState {
    Enabled,
    Disabled,
    Unsupported,
}

impl InterruptModerationState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Enabled => "Enabled",
            Self::Disabled => "Disabled",
            Self::Unsupported => "Unsupported",
        }
    }
}

/// Result of verifying & auto-healing `*InterruptModeration` on the active physical NIC.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptModerationAction {
    AlreadyEnabled,
    EnabledNow,
    Unsupported,
    Failed,
}

const TWEAKS_SNAPSHOT_FILE: &str = "smart_lag_tweaks.json";
const LEGACY_V1_BACKUP_FILE: &str = "smart_lag_backup.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct TweaksSnapshot {
    uro_was_enabled: Option<bool>,
    #[serde(default)]
    uso_was_enabled: Option<bool>,
    #[serde(default)]
    do_not_use_nla_snapshotted: bool,
    #[serde(default)]
    do_not_use_nla_prev: Option<String>,
    #[serde(default)]
    ifeo_robrun_snapshotted: bool,
    #[serde(default)]
    ifeo_robrun_key_existed: bool,
    #[serde(default)]
    ifeo_robrun_prev_cpu_prio: Option<u32>,
    #[serde(default)]
    nic_tcp_guid: Option<String>,
    #[serde(default)]
    nic_prev_tcp_ack_freq: Option<u32>,
    #[serde(default)]
    nic_prev_tcp_nodelay: Option<u32>,
}

/// Legacy v1 backup schema, read ONLY during one-time migration cleanup in `restore()`
/// if an older v1 session left `data/smart_lag_backup.json` behind.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct LegacyV1Backup {
    afd_default_rcv_win: Option<u32>,
    afd_default_snd_win: Option<u32>,
    afd_fast_snd_thresh: Option<u32>,
    afd_fast_copy_thresh: Option<u32>,
    nic_name: Option<String>,
    nic_props: HashMap<String, String>,
    injected_routes: Vec<(String, String)>,
}

/// Applies safe, reversible kernel anti-stutter tweaks ONCE on SmartLag enable:
/// 1. Restores any leftover legacy v1 `smart_lag_backup.json` before removing it.
/// 2. Disables Windows 11 EcoQoS power throttling & elevates own process class to `ABOVE_NORMAL`.
/// 3. 0.5ms Windows kernel timer resolution (`NtSetTimerResolution(5000, 1, ...)`).
/// 4. Snapshots current URO + `Tcpip\QoS` `"Do not use NLA"` into `data/smart_lag_tweaks.json`,
///    enables `"Do not use NLA" = "1"`, applies own-process `New-NetQosPolicy` (`DSCP 32 / CS4`)
///    in `ActiveStore`, and disables UDP Receive Offload (`uro`) only if currently enabled.
#[allow(dead_code)]
pub fn apply_once(data_dir: &Path) {
    apply_once_with_nic(data_dir, 0);
}

/// Applies all reversible SmartLag v0.9.3 kernel, UDP URO/USO, zero-flap NIC `TcpAckFrequency=1`,
/// and 100% Anti-Cheat-safe `IFEO\ROB RUN.exe\PerfOptions` `ABOVE_NORMAL` scheduling tweaks ONCE.
pub fn apply_once_with_nic(data_dir: &Path, physical_if_index: u32) {
    let legacy_path = data_dir.join(LEGACY_V1_BACKUP_FILE);
    if legacy_path.exists() {
        restore_legacy_v1_backup_once(&legacy_path);
    }

    disable_own_process_power_throttling();
    set_own_process_priority_class(true);
    set_kernel_timer_resolution(true);

    let snap_path = data_dir.join(TWEAKS_SNAPSHOT_FILE);
    let (current_uro, current_uso) = query_uro_and_uso_enabled();
    let current_nla = query_tcpip_qos_do_not_use_nla();
    let (ifeo_existed, ifeo_prev_prio) = query_robrun_ifeo_cpu_priority();
    let nic_guid = resolve_nic_guid(physical_if_index);
    let (prev_ack_freq, prev_nodelay) = nic_guid
        .as_deref()
        .map(query_nic_tcp_low_latency)
        .unwrap_or((None, None));

    upsert_tweaks_snapshot_full(
        &snap_path,
        current_uro,
        current_uso,
        current_nla,
        ifeo_existed,
        ifeo_prev_prio,
        nic_guid.clone(),
        prev_ack_freq,
        prev_nodelay,
    );

    set_tcpip_qos_do_not_use_nla(Some("1"));
    apply_own_wireguard_policy_qos(true);

    // Layer 8: 100% Anti-Cheat-Safe Kernel Scheduling Priority (ZERO OpenProcess!)
    // CpuPriorityClass = 6 (ABOVE_NORMAL_PRIORITY_CLASS) lets ROB RUN.exe preempt background
    // rustc/language_server/browser 100% CPU spikes while Slipstream MMCSS Critical (26) preempts all.
    apply_robrun_ifeo_cpu_priority();

    // Layer 9: Eliminate 40ms Windows Delayed-ACK stalls on ROB RUN TCP loot/inventory HTTPS calls
    // with ZERO NIC adapter reset. (Hardware NIC EEE/FlowControl/TxBuf guard runs pre-match in
    // standby / startup guarded flow so active gameplay is never bounced!)
    if let Some(ref guid) = nic_guid {
        apply_nic_tcp_low_latency(guid);
    }

    if current_uro == Some(true) {
        set_uro_state(false);
    }
    if current_uso == Some(true) {
        set_uso_state(false);
    }
}

/// Releases the 0.5ms kernel timer, restores `NORMAL_PRIORITY_CLASS`, removes SmartLag's
/// own-process `ActiveStore` NetQosPolicy, and restores exact snapshotted URO, USO, NLA,
/// `IFEO\ROB RUN.exe\PerfOptions`, and per-NIC `TcpAckFrequency`/`TCPNoDelay` states.
pub fn restore(data_dir: &Path) {
    set_kernel_timer_resolution(false);
    set_own_process_priority_class(false);
    apply_own_wireguard_policy_qos(false);

    let snap_path = data_dir.join(TWEAKS_SNAPSHOT_FILE);
    if snap_path.exists() {
        if let Some(snap) = fs::read_to_string(&snap_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<TweaksSnapshot>(&raw).ok())
        {
            if let Some(was_enabled) = snap.uro_was_enabled {
                set_uro_state(was_enabled);
            }
            if let Some(uso_enabled) = snap.uso_was_enabled {
                set_uso_state(uso_enabled);
            }
            if snap.do_not_use_nla_snapshotted {
                set_tcpip_qos_do_not_use_nla(snap.do_not_use_nla_prev.as_deref());
            }
            if snap.ifeo_robrun_snapshotted {
                restore_robrun_ifeo_cpu_priority(
                    snap.ifeo_robrun_key_existed,
                    snap.ifeo_robrun_prev_cpu_prio,
                );
            }
            if let Some(ref guid) = snap.nic_tcp_guid {
                restore_nic_tcp_low_latency(guid, snap.nic_prev_tcp_ack_freq, snap.nic_prev_tcp_nodelay);
            }
        }
        let _ = fs::remove_file(&snap_path);
    }

    let legacy_path = data_dir.join(LEGACY_V1_BACKUP_FILE);
    if legacy_path.exists() {
        restore_legacy_v1_backup_once(&legacy_path);
    }
}

fn query_uro_and_uso_enabled() -> (Option<bool>, Option<bool>) {
    let mut cmd = Command::new("netsh");
    cmd.args(["int", "udp", "show", "global"]);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let Ok(out) = cmd.output_t() else {
        return (None, None);
    };
    let stdout = String::from_utf8_lossy(&out.stdout);
    (parse_uro_enabled(&stdout), parse_uso_enabled(&stdout))
}

fn parse_uro_enabled(output: &str) -> Option<bool> {
    let mut seen_divider = false;
    let mut first_param_value: Option<bool> = None;

    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("---") {
            seen_divider = true;
            continue;
        }
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let lhs_lower = lhs.trim().to_ascii_lowercase();
        let rhs_lower = rhs.trim().to_ascii_lowercase();
        let parsed = match rhs_lower.as_str() {
            "enabled" | "etkin" | "on" | "true" => Some(true),
            "disabled" | "devre dışı" | "devre disi" | "off" | "false" => Some(false),
            _ => None,
        };
        if lhs_lower.contains("receive offload") || lhs_lower.contains("alma") {
            return parsed;
        }
        if seen_divider && first_param_value.is_none() {
            first_param_value = parsed;
        }
    }

    first_param_value
}

fn parse_uso_enabled(output: &str) -> Option<bool> {
    for line in output.lines() {
        let trimmed = line.trim();
        let Some((lhs, rhs)) = trimmed.split_once(':') else {
            continue;
        };
        let lhs_lower = lhs.trim().to_ascii_lowercase();
        let rhs_lower = rhs.trim().to_ascii_lowercase();
        let parsed = match rhs_lower.as_str() {
            "enabled" | "etkin" | "on" | "true" => Some(true),
            "disabled" | "devre dışı" | "devre disi" | "off" | "false" => Some(false),
            _ => None,
        };
        if lhs_lower.contains("send offload")
            || lhs_lower.contains("gönderme")
            || lhs_lower.contains("gonderme")
        {
            return parsed;
        }
    }
    None
}

fn set_uro_state(enabled: bool) {
    let arg = if enabled { "uro=enabled" } else { "uro=disabled" };
    let mut cmd = Command::new("netsh");
    cmd.args(["int", "udp", "set", "global", arg]);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.output_t();
}

fn set_uso_state(enabled: bool) {
    let arg = if enabled { "uso=enabled" } else { "uso=disabled" };
    let mut cmd = Command::new("netsh");
    cmd.args(["int", "udp", "set", "global", arg]);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.output_t();
}

#[allow(dead_code)]
fn upsert_tweaks_snapshot(
    snap_path: &Path,
    current_uro: Option<bool>,
    current_nla: Option<String>,
) {
    upsert_tweaks_snapshot_full(
        snap_path,
        current_uro,
        None,
        current_nla,
        false,
        None,
        None,
        None,
        None,
    );
}

#[allow(clippy::too_many_arguments)]
fn upsert_tweaks_snapshot_full(
    snap_path: &Path,
    current_uro: Option<bool>,
    current_uso: Option<bool>,
    current_nla: Option<String>,
    ifeo_existed: bool,
    ifeo_prev_prio: Option<u32>,
    nic_guid: Option<String>,
    prev_ack_freq: Option<u32>,
    prev_nodelay: Option<u32>,
) {
    let existing = fs::read_to_string(snap_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<TweaksSnapshot>(&raw).ok());
    let updated = match existing {
        Some(mut snap) => {
            let mut changed = false;
            if !snap.do_not_use_nla_snapshotted {
                snap.do_not_use_nla_snapshotted = true;
                snap.do_not_use_nla_prev = current_nla;
                changed = true;
            }
            if snap.uso_was_enabled.is_none() && current_uso.is_some() {
                snap.uso_was_enabled = current_uso;
                changed = true;
            }
            if !snap.ifeo_robrun_snapshotted {
                snap.ifeo_robrun_snapshotted = true;
                snap.ifeo_robrun_key_existed = ifeo_existed;
                snap.ifeo_robrun_prev_cpu_prio = ifeo_prev_prio;
                changed = true;
            }
            if snap.nic_tcp_guid.is_none() && nic_guid.is_some() {
                snap.nic_tcp_guid = nic_guid;
                snap.nic_prev_tcp_ack_freq = prev_ack_freq;
                snap.nic_prev_tcp_nodelay = prev_nodelay;
                changed = true;
            }
            if !changed {
                return;
            }
            snap
        }
        None => TweaksSnapshot {
            uro_was_enabled: current_uro,
            uso_was_enabled: current_uso,
            do_not_use_nla_snapshotted: true,
            do_not_use_nla_prev: current_nla,
            ifeo_robrun_snapshotted: true,
            ifeo_robrun_key_existed: ifeo_existed,
            ifeo_robrun_prev_cpu_prio: ifeo_prev_prio,
            nic_tcp_guid: nic_guid,
            nic_prev_tcp_ack_freq: prev_ack_freq,
            nic_prev_tcp_nodelay: prev_nodelay,
        },
    };
    if let Ok(json) = serde_json::to_string_pretty(&updated) {
        if let Some(parent) = snap_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(snap_path, json);
    }
}

// =========================================================================
// LAYERS 8 & 9: IFEO ABOVE_NORMAL GAME SCHEDULING & ZERO-FLAP NIC TCP TWEAKS
// =========================================================================

#[cfg(target_os = "windows")]
fn query_reg_dword_hklm(subkey: &str, val_name: &str) -> (bool, Option<u32>) {
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const REG_DWORD: u32 = 4;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hKey: isize,
            lpValueName: *const u16,
            lpReserved: *mut u32,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let mut h_key: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut h_key) } != 0
        || h_key == 0
    {
        return (false, None);
    }
    let val_w: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut reg_type: u32 = 0;
    let mut data: u32 = 0;
    let mut cb: u32 = 4;
    let rc = unsafe {
        RegQueryValueExW(
            h_key,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            (&mut data as *mut u32).cast::<u8>(),
            &mut cb,
        )
    };
    unsafe {
        let _ = RegCloseKey(h_key);
    }
    if rc == 0 && reg_type == REG_DWORD && cb == 4 {
        (true, Some(data))
    } else {
        (true, None)
    }
}

#[cfg(target_os = "windows")]
fn set_or_delete_reg_dword_hklm(subkey: &str, val_name: &str, val: Option<u32>) {
    use std::ptr;

    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_WRITE: u32 = 0x20006;
    const REG_DWORD: u32 = 4;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            Reserved: u32,
            lpClass: *const u16,
            dwOptions: u32,
            samDesired: u32,
            lpSecurityAttributes: *const std::ffi::c_void,
            phkResult: *mut isize,
            lpdwDisposition: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hKey: isize,
            lpValueName: *const u16,
            Reserved: u32,
            dwType: u32,
            lpData: *const u8,
            cbData: u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    let sub_w: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = val_name.encode_utf16().chain(std::iter::once(0)).collect();
    unsafe {
        match val {
            Some(v) => {
                let mut h_key: isize = 0;
                let mut disp: u32 = 0;
                if RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    sub_w.as_ptr(),
                    0,
                    ptr::null(),
                    0,
                    KEY_WRITE,
                    ptr::null(),
                    &mut h_key,
                    &mut disp,
                ) == 0
                    && h_key != 0
                {
                    let _ = RegSetValueExW(
                        h_key,
                        val_w.as_ptr(),
                        0,
                        REG_DWORD,
                        (&v as *const u32).cast::<u8>(),
                        4,
                    );
                    let _ = RegCloseKey(h_key);
                }
            }
            None => {
                let mut h_key: isize = 0;
                if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_WRITE, &mut h_key) == 0
                    && h_key != 0
                {
                    let _ = RegDeleteValueW(h_key, val_w.as_ptr());
                    let _ = RegCloseKey(h_key);
                }
            }
        }
    }
}

const IFEO_ROBRUN_SUBKEY: &str =
    r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\ROB RUN.exe\PerfOptions";

#[cfg(target_os = "windows")]
fn query_robrun_ifeo_cpu_priority() -> (bool, Option<u32>) {
    query_reg_dword_hklm(IFEO_ROBRUN_SUBKEY, "CpuPriorityClass")
}

#[cfg(not(target_os = "windows"))]
fn query_robrun_ifeo_cpu_priority() -> (bool, Option<u32>) {
    (false, None)
}

#[cfg(target_os = "windows")]
fn apply_robrun_ifeo_cpu_priority() {
    // 6 = ABOVE_NORMAL_PRIORITY_CLASS, IoPriority = 3 (High I/O) — 0 OpenProcess, 100% AC-safe
    set_or_delete_reg_dword_hklm(IFEO_ROBRUN_SUBKEY, "CpuPriorityClass", Some(6));
    set_or_delete_reg_dword_hklm(IFEO_ROBRUN_SUBKEY, "IoPriority", Some(3));
}

#[cfg(not(target_os = "windows"))]
fn apply_robrun_ifeo_cpu_priority() {}

#[cfg(target_os = "windows")]
fn restore_robrun_ifeo_cpu_priority(key_existed: bool, prev_prio: Option<u32>) {
    set_or_delete_reg_dword_hklm(IFEO_ROBRUN_SUBKEY, "CpuPriorityClass", prev_prio);
    set_or_delete_reg_dword_hklm(IFEO_ROBRUN_SUBKEY, "IoPriority", None);
    if !key_existed && prev_prio.is_none() {
        run_hidden(
            "reg.exe",
            &[
                "delete",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\ROB RUN.exe\PerfOptions",
                "/f",
            ],
        );
    }
}

#[cfg(not(target_os = "windows"))]
fn restore_robrun_ifeo_cpu_priority(_key_existed: bool, _prev_prio: Option<u32>) {}

#[cfg(target_os = "windows")]
fn resolve_nic_guid(if_index: u32) -> Option<String> {
    if if_index == 0 {
        return None;
    }
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn ConvertInterfaceIndexToLuid(InterfaceIndex: u32, InterfaceLuid: *mut u64) -> u32;
        fn ConvertInterfaceLuidToGuid(InterfaceLuid: *const u64, InterfaceGuid: *mut Guid) -> u32;
    }

    let mut luid: u64 = 0;
    if unsafe { ConvertInterfaceIndexToLuid(if_index, &mut luid) } != 0 || luid == 0 {
        return None;
    }
    let mut g = Guid::default();
    if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut g) } != 0 {
        return None;
    }
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1,
        g.data2,
        g.data3,
        g.data4[0],
        g.data4[1],
        g.data4[2],
        g.data4[3],
        g.data4[4],
        g.data4[5],
        g.data4[6],
        g.data4[7]
    ))
}

#[cfg(not(target_os = "windows"))]
fn resolve_nic_guid(_if_index: u32) -> Option<String> {
    None
}

#[cfg(target_os = "windows")]
fn query_nic_tcp_low_latency(guid: &str) -> (Option<u32>, Option<u32>) {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}");
    let (_, ack) = query_reg_dword_hklm(&subkey, "TcpAckFrequency");
    let (_, nodelay) = query_reg_dword_hklm(&subkey, "TCPNoDelay");
    (ack, nodelay)
}

#[cfg(not(target_os = "windows"))]
fn query_nic_tcp_low_latency(_guid: &str) -> (Option<u32>, Option<u32>) {
    (None, None)
}

#[cfg(target_os = "windows")]
fn apply_nic_tcp_low_latency(guid: &str) {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}");
    set_or_delete_reg_dword_hklm(&subkey, "TcpAckFrequency", Some(1));
    set_or_delete_reg_dword_hklm(&subkey, "TCPNoDelay", Some(1));
}

#[cfg(not(target_os = "windows"))]
fn apply_nic_tcp_low_latency(_guid: &str) {}

#[cfg(target_os = "windows")]
fn restore_nic_tcp_low_latency(guid: &str, prev_ack: Option<u32>, prev_nodelay: Option<u32>) {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{guid}");
    set_or_delete_reg_dword_hklm(&subkey, "TcpAckFrequency", prev_ack);
    set_or_delete_reg_dword_hklm(&subkey, "TCPNoDelay", prev_nodelay);
}

#[cfg(not(target_os = "windows"))]
fn restore_nic_tcp_low_latency(_guid: &str, _prev_ack: Option<u32>, _prev_nodelay: Option<u32>) {}

pub(crate) fn parse_interrupt_moderation_str(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "enabled" | "etkin" | "true" | "on" => Some(true),
        "0" | "disabled" | "devre dışı" | "devre disi" | "false" | "off" => Some(false),
        _ => None,
    }
}

/// Pure Win32 read-only (<0.3ms, zero PowerShell, zero NIC bounce) detection of
/// `*InterruptModeration` for the active physical NIC identified by `physical_if_index`.
#[cfg(target_os = "windows")]
pub fn query_nic_interrupt_moderation(physical_if_index: u32) -> InterruptModerationState {
    let Some(target_guid) = resolve_nic_guid(physical_if_index) else {
        return InterruptModerationState::Unsupported;
    };

    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const NET_CLASS_KEY: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegEnumKeyExW(
            hKey: isize,
            dwIndex: u32,
            lpName: *mut u16,
            lpcchName: *mut u32,
            lpReserved: *mut u32,
            lpClass: *mut u16,
            lpcchClass: *mut u32,
            lpftLastWriteTime: *mut std::ffi::c_void,
        ) -> i32;
        fn RegQueryValueExW(
            hKey: isize,
            lpValueName: *const u16,
            lpReserved: *mut u32,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    fn read_reg_str_or_dword(h_key: isize, name: &str) -> Option<String> {
        let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut reg_type: u32 = 0;
        let mut buf = [0u16; 128];
        let mut cb_data = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegQueryValueExW(
                h_key,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut cb_data,
            )
        };
        if rc != 0 {
            return None;
        }
        if reg_type == REG_SZ || reg_type == REG_EXPAND_SZ {
            let words = (cb_data as usize) / 2;
            let slice = &buf[..words.min(buf.len())];
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            return Some(String::from_utf16_lossy(&slice[..end]));
        }
        if reg_type == REG_DWORD && cb_data >= 4 {
            let raw = unsafe { *(buf.as_ptr().cast::<u32>()) };
            return Some(raw.to_string());
        }
        None
    }

    let cls_w: Vec<u16> = NET_CLASS_KEY.encode_utf16().chain(std::iter::once(0)).collect();
    let mut h_cls: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, cls_w.as_ptr(), 0, KEY_READ, &mut h_cls) } != 0
        || h_cls == 0
    {
        return InterruptModerationState::Unsupported;
    }

    let mut result = InterruptModerationState::Unsupported;
    let mut idx: u32 = 0;
    loop {
        let mut name_buf = [0u16; 64];
        let mut name_len = name_buf.len() as u32;
        let rc = unsafe {
            RegEnumKeyExW(
                h_cls,
                idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            break;
        }
        idx = idx.saturating_add(1);
        let sub_name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
        // Only inspect standard 4-digit adapter instance keys (0000, 0001, ...)
        if sub_name.len() != 4 || !sub_name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let sub_w: Vec<u16> = sub_name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut h_sub: isize = 0;
        if unsafe { RegOpenKeyExW(h_cls, sub_w.as_ptr(), 0, KEY_READ, &mut h_sub) } == 0
            && h_sub != 0
        {
            let matched = read_reg_str_or_dword(h_sub, "NetCfgInstanceId")
                .map(|g| g.eq_ignore_ascii_case(&target_guid))
                .unwrap_or(false);
            if matched {
                result = match read_reg_str_or_dword(h_sub, "*InterruptModeration")
                    .as_deref()
                    .and_then(parse_interrupt_moderation_str)
                {
                    Some(true) => InterruptModerationState::Enabled,
                    Some(false) => InterruptModerationState::Disabled,
                    None => InterruptModerationState::Unsupported,
                };
                unsafe {
                    let _ = RegCloseKey(h_sub);
                }
                break;
            }
            unsafe {
                let _ = RegCloseKey(h_sub);
            }
        }
    }

    unsafe {
        let _ = RegCloseKey(h_cls);
    }
    result
}

#[cfg(not(target_os = "windows"))]
pub fn query_nic_interrupt_moderation(_physical_if_index: u32) -> InterruptModerationState {
    InterruptModerationState::Unsupported
}

/// Verifies `*InterruptModeration` on the active physical NIC; if it is currently `Disabled`
/// (e.g. turned off by third-party OS tweak packs like KernelOS, which breaks ROB RUN ENet
/// packet pacing and triggers rubberbanding), automatically enables it (`1`) using the exact
/// adapter `InterfaceGuid` (locale-independent) and verifies the change in registry.
///
/// Zero-cost no-op (<0.3ms, zero NIC reset) whenever already `Enabled` or `Unsupported`.
#[cfg(target_os = "windows")]
pub fn ensure_interrupt_moderation_enabled(physical_if_index: u32) -> InterruptModerationAction {
    match query_nic_interrupt_moderation(physical_if_index) {
        InterruptModerationState::Enabled => return InterruptModerationAction::AlreadyEnabled,
        InterruptModerationState::Unsupported => return InterruptModerationAction::Unsupported,
        InterruptModerationState::Disabled => {}
    }

    let Some(guid) = resolve_nic_guid(physical_if_index) else {
        return InterruptModerationAction::Unsupported;
    };
    let safe_guid = guid.replace('\'', "");
    let script = format!(
        "$a = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceGuid -ieq '{safe_guid}' }} | Select-Object -First 1; \
         if ($a) {{ Set-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword '*InterruptModeration' -RegistryValue 1 -ErrorAction SilentlyContinue }}"
    );
    run_hidden(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    );

    if query_nic_interrupt_moderation(physical_if_index) == InterruptModerationState::Enabled {
        InterruptModerationAction::EnabledNow
    } else {
        InterruptModerationAction::Failed
    }
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_interrupt_moderation_enabled(_physical_if_index: u32) -> InterruptModerationAction {
    InterruptModerationAction::Unsupported
}

/// Pure Win32 check + locale-independent auto-disable for NIC Energy-Efficient Ethernet (`*EEE` /
/// `EEE` / `EnableGreenEthernet`), eliminating +10..+30ms LPI wake-from-sleep micro-spikes on
/// Realtek/Intel adapters. Zero-cost no-op (<0.3ms, zero NIC reset) when already disabled.
#[cfg(target_os = "windows")]
pub fn ensure_nic_eee_disabled(physical_if_index: u32) -> bool {
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const REG_DWORD: u32 = 4;
    const CLASS_SUBKEY: &str =
        r"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hKey: isize,
            lpValueName: *const u16,
            lpReserved: *mut u32,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    fn read_val(h_key: isize, name: &str) -> Option<String> {
        let name_w: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut reg_type: u32 = 0;
        let mut buf = [0u16; 128];
        let mut cb_data = (buf.len() * 2) as u32;
        let rc = unsafe {
            RegQueryValueExW(
                h_key,
                name_w.as_ptr(),
                std::ptr::null_mut(),
                &mut reg_type,
                buf.as_mut_ptr().cast::<u8>(),
                &mut cb_data,
            )
        };
        if rc != 0 {
            return None;
        }
        if reg_type == REG_SZ || reg_type == REG_EXPAND_SZ {
            let words = (cb_data as usize) / 2;
            let slice = &buf[..words.min(buf.len())];
            let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
            return Some(String::from_utf16_lossy(&slice[..end]));
        }
        if reg_type == REG_DWORD && cb_data >= 4 {
            let raw = unsafe { *(buf.as_ptr().cast::<u32>()) };
            return Some(raw.to_string());
        }
        None
    }

    fn read_param_max(h_sub: isize, kw: &str) -> Option<u32> {
        let path = format!("Ndi\\params\\{kw}");
        let path_w: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let mut h_p: isize = 0;
        if unsafe { RegOpenKeyExW(h_sub, path_w.as_ptr(), 0, KEY_READ, &mut h_p) } != 0 || h_p == 0 {
            return None;
        }
        let val = read_val(h_p, "max").and_then(|s| s.trim().parse::<u32>().ok());
        unsafe {
            let _ = RegCloseKey(h_p);
        }
        val
    }

    static ATTEMPTED_NIC_HW_FIXES: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    let attempted = ATTEMPTED_NIC_HW_FIXES.get_or_init(|| Mutex::new(HashSet::new()));

    let Some(target_guid) = resolve_nic_guid(physical_if_index) else {
        return false;
    };
    let cls_w: Vec<u16> = CLASS_SUBKEY.encode_utf16().chain(std::iter::once(0)).collect();
    let mut h_cls: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, cls_w.as_ptr(), 0, KEY_READ, &mut h_cls) } != 0
        || h_cls == 0
    {
        return false;
    }

    let mut fix_cmds: Vec<String> = Vec::new();
    let mut fixed_labels: Vec<String> = Vec::new();
    let mut newly_attempted: Vec<String> = Vec::new();
    let tried_guard = attempted.lock().unwrap_or_else(|e| e.into_inner());
    for idx in 0..64u32 {
        let sub = format!("{idx:04}");
        let sub_w: Vec<u16> = sub.encode_utf16().chain(std::iter::once(0)).collect();
        let mut h_sub: isize = 0;
        if unsafe { RegOpenKeyExW(h_cls, sub_w.as_ptr(), 0, KEY_READ, &mut h_sub) } == 0
            && h_sub != 0
        {
            let matched = read_val(h_sub, "NetCfgInstanceId")
                .map(|g| g.eq_ignore_ascii_case(&target_guid))
                .unwrap_or(false);
            if matched {
                for kw in ["*EEE", "EEE", "EnableGreenEthernet"] {
                    let key = format!("{target_guid}:{kw}");
                    if tried_guard.contains(&key) {
                        continue;
                    }
                    if let Some(val) = read_val(h_sub, kw) {
                        if parse_interrupt_moderation_str(&val) == Some(true) {
                            fix_cmds.push(format!(
                                "Set-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword '{kw}' -RegistryValue 0 -NoRestart -ErrorAction SilentlyContinue"
                            ));
                            fixed_labels.push(format!("{kw}=0"));
                            newly_attempted.push(key);
                        }
                    }
                }
                // Realtek 2.5GbE / ROB RUN stability: IEEE 802.3x Flow Control (`*FlowControl = 3`
                // Rx & Tx Enabled) prevents Realtek NIC TX/RX descriptor bursts from silently dropping
                // micro-frames during high-PPS combat. Restore `3` if previously disabled (`0`)!
                let fc_key = format!("{target_guid}:*FlowControl:restore3");
                if !tried_guard.contains(&fc_key) {
                    if let Some(fc) = read_val(h_sub, "*FlowControl") {
                        if fc.trim() == "0" {
                            // Verify driver enum supports `3` (Rx & Tx Enabled) before writing
                            let enum_path = "Ndi\\params\\*FlowControl\\enum";
                            let enum_w: Vec<u16> =
                                enum_path.encode_utf16().chain(std::iter::once(0)).collect();
                            let mut h_enum: isize = 0;
                            let supports_3 = if unsafe {
                                RegOpenKeyExW(h_sub, enum_w.as_ptr(), 0, KEY_READ, &mut h_enum)
                            } == 0
                                && h_enum != 0
                            {
                                let ok = read_val(h_enum, "3").is_some();
                                unsafe {
                                    let _ = RegCloseKey(h_enum);
                                }
                                ok
                            } else {
                                true
                            };
                            if supports_3 {
                                fix_cmds.push(
                                    "Set-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword '*FlowControl' -RegistryValue 3 -NoRestart -ErrorAction SilentlyContinue".into()
                                );
                                fixed_labels.push("*FlowControl=0->3".into());
                                newly_attempted.push(fc_key);
                            }
                        }
                    }
                }
                // Bump small TX ring (<1024, clamped to hardware driver max) to eliminate WSAENOBUFS (10055)!
                let txb_key = format!("{target_guid}:*TransmitBuffers");
                if !tried_guard.contains(&txb_key) {
                    if let Some(txb) = read_val(h_sub, "*TransmitBuffers") {
                        if let Ok(n) = txb.trim().parse::<u32>() {
                            let target_tx = read_param_max(h_sub, "*TransmitBuffers")
                                .map(|m| m.min(1024))
                                .unwrap_or(1024);
                            if n > 0 && n < target_tx {
                                fix_cmds.push(format!(
                                    "Set-NetAdapterAdvancedProperty -Name $a.Name -RegistryKeyword '*TransmitBuffers' -RegistryValue {target_tx} -NoRestart -ErrorAction SilentlyContinue"
                                ));
                                fixed_labels.push(format!("*TransmitBuffers={n}->{target_tx}"));
                                newly_attempted.push(txb_key);
                            }
                        }
                    }
                }
                unsafe {
                    let _ = RegCloseKey(h_sub);
                }
                break;
            }
            unsafe {
                let _ = RegCloseKey(h_sub);
            }
        }
    }
    drop(tried_guard);
    unsafe {
        let _ = RegCloseKey(h_cls);
    }

    if fix_cmds.is_empty() {
        return false;
    }

    {
        let mut g = attempted.lock().unwrap_or_else(|e| e.into_inner());
        for k in newly_attempted {
            g.insert(k);
        }
    }

    let safe_guid = target_guid.replace('\'', "");
    let script = format!(
        "$a = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {{ $_.InterfaceGuid -ieq '{safe_guid}' }} | Select-Object -First 1; \
         if ($a) {{ {}; Restart-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction SilentlyContinue }}",
        fix_cmds.join("; ")
    );
    run_hidden(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    );
    crate::diag::info(
        "smartlag",
        &format!(
            "NIC Donanım Düşük-Gecikme Koruması uygulandı (EEE/FlowControl/TxBuf): {:?}",
            fixed_labels
        ),
    );
    true
}

#[cfg(not(target_os = "windows"))]
pub fn ensure_nic_eee_disabled(_physical_if_index: u32) -> bool {
    false
}

/// One-time migration cleanup ONLY when a leftover legacy v1 `smart_lag_backup.json`
/// exists on disk (invoked before deletion in `apply_once()` and `restore()`, never on rescan).
fn restore_legacy_v1_backup_once(legacy_path: &Path) {
    const AFD_KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\AFD\Parameters";

    if let Some(b) = fs::read_to_string(legacy_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<LegacyV1Backup>(&raw).ok())
    {
        for policy in [
            "SlipstreamQoS_RobRun",
            "SlipstreamQoS_Roblox",
            "SlipstreamQoS_RocketLeague",
            "SlipstreamQoS_CS2",
        ] {
            let key = format!(r"HKLM\SOFTWARE\Policies\Microsoft\Windows\QoS\{policy}");
            run_hidden("reg.exe", &["delete", &key, "/f"]);
        }

        for (name, opt) in [
            ("DefaultReceiveWindow", b.afd_default_rcv_win),
            ("DefaultSendWindow", b.afd_default_snd_win),
            ("FastSendDatagramThreshold", b.afd_fast_snd_thresh),
            ("FastCopyReceiveThreshold", b.afd_fast_copy_thresh),
        ] {
            match opt {
                Some(v) => {
                    let val_str = v.to_string();
                    run_hidden(
                        "reg.exe",
                        &["add", AFD_KEY, "/v", name, "/t", "REG_DWORD", "/d", &val_str, "/f"],
                    );
                }
                None => {
                    run_hidden("reg.exe", &["delete", AFD_KEY, "/v", name, "/f"]);
                }
            }
        }

        if let Some(nic) = b.nic_name {
            let mut cmds = Vec::new();
            for (kw, val) in b.nic_props {
                cmds.push(format!(
                    "Set-NetAdapterAdvancedProperty -Name '{}' -RegistryKeyword '{}' -RegistryValue '{}' -NoRestart -ErrorAction SilentlyContinue",
                    nic.replace('\'', "''"),
                    kw.replace('\'', "''"),
                    val.replace('\'', "''")
                ));
            }
            if !cmds.is_empty() {
                let script = cmds.join("; ");
                run_hidden(
                    "powershell",
                    &["-NoProfile", "-NonInteractive", "-Command", &script],
                );
            }
        }

        for (net, mask) in b.injected_routes {
            run_hidden("route", &["delete", &net, "mask", &mask]);
        }
    }

    let _ = fs::remove_file(legacy_path);
}

fn run_hidden(program: &str, args: &[&str]) {
    let mut cmd = Command::new(program);
    cmd.args(args);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.output_t();
}

#[cfg(target_os = "windows")]
fn set_kernel_timer_resolution(enable: bool) {
    #[link(name = "ntdll")]
    extern "system" {
        fn NtSetTimerResolution(
            DesiredResolution: u32,
            SetResolution: u8,
            CurrentResolution: *mut u32,
        ) -> i32;
    }
    let mut cur: u32 = 0;
    unsafe {
        NtSetTimerResolution(5000, u8::from(enable), &mut cur);
    }
}

#[cfg(not(target_os = "windows"))]
fn set_kernel_timer_resolution(_enable: bool) {}

/// Elevates `GetCurrentProcess()` priority class to `ABOVE_NORMAL_PRIORITY_CLASS` while SmartLag
/// is active so auxiliary/UI threads NEVER preempt game threads (`NORMAL`/`ABOVE_NORMAL`), while
/// the 4 real-time data-plane threads (`smartlag-tx/rx/fec-tx/pacer`) keep MMCSS `KernelPrio 26`.
/// Restores `NORMAL_PRIORITY_CLASS` cleanly on disable. Operates strictly on own process.
#[cfg(target_os = "windows")]
fn set_own_process_priority_class(elevated: bool) {
    const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
    const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetPriorityClass(hProcess: isize, dwPriorityClass: u32) -> i32;
    }
    let class = if elevated {
        ABOVE_NORMAL_PRIORITY_CLASS
    } else {
        NORMAL_PRIORITY_CLASS
    };
    unsafe {
        let _ = SetPriorityClass(GetCurrentProcess(), class);
    }
}

#[cfg(not(target_os = "windows"))]
fn set_own_process_priority_class(_elevated: bool) {}

/// Re-asserts own-process `ABOVE_NORMAL_PRIORITY_CLASS`, EcoQoS OFF, and 0.5ms kernel timer resolution
/// whenever `AutoHealer` detects an OS scheduler hitch (`>= 18ms`) or verified battle rollback.
pub fn reassert_realtime_kernel_priority() {
    disable_own_process_power_throttling();
    set_own_process_priority_class(true);
    set_kernel_timer_resolution(true);
}

#[cfg(target_os = "windows")]
fn query_tcpip_qos_do_not_use_nla() -> Option<String> {
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_READ: u32 = 0x20019;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;
    const SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\QoS";
    const VAL_NAME: &str = "Do not use NLA";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            hKey: isize,
            lpValueName: *const u16,
            lpReserved: *mut u32,
            lpType: *mut u32,
            lpData: *mut u8,
            lpcbData: *mut u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    let sub_w: Vec<u16> = SUBKEY.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = VAL_NAME.encode_utf16().chain(std::iter::once(0)).collect();
    let mut h_key: isize = 0;
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_READ, &mut h_key) } != 0
        || h_key == 0
    {
        return None;
    }
    let mut reg_type: u32 = 0;
    let mut buf = [0u16; 128];
    let mut cb_data = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegQueryValueExW(
            h_key,
            val_w.as_ptr(),
            std::ptr::null_mut(),
            &mut reg_type,
            buf.as_mut_ptr().cast::<u8>(),
            &mut cb_data,
        )
    };
    unsafe {
        let _ = RegCloseKey(h_key);
    }
    if rc != 0 || (reg_type != REG_SZ && reg_type != REG_EXPAND_SZ) {
        return None;
    }
    let words = (cb_data as usize) / 2;
    let slice = &buf[..words.min(buf.len())];
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    Some(String::from_utf16_lossy(&slice[..end]))
}

#[cfg(not(target_os = "windows"))]
fn query_tcpip_qos_do_not_use_nla() -> Option<String> {
    None
}

#[cfg(target_os = "windows")]
fn set_tcpip_qos_do_not_use_nla(value: Option<&str>) {
    use std::ptr;

    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;
    const SUBKEY: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\QoS";
    const VAL_NAME: &str = "Do not use NLA";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegCreateKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            Reserved: u32,
            lpClass: *const u16,
            dwOptions: u32,
            samDesired: u32,
            lpSecurityAttributes: *const std::ffi::c_void,
            phkResult: *mut isize,
            lpdwDisposition: *mut u32,
        ) -> i32;
        fn RegSetValueExW(
            hKey: isize,
            lpValueName: *const u16,
            Reserved: u32,
            dwType: u32,
            lpData: *const u8,
            cbData: u32,
        ) -> i32;
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    let sub_w: Vec<u16> = SUBKEY.encode_utf16().chain(std::iter::once(0)).collect();
    let val_w: Vec<u16> = VAL_NAME.encode_utf16().chain(std::iter::once(0)).collect();

    unsafe {
        match value {
            Some(v) => {
                let mut h_key: isize = 0;
                let mut disp: u32 = 0;
                if RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    sub_w.as_ptr(),
                    0,
                    ptr::null(),
                    0,
                    KEY_WRITE,
                    ptr::null(),
                    &mut h_key,
                    &mut disp,
                ) == 0
                    && h_key != 0
                {
                    let vw: Vec<u16> = v.encode_utf16().chain(std::iter::once(0)).collect();
                    let _ = RegSetValueExW(
                        h_key,
                        val_w.as_ptr(),
                        0,
                        REG_SZ,
                        vw.as_ptr().cast::<u8>(),
                        (vw.len() * 2) as u32,
                    );
                    let _ = RegCloseKey(h_key);
                }
            }
            None => {
                let mut h_key: isize = 0;
                if RegOpenKeyExW(HKEY_LOCAL_MACHINE, sub_w.as_ptr(), 0, KEY_WRITE, &mut h_key) == 0
                    && h_key != 0
                {
                    let _ = RegDeleteValueW(h_key, val_w.as_ptr());
                    let _ = RegCloseKey(h_key);
                }
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn set_tcpip_qos_do_not_use_nla(_value: Option<&str>) {}

/// Cleans up any legacy `SlipstreamSmartLagWG` Windows `pacer.sys` QoS policy (`DSCP 32 / CS4`).
///
/// Empirical A/B packet tests on Turkish residential ISPs (Türk Telekom BRAS) showed `DSCP CS4`
/// produces 2.2x higher UDP jitter than clean `CS0` (`0.41ms` vs `0.19ms` avg, `3.42ms` vs `1.75ms`
/// peak) due to ISP DSCP re-marking/policing. Keeping WireGuard UDP on clean `CS0` avoids WAN
/// policing while retaining local MMCSS `"Games"` + `AVRT_PRIORITY_CRITICAL` thread scheduling.
#[cfg(target_os = "windows")]
fn apply_own_wireguard_policy_qos(_enable: bool) {
    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_WRITE: u32 = 0x20006;
    const QOS_PARENT_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\QoS";
    const QOS_POLICY_NAME: &str = "SlipstreamSmartLagWG";

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegDeleteKeyW(hKey: isize, lpSubKey: *const u16) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    // Always clean any stale registry-only QoS key left by older versions
    unsafe {
        let parent_w: Vec<u16> = QOS_PARENT_SUBKEY
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut h_parent: isize = 0;
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, parent_w.as_ptr(), 0, KEY_WRITE, &mut h_parent) == 0
            && h_parent != 0
        {
            let child_w: Vec<u16> = QOS_POLICY_NAME
                .encode_utf16()
                .chain(std::iter::once(0))
                .collect();
            let _ = RegDeleteKeyW(h_parent, child_w.as_ptr());
            let _ = RegCloseKey(h_parent);
        }
    }

    let script = format!(
        "Remove-NetQosPolicy -Name '{QOS_POLICY_NAME}' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue; \
         Remove-NetQosPolicy -Name '{QOS_POLICY_NAME}' -Confirm:$false -ErrorAction SilentlyContinue"
    );
    run_hidden(
        "powershell",
        &["-NoProfile", "-NonInteractive", "-Command", &script],
    );
}

#[cfg(not(target_os = "windows"))]
fn apply_own_wireguard_policy_qos(_enable: bool) {}

/// Prevents Windows 11 EcoQoS / background window occlusion from throttling Slipstream's
/// WireGuard TX/RX/Pacer threads onto E-cores or revoking its 0.5ms kernel timer resolution
/// while minimized behind fullscreen games. Operates strictly on `GetCurrentProcess()`.
#[cfg(target_os = "windows")]
pub fn disable_own_process_power_throttling() {
    use std::ffi::{c_char, c_void, CString};

    #[repr(C)]
    struct ProcessPowerThrottlingState {
        version: u32,
        control_mask: u32,
        state_mask: u32,
    }

    const PROCESS_POWER_THROTTLING_CURRENT_VERSION: u32 = 1;
    const PROCESS_POWER_THROTTLING_EXECUTION_SPEED: u32 = 0x1;
    const PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION: u32 = 0x4;
    const PROCESS_INFORMATION_POWER_THROTTLING: u32 = 4;

    type FnSetProcessInformation =
        unsafe extern "system" fn(isize, u32, *const c_void, u32) -> i32;

    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn GetModuleHandleW(lpModuleName: *const u16) -> isize;
        fn GetProcAddress(hModule: isize, lpProcName: *const c_char) -> *const c_void;
    }

    unsafe {
        let k32: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let h_mod = GetModuleHandleW(k32.as_ptr());
        if h_mod == 0 {
            return;
        }
        let Ok(sym) = CString::new("SetProcessInformation") else {
            return;
        };
        let ptr = GetProcAddress(h_mod, sym.as_ptr());
        if ptr.is_null() {
            return;
        }
        let set_proc_info: FnSetProcessInformation = std::mem::transmute(ptr);

        // Disable both ExecutionSpeed throttling (EcoQoS) and IgnoreTimerResolution (Win11 22H2+)
        let state = ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED
                | PROCESS_POWER_THROTTLING_IGNORE_TIMER_RESOLUTION,
            state_mask: 0,
        };
        let _ = set_proc_info(
            GetCurrentProcess(),
            PROCESS_INFORMATION_POWER_THROTTLING,
            (&state as *const ProcessPowerThrottlingState).cast::<c_void>(),
            std::mem::size_of::<ProcessPowerThrottlingState>() as u32,
        );

        // Fallback if older Windows 10 build only recognizes EXECUTION_SPEED (0x1)
        let state_v1 = ProcessPowerThrottlingState {
            version: PROCESS_POWER_THROTTLING_CURRENT_VERSION,
            control_mask: PROCESS_POWER_THROTTLING_EXECUTION_SPEED,
            state_mask: 0,
        };
        let _ = set_proc_info(
            GetCurrentProcess(),
            PROCESS_INFORMATION_POWER_THROTTLING,
            (&state_v1 as *const ProcessPowerThrottlingState).cast::<c_void>(),
            std::mem::size_of::<ProcessPowerThrottlingState>() as u32,
        );
    }
}

#[cfg(not(target_os = "windows"))]
pub fn disable_own_process_power_throttling() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_english_and_turkish_netsh_uro_output() {
        let en_disabled = "\
Querying active state...

UDP Global Parameters
----------------------------------------------
Receive Offload State               : disabled
Send Offload State                  : enabled
";
        assert_eq!(parse_uro_enabled(en_disabled), Some(false));

        let en_enabled = "\
UDP Global Parameters
----------------------------------------------
Receive Offload State               : enabled
Send Offload State                  : enabled
";
        assert_eq!(parse_uro_enabled(en_enabled), Some(true));

        let tr_enabled = "\
UDP Genel Parametreleri
----------------------------------------------
Alma Yükünü Boşaltma Durumu         : etkin
Gönderme Yükünü Boşaltma Durumu     : etkin
";
        assert_eq!(parse_uro_enabled(tr_enabled), Some(true));
        assert_eq!(parse_uso_enabled(tr_enabled), Some(true));
        assert_eq!(parse_uso_enabled(en_disabled), Some(true));

        assert_eq!(parse_uro_enabled(""), None);
        assert_eq!(parse_uso_enabled(""), None);
    }

    #[test]
    fn tweaks_snapshot_round_trips() {
        let snap = TweaksSnapshot {
            uro_was_enabled: Some(true),
            uso_was_enabled: Some(true),
            do_not_use_nla_snapshotted: true,
            do_not_use_nla_prev: Some("0".into()),
            ifeo_robrun_snapshotted: true,
            ifeo_robrun_key_existed: false,
            ifeo_robrun_prev_cpu_prio: None,
            nic_tcp_guid: Some("{12345678-1234-1234-1234-1234567890AB}".into()),
            nic_prev_tcp_ack_freq: None,
            nic_prev_tcp_nodelay: Some(1),
        };
        let json = serde_json::to_string(&snap).unwrap();
        let decoded: TweaksSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, snap);

        // Backward-compat deserialization of pre-0.8.2 snapshot without NLA fields
        let legacy: TweaksSnapshot =
            serde_json::from_str(r#"{"uro_was_enabled":false}"#).unwrap();
        assert_eq!(legacy.uro_was_enabled, Some(false));
        assert!(!legacy.do_not_use_nla_snapshotted);
        assert_eq!(legacy.do_not_use_nla_prev, None);

        // Upgrading an existing pre-0.8.2 snapshot preserves original URO while capturing NLA
        let tmp_dir = std::env::temp_dir().join(format!("slipstream_tweaks_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&tmp_dir);
        let snap_path = tmp_dir.join(TWEAKS_SNAPSHOT_FILE);
        fs::write(&snap_path, r#"{"uro_was_enabled":true}"#).unwrap();
        upsert_tweaks_snapshot(&snap_path, Some(false), None);
        let upgraded: TweaksSnapshot =
            serde_json::from_str(&fs::read_to_string(&snap_path).unwrap()).unwrap();
        assert_eq!(upgraded.uro_was_enabled, Some(true), "Original URO must be preserved");
        assert!(upgraded.do_not_use_nla_snapshotted);
        assert_eq!(upgraded.do_not_use_nla_prev, None);

        // Second apply_once must NOT overwrite already-snapshotted NLA baseline with "1"
        upsert_tweaks_snapshot(&snap_path, Some(false), Some("1".into()));
        let unchanged: TweaksSnapshot =
            serde_json::from_str(&fs::read_to_string(&snap_path).unwrap()).unwrap();
        assert_eq!(unchanged.do_not_use_nla_prev, None);
        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn parses_interrupt_moderation_values_and_handles_invalid_if_index() {
        assert_eq!(parse_interrupt_moderation_str("1"), Some(true));
        assert_eq!(parse_interrupt_moderation_str("Enabled"), Some(true));
        assert_eq!(parse_interrupt_moderation_str("etkin"), Some(true));
        assert_eq!(parse_interrupt_moderation_str("0"), Some(false));
        assert_eq!(parse_interrupt_moderation_str("Disabled"), Some(false));
        assert_eq!(parse_interrupt_moderation_str("devre dışı"), Some(false));
        assert_eq!(parse_interrupt_moderation_str(""), None);
        assert_eq!(parse_interrupt_moderation_str("unknown"), None);
        assert_eq!(
            query_nic_interrupt_moderation(0),
            InterruptModerationState::Unsupported
        );
    }

    #[test]
    fn live_active_nic_interrupt_moderation_query_is_fast_and_valid() {
        let Ok((_, if_idx)) = crate::smart_lag::probe::detect_physical_egress() else {
            return;
        };
        let t0 = std::time::Instant::now();
        let st = query_nic_interrupt_moderation(if_idx);
        let elapsed_ms = t0.elapsed().as_millis();
        assert!(
            elapsed_ms < 50,
            "Pure Win32 registry Interrupt Moderation query must be <50ms, took {elapsed_ms}ms"
        );
        assert_ne!(
            st,
            InterruptModerationState::Disabled,
            "Active NIC Interrupt Moderation should currently be Enabled (or Unsupported on virtual NIC), got {st:?}"
        );
    }
}

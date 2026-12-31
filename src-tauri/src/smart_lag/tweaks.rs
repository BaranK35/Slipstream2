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
    collections::HashMap,
    fs,
    path::Path,
    process::Command,
};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const TWEAKS_SNAPSHOT_FILE: &str = "smart_lag_tweaks.json";
const LEGACY_V1_BACKUP_FILE: &str = "smart_lag_backup.json";

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
struct TweaksSnapshot {
    uro_was_enabled: Option<bool>,
    #[serde(default)]
    do_not_use_nla_snapshotted: bool,
    #[serde(default)]
    do_not_use_nla_prev: Option<String>,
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
pub fn apply_once(data_dir: &Path) {
    // Restore any leftover v1 backup cleanly BEFORE deleting the marker so prior NIC/AFD/QoS
    // settings from an older crashed session are never stranded.
    let legacy_path = data_dir.join(LEGACY_V1_BACKUP_FILE);
    if legacy_path.exists() {
        restore_legacy_v1_backup_once(&legacy_path);
    }

    disable_own_process_power_throttling();
    set_own_process_priority_class(true);
    set_kernel_timer_resolution(true);

    let snap_path = data_dir.join(TWEAKS_SNAPSHOT_FILE);
    let current_uro = query_uro_enabled();
    let current_nla = query_tcpip_qos_do_not_use_nla();
    upsert_tweaks_snapshot(&snap_path, current_uro, current_nla);

    set_tcpip_qos_do_not_use_nla(Some("1"));
    apply_own_wireguard_policy_qos(true);

    // Only invoke netsh UDP URO write if URO is actually enabled; avoids redundant
    // Windows UDP stack resets when activating on game launch (`robrun_only` mode).
    if current_uro == Some(true) {
        set_uro_state(false);
    }
}

/// Releases the 0.5ms kernel timer, restores `NORMAL_PRIORITY_CLASS`, removes SmartLag's
/// own-process `ActiveStore` NetQosPolicy, restores exact snapshotted `Tcpip\QoS` `"Do not use NLA"`
/// and UDP Receive Offload (`uro`) states from `data/smart_lag_tweaks.json`, and performs a
/// one-time legacy v1 backup restoration if `data/smart_lag_backup.json` still exists.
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
            if snap.do_not_use_nla_snapshotted {
                set_tcpip_qos_do_not_use_nla(snap.do_not_use_nla_prev.as_deref());
            }
        }
        let _ = fs::remove_file(&snap_path);
    }

    let legacy_path = data_dir.join(LEGACY_V1_BACKUP_FILE);
    if legacy_path.exists() {
        restore_legacy_v1_backup_once(&legacy_path);
    }
}

fn query_uro_enabled() -> Option<bool> {
    let mut cmd = Command::new("netsh");
    cmd.args(["int", "udp", "show", "global"]);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let out = cmd.output_t().ok()?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_uro_enabled(&stdout)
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

fn set_uro_state(enabled: bool) {
    let arg = if enabled { "uro=enabled" } else { "uro=disabled" };
    let mut cmd = Command::new("netsh");
    cmd.args(["int", "udp", "set", "global", arg]);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.output_t();
}

/// Writes `smart_lag_tweaks.json` if missing, or upgrades a pre-0.8.2 snapshot that did not yet
/// capture `Tcpip\QoS\Do not use NLA` (preserving its original `uro_was_enabled` value).
fn upsert_tweaks_snapshot(
    snap_path: &Path,
    current_uro: Option<bool>,
    current_nla: Option<String>,
) {
    let existing = fs::read_to_string(snap_path)
        .ok()
        .and_then(|raw| serde_json::from_str::<TweaksSnapshot>(&raw).ok());
    let updated = match existing {
        Some(snap) if snap.do_not_use_nla_snapshotted => return,
        Some(mut snap) => {
            snap.do_not_use_nla_snapshotted = true;
            snap.do_not_use_nla_prev = current_nla;
            snap
        }
        None => TweaksSnapshot {
            uro_was_enabled: current_uro,
            do_not_use_nla_snapshotted: true,
            do_not_use_nla_prev: current_nla,
        },
    };
    if let Ok(json) = serde_json::to_string_pretty(&updated) {
        if let Some(parent) = snap_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(snap_path, json);
    }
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

/// Sets `GetCurrentProcess()` priority class to `ABOVE_NORMAL_PRIORITY_CLASS` while SmartLag
/// is active so realtime WireGuard TX/RX/Pacer threads are never starved by background apps,
/// restoring `NORMAL_PRIORITY_CLASS` cleanly on disable. Operates strictly on own process.
#[cfg(target_os = "windows")]
fn set_own_process_priority_class(above_normal: bool) {
    const NORMAL_PRIORITY_CLASS: u32 = 0x0000_0020;
    const ABOVE_NORMAL_PRIORITY_CLASS: u32 = 0x0000_8000;
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> isize;
        fn SetPriorityClass(hProcess: isize, dwPriorityClass: u32) -> i32;
    }
    let class = if above_normal {
        ABOVE_NORMAL_PRIORITY_CLASS
    } else {
        NORMAL_PRIORITY_CLASS
    };
    unsafe {
        let _ = SetPriorityClass(GetCurrentProcess(), class);
    }
}

#[cfg(not(target_os = "windows"))]
fn set_own_process_priority_class(_above_normal: bool) {}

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

/// Configures a strictly own-process Windows `pacer.sys` QoS policy (`SlipstreamSmartLagWG`,
/// `DSCPAction = 32` / `CS4`) via PowerShell `New-NetQosPolicy -PolicyStore ActiveStore` ONCE
/// on enable and removes it via `Remove-NetQosPolicy` on restore.
///
/// Using `ActiveStore` activates DSCP CS4 immediately in `pacer.sys` without requiring a reboot
/// or risking `gpsvc` policy overwrite, while also cleaning any legacy registry-only key.
#[cfg(target_os = "windows")]
fn apply_own_wireguard_policy_qos(enable: bool) {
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

    if !enable {
        let script = format!(
            "Remove-NetQosPolicy -Name '{QOS_POLICY_NAME}' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue; \
             Remove-NetQosPolicy -Name '{QOS_POLICY_NAME}' -Confirm:$false -ErrorAction SilentlyContinue"
        );
        run_hidden(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", &script],
        );
        return;
    }

    let Ok(exe_path) = std::env::current_exe() else {
        return;
    };
    let exe_str = exe_path.to_string_lossy();
    if exe_str.is_empty() {
        return;
    }
    let escaped_exe = exe_str.replace('\'', "''");
    let script = format!(
        "Remove-NetQosPolicy -Name '{QOS_POLICY_NAME}' -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue; \
         Remove-NetQosPolicy -Name '{QOS_POLICY_NAME}' -Confirm:$false -ErrorAction SilentlyContinue; \
         New-NetQosPolicy -Name '{QOS_POLICY_NAME}' -AppPathNameMatchCondition '{escaped_exe}' -IPProtocolMatchCondition UDP -DSCPAction 32 -NetworkProfile All -PolicyStore ActiveStore -ErrorAction Stop | Out-Null"
    );
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", &script]);
    cmd.creation_flags(CREATE_NO_WINDOW);
    match cmd.output_t() {
        Ok(o) if o.status.success() => {
            crate::diag::info(
                "smartlag",
                "pacer.sys ActiveStore NetQosPolicy (DSCP CS4=32, UDP) aktif",
            );
        }
        Ok(o) => {
            let err = String::from_utf8_lossy(&o.stderr);
            crate::diag::warn(
                "smartlag",
                &format!("New-NetQosPolicy ActiveStore uygulanamadı: {}", err.trim()),
            );
        }
        Err(e) => {
            crate::diag::warn("smartlag", &format!("New-NetQosPolicy hatası: {e}"));
        }
    }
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

        assert_eq!(parse_uro_enabled(""), None);
    }

    #[test]
    fn tweaks_snapshot_round_trips() {
        let snap = TweaksSnapshot {
            uro_was_enabled: Some(true),
            do_not_use_nla_snapshotted: true,
            do_not_use_nla_prev: Some("0".into()),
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
}

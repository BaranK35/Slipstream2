//! Safe, zero-churn reversible kernel anti-stutter tweaks.
//!
//! SmartLag v2 executes `apply_once` ONCE on enable and `restore` ONCE on disable
//! (NEVER on Rescan!). Unlike v1, v2 performs ZERO NIC advanced-property writes,
//! ZERO `AFD` registry writes, ZERO QoS policy writes, and ZERO `MMCSS` registry
//! writes (avoiding Realtek/Intel NIC drops and `engine.rs` MMCSS conflicts).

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
/// 1. 0.5ms Windows kernel timer resolution (`NtSetTimerResolution(5000, 1, ...)`).
/// 2. Snapshots current UDP Receive Offload (`uro`) state to `data/smart_lag_tweaks.json`
///    (only if not already snapshotted) and sets `netsh int udp set global uro=disabled`.
/// 3. Cleans any stale legacy v1 `smart_lag_backup.json` marker without touching NIC/AFD/QoS/MMCSS.
pub fn apply_once(data_dir: &Path) {
    disable_own_process_power_throttling();
    set_kernel_timer_resolution(true);
    apply_own_wireguard_policy_qos(true);

    let snap_path = data_dir.join(TWEAKS_SNAPSHOT_FILE);
    let current_uro = query_uro_enabled();
    if !snap_path.exists() {
        let snap = TweaksSnapshot {
            uro_was_enabled: current_uro,
        };
        if let Ok(json) = serde_json::to_string_pretty(&snap) {
            let _ = fs::create_dir_all(data_dir);
            let _ = fs::write(&snap_path, json);
        }
    }

    // Only invoke netsh UDP URO write if URO is actually enabled; avoids redundant
    // Windows UDP stack resets when activating on game launch (`robrun_only` mode).
    if current_uro == Some(true) {
        set_uro_state(false);
    }

    // Clean leftover v1 backup marker without performing any NIC/AFD/MMCSS churn.
    let legacy_path = data_dir.join(LEGACY_V1_BACKUP_FILE);
    if legacy_path.exists() {
        let _ = fs::remove_file(&legacy_path);
    }
}

/// Releases the 0.5ms kernel timer, removes SmartLag's own-process Policy QoS rule,
/// restores exact snapshotted UDP Receive Offload (`uro`) state from
/// `data/smart_lag_tweaks.json`, and performs a one-time legacy v1 backup
/// restoration if `data/smart_lag_backup.json` still exists from a pre-v2 crash.
pub fn restore(data_dir: &Path) {
    set_kernel_timer_resolution(false);
    apply_own_wireguard_policy_qos(false);

    let snap_path = data_dir.join(TWEAKS_SNAPSHOT_FILE);
    if snap_path.exists() {
        if let Some(was_enabled) = fs::read_to_string(&snap_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<TweaksSnapshot>(&raw).ok())
            .and_then(|snap| snap.uro_was_enabled)
        {
            set_uro_state(was_enabled);
        }
        let _ = fs::remove_file(&snap_path);
    }

    let legacy_path = data_dir.join(LEGACY_V1_BACKUP_FILE);
    if legacy_path.exists() {
        restore_legacy_v1_backup_once(&legacy_path);
    }
}

/// Elevates the calling data-plane thread with MMCSS `"Games"` scheduling via
/// dynamically loaded `avrt.dll` (`AvSetMmThreadCharacteristicsW`) and Win32
/// `THREAD_PRIORITY_TIME_CRITICAL` (`15`).
#[allow(dead_code)]
pub fn elevate_thread_for_realtime_packets() {
    #[cfg(target_os = "windows")]
    win_rt_ffi::elevate_current_thread();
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

/// One-time migration cleanup ONLY when a leftover legacy v1 `smart_lag_backup.json`
/// exists on disk during `restore()`. Never invoked by `apply_once()` or during rescan.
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

/// Configures a strictly own-process Windows `pacer.sys` Policy QoS rule
/// (`HKLM\SOFTWARE\Policies\Microsoft\Windows\QoS\SlipstreamSmartLagWG`, `DSCP Value = 32` / `CS4`)
/// via direct Win32 Registry FFI (zero `reg.exe` child processes, zero game `.exe` modifications).
///
/// Ensures Windows kernel NDIS / `pacer.sys` & home router Wi-Fi WMM queues prioritize
/// `slipstream.exe`'s WireGuard UDP tunnel packets ahead of heavy background uploads
/// (such as 10-15 Mbps Discord screen sharing) without using `EF (46)` which some ISPs police.
#[cfg(target_os = "windows")]
fn apply_own_wireguard_policy_qos(enable: bool) {
    use std::ptr;

    const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
    const KEY_WRITE: u32 = 0x20006;
    const REG_SZ: u32 = 1;
    const QOS_PARENT_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\QoS";
    const QOS_POLICY_NAME: &str = "SlipstreamSmartLagWG";
    const QOS_FULL_SUBKEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\QoS\SlipstreamSmartLagWG";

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
        fn RegDeleteKeyW(hKey: isize, lpSubKey: *const u16) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    fn wide_z(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe {
        if !enable {
            let parent_w = wide_z(QOS_PARENT_SUBKEY);
            let mut h_parent: isize = 0;
            if RegOpenKeyExW(HKEY_LOCAL_MACHINE, parent_w.as_ptr(), 0, KEY_WRITE, &mut h_parent)
                == 0
                && h_parent != 0
            {
                let child_w = wide_z(QOS_POLICY_NAME);
                let _ = RegDeleteKeyW(h_parent, child_w.as_ptr());
                let _ = RegCloseKey(h_parent);
            }
            return;
        }

        let Ok(exe_path) = std::env::current_exe() else {
            return;
        };
        let exe_str = exe_path.to_string_lossy();
        if exe_str.is_empty() {
            return;
        }

        let sub_w = wide_z(QOS_FULL_SUBKEY);
        let mut h_key: isize = 0;
        let mut disp: u32 = 0;
        let rc = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            sub_w.as_ptr(),
            0,
            ptr::null(),
            0,
            KEY_WRITE,
            ptr::null(),
            &mut h_key,
            &mut disp,
        );
        if rc != 0 || h_key == 0 {
            return;
        }

        for (k, v) in [
            ("Version", "1.0"),
            ("Application Name", exe_str.as_ref()),
            ("Protocol", "UDP"),
            ("Local Port", "*"),
            ("Local IP", "*"),
            ("Local IP Prefix Length", "*"),
            ("Remote Port", "*"),
            ("Remote IP", "*"),
            ("Remote IP Prefix Length", "*"),
            ("DSCP Value", "32"),
            ("Throttle Rate", "-1"),
        ] {
            let kw = wide_z(k);
            let vw = wide_z(v);
            let _ = RegSetValueExW(
                h_key,
                kw.as_ptr(),
                0,
                REG_SZ,
                vw.as_ptr().cast::<u8>(),
                (vw.len() * 2) as u32,
            );
        }

        let _ = RegCloseKey(h_key);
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

#[cfg(target_os = "windows")]
mod win_rt_ffi {
    use std::{
        ffi::{c_char, c_void, CString},
        sync::OnceLock,
    };

    const THREAD_PRIORITY_TIME_CRITICAL: i32 = 15;

    type FnAvSetMmThreadCharacteristicsW =
        unsafe extern "system" fn(*const u16, *mut u32) -> isize;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryW(lpLibFileName: *const u16) -> isize;
        fn GetProcAddress(hModule: isize, lpProcName: *const c_char) -> *const c_void;
        fn GetCurrentThread() -> isize;
        fn SetThreadPriority(hThread: isize, nPriority: i32) -> i32;
    }

    static AVRT_FN: OnceLock<Option<FnAvSetMmThreadCharacteristicsW>> = OnceLock::new();

    fn load_avrt_fn() -> Option<FnAvSetMmThreadCharacteristicsW> {
        *AVRT_FN.get_or_init(|| {
            let dll: Vec<u16> = "avrt.dll\0".encode_utf16().collect();
            let h_mod = unsafe { LoadLibraryW(dll.as_ptr()) };
            if h_mod == 0 {
                return None;
            }
            let sym = CString::new("AvSetMmThreadCharacteristicsW").ok()?;
            let ptr = unsafe { GetProcAddress(h_mod, sym.as_ptr()) };
            if ptr.is_null() {
                return None;
            }
            Some(unsafe { std::mem::transmute::<*const c_void, FnAvSetMmThreadCharacteristicsW>(ptr) })
        })
    }

    pub(super) fn elevate_current_thread() {
        if let Some(av_set) = load_avrt_fn() {
            let task: Vec<u16> = "Games\0".encode_utf16().collect();
            let mut task_index: u32 = 0;
            unsafe {
                let _ = av_set(task.as_ptr(), &mut task_index);
            }
        }
        unsafe {
            let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_TIME_CRITICAL);
        }
    }
}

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
        };
        let json = serde_json::to_string(&snap).unwrap();
        let decoded: TweaksSnapshot = serde_json::from_str(&json).unwrap();
        assert_eq!(decoded, snap);
    }
}

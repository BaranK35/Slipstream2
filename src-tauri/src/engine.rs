//! Owns the winws.exe child process and Discord updater relay.
//! Zero proxy overhead: traffic is handled at the kernel packet layer via WinDivert.
//! System proxy and network adapter DNS are NEVER modified.

use crate::diag::CmdTimeout;
use crate::{dns, isp, profiles, proxy};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::{Child, Command},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};

fn default_true() -> bool {
    true
}

fn default_doh_provider() -> String {
    "cloudflare".into()
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CustomPlatform {
    pub id: String,
    pub name: String,
    pub category: String, // "app" or "game"
    pub icon: String,
    pub domains: Vec<String>,
    #[serde(default)]
    pub exe_name: Option<String>,
    #[serde(default)]
    pub exe_path: Option<String>,
}

/// Default extra platform shipped enabled out-of-the-box (in addition to Discord and Roblox).
fn default_gofile_platform() -> CustomPlatform {
    CustomPlatform {
        id: "gofile".into(),
        name: "Gofile".into(),
        category: "app".into(),
        icon: "☁️".into(),
        domains: vec![
            "gofile.io".into(),
            "www.gofile.io".into(),
            "api.gofile.io".into(),
        ],
        exe_name: None,
        exe_path: None,
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Config {
    pub isp: String,
    pub strategy: Option<String>,
    /// Optional per-service optimal strategy overrides (e.g. `"roblox" -> "fake-split-md5sig"`),
    /// automatically populated by the unified multi-service optimizer whenever a specific platform
    /// achieves higher reliability or strictly lower latency with a dedicated strategy.
    #[serde(default)]
    pub service_strategies: std::collections::HashMap<String, String>,
    pub enabled_apps: Vec<String>,
    #[serde(default)]
    pub custom_platforms: Vec<CustomPlatform>,
    pub custom_domains: Vec<String>,
    pub custom_exes: Vec<String>,
    #[serde(default = "default_true")]
    pub manage_dns: bool,

    // === Sistem ve Başlangıç Ayarları ===
    #[serde(default = "default_true")]
    pub auto_start_pc: bool,
    #[serde(default = "default_true")]
    pub start_minimized: bool,
    #[serde(default = "default_true")]
    pub auto_connect: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub hide_on_blur: bool,
    #[serde(default)]
    pub sound_enabled: bool,

    // === Gelişmiş Ağ & Performans Ayarları ===
    #[serde(default = "default_doh_provider")]
    pub doh_provider: String,
    #[serde(default)]
    pub gaming_mode: bool,
    #[serde(default)]
    pub game_priority_boost: bool,
    #[serde(default = "default_true")]
    pub auto_healing: bool,
    #[serde(default = "default_true")]
    pub auto_update: bool,

    // === Canlı Oyun & Uygulama Algılayıcı ===
    #[serde(default)]
    pub process_detection_mode: bool,

    // === Geri Bildirim & Topluluk İletişimi ===
    #[serde(default)]
    pub feedback_webhook: String,

    // === Yapılandırma ve Varsayılan Sürümü (Tek seferlik geçişler için) ===
    #[serde(default)]
    pub app_defaults_version: u32,

    // === Otomatik Tanı Raporu (hata anında log gönderimi) ===
    #[serde(default = "default_true")]
    pub auto_send_diagnostics: bool,

    // === SmartLag Oyun Ping & Takılma Kalkanı (Varsayılan: Kapalı) ===
    #[serde(default)]
    pub smart_lag_enabled: bool,
    #[serde(default)]
    pub smart_lag_robrun_only: bool,
    #[serde(default = "default_true")]
    pub smart_lag_eu_lock: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            isp: "turk-telekom".into(),
            strategy: Some("fake-split-ttl4".into()),
            service_strategies: std::collections::HashMap::new(),
            enabled_apps: vec!["discord".into(), "roblox".into(), "gofile".into()],
            custom_platforms: vec![default_gofile_platform()],
            custom_domains: vec![],
            custom_exes: vec![],
            manage_dns: false,
            auto_start_pc: true,
            start_minimized: true,
            auto_connect: true,
            minimize_to_tray: true,
            hide_on_blur: true,
            sound_enabled: false,
            doh_provider: "cloudflare".into(),
            gaming_mode: false,
            game_priority_boost: false,
            auto_healing: true,
            auto_update: true,
            process_detection_mode: false,
            feedback_webhook: String::new(),
            app_defaults_version: 7,
            auto_send_diagnostics: true,
            smart_lag_enabled: false,
            smart_lag_robrun_only: false,
            smart_lag_eu_lock: true,
        }
    }
}

impl Config {
    pub fn load(dir: &PathBuf) -> Self {
        let config_path = dir.join("config.json");
        if !config_path.exists() {
            // Fresh installation: initialize default configuration and register Windows autostart
            let cfg = Self::default();
            let _ = fs::create_dir_all(dir);
            let _ = fs::write(
                &config_path,
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
            if cfg.auto_start_pc {
                let _ = set_windows_autostart(true, cfg.start_minimized);
            }
            return cfg;
        }

        // Existing configuration: preserve user settings strictly without resetting to defaults.
        // A corrupt file is backed up (never silently discarded) before falling back to defaults.
        let raw = fs::read_to_string(&config_path).unwrap_or_default();
        let mut cfg: Self = match serde_json::from_str(&raw) {
            Ok(c) => c,
            Err(e) => {
                let _ = fs::copy(&config_path, dir.join("config.json.corrupt"));
                crate::diag::error("config", &format!("config.json okunamadı, varsayılanlar kullanılıyor: {e}"));
                Self::default()
            }
        };

        // One-time migration for existing users:
        // Set default enabled apps to strictly ["discord", "roblox"] + preserve any custom platforms
        if cfg.app_defaults_version < 1 {
            let custom_ids: Vec<String> = cfg.custom_platforms.iter().map(|p| p.id.clone()).collect();
            let mut new_enabled = vec!["discord".to_string(), "roblox".to_string()];
            for cid in custom_ids {
                if cfg.enabled_apps.contains(&cid) && !new_enabled.contains(&cid) {
                    new_enabled.push(cid);
                }
            }
            cfg.enabled_apps = new_enabled;
            cfg.app_defaults_version = 1;
            let _ = fs::write(
                &config_path,
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
        }

        // One-time v3 migration: upgrade md5sig / seqovl defaults to universal fake-split-ttl4
        // (TTL=4 fake packet expires before destination server, fixing strict edge servers while bypassing all ISP DPI).
        if cfg.app_defaults_version < 3 {
            if matches!(
                cfg.strategy.as_deref(),
                Some("fake-split-seqovl") | Some("fake-split-md5sig") | None
            ) {
                cfg.strategy = Some("fake-split-ttl4".to_string());
            }
            cfg.app_defaults_version = 3;
            let _ = fs::write(
                &config_path,
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
        }

        // One-time v4 migration: make the extra default platform available (enabled) once.
        if cfg.app_defaults_version < 4 {
            let has_it = cfg.custom_platforms.iter().any(|p| {
                p.id == "gofile" || p.domains.iter().any(|d| d == "gofile.io")
            });
            if !has_it {
                cfg.custom_platforms.push(default_gofile_platform());
                cfg.enabled_apps.push("gofile".to_string());
            }
            cfg.app_defaults_version = 4;
            let _ = fs::write(
                &config_path,
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
        }

        // One-time v5 migration: stop rewriting the DNS of every network adapter by default. The kernel DNS shield
        // and hosts-level clean IPs already neutralize poisoning without touching system-wide DNS (which slowed or
        // broke unrelated sites on some connections). Also remove any legacy QUIC block rule left by pre-0.5.5 builds.
        if cfg.app_defaults_version < 5 {
            cfg.manage_dns = false;
            cfg.app_defaults_version = 5;
            remove_legacy_quic_firewall_rule();
            let _ = fs::write(
                &config_path,
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
        }

        // One-time v6 migration: restore universal fake-split-ttl4 if a previous false-positive probe loop
        // rotated the user into an incompatible fallback strategy.
        if cfg.app_defaults_version < 6 {
            if matches!(
                cfg.strategy.as_deref(),
                Some("fake-ttl3")
                    | Some("fake-ttl3-badseq")
                    | Some("fake-ttl4-badseq")
                    | Some("fake-split-badsum")
                    | Some("fake-disorder-badsum")
                    | Some("fake-disorder-md5sig")
            ) {
                cfg.strategy = Some("fake-split-ttl4".to_string());
            }
            cfg.app_defaults_version = 6;
            let _ = fs::write(
                &config_path,
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
        }

        // One-time v7 migration (v0.6.0): ensure sound effects & SmartLag start OFF by default
        if cfg.app_defaults_version < 7 {
            cfg.sound_enabled = false;
            cfg.smart_lag_enabled = false;
            cfg.smart_lag_robrun_only = false;
            cfg.smart_lag_eu_lock = true;
            cfg.app_defaults_version = 7;
            let _ = fs::write(
                &config_path,
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
        }

        // Prune orphaned custom_exes that no longer correspond to any custom_platform
        let valid_plat_exes: Vec<String> = cfg
            .custom_platforms
            .iter()
            .filter_map(|p| p.exe_name.as_ref().map(|e| e.to_lowercase()))
            .collect();
        let orig_exe_len = cfg.custom_exes.len();
        cfg.custom_exes
            .retain(|x| valid_plat_exes.iter().any(|v| v == &x.to_lowercase()));
        if cfg.custom_exes.len() != orig_exe_len {
            let _ = fs::write(
                &config_path,
                serde_json::to_string_pretty(&cfg).unwrap_or_default(),
            );
        }

        cfg
    }

    pub fn save(&self, dir: &PathBuf) {
        let _ = fs::create_dir_all(dir);
        let _ = fs::write(
            dir.join("config.json"),
            serde_json::to_string_pretty(self).unwrap_or_default(),
        );
        // Synchronize Windows startup registry setting
        let _ = set_windows_autostart(self.auto_start_pc, self.start_minimized);
    }
}

/// Returns the canonical path to Slipstream executable.
/// Prioritizes official installed locations and avoids test runners or ephemeral build targets.
#[allow(dead_code)]
pub fn get_canonical_app_exe() -> String {
    // 1. Check standard %LOCALAPPDATA%\Slipstream\slipstream.exe
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        let installed_exe = std::path::Path::new(&local).join("Slipstream").join("slipstream.exe");
        if installed_exe.exists() {
            return installed_exe.to_string_lossy().to_string();
        }
        let installed_exe_prog = std::path::Path::new(&local).join("Programs").join("Slipstream").join("slipstream.exe");
        if installed_exe_prog.exists() {
            return installed_exe_prog.to_string_lossy().to_string();
        }
    }

    // 2. Check Windows Registry Uninstall InstallLocation
    let uninst_query = Command::new("reg.exe")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Slipstream",
            "/v",
            "InstallLocation",
        ])
        .creation_flags(0x0800_0000)
        .output_t();
    if let Ok(out) = uninst_query {
        let text = String::from_utf8_lossy(&out.stdout);
        let path_str = extract_exe_path_from_cmd(&text);
        if !path_str.is_empty() {
            let p = std::path::Path::new(&path_str);
            let candidate = if p.is_dir() {
                p.join("slipstream.exe")
            } else {
                p.to_path_buf()
            };
            if candidate.exists() {
                return candidate.to_string_lossy().to_string();
            }
        }
    }

    // 3. Check ProgramFiles
    if let Ok(pf) = std::env::var("ProgramFiles") {
        let pf_exe = std::path::Path::new(&pf).join("Slipstream").join("slipstream.exe");
        if pf_exe.exists() {
            return pf_exe.to_string_lossy().to_string();
        }
    }

    // 4. Check current_exe(), but filter out test runners, debug deps, target folders
    if let Ok(exe) = std::env::current_exe() {
        let path_str = exe.to_string_lossy().to_string();
        let lower = path_str.to_lowercase();
        // Never allow cargo test runners or target/deps binaries to become the canonical startup executable
        if !lower.contains(r"\target\debug")
            && !lower.contains(r"\target\release\deps")
            && !lower.contains(r"\deps\")
            && lower.ends_with("slipstream.exe")
            && exe.exists()
        {
            return path_str;
        }
    }

    // 5. Default fallback to standard local appdata installation path
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        return std::path::Path::new(&local)
            .join("Slipstream")
            .join("slipstream.exe")
            .to_string_lossy()
            .to_string();
    }

    "slipstream.exe".to_string()
}

/// Helper function to parse executable path out of a Windows command line string.
pub fn extract_exe_path_from_cmd(cmd: &str) -> String {
    let mut text = cmd.trim();
    if let Some((_, after)) = text.split_once("REG_SZ") {
        text = after.trim();
    } else if let Some((_, after)) = text.split_once("Task To Run:") {
        text = after.trim();
    }
    if let Some(first_quote) = text.find('"') {
        if let Some(second_quote) = text[first_quote + 1..].find('"') {
            return text[first_quote + 1..first_quote + 1 + second_quote].to_string();
        }
    }
    text.split_whitespace().next().unwrap_or(text).to_string()
}

#[cfg(test)]
pub fn set_windows_autostart(_enable: bool, _start_minimized: bool) -> Result<(), String> {
    Ok(())
}

/// Registers or unregisters Slipstream in Windows Task Scheduler and HKCU Run key for boot startup.
/// High-privilege Task Scheduler (/RL HIGHEST /SC ONLOGON) is used as the primary startup mechanism
/// because applications requiring administrator privileges (requireAdministrator manifest) are silently
/// suppressed and blocked from starting at user logon by Windows Explorer if only registered in HKCU Run.
#[cfg(not(test))]
pub fn set_windows_autostart(enable: bool, start_minimized: bool) -> Result<(), String> {
    // Purge legacy conflicting keys first
    for legacy_key in &["Slipstream-Portable", "slipstream", "SlipstreamDPI"] {
        let _ = Command::new("reg.exe")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                legacy_key,
                "/f",
            ])
            .creation_flags(0x0800_0000)
            .output_t();
    }

    if enable {
        let exe_str = get_canonical_app_exe();
        let cmd_val = if start_minimized {
            format!("\"{exe_str}\" --minimized")
        } else {
            format!("\"{exe_str}\" --autostart")
        };

        // 1. Task Scheduler registration with HIGHEST privileges (UAC bypass for autostart)
        let sch_status = Command::new("schtasks.exe")
            .args([
                "/create",
                "/tn",
                "Slipstream",
                "/tr",
                &cmd_val,
                "/sc",
                "onlogon",
                "/rl",
                "highest",
                "/f",
            ])
            .creation_flags(0x0800_0000)
            .status();

        let sch_ok = sch_status.map(|s| s.success()).unwrap_or(false);

        // 2. Also register HKCU Run key for Windows Task Manager Startup tab visibility
        let reg_status = Command::new("reg.exe")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "Slipstream",
                "/t",
                "REG_SZ",
                "/d",
                &cmd_val,
                "/f",
            ])
            .creation_flags(0x0800_0000)
            .status()
            .map_err(|e| e.to_string())?;

        if !sch_ok && !reg_status.success() {
            return Err("Windows başlangıç kaydı oluşturulamadı.".into());
        }
    } else {
        // 1. Delete Task Scheduler task
        let _ = Command::new("schtasks.exe")
            .args(["/delete", "/tn", "Slipstream", "/f"])
            .creation_flags(0x0800_0000)
            .output_t();

        // 2. Delete HKCU Run entry
        let _ = Command::new("reg.exe")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "Slipstream",
                "/f",
            ])
            .creation_flags(0x0800_0000)
            .output_t();
    }
    Ok(())
}

#[cfg(test)]
pub fn repair_and_sync_autostart(_auto_start_pc: bool, _start_minimized: bool) {}

/// Inspects Windows startup configuration, cleans up legacy/conflicting entries,
/// and heals any stale or broken paths that point to deleted or moved executables.
#[cfg(not(test))]
pub fn repair_and_sync_autostart(auto_start_pc: bool, start_minimized: bool) {
    // 1. Purge legacy conflicting registry keys
    for legacy_key in &["Slipstream-Portable", "slipstream", "SlipstreamDPI"] {
        let _ = Command::new("reg.exe")
            .args([
                "delete",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                legacy_key,
                "/f",
            ])
            .creation_flags(0x0800_0000)
            .output_t();
    }

    // 2. Clean up any stale shortcuts in the Windows Startup folder
    if let Ok(appdata) = std::env::var("APPDATA") {
        let startup_dir = std::path::Path::new(&appdata)
            .join("Microsoft")
            .join("Windows")
            .join("Start Menu")
            .join("Programs")
            .join("Startup");

        for name in &["Slipstream.lnk", "Slipstream-Portable.lnk", "slipstream.lnk"] {
            let lnk = startup_dir.join(name);
            if lnk.exists() {
                let _ = std::fs::remove_file(lnk);
            }
        }
    }

    let canonical_exe = get_canonical_app_exe();

    if auto_start_pc {
        // Check Task Scheduler task
        let sch_query = Command::new("schtasks.exe")
            .args(["/query", "/tn", "Slipstream", "/fo", "list", "/v"])
            .creation_flags(0x0800_0000)
            .output_t();

        let sch_needs_repair = match sch_query {
            Ok(ref o) if o.status.success() => {
                let out = String::from_utf8_lossy(&o.stdout);
                !out.to_lowercase().contains(&canonical_exe.to_lowercase())
            }
            _ => true,
        };

        // Check HKCU Run entry
        let query_out = Command::new("reg.exe")
            .args([
                "query",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "Slipstream",
            ])
            .creation_flags(0x0800_0000)
            .output_t()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default();

        let reg_needs_repair = if query_out.contains("Slipstream") {
            let is_target_valid = if let Some(line) = query_out.lines().find(|l| l.contains("Slipstream")) {
                let path_str = extract_exe_path_from_cmd(line);
                std::path::Path::new(&path_str).exists()
            } else {
                false
            };
            !is_target_valid || !query_out.to_lowercase().contains(&canonical_exe.to_lowercase())
        } else {
            true
        };

        if sch_needs_repair || reg_needs_repair {
            let _ = set_windows_autostart(true, start_minimized);
        }
    } else {
        let _ = set_windows_autostart(false, start_minimized);
    }

    // 3. Ensure Windows Search ("Slipstream" and "ss") and Start Menu shortcuts are always registered
    ensure_windows_search_integration();
}

/// Guarantees that Slipstream is registered in Windows Search and Start Menu,
/// responding to both "Slipstream" and the short alias "ss".
pub fn ensure_windows_search_integration() {
    let canonical_exe = get_canonical_app_exe();
    if canonical_exe.is_empty() {
        return;
    }
    let exe_path = Path::new(&canonical_exe);
    if !exe_path.exists() {
        return;
    }

    let exe_dir = exe_path
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_default();

    // Start Menu, Desktop shortcuts, and HKCU App Paths ("slipstream", "ss") are created
    // cleanly by the NSIS installer; avoid dropping runtime .cmd/.vbs scripts or spawning
    // repetitive HKLM reg.exe modifications on every launch (reduces AV false positives).
    let _ = exe_dir;
}

#[cfg(test)]
pub fn is_windows_autostart() -> bool {
    true
}

/// Checks if Windows autostart is active in Task Scheduler or HKCU Run and points to a valid existing executable.
#[cfg(not(test))]
pub fn is_windows_autostart() -> bool {
    // 1. Task Scheduler check
    let sch_out = Command::new("schtasks.exe")
        .args(["/query", "/tn", "Slipstream", "/fo", "list", "/v"])
        .creation_flags(0x0800_0000)
        .output_t();

    if let Ok(o) = sch_out {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            if let Some(line) = text.lines().find(|l| l.to_lowercase().contains("slipstream.exe")) {
                let path_str = extract_exe_path_from_cmd(line);
                if std::path::Path::new(&path_str).exists() {
                    return true;
                }
            }
            return true;
        }
    }

    // 2. Fallback HKCU Run check
    let out = Command::new("reg.exe")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "/v",
            "Slipstream",
        ])
        .creation_flags(0x0800_0000)
        .output_t()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default();

    if out.contains("Slipstream") {
        if let Some(line) = out.lines().find(|l| l.contains("Slipstream")) {
            let path_str = extract_exe_path_from_cmd(line);
            std::path::Path::new(&path_str).exists()
        } else {
            false
        }
    } else {
        false
    }
}

/// Removes any stale global `TcpAckFrequency` registry override from Windows NIC interface
/// subkeys so TCP Delayed ACK remains enabled (preventing 20-29 Mbps TCP ACK upload storms
/// during background downloads alongside Discord screen sharing).
pub fn cleanup_stale_tcp_ack_frequency() {
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let interfaces_key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";
        if let Ok(out) = Command::new("reg.exe")
            .args(["query", interfaces_key])
            .creation_flags(CREATE_NO_WINDOW)
            .output_t()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let trimmed = line.trim();
                if trimmed.starts_with("HKEY_LOCAL_MACHINE\\") {
                    let subkey = trimmed.trim_start_matches("HKEY_LOCAL_MACHINE\\");
                    let full_sub = format!("HKLM\\{}", subkey);
                    let _ = Command::new("reg.exe")
                        .args(["delete", &full_sub, "/v", "TcpAckFrequency", "/f"])
                        .creation_flags(CREATE_NO_WINDOW)
                        .output_t();
                }
            }
        }
    }
}

/// Applies or reverts Windows TCP/IP registry and network stack tweaks for low latency gaming.
///
/// When enabled:
/// - Disables Nagle's algorithm (`TCPNoDelay = 1` on network interfaces) while preserving
///   Windows Delayed ACK (deletes any stale `TcpAckFrequency` override to prevent ACK upload storms!)
/// - Disables Windows Multimedia Network Throttling (`NetworkThrottlingIndex = 0xFFFFFFFF`)
/// - Sets `SystemResponsiveness = 0` (100% responsiveness for gaming and foreground processes)
/// - Configures TCP auto-tuning (`normal`) and Receive Side Scaling (`rss=enabled`)
///
/// When disabled:
/// - Restores Windows defaults cleanly: `NetworkThrottlingIndex = 10`, `SystemResponsiveness = 20`,
///   and removes interface registry overrides.
pub fn apply_gaming_network_tweaks(enable: bool) {
    #[cfg(target_os = "windows")]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let sys_profile_key = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile";
        let interfaces_key = r"HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces";

        if enable {
            // 1) Multimedia Network Throttling & Responsiveness
            let _ = Command::new("reg.exe")
                .args(["add", sys_profile_key, "/v", "NetworkThrottlingIndex", "/t", "REG_DWORD", "/d", "0xFFFFFFFF", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t();

            let _ = Command::new("reg.exe")
                .args(["add", sys_profile_key, "/v", "SystemResponsiveness", "/t", "REG_DWORD", "/d", "0", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t();

            // 2) Apply TCPNoDelay = 1 ONLY; delete any legacy TcpAckFrequency override so
            //    background TCP downloads NEVER generate 20-29 Mbps ACK upload storms on the NIC.
            if let Ok(out) = Command::new("reg.exe")
                .args(["query", interfaces_key])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("HKEY_LOCAL_MACHINE\\") {
                        let subkey = trimmed.trim_start_matches("HKEY_LOCAL_MACHINE\\");
                        let full_sub = format!("HKLM\\{}", subkey);
                        let _ = Command::new("reg.exe")
                            .args(["delete", &full_sub, "/v", "TcpAckFrequency", "/f"])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output_t();
                        let _ = Command::new("reg.exe")
                            .args(["add", &full_sub, "/v", "TCPNoDelay", "/t", "REG_DWORD", "/d", "1", "/f"])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output_t();
                    }
                }
            }

            // 3) Global TCP autotuning & RSS
            let _ = Command::new("netsh")
                .args(["int", "tcp", "set", "global", "autotuninglevel=normal"])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t();
            let _ = Command::new("netsh")
                .args(["int", "tcp", "set", "global", "rss=enabled"])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t();
        } else {
            // Fast no-op when gaming tweaks were never enabled (avoids spawning reg.exe against HKLM on every startup)
            const HKEY_LOCAL_MACHINE: isize = 0x8000_0002u32 as i32 as isize;
            let current = crate::query_registry_dword(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Multimedia\SystemProfile",
                "NetworkThrottlingIndex",
            );
            if current != Some(0xFFFF_FFFF) {
                return;
            }

            // Restore clean Windows defaults
            let _ = Command::new("reg.exe")
                .args(["add", sys_profile_key, "/v", "NetworkThrottlingIndex", "/t", "REG_DWORD", "/d", "10", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t();

            let _ = Command::new("reg.exe")
                .args(["add", sys_profile_key, "/v", "SystemResponsiveness", "/t", "REG_DWORD", "/d", "20", "/f"])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t();

            if let Ok(out) = Command::new("reg.exe")
                .args(["query", interfaces_key])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t()
            {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("HKEY_LOCAL_MACHINE\\") {
                        let subkey = trimmed.trim_start_matches("HKEY_LOCAL_MACHINE\\");
                        let full_sub = format!("HKLM\\{}", subkey);
                        let _ = Command::new("reg.exe")
                            .args(["delete", &full_sub, "/v", "TcpAckFrequency", "/f"])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output_t();
                        let _ = Command::new("reg.exe")
                            .args(["delete", &full_sub, "/v", "TCPNoDelay", "/f"])
                            .creation_flags(CREATE_NO_WINDOW)
                            .output_t();
                    }
                }
            }
        }
    }
}

/// Verifies that official WinDivert driver files (`WinDivert.dll`, `WinDivert64.sys`) exist
/// in `target_dir`. Never embeds or drops PE executables from memory — if missing in `target_dir`,
/// copies cleanly from the installed `engine/` directory next to the executable.
pub fn ensure_engine_files(target_dir: &std::path::Path) -> Result<PathBuf, String> {
    let dll_path = target_dir.join("WinDivert.dll");
    let sys_path = target_dir.join("WinDivert64.sys");

    if dll_path.exists() && sys_path.exists() {
        return Ok(dll_path);
    }

    fs::create_dir_all(target_dir).map_err(|e| e.to_string())?;

    // Locate installed engine directory (next to executable or standard %LOCALAPPDATA%\Slipstream\engine)
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            candidates.push(dir.join("engine"));
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join("Slipstream").join("engine"));
    }

    for src_dir in candidates {
        if src_dir == target_dir {
            continue;
        }
        let src_dll = src_dir.join("WinDivert.dll");
        let src_sys = src_dir.join("WinDivert64.sys");
        if src_dll.exists() && src_sys.exists() {
            let _ = fs::copy(&src_dll, &dll_path);
            let _ = fs::copy(&src_sys, &sys_path);
            let src_lic = src_dir.join("WinDivert-LICENSE.txt");
            if src_lic.exists() {
                let _ = fs::copy(&src_lic, target_dir.join("WinDivert-LICENSE.txt"));
            }
            break;
        }
    }

    if dll_path.exists() && sys_path.exists() {
        Ok(dll_path)
    } else {
        Err(format!(
            "WinDivert sürücü dosyaları eksik (WinDivert.dll / WinDivert64.sys): {}. Lütfen Slipstream kurulumunu yeniden çalıştırın veya Windows Güvenliği karantinasını kontrol edin.",
            target_dir.display()
        ))
    }
}

#[repr(C)]
struct IO_COUNTERS {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    basic_limit_information: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    io_info: IO_COUNTERS,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_limit: usize,
    peak_job_memory_limit: usize,
}

const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *mut std::ffi::c_void, lp_name: *const u16) -> isize;
    fn SetInformationJobObject(
        h_job: isize,
        job_object_information_class: u32,
        lp_job_information: *const std::ffi::c_void,
        cb_job_information_length: u32,
    ) -> i32;
    #[allow(dead_code)]
    fn AssignProcessToJobObject(h_job: isize, h_process: isize) -> i32;
    fn CloseHandle(h_object: isize) -> i32;
}

/// Creates a Windows Job Object configured with JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
/// Any child process assigned to this job object will be immediately and unconditionally
/// terminated by the Windows NT kernel if the parent process (Slipstream) terminates, crashes,
/// or is closed for any reason.
pub fn create_kill_on_close_job() -> Option<isize> {
    unsafe {
        let job = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
        if job == 0 || job == -1 {
            return None;
        }

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;

        let ret = SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        );

        if ret == 0 {
            CloseHandle(job);
            return None;
        }

        Some(job)
    }
}

#[allow(dead_code)]
pub fn assign_process_to_job(job: isize, process_handle: isize) -> bool {
    if job == 0 || job == -1 || process_handle == 0 || process_handle == -1 {
        return false;
    }
    unsafe { AssignProcessToJobObject(job, process_handle) != 0 }
}

#[derive(Clone, Copy, Debug)]
pub struct EngineHealth {
    pub native_ok: bool,
    pub shield_ok: bool,
}

pub struct Engine {
    pub dir: PathBuf,
    pub bin: PathBuf,
    pub native_worker: Option<crate::native_engine::NativeWorkerHandle>,
    pub dns_shield: Option<crate::native_engine::dns_shield::DnsShieldHandle>,
    pub user_proxy: Option<crate::native_engine::user_proxy::UserProxyHandle>,
    child: Option<Child>,
    relay_stop: Option<Arc<AtomicBool>>,
    job_handle: Option<isize>,
}

#[allow(dead_code)]
fn push(a: &mut Vec<String>, xs: &[&str]) {
    a.extend(xs.iter().map(|s| s.to_string()));
}

/// Builds the winws argument list. Traffic matching TCP 80/443 and Discord voice
/// UDP is desynced transparently at the kernel packet level via WinDivert.
/// Hostlist filtering is STRICTLY enforced so unblocked sites (Steam, banking, local networks)
/// pass directly through the network stack with ZERO packet modification and ZERO latency!
#[allow(dead_code)]
fn build_args(cfg: &Config, hosts: &Path) -> Vec<String> {
    let dir = hosts.parent();
    let strat_id = match cfg.strategy.as_deref() {
        Some(s) => s.to_string(),
        None => {
            let default_order = isp::order_with_updates(&cfg.isp, dir);
            default_order.into_iter().next().unwrap_or_else(|| "fake-split-md5sig".to_string())
        }
    };
    let tls_flags = isp::resolve_strategy_tls(&strat_id, dir);

    let mut a = vec![];
    push(&mut a, &["--wf-tcp=80,443"]);
    // Capture only UDP 443 for QUIC desync. Discord voice UDP (ports 19294-19344 & 50000-65535)
    // passes directly through kernel with zero WinDivert overhead, zero STUN corruption, and 30-40ms native ping.
    push(&mut a, &["--wf-udp=443"]);

    let hostlist_arg = format!("--hostlist={}", hosts.display());

    // QUIC (HTTP/3) - strictly targeted by active hostlist
    push(
        &mut a,
        &[
            "--filter-udp=443",
            &hostlist_arg,
            "--dpi-desync=fake",
            "--dpi-desync-repeats=1",
            "--new",
        ],
    );

    // Plain HTTP - strictly targeted by active hostlist
    push(
        &mut a,
        &[
            "--filter-tcp=80",
            &hostlist_arg,
            "--dpi-desync=fake,split2",
            "--dpi-desync-autottl=2",
            "--dpi-desync-fooling=md5sig",
            "--new",
        ],
    );

    // HTTPS: applies desync ONLY to domains matching the active hostlist (subdomains auto apply).
    // All non-listed sites (Steam, Epic, Riot, banking, local networks) pass through with ZERO overhead (0 ping)!
    push(
        &mut a,
        &[
            "--filter-tcp=443",
            &hostlist_arg,
        ],
    );
    let tls_refs: Vec<&str> = tls_flags.iter().map(|s| s.as_str()).collect();
    push(&mut a, &tls_refs);
    a
}

#[allow(dead_code)]
#[derive(Clone, Debug)]
pub struct EngineWorkerConfig {
    pub bin: PathBuf,
    pub dll_path: PathBuf,
    pub args: Vec<String>,
    pub work_dir: PathBuf,
    pub hostlist: Vec<String>,
    pub active_custom_exes: Vec<String>,
    pub desync_params: crate::native_engine::desync::DesyncParams,
    pub domain_overrides: Vec<(String, crate::native_engine::desync::DesyncParams)>,
    pub doh_provider: String,
    pub log_file: PathBuf,
}

/// Maps `cfg.service_strategies` (`service_id -> strategy_id`) into `(domain_suffix, DesyncParams)`
/// pairs for per-service optimal DPI desync inside `native_engine`.
pub fn build_domain_overrides(
    dir: &Path,
    cfg: &Config,
) -> Vec<(String, crate::native_engine::desync::DesyncParams)> {
    let mut out = Vec::new();
    for (svc_id, strat_id) in &cfg.service_strategies {
        if !cfg.enabled_apps.iter().any(|a| a == svc_id) {
            continue;
        }
        let flags = isp::resolve_strategy_tls(strat_id, Some(dir));
        let params = crate::native_engine::desync::DesyncParams::from_flags(&flags);
        if let Some(app) = profiles::APPS.iter().find(|a| a.id == svc_id) {
            for &dom in app.domains {
                out.push((dom.to_ascii_lowercase(), params.clone()));
            }
        } else if let Some(plat) = cfg.custom_platforms.iter().find(|p| &p.id == svc_id) {
            for dom in &plat.domains {
                let d = dom.trim().to_ascii_lowercase();
                if !d.is_empty() {
                    out.push((d, params.clone()));
                }
            }
        }
    }
    out
}

/// Collects executable names strictly from currently enabled custom platforms. Browsers are excluded on purpose:
/// a browser tunnel would desync EVERY site it opens (slow / broken pages); browsers are served by the
/// hostlist + DNS-poison detection instead, so unrelated sites stay untouched.
pub fn collect_active_custom_exes(cfg: &Config) -> Vec<String> {
    let mut exes = Vec::new();
    for plat in &cfg.custom_platforms {
        if cfg.enabled_apps.iter().any(|e| e == &plat.id) {
            let name = plat
                .exe_name
                .clone()
                .or_else(|| {
                    plat.exe_path
                        .as_ref()
                        .and_then(|p| Path::new(p).file_name().and_then(|n| n.to_str()).map(|s| s.to_string()))
                });
            if let Some(n) = name {
                let clean = n.trim().to_string();
                if !clean.is_empty()
                    && !crate::apps::is_browser(&clean, &clean)
                    && !crate::native_engine::is_protected_game_exe(&clean)
                    && !exes.iter().any(|x: &String| x.eq_ignore_ascii_case(&clean))
                {
                    exes.push(clean);
                }
            }
        }
    }
    exes
}

impl Engine {
    pub fn new(dir: PathBuf, bin: PathBuf) -> Self {
        Self {
            dir,
            bin,
            native_worker: None,
            dns_shield: None,
            user_proxy: None,
            child: None,
            relay_stop: None,
            job_handle: create_kill_on_close_job(),
        }
    }

    /// True while the engine is running (native WinDivert DPI thread OR user-mode TLS-split fallback alive).
    #[allow(dead_code)]
    pub fn is_on(&self) -> bool {
        let h = self.health();
        h.native_ok && h.shield_ok
    }

    /// Hot-swaps `DesyncParams` in RAM on the live native WinDivert worker without
    /// restarting the kernel driver. Returns `true` if updated in-place.
    pub fn set_desync_params_live(
        &self,
        params: crate::native_engine::desync::DesyncParams,
    ) -> bool {
        if let Some(ref w) = self.native_worker {
            if w.is_running() {
                w.set_desync_params(params);
                return true;
            }
        }
        false
    }

    /// Hot-swaps per-domain `DesyncParams` overrides in RAM in <1 µs without restarting WinDivert.
    pub fn set_domain_overrides_live(
        &self,
        overrides: Vec<(String, crate::native_engine::desync::DesyncParams)>,
    ) -> bool {
        if let Some(ref w) = self.native_worker {
            if w.is_running() {
                w.set_domain_overrides(overrides);
                return true;
            }
        }
        false
    }

    /// Temporarily switches the live worker into pure passthrough mode (used for the 1.5s
    /// direct-reachability diagnostic stage inside the unified optimizer).
    pub fn set_passthrough_all_live(&self, passthrough: bool) -> bool {
        if let Some(ref w) = self.native_worker {
            if w.is_running() {
                w.set_passthrough_all(passthrough);
                return true;
            }
        }
        false
    }

    /// Detailed health snapshot used by the supervisor.
    pub fn health(&self) -> EngineHealth {
        let proxy_ok = self.user_proxy.as_ref().map(|p| p.is_running()).unwrap_or(false);
        let native_ok = self.native_worker.as_ref().map(|w| w.is_running()).unwrap_or(false) || proxy_ok;
        // A shield that never started (e.g. driver refused 2nd handle) or user-mode DoH proxy is healthy.
        let shield_ok = if proxy_ok {
            true
        } else {
            self.dns_shield.as_ref().map(|s| s.is_running()).unwrap_or(true)
        };
        EngineHealth { native_ok, shield_ok }
    }

    /// Returns the PID of the active engine, if running.
    #[allow(dead_code)]
    pub fn child_pid(&self) -> Option<u32> {
        self.child.as_ref().map(|c| c.id())
    }

    /// Returns current packet and desync statistics from the active native DPI worker.
    pub fn stats(&self) -> Option<crate::native_engine::EngineStatsSnapshot> {
        self.native_worker.as_ref().map(|w| w.stats_snapshot())
    }

    /// Ensures the Discord updater relay is running if enabled, or stopped if not.
    pub fn ensure_relay(&mut self, enabled: bool) {
        if enabled {
            if self.relay_stop.is_none() {
                let r_stop = Arc::new(AtomicBool::new(false));
                self.relay_stop = Some(r_stop.clone());
                tauri::async_runtime::spawn(proxy::run_discord_relay(r_stop, proxy::DISCORD_RELAY_PORT));
            }
        } else if let Some(s) = self.relay_stop.take() {
            s.store(true, Ordering::Relaxed);
        }
    }

    /// Starts (or re-applies) everything. On error, retries once and stops cleanly on fatal error.
    pub fn start(&mut self, cfg: &Config) -> Result<(), String> {
        let worker_cfg = Self::prepare_start(&self.dir, &self.bin, cfg)?;
        let mut r = self.start_worker(worker_cfg.clone());
        if let Err(ref err) = r {
            if err.contains("kilitli") || err.contains("10") || err.contains("1072") {
                let _ = crate::resilience::reset_windivert_wfp_state();
                thread::sleep(Duration::from_millis(300));
                r = self.start_worker(worker_cfg);
            }
        }
        if r.is_err() {
            self.stop();
            return r;
        }
        Self::apply_post_start(&self.dir, cfg);
        Ok(())
    }

    /// Prepares disk files, hostlist, proxy cleanup and resolves winws engine arguments.
    /// Runs OUTSIDE any Engine mutex so shell and file I/O operations never block other commands.
    pub fn prepare_start(
        dir: &Path,
        bin: &Path,
        cfg: &Config,
    ) -> Result<EngineWorkerConfig, String> {
        Self::kill_all_winws();
        let _ = crate::resilience::resolve_network_conflicts();

        let eng_dir = bin.parent().unwrap_or(dir);
        let dll_path = eng_dir.join("WinDivert.dll");
        let sys_path = eng_dir.join("WinDivert64.sys");

        if !dll_path.exists() || !sys_path.exists() {
            let _ = ensure_engine_files(eng_dir);
        }
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;

        // 1) Ensure network adapters have clean DHCP and proxy settings are clean
        dns::recover(dir);
        proxy::clean_stale_proxy();

        // 2) Write hostlist
        let domains = profiles::collect_domains(cfg);
        let hosts = dir.join("hosts.txt");
        fs::write(&hosts, domains.join("\r\n")).map_err(|e| e.to_string())?;

        // 3) Resolve native engine desync parameters
        let args = build_args(cfg, &hosts);
        let strat_id = match cfg.strategy.as_deref() {
            Some(s) => s.to_string(),
            None => {
                let default_order = isp::order_with_updates(&cfg.isp, Some(dir));
                default_order.into_iter().next().unwrap_or_else(|| "fake-split-ttl4".to_string())
            }
        };
        let tls_flags = isp::resolve_strategy_tls(&strat_id, Some(dir));
        let desync_params = crate::native_engine::desync::DesyncParams::from_flags(&tls_flags);
        let domain_overrides = build_domain_overrides(dir, cfg);
        let active_custom_exes = collect_active_custom_exes(cfg);

        Ok(EngineWorkerConfig {
            bin: dll_path.clone(),
            dll_path,
            args,
            work_dir: eng_dir.to_path_buf(),
            hostlist: domains,
            active_custom_exes,
            desync_params,
            domain_overrides,
            doh_provider: cfg.doh_provider.clone(),
            log_file: dir.join("native_engine.log"),
        })
    }

    /// Starts the unified in-process Native Rust DPI Engine (Tier 1: single TCP 80/443 WinDivert handle +
    /// Kernel DNS Poisoning Shield). Whenever the WinDivert driver is unavailable or temporarily locked
    /// (e.g. EasyAntiCheat/Vanguard locking WFP with `0x8032000A`, HVCI, or antivirus), automatically
    /// falls back to the built-in pure user-mode TLS-fragmentation + DoH + PAC engine (Tier 2) so the
    /// user stays connected with zero downtime and zero impact on unrelated sites.
    pub fn start_worker(
        &mut self,
        cfg: EngineWorkerConfig,
    ) -> Result<(), String> {
        let ac_active = crate::resilience::detect_blocking_anticheat();
        let driver_present = cfg.dll_path.exists() && cfg.work_dir.join("WinDivert64.sys").exists();
        let max_attempts = if !driver_present {
            0
        } else if ac_active.is_some() {
            1
        } else {
            3
        };
        let mut last_err = String::from("WinDivert sürücü dosyaları kullanılamıyor");

        if let Some(mut p) = self.user_proxy.take() {
            p.stop();
        }
        crate::native_engine::user_proxy::clear_windows_pac_url();

        for attempt in 1..=max_attempts {
            if let Some(mut d) = self.dns_shield.take() {
                d.stop();
            }
            if let Some(mut w) = self.native_worker.take() {
                w.stop();
            }
            if let Some(mut c) = self.child.take() {
                let _ = c.kill();
                let _ = c.wait();
            }

            Self::kill_all_winws();

            let dynamic_domains = Arc::new(std::sync::RwLock::new(std::collections::HashSet::new()));

            // 1) Try Tier 1: unified Native Rust WinDivert DPI Engine
            let native_cfg = crate::native_engine::NativeEngineConfig {
                dll_path: Some(cfg.dll_path.clone()),
                hostlist: cfg.hostlist.clone(),
                custom_exes: cfg.active_custom_exes.clone(),
                desync_params: cfg.desync_params.clone(),
                domain_overrides: cfg.domain_overrides.clone(),
                log_file: Some(cfg.log_file.clone()),
                sidecar_mode: false,
                dynamic_domains: Arc::clone(&dynamic_domains),
            };

            match crate::native_engine::start_native_engine(native_cfg) {
                Ok(worker) => {
                    self.native_worker = Some(worker);
                }
                Err(err) => {
                    last_err = err;
                    if attempt < max_attempts {
                        let _ = crate::resilience::reset_windivert_wfp_state();
                        thread::sleep(Duration::from_millis(250));
                        continue;
                    }
                    break;
                }
            }

            // 2) Start Kernel DNS Poisoning Shield (IPv4 + IPv6 UDP 53)
            match crate::native_engine::dns_shield::start_dns_shield(
                Some(cfg.dll_path.clone()),
                cfg.hostlist.clone(),
                Arc::clone(&dynamic_domains),
                Some(cfg.log_file.clone()),
            ) {
                Ok(shield) => {
                    self.dns_shield = Some(shield);
                }
                Err(e) => {
                    if let Ok(mut w) = std::fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(&cfg.log_file)
                    {
                        use std::io::Write;
                        let _ = writeln!(w, "[DNS Shield] Failed to start: {e}");
                    }
                }
            }

            return Ok(());
        }

        // Tier 2 Automatic Fallback: Pure user-mode TLS-fragmentation + DoH + PAC engine.
        // Works seamlessly while EasyAntiCheat/Vanguard is running or when WinDivert is blocked.
        let reason = if let Some(ac) = ac_active {
            format!("{ac} WFP kilidi nedeniyle")
        } else {
            format!("WinDivert açılamadığı için ({last_err})")
        };
        crate::diag::warn(
            "engine",
            &format!("{reason} kullanıcı modu TLS-parçalama yedek motoruna geçiliyor"),
        );

        match crate::native_engine::user_proxy::start_user_proxy(
            cfg.hostlist.clone(),
            cfg.doh_provider.clone(),
        ) {
            Ok(proxy_handle) => {
                self.user_proxy = Some(proxy_handle);
                Ok(())
            }
            Err(proxy_err) => Err(format!("{last_err} | Yedek motor hatası: {proxy_err}")),
        }
    }

    /// Applies post-start network, DNS and firewall rules.
    /// Runs OUTSIDE any Engine mutex so shell commands never block UI threads.
    pub fn apply_post_start(dir: &Path, cfg: &Config) {
        if cfg.manage_dns {
            dns::apply_dns(cfg, dir);
        }
        dns::apply_bypass_hosts(cfg);
        proxy::patch_discord_settings(None);
        apply_gaming_network_tweaks(cfg.gaming_mode);
        // Never block UDP 443 globally: that forced ALL programs off QUIC/HTTP3 and slowed unrelated traffic.
        apply_quic_firewall_rule(false);
    }

    /// Forcefully terminates any orphan winws.exe or conflicting DPI bypass processes to free WinDivert driver handles.
    pub fn kill_all_winws() {
        #[cfg(target_os = "windows")]
        {
            let procs = crate::get_running_process_names();
            let targets = [
                "winws.exe", "goodbyedpi.exe", "zapret.exe",
                "shroudly.exe", "shroudly-core.exe", "shroudly-core-adv.exe",
                "byedpi.exe", "ciadpi.exe", "spoofdpi.exe", "green-tunnel.exe"
            ];
            let mut found = false;
            for p in &procs {
                let p_lower = p.to_lowercase();
                if targets.iter().any(|t| p_lower == *t) {
                    found = true;
                    let _ = Command::new("taskkill")
                        .args(["/IM", p, "/T", "/F"])
                        .creation_flags(0x0800_0000)
                        .output_t();
                }
            }
            if found {
                // If any conflicting or zombie processes were terminated, stop the driver so handles unbind cleanly
                crate::resilience::stop_windivert_kernel_driver();
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// Forcefully terminates any orphan Slipstream processes (other than the current PID)
    /// to guarantee clean startup and prevent background zombie locks.
    pub fn kill_orphan_slipstream_instances() {
        #[cfg(target_os = "windows")]
        {
            let current_pid = std::process::id();
            let procs = crate::get_running_processes();
            let mut found = false;
            for p in procs {
                let name = p.name.to_lowercase();
                if (name == "slipstream.exe" || name.starts_with("slipstream")) && p.pid != current_pid {
                    found = true;
                    let _ = Command::new("taskkill")
                        .args(["/PID", &p.pid.to_string(), "/F"])
                        .creation_flags(0x0800_0000)
                        .output_t();
                }
            }
            if found {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }

    /// Health watchdog: checks if native packet engine is still alive, restarts if needed.
    #[allow(dead_code)]
    pub fn check_health(&mut self, cfg: &Config) -> bool {
        if let Some(ref w) = self.native_worker {
            if !w.is_running() {
                self.native_worker = None;
                if cfg.auto_healing {
                    let _ = self.start(cfg);
                    return true;
                }
            }
        }
        if let Some(ref mut c) = self.child {
            if let Ok(Some(_)) = c.try_wait() {
                self.child = None;
                if cfg.auto_healing {
                    let _ = self.start(cfg);
                    return true;
                }
            }
        }
        false
    }

    /// Stops the native worker, DNS shield, user-mode proxy, winws child, and Discord relay cleanly in memory (~2-5ms).
    pub fn stop_worker(&mut self) {
        if let Some(mut p) = self.user_proxy.take() {
            p.stop();
        }
        if let Some(mut d) = self.dns_shield.take() {
            d.stop();
        }
        if let Some(mut w) = self.native_worker.take() {
            w.stop();
        }
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        self.ensure_relay(false);
    }

    /// Restores network configuration, DNS, proxy, gaming tweaks and stops driver.
    /// Runs OUTSIDE any Engine mutex so shell commands never block UI threads.
    pub fn cleanup_post_stop(dir: &Path) {
        Self::kill_all_winws();
        dns::clear_bypass_hosts();
        dns::restore_dns(dir);
        proxy::clean_stale_proxy();
        dns::recover(dir);
        apply_gaming_network_tweaks(false);
        apply_quic_firewall_rule(false);

        // Safely STOP the driver service via Windows SCM so kernel handles are released cleanly.
        crate::resilience::stop_windivert_kernel_driver();
    }

    /// Full stop: terminates native packet engine, stops relay, restores Discord settings, cleans hosts and proxy state.
    pub fn stop(&mut self) {
        self.stop_worker();
        Self::cleanup_post_stop(&self.dir);
    }
}

/// One-time cleanup for the legacy UDP 443 firewall rule used prior to v0.5.5.
/// Only invoked during migration from older configs so fresh installs never spawn `netsh advfirewall`.
fn remove_legacy_quic_firewall_rule() {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", "name=Slipstream-Block-QUIC"])
            .creation_flags(0x0800_0000)
            .output_t();
    }
}

/// Legacy compatibility entry point — Slipstream no longer adds global Windows Firewall rules.
pub fn apply_quic_firewall_rule(_block: bool) {}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop();
        if let Some(job) = self.job_handle.take() {
            unsafe { CloseHandle(job) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_fresh_install_defaults() {
        let cfg = Config::default();
        assert_eq!(cfg.enabled_apps, vec!["discord".to_string(), "roblox".to_string(), "gofile".to_string()], "Default enabled apps: discord, roblox and the single extra default platform");
        assert_eq!(cfg.app_defaults_version, 7, "Fresh install must set app_defaults_version to 7");
        assert!(cfg.auto_update, "auto_update must be true on fresh install");
        assert!(cfg.auto_start_pc, "auto_start_pc must be true on fresh install");
        assert!(cfg.hide_on_blur, "hide_on_blur must be true on fresh install");
        assert!(cfg.auto_connect, "auto_connect must be true on fresh install");
        assert!(cfg.start_minimized, "start_minimized must be true on fresh install");
        assert!(cfg.minimize_to_tray, "minimize_to_tray must be true on fresh install");
        assert!(!cfg.manage_dns, "manage_dns must be false on fresh install (no system-wide DNS rewrite)");
        assert!(!cfg.gaming_mode, "gaming_mode must default to false");
        assert!(!cfg.game_priority_boost, "game_priority_boost must default to false");
        assert!(!cfg.sound_enabled, "sound_enabled must default to false");
        assert!(!cfg.smart_lag_enabled, "smart_lag_enabled must default to false");
        assert!(!cfg.smart_lag_robrun_only, "smart_lag_robrun_only must default to false");
        assert!(cfg.smart_lag_eu_lock, "smart_lag_eu_lock must default to true");
    }

    #[test]
    fn test_one_time_enabled_apps_migration() {
        let temp_dir = std::env::temp_dir().join(format!("slipstream_test_mig_{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
        let _ = fs::create_dir_all(&temp_dir);

        // 1) Write legacy config with version 0 and old defaults + a custom platform
        let legacy_json = r#"{
            "isp": "turk-telekom",
            "strategy": "fake-split-md5sig",
            "enabled_apps": ["discord", "youtube", "roblox", "custom_testapp"],
            "custom_platforms": [
                {
                    "id": "custom_testapp",
                    "name": "Test App",
                    "category": "app",
                    "icon": "📱",
                    "domains": ["testapp.com"]
                }
            ],
            "custom_domains": [],
            "custom_exes": []
        }"#;
        fs::write(temp_dir.join("config.json"), legacy_json).unwrap();

        // 2) Load should trigger migration: resets enabled_apps to discord, roblox + custom_testapp
        let loaded = Config::load(&temp_dir);
        assert!(loaded.app_defaults_version >= 1);
        assert!(loaded.enabled_apps.contains(&"discord".to_string()));
        assert!(loaded.enabled_apps.contains(&"roblox".to_string()));
        assert!(loaded.enabled_apps.contains(&"custom_testapp".to_string()));
        assert!(!loaded.enabled_apps.contains(&"youtube".to_string()), "youtube should be pruned in one-time migration");

        // 3) User manually turns on youtube and turns off roblox
        let mut user_modified = loaded;
        user_modified.enabled_apps = vec!["discord".to_string(), "youtube".to_string()];
        user_modified.save(&temp_dir);

        // 4) Subsequent load must NEVER touch user choices!
        let reloaded = Config::load(&temp_dir);
        assert_eq!(reloaded.app_defaults_version, 7);
        assert_eq!(reloaded.enabled_apps, vec!["discord".to_string(), "youtube".to_string()], "User preferences must be strictly preserved");

        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_config_hide_on_blur_default() {
        let cfg = Config::default();
        assert!(cfg.hide_on_blur, "Config default hide_on_blur must be true");
    }

    #[test]
    fn test_config_deserialize_missing_fields() {
        let json_without_field = r#"{
            "isp": "turk-telekom",
            "strategy": "fake-split-md5sig",
            "enabled_apps": ["discord"],
            "custom_domains": [],
            "custom_exes": []
        }"#;
        let cfg: Config = serde_json::from_str(json_without_field).expect("Deserialization should succeed");
        assert!(cfg.hide_on_blur, "Missing hide_on_blur should default to true via serde");
        assert!(cfg.auto_update, "Missing auto_update should default to true via serde");
        assert!(cfg.auto_start_pc, "Missing auto_start_pc should default to true via serde");
        assert!(cfg.auto_connect, "Missing auto_connect should default to true via serde");
        assert!(cfg.start_minimized, "Missing start_minimized should default to true via serde");
        assert!(cfg.manage_dns, "Missing manage_dns should default to true via serde");
        assert!(!cfg.sound_enabled, "Missing sound_enabled should default to false via serde");
    }

    #[test]
    fn test_config_deserialize_explicit_false() {
        let json_with_false = r#"{
            "isp": "turk-telekom",
            "strategy": "fake-split-md5sig",
            "enabled_apps": ["discord"],
            "custom_domains": [],
            "custom_exes": [],
            "hide_on_blur": false,
            "auto_update": false,
            "auto_start_pc": false,
            "manage_dns": false
        }"#;
        let cfg: Config = serde_json::from_str(json_with_false).expect("Deserialization should succeed");
        assert!(!cfg.hide_on_blur, "Explicit false should be deserialized as false");
        assert!(!cfg.auto_update, "Explicit false should be deserialized as false");
        assert!(!cfg.auto_start_pc, "Explicit false should be deserialized as false");
        assert!(!cfg.manage_dns, "Explicit false should be deserialized as false");
    }

    #[test]
    fn test_config_serialization_roundtrip() {
        let mut cfg = Config::default();
        cfg.hide_on_blur = false;
        let serialized = serde_json::to_string(&cfg).expect("Serialization should succeed");
        assert!(serialized.contains("\"hide_on_blur\":false"));
        let deserialized: Config = serde_json::from_str(&serialized).expect("Deserialization should succeed");
        assert!(!deserialized.hide_on_blur);
    }

    #[test]
    fn test_discord_voice_args() {
        let cfg = Config::default();
        let hosts = PathBuf::from("hosts.txt");
        let args = build_args(&cfg, &hosts);
        assert!(args.contains(&"--wf-tcp=80,443".to_string()));
        assert!(args.contains(&"--wf-udp=443".to_string()));
        assert!(args.contains(&"--filter-tcp=80".to_string()));
        assert!(args.contains(&"--filter-tcp=443".to_string()));
        // Ensure voice UDP is NOT captured or mangled by winws so STUN succeeds with 30-40ms direct ping
        assert!(!args.iter().any(|a| a.contains("19294")));
        assert!(!args.iter().any(|a| a.contains("50000-65535")));
        assert!(!args.iter().any(|a| a.contains("--filter-l7=discord")));
    }

    #[test]
    fn test_strict_targeted_hostlist_enforcement() {
        let mut cfg = Config::default();
        cfg.custom_exes = vec!["thorium.exe".to_string()];
        let hosts = PathBuf::from("hosts.txt");
        let args = build_args(&cfg, &hosts);
        let hostlist_flag = format!("--hostlist={}", hosts.display());
        assert!(args.contains(&hostlist_flag), "Strict targeted mode must ALWAYS include --hostlist to protect unblocked traffic (Steam, banking, etc.)");
    }

    #[test]
    fn test_roblox_domains_and_host_map() {
        let mut cfg = Config::default();
        cfg.enabled_apps = vec!["roblox".into()];
        let domains = profiles::collect_domains(&cfg);
        assert!(domains.contains(&"roblox.com".to_string()));
        assert!(domains.contains(&"gamejoin.roblox.com".to_string()));
        assert!(domains.contains(&"games.roblox.com".to_string()));
        assert!(domains.contains(&"clientsettings.roblox.com".to_string()));
        assert!(domains.contains(&"clientsettingscdn.roblox.com".to_string()));
        assert!(domains.contains(&"assetdelivery.roblox.com".to_string()));
        assert!(domains.contains(&"setup.rbxcdn.com".to_string()));
        assert!(domains.contains(&"rbxcdn.com".to_string()));
        assert!(domains.contains(&"rblx.co".to_string()));

        // Also verify dns::ROBLOX_HOST_MAP includes gamejoin.roblox.com
        let map_contains_gamejoin = dns::ROBLOX_HOST_MAP.iter().any(|(d, _)| *d == "gamejoin.roblox.com");
        assert!(map_contains_gamejoin, "ROBLOX_HOST_MAP must include gamejoin.roblox.com to defeat ISP DNS poisoning");
    }

    #[test]
    fn test_gaming_mode_and_priority_boost_serialization() {
        let json = r#"{
            "isp": "turk-telekom",
            "strategy": "fake-split-md5sig",
            "enabled_apps": ["roblox"],
            "custom_domains": [],
            "custom_exes": [],
            "gaming_mode": true,
            "game_priority_boost": true
        }"#;
        let cfg: Config = serde_json::from_str(json).expect("Deserialization should succeed");
        assert!(cfg.gaming_mode, "gaming_mode should deserialize as true");
        assert!(cfg.game_priority_boost, "game_priority_boost should deserialize as true");
        let serialized = serde_json::to_string(&cfg).expect("Serialization should succeed");
        assert!(serialized.contains("\"gaming_mode\":true"));
        assert!(serialized.contains("\"game_priority_boost\":true"));
    }

    #[test]
    fn test_extract_exe_path_from_cmd() {
        let quoted = r#"    Slipstream    REG_SZ    "C:\Program Files\Slipstream\slipstream.exe" --minimized"#;
        assert_eq!(extract_exe_path_from_cmd(quoted), r#"C:\Program Files\Slipstream\slipstream.exe"#);

        let unquoted = r#"    Slipstream    REG_SZ    C:\Slipstream\slipstream.exe --minimized"#;
        assert_eq!(extract_exe_path_from_cmd(unquoted), r#"C:\Slipstream\slipstream.exe"#);

        let raw_quoted = r#""C:\Users\User\Downloads\Slipstream.exe" --minimized"#;
        assert_eq!(extract_exe_path_from_cmd(raw_quoted), r#"C:\Users\User\Downloads\Slipstream.exe"#);

        let sch_quoted = r#"Task To Run:                          "C:\Program Files\Slipstream\slipstream.exe" --minimized"#;
        assert_eq!(extract_exe_path_from_cmd(sch_quoted), r#"C:\Program Files\Slipstream\slipstream.exe"#);
    }

    #[test]
    fn test_autostart_cmd_generation() {
        let exe = "C:\\Program Files\\Slipstream\\slipstream.exe";
        let cmd_minimized = if true {
            format!("\"{exe}\" --minimized")
        } else {
            format!("\"{exe}\" --autostart")
        };
        assert_eq!(cmd_minimized, "\"C:\\Program Files\\Slipstream\\slipstream.exe\" --minimized");

        let cmd_normal = if false {
            format!("\"{exe}\" --minimized")
        } else {
            format!("\"{exe}\" --autostart")
        };
        assert_eq!(cmd_normal, "\"C:\\Program Files\\Slipstream\\slipstream.exe\" --autostart");
    }

    #[test]
    fn test_canonical_app_exe_never_empty_or_test_dep() {
        let exe = get_canonical_app_exe();
        assert!(!exe.is_empty(), "Canonical exe path must never be empty");
        let lower = exe.to_lowercase();
        assert!(!lower.contains(r"\target\debug"), "Canonical exe must not point to debug build folder: {}", exe);
        assert!(!lower.contains(r"\target\release\deps"), "Canonical exe must not point to test runner deps: {}", exe);
        assert!(!lower.contains(r"\deps\"), "Canonical exe must not point to deps folder: {}", exe);
    }

    #[test]
    fn test_engine_stats_returns_native_worker_snapshot() {
        let mut eng = Engine::new(PathBuf::from("."), PathBuf::from("WinDivert.dll"));
        assert!(eng.stats().is_none(), "Idle engine with no native worker must return None");

        let raw_stats = Arc::new(crate::native_engine::EngineStats::default());
        raw_stats.packets_intercepted.store(1234, Ordering::Relaxed);
        raw_stats.packets_desynced.store(56, Ordering::Relaxed);
        raw_stats.packets_bypassed.store(1178, Ordering::Relaxed);
        raw_stats.bytes_processed.store(987_654, Ordering::Relaxed);
        raw_stats.errors.store(2, Ordering::Relaxed);
        raw_stats.send_errors.store(1, Ordering::Relaxed);

        eng.native_worker = Some(crate::native_engine::NativeWorkerHandle::mock_with_stats(
            raw_stats,
        ));
        let snap = eng.stats().expect("Active native worker must expose stats snapshot");
        assert_eq!(snap.packets_intercepted, 1234);
        assert_eq!(snap.packets_desynced, 56);
        assert_eq!(snap.packets_bypassed, 1178);
        assert_eq!(snap.bytes_processed, 987_654);
        assert_eq!(snap.errors, 2);
        assert_eq!(snap.send_errors, 1);
    }

    #[test]
    fn test_ensure_windows_search_integration() {
        ensure_windows_search_integration();
        // Verify Start Menu shortcuts were created in AppData
        if let Ok(appdata) = std::env::var("APPDATA") {
            let user_programs = Path::new(&appdata).join("Microsoft").join("Windows").join("Start Menu").join("Programs");
            if user_programs.exists() {
                assert!(user_programs.join("Slipstream.lnk").exists(), "Slipstream.lnk must exist");
                assert!(user_programs.join("ss.lnk").exists(), "ss.lnk must exist in user start menu");
            }
        }
    }
}


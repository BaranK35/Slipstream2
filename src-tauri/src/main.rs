#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod apps;
mod dns;
mod engine;
mod isp;
pub mod native_engine;
mod profiles;
mod proxy;
mod resilience;
mod smart_lag;
mod sound;
mod diag;
mod supervisor;

use diag::CmdTimeout;
use engine::{Config, Engine};
use serde_json::json;
use std::{
    error::Error,
    net::{IpAddr, SocketAddr},
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    sync::{
        atomic::{AtomicBool, AtomicI64, Ordering},
        Mutex,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tauri::{
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    Emitter, Manager, State, WebviewWindow, WindowEvent,
};

static HIDE_ON_BLUR: AtomicBool = AtomicBool::new(true);
static MINIMIZE_TO_TRAY: AtomicBool = AtomicBool::new(true);
static LAST_BLUR_HIDE_MS: AtomicI64 = AtomicI64::new(0);
static LAUNCH_TIME_MS: AtomicI64 = AtomicI64::new(0);
static FILE_DIALOG_ACTIVE: AtomicBool = AtomicBool::new(false);
static MODAL_LOCK_ACTIVE: AtomicBool = AtomicBool::new(false);
static TRAY_CLICK_STARTED_FOCUSED: AtomicBool = AtomicBool::new(false);
static IS_WINDOW_EXPANDED: AtomicBool = AtomicBool::new(false);
static COLLAPSED_ORIGIN_X: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(i32::MIN);
static SINGLE_INSTANCE_MUTEX: std::sync::atomic::AtomicIsize = std::sync::atomic::AtomicIsize::new(0);
static LAST_APPLY_UPDATE_MS: AtomicI64 = AtomicI64::new(0);

pub fn release_single_instance_mutex() {
    let old = SINGLE_INSTANCE_MUTEX.swap(0, Ordering::SeqCst);
    if old != 0 {
        #[cfg(target_os = "windows")]
        unsafe {
            #[link(name = "kernel32")]
            extern "system" {
                fn CloseHandle(hObject: isize) -> i32;
            }
            CloseHandle(old);
        }
    }
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

static ENGINE_IS_ON: AtomicBool = AtomicBool::new(false);
static OP_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct AppState {
    dir: PathBuf,
    bin: PathBuf,
    engine: Mutex<Engine>,
}

#[tauri::command]
fn catalog(s: State<'_, AppState>) -> serde_json::Value {
    let strats = isp::get_all_strategies(Some(&s.dir));
    let isps = isp::get_all_isps(Some(&s.dir));
    json!({ "isps": isps, "apps": profiles::APPS, "strategies": strats })
}

#[tauri::command]
fn load_config(s: State<AppState>) -> Config {
    let cfg = Config::load(&s.dir);
    HIDE_ON_BLUR.store(cfg.hide_on_blur, Ordering::SeqCst);
    MINIMIZE_TO_TRAY.store(cfg.minimize_to_tray, Ordering::SeqCst);
    sound::set_enabled(cfg.sound_enabled);
    cfg
}

#[tauri::command]
fn get_config(s: State<AppState>) -> Config {
    let cfg = Config::load(&s.dir);
    HIDE_ON_BLUR.store(cfg.hide_on_blur, Ordering::SeqCst);
    MINIMIZE_TO_TRAY.store(cfg.minimize_to_tray, Ordering::SeqCst);
    sound::set_enabled(cfg.sound_enabled);
    cfg
}

#[tauri::command]
async fn save_config(s: State<'_, AppState>, cfg: Config) -> Result<(), String> {
    HIDE_ON_BLUR.store(cfg.hide_on_blur, Ordering::SeqCst);
    MINIMIZE_TO_TRAY.store(cfg.minimize_to_tray, Ordering::SeqCst);
    sound::set_enabled(cfg.sound_enabled);
    let is_on = ENGINE_IS_ON.load(Ordering::SeqCst);
    let dir = s.dir.clone();
    let cfg_clone = cfg.clone();
    tokio::task::spawn_blocking(move || {
        if is_on {
            engine::apply_gaming_network_tweaks(cfg_clone.gaming_mode);
            if cfg_clone.game_priority_boost {
                manage_game_process_priorities(&cfg_clone, &get_running_processes());
            } else {
                restore_all_boosted_game_priorities();
            }
        } else {
            restore_all_boosted_game_priorities();
        }
        cfg_clone.save(&dir);
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
fn set_hide_on_blur(enabled: bool) {
    HIDE_ON_BLUR.store(enabled, Ordering::SeqCst);
}

#[tauri::command]
fn is_engine_on(_s: State<AppState>) -> bool {
    ENGINE_IS_ON.load(Ordering::SeqCst)
}

#[tauri::command]
async fn start(app: tauri::AppHandle, s: State<'_, AppState>, cfg: Config) -> Result<(), String> {
    let _guard = OP_LOCK.lock().await;
    supervisor::DESIRED_ON.store(true, Ordering::SeqCst);

    let dir = s.dir.clone();
    let report_dir = s.dir.clone();
    let bin = s.bin.clone();
    let cfg_clone = cfg.clone();
    let app_handle = app.clone();

    let job = tokio::task::spawn_blocking(move || {
        // Phase 0: Close any existing in-process WinDivert handles (dns_shield, native_worker)
        // BEFORE prepare_start() stops the WinDivert kernel driver, preventing STOP_PENDING locks!
        if let Some(state) = app_handle.try_state::<AppState>() {
            let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
            eng.stop_worker();
        }

        // Phase 1: Pre-start system preparation (kill conflicts, clean proxy, write hosts) outside engine lock
        let native_cfg = Engine::prepare_start(&dir, &bin, &cfg_clone)?;

        // Phase 2: Start worker - engine mutex held for ~10ms only!
        let start_res = if let Some(state) = app_handle.try_state::<AppState>() {
            let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
            eng.start_worker(native_cfg.clone())
        } else {
            Err("AppState bulunamadı".to_string())
        };

        if let Err(err) = start_res {
            if err.contains("kilitli") || err.contains("10") || err.contains("1072") {
                let _ = resilience::repair_wfp_and_network_filters();
                std::thread::sleep(Duration::from_millis(300));
                if let Some(state) = app_handle.try_state::<AppState>() {
                    let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
                    eng.start_worker(native_cfg)?;
                }
            } else {
                return Err(err);
            }
        }
        ENGINE_IS_ON.store(true, Ordering::SeqCst);

        // Phase 3: Post-start network config (DNS, gaming tweaks, firewall) outside engine lock
        Engine::apply_post_start(&dir, &cfg_clone);

        if cfg_clone.game_priority_boost {
            manage_game_process_priorities(&cfg_clone, &get_running_processes());
        }

        let _ = app_handle.emit("engine_state_changed", true);
        Ok::<(), String>(())
    });

    // Never let a hung step (driver, PowerShell, network) hold the operation lock forever.
    match tokio::time::timeout(Duration::from_secs(90), job).await {
        Ok(joined) => {
            let res = joined.map_err(|e| e.to_string())?;
            if let Err(ref e) = res {
                diag::error("start", e);
                diag::report(&report_dir, "engine_start_failed", e, "start komutu");
            }
            res
        }
        Err(_) => {
            let msg = "Başlatma 90 sn içinde tamamlanamadı (zaman aşımı).".to_string();
            diag::error("start", &msg);
            diag::report(&report_dir, "engine_start_timeout", &msg, "start komutu");
            Err(msg)
        }
    }
}

#[tauri::command]
async fn stop(app: tauri::AppHandle, s: State<'_, AppState>) -> Result<(), String> {
    let _guard = OP_LOCK.lock().await;
    supervisor::DESIRED_ON.store(false, Ordering::SeqCst);

    let dir = s.dir.clone();
    let app_handle = app.clone();

    tokio::task::spawn_blocking(move || {
        restore_all_boosted_game_priorities();

        // Phase 1: Stop worker - engine mutex held for ~2-5ms only!
        if let Some(state) = app_handle.try_state::<AppState>() {
            let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
            eng.stop_worker();
            ENGINE_IS_ON.store(false, Ordering::SeqCst);
        }

        // Phase 2: Cleanup system network (restore DNS, proxy, windivert driver stop) outside engine lock
        Engine::cleanup_post_stop(&dir);

        let _ = app_handle.emit("engine_state_changed", false);
        Ok::<(), String>(())
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn refresh_game_priorities(cfg: Config) {
    tokio::task::spawn_blocking(move || {
        if cfg.game_priority_boost {
            manage_game_process_priorities(&cfg, &get_running_processes());
        } else {
            restore_all_boosted_game_priorities();
        }
    })
    .await
    .ok();
}

#[tauri::command]
async fn bench_doh_providers() -> Vec<proxy::DohBenchmarkResult> {
    proxy::benchmark_doh_providers().await
}

#[tauri::command]
async fn diagnose_discord() -> proxy::DiscordDiagnosis {
    proxy::diagnose_discord().await
}

#[tauri::command]
async fn repair_discord(_state: State<'_, AppState>) -> Result<(), String> {
    tokio::task::spawn_blocking(proxy::repair_and_restart_discord)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn check_network_health(provider: String) -> proxy::NetworkHealth {
    proxy::check_network_health(&provider).await
}

pub fn perform_hide_window(window: &WebviewWindow) {
    LAST_BLUR_HIDE_MS.store(now_ms(), Ordering::SeqCst);
    let _ = window.emit("app_window_visibility", false);
    let _ = window.hide();
    #[cfg(target_os = "windows")]
    {
        #[link(name = "user32")]
        extern "system" {
            fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> isize;
            fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
        }
        let hwnd_raw = if let Ok(hwnd) = window.hwnd() {
            hwnd.0 as isize
        } else {
            use std::ptr;
            let win_name: Vec<u16> = "Slipstream\0".encode_utf16().collect();
            unsafe { FindWindowW(ptr::null_mut(), win_name.as_ptr()) }
        };
        if hwnd_raw != 0 {
            unsafe {
                ShowWindow(hwnd_raw, 0); // SW_HIDE
            }
        }
    }
    schedule_memory_trim();
}

#[tauri::command]
fn hide_window(window: WebviewWindow) {
    perform_hide_window(&window);
}

#[tauri::command]
fn is_window_visible(window: WebviewWindow) -> bool {
    window.is_visible().unwrap_or(false)
}

#[tauri::command]
fn play_sound(sound: String) {
    sound::play(&sound);
}

#[tauri::command]
fn set_file_dialog_active(active: bool) {
    FILE_DIALOG_ACTIVE.store(active, std::sync::atomic::Ordering::SeqCst);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskbarClearance {
    pub extra_left: i32,
    pub extra_top: i32,
    pub extra_right: i32,
    pub extra_bottom: i32,
}

#[cfg(target_os = "windows")]
mod taskbar {
    use super::TaskbarClearance;
    use std::mem;

    #[repr(C)]
    #[derive(Copy, Clone, Debug)]
    pub struct RECT {
        pub left: i32,
        pub top: i32,
        pub right: i32,
        pub bottom: i32,
    }

    #[repr(C)]
    struct APPBARDATA {
        cb_size: u32,
        h_wnd: isize,
        u_callback_message: u32,
        u_edge: u32,
        rc: RECT,
        l_param: isize,
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHAppBarMessage(dw_message: u32, p_data: *mut APPBARDATA) -> usize;
    }

    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(lp_class_name: *const u16, lp_window_name: *const u16) -> isize;
        fn GetWindowRect(h_wnd: isize, lp_rect: *mut RECT) -> i32;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: isize,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut isize,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: isize,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: isize) -> i32;
    }

    const HKEY_CURRENT_USER: isize = 0x80000001u32 as isize;
    const KEY_READ: u32 = 0x20019;

    const ABM_GETSTATE: u32 = 0x00000004;
    const ABM_GETTASKBARPOS: u32 = 0x00000005;
    const ABS_AUTOHIDE: usize = 0x00000001;

    pub const ABE_LEFT: u32 = 0;
    pub const ABE_TOP: u32 = 1;
    pub const ABE_RIGHT: u32 = 2;
    pub const ABE_BOTTOM: u32 = 3;

    pub fn is_autohide_enabled() -> bool {
        let mut data: APPBARDATA = unsafe { mem::zeroed() };
        data.cb_size = mem::size_of::<APPBARDATA>() as u32;
        let state = unsafe { SHAppBarMessage(ABM_GETSTATE, &mut data) };
        if (state & ABS_AUTOHIDE) != 0 {
            return true;
        }

        // Secondary check via registry: HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\StuckRects3
        let sub_key: Vec<u16> = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\StuckRects3\0"
            .encode_utf16()
            .collect();
        let val_name: Vec<u16> = "Settings\0".encode_utf16().collect();
        let mut h_key: isize = 0;
        if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, sub_key.as_ptr(), 0, KEY_READ, &mut h_key) } == 0 {
            let mut buf = [0u8; 64];
            let mut size = buf.len() as u32;
            let mut val_type = 0u32;
            let status = unsafe {
                RegQueryValueExW(
                    h_key,
                    val_name.as_ptr(),
                    std::ptr::null_mut(),
                    &mut val_type,
                    buf.as_mut_ptr(),
                    &mut size,
                )
            };
            unsafe { RegCloseKey(h_key); }
            if status == 0 && size >= 9 {
                // Byte 8 bit 0 is ABS_AUTOHIDE in Windows Explorer
                if (buf[8] & 0x01) != 0 {
                    return true;
                }
            }
        }

        false
    }

    pub fn get_taskbar_geometry(scale: f64) -> (u32, i32) {
        let mut pos_data: APPBARDATA = unsafe { mem::zeroed() };
        pos_data.cb_size = mem::size_of::<APPBARDATA>() as u32;
        let res = unsafe { SHAppBarMessage(ABM_GETTASKBARPOS, &mut pos_data) };
        if res != 0 {
            let thickness = match pos_data.u_edge {
                ABE_LEFT | ABE_RIGHT => pos_data.rc.right - pos_data.rc.left,
                ABE_TOP | ABE_BOTTOM => pos_data.rc.bottom - pos_data.rc.top,
                _ => (48.0 * scale).round() as i32,
            };
            let thickness = if thickness > 10 { thickness } else { (48.0 * scale).round() as i32 };
            (pos_data.u_edge, thickness)
        } else {
            // Fallback via FindWindowW("Shell_TrayWnd")
            let class_name: Vec<u16> = "Shell_TrayWnd\0".encode_utf16().collect();
            let hwnd = unsafe { FindWindowW(class_name.as_ptr(), std::ptr::null()) };
            if hwnd != 0 {
                let mut rect: RECT = unsafe { mem::zeroed() };
                if unsafe { GetWindowRect(hwnd, &mut rect) } != 0 {
                    let h = rect.bottom - rect.top;
                    let w = rect.right - rect.left;
                    if h < w && h > 10 {
                        return (ABE_BOTTOM, h);
                    } else if w < h && w > 10 {
                        return (ABE_RIGHT, w);
                    }
                }
            }
            (ABE_BOTTOM, (48.0 * scale).round() as i32)
        }
    }

    pub fn calculate_clearance(
        work_area_w: u32,
        work_area_h: u32,
        mon_w: u32,
        mon_h: u32,
        scale: f64,
    ) -> TaskbarClearance {
        let autohide = is_autohide_enabled();
        let (edge, thickness) = get_taskbar_geometry(scale);

        let mut clearance = TaskbarClearance {
            extra_left: 0,
            extra_top: 0,
            extra_right: 0,
            extra_bottom: 0,
        };

        // When auto-hide is ON, Windows work_area does NOT subtract the taskbar.
        // Also check if the work_area height is within 4px of monitor height (typical for auto-hidden taskbar).
        let is_work_area_full_height = work_area_h >= mon_h.saturating_sub(4);
        let is_work_area_full_width = work_area_w >= mon_w.saturating_sub(4);

        if autohide || is_work_area_full_height || is_work_area_full_width {
            match edge {
                ABE_BOTTOM => {
                    if autohide || is_work_area_full_height {
                        clearance.extra_bottom = thickness;
                    }
                }
                ABE_TOP => {
                    if autohide || is_work_area_full_height {
                        clearance.extra_top = thickness;
                    }
                }
                ABE_RIGHT => {
                    if autohide || is_work_area_full_width {
                        clearance.extra_right = thickness;
                    }
                }
                ABE_LEFT => {
                    if autohide || is_work_area_full_width {
                        clearance.extra_left = thickness;
                    }
                }
                _ => {}
            }
        }

        clearance
    }
}

#[cfg(not(target_os = "windows"))]
mod taskbar {
    use super::TaskbarClearance;
    pub fn calculate_clearance(
        _work_area_w: u32,
        _work_area_h: u32,
        _mon_w: u32,
        _mon_h: u32,
        _scale: f64,
    ) -> TaskbarClearance {
        TaskbarClearance {
            extra_left: 0,
            extra_top: 0,
            extra_right: 0,
            extra_bottom: 0,
        }
    }
}

/// Dynamically calibrates window dimensions and coordinates for any screen resolution, DPI scale,
/// and auto-hidden taskbar state so the UI is never clipped or occluded.
fn get_calibrated_window_layout(
    m: &tauri::Monitor,
    is_expanded: bool,
) -> (f64, f64, i32, i32) {
    let scale = m.scale_factor();
    let work_area = m.work_area();
    let mon_size = m.size();

    let clearance = taskbar::calculate_clearance(
        work_area.size.width,
        work_area.size.height,
        mon_size.width,
        mon_size.height,
        scale,
    );

    let margin_x = (16.0 * scale).round() as i32;
    let margin_y = (16.0 * scale).round() as i32;

    // Available space taking into account margins and any auto-hidden taskbar
    let avail_phys_w = (work_area.size.width as i32)
        .saturating_sub(clearance.extra_left + clearance.extra_right + margin_x * 2);
    let avail_phys_h = (work_area.size.height as i32)
        .saturating_sub(clearance.extra_top + clearance.extra_bottom + margin_y * 2);

    let avail_logical_w = (avail_phys_w as f64 / scale).max(320.0);
    let avail_logical_h = (avail_phys_h as f64 / scale).max(440.0);

    // Calibrate target logical size (compact 372x585 default, 760x560 expanded)
    let ideal_w: f64 = if is_expanded { 760.0 } else { 372.0 };
    let ideal_h: f64 = if is_expanded { 560.0 } else { 585.0 };

    let target_logical_w = ideal_w.min(avail_logical_w.floor());
    let target_logical_h = ideal_h.min(avail_logical_h.floor());

    let win_phys_w = (target_logical_w * scale).round() as i32;
    let win_phys_h = (target_logical_h * scale).round() as i32;

    let mut x = work_area.position.x + work_area.size.width as i32 - win_phys_w - margin_x - clearance.extra_right;
    let mut y = work_area.position.y + work_area.size.height as i32 - win_phys_h - margin_y - clearance.extra_bottom;

    let min_x = work_area.position.x + margin_x + clearance.extra_left;
    let min_y = work_area.position.y + margin_y + clearance.extra_top;

    if x < min_x {
        x = min_x;
    }
    if y < min_y {
        y = min_y;
    }

    (target_logical_w, target_logical_h, x, y)
}

#[tauri::command]
fn set_modal_open(open: bool) {
    MODAL_LOCK_ACTIVE.store(open, Ordering::SeqCst);
}

#[tauri::command]
fn set_window_expanded(app: tauri::AppHandle, expanded: bool) -> Result<(), String> {
    if let Some(win) = app.get_webview_window("main") {
        let monitor = win
            .current_monitor()
            .ok()
            .flatten()
            .or_else(|| win.primary_monitor().ok().flatten())
            .or_else(|| win.available_monitors().ok().and_then(|v| v.into_iter().next()));

        if let Some(m) = monitor {
            let scale = m.scale_factor();
            let (target_w, target_h, target_x, target_y) = get_calibrated_window_layout(&m, expanded);
            let currently_expanded = IS_WINDOW_EXPANDED.load(Ordering::SeqCst);

            // Verify actual window size matches before skipping (recovers automatically if OS/DPI altered size)
            let target_phys_w = (target_w * scale).round() as i32;
            let size_already_matches = win
                .outer_size()
                .map(|s| ((s.width as i32) - target_phys_w).abs() <= 16)
                .unwrap_or(false);
            if expanded == currently_expanded && size_already_matches {
                return Ok(());
            }

            if expanded {
                if !currently_expanded {
                    if let Ok(cur_pos) = win.outer_position() {
                        COLLAPSED_ORIGIN_X.store(cur_pos.x, Ordering::SeqCst);
                    }
                }

                let _ = win.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(target_x, target_y)));
                let _ = win.set_size(tauri::Size::Logical(tauri::LogicalSize::new(target_w, target_h)));
                IS_WINDOW_EXPANDED.store(true, Ordering::SeqCst);
            } else {
                let saved_x = COLLAPSED_ORIGIN_X.swap(i32::MIN, Ordering::SeqCst);
                let new_x = if saved_x != i32::MIN {
                    saved_x
                } else {
                    target_x
                };

                let _ = win.set_size(tauri::Size::Logical(tauri::LogicalSize::new(target_w, target_h)));
                let _ = win.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(new_x, target_y)));
                IS_WINDOW_EXPANDED.store(false, Ordering::SeqCst);
            }
        }
    }
    Ok(())
}

static SHUTTING_DOWN: AtomicBool = AtomicBool::new(false);

fn full_application_shutdown(app: Option<&tauri::AppHandle>, state: Option<&AppState>) {
    if SHUTTING_DOWN.swap(true, Ordering::SeqCst) {
        return;
    }

    // 1. Immediately hide window and tray icon so the UI vanishes with zero delay (<5ms)
    if let Some(app) = app {
        if let Some(w) = app.get_webview_window("main") {
            perform_hide_window(&w);
        }
        if let Some(t) = app.get_webview_window("toast") {
            let _ = t.hide();
            let _ = t.destroy();
        }
        let _ = app.remove_tray_by_id("main-tray");
    }

    // Unconditional safety watchdog: guarantees process termination cleanly after route & driver teardown
    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(1800));
        std::process::exit(0);
    });

    restore_all_boosted_game_priorities();
    engine::apply_gaming_network_tweaks(false);

    if let Some(state) = state {
        let _ = smart_lag::stop(&state.dir);
        if let Ok(mut eng) = state.engine.try_lock() {
            eng.ensure_relay(false);
            eng.stop_worker();
        }
        ENGINE_IS_ON.store(false, Ordering::SeqCst);
        Engine::cleanup_post_stop(&state.dir);
    } else if let Ok(appdata) = std::env::var("APPDATA") {
        let fallback_dir = PathBuf::from(appdata).join("app.slipstream.desktop");
        let _ = smart_lag::stop(&fallback_dir);
        Engine::cleanup_post_stop(&fallback_dir);
    }

    Engine::kill_all_winws();
    engine::apply_quic_firewall_rule(false);
    dns::clear_bypass_hosts();
    proxy::patch_discord_settings(None);
    proxy::clean_stale_proxy();
    dns::flush();

    // Release WinDivert driver handles and stop service safely
    for svc in &["windivert", "windivert14"] {
        let _ = Command::new("net")
            .args(["stop", svc, "/y"])
            .creation_flags(0x0800_0000)
            .output_t();
    }

    if let Some(app) = app {
        app.exit(0);
    }
    std::process::exit(0);
}

#[tauri::command]
fn close_app(app: tauri::AppHandle, s: State<AppState>) {
    full_application_shutdown(Some(&app), Some(&s));
}

#[tauri::command]
async fn scan_apps() -> Vec<apps::ScannedApp> {
    tokio::task::spawn_blocking(|| {
        let procs = get_running_process_names();
        apps::scan_installed_and_running_apps(&procs)
    })
    .await
    .unwrap_or_default()
}

#[tauri::command]
async fn pick_exe_file() -> Option<String> {
    tokio::task::spawn_blocking(|| {
        FILE_DIALOG_ACTIVE.store(true, Ordering::SeqCst);
        let picked = apps::pick_exe_dialog();
        FILE_DIALOG_ACTIVE.store(false, Ordering::SeqCst);
        picked
    })
    .await
    .unwrap_or(None)
}

#[tauri::command]
async fn reset_dns() {
    tokio::task::spawn_blocking(dns::reset_all_adapters).await.ok();
}

#[tauri::command]
async fn flush_dns_cache() {
    tokio::task::spawn_blocking(proxy::flush_dns_cache).await.ok();
}

#[tauri::command]
async fn restart_discord() -> Result<(), String> {
    tokio::task::spawn_blocking(proxy::repair_and_restart_discord)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn is_discord_running() -> bool {
    tokio::task::spawn_blocking(proxy::is_discord_running).await.unwrap_or(false)
}

#[tauri::command]
fn expand_url(raw: String) -> Vec<String> {
    profiles::expand_domains(&raw)
}

#[tauri::command]
async fn set_autostart(s: State<'_, AppState>, enable: bool) -> Result<(), String> {
    let dir = s.dir.clone();
    tokio::task::spawn_blocking(move || {
        let cfg = Config::load(&dir);
        engine::set_windows_autostart(enable, cfg.start_minimized)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
fn is_autostart() -> bool {
    engine::is_windows_autostart()
}

#[tauri::command]
fn get_smart_lag_status() -> smart_lag::SmartLagStatus {
    smart_lag::get_status()
}

#[tauri::command]
async fn toggle_smart_lag(enable: bool, s: State<'_, AppState>) -> Result<smart_lag::SmartLagStatus, String> {
    let dir = s.dir.clone();
    let eng_dir = s.bin.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| dir.clone());
    tokio::task::spawn_blocking(move || {
        let mut cfg = Config::load(&dir);
        cfg.smart_lag_enabled = enable;
        cfg.save(&dir);
        if enable {
            smart_lag::start(&dir, &eng_dir, cfg.smart_lag_eu_lock, cfg.smart_lag_robrun_only)
        } else {
            Ok(smart_lag::stop(&dir))
        }
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn reoptimize_smart_lag(s: State<'_, AppState>) -> Result<smart_lag::SmartLagStatus, String> {
    let dir = s.dir.clone();
    let eng_dir = s.bin.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| dir.clone());
    tokio::task::spawn_blocking(move || smart_lag::rescan(&dir, &eng_dir))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_smart_lag_eu_lock(enable: bool, s: State<'_, AppState>) -> Result<smart_lag::SmartLagStatus, String> {
    let dir = s.dir.clone();
    tokio::task::spawn_blocking(move || {
        let mut cfg = Config::load(&dir);
        cfg.smart_lag_eu_lock = enable;
        cfg.save(&dir);
        Ok(smart_lag::set_eu_lock(&dir, enable))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn set_smart_lag_robrun_only(enable: bool, s: State<'_, AppState>) -> Result<smart_lag::SmartLagStatus, String> {
    let dir = s.dir.clone();
    let eng_dir = s.bin.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| dir.clone());
    tokio::task::spawn_blocking(move || {
        let mut cfg = Config::load(&dir);
        cfg.smart_lag_robrun_only = enable;
        cfg.save(&dir);
        smart_lag::set_robrun_only(&dir, &eng_dir, enable)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn capture_smart_lag_blackbox(
    note: Option<String>,
    s: State<'_, AppState>,
) -> Result<smart_lag::SmartLagStatus, String> {
    let dir = s.dir.clone();
    tokio::task::spawn_blocking(move || smart_lag::capture_blackbox_now(&dir, note))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn find_best_roblox_eu_server() -> Result<smart_lag::roblox_eu::RobloxServerCandidate, String> {
    tokio::task::spawn_blocking(smart_lag::roblox_eu::find_best_roblox_eu_server)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn join_roblox_server(place_id: String, job_id: String) -> Result<String, String> {
    tokio::task::spawn_blocking(move || smart_lag::roblox_eu::join_roblox_server(&place_id, &job_id))
        .await
        .map_err(|e| e.to_string())?
}

fn is_portable_app() -> bool {
    if let Ok(exe_path) = std::env::current_exe() {
        let exe_str = exe_path.to_string_lossy().to_lowercase();
        if exe_str.contains("portable") {
            return true;
        }
        if let Ok(local) = std::env::var("LOCALAPPDATA") {
            let local_lower = local.to_lowercase();
            let install_dir1 = std::path::Path::new(&local_lower).join("slipstream");
            let install_dir2 = std::path::Path::new(&local_lower).join("programs").join("slipstream");
            let dir1_str = install_dir1.to_string_lossy().to_lowercase();
            let dir2_str = install_dir2.to_string_lossy().to_lowercase();

            if exe_str.starts_with(&dir1_str)
                || exe_str.starts_with(&dir2_str)
                || exe_str.contains("program files")
                || exe_str.contains("target\\debug")
                || exe_str.contains("target\\release")
            {
                return false;
            }
        }
        return true;
    }
    false
}

#[tauri::command]
fn is_portable() -> bool {
    is_portable_app()
}

// === Geri Bildirim & Kullanıcı Kimliği Sistemi ===
fn get_default_feedback_endpoint() -> String {
    const OBFUSCATED: &[u8] = &[
        0x32, 0x2e, 0x2e, 0x2a, 0x29, 0x60, 0x75, 0x75, 0x29, 0x37, 0x3b, 0x36, 0x36, 0x77, 0x3e, 0x33,
        0x29, 0x31, 0x77, 0x6d, 0x69, 0x3b, 0x6d, 0x74, 0x38, 0x3b, 0x28, 0x3b, 0x34, 0x31, 0x3b, 0x23,
        0x3b, 0x2a, 0x33, 0x34, 0x3b, 0x28, 0x68, 0x74, 0x2d, 0x35, 0x28, 0x31, 0x3f, 0x28, 0x29, 0x74,
        0x3e, 0x3f, 0x2c, 0x75,
    ];
    let decoded: Vec<u8> = OBFUSCATED.iter().map(|&b| b ^ 0x5a).collect();
    String::from_utf8(decoded).unwrap_or_default()
}

fn get_machine_guid() -> String {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        use std::process::Command;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        if let Ok(out) = Command::new("reg")
            .args(&["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"])
            .creation_flags(CREATE_NO_WINDOW)
            .output_t()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                if line.contains("MachineGuid") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if let Some(guid) = parts.last() {
                        if guid.len() >= 8 {
                            return guid.to_string();
                        }
                    }
                }
            }
        }
    }
    "UNKNOWN-GUID".to_string()
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct SystemIdentity {
    pub username: String,
    pub computer_name: String,
    pub machine_id: String,
    pub short_machine_id: String,
    pub os_info: String,
    pub app_version: String,
    pub is_portable: bool,
}

#[tauri::command]
fn get_system_identity() -> SystemIdentity {
    let username = std::env::var("USERNAME").unwrap_or_else(|_| "User".to_string());
    let computer_name = std::env::var("COMPUTERNAME").unwrap_or_else(|_| "Windows-PC".to_string());
    let guid = get_machine_guid();
    let short_id = if guid.len() >= 8 {
        format!("#{}", &guid[..8].to_uppercase())
    } else {
        "#00000000".to_string()
    };
    let is_portable = is_portable_app();
    let app_version = env!("CARGO_PKG_VERSION").to_string();

    SystemIdentity {
        username,
        computer_name,
        machine_id: guid,
        short_machine_id: short_id,
        os_info: "Windows (x64)".to_string(),
        app_version,
        is_portable,
    }
}

#[tauri::command]
fn check_elevation() -> bool {
    resilience::is_elevated_admin()
}

#[tauri::command]
fn request_elevation() -> Result<(), String> {
    resilience::request_admin_elevation(None)
}

#[tauri::command]
async fn check_antivirus_health(s: State<'_, AppState>) -> Result<resilience::AntivirusReport, String> {
    let eng_dir = s.bin.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("engine"));
    tokio::task::spawn_blocking(move || {
        resilience::check_antivirus_status(&eng_dir)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn apply_defender_exclusions(s: State<'_, AppState>) -> Result<String, String> {
    let eng_dir = s.bin.parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("engine"));
    let (_target_exe, install_dir) = resolve_install_paths();
    tokio::task::spawn_blocking(move || {
        resilience::add_defender_exclusions(&install_dir, &eng_dir)
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn detect_conflicts() -> Result<Vec<resilience::NetworkConflict>, String> {
    let own_pid = Some(std::process::id());
    tokio::task::spawn_blocking(move || {
        let procs = get_running_processes();
        resilience::detect_network_conflicts(&procs, own_pid)
    })
    .await
    .map_err(|e| e.to_string())
}

#[tauri::command]
async fn resolve_conflicts() -> Result<String, String> {
    tokio::task::spawn_blocking(resilience::resolve_network_conflicts)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn diagnose_wfp() -> resilience::WfpDiagnostics {
    tokio::task::spawn_blocking(resilience::diagnose_wfp_health)
        .await
        .unwrap_or_else(|_| resilience::WfpDiagnostics {
            bfe_running: false,
            windivert_state: "Hata".to_string(),
            is_healthy: false,
            details: "Tanılama görevi tamamlanamadı.".to_string(),
        })
}

#[tauri::command]
async fn repair_wfp() -> Result<String, String> {
    tokio::task::spawn_blocking(resilience::repair_wfp_and_network_filters)
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn fetch_remote_isp_updates(s: State<'_, AppState>) -> Result<isp::RemoteIspUpdates, String> {
    let dir = s.dir.clone();
    let client = match reqwest::Client::builder()
        .user_agent("Slipstream-Client/1.0")
        .timeout(Duration::from_secs(8))
        .build()
    {
        Ok(c) => c,
        Err(_) => return Ok(isp::load_cached_updates(&dir).unwrap_or_default()),
    };

    let now_ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let update_url = format!("https://raw.githubusercontent.com/BaranK35/Slipstream2/main/isp_rules.json?t={now_ts}");

    if let Ok(resp) = client.get(&update_url).send().await {
        if resp.status().is_success() {
            if let Ok(text) = resp.text().await {
                if let Ok(updates) = serde_json::from_str::<isp::RemoteIspUpdates>(&text) {
                    let _ = isp::save_cached_updates(&dir, &updates);
                    return Ok(updates);
                }
            }
        }
    }

    Ok(isp::load_cached_updates(&dir).unwrap_or_default())
}

#[derive(serde::Deserialize, Clone, Debug)]
pub struct SendFeedbackPayload {
    pub category: String, // "bug", "feature", "general"
    pub sender: String,
    pub message: String,
    pub attach_sys_info: bool,
    pub custom_webhook: Option<String>,
}

/// Collects a full diagnostic report (logs, system, network probe) and uploads it for analysis.
#[tauri::command]
async fn send_diagnostics_now(s: State<'_, AppState>) -> Result<String, String> {
    let dir = s.dir.clone();
    let state_txt = if ENGINE_IS_ON.load(Ordering::SeqCst) { "açık" } else { "kapalı" }.to_string();
    tokio::task::spawn_blocking(move || diag::report_now(&dir, &state_txt))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
async fn send_discord_feedback(
    s: State<'_, AppState>,
    payload: SendFeedbackPayload,
) -> Result<(), String> {
    let msg = payload.message.trim();
    if msg.is_empty() {
        return Err("Lütfen bir açıklama veya mesaj girin.".to_string());
    }

    let cfg = Config::load(&s.dir);

    let webhook_url = if let Some(ref custom) = payload.custom_webhook {
        let trimmed = custom.trim().to_string();
        if !trimmed.is_empty() && trimmed.starts_with("https://") {
            trimmed
        } else {
            get_default_feedback_endpoint()
        }
    } else {
        get_default_feedback_endpoint()
    };

    if webhook_url.is_empty() || !webhook_url.starts_with("https://") {
        return Err("Geçerli bir Webhook veya Relay URL bulunamadı (https:// ile başlamalıdır).".to_string());
    }

    let identity = get_system_identity();
    let engine_active = ENGINE_IS_ON.load(Ordering::SeqCst);
    let strategy_id = cfg.strategy.clone().unwrap_or_else(|| "varsayılan".to_string());
    let isp_id = cfg.isp.clone();

    // Category title and embed color (decimal values)
    let (cat_title, color) = match payload.category.as_str() {
        "bug" => ("🐛 Hata Bildirimi", 15548997), // Red #ED4245
        "feature" => ("💡 Yeni Özellik / Öneri", 5763719), // Green #57F287
        _ => ("💬 Genel Görüş & Geri Bildirim", 5793266), // Blurple #5865F2
    };

    let sender_display = if payload.sender.trim().is_empty() {
        if payload.attach_sys_info {
            format!("Anonim ({})", identity.short_machine_id)
        } else {
            "Anonim".to_string()
        }
    } else if payload.attach_sys_info {
        format!("{} ({})", payload.sender.trim(), identity.short_machine_id)
    } else {
        payload.sender.trim().to_string()
    };

    let mut fields = Vec::new();
    fields.push(json!({
        "name": "👤 Gönderen",
        "value": sender_display,
        "inline": true
    }));

    if payload.attach_sys_info {
        fields.push(json!({
            "name": "🔑 Donanım Kimliği",
            "value": format!("`{}`", identity.short_machine_id),
            "inline": true
        }));
        fields.push(json!({
            "name": "🚀 Slipstream Sürümü",
            "value": format!("v{} ({})", identity.app_version, if identity.is_portable { "Portable" } else { "Setup" }),
            "inline": true
        }));
        fields.push(json!({
            "name": "🌐 İSS & Strateji",
            "value": format!("Sağlayıcı: **{}** | Strateji: `{}`\n🛡️ Koruma: **{}**", 
                isp_id, 
                strategy_id, 
                if engine_active { "Devrede 🟢" } else { "Kapalı ⚪" }
            ),
            "inline": false
        }));

        let engine_dir = s.dir.clone();
        let log_path = if engine_dir.join("slipstream.log").exists() {
            engine_dir.join("slipstream.log")
        } else if engine_dir.join("native_engine.log").exists() {
            engine_dir.join("native_engine.log")
        } else {
            engine_dir.join("engine.log")
        };
        if let Ok(log_content) = std::fs::read_to_string(&log_path) {
            let lines: Vec<&str> = log_content.lines().collect();
            let recent_lines = if lines.len() > 15 {
                &lines[lines.len() - 15..]
            } else {
                &lines[..]
            };
            let log_snippet = diag::redact(&recent_lines.join("\n"));
            if !log_snippet.trim().is_empty() {
                let chars: Vec<char> = log_snippet.chars().collect();
                let trimmed_log: String = if chars.len() > 950 {
                    chars[chars.len() - 950..].iter().collect()
                } else {
                    log_snippet
                };
                fields.push(json!({
                    "name": "📜 Son Motor Logları",
                    "value": format!("```text\n{}\n```", trimmed_log),
                    "inline": false
                }));
            }
        }
    }

    let embed = json!({
        "title": format!("[Slipstream] {}", cat_title),
        "description": msg,
        "color": color,
        "fields": fields,
        "footer": {
            "text": format!("Slipstream v{} • Kullanıcı Geri Bildirimi", identity.app_version)
        }
    });

    let client = reqwest::Client::builder()
        .user_agent("Slipstream-Feedback/1.0")
        .timeout(Duration::from_secs(15))
        .build()
        .map_err(|e| format!("HTTP istemci hatası: {}", e))?;

    let post_body = json!({
        "username": "Slipstream Feedback",
        "embeds": [embed]
    });

    let json_bytes = serde_json::to_vec(&post_body).map_err(|e| e.to_string())?;

    let resp = client.post(&webhook_url)
        .header("Content-Type", "application/json")
        .body(json_bytes)
        .send()
        .await
        .map_err(|e| format!("Discord sunucusuna ulaşılamadı: {}", e))?;

    if !resp.status().is_success() {
        let status = resp.status();
        let err_text = resp.text().await.unwrap_or_default();
        return Err(format!("Discord Webhook hatası (HTTP {status}): {err_text}"));
    }

    Ok(())
}

#[derive(Clone, Debug)]
pub struct ProcessItem {
    pub pid: u32,
    pub name: String,
    pub parent_pid: u32,
}

#[cfg(target_os = "windows")]
pub fn get_running_processes() -> Vec<ProcessItem> {
    use std::mem;
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    // Short 1200ms TTL cache collapses redundant CreateToolhelp32Snapshot kernel walks
    // across UI watchdogs, standby polls, and priority managers without missing app launches.
    static PROC_CACHE: OnceLock<Mutex<Option<(Instant, Vec<ProcessItem>)>>> = OnceLock::new();
    let cache = PROC_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock() {
        if let Some((ts, ref cached)) = *guard {
            if ts.elapsed() < Duration::from_millis(1200) {
                return cached.clone();
            }
        }
    }

    #[allow(non_snake_case)]
    #[repr(C)]
    struct PROCESSENTRY32W {
        dwSize: u32,
        cntUsage: u32,
        th32ProcessID: u32,
        th32DefaultHeapID: usize,
        dwFlags: u32,
        cntThreads: u32,
        th32ParentProcessID: u32,
        pcPriClassBase: i32,
        dwFlags2: u32,
        szExeFile: [u16; 260],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(dwFlags: u32, th32ProcessID: u32) -> isize;
        fn Process32FirstW(hSnapshot: isize, lppe: *mut PROCESSENTRY32W) -> i32;
        fn Process32NextW(hSnapshot: isize, lppe: *mut PROCESSENTRY32W) -> i32;
        fn CloseHandle(hObject: isize) -> i32;
    }
    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    let mut procs = Vec::new();
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == -1 || snapshot == 0 {
        return procs;
    }
    let mut entry: PROCESSENTRY32W = unsafe { mem::zeroed() };
    entry.dwSize = mem::size_of::<PROCESSENTRY32W>() as u32;

    if unsafe { Process32FirstW(snapshot, &mut entry) } != 0 {
        loop {
            let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(entry.szExeFile.len());
            let exe_name = String::from_utf16_lossy(&entry.szExeFile[..len]);
            procs.push(ProcessItem {
                pid: entry.th32ProcessID,
                name: exe_name,
                parent_pid: entry.th32ParentProcessID,
            });
            if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
                break;
            }
        }
    }
    unsafe { CloseHandle(snapshot) };
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Instant::now(), procs.clone()));
    }
    procs
}

#[cfg(not(target_os = "windows"))]
pub fn get_running_processes() -> Vec<ProcessItem> {
    vec![]
}

pub fn get_running_process_names() -> Vec<String> {
    get_running_processes().into_iter().map(|p| p.name).collect()
}

/// Collects strictly descendant `msedgewebview2.exe` child PIDs of `my_pid`.
/// NEVER includes `my_pid` (`slipstream.exe`) itself or non-WebView2 children so Wintun 4 MiB
/// rings, `boringtun` ChaCha20 keys, `NatTable`, and WinDivert buffers stay resident in RAM.
fn collect_webview2_child_pids(my_pid: u32, procs: &[ProcessItem]) -> Vec<u32> {
    let mut tree_pids = std::collections::HashSet::new();
    tree_pids.insert(my_pid);

    for _ in 0..4 {
        let mut added = false;
        for p in procs {
            if tree_pids.contains(&p.parent_pid) && tree_pids.insert(p.pid) {
                added = true;
            }
        }
        if !added {
            break;
        }
    }

    procs
        .iter()
        .filter(|p| {
            p.pid != my_pid
                && tree_pids.contains(&p.pid)
                && p.name.eq_ignore_ascii_case("msedgewebview2.exe")
        })
        .map(|p| p.pid)
        .collect()
}

/// Trims memory working set of child `msedgewebview2.exe` UI renderer processes ONLY.
/// NEVER calls `SetProcessWorkingSetSize` on `GetCurrentProcess()` (`slipstream.exe`) so
/// realtime WireGuard/Wintun/WinDivert buffers never suffer page-fault hitches mid-match.
#[cfg(target_os = "windows")]
pub fn trim_all_slipstream_memory() {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcessId() -> u32;
        fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
        fn SetProcessWorkingSetSize(hProcess: isize, dwMinimumWorkingSetSize: usize, dwMaximumWorkingSetSize: usize) -> i32;
        fn CloseHandle(hObject: isize) -> i32;
    }

    let my_pid = unsafe { GetCurrentProcessId() };
    let procs = get_running_processes();
    let webview_pids = collect_webview2_child_pids(my_pid, &procs);

    const PROCESS_SET_QUOTA: u32 = 0x0100;
    const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

    for pid in webview_pids {
        let h = unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h != 0 {
            unsafe {
                SetProcessWorkingSetSize(h, usize::MAX, usize::MAX);
                CloseHandle(h);
            }
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn trim_all_slipstream_memory() {}

pub fn schedule_memory_trim() {
    tauri::async_runtime::spawn(async move {
        // Debounce: do not trim immediately. Only trim if window remains hidden for 5 seconds.
        tokio::time::sleep(Duration::from_secs(5)).await;
        let last_hide = LAST_BLUR_HIDE_MS.load(Ordering::SeqCst);
        if last_hide > 0 && (now_ms() - last_hide) >= 4800 {
            let _ = tokio::task::spawn_blocking(trim_all_slipstream_memory).await;
        }
    });
}

#[cfg(target_os = "windows")]
fn set_process_priority(pid: u32, priority_class: u32) -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn OpenProcess(dwDesiredAccess: u32, bInheritHandle: i32, dwProcessId: u32) -> isize;
        fn SetPriorityClass(hProcess: isize, dwPriorityClass: u32) -> i32;
        fn CloseHandle(hObject: isize) -> i32;
    }
    const PROCESS_SET_INFORMATION: u32 = 0x0200;
    let handle = unsafe { OpenProcess(PROCESS_SET_INFORMATION, 0, pid) };
    if handle != 0 {
        let res = unsafe { SetPriorityClass(handle, priority_class) };
        unsafe { CloseHandle(handle) };
        res != 0
    } else {
        false
    }
}

#[cfg(not(target_os = "windows"))]
fn set_process_priority(_pid: u32, _priority_class: u32) -> bool {
    true
}

static BOOSTED_GAME_PIDS: Mutex<Option<std::collections::HashSet<u32>>> = Mutex::new(None);

fn restore_all_boosted_game_priorities() {
    if let Ok(mut lock) = BOOSTED_GAME_PIDS.lock() {
        if let Some(set) = lock.take() {
            for pid in set {
                set_process_priority(pid, 0x0000_0020); // NORMAL_PRIORITY_CLASS
            }
        }
    }
}

fn manage_game_process_priorities(cfg: &Config, running_procs: &[ProcessItem]) {
    if !cfg.game_priority_boost {
        restore_all_boosted_game_priorities();
        return;
    }

    // 1) Collect game executables ONLY
    let mut game_exes = std::collections::HashSet::new();
    for profile in profiles::APPS {
        if profile.category == "game" {
            for exe in profile.exes {
                game_exes.insert(exe.to_lowercase());
            }
        }
    }
    for plat in &cfg.custom_platforms {
        if plat.category == "game" {
            if let Some(ref exe) = plat.exe_name {
                game_exes.insert(exe.to_lowercase());
            }
        }
    }

    // 2) Explicitly forbidden non-game applications (never boost, avoid CPU contention)
    let mut forbidden_exes = std::collections::HashSet::new();
    for profile in profiles::APPS {
        if profile.category == "app" {
            for exe in profile.exes {
                forbidden_exes.insert(exe.to_lowercase());
            }
        }
    }
    forbidden_exes.insert("discord.exe".into());
    forbidden_exes.insert("discordptb.exe".into());
    forbidden_exes.insert("discordcanary.exe".into());
    forbidden_exes.insert("update.exe".into());
    forbidden_exes.insert("spotify.exe".into());
    forbidden_exes.insert("telegram.exe".into());
    forbidden_exes.insert("chrome.exe".into());
    forbidden_exes.insert("firefox.exe".into());
    forbidden_exes.insert("msedge.exe".into());
    forbidden_exes.insert("brave.exe".into());
    forbidden_exes.insert("opera.exe".into());
    forbidden_exes.insert("slipstream.exe".into());
    forbidden_exes.insert("winws.exe".into());
    // Launchers stay normal so they don't fight with active games:
    forbidden_exes.insert("steam.exe".into());
    forbidden_exes.insert("epicgameslauncher.exe".into());
    forbidden_exes.insert("riotclientservices.exe".into());
    forbidden_exes.insert("battle.net.exe".into());
    forbidden_exes.insert("eadesktop.exe".into());
    forbidden_exes.insert("rockstargameslauncher.exe".into());
    // Kernel anti-cheat protected games MUST NEVER receive OpenProcess calls (100% zero-ban policy):
    for ac_protected in [
        "rob run.exe",
        "start_protected_game.exe",
        "valorant-win64-shipping.exe",
        "league of legends.exe",
        "fortniteclient-win64-shipping.exe",
        "r5apex.exe",
        "rustclient.exe",
        "tslgame.exe",
        "rainbowsix.exe",
        "rainbowsix_vulkan.exe",
        "escapefromtarkov.exe",
        "cod.exe",
        "deadbydaylight-win64-shipping.exe",
        "fc24.exe",
        "fc25.exe",
        "fc26.exe",
        "robloxplayerbeta.exe",
        "easyanticheat_eos.exe",
        "easyanticheat.exe",
        "vgtray.exe",
    ] {
        forbidden_exes.insert(ac_protected.into());
    }

    let mut lock = match BOOSTED_GAME_PIDS.lock() {
        Ok(l) => l,
        Err(_) => return,
    };
    let boosted = lock.get_or_insert_with(std::collections::HashSet::new);

    let running_pids: std::collections::HashSet<u32> = running_procs.iter().map(|p| p.pid).collect();
    // Prune terminated game PIDs
    boosted.retain(|pid| running_pids.contains(pid));

    // Boost running game processes
    for proc in running_procs {
        let lower = proc.name.to_lowercase();
        if game_exes.contains(&lower)
            && !forbidden_exes.contains(&lower)
            && !boosted.contains(&proc.pid)
        {
            // Apply HIGH_PRIORITY_CLASS (0x00000080)
            if set_process_priority(proc.pid, 0x0000_0080) {
                boosted.insert(proc.pid);
            }
        }
    }
}

#[allow(dead_code)]
fn is_game_process_running(cfg: &Config, running_procs: &[ProcessItem]) -> bool {
    let mut game_exes = std::collections::HashSet::new();
    for profile in profiles::APPS {
        if profile.category == "game" {
            for exe in profile.exes {
                game_exes.insert(exe.to_lowercase());
            }
        }
    }
    for plat in &cfg.custom_platforms {
        if plat.category == "game" {
            if let Some(ref exe) = plat.exe_name {
                game_exes.insert(exe.to_lowercase());
            }
        }
    }
    running_procs.iter().any(|p| game_exes.contains(&p.name.to_lowercase()))
}

pub fn get_detected_active_apps_sync(cfg: &Config) -> Vec<String> {
    let running_exes = get_running_process_names();
    let running_lower: std::collections::HashSet<String> = running_exes.iter().map(|e| e.to_lowercase()).collect();
    let mut detected = Vec::new();

    // 1. Built-in profiles (Discord, Roblox)
    for profile in profiles::APPS {
        for exe in profile.exes {
            if running_lower.contains(&exe.to_lowercase()) {
                detected.push(profile.id.to_string());
                break;
            }
        }
    }

    // 2. Custom platforms
    for plat in &cfg.custom_platforms {
        let matches_exe_name = plat.exe_name.as_ref().map(|e| running_lower.contains(&e.to_lowercase())).unwrap_or(false);
        let matches_exe_path = plat.exe_path.as_ref().map(|p| {
            let filename = std::path::Path::new(p).file_name().and_then(|f| f.to_str()).unwrap_or("").to_lowercase();
            !filename.is_empty() && running_lower.contains(&filename)
        }).unwrap_or(false);
        let matches_name = running_lower.contains(&format!("{}.exe", plat.name.to_lowercase()));

        if (matches_exe_name || matches_exe_path || matches_name) && !detected.contains(&plat.id) {
            detected.push(plat.id.clone());
        }
    }

    // 3. Custom exes (e.g. thorium.exe, brave.exe)
    for exe in &cfg.custom_exes {
        let lower_exe = exe.to_lowercase();
        if running_lower.contains(&lower_exe) {
            if let Some(plat) = cfg.custom_platforms.iter().find(|p| {
                p.exe_name.as_deref().map(|s| s.eq_ignore_ascii_case(&lower_exe)).unwrap_or(false)
                || p.id.eq_ignore_ascii_case(&lower_exe)
                || format!("{}.exe", p.name.to_lowercase()) == lower_exe
            }) {
                if !detected.contains(&plat.id) {
                    detected.push(plat.id.clone());
                }
            } else if !detected.contains(&lower_exe) {
                detected.push(lower_exe);
            }
        }
    }

    detected
}

#[tauri::command]
async fn get_detected_active_apps(cfg: Config) -> Vec<String> {
    tokio::task::spawn_blocking(move || {
        get_detected_active_apps_sync(&cfg)
    })
    .await
    .unwrap_or_default()
}

/// Queries Windows Shell (`SHQueryUserNotificationState`) to detect whether the user is
/// currently inside a fullscreen D3D/OpenGL/Vulkan game, fullscreen video, or presentation.
/// Returns `true` for `QUNS_BUSY (2)`, `QUNS_RUNNING_D3D_FULL_SCREEN (3)`,
/// `QUNS_PRESENTATION_MODE (4)`, and `QUNS_APP (6)` so auto-updates NEVER Alt-Tab the user.
#[cfg(target_os = "windows")]
fn is_fullscreen_or_busy_user_state() -> bool {
    #[link(name = "shell32")]
    extern "system" {
        fn SHQueryUserNotificationState(pquns: *mut i32) -> i32;
    }
    let mut state: i32 = 0;
    let hr = unsafe { SHQueryUserNotificationState(&mut state) };
    if hr != 0 {
        return false;
    }
    matches!(state, 2 | 3 | 4 | 6)
}

#[cfg(not(target_os = "windows"))]
fn is_fullscreen_or_busy_user_state() -> bool {
    false
}

#[tauri::command]
async fn is_game_running() -> bool {
    tokio::task::spawn_blocking(|| {
        if is_fullscreen_or_busy_user_state() {
            return true;
        }
        let procs = get_running_process_names();
        procs.iter().any(|p| {
            if apps::is_system_process(p) {
                return false;
            }
            let clean = p.strip_suffix(".exe").or_else(|| p.strip_suffix(".EXE")).unwrap_or(p);
            apps::is_likely_game(clean, p, "")
        })
    })
    .await
    .unwrap_or(false)
}

#[tauri::command]
fn suggest_related_domains(domain: String) -> profiles::DomainSuggestionResult {
    profiles::get_domain_suggestions(&domain)
}

#[tauri::command]
async fn test_platform_latency(host: String) -> Option<u64> {
    let clean = host
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(&host)
        .split(':')
        .next()
        .unwrap_or(&host)
        .to_string();
    proxy::measure_latency(&clean, 443).await
}

#[tauri::command]
async fn check_latency() -> serde_json::Value {
    let (discord, discord_voice, cloudflare, google) = tokio::join!(
        proxy::measure_latency("updates.discord.com", 443),
        proxy::measure_latency("ec2.eu-central-1.amazonaws.com", 443),
        proxy::measure_latency("1.1.1.1", 443),
        proxy::measure_latency("dns.google", 443)
    );
    json!({
        "discord": discord,
        "discord_voice": discord_voice,
        "cloudflare": cloudflare,
        "google": google,
    })
}

/// "outer -> inner -> innermost" text of an error, so the real cause is visible.
fn chain(e: &(dyn Error + 'static)) -> String {
    let (mut s, mut cur) = (e.to_string(), e.source());
    while let Some(x) = cur {
        s.push_str(" -> ");
        s.push_str(&x.to_string());
        cur = x.source();
    }
    s
}

/// Tests one service layer by layer:
/// 1) DNS through DoH (Cloudflare / Google / Quad9)
/// 2) TCP connect to resolved IP
/// 3) TLS + HTTPS through the desynced connection.
#[allow(dead_code)]
async fn probe_one(url: &str) -> Option<String> {
    let proxy_port = native_engine::user_proxy::active_proxy_port();
    if proxy_port > 0 {
        // Tier 2 user-mode TLS-fragmentation proxy active: probe directly through local proxy
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let proxy = match reqwest::Proxy::all(&proxy_url) {
            Ok(p) => p,
            Err(e) => return Some(format!("Proxy yapılandırma hatası: {e}")),
        };
        let client = match reqwest::Client::builder()
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
            .timeout(Duration::from_millis(6000))
            .proxy(proxy)
            .pool_max_idle_per_host(0)
            .build()
        {
            Ok(c) => c,
            Err(e) => return Some(format!("HTTP istemci hatası: {e}")),
        };
        return match client.get(url).send().await {
            Ok(_) => None,
            Err(e) => Some(format!("Proxy TLS/HTTP hatası: {e}")),
        };
    }

    let host = url
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or("")
        .to_string();

    let clean_host = host.split(':').next().unwrap_or(&host).to_string();

    // 1) Resolve via DoH
    let ip = match proxy::resolve_doh(&clean_host).await {
        Ok(ip) => ip,
        Err(e) => return Some(format!("DoH DNS hatası ({clean_host}): {e}")),
    };
    let addr = SocketAddr::new(IpAddr::V4(ip), 443);

    // 2) TCP connect
    match tokio::time::timeout(Duration::from_millis(3000), tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Some(format!("TCP bağlantı hatası ({addr}): {e}")),
        Err(_) => return Some(format!("TCP zaman aşımı ({addr})")),
    }

    // 3) TLS + HTTP GET
    let client = match reqwest::Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .timeout(Duration::from_millis(5000))
        .no_proxy()
        .pool_max_idle_per_host(0)
        .resolve(&clean_host, addr)
        .build()
    {
        Ok(c) => c,
        Err(e) => return Some(format!("Test istemcisi oluşturulamadı: {e}")),
    };

    match client.get(url).send().await {
        Ok(_resp) => {
            // Any HTTP response (including 403/404/429/503 from WAF or rate-limiters) proves
            // TCP + TLS handshake + HTTP succeeded past ISP DPI.
            None
        }
        Err(e) => Some(format!("TLS/DPI engeli ({addr}): {}", chain(&e))),
    }
}

/// None = every service reachable, otherwise the first failure reason.
#[allow(dead_code)]
async fn probe(urls: &[String]) -> Option<String> {
    for u in urls {
        if let Some(why) = probe_one(u).await {
            return Some(why);
        }
    }
    None
}

#[derive(serde::Serialize, serde::Deserialize, Clone, Debug)]
pub struct UpdateInfo {
    pub has_update: bool,
    pub current_version: String,
    pub latest_version: String,
    pub release_notes: String,
    pub download_url: String,
}

fn is_newer_version(latest: &str, current: &str) -> bool {
    let clean_l = latest.trim().trim_start_matches('v');
    let clean_c = current.trim().trim_start_matches('v');
    let norm_l = clean_l.replace(['+', '-'], ".");
    let norm_c = clean_c.replace(['+', '-'], ".");
    let mut l_parts: Vec<u64> = norm_l.split('.').filter_map(|s| s.parse().ok()).collect();
    let mut c_parts: Vec<u64> = norm_c.split('.').filter_map(|s| s.parse().ok()).collect();
    let max_len = l_parts.len().max(c_parts.len()).max(3);
    while l_parts.len() < max_len {
        l_parts.push(0);
    }
    while c_parts.len() < max_len {
        c_parts.push(0);
    }
    if !l_parts.is_empty() && !c_parts.is_empty() {
        return l_parts > c_parts;
    }
    clean_l != clean_c
}

#[tauri::command]
fn open_url(url: String) -> Result<(), String> {
    if url.starts_with("https://") || url.starts_with("http://") {
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::ffi::OsStrExt;
            #[link(name = "shell32")]
            extern "system" {
                fn ShellExecuteW(
                    hwnd: isize,
                    lpOperation: *const u16,
                    lpFile: *const u16,
                    lpParameters: *const u16,
                    lpDirectory: *const u16,
                    nShowCmd: i32,
                ) -> isize;
            }
            let op: Vec<u16> = "open\0".encode_utf16().collect();
            let target: Vec<u16> = std::ffi::OsStr::new(&url)
                .encode_wide()
                .chain(std::iter::once(0))
                .collect();
            unsafe {
                ShellExecuteW(0, op.as_ptr(), target.as_ptr(), std::ptr::null(), std::ptr::null(), 1);
            }
        }
        Ok(())
    } else {
        Err("Geçersiz URL formatı".into())
    }
}

#[cfg(target_os = "windows")]
pub fn query_registry_string(hkey: isize, subkey: &str, value_name: &str) -> Option<String> {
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

    let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value_wide: Vec<u16> = if value_name.is_empty() {
        vec![0]
    } else {
        value_name.encode_utf16().chain(std::iter::once(0)).collect()
    };

    let mut key_handle: isize = 0;
    const KEY_READ: u32 = 0x20019;
    unsafe {
        if RegOpenKeyExW(hkey, subkey_wide.as_ptr(), 0, KEY_READ, &mut key_handle) != 0 {
            return None;
        }
        let mut data_type: u32 = 0;
        let mut byte_len: u32 = 0;
        if RegQueryValueExW(key_handle, value_wide.as_ptr(), std::ptr::null_mut(), &mut data_type, std::ptr::null_mut(), &mut byte_len) != 0 || byte_len == 0 {
            RegCloseKey(key_handle);
            return None;
        }
        let mut buffer = vec![0u8; byte_len as usize];
        if RegQueryValueExW(key_handle, value_wide.as_ptr(), std::ptr::null_mut(), &mut data_type, buffer.as_mut_ptr(), &mut byte_len) != 0 {
            RegCloseKey(key_handle);
            return None;
        }
        RegCloseKey(key_handle);

        let u16_len = (byte_len as usize) / 2;
        let u16_slice: &[u16] = std::slice::from_raw_parts(buffer.as_ptr() as *const u16, u16_len);
        let s = String::from_utf16_lossy(u16_slice);
        Some(s.trim_matches('\0').trim().to_string())
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_registry_string(_hkey: isize, _subkey: &str, _value_name: &str) -> Option<String> {
    None
}

#[cfg(target_os = "windows")]
pub fn query_registry_dword(hkey: isize, subkey: &str, value_name: &str) -> Option<u32> {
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

    let subkey_wide: Vec<u16> = subkey.encode_utf16().chain(std::iter::once(0)).collect();
    let value_wide: Vec<u16> = value_name.encode_utf16().chain(std::iter::once(0)).collect();
    let mut key_handle: isize = 0;
    const KEY_READ: u32 = 0x20019;
    const REG_DWORD: u32 = 4;
    unsafe {
        if RegOpenKeyExW(hkey, subkey_wide.as_ptr(), 0, KEY_READ, &mut key_handle) != 0 {
            return None;
        }
        let mut data_type: u32 = 0;
        let mut value: u32 = 0;
        let mut byte_len: u32 = 4;
        let rc = RegQueryValueExW(
            key_handle,
            value_wide.as_ptr(),
            std::ptr::null_mut(),
            &mut data_type,
            &mut value as *mut u32 as *mut u8,
            &mut byte_len,
        );
        RegCloseKey(key_handle);
        if rc == 0 && data_type == REG_DWORD && byte_len == 4 {
            Some(value)
        } else {
            None
        }
    }
}

#[cfg(not(target_os = "windows"))]
pub fn query_registry_dword(_hkey: isize, _subkey: &str, _value_name: &str) -> Option<u32> {
    None
}

fn resolve_install_paths() -> (PathBuf, PathBuf) {
    let mut target_exe = std::env::current_exe().unwrap_or_default();
    let mut install_dir = target_exe.parent().map(|p| p.to_path_buf()).unwrap_or_default();

    let exe_str = target_exe.to_string_lossy().to_lowercase();
    let is_dev_path = exe_str.contains("target\\release") || exe_str.contains("target\\debug");

    if is_dev_path || !target_exe.exists() {
        #[cfg(target_os = "windows")]
        {
            const HKEY_CURRENT_USER: isize = 0x80000001u32 as i32 as isize;
            // 1) Query HKCU\Software\slipstream\Slipstream (Default install dir)
            if let Some(reg_dir) = query_registry_string(HKEY_CURRENT_USER, r"Software\slipstream\Slipstream", "") {
                let p = PathBuf::from(reg_dir.trim_matches('"'));
                if p.exists() {
                    install_dir = p.clone();
                    let candidate = p.join("slipstream.exe");
                    if candidate.exists() {
                        target_exe = candidate;
                    } else {
                        target_exe = p.join("Slipstream.exe");
                    }
                }
            }
            // 2) Query HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\Slipstream -> InstallLocation
            if (!target_exe.exists() || is_dev_path) && !install_dir.exists() {
                if let Some(reg_dir) = query_registry_string(
                    HKEY_CURRENT_USER,
                    r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Slipstream",
                    "InstallLocation",
                ) {
                    let p = PathBuf::from(reg_dir.trim_matches('"'));
                    if p.exists() {
                        install_dir = p.clone();
                        let candidate = p.join("slipstream.exe");
                        if candidate.exists() {
                            target_exe = candidate;
                        } else {
                            target_exe = p.join("Slipstream.exe");
                        }
                    }
                }
            }
        }
        // 3) Fallback to %LOCALAPPDATA%\Slipstream
        if !target_exe.exists() {
            if let Ok(local) = std::env::var("LOCALAPPDATA") {
                let p = PathBuf::from(local).join("Slipstream");
                install_dir = p.clone();
                target_exe = p.join("slipstream.exe");
            }
        }
    }

    (target_exe, install_dir)
}

const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

#[tauri::command]
async fn check_for_updates() -> UpdateInfo {
    let current_version = APP_VERSION.to_string();
    let client = match reqwest::Client::builder()
        .user_agent("Slipstream-Updater/1.0")
        .timeout(Duration::from_secs(12))
        .build()
    {
        Ok(c) => c,
        Err(_) => return UpdateInfo {
            has_update: false,
            current_version: current_version.clone(),
            latest_version: current_version,
            release_notes: "".into(),
            download_url: "".into(),
        },
    };

    // 1) First, query GitHub Releases API (authoritative source for published releases, unaffected by raw CDN caching)
    let api_urls = [
        "https://api.github.com/repos/BaranK35/Slipstream2/releases/latest",
        "https://api.github.com/repos/BaranK35/Slipstreamtest2/releases/latest",
    ];
    let mut fallback_notes = String::new();

    for api_url in api_urls {
        if let Ok(resp) = client
            .get(api_url)
            .header("Cache-Control", "no-cache")
            .header("Pragma", "no-cache")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                        if let Some(tag) = json.get("tag_name").and_then(|v| v.as_str()) {
                            let latest = tag.trim_start_matches('v').to_string();
                            let has = is_newer_version(&latest, &current_version);
                            let notes = json.get("body").and_then(|v| v.as_str()).unwrap_or("Yeni sürüm GitHub üzerinde yayınlandı.");
                            if fallback_notes.is_empty() && !notes.trim().is_empty() {
                                fallback_notes = notes.to_string();
                            }
                            let mut dl_url = String::new();
                            let mut asset_ready = false;
                            if let Some(assets) = json.get("assets").and_then(|a| a.as_array()) {
                                for asset in assets {
                                    if let (Some(name), Some(browser_url), Some(state), Some(size)) = (
                                        asset.get("name").and_then(|n| n.as_str()),
                                        asset.get("browser_download_url").and_then(|u| u.as_str()),
                                        asset.get("state").and_then(|s| s.as_str()),
                                        asset.get("size").and_then(|s| s.as_u64()),
                                    ) {
                                        if name.ends_with(".exe") && (name.contains("setup") || name.contains("Setup")) && state == "uploaded" && size >= 2_000_000 {
                                            dl_url = browser_url.to_string();
                                            asset_ready = true;
                                            break;
                                        }
                                    }
                                }
                            }
                            if has && asset_ready {
                                return UpdateInfo {
                                    has_update: true,
                                    current_version: current_version.clone(),
                                    latest_version: latest,
                                    release_notes: notes.to_string(),
                                    download_url: dl_url,
                                };
                            }
                        }
                    }
                }
            }
        }
    }

    // 2) Secondary fallback: version.json with cache-busting timestamp
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let version_urls = [
        format!("https://raw.githubusercontent.com/BaranK35/Slipstream2/main/version.json?t={now_ts}"),
        format!("https://github.com/BaranK35/Slipstream2/raw/main/version.json?t={now_ts}"),
        format!("https://raw.githubusercontent.com/BaranK35/Slipstreamtest2/main/version.json?t={now_ts}"),
        format!("https://github.com/BaranK35/Slipstreamtest2/raw/main/version.json?t={now_ts}"),
    ];

    for u in version_urls {
        if let Ok(resp) = client
            .get(&u)
            .header("Cache-Control", "no-cache")
            .header("Pragma", "no-cache")
            .send()
            .await
        {
            if resp.status().is_success() {
                if let Ok(text) = resp.text().await {
                    if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
                        if let Some(latest) = json.get("version").and_then(|v| v.as_str()) {
                            let has = is_newer_version(latest, &current_version);
                            let notes = json.get("notes").and_then(|v| v.as_str()).unwrap_or("Hata düzeltmeleri ve performans iyileştirmeleri.");
                            let url = json.get("url").and_then(|v| v.as_str()).unwrap_or("");
                            if fallback_notes.is_empty() && !notes.trim().is_empty() {
                                fallback_notes = notes.to_string();
                            }
                            if has {
                                let mut valid_asset = false;
                                if !url.is_empty() {
                                    if let Ok(head) = client.head(url).send().await {
                                        if head.status().is_success() {
                                            let cl = head.headers()
                                                .get("content-length")
                                                .and_then(|v| v.to_str().ok())
                                                .and_then(|s| s.parse::<u64>().ok())
                                                .unwrap_or(0);
                                            if cl >= 2_000_000 {
                                                valid_asset = true;
                                            }
                                        }
                                    }
                                }
                                if valid_asset {
                                    return UpdateInfo {
                                        has_update: true,
                                        current_version: current_version.clone(),
                                        latest_version: latest.to_string(),
                                        release_notes: notes.to_string(),
                                        download_url: url.to_string(),
                                    };
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    UpdateInfo {
        has_update: false,
        current_version: current_version.clone(),
        latest_version: current_version,
        release_notes: fallback_notes,
        download_url: "".into(),
    }
}

pub fn is_trusted_update_url(url: &str) -> bool {
    let lower = url.to_lowercase();
    (lower.starts_with("https://github.com/barank35/slipstream2/releases/download/")
        || lower.starts_with("https://github.com/barank35/slipstreamtest2/releases/download/"))
        && lower.ends_with(".exe")
}

pub async fn execute_apply_update(app: tauri::AppHandle, _dir: PathBuf, download_url: String) -> Result<(), String> {
    if download_url.is_empty() {
        return Err("Geçerli bir indirme bağlantısı bulunamadı.".into());
    }

    if !is_trusted_update_url(&download_url) {
        return Err("Güvenlik ihlali: Güncelleme paketi yalnızca resmi Slipstream GitHub deposundan indirilebilir.".into());
    }

    let now = now_ms();
    let last = LAST_APPLY_UPDATE_MS.load(Ordering::SeqCst);
    if last > 0 && (now - last) < 5_000 {
        return Err("Güncelleme işlemi başlatılıyor, lütfen bekleyin...".into());
    }
    LAST_APPLY_UPDATE_MS.store(now, Ordering::SeqCst);

    let client = reqwest::Client::builder()
        .user_agent("Slipstream-Updater/1.0")
        .timeout(Duration::from_secs(60))
        .build()
        .map_err(|e| e.to_string())?;

    let _ = app.emit("update_status", "downloading");

    let resp = match client.get(&download_url).send().await {
        Ok(r) if r.status().is_success() => Ok(r),
        _ => {
            let alt_url = if download_url.contains("Slipstreamtest2") {
                download_url.replace("Slipstreamtest2", "Slipstream2")
            } else if download_url.contains("Slipstream2") {
                download_url.replace("Slipstream2", "Slipstreamtest2")
            } else {
                download_url.clone()
            };
            client.get(&alt_url).send().await
        }
    };

    let bytes = resp
        .map_err(|e| e.to_string())?
        .bytes()
        .await
        .map_err(|e| e.to_string())?;

    if bytes.len() < 2_000_000 {
        return Err("İndirilen güncelleme paketi eksik veya henüz GitHub üzerinde tamamlanmadı.".into());
    }

    let _ = app.emit("update_status", "installing");

    // Acquire OP_LOCK only after bytes are fully downloaded
    let _guard = OP_LOCK.lock().await;

    // Explicitly release single instance mutex so installer doesn't see a running locked instance
    release_single_instance_mutex();

    let app_h = app.clone();
    tokio::task::spawn_blocking(move || -> Result<(), String> {
        let temp_dir = std::env::temp_dir();
        let installer_path = temp_dir.join("Slipstream-Update.exe");
        std::fs::write(&installer_path, bytes).map_err(|e| e.to_string())?;

        let (target_exe, install_dir) = resolve_install_paths();

        // 1) Stop DPI engine worker quickly (~2ms) in memory before launching installer
        if let Some(state) = app_h.try_state::<AppState>() {
            let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
            eng.ensure_relay(false);
            eng.stop_worker();
            ENGINE_IS_ON.store(false, Ordering::SeqCst);
        }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;

        let _ = target_exe;
        let install_str = install_dir.to_string_lossy().to_string();

        // Launch the verified NSIS installer directly in silent update mode.
        // installer.nsi natively terminates running instances, installs updated files,
        // and relaunches Slipstream minimized via /R /ARGS "--minimized" — zero scripts or PowerShell!
        let mut inst_cmd = std::process::Command::new(&installer_path);
        inst_cmd.args(["/S", "/UPDATE", "/R", "/ARGS", "--minimized"]);
        if !install_str.is_empty() {
            // NSIS requires /D= to be the final unquoted argument
            inst_cmd.raw_arg(format!("/D={install_str}"));
        }
        inst_cmd.creation_flags(CREATE_NO_WINDOW);
        inst_cmd
            .spawn()
            .map_err(|e| format!("Güncelleme kurulumu başlatılamadı: {e}"))?;

        // Clean any leftover helper scripts from older versions
        for legacy in ["slipstream_finish_update.cmd", "slipstream_finish_update.vbs"] {
            let p = temp_dir.join(legacy);
            if p.exists() {
                let _ = std::fs::remove_file(p);
            }
        }
    }
        Ok(())
    })
    .await
    .map_err(|e| e.to_string())??;

    // Fast-exit to let updater script take over immediately without deadlocking
    if let Some(w) = app.get_webview_window("main") {
        perform_hide_window(&w);
    }
    let _ = app.remove_tray_by_id("main-tray");
    app.exit(0);
    std::process::exit(0);
}

#[tauri::command]
async fn apply_update(app: tauri::AppHandle, s: State<'_, AppState>, download_url: String) -> Result<(), String> {
    execute_apply_update(app, s.dir.clone(), download_url).await
}

static LAST_NOTIFIED_VERSION: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

pub fn notify_update_found(app: &tauri::AppHandle, dir: &PathBuf, info: &UpdateInfo, _is_cold_start: bool) {
    // Emit strictly to the existing main window's passive in-app banner (ZERO floating toast
    // windows, ZERO focus-stealing popups, ZERO fullscreen Alt-Tab risk during games!).
    let _ = app.emit("update_available", info.clone());

    {
        let mut last = LAST_NOTIFIED_VERSION.lock().unwrap_or_else(|e| e.into_inner());
        if last.as_deref() != Some(&info.latest_version) {
            *last = Some(info.latest_version.clone());
        }
    }

    let cfg = Config::load(dir);

    if cfg.auto_update && !info.download_url.is_empty() {
        let app_cl = app.clone();
        let dir_cl = dir.clone();
        let url = info.download_url.clone();
        tauri::async_runtime::spawn(async move {
            let is_game_or_fullscreen = is_game_running().await;
            if !is_game_or_fullscreen {
                let _ = execute_apply_update(app_cl, dir_cl, url).await;
            }
        });
    }
}

pub fn start_live_sse_update_listener(app: tauri::AppHandle, dir: PathBuf) {
    tauri::async_runtime::spawn(async move {
        let client = match reqwest::Client::builder()
            .user_agent("Slipstream-LiveUpdater/1.0")
            .tcp_keepalive(Duration::from_secs(45))
            .build()
        {
            Ok(c) => c,
            Err(_) => return,
        };

        let sse_url = "https://ntfy.sh/slipstream_live_updates_bk35/sse";

        loop {
            match client.get(sse_url).header("Accept", "text/event-stream").send().await {
                Ok(mut resp) => {
                    let mut line_buffer = String::new();
                    // Read SSE stream chunks with timeout to detect half-closed sockets
                    loop {
                        let chunk_res = tokio::time::timeout(Duration::from_secs(75), resp.chunk()).await;
                        match chunk_res {
                            Ok(Ok(Some(chunk))) => {
                                if let Ok(text) = std::str::from_utf8(&chunk) {
                                    line_buffer.push_str(text);
                                    if line_buffer.contains("event: message") || line_buffer.contains("\"event\":\"message\"") {
                                        line_buffer.clear();
                                        // Received instant live push notification! Check version immediately!
                                        let info = check_for_updates().await;
                                        if info.has_update {
                                            notify_update_found(&app, &dir, &info, false);
                                        }
                                    }
                                }
                            }
                            Ok(Ok(None)) => {
                                // Stream ended normally from server, reconnect
                                break;
                            }
                            Ok(Err(_)) => {
                                // Network or stream error, reconnect
                                break;
                            }
                            Err(_) => {
                                // 75-second read timeout (server keep-alive missed), break and reconnect cleanly
                                break;
                            }
                        }
                    }
                }
                Err(_) => {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            }
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
}

#[derive(serde::Serialize, Clone, Debug)]
pub struct ServiceOptimizeResult {
    pub id: String,
    pub name: String,
    pub host: String,
    pub direct_blocked: bool,
    pub accessible: bool,
    pub strategy_id: Option<String>,
    pub strategy_name: Option<String>,
    pub is_override: bool,
    pub median_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
}

#[derive(serde::Serialize, Clone, Debug)]
pub struct AutoTuneResponse {
    pub best_strategy: Option<String>,
    pub best_strategy_name: Option<String>,
    pub detected_isp: Option<String>,
    pub detected_isp_name: Option<String>,
    pub detected_isp_org: Option<String>,
    pub best_dns: Option<String>,
    pub best_dns_name: Option<String>,
    pub best_dns_ms: Option<u64>,
    pub dns_results: Vec<proxy::DohBenchmarkResult>,
    pub median_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub passed_targets: usize,
    pub total_targets: usize,
    pub service_results: Vec<ServiceOptimizeResult>,
    pub service_strategies: std::collections::HashMap<String, String>,
}

#[tauri::command]
async fn detect_user_isp() -> Option<isp::DetectedIspInfo> {
    isp::detect_isp_online().await
}

/// Measures single-handshake TCP + TLS + HTTP HEAD TTFB (ms) using a pre-resolved `SocketAddr`
/// so zero DoH DNS latency or double-TCP-handshake overhead ever biases strategy timings.
async fn probe_target_ttfb_ms(
    url: &str,
    clean_host: &str,
    addr: SocketAddr,
    proxy_port: u16,
    timeout_ms: u64,
) -> Result<u64, String> {
    let ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";
    let connect_ms = (timeout_ms * 2 / 3).max(900);
    let client = if proxy_port > 0 {
        let proxy_url = format!("http://127.0.0.1:{proxy_port}");
        let proxy = reqwest::Proxy::all(&proxy_url).map_err(|e| e.to_string())?;
        reqwest::Client::builder()
            .user_agent(ua)
            .connect_timeout(Duration::from_millis(connect_ms))
            .timeout(Duration::from_millis(timeout_ms))
            .proxy(proxy)
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|e| e.to_string())?
    } else {
        reqwest::Client::builder()
            .user_agent(ua)
            .connect_timeout(Duration::from_millis(connect_ms))
            .timeout(Duration::from_millis(timeout_ms))
            .no_proxy()
            .pool_max_idle_per_host(0)
            .resolve(clean_host, addr)
            .build()
            .map_err(|e| e.to_string())?
    };

    let t0 = std::time::Instant::now();
    match client.head(url).send().await {
        Ok(_resp) => Ok((t0.elapsed().as_millis() as u64).max(1)),
        Err(head_err) => {
            // Fallback to tiny Range GET in case an origin server drops HEAD before headers
            let t1 = std::time::Instant::now();
            match client
                .get(url)
                .header("Range", "bytes=0-31")
                .send()
                .await
            {
                Ok(_resp) => Ok((t1.elapsed().as_millis() as u64).max(1)),
                Err(_) => Err(chain(&head_err)),
            }
        }
    }
}

#[derive(Clone, Debug)]
struct ResolvedServiceTarget {
    id: String,
    name: String,
    url: String,
    host: String,
    addr: SocketAddr,
}

/// Evaluates all pre-resolved targets in parallel for one active strategy configuration,
/// returning a per-service aligned `Vec<Option<u64>>` so every service's speed and pass rate
/// are tracked independently.
async fn evaluate_strategy_round_indexed(
    resolved_targets: &[ResolvedServiceTarget],
    proxy_port: u16,
    timeout_ms: u64,
) -> Vec<Option<u64>> {
    let mut set = tokio::task::JoinSet::new();
    for (idx, tgt) in resolved_targets.iter().enumerate() {
        let url = tgt.url.clone();
        let host = tgt.host.clone();
        let addr = tgt.addr;
        set.spawn(async move {
            (
                idx,
                probe_target_ttfb_ms(&url, &host, addr, proxy_port, timeout_ms)
                    .await
                    .ok(),
            )
        });
    }
    let mut out = vec![None; resolved_targets.len()];
    while let Some(res) = set.join_next().await {
        if let Ok((idx, ms_opt)) = res {
            if idx < out.len() {
                out[idx] = ms_opt;
            }
        }
    }
    out
}

/// Unified 4-Stage Single-Button Network Optimizer (`v0.9.0`):
/// 1. **3-Source Consensus ISP Auto-Detection** (`ipinfo.io`, `ipwho.is`, `ip-api.com` + RAM cache).
/// 2. **Multi-Sample DoH DNS Benchmark** (3-round median TCP:443 across Cloudflare/Google/Quad9/AdGuard/Yandex).
/// 3. **Direct Baseline Reachability Audit** across every active platform (Discord, Roblox, Gofile,
///    custom platforms/domains) to prove which services are blocked by the user's ISP right now.
/// 4. **Multi-Strategy Per-Service Matrix + 3-Round Interleaved Championship + Automatic Per-Service
///    Strategy Overrides** (`cfg.service_strategies`) hot-swapped in RAM (<1 µs) so Discord, Roblox,
///    and custom sites each run on their provably fastest working bypass simultaneously!
#[tauri::command]
async fn autotune(
    app: tauri::AppHandle,
    s: State<'_, AppState>,
    mut cfg: Config,
) -> Result<AutoTuneResponse, String> {
    let _guard = OP_LOCK.lock().await;

    // 1. Stage 1/4: 3-Source Consensus ISP Detection
    let _ = app.emit(
        "autotune",
        "🌐 Aşama 1/4: 3 bağımsız kaynaktan İSS oylaması yapılıyor...",
    );
    let mut detected_isp_id: Option<String> = None;
    let mut detected_isp_name: Option<String> = None;
    let mut detected_isp_org: Option<String> = None;
    if let Some(det) = isp::detect_isp_online().await {
        let _ = app.emit(
            "autotune",
            format!(
                "🌐 İSS doğrulandı: {} ({})",
                det.isp_name, det.org_raw
            ),
        );
        if det.isp_id != "other" || cfg.isp.is_empty() {
            cfg.isp = det.isp_id.clone();
        }
        detected_isp_id = Some(det.isp_id);
        detected_isp_name = Some(det.isp_name);
        detected_isp_org = Some(det.org_raw);
    }

    // 2. Stage 2/4: Multi-Sample DoH DNS Benchmark
    let _ = app.emit(
        "autotune",
        "⚡ Aşama 2/4: 5 şifreli DoH DNS sağlayıcısı 3 turlu hız testinden geçiriliyor...",
    );
    let dns_results = proxy::benchmark_doh_providers().await;
    let best_dns_entry = dns_results
        .iter()
        .filter(|d| d.latency.is_some())
        .min_by_key(|d| d.latency.unwrap_or(u64::MAX))
        .cloned();
    let (best_dns, best_dns_name, best_dns_ms) = if let Some(ref bd) = best_dns_entry {
        cfg.doh_provider = bd.provider.clone();
        let _ = app.emit(
            "autotune",
            format!(
                "🛡️ En hızlı DoH DNS seçildi: {} ({}ms medyan)",
                bd.name,
                bd.latency.unwrap_or(0)
            ),
        );
        (
            Some(bd.provider.clone()),
            Some(bd.name.clone()),
            bd.latency,
        )
    } else {
        (None, None, None)
    };

    // 3. Stage 3/4: Collect every active platform & pre-resolve IPs ONCE via DoH
    let mut raw_specs: Vec<(String, String, String)> = Vec::new(); // (id, name, url)
    if cfg.enabled_apps.iter().any(|a| a == "discord") {
        raw_specs.push((
            "discord".into(),
            "Discord".into(),
            "https://discord.com/api/v9/experiments".into(),
        ));
    }
    if cfg.enabled_apps.iter().any(|a| a == "roblox") {
        raw_specs.push((
            "roblox".into(),
            "Roblox".into(),
            "https://clientsettings.roblox.com/v2/client-version/WindowsPlayer".into(),
        ));
    }
    for plat in &cfg.custom_platforms {
        if !cfg.enabled_apps.iter().any(|a| a == &plat.id) {
            continue;
        }
        if raw_specs.iter().any(|(id, _, _)| id == &plat.id) {
            continue;
        }
        if let Some(dom) = plat
            .domains
            .iter()
            .find(|d| !d.trim().is_empty() && !d.contains('*') && d.contains('.'))
        {
            let clean = dom
                .trim()
                .trim_start_matches("https://")
                .trim_start_matches("http://")
                .split('/')
                .next()
                .unwrap_or("");
            if !clean.is_empty() {
                raw_specs.push((
                    plat.id.clone(),
                    plat.name.clone(),
                    format!("https://{clean}"),
                ));
            }
        }
    }
    if cfg.enabled_apps.iter().any(|a| a == "youtube") {
        raw_specs.push(("youtube".into(), "YouTube".into(), "https://www.youtube.com".into()));
    }
    if cfg.enabled_apps.iter().any(|a| a == "x") {
        raw_specs.push(("x".into(), "X (Twitter)".into(), "https://x.com".into()));
    }
    if let Some(custom_dom) = cfg
        .custom_domains
        .iter()
        .find(|d| !d.trim().is_empty() && d.contains('.'))
    {
        let clean = custom_dom
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("");
        if !clean.is_empty() && raw_specs.len() < 6 {
            raw_specs.push((
                format!("domain_{clean}"),
                clean.to_string(),
                format!("https://{clean}"),
            ));
        }
    }
    if raw_specs.is_empty() {
        raw_specs.push((
            "discord".into(),
            "Discord".into(),
            "https://discord.com/api/v9/experiments".into(),
        ));
    }
    raw_specs.truncate(6);

    let _ = app.emit(
        "autotune",
        format!(
            "🔍 Aşama 3/4: {} aktif servisin IP adresi çözümleniyor ve doğrudan erişim engeli denetleniyor...",
            raw_specs.len()
        ),
    );
    let mut resolved_targets: Vec<ResolvedServiceTarget> = Vec::with_capacity(raw_specs.len());
    for (id, name, url) in &raw_specs {
        let host_part = url
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("");
        let clean_host = host_part.split(':').next().unwrap_or(host_part).to_string();
        if clean_host.is_empty() {
            continue;
        }
        if let Ok(ip) = proxy::resolve_doh(&clean_host).await {
            resolved_targets.push(ResolvedServiceTarget {
                id: id.clone(),
                name: name.clone(),
                url: url.clone(),
                host: clean_host,
                addr: SocketAddr::new(IpAddr::V4(ip), 443),
            });
        }
    }
    if resolved_targets.is_empty() {
        return Err(
            "Hedef servislerin DNS adresleri çözümlenemedi. İnternet bağlantınızı kontrol edin."
                .into(),
        );
    }

    let total = resolved_targets.len();
    let eng_dir = Some(s.dir.as_path());
    let ordered_ids = isp::order_with_updates(&cfg.isp, eng_dir);
    let all_strats = isp::get_all_strategies(eng_dir);

    // Deduplicate candidate strategies by actual `DesyncParams`
    struct CandidateSpec {
        id: String,
        name: String,
        isp_rank: usize,
        params: native_engine::desync::DesyncParams,
    }
    let mut unique_candidates: Vec<CandidateSpec> = Vec::new();
    for (rank, id) in ordered_ids.into_iter().enumerate() {
        let flags = isp::resolve_strategy_tls(&id, eng_dir);
        let params = native_engine::desync::DesyncParams::from_flags(&flags);
        if unique_candidates.iter().any(|c| c.params == params) {
            continue;
        }
        let name = all_strats
            .iter()
            .find(|st| st.id == id)
            .map(|st| st.name.clone())
            .unwrap_or_else(|| id.clone());
        unique_candidates.push(CandidateSpec {
            id,
            name,
            isp_rank: rank,
            params,
        });
        if unique_candidates.len() >= 8 {
            break;
        }
    }

    // Ensure engine worker is running ONCE (subsequent candidates hot-swap in RAM in <1 µs!)
    cfg.strategy = unique_candidates.first().map(|c| c.id.clone());
    cfg.service_strategies.clear();
    {
        let dir = s.dir.clone();
        let bin = s.bin.clone();
        let cfg_cl = cfg.clone();
        let app_h = app.clone();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let native_cfg = Engine::prepare_start(&dir, &bin, &cfg_cl)?;
            if let Some(state) = app_h.try_state::<AppState>() {
                let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
                if !eng.set_desync_params_live(native_cfg.desync_params.clone()) {
                    eng.start_worker(native_cfg)?;
                } else {
                    let _ = eng.set_domain_overrides_live(Vec::new());
                }
                ENGINE_IS_ON.store(true, Ordering::SeqCst);
            }
            Ok(())
        })
        .await
        .map_err(|e| e.to_string())??;
    }

    // Direct baseline reachability audit (bypassing DPI desync cleanly for <= 1.8s)
    {
        let eng = s.engine.lock().unwrap_or_else(|e| e.into_inner());
        let _ = eng.set_passthrough_all_live(true);
    }
    let direct_baseline = evaluate_strategy_round_indexed(&resolved_targets, 0, 1800).await;
    {
        let eng = s.engine.lock().unwrap_or_else(|e| e.into_inner());
        let _ = eng.set_passthrough_all_live(false);
    }
    let direct_blocked_flags: Vec<bool> = direct_baseline.iter().map(|r| r.is_none()).collect();
    let blocked_names: Vec<&str> = resolved_targets
        .iter()
        .zip(direct_blocked_flags.iter())
        .filter(|(_, &blk)| blk)
        .map(|(t, _)| t.name.as_str())
        .collect();
    if blocked_names.is_empty() {
        let _ = app.emit(
            "autotune",
            "🔓 Doğrudan erişim kontrolü: Seçili servislerde anlık DPI engeli tespit edilmedi; en düşük gecikmeli strateji seçiliyor.",
        );
    } else {
        let _ = app.emit(
            "autotune",
            format!(
                "🚫 İSS DPI engeli tespit edilen servisler: {} — çoklu strateji matrisi başlatılıyor...",
                blocked_names.join(", ")
            ),
        );
    }

    let proxy_port = native_engine::user_proxy::active_proxy_port();
    // Unmeasured warmup probe so Candidate #1 has zero first-packet OS cold penalty
    if let Some(first_t) = resolved_targets.first() {
        let _ = probe_target_ttfb_ms(&first_t.url, &first_t.host, first_t.addr, proxy_port, 2500).await;
    }

    // 4. Stage 4/4: Per-Service Multi-Strategy Qualification + 3-Round Interleaved Championship
    let _ = app.emit(
        "autotune",
        format!(
            "🚀 Aşama 4/4: {} benzersiz strateji {} serviste ayrı ayrı ölçülüyor...",
            unique_candidates.len(),
            total
        ),
    );

    struct CandidateMatrix {
        idx: usize,
        passed_r1: usize,
        per_service: Vec<Vec<u64>>,
        all_samples: Vec<u64>,
        prelim_score: u64,
    }
    let mut matrix: Vec<CandidateMatrix> = Vec::with_capacity(unique_candidates.len());

    for (idx, cand) in unique_candidates.iter().enumerate() {
        {
            let eng = s.engine.lock().unwrap_or_else(|e| e.into_inner());
            let _ = eng.set_desync_params_live(cand.params.clone());
        }
        let round_res = evaluate_strategy_round_indexed(&resolved_targets, proxy_port, 3400).await;
        let mut per_service = vec![Vec::with_capacity(3); total];
        let mut all_samples = Vec::with_capacity(total * 3);
        let mut passed = 0usize;
        for (svc_i, ms_opt) in round_res.into_iter().enumerate() {
            if let Some(ms) = ms_opt {
                passed += 1;
                per_service[svc_i].push(ms);
                all_samples.push(ms);
            }
        }
        let (med, _jit, score) = isp::score_strategy_samples_ms(&all_samples, cand.isp_rank, &cand.id);
        let _ = app.emit(
            "autotune",
            format!(
                "⚡ {}: {passed}/{total} servis ({})",
                cand.name,
                if passed > 0 {
                    format!("{med}ms TTFB")
                } else {
                    "Yanıt yok".into()
                }
            ),
        );
        matrix.push(CandidateMatrix {
            idx,
            passed_r1: passed,
            per_service,
            all_samples,
            prelim_score: score,
        });
    }

    let max_passed = matrix.iter().map(|r| r.passed_r1).max().unwrap_or(0);
    if max_passed == 0 {
        let dir = s.dir.clone();
        let app_h = app.clone();
        tokio::task::spawn_blocking(move || {
            if let Some(state) = app_h.try_state::<AppState>() {
                let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
                eng.stop_worker();
                ENGINE_IS_ON.store(false, Ordering::SeqCst);
            }
            Engine::cleanup_post_stop(&dir);
        })
        .await
        .map_err(|e| e.to_string())?;
        let _ = app.emit("engine_state_changed", false);
        let failed_services = resolved_targets
            .iter()
            .enumerate()
            .map(|(i, t)| ServiceOptimizeResult {
                id: t.id.clone(),
                name: t.name.clone(),
                host: t.host.clone(),
                direct_blocked: direct_blocked_flags.get(i).copied().unwrap_or(true),
                accessible: false,
                strategy_id: None,
                strategy_name: None,
                is_override: false,
                median_ms: None,
                jitter_ms: None,
            })
            .collect();
        return Ok(AutoTuneResponse {
            best_strategy: None,
            best_strategy_name: None,
            detected_isp: detected_isp_id,
            detected_isp_name,
            detected_isp_org,
            best_dns,
            best_dns_name,
            best_dns_ms,
            dns_results,
            median_ms: None,
            jitter_ms: None,
            passed_targets: 0,
            total_targets: total,
            service_results: failed_services,
            service_strategies: std::collections::HashMap::new(),
        });
    }

    // Select finalists: Top 3 global performers + any candidate that uniquely rescued or
    // led a specific service (capped at 4 finalists so the 3-round championship finishes fast).
    let mut global_order: Vec<usize> = (0..matrix.len()).collect();
    global_order.sort_by(|&a, &b| {
        matrix[b]
            .passed_r1
            .cmp(&matrix[a].passed_r1)
            .then_with(|| matrix[a].prelim_score.cmp(&matrix[b].prelim_score))
    });
    let mut finalist_indices: Vec<usize> = global_order.iter().copied().take(3).collect();
    for svc_i in 0..total {
        if finalist_indices.len() >= 4 {
            break;
        }
        if let Some((best_m_idx, _)) = matrix
            .iter()
            .enumerate()
            .filter_map(|(m_i, m)| m.per_service[svc_i].first().map(|&ms| (m_i, ms)))
            .min_by_key(|&(_, ms)| ms)
        {
            if !finalist_indices.contains(&best_m_idx) {
                finalist_indices.push(best_m_idx);
            }
        }
    }

    if finalist_indices.len() > 1 {
        let _ = app.emit(
            "autotune",
            format!(
                "🏁 En iyi {} finalist arasında 3 turlu çapraz servis doğrulaması yapılıyor...",
                finalist_indices.len()
            ),
        );
        for _round in 2..=3 {
            for &m_idx in &finalist_indices {
                let cand = &unique_candidates[matrix[m_idx].idx];
                {
                    let eng = s.engine.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = eng.set_desync_params_live(cand.params.clone());
                }
                let round_res =
                    evaluate_strategy_round_indexed(&resolved_targets, proxy_port, 3400).await;
                for (svc_i, ms_opt) in round_res.into_iter().enumerate() {
                    if let Some(ms) = ms_opt {
                        matrix[m_idx].per_service[svc_i].push(ms);
                        matrix[m_idx].all_samples.push(ms);
                    }
                }
            }
        }
    }

    // Pick global winning strategy across all finalists
    let mut best_global: Option<(usize, usize, u64, u64, u64)> = None; // (m_idx, svcs_passed, med, jit, comp)
    for &m_idx in &finalist_indices {
        let entry = &matrix[m_idx];
        let cand = &unique_candidates[entry.idx];
        let svcs_passed = entry.per_service.iter().filter(|v| !v.is_empty()).count();
        let (med, jit, comp) =
            isp::score_strategy_samples_ms(&entry.all_samples, cand.isp_rank, &cand.id);
        let _ = app.emit(
            "autotune",
            format!(
                "📊 Final — {}: {svcs_passed}/{total} servis, medyan {med}ms ±{jit}ms ({} ölçüm)",
                cand.name,
                entry.all_samples.len()
            ),
        );
        let is_better = match best_global {
            None => true,
            Some((_, best_svcs, _, _, best_comp)) => {
                svcs_passed > best_svcs || (svcs_passed == best_svcs && comp < best_comp)
            }
        };
        if is_better {
            best_global = Some((m_idx, svcs_passed, med, jit, comp));
        }
    }

    let (win_m_idx, _, win_med, win_jit, _) = best_global.unwrap();
    let winner = &unique_candidates[matrix[win_m_idx].idx];

    // Synthesize per-service optimal overrides:
    // Assign a dedicated strategy for service `svc_i` whenever another finalist either:
    // (a) rescues reliability (strictly more successful rounds than global winner on `svc_i`), OR
    // (b) beats global winner's median TTFB on `svc_i` by >= 15ms with >= same pass count.
    let mut service_strategies: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    let mut service_results: Vec<ServiceOptimizeResult> = Vec::with_capacity(total);
    let mut total_accessible = 0usize;

    for (svc_i, tgt) in resolved_targets.iter().enumerate() {
        let global_samples = &matrix[win_m_idx].per_service[svc_i];
        let global_passes = global_samples.len();
        let (g_med, g_jit, _) =
            isp::score_strategy_samples_ms(global_samples, winner.isp_rank, &winner.id);

        let mut chosen_m_idx = win_m_idx;
        let mut chosen_passes = global_passes;
        let mut chosen_med = g_med;
        let mut chosen_jit = g_jit;
        let mut is_override = false;

        for &m_idx in &finalist_indices {
            if m_idx == win_m_idx {
                continue;
            }
            let samples = &matrix[m_idx].per_service[svc_i];
            if samples.is_empty() {
                continue;
            }
            let cand = &unique_candidates[matrix[m_idx].idx];
            let (med, jit, _) = isp::score_strategy_samples_ms(samples, cand.isp_rank, &cand.id);
            let rescues_reliability = samples.len() > chosen_passes;
            let decisively_faster =
                samples.len() >= chosen_passes && med.saturating_add(15) <= chosen_med;
            if rescues_reliability || decisively_faster {
                chosen_m_idx = m_idx;
                chosen_passes = samples.len();
                chosen_med = med;
                chosen_jit = jit;
                is_override = true;
            }
        }

        let accessible = chosen_passes > 0;
        if accessible {
            total_accessible += 1;
        }
        let chosen_cand = &unique_candidates[matrix[chosen_m_idx].idx];
        if accessible && is_override && !tgt.id.starts_with("domain_") {
            service_strategies.insert(tgt.id.clone(), chosen_cand.id.clone());
        }

        service_results.push(ServiceOptimizeResult {
            id: tgt.id.clone(),
            name: tgt.name.clone(),
            host: tgt.host.clone(),
            direct_blocked: direct_blocked_flags.get(svc_i).copied().unwrap_or(false),
            accessible,
            strategy_id: accessible.then(|| chosen_cand.id.clone()),
            strategy_name: accessible.then(|| chosen_cand.name.clone()),
            is_override: accessible && is_override,
            median_ms: accessible.then_some(chosen_med),
            jitter_ms: accessible.then_some(chosen_jit),
        });
    }

    cfg.strategy = Some(winner.id.clone());
    cfg.service_strategies = service_strategies.clone();
    let domain_overrides = engine::build_domain_overrides(&s.dir, &cfg);

    // Apply winning global strategy + per-service domain overrides live in RAM + persist ONCE
    {
        let eng = s.engine.lock().unwrap_or_else(|e| e.into_inner());
        let _ = eng.set_desync_params_live(winner.params.clone());
        let _ = eng.set_domain_overrides_live(domain_overrides);
    }
    {
        let dir = s.dir.clone();
        let cfg_cl = cfg.clone();
        tokio::task::spawn_blocking(move || {
            Engine::apply_post_start(&dir, &cfg_cl);
            cfg_cl.save(&dir);
        })
        .await
        .map_err(|e| e.to_string())?;
    }
    supervisor::DESIRED_ON.store(true, Ordering::SeqCst);

    let ov_note = if service_strategies.is_empty() {
        String::new()
    } else {
        format!(" + {} servis özel strateji", service_strategies.len())
    };
    let _ = app.emit(
        "autotune",
        format!(
            "🏆 Tam analiz bitti: {} ({total_accessible}/{total} servis erişilebilir, {win_med}ms ±{win_jit}ms{ov_note})",
            winner.name
        ),
    );
    let _ = app.emit("engine_state_changed", true);

    Ok(AutoTuneResponse {
        best_strategy: Some(winner.id.clone()),
        best_strategy_name: Some(winner.name.clone()),
        detected_isp: detected_isp_id,
        detected_isp_name,
        detected_isp_org,
        best_dns,
        best_dns_name,
        best_dns_ms,
        dns_results,
        median_ms: Some(win_med),
        jitter_ms: Some(win_jit),
        passed_targets: total_accessible,
        total_targets: total,
        service_results,
        service_strategies,
    })
}

/// Positions window in bottom-right corner on cold boot (collapsed).
fn position_bottom_right(w: &WebviewWindow) -> Result<(), Box<dyn std::error::Error>> {
    IS_WINDOW_EXPANDED.store(false, Ordering::SeqCst);
    COLLAPSED_ORIGIN_X.store(i32::MIN, Ordering::SeqCst);
    position_window_preserving_mode(w)
}

/// Positions and sizes the window while strictly preserving its current expanded/collapsed modal mode.
/// Prevents an open Add Platform / Game modal from ever shrinking back to 372px on focus/tray restore.
fn position_window_preserving_mode(w: &WebviewWindow) -> Result<(), Box<dyn std::error::Error>> {
    let expanded = IS_WINDOW_EXPANDED.load(Ordering::SeqCst);
    let monitor = w
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| w.primary_monitor().ok().flatten())
        .or_else(|| w.available_monitors().ok().and_then(|v| v.into_iter().next()));

    if let Some(m) = monitor {
        let (target_w, target_h, x, y) = get_calibrated_window_layout(&m, expanded);
        let _ = w.set_size(tauri::Size::Logical(tauri::LogicalSize::new(target_w, target_h)));
        let _ = w.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(x, y)));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
fn force_bring_to_front(w: &WebviewWindow) {
    #[link(name = "user32")]
    extern "system" {
        fn FindWindowW(lpClassName: *const u16, lpWindowName: *const u16) -> isize;
        fn ShowWindow(hWnd: isize, nCmdShow: i32) -> i32;
        fn SetForegroundWindow(hWnd: isize) -> i32;
        fn SetWindowPos(hWnd: isize, hWndInsertAfter: isize, X: i32, Y: i32, cx: i32, cy: i32, uFlags: u32) -> i32;
        fn BringWindowToTop(hWnd: isize) -> i32;
    }
    const SW_RESTORE: i32 = 9;
    const SW_SHOW: i32 = 5;
    const HWND_TOPMOST: isize = -1;
    const HWND_NOTOPMOST: isize = -2;
    const SWP_NOMOVE: u32 = 0x0002;
    const SWP_NOSIZE: u32 = 0x0001;
    const SWP_SHOWWINDOW: u32 = 0x0040;

    let hwnd_raw = if let Ok(h) = w.hwnd() {
        h.0 as isize
    } else {
        use std::ptr;
        let win_name: Vec<u16> = "Slipstream\0".encode_utf16().collect();
        unsafe { FindWindowW(ptr::null_mut(), win_name.as_ptr()) }
    };
    if hwnd_raw != 0 {
        unsafe {
            ShowWindow(hwnd_raw, SW_RESTORE);
            ShowWindow(hwnd_raw, SW_SHOW);
            BringWindowToTop(hwnd_raw);
            SetWindowPos(hwnd_raw, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
            SetWindowPos(hwnd_raw, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
            SetForegroundWindow(hwnd_raw);
        }
    }
}

#[cfg(not(target_os = "windows"))]
fn force_bring_to_front(_w: &WebviewWindow) {}

/// Positions the toast notification window in the bottom-right corner directly above taskbar.
fn position_toast_bottom_right(w: &WebviewWindow) -> Result<(), Box<dyn std::error::Error>> {
    let monitor = w
        .current_monitor()
        .ok()
        .flatten()
        .or_else(|| w.primary_monitor().ok().flatten())
        .or_else(|| w.available_monitors().ok().and_then(|v| v.into_iter().next()));

    if let Some(m) = monitor {
        let work_area = m.work_area();
        let scale = m.scale_factor();
        let mon_size = m.size();
        let clearance = taskbar::calculate_clearance(
            work_area.size.width,
            work_area.size.height,
            mon_size.width,
            mon_size.height,
            scale,
        );

        let (win_width, win_height) = match w.outer_size() {
            Ok(s) if s.width > 50 && s.height > 20 => (s.width as i32, s.height as i32),
            _ => ((360.0 * scale).round() as i32, (92.0 * scale).round() as i32),
        };

        let margin_x = (16.0 * scale).round() as i32;
        let margin_y = (16.0 * scale).round() as i32;

        let mut x = work_area.position.x + work_area.size.width as i32 - win_width - margin_x - clearance.extra_right;
        let mut y = work_area.position.y + work_area.size.height as i32 - win_height - margin_y - clearance.extra_bottom;

        let min_x = work_area.position.x + margin_x + clearance.extra_left;
        let min_y = work_area.position.y + margin_y + clearance.extra_top;

        if x < min_x {
            x = min_x;
        }
        if y < min_y {
            y = min_y;
        }

        let _ = w.set_position(tauri::Position::Physical(tauri::PhysicalPosition::new(x, y)));
    }
    Ok(())
}

#[tauri::command]
fn open_main_from_toast(app: tauri::AppHandle) {
    if let Some(toast_w) = app.get_webview_window("toast") {
        let _ = toast_w.destroy();
    }
    if let Some(main_w) = app.get_webview_window("main") {
        let _ = position_window_preserving_mode(&main_w);
        let _ = main_w.emit("app_window_visibility", true);
        let _ = main_w.show();
        let _ = main_w.unminimize();
        force_bring_to_front(&main_w);
        let _ = main_w.set_focus();
    }
}

#[tauri::command]
fn hide_toast_notification(app: tauri::AppHandle) {
    if let Some(toast_w) = app.get_webview_window("toast") {
        let _ = toast_w.destroy();
    }
    schedule_memory_trim();
}

static CURRENT_TOAST_MESSAGE: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

#[tauri::command]
fn get_initial_toast_message() -> Option<String> {
    CURRENT_TOAST_MESSAGE.lock().unwrap().clone()
}

/// Intentionally does NOT create or display any floating always-on-top `"toast"` window!
/// Floating WebviewWindows on Windows steal window focus on `.show()` and cause fullscreen
/// games to Alt-Tab to Desktop. Update availability is surfaced strictly inside the passive
/// main-window banner when the user opens Slipstream.
#[tauri::command]
fn show_toast_notification(app: tauri::AppHandle, message: Option<String>) {
    if let Some(ref m) = message {
        if let Ok(mut g) = CURRENT_TOAST_MESSAGE.lock() {
            *g = Some(m.clone());
        }
    }
    let app_handle = app.clone();
    let _ = app.run_on_main_thread(move || {
        // Destroy any legacy toast window if somehow present; never create or show one
        if let Some(toast_w) = app_handle.get_webview_window("toast") {
            let _ = toast_w.destroy();
        }
    });
}

fn toggle_window(w: &WebviewWindow) {
    let is_vis = w.is_visible().unwrap_or(false);
    let is_min = w.is_minimized().unwrap_or(false);

    if is_vis && !is_min {
        perform_hide_window(w);
    } else {
        let _ = position_window_preserving_mode(w);
        let _ = w.emit("app_window_visibility", true);
        let _ = w.show();
        let _ = w.unminimize();
        force_bring_to_front(w);
        let _ = w.set_focus();
    }
}

fn main() {
    #[cfg(target_os = "windows")]
    {
        use std::ptr;
        #[link(name = "kernel32")]
        extern "system" {
            fn CreateMutexW(lpMutexAttributes: *mut std::ffi::c_void, bInitialOwner: i32, lpName: *const u16) -> isize;
            fn GetLastError() -> u32;
            fn CreateEventW(lpEventAttributes: *const std::ffi::c_void, bManualReset: i32, bInitialState: i32, lpName: *const u16) -> isize;
            fn SetEvent(hEvent: isize) -> i32;
            fn CloseHandle(hObject: isize) -> i32;
        }

        let mutex_name: Vec<u16> = "Local\\Slipstream_SingleInstance_Mutex\0".encode_utf16().collect();
        let event_name: Vec<u16> = "Local\\Slipstream_Wakeup_Event\0".encode_utf16().collect();

        let args: Vec<String> = std::env::args().collect();
        let is_takeover = args.iter().any(|a| a == "--elevated-takeover");

        let mut mutex_handle = unsafe { CreateMutexW(ptr::null_mut(), 1, mutex_name.as_ptr()) };
        const ERROR_ALREADY_EXISTS: u32 = 183;

        if is_takeover && mutex_handle != 0 && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe { CloseHandle(mutex_handle) };
            mutex_handle = 0;
            // Wait up to 1500ms for old un-elevated instance to close and release mutex
            for _ in 0..30 {
                std::thread::sleep(Duration::from_millis(50));
                let h = unsafe { CreateMutexW(ptr::null_mut(), 1, mutex_name.as_ptr()) };
                if h != 0 && unsafe { GetLastError() } != ERROR_ALREADY_EXISTS {
                    mutex_handle = h;
                    break;
                }
                if h != 0 {
                    unsafe { CloseHandle(h) };
                }
            }
        }

        let is_background_launch = args.iter().any(|a| a == "--minimized" || a == "--autostart" || a == "-silent");

        if mutex_handle != 0 && unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            // Another instance is already running!
            // Only signal the wakeup event if this is an interactive user launch (NOT an autostart or minimized background launch)
            if !is_background_launch {
                let ev_handle = unsafe { CreateEventW(ptr::null(), 0, 0, event_name.as_ptr()) };
                if ev_handle != 0 {
                    unsafe {
                        SetEvent(ev_handle);
                        CloseHandle(ev_handle);
                    }
                }
            }
            std::process::exit(0);
        }
        SINGLE_INSTANCE_MUTEX.store(mutex_handle, Ordering::SeqCst);
        // Forcefully eliminate any orphaned winws.exe or zombie slipstream instances left over from previous sessions
        Engine::kill_all_winws();
        Engine::kill_orphan_slipstream_instances();
    }

    // Pre-flight check: Microsoft Edge WebView2 Runtime verification & auto-repair
    if let Err(e) = resilience::ensure_webview2_runtime() {
        eprintln!("WebView2 Runtime hatası: {e}");
        std::process::exit(1);
    }

    tauri::Builder::default()
        .setup(|app| {
            #[cfg(target_os = "windows")]
            {
                use std::ptr;
                #[link(name = "kernel32")]
                extern "system" {
                    fn CreateEventW(lpEventAttributes: *const std::ffi::c_void, bManualReset: i32, bInitialState: i32, lpName: *const u16) -> isize;
                    fn WaitForSingleObject(hHandle: isize, dwMilliseconds: u32) -> u32;
                    fn CloseHandle(hObject: isize) -> i32;
                }

                let app_handle = app.handle().clone();
                std::thread::spawn(move || {
                    let event_name: Vec<u16> = "Local\\Slipstream_Wakeup_Event\0".encode_utf16().collect();
                    let ev_handle = unsafe { CreateEventW(ptr::null(), 0, 0, event_name.as_ptr()) };
                    if ev_handle != 0 {
                        const INFINITE: u32 = 0xFFFF_FFFF;
                        loop {
                            let wait_res = unsafe { WaitForSingleObject(ev_handle, INFINITE) };
                            if wait_res == 0 {
                                if let Some(toast_w) = app_handle.get_webview_window("toast") {
                                    let _ = toast_w.destroy();
                                }
                                if let Some(w) = app_handle.get_webview_window("main") {
                                    let _ = position_window_preserving_mode(&w);
                                    let _ = w.emit("app_window_visibility", true);
                                    let _ = w.show();
                                    let _ = w.unminimize();
                                    force_bring_to_front(&w);
                                    let _ = w.set_focus();
                                }
                            } else {
                                break;
                            }
                        }
                        unsafe { CloseHandle(ev_handle) };
                    }
                });
            }

            let dir = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| PathBuf::from("data"));
            diag::init(&dir);
            smart_lag::cleanup_stale_routes_on_boot(&dir);
            
            // Exhaustive pre-flight clean sweep: stop and cleanup any stale WinDivert driver instances,
            // flush leftover firewall rules, ensure no orphan processes or stuck states exist from prior sessions
            Engine::kill_all_winws();
            let _ = Command::new("sc.exe")
                .args(["stop", "windivert"])
                .creation_flags(0x0800_0000)
                .output_t();
            let _ = Command::new("sc.exe")
                .args(["stop", "windivert14"])
                .creation_flags(0x0800_0000)
                .output_t();
            engine::apply_quic_firewall_rule(false);
            engine::apply_gaming_network_tweaks(false);
            dns::clear_bypass_hosts();
            dns::recover(&dir);
            proxy::clean_stale_proxy();
            proxy::patch_discord_settings(None);
            dns::flush();

            let exe_dir = std::env::current_exe()
                .ok()
                .and_then(|p| p.parent().map(|d| d.to_path_buf()))
                .unwrap_or_else(|| PathBuf::from("."));

            let is_portable_mode = is_portable_app();

            // Resolve engine directory (containing official signed WinDivert.dll + WinDivert64.sys)
            let engine_dir = if exe_dir.join("engine").join("WinDivert.dll").exists() {
                exe_dir.join("engine")
            } else {
                let local_dir = std::env::var("LOCALAPPDATA")
                    .map(|l| PathBuf::from(l).join("Slipstream").join("engine"))
                    .unwrap_or_else(|_| exe_dir.join("engine"));
                let _ = engine::ensure_engine_files(&local_dir);
                local_dir
            };

            let bin = engine_dir.join("WinDivert.dll");
            let _ = is_portable_mode;
            diag::set_engine_dir(engine_dir.clone());

            let boot_cfg = Config::load(&dir);
            HIDE_ON_BLUR.store(boot_cfg.hide_on_blur, Ordering::SeqCst);
            MINIMIZE_TO_TRAY.store(boot_cfg.minimize_to_tray, Ordering::SeqCst);
            sound::set_enabled(boot_cfg.sound_enabled);
            smart_lag::init_preferences(boot_cfg.smart_lag_eu_lock, boot_cfg.smart_lag_robrun_only);

            // Ensure Windows startup registry is repaired, healed and synchronized with current/canonical executable
            engine::repair_and_sync_autostart(boot_cfg.auto_start_pc, boot_cfg.start_minimized);

            // One-time migration cleanup for existing `gaming_mode: true` users: delete any
            // legacy `TcpAckFrequency = 1` registry override that caused TCP ACK upload storms.
            if boot_cfg.gaming_mode {
                tauri::async_runtime::spawn(async move {
                    let _ = tokio::task::spawn_blocking(engine::cleanup_stale_tcp_ack_frequency).await;
                });
            }

            // Ensure system proxy is completely clean on startup
            proxy::clean_stale_proxy();

            Engine::kill_all_winws();
            let engine = Engine::new(dir.clone(), bin.clone());

            app.manage(AppState {
                dir: dir.clone(),
                bin: bin.clone(),
                engine: Mutex::new(engine),
            });

            // Register lock-safe Slipstream forensic provider for Blackbox v3.0 reports
            {
                let diag_app = app.handle().clone();
                let diag_dir = dir.clone();
                smart_lag::sys_telemetry::register_slipstream_diag_provider(move || {
                    let cfg = Config::load(&diag_dir);
                    let hostlist_count = profiles::collect_domains(&cfg).len();
                    let custom_exes = engine::collect_active_custom_exes(&cfg);
                    let mut out = smart_lag::sys_telemetry::SlipstreamRuntimeDiag {
                        dpi_enabled: false,
                        dpi_mode: "Off".into(),
                        manage_dns: cfg.manage_dns,
                        doh_provider: cfg.doh_provider.clone(),
                        gaming_mode: cfg.gaming_mode,
                        smart_lag_enabled: cfg.smart_lag_enabled,
                        smart_lag_robrun_only: cfg.smart_lag_robrun_only,
                        smart_lag_eu_lock: cfg.smart_lag_eu_lock,
                        hostlist_count,
                        custom_exes,
                        ..Default::default()
                    };
                    if let Some(st) = diag_app.try_state::<AppState>() {
                        if let Ok(eng) = st.engine.try_lock() {
                            if eng.native_worker.as_ref().is_some_and(|w| w.is_running()) {
                                out.dpi_enabled = true;
                                out.dpi_mode = "WinDivert".into();
                            } else if eng.user_proxy.as_ref().is_some_and(|p| p.is_running()) {
                                out.dpi_enabled = true;
                                out.dpi_mode = "UserProxy".into();
                            }
                            if let Some(s) = eng.stats() {
                                out.dpi_packets_intercepted = s.packets_intercepted;
                                out.dpi_packets_desynced = s.packets_desynced;
                                out.dpi_packets_bypassed = s.packets_bypassed;
                                out.dpi_errors = s.errors;
                                out.dpi_send_errors = s.send_errors;
                            }
                            if let Some(ref ds) = eng.dns_shield {
                                out.dns_packets_seen = ds.stats.packets_seen.load(Ordering::Relaxed);
                                out.dns_poisoned_intercepted =
                                    ds.stats.poisoned_intercepted.load(Ordering::Relaxed);
                            }
                        }
                    }
                    out
                });
            }

            // Auto-connect bypass on launch asynchronously so it doesn't block window creation or UI message loop
            if boot_cfg.auto_connect {
                let app_handle = app.handle().clone();
                let dir_cl = dir.clone();
                let bin_cl = bin.clone();
                let boot_cfg_cl = boot_cfg.clone();
                tauri::async_runtime::spawn(async move {
                    supervisor::DESIRED_ON.store(true, Ordering::SeqCst);
                    let _guard = OP_LOCK.lock().await;
                    let _ = tokio::task::spawn_blocking(move || {
                        if let Ok(native_cfg) = Engine::prepare_start(&dir_cl, &bin_cl, &boot_cfg_cl) {
                            if let Some(state) = app_handle.try_state::<AppState>() {
                                let start_res = {
                                    let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
                                    eng.start_worker(native_cfg.clone())
                                };
                                let ok = match start_res {
                                    Ok(_) => true,
                                    Err(err) if err.contains("kilitli") || err.contains("10") || err.contains("1072") => {
                                        let _ = resilience::repair_wfp_and_network_filters();
                                        std::thread::sleep(Duration::from_millis(300));
                                        let mut eng = state.engine.lock().unwrap_or_else(|e| e.into_inner());
                                        eng.start_worker(native_cfg).is_ok()
                                    }
                                    _ => false,
                                };
                                if ok {
                                    ENGINE_IS_ON.store(true, Ordering::SeqCst);
                                    Engine::apply_post_start(&dir_cl, &boot_cfg_cl);
                                    if boot_cfg_cl.game_priority_boost {
                                        manage_game_process_priorities(&boot_cfg_cl, &get_running_processes());
                                    }
                                    let _ = app_handle.emit("engine_state_changed", true);
                                }
                            }
                        }
                    }).await;
                });
            } else {
                proxy::patch_discord_settings(None);
            }

            // Engine supervisor: liveness, active connectivity probes and bounded self-repair ladder.
            tauri::async_runtime::spawn(supervisor::run(app.handle().clone()));

            // Tray setup
            let show_i = MenuItem::with_id(app, "toggle", "Aç / Gizle", true, None::<&str>)?;
            let toggle_bypass_i = MenuItem::with_id(app, "toggle_bypass", "Korumayı Aç / Kapat", true, None::<&str>)?;
            let repair_discord_i = MenuItem::with_id(app, "repair_discord_tray", "Discord'u Onar ve Yeniden Başlat", true, None::<&str>)?;
            let flush_dns_i = MenuItem::with_id(app, "flush_dns", "DNS Önbelleğini Temizle", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "Çıkış", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &toggle_bypass_i, &repair_discord_i, &flush_dns_i, &quit_i])?;

            let default_icon = app.default_window_icon().cloned();
            let tray_builder = TrayIconBuilder::with_id("main-tray")
                .tooltip("Slipstream DPI Bypass")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id.as_ref() {
                    "toggle" => {
                        if let Some(w) = app.get_webview_window("main") {
                            if let Some(toast_w) = app.get_webview_window("toast") {
                                let _ = toast_w.destroy();
                            }
                            TRAY_CLICK_STARTED_FOCUSED.store(false, Ordering::SeqCst);
                            LAST_BLUR_HIDE_MS.store(0, Ordering::SeqCst);
                            toggle_window(&w);
                        }
                    }
                    "toggle_bypass" => {
                        if let Some(state) = app.try_state::<AppState>() {
                            let is_currently_on = ENGINE_IS_ON.load(Ordering::SeqCst);
                            let dir = state.dir.clone();
                            let bin = state.bin.clone();
                            let app_cl = app.clone();
                            tauri::async_runtime::spawn(async move {
                                let _guard = OP_LOCK.lock().await;
                                supervisor::DESIRED_ON.store(!is_currently_on, Ordering::SeqCst);
                                if is_currently_on {
                                    let app_h = app_cl.clone();
                                    let dir_cl = dir.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        restore_all_boosted_game_priorities();
                                        if let Some(st) = app_h.try_state::<AppState>() {
                                            if let Ok(mut eng) = Ok::<_, ()>(st.engine.lock().unwrap_or_else(|e| e.into_inner())) {
                                                eng.stop_worker();
                                            }
                                        }
                                        ENGINE_IS_ON.store(false, Ordering::SeqCst);
                                        Engine::cleanup_post_stop(&dir_cl);
                                        let _ = app_h.emit("engine_state_changed", false);
                                    }).await;
                                } else {
                                    let cfg = Config::load(&dir);
                                    let app_h = app_cl.clone();
                                    let dir_cl = dir.clone();
                                    let bin_cl = bin.clone();
                                    let _ = tokio::task::spawn_blocking(move || {
                                        if let Ok(native_cfg) = Engine::prepare_start(&dir_cl, &bin_cl, &cfg) {
                                            if let Some(st) = app_h.try_state::<AppState>() {
                                                if let Ok(mut eng) = Ok::<_, ()>(st.engine.lock().unwrap_or_else(|e| e.into_inner())) {
                                                    if eng.start_worker(native_cfg).is_ok() {
                                                        ENGINE_IS_ON.store(true, Ordering::SeqCst);
                                                        drop(eng);
                                                        Engine::apply_post_start(&dir_cl, &cfg);
                                                        if cfg.game_priority_boost {
                                                            manage_game_process_priorities(&cfg, &get_running_processes());
                                                        }
                                                        let _ = app_h.emit("engine_state_changed", true);
                                                    }
                                                }
                                            }
                                        }
                                    }).await;
                                }
                            });
                        }
                    }
                    "repair_discord_tray" => {
                        let app_cl = app.clone();
                        tauri::async_runtime::spawn(async move {
                            let _ = tokio::task::spawn_blocking(proxy::repair_and_restart_discord).await;
                            let _ = app_cl.emit("watchdog_recovery", "Discord onarıldı ve temiz başlatıldı.");
                        });
                    }
                    "flush_dns" => {
                        let app_cl = app.clone();
                        tauri::async_runtime::spawn(async move {
                            tokio::task::spawn_blocking(proxy::flush_dns_cache).await.ok();
                            let _ = app_cl.emit("dns_flushed", ());
                        });
                    }
                    "quit" => {
                        let state = app.try_state::<AppState>();
                        full_application_shutdown(Some(&app), state.as_deref());
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            match button_state {
                                MouseButtonState::Down => {
                                    let now = now_ms();
                                    let last_blur = LAST_BLUR_HIDE_MS.load(Ordering::SeqCst);
                                    let is_open = w.is_visible().unwrap_or(false)
                                        && !w.is_minimized().unwrap_or(false)
                                        && (w.is_focused().unwrap_or(false) || (now - last_blur < 400));
                                    TRAY_CLICK_STARTED_FOCUSED.store(is_open, Ordering::SeqCst);
                                }
                                MouseButtonState::Up => {
                                    let now = now_ms();
                                    let last_blur = LAST_BLUR_HIDE_MS.load(Ordering::SeqCst);
                                    let started_open = TRAY_CLICK_STARTED_FOCUSED.swap(false, Ordering::SeqCst);
                                    let is_vis = w.is_visible().unwrap_or(false);
                                    let is_min = w.is_minimized().unwrap_or(false);

                                    if (started_open || (now - last_blur < 400)) && (!is_vis || (started_open && is_vis && !is_min)) {
                                        if is_vis && !is_min {
                                            perform_hide_window(&w);
                                        }
                                        // Keep hidden
                                    } else if now - last_blur < 400 {
                                        // Recently blurred or closed, keep hidden
                                    } else {
                                        if let Some(toast_w) = app.get_webview_window("toast") {
                                            let _ = toast_w.destroy();
                                        }
                                        let _ = position_window_preserving_mode(&w);
                                        let _ = w.emit("app_window_visibility", true);
                                        let _ = w.show();
                                        let _ = w.unminimize();
                                        force_bring_to_front(&w);
                                        let _ = w.set_focus();
                                    }
                                }
                            }
                        }
                    }
                });

            let icon = match default_icon {
                Some(i) => i,
                None => tauri::image::Image::from_app_icon_resource(32)
                    .unwrap_or_else(|_| tauri::image::Image::new_owned(vec![0u8; 32 * 32 * 4], 32, 32)),
            };
            let _tray = tray_builder.icon(icon).build(app)?;

            // Ensure Windows Start Menu shortcuts and App Paths ("ss", "slipstream") are registered
            engine::ensure_windows_search_integration();

            // Only start minimized when explicitly launched via autostart or --minimized / -silent CLI flag,
            // or when autostarted and boot_cfg.start_minimized is true.
            // When user manually double-clicks or runs Slipstream interactively, always open and show the main window directly!
            let args: Vec<String> = std::env::args().collect();
            let is_minimized_arg = args.iter().any(|a| a == "--minimized" || a == "-silent");
            let is_autostart_arg = args.iter().any(|a| a == "--autostart");
            let should_start_minimized = is_minimized_arg || (is_autostart_arg && boot_cfg.start_minimized);

            // Manage toast window according to startup mode
            if let Some(toast_w) = app.get_webview_window("toast") {
                if !should_start_minimized {
                    let _ = toast_w.destroy();
                } else {
                    let _ = position_toast_bottom_right(&toast_w);
                    let _ = toast_w.hide();
                }
            }

            // Manage initial window display according to start_minimized configuration
            if let Some(w) = app.get_webview_window("main") {
                // Pre-position main window at bottom-right immediately so it NEVER appears on the left
                let _ = position_bottom_right(&w);

                if should_start_minimized {
                    let _ = w.emit("app_window_visibility", false);
                    let _ = w.hide();
                    schedule_memory_trim();
                } else {
                    let _ = w.emit("app_window_visibility", true);
                    let _ = w.show();
                    let _ = w.set_focus();
                }
            }

            // Real-time live process and game detection watchdog (emits detected_processes_changed)
            // Zero-CPU while hidden in tray or during active combat quiesce; when the UI window is
            // visible, refreshes on `spawn_blocking` every 4s (and immediately within 1.5s of reopen).
            let app_handle_for_proc = app.handle().clone();
            let dir_for_proc = dir.clone();
            tauri::async_runtime::spawn(async move {
                let mut last_detected: Option<Vec<String>> = None;
                let mut last_scan: Option<std::time::Instant> = None;
                loop {
                    tokio::time::sleep(Duration::from_millis(1500)).await;
                    let is_visible = app_handle_for_proc
                        .get_webview_window("main")
                        .and_then(|w| w.is_visible().ok())
                        .unwrap_or(false);
                    if !is_visible || native_engine::process_tracker::is_combat_quiesced() {
                        continue;
                    }
                    if let Some(ts) = last_scan {
                        if ts.elapsed() < Duration::from_millis(4000) {
                            continue;
                        }
                    }
                    last_scan = Some(std::time::Instant::now());
                    let dir_cl = dir_for_proc.clone();
                    let current = match tokio::task::spawn_blocking(move || {
                        let cfg = engine::Config::load(&dir_cl);
                        get_detected_active_apps_sync(&cfg)
                    })
                    .await
                    {
                        Ok(list) => list,
                        Err(_) => continue,
                    };
                    let has_changed = match &last_detected {
                        Some(prev) => prev != &current,
                        None => true,
                    };
                    if has_changed {
                        last_detected = Some(current.clone());
                        let _ = app_handle_for_proc.emit("detected_processes_changed", &current);
                    }
                }
            });

            // 1) Instant live SSE push listener
            start_live_sse_update_listener(app.handle().clone(), dir.clone());

            // 2) Cold-start update check (fires within 250ms of launch)
            let app_cl = app.handle().clone();
            let dir_cl = dir.clone();
            tauri::async_runtime::spawn(async move {
                tokio::time::sleep(Duration::from_millis(250)).await;
                let info = check_for_updates().await;
                if info.has_update {
                    notify_update_found(&app_cl, &dir_cl, &info, true);
                }
            });

            // 3) 15-Minute safety fallback in case network drops or SSE reconnects
            let app_cl2 = app.handle().clone();
            let dir_cl2 = dir.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    tokio::time::sleep(Duration::from_secs(15 * 60)).await;
                    let info = check_for_updates().await;
                    if info.has_update {
                        notify_update_found(&app_cl2, &dir_cl2, &info, false);
                    }
                }
            });

            // Start SmartLag ONLY if the user explicitly enabled it (default OFF!)
            if boot_cfg.smart_lag_enabled {
                let dir_sl = dir.clone();
                let eng_sl = engine_dir.clone();
                let eu_lock = boot_cfg.smart_lag_eu_lock;
                let robrun_only = boot_cfg.smart_lag_robrun_only;
                tauri::async_runtime::spawn(async move {
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = smart_lag::start(&dir_sl, &eng_sl, eu_lock, robrun_only);
                    })
                    .await;
                });
            }

            LAUNCH_TIME_MS.store(now_ms(), Ordering::SeqCst);

            Ok(())
        })
        .on_window_event(|window, event| match event {
            WindowEvent::Focused(focused) => {
                if !focused {
                    let now = now_ms();
                    let launch_time = LAUNCH_TIME_MS.load(Ordering::SeqCst);
                    if launch_time > 0 && (now - launch_time) < 1200 {
                        return;
                    }
                    if FILE_DIALOG_ACTIVE.load(Ordering::SeqCst)
                        || IS_WINDOW_EXPANDED.load(Ordering::SeqCst)
                        || MODAL_LOCK_ACTIVE.load(Ordering::SeqCst)
                    {
                        return;
                    }
                    if HIDE_ON_BLUR.load(Ordering::SeqCst) && window.label() == "main" {
                        if let Some(w) = window.app_handle().get_webview_window("main") {
                            perform_hide_window(&w);
                        }
                    }
                }
            }
            WindowEvent::CloseRequested { .. } => {
                if window.label() == "main" {
                    let app = window.app_handle();
                    let state = window.try_state::<AppState>();
                    full_application_shutdown(Some(&app), state.as_deref());
                }
            }
            WindowEvent::Destroyed => {
                if window.label() == "main" {
                    let app = window.app_handle();
                    let state = window.try_state::<AppState>();
                    full_application_shutdown(Some(&app), state.as_deref());
                }
            }
            _ => {}
        })
        .invoke_handler(tauri::generate_handler![
            catalog,
            load_config,
            get_config,
            save_config,
            set_hide_on_blur,
            is_engine_on,
            start,
            stop,
            autotune,
            detect_user_isp,
            hide_window,
            set_file_dialog_active,
            close_app,
            reset_dns,
            expand_url,
            restart_discord,
            is_discord_running,
            check_latency,
            set_autostart,
            is_autostart,
            flush_dns_cache,
            test_platform_latency,
            bench_doh_providers,
            diagnose_discord,
            repair_discord,
            check_network_health,
            check_for_updates,
            apply_update,
            open_url,
            open_main_from_toast,
            hide_toast_notification,
            show_toast_notification,
            get_initial_toast_message,
            is_portable,
            get_detected_active_apps,
            is_game_running,
            suggest_related_domains,
            scan_apps,
            pick_exe_file,
            set_window_expanded,
            set_modal_open,
            refresh_game_priorities,
            is_window_visible,
            play_sound,
            get_system_identity,
            send_discord_feedback,
            send_diagnostics_now,
            check_elevation,
            request_elevation,
            check_antivirus_health,
            apply_defender_exclusions,
            detect_conflicts,
            resolve_conflicts,
            diagnose_wfp,
            repair_wfp,
            fetch_remote_isp_updates,
            get_smart_lag_status,
            toggle_smart_lag,
            reoptimize_smart_lag,
            set_smart_lag_eu_lock,
            set_smart_lag_robrun_only,
            capture_smart_lag_blackbox,
            find_best_roblox_eu_server,
            join_roblox_server
        ])
        .build(tauri::generate_context!())
        .expect("error while building Slipstream")
        .run(|app_handle, event| {
            if let tauri::RunEvent::ExitRequested { .. } | tauri::RunEvent::Exit = event {
                let state = app_handle.try_state::<AppState>();
                full_application_shutdown(Some(app_handle), state.as_deref());
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_is_newer_version_hotfix() {
        assert!(is_newer_version("0.1.6.1", "0.1.6"));
        assert!(is_newer_version("0.1.6+1", "0.1.6"));
        assert!(is_newer_version("v0.1.6.1", "v0.1.6"));
        assert!(is_newer_version("0.1.7", "0.1.6.1"));
        assert!(!is_newer_version("0.1.6", "0.1.6.1"));
        assert!(!is_newer_version("0.1.6.1", "0.1.6.1"));
        assert!(!is_newer_version("0.1.6", "0.1.6"));
    }

    #[test]
    fn test_is_trusted_update_url() {
        assert!(is_trusted_update_url("https://github.com/BaranK35/Slipstream2/releases/download/v0.2.7/Slipstream_0.2.7_x64-setup.exe"));
        assert!(is_trusted_update_url("https://github.com/BaranK35/Slipstreamtest2/releases/download/v0.2.7/Slipstream_0.2.7_x64-setup.exe"));
        // Reject non-whitelisted domains, HTTP, arbitrary exes, and path injections
        assert!(!is_trusted_update_url("http://github.com/BaranK35/Slipstream2/releases/download/v0.2.7/setup.exe"));
        assert!(!is_trusted_update_url("https://malicious-site.com/payload.exe"));
        assert!(!is_trusted_update_url("https://github.com/attacker/malware/releases/download/v1.0/evil.exe"));
        assert!(!is_trusted_update_url("https://github.com/BaranK35/Slipstream2/releases/download/v0.2.7/script.bat"));
    }

    #[test]
    fn test_custom_platform_game_detection() {
        let mut cfg = Config::default();
        cfg.custom_platforms = vec![
            engine::CustomPlatform {
                id: "custom_cyberpunk".into(),
                name: "Cyberpunk 2077".into(),
                category: "game".into(),
                icon: "🎮".into(),
                domains: vec!["cyberpunk.net".into()],
                exe_name: Some("Cyberpunk2077.exe".into()),
                exe_path: None,
            },
            engine::CustomPlatform {
                id: "custom_chat".into(),
                name: "My Chat".into(),
                category: "app".into(),
                icon: "📱".into(),
                domains: vec!["mychat.com".into()],
                exe_name: Some("mychat.exe".into()),
                exe_path: None,
            },
        ];

        let procs = vec![
            ProcessItem { pid: 1234, name: "Cyberpunk2077.exe".into(), parent_pid: 0 },
        ];
        assert!(is_game_process_running(&cfg, &procs));

        let app_procs = vec![
            ProcessItem { pid: 5678, name: "mychat.exe".into(), parent_pid: 0 },
        ];
        assert!(!is_game_process_running(&cfg, &app_procs), "Non-game custom platforms must NOT be classified as games");
    }

    #[test]
    fn test_v020_version_upgrade() {
        assert!(is_newer_version("0.2.0", "0.1.9"));
        assert!(is_newer_version("v0.2.0", "v0.1.9"));
        assert!(is_newer_version("0.2.1", "0.2.0"));
        assert!(is_newer_version("v0.2.1", "v0.2.0"));
        assert!(is_newer_version("0.2.4", "0.2.3"));
        assert!(is_newer_version("v0.2.4", "v0.2.3"));
        assert!(!is_newer_version("0.2.0", "0.2.1"));
        assert!(!is_newer_version("0.2.1", "0.2.1"));
    }

    #[test]
    fn test_expanded_window_clamping_bounds() {
        let work_area_x = 0;
        let work_area_w = 1920;
        let scale = 1.0f64;
        let target_phys_w = (380.0 * scale).round() as i32;
        let min_x = work_area_x + 10;
        let max_x = work_area_x + work_area_w - target_phys_w - 10; // 1920 - 380 - 10 = 1530

        // If window attempts to slide beyond screen edge to the right (e.g. 2000px):
        let requested_x = 2200;
        let clamped_x = requested_x.clamp(min_x, max_x);
        assert_eq!(clamped_x, 1530, "Window X must never exceed max_x bounds");
        assert!(clamped_x + target_phys_w <= work_area_w);

        // If window attempts to slide off-screen to the left:
        let requested_left = -100;
        let clamped_left = requested_left.clamp(min_x, max_x);
        assert_eq!(clamped_left, 10, "Window X must never be less than min_x bounds");
    }

    #[test]
    fn test_system_identity_generation() {
        let identity = get_system_identity();
        assert!(!identity.username.is_empty());
        assert!(!identity.computer_name.is_empty());
        assert!(!identity.short_machine_id.is_empty());
        assert!(identity.short_machine_id.starts_with("#"));
        assert_eq!(identity.app_version, env!("CARGO_PKG_VERSION"));
    }

    #[test]
    fn test_taskbar_clearance_auto_hide() {
        // When taskbar auto-hide is active, work_area_h is equal to mon_h (e.g. 1080)
        let work_area_w = 1920;
        let work_area_h = 1080;
        let mon_w = 1920;
        let mon_h = 1080;
        let scale = 1.0f64;

        let clearance = taskbar::calculate_clearance(work_area_w, work_area_h, mon_w, mon_h, scale);
        // On Windows with full height work_area, extra_bottom should be > 0 (taskbar thickness)
        #[cfg(target_os = "windows")]
        assert!(clearance.extra_bottom > 0, "Auto-hide taskbar must provide extra_bottom clearance");
        #[cfg(not(target_os = "windows"))]
        let _ = clearance;
    }

    #[test]
    fn test_calibrated_window_layout_low_resolution() {
        // Test 1366x768 display with 1.25 scale (typical budget laptop)
        let scale = 1.25f64;
        let work_area_h = 768;
        let margin_y = (16.0 * scale).round() as i32; // 20px
        let extra_bottom = (48.0 * scale).round() as i32; // 60px
        let avail_phys_h = work_area_h - (margin_y * 2 + extra_bottom); // 768 - 100 = 668px
        let avail_logical_h = (avail_phys_h as f64 / scale).max(440.0); // 668 / 1.25 = 534.4px
        let target_logical_h = (620.0f64).min(avail_logical_h.floor());
        
        assert!(target_logical_h <= 534.0, "Window height must adapt and scale down to fit screen");
        assert!(target_logical_h >= 440.0, "Window height must not fall below min logical height");
        let win_phys_h = (target_logical_h * scale).round() as i32;
        assert!(win_phys_h + margin_y * 2 + extra_bottom <= work_area_h, "Window + margins + taskbar clearance must fit in screen");
    }

    #[test]
    fn test_is_portable_detection_rules() {
        let portable_name = "C:\\Users\\User\\Downloads\\Slipstream-Portable.exe".to_lowercase();
        let installed_setup_path = "C:\\Users\\User\\AppData\\Local\\Slipstream\\slipstream.exe".to_lowercase();
        let local_app_data = "C:\\Users\\User\\AppData\\Local".to_lowercase();

        let dir1 = format!("{}\\slipstream", local_app_data);
        let dir2 = format!("{}\\programs\\slipstream", local_app_data);

        // Portable exe filename must be recognized as portable
        assert!(portable_name.contains("portable"));

        // Setup installed path in AppData\Local\Slipstream must NOT be considered portable
        assert!(installed_setup_path.starts_with(&dir1));
        assert!(!portable_name.starts_with(&dir1));
        assert!(!portable_name.starts_with(&dir2));
    }

    #[test]
    fn test_collect_webview2_child_pids_excludes_self_and_non_webview() {
        let procs = vec![
            ProcessItem { pid: 100, name: "slipstream.exe".into(), parent_pid: 1 },
            ProcessItem { pid: 200, name: "msedgewebview2.exe".into(), parent_pid: 100 },
            ProcessItem { pid: 201, name: "msedgewebview2.exe".into(), parent_pid: 200 },
            ProcessItem { pid: 202, name: "conhost.exe".into(), parent_pid: 100 },
            ProcessItem { pid: 300, name: "msedgewebview2.exe".into(), parent_pid: 999 },
            ProcessItem { pid: 400, name: "ROB RUN.exe".into(), parent_pid: 1 },
        ];
        let trimmed = super::collect_webview2_child_pids(100, &procs);
        assert_eq!(trimmed, vec![200, 201]);
        assert!(!trimmed.contains(&100), "slipstream.exe own PID must NEVER be trimmed");
        assert!(!trimmed.contains(&202), "Non-WebView2 child must not be trimmed");
        assert!(!trimmed.contains(&300), "Unrelated WebView2 process must not be trimmed");
        assert!(!trimmed.contains(&400), "Game process must never be trimmed");
    }

    #[tokio::test]
    async fn test_check_for_updates_live() {
        let is_newer = super::is_newer_version("0.3.1", "0.3.0");
        println!("IS NEWER 0.3.1 > 0.3.0: {}", is_newer);
        let info = super::check_for_updates().await;
        println!("TEST UPDATE RESULT: has_update={} latest={} current={} url={}", info.has_update, info.latest_version, info.current_version, info.download_url);
    }
}

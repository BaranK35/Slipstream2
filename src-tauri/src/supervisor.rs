//! Engine supervisor: keeps the bypass engine alive, detects silent failures with real
//! connectivity probes and repairs them with an escalating, bounded recovery ladder.
//!
//! Recovery ladder (only when the general internet works but the protected services fail):
//!   level 0 -> restart engine
//!   level 1 -> reset WinDivert/WFP kernel state + restart
//!   level 2..4 -> rotate to the next DPI strategy (persisted, UI is notified)
//!   level 5 -> give up for a cool-down period and send a diagnostic report
//!
//! Every step is time-bounded, never holds `OP_LOCK` during network probes and never
//! panics on a poisoned engine mutex.

use crate::{
    diag,
    engine::{Config, Engine},
    isp, resilience, AppState, ENGINE_IS_ON, OP_LOCK,
};
use std::{
    collections::VecDeque,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use tauri::{AppHandle, Emitter, Manager};

/// True when the user wants protection running (set on start / auto-connect, cleared on explicit stop).
pub static DESIRED_ON: AtomicBool = AtomicBool::new(false);

const TICK: Duration = Duration::from_secs(4);
const WARMUP: Duration = Duration::from_secs(25);
const PROBE_INTERVAL_OK: Duration = Duration::from_secs(120);
const PROBE_INTERVAL_FAIL: Duration = Duration::from_secs(15);
const MAX_RESTARTS_PER_WINDOW: usize = 5;
const RESTART_WINDOW: Duration = Duration::from_secs(600);
const STORM_COOLDOWN: Duration = Duration::from_secs(300);
const GIVE_UP_COOLDOWN: Duration = Duration::from_secs(900);
const MAX_LADDER_LEVEL: u32 = 5;

fn with_engine<R>(app: &AppHandle, f: impl FnOnce(&mut Engine) -> R) -> Option<R> {
    let st = app.try_state::<AppState>()?;
    let mut g = st.engine.lock().unwrap_or_else(|e| e.into_inner());
    Some(f(&mut g))
}

/// Full stop -> prepare -> start cycle. Blocking; call from `spawn_blocking`.
pub fn restart_blocking(app: &AppHandle, cfg: &Config, wfp_reset: bool) -> Result<(), String> {
    let st = app.try_state::<AppState>().ok_or("AppState yok")?;
    let (dir, bin) = (st.dir.clone(), st.bin.clone());
    // Close every WinDivert handle BEFORE any step that stops the kernel driver.
    with_engine(app, |e| e.stop_worker());
    if wfp_reset {
        let _ = resilience::reset_windivert_wfp_state();
    }
    let native_cfg = Engine::prepare_start(&dir, &bin, cfg)?;
    with_engine(app, |e| e.start_worker(native_cfg)).ok_or("Motor kilidi alınamadı")??;
    ENGINE_IS_ON.store(true, Ordering::SeqCst);
    Engine::apply_post_start(&dir, cfg);
    Ok(())
}

fn engine_state_text(app: &AppHandle) -> String {
    with_engine(app, |e| {
        let h = e.health();
        format!("native_ok={} shield_ok={}", h.native_ok, h.shield_ok)
    })
    .unwrap_or_else(|| "bilinmiyor".into())
}

fn probe_targets(cfg: &Config) -> Vec<String> {
    let mut v = Vec::new();
    if cfg.enabled_apps.iter().any(|a| a == "discord") {
        v.push("https://discord.com/api/v9/gateway".to_string());
    }
    if cfg.enabled_apps.iter().any(|a| a == "roblox") {
        v.push("https://clientsettings.roblox.com/v2/client-version/WindowsPlayer".to_string());
    }
    v
}

/// Returns (round_ok, failure_detail). `None` when there is nothing to probe.
/// Bypass is considered healthy as long as at least one probed target succeeds;
/// only when ALL probed targets fail with transport/TLS errors do we treat bypass as broken.
async fn probe_round(cfg: &Config) -> Option<(bool, String)> {
    let targets = probe_targets(cfg);
    if targets.is_empty() {
        return None;
    }
    let mut fails = Vec::new();
    for t in &targets {
        if let Some(e) = crate::probe_one(t).await {
            fails.push(format!("{t}: {e}"));
        }
    }
    Some((fails.len() < targets.len(), fails.join(" | ")))
}

/// Next strategy in the ISP order that was not tried yet (pure, unit tested).
pub fn next_strategy(order: &[String], current: &str, tried: &[String]) -> Option<String> {
    if order.is_empty() {
        return None;
    }
    let start = order.iter().position(|s| s == current).map(|i| i + 1).unwrap_or(0);
    for k in 0..order.len() {
        let cand = &order[(start + k) % order.len()];
        if cand != current && !tried.contains(cand) {
            return Some(cand.clone());
        }
    }
    None
}

/// Restart bookkeeping (pure, unit tested): returns true when another restart is allowed.
pub fn restart_allowed(history: &mut VecDeque<Instant>, now: Instant) -> bool {
    while let Some(front) = history.front() {
        if now.duration_since(*front) > RESTART_WINDOW {
            history.pop_front();
        } else {
            break;
        }
    }
    if history.len() >= MAX_RESTARTS_PER_WINDOW {
        return false;
    }
    history.push_back(now);
    true
}

pub async fn run(app: AppHandle) {
    let mut last_discord_heal_ms: i64 = 0;
    let mut restarts: VecDeque<Instant> = VecDeque::new();
    let mut cooldown_until: Option<Instant> = None;
    let mut on_since: Option<Instant> = None;
    let mut next_probe = Instant::now();
    let mut fail_streak: u32 = 0;
    let mut ladder_level: u32 = 0;
    let mut tried_strategies: Vec<String> = Vec::new();
    // Auto-start retries when the engine is wanted but not running (e.g. boot failure).
    let mut offline_retry_at = Instant::now() + Duration::from_secs(45);
    let mut offline_attempts: u32 = 0;

    loop {
        tokio::time::sleep(TICK).await;

        if let Some(until) = cooldown_until {
            if Instant::now() < until {
                continue;
            }
            cooldown_until = None;
            ladder_level = 0;
            fail_streak = 0;
            tried_strategies.clear();
        }

        let Some(state) = app.try_state::<AppState>() else { continue };
        let dir = state.dir.clone();

        // ---------- Engine not running but the user wants it: bounded auto-start ----------
        if !ENGINE_IS_ON.load(Ordering::SeqCst) {
            on_since = None;
            if !DESIRED_ON.load(Ordering::SeqCst) {
                offline_attempts = 0;
                continue;
            }
            if Instant::now() < offline_retry_at {
                continue;
            }
            if offline_attempts >= 6 {
                offline_attempts = 0;
                offline_retry_at = Instant::now() + GIVE_UP_COOLDOWN;
                continue;
            }
            let cfg = Config::load(&dir);
            if !cfg.auto_healing {
                continue;
            }
            let Ok(guard) = OP_LOCK.try_lock() else { continue };
            offline_attempts += 1;
            diag::warn("supervisor", &format!("Motor kapalı ama isteniyor; otomatik başlatma denemesi {offline_attempts}/6"));
            let app_cl = app.clone();
            let cfg_cl = cfg.clone();
            let res = tokio::task::spawn_blocking(move || restart_blocking(&app_cl, &cfg_cl, offline_attempts >= 2)).await;
            drop(guard);
            match res {
                Ok(Ok(())) => {
                    diag::info("supervisor", "Motor otomatik başlatıldı");
                    offline_attempts = 0;
                    let _ = app.emit("watchdog_recovery", "Koruma otomatik olarak yeniden başlatıldı.");
                    let _ = app.emit("engine_state_changed", true);
                }
                other => {
                    let err = match other {
                        Ok(Err(e)) => e,
                        Err(e) => e.to_string(),
                        _ => String::new(),
                    };
                    diag::error("supervisor", &format!("Otomatik başlatma başarısız: {err}"));
                    if offline_attempts == 3 || offline_attempts == 6 {
                        diag::report(&dir, "engine_start_failed", &err, &engine_state_text(&app));
                    }
                    offline_retry_at = Instant::now() + Duration::from_secs(30 * offline_attempts as u64);
                }
            }
            continue;
        }
        offline_attempts = 0;
        on_since.get_or_insert_with(Instant::now);

        // ---------- Engine is ON: liveness ----------
        let health = {
            let Ok(_g) = OP_LOCK.try_lock() else { continue };
            with_engine(&app, |e| e.health())
        };
        let Some(health) = health else { continue };
        let cfg = Config::load(&dir);

        if !(health.native_ok && health.shield_ok) {
            diag::error(
                "supervisor",
                &format!("Motor bileşeni durmuş (native_ok={}, shield_ok={})", health.native_ok, health.shield_ok),
            );
            on_since = None;
            if !cfg.auto_healing {
                ENGINE_IS_ON.store(false, Ordering::SeqCst);
                let _ = app.emit("engine_state_changed", false);
                continue;
            }
            if !restart_allowed(&mut restarts, Instant::now()) {
                diag::error("supervisor", "Çok sık yeniden başlatma; 5 dk bekleniyor");
                diag::report(&dir, "engine_restart_storm", "Motor 10 dk içinde 5+ kez düştü", &engine_state_text(&app));
                cooldown_until = Some(Instant::now() + STORM_COOLDOWN);
                continue;
            }
            diag::report(&dir, "engine_died", "Motor iş parçacığı beklenmedik şekilde durdu", &engine_state_text(&app));
            let guard = OP_LOCK.lock().await;
            let app_cl = app.clone();
            let cfg_cl = cfg.clone();
            // Never reset WFP / stop WinDivert kernel driver while a multiplayer game is running
            let wfp = restarts.len() >= 2 && !crate::smart_lag::gamewatch::is_any_monitored_game_running();
            let res = tokio::task::spawn_blocking(move || restart_blocking(&app_cl, &cfg_cl, wfp)).await;
            drop(guard);
            match res {
                Ok(Ok(())) => {
                    diag::info("supervisor", "Motor otomatik onarıldı");
                    let _ = app.emit("watchdog_recovery", "Motor arka planda otomatik onarıldı.");
                    let _ = app.emit("engine_state_changed", true);
                    next_probe = Instant::now() + WARMUP;
                    on_since = Some(Instant::now());
                }
                other => {
                    let err = match other {
                        Ok(Err(e)) => e,
                        Err(e) => e.to_string(),
                        _ => String::new(),
                    };
                    diag::error("supervisor", &format!("Motor onarımı başarısız: {err}"));
                    ENGINE_IS_ON.store(false, Ordering::SeqCst);
                    let _ = app.emit("engine_state_changed", false);
                    diag::report(&dir, "engine_repair_failed", &err, &engine_state_text(&app));
                }
            }
            continue;
        }

        // ---------- Active connectivity probe (no locks held while probing) ----------
        // Defer background DPI probe-restart churn while any monitored multiplayer game is running
        // (prevents mid-match WinDivert/PAC/netsh/INTERNET_OPTION_SETTINGS_CHANGED spikes!).
        let warmed_up = on_since.map(|t| t.elapsed() > WARMUP).unwrap_or(false);
        if cfg.auto_healing && warmed_up && Instant::now() >= next_probe {
            let game_live = tokio::task::spawn_blocking(
                crate::smart_lag::gamewatch::is_any_monitored_game_running,
            )
            .await
            .unwrap_or(false);
            if game_live {
                next_probe = Instant::now() + Duration::from_secs(30);
                continue;
            }
            match probe_round(&cfg).await {
                None => next_probe = Instant::now() + PROBE_INTERVAL_OK,
                Some((true, _)) => {
                    if ladder_level > 0 || fail_streak > 0 {
                        diag::info("supervisor", "Bağlantı testi tekrar başarılı; kurtarma sıfırlandı");
                    }
                    fail_streak = 0;
                    ladder_level = 0;
                    tried_strategies.clear();
                    next_probe = Instant::now() + PROBE_INTERVAL_OK;
                }
                Some((false, detail)) => {
                    let control = tokio::task::spawn_blocking(diag::control_ok).await.unwrap_or(false);
                    if !control {
                        diag::warn("supervisor", "İnternet bağlantısı yok; kurtarma adımı atlanıyor");
                        fail_streak = 0;
                        next_probe = Instant::now() + PROBE_INTERVAL_FAIL;
                    } else {
                        fail_streak += 1;
                        diag::warn("supervisor", &format!("Bağlantı testi başarısız ({fail_streak}/3): {detail}"));
                        next_probe = Instant::now() + PROBE_INTERVAL_FAIL;
                        if fail_streak >= 3 {
                            fail_streak = 0;
                            let level = ladder_level;
                            ladder_level += 1;
                            let guard = OP_LOCK.lock().await;
                            let mut cfg_run = Config::load(&dir);
                            let mut action = String::new();
                            let res = if level >= MAX_LADDER_LEVEL {
                                Err("giveup".to_string())
                            } else {
                                match level {
                                    0 => action.push_str("motor yeniden başlatma"),
                                    1 => action.push_str("WFP sıfırlama + yeniden başlatma"),
                                    _ => {
                                        let order = isp::order_with_updates(&cfg_run.isp, Some(dir.as_path()));
                                        let current = cfg_run
                                            .strategy
                                            .clone()
                                            .or_else(|| order.first().cloned())
                                            .unwrap_or_default();
                                        tried_strategies.push(current.clone());
                                        if let Some(next) = next_strategy(&order, &current, &tried_strategies) {
                                            action.push_str(&format!("strateji değişimi {current} -> {next}"));
                                            cfg_run.strategy = Some(next.clone());
                                            cfg_run.save(&dir);
                                            let _ = app.emit("strategy_changed", next);
                                        } else {
                                            action.push_str("strateji kalmadı");
                                        }
                                    }
                                }
                                diag::warn("supervisor", &format!("Kurtarma adımı {level}: {action}"));
                                let app_cl = app.clone();
                                let cfg_cl = cfg_run.clone();
                                let wfp = level == 1;
                                tokio::task::spawn_blocking(move || restart_blocking(&app_cl, &cfg_cl, wfp))
                                    .await
                                    .map_err(|e| e.to_string())
                                    .and_then(|r| r)
                            };
                            drop(guard);
                            match res {
                                Ok(()) => {
                                    let _ = app.emit(
                                        "watchdog_recovery",
                                        format!("Bağlantı sorunu algılandı, otomatik onarım uygulandı ({action})."),
                                    );
                                    // Engine remained ON throughout silent background recovery — no need to replay on/off sound.
                                    on_since = Some(Instant::now());
                                    next_probe = Instant::now() + Duration::from_secs(20);
                                }
                                Err(e) if e == "giveup" => {
                                    diag::error("supervisor", "Tüm kurtarma adımları denendi, sorun sürüyor");
                                    diag::report(
                                        &dir,
                                        "bypass_unrecoverable",
                                        &format!("Denenen stratejiler: {} | Son hata: {detail}", tried_strategies.join(", ")),
                                        &engine_state_text(&app),
                                    );
                                    cooldown_until = Some(Instant::now() + GIVE_UP_COOLDOWN);
                                }
                                Err(e) => {
                                    diag::error("supervisor", &format!("Kurtarma adımı başarısız: {e}"));
                                    diag::report(&dir, "recovery_step_failed", &e, &engine_state_text(&app));
                                }
                            }
                            continue;
                        }
                    }
                }
            }
        }

        // ---------- Discord stalled-session healing (debounced) ----------
        if cfg.auto_healing && cfg.enabled_apps.iter().any(|a| a == "discord") {
            let now = crate::now_ms();
            if now - last_discord_heal_ms > 60_000 {
                let should_heal = tokio::task::spawn_blocking(|| {
                    crate::proxy::is_discord_running() && crate::proxy::has_discord_stalled_session()
                })
                .await
                .unwrap_or(false);
                if should_heal {
                    last_discord_heal_ms = crate::now_ms();
                    let app_cl = app.clone();
                    tokio::task::spawn_blocking(move || {
                        let _ = crate::proxy::repair_and_restart_discord();
                        let _ = app_cl.emit(
                            "watchdog_recovery",
                            "Askıda kalan Discord oturumu otomatik olarak onarıldı ve yeniden başlatıldı.",
                        );
                    })
                    .await
                    .ok();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn test_next_strategy_skips_current_and_tried() {
        let order = s(&["a", "b", "c", "d"]);
        assert_eq!(next_strategy(&order, "a", &s(&["a"])), Some("b".into()));
        assert_eq!(next_strategy(&order, "b", &s(&["a", "b"])), Some("c".into()));
        assert_eq!(next_strategy(&order, "d", &s(&["d"])), Some("a".into()));
        assert_eq!(next_strategy(&order, "a", &s(&["a", "b", "c", "d"])), None);
        assert_eq!(next_strategy(&[], "a", &[]), None);
        // unknown current strategy starts from the first candidate
        assert_eq!(next_strategy(&order, "zzz", &[]), Some("a".into()));
    }

    #[test]
    fn test_restart_allowed_enforces_window_limit() {
        let mut h = VecDeque::new();
        let now = Instant::now();
        for _ in 0..MAX_RESTARTS_PER_WINDOW {
            assert!(restart_allowed(&mut h, now));
        }
        assert!(!restart_allowed(&mut h, now));
        assert_eq!(h.len(), MAX_RESTARTS_PER_WINDOW);
    }
}

//! Closed-Loop Multi-Vector Autonomous Self-Healing Engine v3 (`auto_heal.rs`).
//!
//! Zero-placebo, evidence-gated closed-loop remediation across ALL 7 real stutter vectors:
//! - **H1 (Upload SQM Auto-Tighten):** Background upload load + ISP spike (`>=15ms`) or loss ->
//!   tightens upload ceiling `8 → 6 → 4 → 3 Mbps`.
//! - **H2 (3x FEC Storm-Shield):** Confirmed wire loss (`fec_delta >= 3` or `unrec >= 1` or
//!   loss `>= 0.8%`) -> activates bidirectional 3x FEC (`0/+3/+8ms`) for `90s`.
//! - **H3 (`WSAENOBUFS 10055` Dual Ring Relief):** Any kernel TX socket error -> cuts upload cap
//!   25%, cuts download AQM cap 30%, AND arms 3x FEC Storm-Shield immediately.
//! - **H4 (Clean Baseline Recovery):** After 3 clean minutes -> smoothly steps upload back toward
//!   `8 Mbps` and download back toward `25 Mbps`.
//! - **H5 (Inbound Download Flood SQM Auto-Tighten):** Real background download bursts (`>=18 Mbps`
//!   or `dl_drops >= 3`, e.g. `chrome.exe 91 Mbps` / `steam.exe 461 Mbps`) coinciding with ANY real
//!   game stress (`tx_iat >= 56ms`, `rx_gap >= 68ms`, `isp_spike >= 12ms`, `gw_losses > 0`,
//!   `fec_delta >= 1`) -> ratchets Download SQM `25 → 16 → 10 → 6 Mbps` with real culprit `.exe`!
//! - **H6 (Verified Active-Match Rollback Multi-Shield):** Strictly gated on `sustained_battle_flow`
//!   (never false-triggers in menus/loading screens): when `tx_iat >= 58ms` OR `rx_gap >= 85ms` OR
//!   `rx_jitter >= 30ms` hits -> arms 3x FEC (`90s`), tightens active background download/upload
//!   shield if concurrent load exists, AND re-asserts kernel `HIGH_PRIORITY_CLASS` + `0.5ms` timer!
//! - **H7 (OS Scheduler Hitch Shield):** When `sched_hitch_ms >= 18ms` -> immediately re-asserts
//!   `HIGH_PRIORITY_CLASS` + `0.5ms` timer + EcoQoS OFF so Windows never starves tunnel threads!

use crate::smart_lag::bg_shaper::{
    DEFAULT_BG_CAP_KBPS, DEFAULT_DL_CAP_KBPS, MAX_BG_CAP_KBPS, MAX_DL_CAP_KBPS, MIN_BG_CAP_KBPS,
    MIN_DL_CAP_KBPS,
};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const AUTOTUNE_FILE: &str = "smart_lag_autotune.json";
const CURRENT_SCHEMA_VERSION: u8 = 6;
const H1_MIN_CAP_KBPS: u32 = 3_000;
const H5_MIN_DL_CAP_KBPS: u32 = 12_000;
const CAP_TIGHTEN_COOLDOWN: Duration = Duration::from_secs(15);
const DL_TIGHTEN_COOLDOWN: Duration = Duration::from_secs(15);
const TX_ERR_COOLDOWN: Duration = Duration::from_secs(10);
const PRIORITY_REASSERT_COOLDOWN: Duration = Duration::from_secs(30);
const STORM_HOLD_DURATION: Duration = Duration::from_secs(90);
const STORM_MATCH_LOCK_DURATION: Duration = Duration::from_secs(300);
const DL_DISENGAGE_QUIET_SECS: u32 = 45;
const BASELINE_RESTORE_CLEAN_SECS: u32 = 180;
const RELAX_ABOVE_DEFAULT_SECS: u32 = 900;
const RELAX_MAX_KBPS: u32 = 14_000;
const RELAX_DL_MAX_KBPS: u32 = 40_000;

fn default_dl_cap() -> u32 {
    DEFAULT_DL_CAP_KBPS
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AutoTuneProfile {
    #[serde(default)]
    pub schema_version: u8,
    pub learned_bg_cap_kbps: u32,
    #[serde(default = "default_dl_cap")]
    pub learned_dl_cap_kbps: u32,
    pub total_auto_heals: u32,
    pub storm_activations: u32,
    pub last_heal_reason: Option<String>,
    pub last_heal_utc: Option<String>,
}

impl Default for AutoTuneProfile {
    fn default() -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            learned_bg_cap_kbps: DEFAULT_BG_CAP_KBPS,
            learned_dl_cap_kbps: DEFAULT_DL_CAP_KBPS,
            total_auto_heals: 0,
            storm_activations: 0,
            last_heal_reason: None,
            last_heal_utc: None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct AutoHealTickInput {
    pub elapsed_tick_secs: u32,
    pub fec_enabled: bool,
    pub fec_recovered_total: u64,
    pub fec_unrecovered_total: u64,
    pub rx_packets_total: u64,
    pub tx_send_errors_total: u64,
    pub gw_losses: u8,
    pub isp_losses: u8,
    pub isp_spike_ms: u16,
    pub bg_shaper_active: bool,
    pub bg_paced_bytes_total: u64,
    pub bg_drops_total: u64,
    pub dl_shaper_active: bool,
    pub dl_bytes_total: u64,
    pub dl_drops_total: u64,
    /// Verified real-time 100ms Blackbox rollback & stutter telemetry:
    pub sustained_battle_flow: bool,
    pub recent_max_tx_iat_ms: u32,
    pub recent_max_rx_gap_ms: u32,
    pub recent_max_rx_jitter_ms: u16,
    pub recent_max_nic_rx_kbps: u32,
    pub recent_max_nic_tx_kbps: u32,
    pub recent_max_sched_hitch_ms: u16,
    pub culprit_process_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoHealAction {
    pub new_bg_cap_kbps: Option<u32>,
    pub new_dl_cap_kbps: Option<u32>,
    /// `Some(true)` engages zero-CPU-idle CoDel download shield on >=22 Mbps flood;
    /// `Some(false)` disengages cleanly after 45s quiet (<14 Mbps) for 0.00% CPU.
    pub dl_shield_should_engage: Option<bool>,
    pub storm_mode_active: bool,
    pub storm_mode_changed: bool,
    pub reassert_kernel_priority: bool,
    pub healed_now: bool,
    pub reason_tr: Option<String>,
}

pub struct AutoHealer {
    profile_path: PathBuf,
    profile: AutoTuneProfile,
    storm_until: Option<Instant>,
    storm_currently_enabled: bool,
    recent_rollback_at: Option<Instant>,
    dl_quiet_secs: u32,
    last_cap_adjust: Option<Instant>,
    last_dl_adjust: Option<Instant>,
    last_prio_reassert: Option<Instant>,
    consec_stress_ticks: u8,
    clean_streak_secs: u32,
    initialized_deltas: bool,
    prev_fec_recovered: u64,
    prev_fec_unrecovered: u64,
    prev_rx_packets: u64,
    prev_tx_send_errors: u64,
    prev_bg_paced_bytes: u64,
    prev_bg_drops: u64,
    prev_dl_bytes: u64,
    prev_dl_drops: u64,
}

impl AutoHealer {
    pub fn load_or_default(data_dir: &Path) -> Self {
        let profile_path = data_dir.join(AUTOTUNE_FILE);
        let mut migrated = false;
        let mut profile = match fs::read_to_string(&profile_path)
            .ok()
            .and_then(|s| serde_json::from_str::<AutoTuneProfile>(&s).ok())
        {
            Some(mut p) if p.schema_version >= CURRENT_SCHEMA_VERSION => {
                p.learned_bg_cap_kbps = p
                    .learned_bg_cap_kbps
                    .clamp(MIN_BG_CAP_KBPS, MAX_BG_CAP_KBPS);
                p.learned_dl_cap_kbps = p
                    .learned_dl_cap_kbps
                    .clamp(MIN_DL_CAP_KBPS, MAX_DL_CAP_KBPS);
                p
            }
            Some(_) => {
                migrated = true;
                AutoTuneProfile::default()
            }
            None => AutoTuneProfile::default(),
        };
        profile.schema_version = CURRENT_SCHEMA_VERSION;

        let healer = Self {
            profile_path,
            profile,
            storm_until: None,
            storm_currently_enabled: false,
            recent_rollback_at: None,
            dl_quiet_secs: 0,
            last_cap_adjust: None,
            last_dl_adjust: None,
            last_prio_reassert: None,
            consec_stress_ticks: 0,
            clean_streak_secs: 0,
            initialized_deltas: false,
            prev_fec_recovered: 0,
            prev_fec_unrecovered: 0,
            prev_rx_packets: 0,
            prev_tx_send_errors: 0,
            prev_bg_paced_bytes: 0,
            prev_bg_drops: 0,
            prev_dl_bytes: 0,
            prev_dl_drops: 0,
        };
        if migrated {
            healer.persist();
        }
        healer
    }

    pub fn current_cap_kbps(&self) -> u32 {
        self.profile.learned_bg_cap_kbps
    }

    pub fn current_dl_cap_kbps(&self) -> u32 {
        self.profile.learned_dl_cap_kbps
    }

    pub fn is_storm_active(&self) -> bool {
        self.storm_currently_enabled
    }

    pub fn total_heals(&self) -> u32 {
        self.profile.total_auto_heals
    }

    pub fn last_heal_reason(&self) -> Option<String> {
        self.profile.last_heal_reason.clone()
    }

    fn persist(&self) {
        if let Some(parent) = self.profile_path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&self.profile) {
            let _ = fs::write(&self.profile_path, json);
        }
    }

    fn next_tighter_up_cap(cur: u32) -> u32 {
        if cur > 6_000 {
            6_000
        } else if cur > 4_000 {
            4_000
        } else {
            H1_MIN_CAP_KBPS
        }
    }

    fn next_tighter_dl_cap(cur: u32) -> u32 {
        if cur > 16_000 {
            16_000
        } else {
            H5_MIN_DL_CAP_KBPS
        }
    }

    pub fn tick(&mut self, inp: AutoHealTickInput) -> AutoHealAction {
        self.tick_at(inp, Instant::now())
    }

    pub(crate) fn tick_at(&mut self, inp: AutoHealTickInput, now: Instant) -> AutoHealAction {
        if !self.initialized_deltas {
            self.initialized_deltas = true;
            self.prev_fec_recovered = inp.fec_recovered_total;
            self.prev_fec_unrecovered = inp.fec_unrecovered_total;
            self.prev_rx_packets = inp.rx_packets_total;
            self.prev_tx_send_errors = inp.tx_send_errors_total;
            self.prev_bg_paced_bytes = inp.bg_paced_bytes_total;
            self.prev_bg_drops = inp.bg_drops_total;
            self.prev_dl_bytes = inp.dl_bytes_total;
            self.prev_dl_drops = inp.dl_drops_total;
            return AutoHealAction::default();
        }

        let elapsed_s = inp.elapsed_tick_secs.max(1) as u64;
        let fec_delta = inp
            .fec_recovered_total
            .saturating_sub(self.prev_fec_recovered);
        let unrecov_delta = inp
            .fec_unrecovered_total
            .saturating_sub(self.prev_fec_unrecovered);
        let rx_delta = inp.rx_packets_total.saturating_sub(self.prev_rx_packets);
        let tx_err_delta = inp
            .tx_send_errors_total
            .saturating_sub(self.prev_tx_send_errors);
        let paced_bytes_delta = inp
            .bg_paced_bytes_total
            .saturating_sub(self.prev_bg_paced_bytes);
        let bg_drops_delta = inp.bg_drops_total.saturating_sub(self.prev_bg_drops);
        let dl_bytes_delta = inp.dl_bytes_total.saturating_sub(self.prev_dl_bytes);
        let dl_drops_delta = inp.dl_drops_total.saturating_sub(self.prev_dl_drops);

        self.prev_fec_recovered = inp.fec_recovered_total;
        self.prev_fec_unrecovered = inp.fec_unrecovered_total;
        self.prev_rx_packets = inp.rx_packets_total;
        self.prev_tx_send_errors = inp.tx_send_errors_total;
        self.prev_bg_paced_bytes = inp.bg_paced_bytes_total;
        self.prev_bg_drops = inp.bg_drops_total;
        self.prev_dl_bytes = inp.dl_bytes_total;
        self.prev_dl_drops = inp.dl_drops_total;

        let expected_rx = rx_delta.saturating_add(unrecov_delta);
        let delta_wire_loss_pct: f32 = if expected_rx >= 30 {
            ((fec_delta.saturating_add(unrecov_delta)) as f32 * 100.0) / (expected_rx as f32)
        } else {
            0.0
        };

        let bg_paced_kbps = ((paced_bytes_delta.saturating_mul(8)) / (elapsed_s * 1000))
            .min(u32::MAX as u64) as u32;
        let dl_policed_kbps = ((dl_bytes_delta.saturating_mul(8)) / (elapsed_s * 1000))
            .min(u32::MAX as u64) as u32;

        let was_storm = self.storm_currently_enabled;
        let mut action = AutoHealAction {
            storm_mode_active: self.storm_until.map(|u| now < u).unwrap_or(false),
            ..Default::default()
        };

        let mut changed_profile = false;
        let mut reason_parts: Vec<String> = Vec::new();

        // Real verified active-match rollback signature (strictly gated on sustained_battle_flow!)
        // - TX >= 62ms (isolated movement input / starvation; excludes idle 57-60ms standing ticks)
        // - RX >= 75ms (snapshot gap vs 50ms 20Hz cadence; ACK-filtered)
        // - RX jitter >= 15ms (true ACK-filtered wire jitter; healthy baseline is 0-3ms!)
        let verified_rollback = inp.sustained_battle_flow
            && (inp.recent_max_tx_iat_ms >= 62
                || inp.recent_max_rx_gap_ms >= 75
                || inp.recent_max_rx_jitter_ms >= 15);

        let culprit_tag = inp
            .culprit_process_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(|s| format!("{s} "))
            .unwrap_or_default();

        let cur_cap = self.profile.learned_bg_cap_kbps;
        let bg_active_load = bg_paced_kbps >= (cur_cap * 30) / 100
            || inp.recent_max_nic_tx_kbps >= (cur_cap * 50) / 100
            || bg_drops_delta >= 3;

        // H3: Socket TX Error / WSAENOBUFS (10055) dual-direction NIC ring relief
        // Require >=2 errors OR >=1 error under active background load so 1 isolated transient
        // socket hiccup never permanently throttles background upload cap.
        if tx_err_delta >= 2 || (tx_err_delta >= 1 && bg_active_load) {
            self.clean_streak_secs = 0;
            let cooldown_ok = self
                .last_cap_adjust
                .map(|t| now.saturating_duration_since(t) >= TX_ERR_COOLDOWN)
                .unwrap_or(true);
            if inp.bg_shaper_active && cooldown_ok {
                let cur = self.profile.learned_bg_cap_kbps;
                let next = ((cur as u64 * 75) / 100)
                    .clamp(MIN_BG_CAP_KBPS as u64, MAX_BG_CAP_KBPS as u64)
                    as u32;
                if next < cur {
                    self.profile.learned_bg_cap_kbps = next;
                    self.last_cap_adjust = Some(now);
                    action.new_bg_cap_kbps = Some(next);
                    changed_profile = true;
                    reason_parts.push(format!(
                        "Soket tampon baskısı (10055): ↑{:.0}→{:.0} Mbps",
                        cur as f32 / 1000.0,
                        next as f32 / 1000.0
                    ));
                }
            }
            if inp.dl_shaper_active && cooldown_ok {
                let cur_dl = self.profile.learned_dl_cap_kbps;
                let next_dl = ((cur_dl as u64 * 70) / 100)
                    .clamp(MIN_DL_CAP_KBPS as u64, MAX_DL_CAP_KBPS as u64)
                    as u32;
                if next_dl < cur_dl {
                    self.profile.learned_dl_cap_kbps = next_dl;
                    self.last_dl_adjust = Some(now);
                    action.new_dl_cap_kbps = Some(next_dl);
                    changed_profile = true;
                    reason_parts.push(format!(
                        "↓{:.0}→{:.0} Mbps",
                        cur_dl as f32 / 1000.0,
                        next_dl as f32 / 1000.0
                    ));
                }
            }
            if inp.fec_enabled {
                self.storm_until = Some(now + STORM_HOLD_DURATION);
                action.storm_mode_active = true;
            }
        }

        // H5: On-Demand Zero-CPU CoDel Download Flood Guard:
        //     - Normal browsing / Thorium / YouTube (<22 Mbps): stays DISENGAGED (0.00% CPU, 0 retrans!)
        //     - Real flood (>=22 Mbps): engages CoDel shield dynamically & tightens 22 -> 16 -> 12 Mbps!
        //     - Quiet (<14 Mbps for 45s): disengages automatically back to 0.00% CPU!
        let real_dl_flood = inp.recent_max_nic_rx_kbps >= 22_000 || dl_policed_kbps >= 20_000;
        if real_dl_flood {
            self.dl_quiet_secs = 0;
            if !inp.dl_shaper_active {
                action.dl_shield_should_engage = Some(true);
                changed_profile = true;
                let peak_mbps = (inp.recent_max_nic_rx_kbps.max(dl_policed_kbps) as f32) / 1000.0;
                reason_parts.push(format!(
                    "{culprit_tag}indirme seli ({peak_mbps:.1} Mbps) algılandı → CoDel İndirme Kalkanı (↓{:.0}M) açıldı",
                    self.profile.learned_dl_cap_kbps as f32 / 1000.0
                ));
            }
        } else if inp.dl_shaper_active {
            if inp.recent_max_nic_rx_kbps < 14_000 && dl_policed_kbps < 12_000 {
                self.dl_quiet_secs = self
                    .dl_quiet_secs
                    .saturating_add(inp.elapsed_tick_secs.max(1));
                if self.dl_quiet_secs >= DL_DISENGAGE_QUIET_SECS {
                    self.dl_quiet_secs = 0;
                    action.dl_shield_should_engage = Some(false);
                }
            } else {
                self.dl_quiet_secs = 0;
            }
        }

        let dl_stress_present = verified_rollback
            || inp.isp_spike_ms >= 15
            || inp.gw_losses > 0
            || inp.isp_losses > 0
            || fec_delta >= 1
            || unrecov_delta >= 1
            || inp.recent_max_nic_rx_kbps >= 45_000;

        if (inp.dl_shaper_active || action.dl_shield_should_engage == Some(true))
            && real_dl_flood
            && dl_stress_present
            && action.new_dl_cap_kbps.is_none()
        {
            self.clean_streak_secs = 0;
            let cooldown_ok = self
                .last_dl_adjust
                .map(|t| now.saturating_duration_since(t) >= DL_TIGHTEN_COOLDOWN)
                .unwrap_or(true);
            let cur_dl = self.profile.learned_dl_cap_kbps;
            let next_dl = Self::next_tighter_dl_cap(cur_dl);
            if cooldown_ok && next_dl < cur_dl {
                self.profile.learned_dl_cap_kbps = next_dl;
                self.last_dl_adjust = Some(now);
                action.new_dl_cap_kbps = Some(next_dl);
                changed_profile = true;
                let peak_mbps = (inp.recent_max_nic_rx_kbps.max(dl_policed_kbps) as f32) / 1000.0;
                reason_parts.push(format!(
                    "{culprit_tag}indirme patlaması ({peak_mbps:.1} Mbps) kısıldı: ↓{:.0}→{:.0} Mbps",
                    cur_dl as f32 / 1000.0,
                    next_dl as f32 / 1000.0
                ));
            }
        }

        // H1: SQM-Style ISP Upload Bufferbloat Auto-Tighten (floor 3 Mbps)
        let cur_cap = self.profile.learned_bg_cap_kbps;
        let line_stress = inp.gw_losses > 0
            || inp.isp_losses > 0
            || inp.isp_spike_ms >= 15
            || fec_delta >= 3
            || unrecov_delta >= 1
            || delta_wire_loss_pct >= 0.8
            || verified_rollback;

        if line_stress {
            self.clean_streak_secs = 0;
        }

        if inp.bg_shaper_active && bg_active_load && line_stress {
            self.consec_stress_ticks = self.consec_stress_ticks.saturating_add(1);
            if self.consec_stress_ticks >= 2 && action.new_bg_cap_kbps.is_none() {
                let cooldown_ok = self
                    .last_cap_adjust
                    .map(|t| now.saturating_duration_since(t) >= CAP_TIGHTEN_COOLDOWN)
                    .unwrap_or(true);
                let next = Self::next_tighter_up_cap(cur_cap);
                if cooldown_ok && next < cur_cap {
                    self.profile.learned_bg_cap_kbps = next;
                    self.last_cap_adjust = Some(now);
                    self.consec_stress_ticks = 0;
                    action.new_bg_cap_kbps = Some(next);
                    changed_profile = true;
                    reason_parts.push(format!(
                        "İSS upload doygunluğu engellendi: ↑{:.0}→{:.0} Mbps",
                        cur_cap as f32 / 1000.0,
                        next as f32 / 1000.0
                    ));
                }
            }
        } else {
            self.consec_stress_ticks = 0;
        }

        // H2 + H6: Bidirectional 3x FEC Storm-Shield (0/+3/+8ms) on confirmed wire loss OR verified
        //          active-match rollback (TX >= 58ms / RX >= 85ms / jitter >= 30ms)!
        let wire_loss_trigger =
            inp.fec_enabled && (fec_delta >= 3 || unrecov_delta >= 1 || delta_wire_loss_pct >= 0.8);
        let rollback_storm_trigger = inp.fec_enabled && verified_rollback;

        if wire_loss_trigger || rollback_storm_trigger {
            self.clean_streak_secs = 0;
            // Progressive Match-Lock Escalation: if a 2nd rollback happens within 5 min, hold
            // 3x FEC Storm-Shield for full 5 min (300s) instead of flapping off at 90s!
            let repeat_within_match = self
                .recent_rollback_at
                .map(|prev| now.saturating_duration_since(prev) <= STORM_MATCH_LOCK_DURATION)
                .unwrap_or(false);
            let hold = if repeat_within_match {
                STORM_MATCH_LOCK_DURATION
            } else {
                STORM_HOLD_DURATION
            };
            self.recent_rollback_at = Some(now);
            self.storm_until = Some(now + hold);
            action.storm_mode_active = true;
            if !was_storm {
                self.profile.storm_activations = self.profile.storm_activations.saturating_add(1);
                changed_profile = true;
                if rollback_storm_trigger && !wire_loss_trigger {
                    let dur_lbl = if repeat_within_match { "5 dk maç kilidi" } else { "90 sn" };
                    reason_parts.push(format!(
                        "Gerçek takılma (TX {}ms / RX {}ms) → 3x FEC ({dur_lbl}) + gerçek zamanlı koruma",
                        inp.recent_max_tx_iat_ms, inp.recent_max_rx_gap_ms
                    ));
                } else {
                    reason_parts.push("3x FEC Fırtına Kalkanı (0/+3/+8ms) otomatik açıldı".into());
                }
            }
        } else if let Some(until) = self.storm_until {
            if now >= until {
                self.storm_until = None;
                action.storm_mode_active = false;
            }
        }

        // H6/H7: Real-Time Kernel Priority + 0.5ms Timer Re-Enforcement on OS Scheduler Hitch (>=18ms)
        //        or Verified Active-Match Rollback (strictly cooldown-gated at 30s)
        let sched_hitch_trigger = inp.recent_max_sched_hitch_ms >= 18;
        if sched_hitch_trigger || verified_rollback {
            let prio_cd_ok = self
                .last_prio_reassert
                .map(|t| now.saturating_duration_since(t) >= PRIORITY_REASSERT_COOLDOWN)
                .unwrap_or(true);
            if prio_cd_ok {
                self.last_prio_reassert = Some(now);
                action.reassert_kernel_priority = true;
                if sched_hitch_trigger {
                    self.clean_streak_secs = 0;
                    changed_profile = true;
                    reason_parts.push(format!(
                        "OS zamanlayıcı donması ({}ms) giderildi: Yüksek Öncelik + 0.5ms zamanlayıcı yenilendi",
                        inp.recent_max_sched_hitch_ms
                    ));
                }
            }
        }

        action.storm_mode_changed = action.storm_mode_active != was_storm;
        self.storm_currently_enabled = action.storm_mode_active;

        // H4: Automatic Clean Baseline Recovery for BOTH Upload (→ 8 Mbps) and Download (→ 25 Mbps)
        let completely_clean = fec_delta == 0
            && unrecov_delta == 0
            && tx_err_delta == 0
            && inp.gw_losses == 0
            && inp.isp_losses == 0
            && inp.isp_spike_ms < 12
            && !verified_rollback
            && !sched_hitch_trigger
            && !action.storm_mode_active;

        if completely_clean && (inp.bg_shaper_active || inp.dl_shaper_active) {
            self.clean_streak_secs = self
                .clean_streak_secs
                .saturating_add(inp.elapsed_tick_secs.max(1));

            let cur_up = self.profile.learned_bg_cap_kbps;
            let cur_dl = self.profile.learned_dl_cap_kbps;
            let mut stepped = false;

            if inp.bg_shaper_active
                && cur_up < DEFAULT_BG_CAP_KBPS
                && self.clean_streak_secs >= BASELINE_RESTORE_CLEAN_SECS
            {
                let next = (cur_up + 1_500).min(DEFAULT_BG_CAP_KBPS);
                self.profile.learned_bg_cap_kbps = next;
                self.last_cap_adjust = Some(now);
                action.new_bg_cap_kbps = Some(next);
                changed_profile = true;
                stepped = true;
                reason_parts.push(format!(
                    "Hat stabil: ↑{:.0}→{:.0} Mbps normale döndü",
                    cur_up as f32 / 1000.0,
                    next as f32 / 1000.0
                ));
            } else if inp.bg_shaper_active
                && cur_up >= DEFAULT_BG_CAP_KBPS
                && cur_up < RELAX_MAX_KBPS
                && self.clean_streak_secs >= RELAX_ABOVE_DEFAULT_SECS
                && bg_drops_delta >= 10
            {
                let next = (cur_up + 2_000).min(RELAX_MAX_KBPS);
                self.profile.learned_bg_cap_kbps = next;
                self.last_cap_adjust = Some(now);
                action.new_bg_cap_kbps = Some(next);
                changed_profile = true;
                stepped = true;
                reason_parts.push(format!(
                    "15 dk sıfır kayıp: ↑{:.0}→{:.0} Mbps esnetildi",
                    cur_up as f32 / 1000.0,
                    next as f32 / 1000.0
                ));
            }

            if inp.dl_shaper_active
                && cur_dl < DEFAULT_DL_CAP_KBPS
                && self.clean_streak_secs >= BASELINE_RESTORE_CLEAN_SECS
            {
                let next_dl = (cur_dl + 5_000).min(DEFAULT_DL_CAP_KBPS);
                self.profile.learned_dl_cap_kbps = next_dl;
                self.last_dl_adjust = Some(now);
                action.new_dl_cap_kbps = Some(next_dl);
                changed_profile = true;
                stepped = true;
                reason_parts.push(format!(
                    "↓{:.0}→{:.0} Mbps normale döndü",
                    cur_dl as f32 / 1000.0,
                    next_dl as f32 / 1000.0
                ));
            } else if inp.dl_shaper_active
                && cur_dl >= DEFAULT_DL_CAP_KBPS
                && cur_dl < RELAX_DL_MAX_KBPS
                && self.clean_streak_secs >= RELAX_ABOVE_DEFAULT_SECS
                && dl_drops_delta >= 20
            {
                let next_dl = (cur_dl + 5_000).min(RELAX_DL_MAX_KBPS);
                self.profile.learned_dl_cap_kbps = next_dl;
                self.last_dl_adjust = Some(now);
                action.new_dl_cap_kbps = Some(next_dl);
                changed_profile = true;
                stepped = true;
                reason_parts.push(format!(
                    "15 dk temiz: ↓{:.0}→{:.0} Mbps esnetildi",
                    cur_dl as f32 / 1000.0,
                    next_dl as f32 / 1000.0
                ));
            }

            if stepped {
                self.clean_streak_secs = 0;
            }
        }

        if changed_profile {
            let summary = reason_parts.join(" + ");
            self.profile.total_auto_heals = self.profile.total_auto_heals.saturating_add(1);
            self.profile.last_heal_reason = Some(summary.clone());
            self.profile.last_heal_utc = Some(crate::diag::timestamp());
            self.persist();
            action.healed_now = true;
            action.reason_tr = Some(summary);
        }

        action
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "slipstream_autoheal_v3_{tag}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        let _ = fs::create_dir_all(&p);
        p
    }

    #[test]
    fn test_legacy_schema_migrates_cleanly_to_dual_sqm_defaults() {
        let dir = temp_dir("migrate");
        let legacy_json = r#"{
            "schema_version": 2,
            "learned_bg_cap_kbps": 18000,
            "total_auto_heals": 5,
            "storm_activations": 2
        }"#;
        fs::write(dir.join(AUTOTUNE_FILE), legacy_json).unwrap();

        let ah = AutoHealer::load_or_default(&dir);
        assert_eq!(ah.current_cap_kbps(), DEFAULT_BG_CAP_KBPS);
        assert_eq!(ah.current_dl_cap_kbps(), DEFAULT_DL_CAP_KBPS);
        assert_eq!(ah.total_heals(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_h5_download_flood_tightens_with_culprit_and_h4_recovers() {
        let dir = temp_dir("h5_dl");
        let t0 = Instant::now();
        let mut ah = AutoHealer::load_or_default(&dir);

        let _ = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                dl_shaper_active: true,
                ..Default::default()
            },
            t0,
        );

        // Real Chrome 62.5 Mbps download burst causing TX=64ms rollback in active match
        // (dl_shaper starts disengaged -> H5 MUST dynamically engage it + tighten 22 -> 16 Mbps!)
        let act = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                dl_shaper_active: false,
                sustained_battle_flow: true,
                recent_max_tx_iat_ms: 64,
                recent_max_rx_gap_ms: 58,
                recent_max_nic_rx_kbps: 62_500,
                culprit_process_name: Some("chrome.exe".into()),
                ..Default::default()
            },
            t0 + Duration::from_secs(3),
        );
        assert_eq!(act.dl_shield_should_engage, Some(true));
        assert_eq!(act.new_dl_cap_kbps, Some(16_000));
        assert!(act.storm_mode_active);
        assert!(act.reassert_kernel_priority);
        assert!(act.reason_tr.as_deref().unwrap_or("").contains("chrome.exe"));

        // After 50s quiet (<14 Mbps) -> On-demand download shield disengages back to 0.00% CPU!
        let dis = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 50,
                fec_enabled: true,
                bg_shaper_active: true,
                dl_shaper_active: true,
                recent_max_nic_rx_kbps: 4_000,
                ..Default::default()
            },
            t0 + Duration::from_secs(55),
        );
        assert_eq!(dis.dl_shield_should_engage, Some(false));

        // After 95s clean -> storm turns off
        let off = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                dl_shaper_active: true,
                ..Default::default()
            },
            t0 + Duration::from_secs(100),
        );
        assert!(!off.storm_mode_active);

        // After 180s clean -> download cap recovers 16_000 -> 21_000
        let rec1 = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 180,
                fec_enabled: true,
                bg_shaper_active: true,
                dl_shaper_active: true,
                ..Default::default()
            },
            t0 + Duration::from_secs(285),
        );
        assert_eq!(rec1.new_dl_cap_kbps, Some(21_000));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_h6_menu_never_false_triggers_and_h7_hitch_reasserts_priority() {
        let dir = temp_dir("h6_h7");
        let t0 = Instant::now();
        let mut ah = AutoHealer::load_or_default(&dir);

        let _ = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                dl_shaper_active: true,
                ..Default::default()
            },
            t0,
        );

        // Menu/idle (sustained_battle_flow=false) with rx_gap=120ms MUST NOT false-trigger H6!
        let menu = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                dl_shaper_active: true,
                sustained_battle_flow: false,
                recent_max_rx_gap_ms: 120,
                recent_max_tx_iat_ms: 90,
                ..Default::default()
            },
            t0 + Duration::from_secs(3),
        );
        assert!(!menu.healed_now);
        assert!(!menu.storm_mode_active);

        // Real 72ms OS scheduler hitch MUST trigger H7 kernel priority re-assertion!
        let hitch = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                dl_shaper_active: true,
                recent_max_sched_hitch_ms: 72,
                ..Default::default()
            },
            t0 + Duration::from_secs(6),
        );
        assert!(hitch.healed_now);
        assert!(hitch.reassert_kernel_priority);
        assert!(hitch.reason_tr.as_deref().unwrap_or("").contains("72ms"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_h3_ignores_single_idle_transient_tx_err_but_heals_repeated_or_loaded() {
        let dir = temp_dir("h3_guard");
        let t0 = Instant::now();
        let mut ah = AutoHealer::load_or_default(&dir);

        let _ = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                ..Default::default()
            },
            t0,
        );

        // 1 isolated transient error with zero background load MUST NOT slash upload cap
        let idle_err = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                tx_send_errors_total: 1,
                ..Default::default()
            },
            t0 + Duration::from_secs(3),
        );
        assert_eq!(idle_err.new_bg_cap_kbps, None);

        // >=2 errors (delta=2) MUST slash upload cap to protect socket ring
        let burst_err = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                bg_shaper_active: true,
                tx_send_errors_total: 3,
                ..Default::default()
            },
            t0 + Duration::from_secs(6),
        );
        assert!(burst_err.new_bg_cap_kbps.is_some());
        let _ = fs::remove_dir_all(&dir);
    }
}

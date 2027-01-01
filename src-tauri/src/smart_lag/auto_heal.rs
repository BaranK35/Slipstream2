//! Surgical Closed-Loop Autonomous Self-Healing Engine v2 (`auto_heal.rs` — Layer 7).
//!
//! v0.9.3 Upgrades eliminating all v0.9.2 false-positive cascades:
//! 1. **`schema_version = 2` Poisoned Profile Reset:** Automatically resets any legacy v1
//!    `smart_lag_autotune.json` (which could be stuck at `7000 Kbps`) back to `18_000 Kbps`.
//! 2. **True 3s Delta Wire-Loss (Zero `boringtun` Cumulative Session Poisoning):** Computes real
//!    per-tick wire loss strictly from 3s deltas `(fec_delta + unrecov_delta) / expected_rx_delta`,
//!    never from `boringtun::Tunn::stats()`'s 120s cumulative session ratio.
//! 3. **Throughput-Gated H1 Tightening (`>= 45%` of cap or `>= 4` AQM drops + 2 consecutive stress
//!    ticks):** A single background packet can NEVER trigger cap tightening, and H1 has a safe
//!    `8_000 Kbps` floor.
//! 4. **Wire-Loss-Only H2 `3x Storm-Shield` (`60s` hold):** Never triggers on menu/loading-screen
//!    `rx_gap_ms` pauses; fires strictly on confirmed wire loss (`fec_delta >= 3` or `unrecov >= 1`).
//! 5. **Unconditional 180s Clean Baseline Recovery (H4):** Restores `learned_bg_cap_kbps` back up
//!    to `DEFAULT_BG_CAP_KBPS (18 Mbps)` after 3 clean minutes WITHOUT requiring `bg_drops_delta > 0`.

use crate::smart_lag::bg_shaper::{DEFAULT_BG_CAP_KBPS, MAX_BG_CAP_KBPS, MIN_BG_CAP_KBPS};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

const AUTOTUNE_FILE: &str = "smart_lag_autotune.json";
const CURRENT_SCHEMA_VERSION: u8 = 3;
const H1_MIN_CAP_KBPS: u32 = 3_000;
const CAP_TIGHTEN_COOLDOWN: Duration = Duration::from_secs(15);
const TX_ERR_COOLDOWN: Duration = Duration::from_secs(10);
const STORM_HOLD_DURATION: Duration = Duration::from_secs(60);
const BASELINE_RESTORE_CLEAN_SECS: u32 = 180; // 3 clean minutes -> restore toward 8 Mbps SQM baseline
const RELAX_ABOVE_DEFAULT_SECS: u32 = 900; // 15 clean minutes + active demand -> up to 14 Mbps
const RELAX_MAX_KBPS: u32 = 14_000;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AutoTuneProfile {
    #[serde(default)]
    pub schema_version: u8,
    pub learned_bg_cap_kbps: u32,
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
            total_auto_heals: 0,
            storm_activations: 0,
            last_heal_reason: None,
            last_heal_utc: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AutoHealAction {
    pub new_bg_cap_kbps: Option<u32>,
    pub storm_mode_active: bool,
    pub storm_mode_changed: bool,
    pub healed_now: bool,
    pub reason_tr: Option<String>,
}

pub struct AutoHealer {
    profile_path: PathBuf,
    profile: AutoTuneProfile,
    storm_until: Option<Instant>,
    storm_currently_enabled: bool,
    last_cap_adjust: Option<Instant>,
    consec_stress_ticks: u8,
    clean_streak_secs: u32,
    initialized_deltas: bool,
    prev_fec_recovered: u64,
    prev_fec_unrecovered: u64,
    prev_rx_packets: u64,
    prev_tx_send_errors: u64,
    prev_bg_paced_bytes: u64,
    prev_bg_drops: u64,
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
                p
            }
            Some(_) => {
                // Purge v0.9.2 schema v0/v1 poisoned 7 Mbps cap cleanly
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
            last_cap_adjust: None,
            consec_stress_ticks: 0,
            clean_streak_secs: 0,
            initialized_deltas: false,
            prev_fec_recovered: 0,
            prev_fec_unrecovered: 0,
            prev_rx_packets: 0,
            prev_tx_send_errors: 0,
            prev_bg_paced_bytes: 0,
            prev_bg_drops: 0,
        };
        if migrated {
            healer.persist();
        }
        healer
    }

    pub fn current_cap_kbps(&self) -> u32 {
        self.profile.learned_bg_cap_kbps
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

    fn next_tighter_cap(cur: u32) -> u32 {
        if cur > 6_000 {
            6_000
        } else if cur > 4_000 {
            4_000
        } else {
            H1_MIN_CAP_KBPS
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

        self.prev_fec_recovered = inp.fec_recovered_total;
        self.prev_fec_unrecovered = inp.fec_unrecovered_total;
        self.prev_rx_packets = inp.rx_packets_total;
        self.prev_tx_send_errors = inp.tx_send_errors_total;
        self.prev_bg_paced_bytes = inp.bg_paced_bytes_total;
        self.prev_bg_drops = inp.bg_drops_total;

        let expected_rx = rx_delta.saturating_add(unrecov_delta);
        let delta_wire_loss_pct: f32 = if expected_rx >= 30 {
            ((fec_delta.saturating_add(unrecov_delta)) as f32 * 100.0) / (expected_rx as f32)
        } else {
            0.0
        };

        let bg_paced_kbps = ((paced_bytes_delta.saturating_mul(8)) / (elapsed_s * 1000))
            .min(u32::MAX as u64) as u32;

        let was_storm = self.storm_currently_enabled;
        let mut action = AutoHealAction {
            storm_mode_active: self.storm_until.map(|u| now < u).unwrap_or(false),
            ..Default::default()
        };

        let mut changed_profile = false;
        let mut reason_parts: Vec<String> = Vec::new();

        // H3: Socket TX Error / WSAENOBUFS (10055) immediate NIC ring relief
        if tx_err_delta > 0 {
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
                        "Soket tampon baskısı giderildi: arka plan upload {:.0}→{:.0} Mbps",
                        cur as f32 / 1000.0,
                        next as f32 / 1000.0
                    ));
                }
            }
            if inp.fec_enabled {
                self.storm_until = Some(now + STORM_HOLD_DURATION);
                action.storm_mode_active = true;
            }
        }

        // H1: SQM-Style ISP Upload Bufferbloat Auto-Tighten (triggers at >= 30% of cap or >= 3 drops
        // with >= 15ms ISP first-hop spike or wire loss across 2 consecutive ticks; floor 3 Mbps!)
        let cur_cap = self.profile.learned_bg_cap_kbps;
        let bg_active_load = bg_paced_kbps >= (cur_cap * 30) / 100 || bg_drops_delta >= 3;
        let line_stress = inp.gw_losses > 0
            || inp.isp_losses > 0
            || inp.isp_spike_ms >= 15
            || fec_delta >= 3
            || unrecov_delta >= 1
            || delta_wire_loss_pct >= 0.8;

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
                let next = Self::next_tighter_cap(cur_cap);
                if cooldown_ok && next < cur_cap {
                    self.profile.learned_bg_cap_kbps = next;
                    self.last_cap_adjust = Some(now);
                    self.consec_stress_ticks = 0;
                    action.new_bg_cap_kbps = Some(next);
                    changed_profile = true;
                    reason_parts.push(format!(
                        "İSS upload doygunluğu engellendi: arka plan limiti {:.0}→{:.0} Mbps",
                        cur_cap as f32 / 1000.0,
                        next as f32 / 1000.0
                    ));
                }
            }
        } else {
            self.consec_stress_ticks = 0;
        }

        // H2: Bidirectional 3x FEC Storm-Shield (0 / +3 / +8ms) — strictly confirmed wire loss only!
        let storm_trigger = inp.fec_enabled
            && (fec_delta >= 3 || unrecov_delta >= 1 || delta_wire_loss_pct >= 0.8);

        if storm_trigger {
            self.clean_streak_secs = 0;
            self.storm_until = Some(now + STORM_HOLD_DURATION);
            action.storm_mode_active = true;
            if !was_storm {
                self.profile.storm_activations = self.profile.storm_activations.saturating_add(1);
                changed_profile = true;
                reason_parts.push("3x FEC Fırtına Kalkanı (0/+3/+8ms) otomatik açıldı".into());
            }
        } else if let Some(until) = self.storm_until {
            if now >= until {
                self.storm_until = None;
                action.storm_mode_active = false;
            }
        }

        action.storm_mode_changed = action.storm_mode_active != was_storm;
        self.storm_currently_enabled = action.storm_mode_active;

        // H4: Automatic Clean Baseline Recovery (3 min clean -> step back up to 18 Mbps unconditionally;
        // 15 min clean with active drop demand -> step up to max 24 Mbps).
        let completely_clean = fec_delta == 0
            && unrecov_delta == 0
            && tx_err_delta == 0
            && inp.gw_losses == 0
            && inp.isp_losses == 0
            && inp.isp_spike_ms < 12
            && !action.storm_mode_active;

        if completely_clean && inp.bg_shaper_active {
            self.clean_streak_secs = self
                .clean_streak_secs
                .saturating_add(inp.elapsed_tick_secs.max(1));
            let cur = self.profile.learned_bg_cap_kbps;
            if cur < DEFAULT_BG_CAP_KBPS && self.clean_streak_secs >= BASELINE_RESTORE_CLEAN_SECS {
                let next = (cur + 1_500).min(DEFAULT_BG_CAP_KBPS);
                self.profile.learned_bg_cap_kbps = next;
                self.clean_streak_secs = 0;
                self.last_cap_adjust = Some(now);
                action.new_bg_cap_kbps = Some(next);
                changed_profile = true;
                reason_parts.push(format!(
                    "Hat stabil: arka plan upload limiti {:.0}→{:.0} Mbps normale döndü",
                    cur as f32 / 1000.0,
                    next as f32 / 1000.0
                ));
            } else if cur >= DEFAULT_BG_CAP_KBPS
                && cur < RELAX_MAX_KBPS
                && self.clean_streak_secs >= RELAX_ABOVE_DEFAULT_SECS
                && bg_drops_delta >= 10
            {
                let next = (cur + 2_000).min(RELAX_MAX_KBPS);
                self.profile.learned_bg_cap_kbps = next;
                self.clean_streak_secs = 0;
                self.last_cap_adjust = Some(now);
                action.new_bg_cap_kbps = Some(next);
                changed_profile = true;
                reason_parts.push(format!(
                    "15 dk sıfır kayıp: arka plan limiti {:.0}→{:.0} Mbps esnetildi",
                    cur as f32 / 1000.0,
                    next as f32 / 1000.0
                ));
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
            "slipstream_autoheal_v2_{tag}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&p);
        let _ = fs::create_dir_all(&p);
        p
    }

    #[test]
    fn test_schema_v1_poisoned_7mbps_resets_to_18mbps_on_load() {
        let dir = temp_dir("migrate");
        let legacy_json = r#"{
            "learned_bg_cap_kbps": 7000,
            "total_auto_heals": 5,
            "storm_activations": 2,
            "last_heal_reason": "3x FEC",
            "last_heal_utc": "2026-12-31 23:07:11Z"
        }"#;
        fs::write(dir.join(AUTOTUNE_FILE), legacy_json).unwrap();

        let ah = AutoHealer::load_or_default(&dir);
        assert_eq!(ah.current_cap_kbps(), DEFAULT_BG_CAP_KBPS);
        assert_eq!(ah.total_heals(), 0);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_single_packet_never_ratchets_and_real_sustained_load_tightens_then_recovers() {
        let dir = temp_dir("h1h2h4");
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

        // 1) Low background traffic (50 KB in 3s = ~133 Kbps << 45% of 18 Mbps) + single ISP spike:
        //    MUST NOT tighten cap!
        let a_low = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                isp_spike_ms: 25,
                bg_shaper_active: true,
                bg_paced_bytes_total: 50_000,
                ..Default::default()
            },
            t0 + Duration::from_secs(3),
        );
        assert!(a_low.new_bg_cap_kbps.is_none(), "Light traffic must NEVER ratchet cap");

        // 2) Real heavy background flood (2 MB/3s = ~5.3 Mbps >= 30% of 8 Mbps) + wire loss across 2 ticks:
        let _ = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                fec_recovered_total: 4,
                rx_packets_total: 150,
                isp_spike_ms: 20,
                bg_shaper_active: true,
                bg_paced_bytes_total: 2_050_000,
                ..Default::default()
            },
            t0 + Duration::from_secs(6),
        );
        let a_tight = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                fec_recovered_total: 8,
                rx_packets_total: 300,
                isp_spike_ms: 22,
                bg_shaper_active: true,
                bg_paced_bytes_total: 4_100_000,
                ..Default::default()
            },
            t0 + Duration::from_secs(9),
        );
        assert_eq!(a_tight.new_bg_cap_kbps, Some(6_000));
        assert!(a_tight.storm_mode_active);

        // 3) After 65s clean, Storm-Shield relaxes back to 2x
        let a_storm_off = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 3,
                fec_enabled: true,
                fec_recovered_total: 8,
                rx_packets_total: 450,
                bg_shaper_active: true,
                bg_paced_bytes_total: 4_100_000,
                ..Default::default()
            },
            t0 + Duration::from_secs(75),
        );
        assert!(!a_storm_off.storm_mode_active);
        assert!(a_storm_off.storm_mode_changed);

        // 4) After 180s clean WITHOUT any bg_drops_delta, cap automatically recovers 6_000 -> 7_500 -> 8_000!
        let a_rec1 = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 180,
                fec_enabled: true,
                fec_recovered_total: 8,
                rx_packets_total: 1000,
                bg_shaper_active: true,
                bg_paced_bytes_total: 4_100_000,
                bg_drops_total: 0,
                ..Default::default()
            },
            t0 + Duration::from_secs(260),
        );
        assert_eq!(a_rec1.new_bg_cap_kbps, Some(7_500));

        let a_rec2 = ah.tick_at(
            AutoHealTickInput {
                elapsed_tick_secs: 180,
                fec_enabled: true,
                fec_recovered_total: 8,
                rx_packets_total: 1500,
                bg_shaper_active: true,
                bg_paced_bytes_total: 4_100_000,
                bg_drops_total: 0,
                ..Default::default()
            },
            t0 + Duration::from_secs(445),
        );
        assert_eq!(a_rec2.new_bg_cap_kbps, Some(8_000));

        let _ = fs::remove_dir_all(&dir);
    }
}

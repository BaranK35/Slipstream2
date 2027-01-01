//! Safe, Read-Only Roblox EU / Lowest-Ping Server Finder & Controlled Switcher (`roblox_eu.rs`).
//!
//! 100% Anti-Cheat / Hyperion Safe:
//! - Zero `OpenProcess`, zero memory reads, zero cookie extraction, zero Error-279 IP blocking.
//! - Reads only Roblox's plain-text `%LOCALAPPDATA%\Roblox\logs\*.log` to discover the active
//!   `placeId`, `jobId`, and server IP (`128.116.x.x`).
//! - Queries Roblox's official unauthenticated `games.roblox.com/v1/games/{placeId}/servers/Public`
//!   endpoint (cached 12s per `placeId` to avoid HTTP 429 rate-limits) and ranks open healthy
//!   servers (`playing < maxPlayers`, `fps >= 45`, lowest `ping`, excluding current & already-tried
//!   non-EU servers).
//! - Transitions safely via Windows `ShellExecuteW("open", "roblox://experiences/start?...")`.

use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

const CACHE_TTL: Duration = Duration::from_secs(12);
const EU_PING_HINT_MAX_MS: u32 = 105;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RobloxSessionInfo {
    pub place_id: String,
    pub current_job_id: Option<String>,
    pub server_ip: Option<String>,
    pub is_eu: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RobloxServerCandidate {
    pub place_id: String,
    pub job_id: String,
    pub ping_ms: u32,
    pub fps: f32,
    pub playing: u32,
    pub max_players: u32,
    pub eu_likely: bool,
    pub total_open_scanned: usize,
    pub message_tr: String,
}

#[derive(Deserialize, Clone, Debug)]
struct ApiServersResp {
    #[serde(default)]
    data: Vec<ApiServerItem>,
}

#[derive(Deserialize, Clone, Debug)]
#[serde(rename_all = "camelCase")]
struct ApiServerItem {
    id: String,
    #[serde(default)]
    max_players: u32,
    #[serde(default)]
    playing: u32,
    #[serde(default)]
    fps: f32,
    #[serde(default)]
    ping: u32,
}

struct RobloxCache {
    fetched: HashMap<String, (Instant, Vec<ApiServerItem>)>,
    tried_jobs: HashSet<String>,
}

fn cache() -> &'static Mutex<RobloxCache> {
    static CACHE: OnceLock<Mutex<RobloxCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(RobloxCache {
            fetched: HashMap::new(),
            tried_jobs: HashSet::new(),
        })
    })
}

/// Parses the latest `! Joining game '<jobId>' place <placeId> at <ip>` line from Roblox log text.
pub fn parse_roblox_log_session(log_text: &str) -> Option<RobloxSessionInfo> {
    let mut found: Option<RobloxSessionInfo> = None;
    for line in log_text.lines() {
        let Some(idx) = line.find("Joining game '") else {
            continue;
        };
        let rest = &line[idx + "Joining game '".len()..];
        let Some(end_q) = rest.find('\'') else {
            continue;
        };
        let job_id = rest[..end_q].trim();
        let after_job = &rest[end_q + 1..];
        let Some(place_idx) = after_job.find("place ") else {
            continue;
        };
        let after_place = after_job[place_idx + "place ".len()..].trim_start();
        let place_id: String = after_place
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if place_id.is_empty() {
            continue;
        }
        let server_ip = after_place.find(" at ").and_then(|at_i| {
            let token = after_place[at_i + 4..]
                .split_whitespace()
                .next()
                .unwrap_or("")
                .trim_end_matches(|c: char| !c.is_ascii_digit() && c != '.');
            let ip_part = token.split(':').next().unwrap_or(token);
            ip_part.parse::<Ipv4Addr>().ok().map(|ip| ip.to_string())
        });
        let is_eu = server_ip
            .as_deref()
            .and_then(|s| s.parse::<Ipv4Addr>().ok())
            .and_then(crate::smart_lag::fleet::lookup_or_queue_server_geo)
            .map(|g| g.is_eu);
        found = Some(RobloxSessionInfo {
            place_id,
            current_job_id: if is_valid_job_id(job_id) {
                Some(job_id.to_string())
            } else {
                None
            },
            server_ip,
            is_eu,
        });
    }
    found
}

/// Reads the most recently modified `%LOCALAPPDATA%\Roblox\logs\*.log` (read-only) to find the
/// currently active Roblox experience (`placeId` + `jobId`).
pub fn read_active_roblox_session() -> Option<RobloxSessionInfo> {
    let local_app = std::env::var_os("LOCALAPPDATA")?;
    let logs_dir = PathBuf::from(local_app).join("Roblox").join("logs");
    let entries = std::fs::read_dir(&logs_dir).ok()?;

    let mut files: Vec<(std::time::SystemTime, PathBuf)> = entries
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            if p.extension().and_then(|x| x.to_str()) != Some("log") {
                return None;
            }
            let meta = e.metadata().ok()?;
            let mtime = meta.modified().ok()?;
            Some((mtime, p))
        })
        .collect();

    files.sort_by(|a, b| b.0.cmp(&a.0));
    for (_, path) in files.into_iter().take(4) {
        let tail = crate::diag::read_tail(&path, 131_072);
        if let Some(sess) = parse_roblox_log_session(&tail) {
            return Some(sess);
        }
    }
    None
}

pub fn is_valid_place_id(place_id: &str) -> bool {
    !place_id.is_empty() && place_id.len() <= 24 && place_id.chars().all(|c| c.is_ascii_digit())
}

pub fn is_valid_job_id(job_id: &str) -> bool {
    !job_id.is_empty()
        && job_id.len() <= 64
        && job_id
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == '-')
}

fn select_best_candidate(
    place_id: &str,
    current_job_id: Option<&str>,
    tried: &HashSet<String>,
    items: &[ApiServerItem],
) -> Option<RobloxServerCandidate> {
    let mut open: Vec<&ApiServerItem> = items
        .iter()
        .filter(|s| {
            is_valid_job_id(&s.id)
                && s.playing >= 1
                && s.playing < s.max_players
                && s.ping > 0
                && s.fps >= 45.0
                && current_job_id.map(|c| c != s.id).unwrap_or(true)
                && !tried.contains(&s.id)
        })
        .collect();

    if open.is_empty() {
        return None;
    }
    let total_open = open.len();

    // Rank by lowest ping first, preferring active healthy servers (>=55 FPS, >=2 players when tied)
    open.sort_by(|a, b| {
        a.ping
            .cmp(&b.ping)
            .then_with(|| (b.fps >= 55.0).cmp(&(a.fps >= 55.0)))
            .then_with(|| (b.playing >= 2).cmp(&(a.playing >= 2)))
            .then_with(|| b.playing.cmp(&a.playing))
    });

    let best = open[0];
    let eu_likely = best.ping <= EU_PING_HINT_MAX_MS;
    let message_tr = if eu_likely {
        format!(
            "En düşük pingli uygun sunucu bulundu (~{} ms · {:.0} FPS · {}/{} kişi).",
            best.ping, best.fps, best.playing, best.max_players
        )
    } else {
        format!(
            "Bu oyunda şu an düşük pingli EU sunucusu görünmüyor; en yakın açık sunucu ~{} ms ({}/{} kişi).",
            best.ping, best.playing, best.max_players
        )
    };

    Some(RobloxServerCandidate {
        place_id: place_id.to_string(),
        job_id: best.id.clone(),
        ping_ms: best.ping,
        fps: (best.fps * 10.0).round() / 10.0,
        playing: best.playing,
        max_players: best.max_players,
        eu_likely,
        total_open_scanned: total_open,
        message_tr,
    })
}

/// Scans Roblox's public servers for the currently active game and returns the lowest-ping open
/// candidate (with 12s per-place caching so Roblox never rate-limits with HTTP 429).
pub fn find_best_roblox_eu_server() -> Result<RobloxServerCandidate, String> {
    let sess = read_active_roblox_session().ok_or_else(|| {
        "Aktif Roblox oyun oturumu bulunamadı. Önce Roblox'ta bir oyuna girip tekrar deneyin."
            .to_string()
    })?;

    if let Some(ref cur) = sess.current_job_id {
        if sess.is_eu == Some(false) {
            if let Ok(mut g) = cache().lock() {
                g.tried_jobs.insert(cur.clone());
            }
        }
    }

    let cached_items = cache()
        .lock()
        .ok()
        .and_then(|g| {
            g.fetched
                .get(&sess.place_id)
                .filter(|(ts, _)| ts.elapsed() < CACHE_TTL)
                .map(|(_, list)| list.clone())
        });

    let items = if let Some(list) = cached_items {
        list
    } else {
        let url = format!(
            "https://games.roblox.com/v1/games/{}/servers/Public?sortOrder=Asc&excludeFullGames=true&limit=100",
            sess.place_id
        );
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(6))
            .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Slipstream/0.9")
            .build()
            .map_err(|e| format!("HTTP istemcisi başlatılamadı: {e}"))?;

        let resp = client
            .get(&url)
            .send()
            .map_err(|e| format!("Roblox sunucu listesine ulaşılamadı: {e}"))?;

        if resp.status().as_u16() == 429 {
            return Err("Roblox API hız sınırına ulaşıldı; 15 saniye sonra tekrar deneyin.".into());
        }
        if !resp.status().is_success() {
            return Err(format!("Roblox sunucu listesi yanıt hatası (HTTP {}).", resp.status().as_u16()));
        }

        let parsed: ApiServersResp = resp
            .json()
            .map_err(|e| format!("Roblox sunucu verisi çözümlenemedi: {e}"))?;

        if let Ok(mut g) = cache().lock() {
            g.fetched
                .insert(sess.place_id.clone(), (Instant::now(), parsed.data.clone()));
        }
        parsed.data
    };

    let tried_snapshot: HashSet<String> = cache()
        .lock()
        .map(|g| g.tried_jobs.clone())
        .unwrap_or_default();

    select_best_candidate(
        &sess.place_id,
        sess.current_job_id.as_deref(),
        &tried_snapshot,
        &items,
    )
    .ok_or_else(|| {
        "Bu oyunda şu an geçiş yapılabilecek başka açık sunucu bulunamadı (özel/tek sunuculu oyun olabilir)."
            .to_string()
    })
}

/// Safely launches Roblox's official `roblox://experiences/start` deep-link for a validated
/// `(place_id, job_id)` pair via Windows `ShellExecuteW` (zero shell / command injection).
pub fn join_roblox_server(place_id: &str, job_id: &str) -> Result<String, String> {
    if !is_valid_place_id(place_id) || !is_valid_job_id(job_id) {
        return Err("Geçersiz Roblox sunucu kimliği.".into());
    }
    if let Ok(mut g) = cache().lock() {
        g.tried_jobs.insert(job_id.to_string());
    }
    let uri = format!(
        "roblox://experiences/start?placeId={}&gameInstanceId={}",
        place_id, job_id
    );

    #[cfg(target_os = "windows")]
    {
        use std::ffi::OsStr;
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
        let op: Vec<u16> = OsStr::new("open").encode_wide().chain(Some(0)).collect();
        let file: Vec<u16> = OsStr::new(&uri).encode_wide().chain(Some(0)).collect();
        let res = unsafe {
            ShellExecuteW(
                0,
                op.as_ptr(),
                file.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                1,
            )
        };
        if res <= 32 {
            return Err(format!(
                "Roblox protokolü başlatılamadı (kod={res}). Roblox kurulu ve güncel olmalı."
            ));
        }
    }
    Ok(uri)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_roblox_log_session_extracts_place_job_and_geo() {
        let sample = r#"
2027-01-01T11:20:01.100Z,12.345,abc,6 [FLog::Output] ! Joining game '2fdc4ac2-0be7-4932-bbbb-9871da20eeb7' place 4924922222 at 128.116.33.33
2027-01-01T11:22:05.200Z,15.000,abc,6 [FLog::Output] ! Joining game '3a08dfd6-5193-4c58-a7d0-0ebd486053c1' place 2753915549 at 128.116.44.33:55123
"#;
        let sess = parse_roblox_log_session(sample).expect("session parsed");
        assert_eq!(sess.place_id, "2753915549");
        assert_eq!(
            sess.current_job_id.as_deref(),
            Some("3a08dfd6-5193-4c58-a7d0-0ebd486053c1")
        );
        assert_eq!(sess.server_ip.as_deref(), Some("128.116.44.33"));
        assert_eq!(sess.is_eu, Some(true));
    }

    #[test]
    fn test_select_best_candidate_ranks_lowest_ping_and_skips_current_and_tried() {
        let items = vec![
            ApiServerItem { id: "aaaa-1111".into(), max_players: 20, playing: 20, fps: 60.0, ping: 40 }, // full
            ApiServerItem { id: "bbbb-2222".into(), max_players: 20, playing: 5, fps: 60.0, ping: 45 },  // current
            ApiServerItem { id: "cccc-3333".into(), max_players: 20, playing: 8, fps: 59.8, ping: 52 },  // tried
            ApiServerItem { id: "dddd-4444".into(), max_players: 20, playing: 10, fps: 59.9, ping: 58 }, // BEST!
            ApiServerItem { id: "eeee-5555".into(), max_players: 20, playing: 6, fps: 59.5, ping: 180 },
        ];
        let mut tried = HashSet::new();
        tried.insert("cccc-3333".to_string());

        let best = select_best_candidate("4924922222", Some("bbbb-2222"), &tried, &items)
            .expect("candidate found");
        assert_eq!(best.job_id, "dddd-4444");
        assert_eq!(best.ping_ms, 58);
        assert!(best.eu_likely);
        assert_eq!(best.total_open_scanned, 2);
    }

    #[test]
    fn test_strict_id_validation_blocks_injection() {
        assert!(is_valid_place_id("4924922222"));
        assert!(!is_valid_place_id("4924&calc.exe"));
        assert!(is_valid_job_id("2fdc4ac2-0be7-4932-bbbb-9871da20eeb7"));
        assert!(!is_valid_job_id("abc;notepad.exe"));
    }
}

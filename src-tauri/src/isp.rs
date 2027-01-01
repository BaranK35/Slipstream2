//! Desync strategies and ISP presets with dynamic remote strategy update capability.
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    fs,
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Serialize, Clone, Debug)]
pub struct Strategy {
    pub id: &'static str,
    pub name: &'static str,
    pub tls: &'static [&'static str],
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DynamicStrategy {
    pub id: String,
    pub name: String,
    pub tls: Vec<String>,
}

pub const STRATEGIES: &[Strategy] = &[
    Strategy {
        id: "fake-split-ttl4",
        name: "Fake + Split2 (TTL 4 - Evrensel En Yüksek Uyum)",
        tls: &["--dpi-desync=fake,split2", "--dpi-desync-split-pos=2", "--dpi-desync-ttl=4"],
    },
    Strategy {
        id: "fake-split-md5sig",
        name: "Fake + Split2 (md5sig - Alternatif)",
        tls: &["--dpi-desync=fake,split2", "--dpi-desync-split-pos=2", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "fake-split-seqovl",
        name: "Fake + Split2 + SeqOvl (Sıra Çakışması - Modern Sansür Aşıcı)",
        tls: &["--dpi-desync=fake,split2", "--dpi-desync-split-pos=2", "--dpi-desync-split-seqovl=1", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "fake-split-badsum",
        name: "Fake + Split2 (badsum - Hatalı Checksum Evasion)",
        tls: &["--dpi-desync=fake,split2", "--dpi-desync-split-pos=2", "--dpi-desync-fooling=badsum"],
    },
    Strategy {
        id: "fake-disorder-badsum",
        name: "Fake + Disorder2 (badsum - Paket Sıralama)",
        tls: &["--dpi-desync=fake,disorder2", "--dpi-desync-split-pos=2", "--dpi-desync-fooling=badsum"],
    },
    Strategy {
        id: "fake-split-pos1",
        name: "Fake + Split2 (Split pos 1 + md5sig)",
        tls: &["--dpi-desync=fake,split2", "--dpi-desync-split-pos=1", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "fake-disorder-md5sig",
        name: "Fake + Disorder2 (md5sig - Sıra Değiştirme)",
        tls: &["--dpi-desync=fake,disorder2", "--dpi-desync-split-pos=2", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "fake-seqovl-badsum",
        name: "Fake + Split + SeqOvl (badsum - İleri Düzey)",
        tls: &["--dpi-desync=fake,split2", "--dpi-desync-split-pos=2", "--dpi-desync-split-seqovl=2", "--dpi-desync-fooling=badsum"],
    },
    Strategy {
        id: "fake-autottl",
        name: "Fake packet (Auto TTL + md5sig)",
        tls: &["--dpi-desync=fake", "--dpi-desync-autottl=2", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "fake-ttl4",
        name: "Fake packet (TTL 4 + md5sig)",
        tls: &["--dpi-desync=fake", "--dpi-desync-ttl=4", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "fake-ttl3",
        name: "Fake packet (TTL 3 + md5sig)",
        tls: &["--dpi-desync=fake", "--dpi-desync-ttl=3", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "multisplit-pos2",
        name: "Multi-Split (Split pos 2)",
        tls: &["--dpi-desync=multisplit", "--dpi-desync-split-pos=2"],
    },
    Strategy {
        id: "multidisorder-seqovl",
        name: "Multi-Disorder (Sıra bozma + çakışma)",
        tls: &["--dpi-desync=multidisorder", "--dpi-desync-split-pos=2", "--dpi-desync-split-seqovl=1"],
    },
    Strategy {
        id: "syndata-fake",
        name: "SYN Data + Fake (md5sig - El Sıkışma Atlatma)",
        tls: &["--dpi-desync=syndata,fake", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "ipfrag2-split",
        name: "IP Frag2 + Split (IP Katmanı Parçalama)",
        tls: &["--dpi-desync=ipfrag2,split2", "--dpi-desync-split-pos=24"],
    },
    Strategy {
        id: "fake-multisplit",
        name: "Fake + MultiSplit (md5sig - Çoklu Bölme)",
        tls: &["--dpi-desync=fake,multisplit", "--dpi-desync-split-pos=2", "--dpi-desync-fooling=md5sig"],
    },
    Strategy {
        id: "fake-ttl4-badseq",
        name: "Fake packet (TTL 4 + badseq - Alternatif)",
        tls: &["--dpi-desync=fake", "--dpi-desync-ttl=4", "--dpi-desync-fooling=badseq"],
    },
    Strategy {
        id: "fake-ttl3-badseq",
        name: "Fake packet (TTL 3 + badseq - Alternatif)",
        tls: &["--dpi-desync=fake", "--dpi-desync-ttl=3", "--dpi-desync-fooling=badseq"],
    },
];

#[derive(Serialize, Clone, Debug)]
pub struct Isp {
    pub id: &'static str,
    pub name: &'static str,
    pub order: &'static [&'static str],
}

pub const ISPS: &[Isp] = &[
    Isp {
        id: "turk-telekom",
        name: "Türk Telekom",
        order: &[
            "fake-split-ttl4",
            "fake-split-md5sig",
            "fake-multisplit",
            "fake-split-badsum",
            "fake-split-pos1",
            "fake-disorder-md5sig",
            "fake-autottl",
            "fake-ttl4",
            "multisplit-pos2",
            "fake-split-seqovl",
        ],
    },
    Isp {
        id: "turkcell",
        name: "Turkcell Superonline",
        order: &[
            "fake-split-ttl4",
            "fake-split-badsum",
            "fake-split-seqovl",
            "fake-split-md5sig",
            "fake-split-pos1",
            "fake-disorder-badsum",
            "fake-ttl3",
            "fake-autottl",
            "multisplit-pos2",
        ],
    },
    Isp {
        id: "vodafone-tr",
        name: "Vodafone Türkiye",
        order: &[
            "fake-split-ttl4",
            "fake-split-md5sig",
            "fake-split-seqovl",
            "fake-split-badsum",
            "fake-split-pos1",
            "fake-ttl4",
            "fake-autottl",
            "multisplit-pos2",
        ],
    },
    Isp {
        id: "turknet",
        name: "TurkNet",
        order: &[
            "fake-split-ttl4",
            "fake-split-md5sig",
            "fake-split-seqovl",
            "fake-split-badsum",
            "fake-split-pos1",
            "fake-ttl4",
            "multisplit-pos2",
            "fake-autottl",
        ],
    },
    Isp {
        id: "other",
        name: "Diğer / Otomatik",
        order: &[
            "fake-split-ttl4",
            "fake-split-md5sig",
            "fake-split-seqovl",
            "fake-split-badsum",
            "fake-split-pos1",
            "fake-disorder-md5sig",
            "fake-autottl",
            "fake-ttl4",
        ],
    },
];

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct RemoteIspUpdates {
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub dynamic_strategies: Vec<DynamicStrategy>,
    #[serde(default)]
    pub custom_isp_orders: HashMap<String, Vec<String>>,
}

/// Returns ordered strategy IDs for the given ISP.
#[allow(dead_code)]
pub fn order(isp: &str) -> Vec<&'static str> {
    let mut v: Vec<&'static str> = ISPS
        .iter()
        .find(|i| i.id == isp)
        .unwrap_or(&ISPS[ISPS.len() - 1])
        .order
        .to_vec();

    for s in STRATEGIES {
        if !v.contains(&s.id) {
            v.push(s.id);
        }
    }
    v
}

/// Finds a strategy definition by its identifier. Falls back to default first strategy.
#[allow(dead_code)]
pub fn strategy(id: &str) -> &'static Strategy {
    STRATEGIES.iter().find(|s| s.id == id).unwrap_or(&STRATEGIES[0])
}

/// Loads cached remote ISP rules from local config dir if available.
pub fn load_cached_updates(dir: &Path) -> Option<RemoteIspUpdates> {
    let path = dir.join("isp_updates.json");
    if path.exists() {
        if let Ok(content) = fs::read_to_string(path) {
            return serde_json::from_str(&content).ok();
        }
    }
    None
}

/// Saves remote ISP updates to local cache.
pub fn save_cached_updates(dir: &Path, updates: &RemoteIspUpdates) -> Result<(), String> {
    let path = dir.join("isp_updates.json");
    let json = serde_json::to_string_pretty(updates).map_err(|e| e.to_string())?;
    fs::write(path, json).map_err(|e| e.to_string())
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct StrategyDef {
    pub id: String,
    pub name: String,
    pub tls: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct IspDef {
    pub id: String,
    pub name: String,
    pub order: Vec<String>,
}

/// Returns all strategies combining static built-in strategies and any dynamic ones from cache.
pub fn get_all_strategies(dir: Option<&Path>) -> Vec<StrategyDef> {
    let mut list: Vec<StrategyDef> = STRATEGIES
        .iter()
        .map(|s| StrategyDef {
            id: s.id.to_string(),
            name: s.name.to_string(),
            tls: s.tls.iter().map(|&x| x.to_string()).collect(),
        })
        .collect();

    if let Some(d) = dir {
        if let Some(updates) = load_cached_updates(d) {
            for dyn_s in updates.dynamic_strategies {
                if let Some(existing) = list.iter_mut().find(|s| s.id == dyn_s.id) {
                    existing.name = dyn_s.name;
                    existing.tls = dyn_s.tls;
                } else {
                    list.push(StrategyDef {
                        id: dyn_s.id,
                        name: dyn_s.name,
                        tls: dyn_s.tls,
                    });
                }
            }
        }
    }

    list
}

/// Returns all ISP presets, updated with dynamic custom orders if available.
pub fn get_all_isps(dir: Option<&Path>) -> Vec<IspDef> {
    ISPS.iter()
        .map(|isp| IspDef {
            id: isp.id.to_string(),
            name: isp.name.to_string(),
            order: order_with_updates(isp.id, dir),
        })
        .collect()
}

/// Resolves TLS desync arguments for the given strategy ID, checking dynamic updates first.
pub fn resolve_strategy_tls(id: &str, dir: Option<&Path>) -> Vec<String> {
    if let Some(d) = dir {
        if let Some(updates) = load_cached_updates(d) {
            if let Some(dyn_s) = updates.dynamic_strategies.into_iter().find(|s| s.id == id) {
                return dyn_s.tls;
            }
        }
    }

    if let Some(s) = STRATEGIES.iter().find(|s| s.id == id) {
        return s.tls.iter().map(|&x| x.to_string()).collect();
    }

    // Default fallback to first strategy
    STRATEGIES[0].tls.iter().map(|&x| x.to_string()).collect()
}

/// Returns ordered strategy IDs for the given ISP, incorporating remote updates and dynamic strategies.
pub fn order_with_updates(isp: &str, dir: Option<&Path>) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();

    if let Some(d) = dir {
        if let Some(updates) = load_cached_updates(d) {
            if let Some(custom_order) = updates.custom_isp_orders.get(isp) {
                v = custom_order.clone();
            }
        }
    }

    if v.is_empty() {
        let base = ISPS
            .iter()
            .find(|i| i.id == isp)
            .unwrap_or(&ISPS[ISPS.len() - 1])
            .order;
        v = base.iter().map(|&s| s.to_string()).collect();
    }

    // Append any strategies not in the list yet
    let all = get_all_strategies(dir);
    for s in all {
        if !v.contains(&s.id) {
            v.push(s.id);
        }
    }

    v
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DetectedIspInfo {
    pub isp_id: String,
    pub isp_name: String,
    pub org_raw: String,
}

/// Deterministically maps an ASN / ISP organization string (from `ipinfo.io` / `ipwho.is`)
/// to Slipstream's canonical Turkish ISP preset (`isp_id`, `isp_name`).
pub fn classify_isp_from_org(raw: &str) -> Option<(&'static str, &'static str)> {
    let lower = raw
        .trim()
        .to_lowercase()
        .replace('ü', "u")
        .replace('ö', "o")
        .replace('ş', "s")
        .replace('ç', "c")
        .replace('ğ', "g")
        .replace('ı', "i");
    if lower.is_empty() {
        return None;
    }
    if lower.contains("as9121")
        || lower.contains("as47331")
        || lower.contains("turk telekom")
        || lower.contains("turktelekom")
        || lower.contains("ttnet")
    {
        return Some(("turk-telekom", "Türk Telekom"));
    }
    if lower.contains("as34984")
        || lower.contains("as16135")
        || lower.contains("superonline")
        || lower.contains("turkcell")
        || lower.contains("tellcom")
    {
        return Some(("turkcell", "Turkcell Superonline"));
    }
    if lower.contains("as15924")
        || lower.contains("as15897")
        || lower.contains("vodafone")
        || lower.contains("borusan")
    {
        return Some(("vodafone-tr", "Vodafone Türkiye"));
    }
    if lower.contains("as12735") || lower.contains("turknet") {
        return Some(("turknet", "TurkNet"));
    }
    if lower.contains("as20978")
        || lower.contains("as197328")
        || lower.contains("as204714")
        || lower.contains("turksat")
        || lower.contains("kablonet")
        || lower.contains("uydunet")
        || lower.contains("millenicom")
        || lower.contains("netspeed")
        || lower.contains("comnet")
        || lower.contains("gibibir")
    {
        return Some(("other", "Diğer / Otomatik"));
    }
    None
}

static ISP_CONSENSUS_CACHE: OnceLock<Mutex<Option<(Instant, DetectedIspInfo)>>> = OnceLock::new();
const ISP_CACHE_TTL_SECS: u64 = 600;

/// Resolves the deterministic majority ISP across multiple independent ASN lookup responses.
/// Strongly prefers any specific Turkish ISP vote over generic `"other"` so transient fallback
/// mismatches never flip a Türk Telekom / Superonline / Vodafone / TurkNet user to `"other"`.
pub fn resolve_isp_consensus(votes: &[DetectedIspInfo]) -> Option<DetectedIspInfo> {
    if votes.is_empty() {
        return None;
    }
    let specific_exists = votes.iter().any(|v| v.isp_id != "other");
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for v in votes {
        if specific_exists && v.isp_id == "other" {
            continue;
        }
        *counts.entry(v.isp_id.as_str()).or_insert(0) += 1;
    }
    let winning_id = counts
        .into_iter()
        .max_by(|(id_a, cnt_a), (id_b, cnt_b)| {
            cnt_a.cmp(cnt_b).then_with(|| id_b.cmp(id_a))
        })
        .map(|(id, _)| id)?;
    votes.iter().find(|v| v.isp_id == winning_id).cloned()
}

/// Auto-detects the user's ISP via 3 independent ASN/Org endpoints IN PARALLEL
/// (`ipinfo.io/json`, `ipwho.is/`, `ip-api.com/json`) with consensus voting and a 10-minute
/// RAM cache so repeated runs NEVER randomly flip ISP.
pub async fn detect_isp_online() -> Option<DetectedIspInfo> {
    let cache = ISP_CONSENSUS_CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(g) = cache.lock() {
        if let Some((ts, info)) = g.as_ref() {
            if ts.elapsed() < Duration::from_secs(ISP_CACHE_TTL_SECS) {
                return Some(info.clone());
            }
        }
    }

    let client = reqwest::Client::builder()
        .user_agent("Slipstream-ISP-Detect/2.0")
        .connect_timeout(Duration::from_millis(1800))
        .timeout(Duration::from_millis(2600))
        .no_proxy()
        .build()
        .ok()?;

    let c1 = client.clone();
    let f1 = async move {
        let resp = c1.get("https://ipinfo.io/json").send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let json = resp.json::<serde_json::Value>().await.ok()?;
        let org = json.get("org").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
        let (id, name) = classify_isp_from_org(&org)?;
        Some(DetectedIspInfo {
            isp_id: id.to_string(),
            isp_name: name.to_string(),
            org_raw: org,
        })
    };

    let c2 = client.clone();
    let f2 = async move {
        let resp = c2.get("https://ipwho.is/").send().await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let json = resp.json::<serde_json::Value>().await.ok()?;
        let conn = json.get("connection")?;
        let asn = conn.get("asn").and_then(|v| v.as_u64()).unwrap_or(0);
        let org = conn.get("org").and_then(|v| v.as_str()).unwrap_or("");
        let isp_str = conn.get("isp").and_then(|v| v.as_str()).unwrap_or("");
        let combined = if asn > 0 {
            format!("AS{asn} {isp_str} {org}").trim().to_string()
        } else {
            format!("{isp_str} {org}").trim().to_string()
        };
        let (id, name) = classify_isp_from_org(&combined)?;
        Some(DetectedIspInfo {
            isp_id: id.to_string(),
            isp_name: name.to_string(),
            org_raw: combined,
        })
    };

    let c3 = client.clone();
    let f3 = async move {
        let resp = c3
            .get("http://ip-api.com/json/?fields=status,isp,org,as")
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let json = resp.json::<serde_json::Value>().await.ok()?;
        if json.get("status").and_then(|v| v.as_str()) != Some("success") {
            return None;
        }
        let as_str = json.get("as").and_then(|v| v.as_str()).unwrap_or("");
        let isp_str = json.get("isp").and_then(|v| v.as_str()).unwrap_or("");
        let org = json.get("org").and_then(|v| v.as_str()).unwrap_or("");
        let combined = format!("{as_str} {isp_str} {org}").trim().to_string();
        let (id, name) = classify_isp_from_org(&combined)?;
        Some(DetectedIspInfo {
            isp_id: id.to_string(),
            isp_name: name.to_string(),
            org_raw: combined,
        })
    };

    let (r1, r2, r3) = tokio::join!(f1, f2, f3);
    let votes: Vec<DetectedIspInfo> = [r1, r2, r3].into_iter().flatten().collect();
    let winner = resolve_isp_consensus(&votes)?;

    if let Ok(mut g) = cache.lock() {
        *g = Some((Instant::now(), winner.clone()));
    }
    Some(winner)
}

/// Deterministic complexity penalty (in ms) favoring clean, standards-compliant TTL/split
/// evasion over packet-corrupting (`badsum`/`badseq`) or out-of-order (`disorder`) modes
/// whenever two strategies perform within normal 1-3ms internet noise.
pub fn strategy_complexity_penalty_ms(id: &str) -> u64 {
    match id {
        "fake-split-ttl4" => 0,
        "fake-split-md5sig" | "fake-split-pos1" => 1,
        "fake-multisplit" | "multisplit-pos2" | "fake-autottl" | "fake-ttl4" => 2,
        "fake-split-seqovl" => 3,
        "fake-split-badsum" | "fake-ttl3" => 4,
        _ => 6,
    }
}

/// Computes `(median_ms, trimmed_jitter_ms, composite_score)` from multi-round TTFB samples.
/// Trims the single highest outlier when `samples.len() >= 4` so a one-off background
/// internet spike cannot randomly flip the selected strategy across repeated runs.
pub fn score_strategy_samples_ms(samples_ms: &[u64], isp_rank: usize, id: &str) -> (u64, u64, u64) {
    if samples_ms.is_empty() {
        return (9999, 9999, 99_999);
    }
    let mut sorted = samples_ms.to_vec();
    sorted.sort_unstable();
    let active: &[u64] = if sorted.len() >= 4 {
        &sorted[..sorted.len() - 1]
    } else {
        &sorted[..]
    };
    let median_ms = active[active.len() / 2];
    let jitter_ms = if active.len() >= 2 {
        (active[active.len() - 1].saturating_sub(active[0])) / 2
    } else {
        0
    };
    let rank_tiebreak = (isp_rank.min(6)) as u64;
    let composite = median_ms
        .saturating_add(jitter_ms / 2)
        .saturating_add(strategy_complexity_penalty_ms(id))
        .saturating_add(rank_tiebreak);
    (median_ms, jitter_ms, composite)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_all_strategies_have_valid_tls_args() {
        for s in STRATEGIES {
            assert!(!s.id.is_empty(), "Strategy ID must not be empty");
            assert!(!s.name.is_empty(), "Strategy name must not be empty");
            assert!(!s.tls.is_empty(), "Strategy tls args must not be empty for {}", s.id);
            for arg in s.tls {
                assert!(arg.starts_with("--dpi-desync"), "Argument {} in {} must start with --dpi-desync", arg, s.id);
            }
        }
    }

    #[test]
    fn test_isp_order_contains_unique_elements() {
        for isp in ISPS {
            let ord = order(isp.id);
            let mut seen = std::collections::HashSet::new();
            for id in ord {
                assert!(seen.insert(id), "Duplicate strategy {} in ISP {}", id, isp.id);
            }
        }
    }

    #[test]
    fn test_modern_strategies_exist() {
        let seqovl = strategy("fake-split-seqovl");
        assert_eq!(seqovl.id, "fake-split-seqovl");
        assert!(seqovl.tls.iter().any(|a| a.contains("split-seqovl")));

        let badsum = strategy("fake-split-badsum");
        assert_eq!(badsum.id, "fake-split-badsum");
        assert!(badsum.tls.iter().any(|a| a.contains("badsum")));

        let syndata = strategy("syndata-fake");
        assert_eq!(syndata.id, "syndata-fake");
        assert!(syndata.tls.iter().any(|a| a.contains("syndata")));
    }

    #[test]
    fn test_dynamic_strategy_resolution_and_fallback() {
        let temp_dir = std::env::temp_dir().join("slipstream_isp_test");
        let _ = fs::create_dir_all(&temp_dir);

        let mut updates = RemoteIspUpdates::default();
        updates.version = 2;
        updates.dynamic_strategies.push(DynamicStrategy {
            id: "custom-ultra-bypass".into(),
            name: "Custom Ultra Bypass".into(),
            tls: vec!["--dpi-desync=fake,multisplit".into(), "--dpi-desync-split-pos=3".into()],
        });

        let mut custom_orders = HashMap::new();
        custom_orders.insert("turk-telekom".into(), vec!["custom-ultra-bypass".into(), "fake-split-seqovl".into()]);
        updates.custom_isp_orders = custom_orders;

        assert!(save_cached_updates(&temp_dir, &updates).is_ok());

        // Test loading cached updates
        let loaded = load_cached_updates(&temp_dir);
        assert!(loaded.is_some());
        assert_eq!(loaded.unwrap().dynamic_strategies[0].id, "custom-ultra-bypass");

        // Test get_all_strategies includes the dynamic strategy
        let all = get_all_strategies(Some(&temp_dir));
        assert!(all.iter().any(|s| s.id == "custom-ultra-bypass"));

        // Test resolve_strategy_tls returns dynamic flags
        let tls = resolve_strategy_tls("custom-ultra-bypass", Some(&temp_dir));
        assert_eq!(tls, vec!["--dpi-desync=fake,multisplit", "--dpi-desync-split-pos=3"]);

        // Test order_with_updates prioritizes dynamic custom order
        let order = order_with_updates("turk-telekom", Some(&temp_dir));
        assert_eq!(order[0], "custom-ultra-bypass");
        assert_eq!(order[1], "fake-split-seqovl");

        // Clean up
        let _ = fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_classify_isp_from_org_and_deterministic_scoring() {
        assert_eq!(
            classify_isp_from_org("AS9121 Turk Telekomunikasyon Anonim Sirketi"),
            Some(("turk-telekom", "Türk Telekom"))
        );
        assert_eq!(
            classify_isp_from_org("AS34984 Tellcom Iletisim Hizmetleri A.S. / Superonline"),
            Some(("turkcell", "Turkcell Superonline"))
        );
        assert_eq!(
            classify_isp_from_org("AS15924 Vodafone Net Iletisim Hizmetleri A.S."),
            Some(("vodafone-tr", "Vodafone Türkiye"))
        );
        assert_eq!(
            classify_isp_from_org("AS12735 TurkNet Iletisim Hizmetleri A.S."),
            Some(("turknet", "TurkNet"))
        );

        // Single outlier spike (480ms) is trimmed on >=4 samples so median & jitter stay rock-solid
        let (med_a, jit_a, score_a) =
            score_strategy_samples_ms(&[118, 120, 121, 119, 480], 0, "fake-split-ttl4");
        assert_eq!(med_a, 120);
        assert_eq!(jit_a, 1);

        // Within 1ms noise, clean ISP-#1 `fake-split-ttl4` deterministically beats `fake-ttl3-badseq`
        let (_, _, score_badseq) =
            score_strategy_samples_ms(&[118, 119, 120, 119, 121], 7, "fake-ttl3-badseq");
        assert!(score_a < score_badseq);

        // Genuinely faster strategy (92ms vs 120ms) always wins decisively regardless of rank!
        let (med_fast, _, score_fast) =
            score_strategy_samples_ms(&[91, 92, 93, 92], 3, "fake-split-seqovl");
        assert_eq!(med_fast, 92);
        assert!(score_fast < score_a);

        // Multi-source ISP consensus voting never flips to "other" when specific Turkish ISP votes exist
        let votes = vec![
            DetectedIspInfo { isp_id: "other".into(), isp_name: "Diğer / Otomatik".into(), org_raw: "Generic".into() },
            DetectedIspInfo { isp_id: "turk-telekom".into(), isp_name: "Türk Telekom".into(), org_raw: "AS9121 TTNet".into() },
            DetectedIspInfo { isp_id: "turk-telekom".into(), isp_name: "Türk Telekom".into(), org_raw: "AS9121 Turk Telekom".into() },
        ];
        let win = resolve_isp_consensus(&votes).unwrap();
        assert_eq!(win.isp_id, "turk-telekom");
        assert_eq!(classify_isp_from_org("AS47331 TTNet A.S."), Some(("turk-telekom", "Türk Telekom")));
    }
}

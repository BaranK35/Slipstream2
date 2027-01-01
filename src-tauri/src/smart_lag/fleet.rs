//! Authoritative ROB RUN (`0.7.0`, 966-host) fleet classification catalog.
//!
//! Splits the `178.107.8.0/21` supernet into exact `/24` subnets so EU-0 game
//! servers (`.10`, `.11`, `.12`, `.15`) are accelerated while US-0 servers
//! (`.13`, `.14`) are isolated for EU-only sinkholing and global GCP
//! `prod-game-center-*` auth/lobby servers + HTTPS endpoints stay Direct.

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    fs,
    net::{Ipv4Addr, SocketAddr, ToSocketAddrs},
    path::Path,
    sync::{Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const CDN_CONFIG_URL: &str = "https://gcore-cdn-game-public.rob-run.kefir.games/prod/config.json";
const FLEET_CACHE_FILE: &str = "fleet_cache.json";
const FLEET_CACHE_TTL_SECS: u64 = 6 * 3600;

/// Verified EU-0 direct game server `/24` prefixes (NEVER `/21`!).
const STATIC_EU_GAME_PREFIXES: &[([u8; 3], [u8; 4])] = &[
    ([178, 107, 10], [178, 107, 10, 199]),
    ([178, 107, 11], [178, 107, 11, 16]),
    ([178, 107, 12], [178, 107, 12, 77]),
    ([178, 107, 15], [178, 107, 15, 60]),
];

/// Verified multi-game EU game-server-only `/24` prefixes (Valve SDR EU, Roblox EU, Riot EU,
/// Rocket League i3D EU). Strictly EU-located game clusters only — NEVER includes US/Asia subnets,
/// auth servers, or web CDNs.
/// Evaluated under `SubnetRole::MultiGameEu`: routed ONLY when tunnel strictly beats direct by >=2ms
/// with 0% loss and verified PMTU (so local/faster direct clusters like Istanbul/Vienna stay Direct!).
pub fn verified_extra_game_prefixes(game_name: &str) -> Vec<(Prefix24, Ipv4Addr)> {
    match game_name {
        "Counter-Strike 2" | "Dota 2" => vec![
            (Prefix24([155, 133, 226]), Ipv4Addr::new(155, 133, 226, 68)), // Frankfurt SDR
            (Prefix24([155, 133, 227]), Ipv4Addr::new(155, 133, 227, 68)), // Frankfurt SDR-2
            (Prefix24([155, 133, 248]), Ipv4Addr::new(155, 133, 248, 34)), // Frankfurt SDR-3
            (Prefix24([155, 133, 246]), Ipv4Addr::new(155, 133, 246, 34)), // Amsterdam SDR
            (Prefix24([155, 133, 230]), Ipv4Addr::new(155, 133, 230, 34)), // Warsaw SDR
            (Prefix24([162, 254, 199]), Ipv4Addr::new(162, 254, 199, 1)),  // Stockholm SDR
            (Prefix24([146, 66, 155]), Ipv4Addr::new(146, 66, 155, 1)),    // Vienna SDR (stays Direct if faster)
            (Prefix24([185, 25, 182]), Ipv4Addr::new(185, 25, 182, 1)),    // EU West SDR
        ],
        "Roblox" => vec![
            (Prefix24([128, 116, 44]), Ipv4Addr::new(128, 116, 44, 3)),    // Frankfurt EU
            (Prefix24([128, 116, 5]), Ipv4Addr::new(128, 116, 5, 3)),      // Frankfurt EU-2
            (Prefix24([128, 116, 8]), Ipv4Addr::new(128, 116, 8, 3)),      // Frankfurt EU-3
            (Prefix24([128, 116, 21]), Ipv4Addr::new(128, 116, 21, 3)),    // Amsterdam EU
            (Prefix24([128, 116, 13]), Ipv4Addr::new(128, 116, 13, 3)),    // Amsterdam EU-2
            (Prefix24([128, 116, 48]), Ipv4Addr::new(128, 116, 48, 3)),    // Amsterdam EU-3
            (Prefix24([128, 116, 31]), Ipv4Addr::new(128, 116, 31, 3)),    // Warsaw EU
            (Prefix24([128, 116, 2]), Ipv4Addr::new(128, 116, 2, 3)),      // Warsaw EU-2
            (Prefix24([128, 116, 124]), Ipv4Addr::new(128, 116, 124, 3)),  // Warsaw EU-3
            (Prefix24([128, 116, 22]), Ipv4Addr::new(128, 116, 22, 3)),    // Paris EU
            (Prefix24([128, 116, 97]), Ipv4Addr::new(128, 116, 97, 3)),    // Paris EU-2
            (Prefix24([128, 116, 72]), Ipv4Addr::new(128, 116, 72, 3)),    // London EU
            (Prefix24([128, 116, 119]), Ipv4Addr::new(128, 116, 119, 3)),  // London EU-2
        ],
        "VALORANT" | "League of Legends" => vec![
            (Prefix24([162, 249, 72]), Ipv4Addr::new(162, 249, 72, 1)),    // Riot Frankfurt EU
            (Prefix24([185, 40, 64]), Ipv4Addr::new(185, 40, 64, 1)),      // Riot EUW Amsterdam
            (Prefix24([185, 40, 65]), Ipv4Addr::new(185, 40, 65, 1)),      // Riot EUNE Frankfurt
        ],
        "Rocket League" => vec![
            (Prefix24([185, 179, 200]), Ipv4Addr::new(185, 179, 200, 1)),  // i3D EU Frankfurt
            (Prefix24([185, 179, 201]), Ipv4Addr::new(185, 179, 201, 1)),  // i3D EU Frankfurt-2
            (Prefix24([185, 179, 202]), Ipv4Addr::new(185, 179, 202, 1)),  // i3D EU Amsterdam
            (Prefix24([213, 163, 64]), Ipv4Addr::new(213, 163, 64, 1)),    // i3D EU Core Amsterdam
        ],
        _ => Vec::new(),
    }
}

/// Reachable latency probe anchor for a game server IP (supports both ICMP and TCP-443 for
/// cloud game datacenters like AWS/GCP/Riot/i3D that drop ICMP on game VMs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeTarget {
    Icmp(Ipv4Addr),
    Tcp(Ipv4Addr, u16),
}

impl ProbeTarget {
    pub fn ip(self) -> Ipv4Addr {
        match self {
            ProbeTarget::Icmp(ip) | ProbeTarget::Tcp(ip, _) => ip,
        }
    }
}

/// Maps any ICMP-blocked EU game server IP (AWS, GCP, i3D, OVH, Roblox, Riot, Valve, or any
/// GeoIP-classified European city) to a verified, always-responsive latency anchor inside the
/// EXACT SAME datacenter/region. Returns `None` for non-EU or Turkish local servers.
pub fn regional_probe_anchor_for_ip(
    ip: Ipv4Addr,
    geo: Option<&ServerGeoInfo>,
) -> Option<ProbeTarget> {
    let [a, b, c, _] = ip.octets();

    // 1) Roblox EU AS22697 verified ICMP-responsive `.3` edges
    if a == 128 && b == 116 && c < 128 {
        return match c {
            5 | 8 | 44 => Some(ProbeTarget::Icmp(Ipv4Addr::new(128, 116, 44, 3))),
            13 | 21 | 48 => Some(ProbeTarget::Icmp(Ipv4Addr::new(128, 116, 21, 3))),
            2 | 31 | 124 => Some(ProbeTarget::Icmp(Ipv4Addr::new(128, 116, 31, 3))),
            22 | 97 => Some(ProbeTarget::Icmp(Ipv4Addr::new(128, 116, 5, 3))),
            35 | 72 | 119 | 123 => Some(ProbeTarget::Tcp(Ipv4Addr::new(13, 43, 47, 100), 443)),
            _ => None,
        };
    }

    // 2) AWS EU Regions (Rocket League, Fortnite, Apex, PUBG, Dead by Daylight, Tarkov, Rust)
    //    Verified non-anycast regional EC2 HTTPS endpoints (TCP 443)
    if (a == 3 && ((64..=79).contains(&b) || (120..=127).contains(&b)))
        || (a == 18 && ((156..=159).contains(&b) || (184..=185).contains(&b) || (192..=199).contains(&b)))
        || (a == 35 && (156..=159).contains(&b))
        || (a == 52 && ((28..=29).contains(&b) || (57..=59).contains(&b)))
        || (a == 54 && b == 93)
        || (a == 63 && (176..=179).contains(&b))
    {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(3, 78, 202, 190), 443)); // AWS Frankfurt
    }
    if (a == 13 && (36..=39).contains(&b))
        || (a == 15 && (b == 188 || (236..=237).contains(&b)))
        || (a == 35 && (180..=181).contains(&b))
        || (a == 52 && b == 47)
    {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(13, 39, 221, 36), 443)); // AWS Paris
    }
    if (a == 13 && (40..=43).contains(&b))
        || (a == 18 && ((130..=135).contains(&b) || (168..=171).contains(&b)))
        || (a == 3 && (8..=11).contains(&b))
        || (a == 35 && (176..=179).contains(&b))
    {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(13, 43, 47, 100), 443)); // AWS London
    }
    if (a == 3 && (248..=255).contains(&b))
        || (a == 18 && (200..=203).contains(&b))
        || (a == 34 && (240..=255).contains(&b))
        || (a == 52 && ((16..=19).contains(&b) || (30..=31).contains(&b) || (48..=51).contains(&b) || (208..=215).contains(&b)))
        || (a == 54 && (72..=78).contains(&b))
    {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(3, 253, 225, 65), 443)); // AWS Ireland
    }
    if (a == 15 && (160..=161).contains(&b)) || (a == 18 && b == 102) {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(18, 102, 162, 161), 443)); // AWS Milan
    }
    if (a == 16 && (62..=63).contains(&b)) || (a == 51 && b == 96) {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(16, 62, 70, 67), 443)); // AWS Zurich
    }
    if (a == 13 && ((48..=51).contains(&b) || b == 53))
        || (a == 16 && ((16..=17).contains(&b) || (170..=171).contains(&b)))
        || (a == 51 && (20..=21).contains(&b))
    {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(16, 171, 83, 5), 443)); // AWS Stockholm
    }
    if a == 18 && (100..=101).contains(&b) {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(18, 101, 82, 134), 443)); // AWS Spain
    }

    // 3) Google Cloud Europe (Rocket League, Fortnite, ROB RUN, EA FC, Valorant)
    if (a == 34 && matches!(b, 18 | 34 | 89 | 90 | 107 | 118 | 140 | 141 | 159))
        || (a == 35 && matches!(b, 198 | 204 | 205 | 207 | 228 | 234 | 241 | 246))
    {
        return Some(ProbeTarget::Icmp(Ipv4Addr::new(35, 241, 174, 168))); // GCP Europe
    }

    // 4) i3D.net EU (Rocket League, Apex Legends, Battlefield, CoD, R6)
    if (a == 185 && b == 179 && (200..=203).contains(&c))
        || (a == 213 && b == 163 && (64..=95).contains(&c))
        || (a == 185 && b == 50 && (104..=107).contains(&c))
        || (a == 109 && b == 200 && (192..=223).contains(&c))
    {
        return Some(ProbeTarget::Icmp(Ipv4Addr::new(213, 163, 64, 1)));
    }

    // 5) OVH EU (FiveM, Rust, Minecraft, Tarkov)
    if (a == 51 && matches!(b, 75 | 77 | 83 | 89 | 91 | 195))
        || (a == 54 && (36..=38).contains(&b))
        || (a == 141 && (94..=95).contains(&b))
        || (a == 145 && b == 239)
        || (a == 147 && b == 135)
    {
        return Some(ProbeTarget::Icmp(Ipv4Addr::new(51, 195, 0, 1)));
    }

    // 6) Riot Games EU (Frankfurt / Amsterdam — Istanbul 104.160.143.x stays Direct!)
    if (a == 162 && b == 249 && c == 72) || (a == 185 && b == 40 && matches!(c, 64 | 65)) {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(3, 78, 202, 190), 443));
    }

    // 7) Valve SDR EU clusters whose host drops ICMP (Warsaw, Stockholm)
    if a == 155 && b == 133 && c == 230 {
        return Some(ProbeTarget::Icmp(Ipv4Addr::new(128, 116, 31, 3))); // Warsaw EU
    }
    if a == 162 && b == 254 && c == 199 {
        return Some(ProbeTarget::Tcp(Ipv4Addr::new(16, 171, 83, 5), 443)); // Stockholm EU
    }

    // 8) Universal GeoIP City Fallback for ANY other European game datacenter (NEVER Turkey!)
    if let Some(g) = geo {
        if !g.is_eu || g.country.eq_ignore_ascii_case("TR") {
            return None;
        }
        return match g.country.to_ascii_uppercase().as_str() {
            "DE" | "LU" | "CZ" | "HU" | "AT" | "SK" => {
                Some(ProbeTarget::Tcp(Ipv4Addr::new(3, 78, 202, 190), 443))
            }
            "CH" => Some(ProbeTarget::Tcp(Ipv4Addr::new(16, 62, 70, 67), 443)),
            "FR" | "BE" => Some(ProbeTarget::Tcp(Ipv4Addr::new(13, 39, 221, 36), 443)),
            "NL" => Some(ProbeTarget::Icmp(Ipv4Addr::new(213, 163, 64, 1))),
            "IT" => Some(ProbeTarget::Tcp(Ipv4Addr::new(18, 102, 162, 161), 443)),
            "PL" => Some(ProbeTarget::Icmp(Ipv4Addr::new(128, 116, 31, 3))),
            "SE" | "FI" | "NO" | "DK" => Some(ProbeTarget::Tcp(Ipv4Addr::new(16, 171, 83, 5), 443)),
            "GB" | "IE" => Some(ProbeTarget::Tcp(Ipv4Addr::new(3, 253, 225, 65), 443)),
            "ES" | "PT" => Some(ProbeTarget::Tcp(Ipv4Addr::new(18, 101, 82, 134), 443)),
            _ => Some(ProbeTarget::Tcp(Ipv4Addr::new(3, 78, 202, 190), 443)),
        };
    }

    None
}

/// Geographic datacenter classification for a live game server IPv4 address.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerGeoInfo {
    pub city: String,
    pub country: String,
    pub region_code: String,
    pub is_eu: bool,
    pub label_tr: String,
    pub label_en: String,
}

/// For Roblox (`AS22697` `128.116.0.0/17`) game servers where host `.33`/`.x` blocks ICMP,
/// returns the verified ICMP-responsive `.3` edge inside the same EU `/24` datacenter (if known).
pub fn roblox_probe_edge_for_ip(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    let [a, b, c, d] = ip.octets();
    if a == 128 && b == 116 && matches!(c, 5 | 21 | 31 | 44) && d != 3 {
        return Some(Ipv4Addr::new(128, 116, c, 3));
    }
    None
}

/// Instant (<1 µs) built-in datacenter classifier covering ROB RUN (GCore EU-0/US-0 + GCP Lobby),
/// Roblox (`AS22697` `128.116.0.0/17` EU vs US/Asia), and Valve SDR EU clusters.
pub fn classify_known_server_geo(ip: Ipv4Addr) -> Option<ServerGeoInfo> {
    let [a, b, c, _] = ip.octets();

    // ROB RUN GCore EU-0 (Luxembourg) vs US-0
    if a == 178 && b == 107 {
        if matches!(c, 10 | 11 | 12 | 15) {
            return Some(ServerGeoInfo {
                city: "Luxembourg".into(),
                country: "LU".into(),
                region_code: "EU-0".into(),
                is_eu: true,
                label_tr: "Lüksemburg (EU-0)".into(),
                label_en: "Luxembourg (EU-0)".into(),
            });
        }
        if matches!(c, 13 | 14) {
            return Some(ServerGeoInfo {
                city: "United States".into(),
                country: "US".into(),
                region_code: "US-0".into(),
                is_eu: false,
                label_tr: "ABD (US-0 · Yüksek Ping)".into(),
                label_en: "United States (US-0 · High Ping)".into(),
            });
        }
    }

    // ROB RUN GCP EU Lobby / Center servers
    if STATIC_CENTER_PREFIXES.contains(&[a, b, c]) {
        return Some(ServerGeoInfo {
            city: "Belgium".into(),
            country: "BE".into(),
            region_code: "EU-Lobby".into(),
            is_eu: true,
            label_tr: "Avrupa Lobi (EU)".into(),
            label_en: "Europe Lobby (EU)".into(),
        });
    }

    // Roblox AS22697 (128.116.0.0/17) authoritative EU vs Non-EU datacenter mapping
    if a == 128 && b == 116 && c < 128 {
        let entry: Option<(&str, &str, &str, bool, &str, &str)> = match c {
            5 | 8 | 44 => Some(("Frankfurt", "DE", "EU", true, "Frankfurt (EU)", "Frankfurt (EU)")),
            13 | 21 | 48 => Some(("Amsterdam", "NL", "EU", true, "Amsterdam (EU)", "Amsterdam (EU)")),
            2 | 31 | 124 => Some(("Warsaw", "PL", "EU", true, "Varşova (EU)", "Warsaw (EU)")),
            22 | 97 => Some(("Paris", "FR", "EU", true, "Paris (EU)", "Paris (EU)")),
            35 | 72 | 119 | 123 => Some(("London", "GB", "EU", true, "Londra (EU)", "London (EU)")),
            30 => Some(("New York", "US", "US-East", false, "New York (ABD-Doğu)", "New York (US-East)")),
            53 | 74..=78 | 102 => Some(("Ashburn", "US", "US-East", false, "Ashburn (ABD-Doğu)", "Ashburn (US-East)")),
            63 => Some(("Los Angeles", "US", "US-West", false, "Los Angeles (ABD-Batı)", "Los Angeles (US-West)")),
            95 => Some(("San Jose", "US", "US-West", false, "San Jose (ABD-Batı)", "San Jose (US-West)")),
            45 | 127 => Some(("United States", "US", "US", false, "ABD / Uzak Bölge (Yüksek Ping)", "United States / Far Region (High Ping)")),
            33 => Some(("Asia-Pacific", "AP", "APAC", false, "Asya-Pasifik (Yüksek Ping)", "Asia-Pacific (High Ping)")),
            _ => None,
        };
        if let Some((city, country, region_code, is_eu, label_tr, label_en)) = entry {
            return Some(ServerGeoInfo {
                city: city.into(),
                country: country.into(),
                region_code: region_code.into(),
                is_eu,
                label_tr: label_tr.into(),
                label_en: label_en.into(),
            });
        }
    }

    // Valve SDR EU clusters
    if (a == 155 && b == 133 && matches!(c, 226 | 227 | 230 | 246 | 248))
        || (a == 146 && b == 66 && c == 155)
        || (a == 185 && b == 25 && c == 182)
        || (a == 162 && b == 254 && c == 199)
    {
        let (city, country, tr, en) = if a == 146 {
            ("Vienna", "AT", "Viyana (EU)", "Vienna (EU)")
        } else if a == 155 && c == 230 {
            ("Warsaw", "PL", "Varşova (EU)", "Warsaw (EU)")
        } else if a == 155 && c == 246 {
            ("Amsterdam", "NL", "Amsterdam (EU)", "Amsterdam (EU)")
        } else if a == 162 {
            ("Stockholm", "SE", "Stokholm (EU)", "Stockholm (EU)")
        } else {
            ("Frankfurt", "DE", "Frankfurt (EU)", "Frankfurt (EU)")
        };
        return Some(ServerGeoInfo {
            city: city.into(),
            country: country.into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: tr.into(),
            label_en: en.into(),
        });
    }

    // Riot Games Istanbul (local TR — keep Direct!) vs Frankfurt/Amsterdam EU
    if a == 104 && b == 160 && c == 143 {
        return Some(ServerGeoInfo {
            city: "Istanbul".into(),
            country: "TR".into(),
            region_code: "TR".into(),
            is_eu: true,
            label_tr: "İstanbul (TR · Yerel)".into(),
            label_en: "Istanbul (TR · Local)".into(),
        });
    }
    if (a == 162 && b == 249 && c == 72) || (a == 185 && b == 40 && matches!(c, 64 | 65)) {
        return Some(ServerGeoInfo {
            city: "Frankfurt".into(),
            country: "DE".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Frankfurt (EU · Riot)".into(),
            label_en: "Frankfurt (EU · Riot)".into(),
        });
    }

    // AWS Known Non-EU (e.g. Sydney 3.26.x, US-East 3.80-95) so matchmaker probes NEVER route via EU
    if a == 3 && (24..=27).contains(&b) {
        return Some(ServerGeoInfo {
            city: "Sydney".into(),
            country: "AU".into(),
            region_code: "APAC".into(),
            is_eu: false,
            label_tr: "Sidney (Avustralya · Yüksek Ping)".into(),
            label_en: "Sydney (Australia · High Ping)".into(),
        });
    }

    // AWS EU Regions (Rocket League, Fortnite, Apex, PUBG, Dead by Daylight, Tarkov)
    if (a == 3 && ((64..=79).contains(&b) || (120..=127).contains(&b)))
        || (a == 18 && ((156..=159).contains(&b) || (184..=185).contains(&b) || (192..=199).contains(&b)))
        || (a == 35 && (156..=159).contains(&b))
        || (a == 52 && ((28..=29).contains(&b) || (57..=59).contains(&b)))
        || (a == 54 && b == 93)
        || (a == 63 && (176..=179).contains(&b))
    {
        return Some(ServerGeoInfo {
            city: "Frankfurt".into(),
            country: "DE".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Frankfurt (EU · AWS)".into(),
            label_en: "Frankfurt (EU · AWS)".into(),
        });
    }
    if (a == 13 && (36..=39).contains(&b))
        || (a == 15 && (b == 188 || (236..=237).contains(&b)))
        || (a == 35 && (180..=181).contains(&b))
        || (a == 52 && b == 47)
    {
        return Some(ServerGeoInfo {
            city: "Paris".into(),
            country: "FR".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Paris (EU · AWS)".into(),
            label_en: "Paris (EU · AWS)".into(),
        });
    }
    if (a == 13 && (40..=43).contains(&b))
        || (a == 18 && ((130..=135).contains(&b) || (168..=171).contains(&b)))
        || (a == 3 && (8..=11).contains(&b))
        || (a == 35 && (176..=179).contains(&b))
    {
        return Some(ServerGeoInfo {
            city: "London".into(),
            country: "GB".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Londra (EU · AWS)".into(),
            label_en: "London (EU · AWS)".into(),
        });
    }
    if (a == 3 && (248..=255).contains(&b))
        || (a == 18 && (200..=203).contains(&b))
        || (a == 34 && (240..=255).contains(&b))
        || (a == 52 && ((16..=19).contains(&b) || (30..=31).contains(&b) || (48..=51).contains(&b) || (208..=215).contains(&b)))
        || (a == 54 && (72..=78).contains(&b))
    {
        return Some(ServerGeoInfo {
            city: "Dublin".into(),
            country: "IE".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "İrlanda (EU · AWS)".into(),
            label_en: "Ireland (EU · AWS)".into(),
        });
    }
    if (a == 15 && (160..=161).contains(&b)) || (a == 18 && b == 102) {
        return Some(ServerGeoInfo {
            city: "Milan".into(),
            country: "IT".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Milano (EU · AWS)".into(),
            label_en: "Milan (EU · AWS)".into(),
        });
    }
    if (a == 16 && (62..=63).contains(&b)) || (a == 51 && b == 96) {
        return Some(ServerGeoInfo {
            city: "Zurich".into(),
            country: "CH".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Zürih (EU · AWS)".into(),
            label_en: "Zurich (EU · AWS)".into(),
        });
    }
    if (a == 13 && ((48..=51).contains(&b) || b == 53))
        || (a == 16 && ((16..=17).contains(&b) || (170..=171).contains(&b)))
        || (a == 51 && (20..=21).contains(&b))
    {
        return Some(ServerGeoInfo {
            city: "Stockholm".into(),
            country: "SE".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Stokholm (EU · AWS)".into(),
            label_en: "Stockholm (EU · AWS)".into(),
        });
    }
    if a == 18 && (100..=101).contains(&b) {
        return Some(ServerGeoInfo {
            city: "Madrid".into(),
            country: "ES".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "İspanya (EU · AWS)".into(),
            label_en: "Spain (EU · AWS)".into(),
        });
    }

    // GCP Europe, i3D EU, OVH EU
    if (a == 34 && matches!(b, 18 | 34 | 89 | 90 | 107 | 118 | 140 | 141 | 159))
        || (a == 35 && matches!(b, 198 | 204 | 205 | 207 | 228 | 234 | 241 | 246))
    {
        return Some(ServerGeoInfo {
            city: "Europe".into(),
            country: "DE".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Avrupa (EU · GCP)".into(),
            label_en: "Europe (EU · GCP)".into(),
        });
    }
    if (a == 185 && b == 179 && (200..=203).contains(&c))
        || (a == 213 && b == 163 && (64..=95).contains(&c))
        || (a == 185 && b == 50 && (104..=107).contains(&c))
        || (a == 109 && b == 200 && (192..=223).contains(&c))
    {
        return Some(ServerGeoInfo {
            city: "Amsterdam".into(),
            country: "NL".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Amsterdam (EU · i3D)".into(),
            label_en: "Amsterdam (EU · i3D)".into(),
        });
    }
    if (a == 51 && matches!(b, 75 | 77 | 83 | 89 | 91 | 195))
        || (a == 54 && (36..=38).contains(&b))
        || (a == 141 && (94..=95).contains(&b))
        || (a == 145 && b == 239)
        || (a == 147 && b == 135)
    {
        return Some(ServerGeoInfo {
            city: "Frankfurt".into(),
            country: "DE".into(),
            region_code: "EU".into(),
            is_eu: true,
            label_tr: "Frankfurt (EU · OVH)".into(),
            label_en: "Frankfurt (EU · OVH)".into(),
        });
    }

    None
}

#[derive(Clone, Debug)]
enum GeoCacheState {
    Pending,
    Resolved(Option<ServerGeoInfo>),
}

static DYNAMIC_GEO_CACHE: OnceLock<Mutex<HashMap<Prefix24, GeoCacheState>>> = OnceLock::new();

fn is_european_country_or_continent(continent_code: &str, country_code: &str) -> bool {
    if continent_code.eq_ignore_ascii_case("EU") {
        return true;
    }
    matches!(
        country_code.to_ascii_uppercase().as_str(),
        "TR" | "DE" | "NL" | "LU" | "FR" | "GB" | "PL" | "AT" | "CH" | "BE"
            | "IT" | "ES" | "SE" | "NO" | "DK" | "FI" | "CZ" | "RO" | "BG"
            | "GR" | "HU" | "SK" | "IE" | "PT" | "RS" | "HR" | "UA"
    )
}

/// Returns cached or static `ServerGeoInfo` in <1 µs without blocking. If `ip` is a public IPv4
/// not in the static catalog, spawns ONE background lookup (`ipwho.is/{ip}`, 2.2s timeout) and
/// caches the result per `/24` so subsequent 2.5s UI ticks immediately show real City & Region.
pub fn lookup_or_queue_server_geo(ip: Ipv4Addr) -> Option<ServerGeoInfo> {
    if ip.is_unspecified() || ip.is_private() || ip.is_loopback() || ip.is_link_local() {
        return None;
    }
    if let Some(known) = classify_known_server_geo(ip) {
        return Some(known);
    }
    let pref = Prefix24::from_ip(ip);
    let cache = DYNAMIC_GEO_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let should_spawn = {
        let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
        match g.get(&pref) {
            Some(GeoCacheState::Resolved(info)) => return info.clone(),
            Some(GeoCacheState::Pending) => false,
            None => {
                if g.len() > 256 {
                    g.clear();
                }
                g.insert(pref, GeoCacheState::Pending);
                true
            }
        }
    };
    if should_spawn {
        let _ = std::thread::Builder::new()
            .name("smartlag-geoip".into())
            .spawn(move || {
                let resolved = fetch_server_geo_blocking(ip);
                let cache = DYNAMIC_GEO_CACHE.get_or_init(|| Mutex::new(HashMap::new()));
                let mut g = cache.lock().unwrap_or_else(|e| e.into_inner());
                g.insert(pref, GeoCacheState::Resolved(resolved));
            });
    }
    None
}

fn fetch_server_geo_blocking(ip: Ipv4Addr) -> Option<ServerGeoInfo> {
    let client = reqwest::blocking::Client::builder()
        .user_agent("Slipstream-GeoRadar/1.0")
        .connect_timeout(Duration::from_millis(1500))
        .timeout(Duration::from_millis(2200))
        .no_proxy()
        .build()
        .ok()?;
    let url = format!("https://ipwho.is/{ip}");
    let resp = client.get(&url).send().ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let json: serde_json::Value = resp.json().ok()?;
    if json.get("success").and_then(|v| v.as_bool()) == Some(false) {
        return None;
    }
    let city = json.get("city").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let country = json.get("country_code").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    let continent = json.get("continent_code").and_then(|v| v.as_str()).unwrap_or("").trim().to_string();
    if city.is_empty() && country.is_empty() {
        return None;
    }
    let is_eu = is_european_country_or_continent(&continent, &country);
    let region_code = if is_eu {
        "EU".to_string()
    } else if continent.eq_ignore_ascii_case("NA") {
        "US/NA".to_string()
    } else if continent.eq_ignore_ascii_case("AS") || continent.eq_ignore_ascii_case("OC") {
        "APAC".to_string()
    } else if !continent.is_empty() {
        continent.to_uppercase()
    } else {
        country.to_uppercase()
    };
    let place = if !city.is_empty() { city.clone() } else { country.clone() };
    let label = if is_eu {
        format!("{place} (EU)")
    } else {
        format!("{place} ({region_code})")
    };
    Some(ServerGeoInfo {
        city,
        country,
        region_code,
        is_eu,
        label_tr: label.clone(),
        label_en: label,
    })
}

/// Verified US-0 / Non-EU direct game server `/24` prefixes that sit inside
/// `178.107.8.0/21` at 155-175ms.
const STATIC_NON_EU_PREFIXES: &[([u8; 3], [u8; 4])] = &[
    ([178, 107, 13], [178, 107, 13, 102]),
    ([178, 107, 14], [178, 107, 14, 100]),
];

/// Global auth/lobby `prod-game-center-[0..20]` GCP EU `/24` prefixes.
/// NEVER routed through WARP and NEVER blocked (keeps 62-70ms Direct GCP & native TR GeoIP).
const STATIC_CENTER_PREFIXES: &[[u8; 3]] = &[
    [34, 14, 86],
    [34, 14, 103],
    [34, 34, 177],
    [34, 38, 12],
    [34, 38, 59],
    [34, 38, 101],
    [34, 38, 161],
    [34, 38, 216],
    [34, 53, 155],
    [34, 76, 61],
    [34, 77, 14],
    [34, 77, 198],
    [34, 79, 223],
    [34, 140, 150],
    [35, 205, 106],
    [35, 241, 174],
    [104, 199, 21],
    [207, 175, 46],
    [207, 175, 68],
    [207, 175, 119],
    [207, 175, 209],
];

/// EU DDoS relay proxy `/24` prefixes.
/// Direct by default; NEVER sinkholed (`5.188.179.236` also hosts TCP:443 HTTPS `sops` API).
const STATIC_RELAY_PREFIXES: &[([u8; 3], [u8; 4])] = &[
    ([37, 128, 167], [37, 128, 167, 135]),
    ([45, 147, 162], [45, 147, 162, 10]),
    ([5, 188, 150], [5, 188, 150, 10]),
    ([5, 188, 178], [5, 188, 178, 10]),
    ([5, 188, 179], [5, 188, 179, 50]),
    ([5, 188, 212], [5, 188, 212, 182]),
    ([5, 188, 229], [5, 188, 229, 10]),
    ([5, 189, 205], [5, 189, 205, 10]),
    ([83, 229, 25], [83, 229, 25, 10]),
];

/// Returns `true` if `ip` belongs to ANY of ROB RUN / Kefir's 30 direct-routed infrastructure
/// `/24` subnets (`21` GCP `prod-game-center-*` account/inventory/profile subnets such as
/// `34.34.177.122:36007` + `9` EdgeCenter HTTPS/relay subnets such as `5.188.179.236:443`).
/// Used by `BgUploadShaper` (Layer 5) so direct inventory/loot/auth traffic is NEVER shaped!
#[inline]
pub fn is_kefir_direct_infra_ip(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    let pref = [a, b, c];
    STATIC_CENTER_PREFIXES.contains(&pref)
        || STATIC_RELAY_PREFIXES.iter().any(|(rp, _)| *rp == pref)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubnetRole {
    EuGame,
    MultiGameEu,
    NonEu,
    Center,
    Relay,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Prefix24(pub [u8; 3]);

impl Prefix24 {
    pub fn from_ip(ip: Ipv4Addr) -> Self {
        let [a, b, c, _] = ip.octets();
        Self([a, b, c])
    }

    #[allow(dead_code)]
    pub fn network_ip(self) -> Ipv4Addr {
        Ipv4Addr::new(self.0[0], self.0[1], self.0[2], 0)
    }

    #[allow(dead_code)]
    pub fn to_cidr_string(self) -> String {
        self.to_string()
    }
}

impl fmt::Display for Prefix24 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}.{}.0/24", self.0[0], self.0[1], self.0[2])
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CachedPrefixEntry {
    prefix: [u8; 3],
    probe_ip: String,
    role: SubnetRole,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct FleetCacheFile {
    updated_at_unix: u64,
    entries: Vec<CachedPrefixEntry>,
}

#[derive(Clone, Debug)]
pub struct FleetCatalog {
    eu_game: BTreeMap<Prefix24, Ipv4Addr>,
    non_eu: BTreeMap<Prefix24, Ipv4Addr>,
    center: BTreeSet<Prefix24>,
    relays: BTreeMap<Prefix24, Ipv4Addr>,
}

impl Default for FleetCatalog {
    fn default() -> Self {
        Self::static_default()
    }
}

impl FleetCatalog {
    fn static_default() -> Self {
        let mut eu_game = BTreeMap::new();
        for &(p, ip) in STATIC_EU_GAME_PREFIXES {
            eu_game.insert(Prefix24(p), Ipv4Addr::from(ip));
        }
        let mut non_eu = BTreeMap::new();
        for &(p, ip) in STATIC_NON_EU_PREFIXES {
            non_eu.insert(Prefix24(p), Ipv4Addr::from(ip));
        }
        let mut center = BTreeSet::new();
        for &p in STATIC_CENTER_PREFIXES {
            center.insert(Prefix24(p));
        }
        let mut relays = BTreeMap::new();
        for &(p, ip) in STATIC_RELAY_PREFIXES {
            relays.insert(Prefix24(p), Ipv4Addr::from(ip));
        }
        Self {
            eu_game,
            non_eu,
            center,
            relays,
        }
    }

    /// Loads the static ROB RUN `0.7.0` catalog and overlays any valid entries
    /// from `data_dir/fleet_cache.json`.
    pub fn load_or_default(data_dir: &Path) -> Self {
        let mut catalog = Self::static_default();
        let cache_path = data_dir.join(FLEET_CACHE_FILE);
        if let Some(cache) = fs::read_to_string(&cache_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<FleetCacheFile>(&raw).ok())
        {
            for entry in cache.entries {
                if let Ok(probe_ip) = entry.probe_ip.parse::<Ipv4Addr>() {
                    catalog.register_dynamic_prefix(Prefix24(entry.prefix), probe_ip, entry.role);
                }
            }
        }
        catalog
    }

    /// Optionally fetches `config.json` from the ROB RUN CDN (4s timeout) to discover
    /// any newly added regional hostnames (`eu-0`, `us-0`, `ap-0`, etc.), resolves
    /// their `/24`s, and updates `data_dir/fleet_cache.json`. Silently falls back to
    /// the existing catalog on any network/DNS/parse error.
    #[allow(dead_code)]
    pub fn refresh_from_cdn_cached(&mut self, data_dir: &Path) {
        let cache_path = data_dir.join(FLEET_CACHE_FILE);
        let now = unix_now();
        if let Some(cache) = fs::read_to_string(&cache_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<FleetCacheFile>(&raw).ok())
        {
            if now.saturating_sub(cache.updated_at_unix) < FLEET_CACHE_TTL_SECS {
                return;
            }
        }

        let client = match reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(4))
            .build()
        {
            Ok(c) => c,
            Err(_) => return,
        };

        let body: serde_json::Value = match client.get(CDN_CONFIG_URL).send() {
            Ok(resp) if resp.status().is_success() => match resp.json() {
                Ok(v) => v,
                Err(_) => return,
            },
            _ => return,
        };

        let mut hosts = BTreeSet::new();
        collect_hostnames_from_json(&body, &mut hosts);

        let mut discovered = Vec::new();
        for host in hosts {
            let role = Self::classify_hostname(&host);
            if matches!(role, SubnetRole::Unknown) {
                continue;
            }
            if let Ok(addrs) = (host.as_str(), 443u16).to_socket_addrs() {
                for sa in addrs {
                    if let SocketAddr::V4(v4) = sa {
                        let ip = *v4.ip();
                        let p = Prefix24::from_ip(ip);
                        if is_valid_public_prefix(p) {
                            self.register_dynamic_prefix(p, ip, role);
                            discovered.push(CachedPrefixEntry {
                                prefix: p.0,
                                probe_ip: ip.to_string(),
                                role,
                            });
                        }
                    }
                }
            }
        }

        let cache = FleetCacheFile {
            updated_at_unix: now,
            entries: discovered,
        };
        if let Ok(json) = serde_json::to_string_pretty(&cache) {
            let _ = fs::create_dir_all(data_dir);
            let _ = fs::write(&cache_path, json);
        }
    }

    #[allow(dead_code)]
    pub fn classify_prefix(&self, p: Prefix24) -> SubnetRole {
        if self.center.contains(&p) {
            SubnetRole::Center
        } else if self.eu_game.contains_key(&p) {
            SubnetRole::EuGame
        } else if self.non_eu.contains_key(&p) {
            SubnetRole::NonEu
        } else if self.relays.contains_key(&p) {
            SubnetRole::Relay
        } else {
            SubnetRole::Unknown
        }
    }

    #[allow(dead_code)]
    pub fn classify_ip(&self, ip: Ipv4Addr) -> SubnetRole {
        self.classify_prefix(Prefix24::from_ip(ip))
    }

    #[allow(dead_code)]
    pub fn classify_hostname(host: &str) -> SubnetRole {
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if h.is_empty() {
            return SubnetRole::Unknown;
        }
        if h.contains("http-proxy")
            || h.contains("prod-game-center-")
            || h == "ghl.rob-run.kefir.games"
            || h == "sops.rob-run.kefir.games"
        {
            return SubnetRole::Center;
        }
        if h.contains("prod-game-eu-") {
            return SubnetRole::EuGame;
        }
        if h.contains("prod-game-us-")
            || h.contains("prod-game-ap-")
            || h.contains("prod-game-asia-")
            || h.contains("prod-game-na-")
            || h.contains("prod-game-sa-")
        {
            return SubnetRole::NonEu;
        }
        SubnetRole::Unknown
    }

    /// Registers a dynamically discovered `/24` prefix while preserving safety
    /// invariants: private/WARP ranges are ignored, and known `Center` or `Relay`
    /// prefixes are never downgraded to `EuGame` or `NonEu`.
    #[allow(dead_code)]
    pub fn register_dynamic_prefix(&mut self, p: Prefix24, probe_ip: Ipv4Addr, role: SubnetRole) {
        if role == SubnetRole::Unknown || !is_valid_public_prefix(p) {
            return;
        }
        // Protect static authoritative prefixes from mis-reclassification.
        if is_static_center_prefix(p) {
            return;
        }
        if is_static_relay_prefix(p) && role != SubnetRole::Relay {
            return;
        }
        if is_static_eu_prefix(p) && role != SubnetRole::EuGame {
            return;
        }
        if is_static_non_eu_prefix(p) && role != SubnetRole::NonEu {
            return;
        }

        match role {
            SubnetRole::Center => {
                self.eu_game.remove(&p);
                self.non_eu.remove(&p);
                self.relays.remove(&p);
                self.center.insert(p);
            }
            SubnetRole::EuGame => {
                if !self.center.contains(&p) && !self.relays.contains_key(&p) && !self.non_eu.contains_key(&p) {
                    self.eu_game.entry(p).or_insert(probe_ip);
                }
            }
            SubnetRole::NonEu => {
                if !self.center.contains(&p) && !self.relays.contains_key(&p) && !self.eu_game.contains_key(&p) {
                    self.non_eu.entry(p).or_insert(probe_ip);
                }
            }
            SubnetRole::Relay => {
                if !self.center.contains(&p) && !self.eu_game.contains_key(&p) && !self.non_eu.contains_key(&p) {
                    self.relays.entry(p).or_insert(probe_ip);
                }
            }
            SubnetRole::MultiGameEu | SubnetRole::Unknown => {}
        }
    }

    pub fn eu_game_prefixes(&self) -> Vec<(Prefix24, Ipv4Addr)> {
        self.eu_game.iter().map(|(&p, &ip)| (p, ip)).collect()
    }

    pub fn non_eu_prefixes(&self) -> Vec<Prefix24> {
        self.non_eu.keys().copied().collect()
    }

    #[allow(dead_code)]
    pub fn relay_prefixes(&self) -> Vec<(Prefix24, Ipv4Addr)> {
        self.relays.iter().map(|(&p, &ip)| (p, ip)).collect()
    }
}

/// Fast zero-allocation static classification helper for sibling modules (e.g. `gamewatch`).
pub(crate) fn classify_static_ip(ip: Ipv4Addr) -> SubnetRole {
    let p = Prefix24::from_ip(ip);
    if is_static_center_prefix(p) {
        SubnetRole::Center
    } else if is_static_eu_prefix(p) {
        SubnetRole::EuGame
    } else if is_static_non_eu_prefix(p) {
        SubnetRole::NonEu
    } else if is_static_relay_prefix(p) {
        SubnetRole::Relay
    } else {
        SubnetRole::Unknown
    }
}

fn is_static_eu_prefix(p: Prefix24) -> bool {
    STATIC_EU_GAME_PREFIXES.iter().any(|&(k, _)| k == p.0)
}

fn is_static_non_eu_prefix(p: Prefix24) -> bool {
    STATIC_NON_EU_PREFIXES.iter().any(|&(k, _)| k == p.0)
}

fn is_static_center_prefix(p: Prefix24) -> bool {
    STATIC_CENTER_PREFIXES.contains(&p.0)
}

fn is_static_relay_prefix(p: Prefix24) -> bool {
    STATIC_RELAY_PREFIXES.iter().any(|&(k, _)| k == p.0)
}

fn is_valid_public_prefix(p: Prefix24) -> bool {
    let [a, b, _] = p.0;
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if a == 169 && b == 254 {
        return false;
    }
    if a == 172 && (16..=31).contains(&b) {
        return false;
    }
    if a == 192 && b == 168 {
        return false;
    }
    // Never classify Cloudflare WARP / Anycast ingress ranges as game subnets.
    if (a == 162 && b == 159) || (a == 188 && b == 114) {
        return false;
    }
    true
}

fn collect_hostnames_from_json(value: &serde_json::Value, out: &mut BTreeSet<String>) {
    match value {
        serde_json::Value::String(s) => {
            if let Some(host) = extract_robrun_hostname(s) {
                out.insert(host);
            }
        }
        serde_json::Value::Array(arr) => {
            for item in arr {
                collect_hostnames_from_json(item, out);
            }
        }
        serde_json::Value::Object(map) => {
            for (k, v) in map {
                if let Some(host) = extract_robrun_hostname(k) {
                    out.insert(host);
                }
                collect_hostnames_from_json(v, out);
            }
        }
        _ => {}
    }
}

fn extract_robrun_hostname(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if !lower.contains("rob-run.kefir.games") {
        return None;
    }
    let without_scheme = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
        .unwrap_or(&lower);
    let host_port = without_scheme.split('/').next().unwrap_or("");
    let host = host_port
        .split(':')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    if host.ends_with("rob-run.kefir.games") && !host.contains(char::is_whitespace) {
        Some(host.to_string())
    } else {
        None
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_authoritative_robrun_fleet() {
        let catalog = FleetCatalog::default();

        // US-0 / Non-EU inside 178.107.8.0/21
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(178, 107, 13, 102)), SubnetRole::NonEu);
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(178, 107, 14, 100)), SubnetRole::NonEu);

        // EU-0 direct game /24s ONLY (.10, .11, .12, .15)
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(178, 107, 10, 199)), SubnetRole::EuGame);
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(178, 107, 11, 16)), SubnetRole::EuGame);
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(178, 107, 12, 77)), SubnetRole::EuGame);
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(178, 107, 15, 60)), SubnetRole::EuGame);

        // Neighboring /24s inside old /21 MUST NOT be blindly classified as EuGame
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(178, 107, 8, 1)), SubnetRole::Unknown);
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(178, 107, 9, 1)), SubnetRole::Unknown);

        // Global auth/lobby GCP Center (never routed or blocked)
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(35, 205, 106, 110)), SubnetRole::Center);
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(34, 34, 177, 122)), SubnetRole::Center);
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(207, 175, 68, 104)), SubnetRole::Center);
        assert_eq!(STATIC_CENTER_PREFIXES.len(), 21);

        // EU DDoS Relays (Direct by default, never sinkholed; 5.188.179.236 hosts sops TCP:443)
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(5, 188, 179, 236)), SubnetRole::Relay);
        assert_eq!(catalog.classify_ip(Ipv4Addr::new(37, 128, 167, 135)), SubnetRole::Relay);
        assert_eq!(catalog.relay_prefixes().len(), 9);
        assert_eq!(catalog.eu_game_prefixes().len(), 4);
        assert_eq!(catalog.non_eu_prefixes().len(), 2);
    }

    #[test]
    fn classifies_robrun_hostnames_and_guards_dynamic_registration() {
        assert_eq!(
            FleetCatalog::classify_hostname("prod-game-eu-0-meta-gcore-25.rob-run.kefir.games."),
            SubnetRole::EuGame
        );
        assert_eq!(
            FleetCatalog::classify_hostname("prod-game-center-17.rob-run.kefir.games."),
            SubnetRole::Center
        );
        assert_eq!(
            FleetCatalog::classify_hostname("prod-edgecenter-sops-http-proxy-0.rob-run.kefir.games."),
            SubnetRole::Center
        );
        assert_eq!(
            FleetCatalog::classify_hostname("prod-game-us-0-meta-gcore-0.rob-run.kefir.games."),
            SubnetRole::NonEu
        );
        assert_eq!(
            FleetCatalog::classify_hostname("prod-game-ap-0-shooter-g1-gcore-0.rob-run.kefir.games."),
            SubnetRole::NonEu
        );
        assert_eq!(
            FleetCatalog::classify_hostname("prod-game-na-1-battle-0.rob-run.kefir.games"),
            SubnetRole::NonEu
        );

        let mut catalog = FleetCatalog::default();
        // Attempting to overwrite Center or Relay with NonEu must be ignored.
        catalog.register_dynamic_prefix(Prefix24([35, 205, 106]), Ipv4Addr::new(35, 205, 106, 1), SubnetRole::NonEu);
        catalog.register_dynamic_prefix(Prefix24([5, 188, 179]), Ipv4Addr::new(5, 188, 179, 236), SubnetRole::NonEu);
        assert_eq!(catalog.classify_prefix(Prefix24([35, 205, 106])), SubnetRole::Center);
        assert_eq!(catalog.classify_prefix(Prefix24([5, 188, 179])), SubnetRole::Relay);

        // Private & WARP Anycast prefixes must never be registered.
        catalog.register_dynamic_prefix(Prefix24([162, 159, 193]), Ipv4Addr::new(162, 159, 193, 13), SubnetRole::EuGame);
        catalog.register_dynamic_prefix(Prefix24([192, 168, 1]), Ipv4Addr::new(192, 168, 1, 1), SubnetRole::NonEu);
        assert_eq!(catalog.classify_prefix(Prefix24([162, 159, 193])), SubnetRole::Unknown);
        assert_eq!(catalog.classify_prefix(Prefix24([192, 168, 1])), SubnetRole::Unknown);

        // Genuine new Non-EU prefix succeeds.
        catalog.register_dynamic_prefix(Prefix24([198, 51, 100]), Ipv4Addr::new(198, 51, 100, 42), SubnetRole::NonEu);
        assert_eq!(catalog.classify_prefix(Prefix24([198, 51, 100])), SubnetRole::NonEu);

        assert_eq!(Prefix24([178, 107, 12]).to_cidr_string(), "178.107.12.0/24");
        assert_eq!(Prefix24([178, 107, 12]).network_ip(), Ipv4Addr::new(178, 107, 12, 0));

        // Verify Roblox extra prefixes strictly exclude US-West 128.116.95.0/24 and include EU 128.116.21.0/24 (.3 edge)
        let rbx = verified_extra_game_prefixes("Roblox");
        assert!(rbx.iter().all(|(p, _)| p.0 != [128, 116, 95]));
        assert!(rbx.iter().any(|(p, ip)| p.0 == [128, 116, 21] && *ip == Ipv4Addr::new(128, 116, 21, 3)));
        assert!(rbx.iter().any(|(p, ip)| p.0 == [128, 116, 31] && *ip == Ipv4Addr::new(128, 116, 31, 3)));

        // Verify live Game Server Geo classifier accurately detects Roblox LA/NY US vs EU & ROB RUN EU-0/US-0
        let la = classify_known_server_geo(Ipv4Addr::new(128, 116, 63, 33)).unwrap();
        assert!(!la.is_eu);
        assert!(la.label_tr.contains("Los Angeles"));
        let ny = classify_known_server_geo(Ipv4Addr::new(128, 116, 30, 33)).unwrap();
        assert!(!ny.is_eu);
        assert!(ny.label_tr.contains("New York"));
        let fra = classify_known_server_geo(Ipv4Addr::new(128, 116, 44, 33)).unwrap();
        assert!(fra.is_eu);
        assert!(fra.label_tr.contains("Frankfurt"));
        assert_eq!(roblox_probe_edge_for_ip(Ipv4Addr::new(128, 116, 44, 33)), Some(Ipv4Addr::new(128, 116, 44, 3)));
        let rr_eu = classify_known_server_geo(Ipv4Addr::new(178, 107, 10, 211)).unwrap();
        assert!(rr_eu.is_eu);
        assert!(rr_eu.label_tr.contains("EU-0"));

        // Verify Universal EU Cloud/Game Probe Anchors (Rocket League AWS/GCP/i3D, Riot, Non-EU guard)
        assert_eq!(
            regional_probe_anchor_for_ip(Ipv4Addr::new(18, 156, 213, 242), None),
            Some(ProbeTarget::Tcp(Ipv4Addr::new(3, 78, 202, 190), 443))
        );
        assert_eq!(
            regional_probe_anchor_for_ip(Ipv4Addr::new(13, 38, 114, 55), None),
            Some(ProbeTarget::Tcp(Ipv4Addr::new(13, 39, 221, 36), 443))
        );
        assert_eq!(
            regional_probe_anchor_for_ip(Ipv4Addr::new(34, 18, 107, 12), None),
            Some(ProbeTarget::Icmp(Ipv4Addr::new(35, 241, 174, 168)))
        );
        assert_eq!(
            regional_probe_anchor_for_ip(Ipv4Addr::new(185, 179, 200, 42), None),
            Some(ProbeTarget::Icmp(Ipv4Addr::new(213, 163, 64, 1)))
        );
        // Sydney Non-EU & Istanbul TR local MUST NOT map to EU tunnel anchors!
        let syd = classify_known_server_geo(Ipv4Addr::new(3, 26, 120, 254)).unwrap();
        assert!(!syd.is_eu);
        assert_eq!(regional_probe_anchor_for_ip(Ipv4Addr::new(3, 26, 120, 254), Some(&syd)), None);
        let ist = classify_known_server_geo(Ipv4Addr::new(104, 160, 143, 212)).unwrap();
        assert_eq!(ist.country, "TR");
        assert_eq!(regional_probe_anchor_for_ip(Ipv4Addr::new(104, 160, 143, 212), Some(&ist)), None);
    }
}

//! EAC-safe read-only multiplayer game & ROB RUN `Player.log` state watcher.
//!
//! Combines `crate::get_running_processes()`, Win32 `iphlpapi::GetExtendedUdpTable`
//! (to confirm `ROB RUN.exe` holds open UDP sockets), and incremental tailing of
//! `%USERPROFILE%\AppData\LocalLow\Kefir\ROB RUN\Player.log` to maintain an exact
//! set of currently connected peers for Flow Pinning without ever touching game memory.

use crate::smart_lag::fleet::{classify_static_ip, SubnetRole};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs::File,
    io::{Read, Seek, SeekFrom},
    net::{Ipv4Addr, SocketAddrV4},
    path::PathBuf,
};

const INITIAL_TAIL_BYTES: u64 = 65_536;
const MAX_CHUNK_BYTES: u64 = 4 * 1024 * 1024;

const MONITORED_GAME_EXES: &[(&str, &str)] = &[
    ("rob run.exe", "ROB RUN"),
    ("start_protected_game.exe", "ROB RUN (EAC)"),
    ("robloxplayerbeta.exe", "Roblox"),
    ("cs2.exe", "Counter-Strike 2"),
    ("valorant-win64-shipping.exe", "VALORANT"),
    ("league of legends.exe", "League of Legends"),
    ("fortniteclient-win64-shipping.exe", "Fortnite"),
    ("tslgame.exe", "PUBG"),
    ("r5apex.exe", "Apex Legends"),
    ("rocketleague.exe", "Rocket League"),
    ("rustclient.exe", "Rust"),
    ("overwatch.exe", "Overwatch 2"),
    ("escapefromtarkov.exe", "Escape from Tarkov"),
    ("rainbowsix.exe", "Rainbow Six Siege"),
    ("rainbowsix_vulkan.exe", "Rainbow Six Siege"),
    ("dota2.exe", "Dota 2"),
    ("cod.exe", "Call of Duty"),
    ("deadbydaylight-win64-shipping.exe", "Dead by Daylight"),
    ("fivem.exe", "FiveM"),
    ("fivem_gtaprocess.exe", "FiveM"),
    ("gta5.exe", "GTA V"),
    ("fc26.exe", "EA SPORTS FC"),
    ("fc25.exe", "EA SPORTS FC"),
    ("fc24.exe", "EA SPORTS FC"),
    ("minecraft.windows.exe", "Minecraft"),
    ("lunarclient.exe", "Minecraft"),
    ("bf2042.exe", "Battlefield 2042"),
    ("bfv.exe", "Battlefield V"),
    ("bf1.exe", "Battlefield 1"),
    ("discovery.exe", "THE FINALS"),
    ("marvel-win64-shipping.exe", "Marvel Rivals"),
    ("destiny2.exe", "Destiny 2"),
    ("brawlhalla.exe", "Brawlhalla"),
    ("efootball.exe", "eFootball"),
    ("warthunder.exe", "War Thunder"),
    ("aces.exe", "War Thunder"),
    ("worldoftanks.exe", "World of Tanks"),
    ("helldivers2.exe", "Helldivers 2"),
    ("huntgame.exe", "Hunt: Showdown"),
    ("dayz_x64.exe", "DayZ"),
    ("squadgame.exe", "Squad"),
    ("fallguys_client_game.exe", "Fall Guys"),
    ("phasmophobia.exe", "Phasmophobia"),
    ("repo.exe", "R.E.P.O."),
    ("lethal company.exe", "Lethal Company"),
    ("palworld-win64-shipping.exe", "Palworld"),
    ("deltaforceclient-win64-shipping.exe", "Delta Force"),
    ("arenabreakoutinfinite.exe", "Arena Breakout"),
    ("pubg-lite.exe", "PUBG"),
    ("pathofexile.exe", "Path of Exile"),
    ("pathofexilesteam.exe", "Path of Exile"),
];

/// Fast passive read-only check for whether ROB RUN (or its EAC launcher) is currently running.
pub fn is_robrun_process_running() -> bool {
    let (_, is_robrun, _, _) = detect_running_games();
    is_robrun
}

/// Fast passive read-only check for whether ANY monitored multiplayer game is currently running.
/// Used by `supervisor.rs` to suppress mid-match background WinDivert/PAC/netsh churn.
pub fn is_any_monitored_game_running() -> bool {
    let (detected, _, _, _) = detect_running_games();
    detected.is_some()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActivePeer {
    pub slot_id: String,
    pub ip: Ipv4Addr,
    pub port: u16,
    pub host: Option<String>,
    pub is_proxy: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GameLogAnomaly {
    pub kind: String,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct GameWatchSnapshot {
    pub detected_game: Option<String>,
    pub is_robrun: bool,
    pub active_game_pids: Vec<u32>,
    pub current_region: Option<String>,
    pub proxy_preferred_detected: bool,
    pub active_peers: Vec<ActivePeer>,
    pub observed_hosts: Vec<(String, Vec<Ipv4Addr>)>,
    pub anomalies: Vec<GameLogAnomaly>,
    pub recent_network_lines: Vec<String>,
    /// True when ROB RUN transitioned between lobby/loading/match (`StartGameProcessor`,
    /// `LoadingScreenUpdater`, `DisconnectedNetworkPeerPacket`, or new `battle` server IP).
    pub match_transition_detected: bool,
    /// Pre-connect game server IPs announced by read-only game logs (e.g. Rocket League
    /// `HandleServerReserved` `GameURL` logged ~3.3s before `Browse:`) so SmartLag can
    /// pre-install the optimal `/24` route BEFORE packet #1 leaves the PC!
    pub preconnect_game_ips: Vec<Ipv4Addr>,
}

pub struct GameWatcher {
    log_path: Option<PathBuf>,
    log_offset: u64,
    log_initialized: bool,
    rl_log_path: Option<PathBuf>,
    rl_log_offset: u64,
    rl_log_initialized: bool,
    pending_preconnect_ips: Vec<Ipv4Addr>,
    rl_active_peer: Option<ActivePeer>,
    current_region: Option<String>,
    proxy_preferred_detected: bool,
    robrun_udp_sockets: usize,
    active_peers: BTreeMap<String, ActivePeer>,
    slot_hosts: HashMap<String, String>,
    slot_proxy_preferred: HashMap<String, bool>,
    observed_hosts: BTreeMap<String, Vec<Ipv4Addr>>,
    pending_anomalies: Vec<GameLogAnomaly>,
    recent_network_lines: VecDeque<String>,
    suppress_anomalies: bool,
    pending_match_transition: bool,
    last_battle_ip: Option<Ipv4Addr>,
}

impl Default for GameWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl GameWatcher {
    pub fn new() -> Self {
        let log_path = std::env::var_os("USERPROFILE").map(|p| {
            PathBuf::from(p).join(r"AppData\LocalLow\Kefir\ROB RUN\Player.log")
        });
        let rl_log_path = std::env::var_os("USERPROFILE").map(|p| {
            PathBuf::from(p).join(r"Documents\My Games\Rocket League\TAGame\Logs\Launch.log")
        });
        Self {
            log_path,
            log_offset: 0,
            log_initialized: false,
            rl_log_path,
            rl_log_offset: 0,
            rl_log_initialized: false,
            pending_preconnect_ips: Vec::new(),
            rl_active_peer: None,
            current_region: None,
            proxy_preferred_detected: false,
            robrun_udp_sockets: 0,
            active_peers: BTreeMap::new(),
            slot_hosts: HashMap::new(),
            slot_proxy_preferred: HashMap::new(),
            observed_hosts: BTreeMap::new(),
            pending_anomalies: Vec::new(),
            recent_network_lines: VecDeque::with_capacity(24),
            suppress_anomalies: false,
            pending_match_transition: false,
            last_battle_ip: None,
        }
    }

    /// Polls running game processes, Win32 `GetExtendedUdpTable` for `ROB RUN.exe`,
    /// and incrementally tails `Player.log` to produce the current snapshot.
    pub fn poll(&mut self) -> GameWatchSnapshot {
        let (detected_game, is_robrun, robrun_pids, all_game_pids) = detect_running_games();
        self.robrun_udp_sockets = if robrun_pids.is_empty() {
            0
        } else {
            count_udp_sockets_for_pids(&robrun_pids)
        };

        let robrun_exe_active = !robrun_pids.is_empty();
        if !robrun_exe_active {
            // ROB RUN.exe is not running: clear live peers, stale region, & proxy penalty state,
            // and fast-forward offset to current EOF so a future launch doesn't replay
            // stale peers before Unity truncates Player.log.
            self.active_peers.clear();
            self.current_region = None;
            self.proxy_preferred_detected = false;
            if let Some(meta) = self
                .log_path
                .as_ref()
                .and_then(|path| std::fs::metadata(path).ok())
            {
                self.log_offset = meta.len();
                self.log_initialized = true;
            }
        } else {
            self.tail_player_log();
        }

        // Rocket League read-only pre-connect Launch.log tailer (~3.3s before match connect!)
        let rl_running = detected_game
            .as_deref()
            .map(|g| g.eq_ignore_ascii_case("Rocket League"))
            .unwrap_or(false);
        if rl_running {
            self.tail_rocket_league_log();
        } else {
            self.rl_active_peer = None;
            if let Some(meta) = self
                .rl_log_path
                .as_ref()
                .and_then(|path| std::fs::metadata(path).ok())
            {
                self.rl_log_offset = meta.len();
                self.rl_log_initialized = true;
            }
        }

        self.build_snapshot(detected_game, is_robrun, all_game_pids)
    }

    /// Returns the last observed count of IPv4 UDP sockets owned by `ROB RUN.exe`.
    #[allow(dead_code)]
    pub fn robrun_udp_socket_count(&self) -> usize {
        self.robrun_udp_sockets
    }

    /// Pure log-ingestion entrypoint for deterministic unit tests (no filesystem or process I/O).
    #[allow(dead_code)]
    pub fn parse_log_chunk_for_test(&mut self, chunk: &str, robrun_running: bool) -> GameWatchSnapshot {
        if robrun_running {
            self.ingest_log_chunk(chunk);
        } else {
            self.active_peers.clear();
            self.proxy_preferred_detected = false;
        }
        let detected_game = if robrun_running {
            Some("ROB RUN".to_string())
        } else {
            None
        };
        self.build_snapshot(detected_game, robrun_running, Vec::new())
    }

    fn build_snapshot(
        &mut self,
        detected_game: Option<String>,
        is_robrun: bool,
        active_game_pids: Vec<u32>,
    ) -> GameWatchSnapshot {
        let anomalies = std::mem::take(&mut self.pending_anomalies);
        let match_transition_detected = std::mem::take(&mut self.pending_match_transition);
        let preconnect_game_ips = std::mem::take(&mut self.pending_preconnect_ips);
        let mut active_peers: Vec<ActivePeer> = self.active_peers.values().cloned().collect();
        if !is_robrun {
            if let Some(ref rl_peer) = self.rl_active_peer {
                active_peers.push(rl_peer.clone());
            }
        }
        GameWatchSnapshot {
            detected_game,
            is_robrun,
            active_game_pids,
            current_region: self.current_region.clone(),
            proxy_preferred_detected: self.proxy_preferred_detected,
            active_peers,
            observed_hosts: self
                .observed_hosts
                .iter()
                .map(|(h, ips)| (h.clone(), ips.clone()))
                .collect(),
            anomalies,
            recent_network_lines: self.recent_network_lines.iter().cloned().collect(),
            match_transition_detected,
            preconnect_game_ips,
        }
    }

    fn tail_rocket_league_log(&mut self) {
        let Some(ref path) = self.rl_log_path else {
            return;
        };
        let Ok(mut file) = File::open(path) else {
            return;
        };
        let Ok(meta) = file.metadata() else {
            return;
        };
        let len = meta.len();
        if !self.rl_log_initialized {
            self.rl_log_offset = len.saturating_sub(32_768);
            self.rl_log_initialized = true;
        } else if len < self.rl_log_offset {
            self.rl_log_offset = 0;
            self.rl_active_peer = None;
        }
        if len <= self.rl_log_offset {
            return;
        }
        let to_read = (len - self.rl_log_offset).min(512 * 1024) as usize;
        if file.seek(SeekFrom::Start(self.rl_log_offset)).is_err() {
            return;
        }
        let mut buf = vec![0u8; to_read];
        let Ok(n) = file.read(&mut buf) else {
            return;
        };
        self.rl_log_offset = self.rl_log_offset.saturating_add(n as u64);
        let chunk = String::from_utf8_lossy(&buf[..n]);
        self.ingest_rocket_league_chunk(&chunk);
    }

    pub(crate) fn ingest_rocket_league_chunk(&mut self, chunk: &str) {
        for raw_line in chunk.lines() {
            let line = raw_line.trim();
            if line.contains("GameURL=\"") {
                if let Some(val) = extract_quoted_kv(line, "GameURL=\"") {
                    if let Ok(sa) = val.parse::<SocketAddrV4>() {
                        let ip = *sa.ip();
                        if !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() {
                            if !self.pending_preconnect_ips.contains(&ip) {
                                self.pending_preconnect_ips.push(ip);
                            }
                        }
                    }
                }
            }
            if line.contains("DevNet: Browse:") {
                if let Some(rest) = line.split("DevNet: Browse:").nth(1) {
                    let host_port = rest.trim().split('/').next().unwrap_or("").trim();
                    if let Ok(sa) = host_port.parse::<SocketAddrV4>() {
                        let ip = *sa.ip();
                        if !ip.is_private() && !ip.is_loopback() && !ip.is_unspecified() {
                            self.rl_active_peer = Some(ActivePeer {
                                slot_id: "battle".into(),
                                ip,
                                port: sa.port(),
                                host: None,
                                is_proxy: false,
                            });
                            self.pending_match_transition = true;
                        }
                    }
                }
            }
            if line.contains("Control channel closed")
                || line.contains("Sending unstable close")
            {
                self.rl_active_peer = None;
            }
        }
    }

    fn tail_player_log(&mut self) {
        let path = match self.log_path.clone() {
            Some(p) => p,
            None => return,
        };
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(_) => return,
        };
        let len = match file.metadata() {
            Ok(m) => m.len(),
            Err(_) => return,
        };

        let initial_catchup = !self.log_initialized;
        if !self.log_initialized {
            self.log_offset = len.saturating_sub(INITIAL_TAIL_BYTES);
            self.log_initialized = true;
        } else if len < self.log_offset {
            // Log rotated or truncated on new game launch.
            self.log_offset = 0;
            self.active_peers.clear();
            self.slot_hosts.clear();
            self.slot_proxy_preferred.clear();
            self.proxy_preferred_detected = false;
        }

        if len <= self.log_offset {
            return;
        }
        if len - self.log_offset > MAX_CHUNK_BYTES {
            self.log_offset = len.saturating_sub(INITIAL_TAIL_BYTES);
        }

        if file.seek(SeekFrom::Start(self.log_offset)).is_err() {
            return;
        }

        let mut raw = Vec::new();
        if file.read_to_end(&mut raw).is_err() || raw.is_empty() {
            return;
        }

        // Avoid splitting a half-written trailing line unless no newline exists in a large buffer.
        let consume_len = if raw.ends_with(b"\n") {
            raw.len()
        } else if let Some(last_nl) = raw.iter().rposition(|&b| b == b'\n') {
            last_nl + 1
        } else if raw.len() >= 4096 {
            raw.len()
        } else {
            return;
        };

        self.log_offset = self.log_offset.saturating_add(consume_len as u64);
        let text = String::from_utf8_lossy(&raw[..consume_len]);
        self.suppress_anomalies = initial_catchup;
        self.ingest_log_chunk(&text);
        self.suppress_anomalies = false;
    }

    fn ingest_log_chunk(&mut self, chunk: &str) {
        for line in chunk.lines() {
            self.process_log_line(line);
        }
    }

    fn record_anomaly(&mut self, kind: &str, line: &str) {
        if self.suppress_anomalies || self.pending_anomalies.len() >= 16 {
            return;
        }
        let trimmed: String = line.trim().chars().take(240).collect();
        self.pending_anomalies.push(GameLogAnomaly {
            kind: kind.to_string(),
            detail: crate::diag::redact(&trimmed),
        });
    }

    fn process_log_line(&mut self, line: &str) {
        let trimmed = line.trim();
        if trimmed.contains("[Network]") || trimmed.contains("[EOS]") || trimmed.contains("ErrorHostPacket") {
            if self.recent_network_lines.len() >= 24 {
                self.recent_network_lines.pop_front();
            }
            let clean: String = crate::diag::redact(trimmed).chars().take(240).collect();
            self.recent_network_lines.push_back(clean);
        }

        // Real-time ROB RUN engine/network anomaly extraction for Blackbox Flight Recorder
        if trimmed.contains("ErrorHostPacket")
            || trimmed.contains("errorCode=10055")
            || (trimmed.contains("10055") && trimmed.contains("[Network]"))
        {
            self.record_anomaly("enet_buffer_overflow_10055", trimmed);
        } else if trimmed.contains("LoadingFailedConfigError")
            || trimmed.contains("ConfigLoadingFailed")
            || trimmed.contains("E-0101")
        {
            self.record_anomaly("robrun_config_load_e0101", trimmed);
        } else if trimmed.contains("Can't join voice room") || trimmed.contains("ProxyAddressesRefreshUpdater Refresh failed") {
            self.record_anomaly("robrun_eos_or_proxy_refresh_fail", trimmed);
        } else if trimmed.contains("UserKicked")
            || (trimmed.contains("anti_cheat")
                && (trimmed.contains("timeout")
                    || trimmed.contains("Timeout")
                    || trimmed.contains("violat")
                    || trimmed.contains("disconnect")))
        {
            self.record_anomaly("anticheat_or_kick", trimmed);
        } else if trimmed.contains("[Network]")
            && (trimmed.contains("TimedOut")
                || trimmed.contains("Timeout")
                || trimmed.contains("ConnectionLost")
                || trimmed.contains("SendReliable failed"))
        {
            self.record_anomaly("robrun_network_timeout", trimmed);
        } else if trimmed.contains("OutOfMemory") || trimmed.contains("Could not allocate memory") {
            self.record_anomaly("unity_out_of_memory", trimmed);
        }

        // Match/loading transition signals -> suppress Blackbox rx_freeze/rx_jitter false triggers for 8s
        if !self.suppress_anomalies
            && (trimmed.contains("StartGameProcessor") || trimmed.contains("LoadingScreenUpdater"))
        {
            self.pending_match_transition = true;
        }

        // 1. Session shutdown clears active peers and proxy penalty state.
        if line.contains("NotifyDisconnected") && line.contains("ShutdownInvoked") {
            self.active_peers.clear();
            self.proxy_preferred_detected = false;
            self.last_battle_ip = None;
            return;
        }

        // 2. Proxy penalty signal ("direct connection lost quickly, proxy preferred" or isProxyPreferred=True).
        if line.contains("direct connection lost quickly, proxy preferred") {
            self.proxy_preferred_detected = true;
            self.record_anomaly("robrun_proxy_penalty_fallback", trimmed);
            if let Some(id) = extract_kv(line, "id=") {
                self.slot_proxy_preferred.insert(id.to_string(), true);
            }
            if let Some(raw_host) = extract_kv(line, "host=") {
                let host = normalize_host(raw_host);
                if let Some(region) = extract_region_from_host(&host) {
                    self.current_region = Some(region);
                }
            }
            return;
        }

        // 3. ConnectUpdater.GetAddress started / completed
        if line.contains("ConnectUpdater.GetAddress") {
            let slot_id = extract_kv(line, "id=").map(str::to_string);
            let host = extract_kv(line, "host=").map(normalize_host);

            if let Some(ref h) = host {
                if let Some(region) = extract_region_from_host(h) {
                    self.current_region = Some(region);
                }
                if let Some(ref id) = slot_id {
                    self.slot_hosts.insert(id.clone(), h.clone());
                }
            }

            if let Some(pref) = extract_kv(line, "isProxyPreferred=") {
                let is_pref = pref.eq_ignore_ascii_case("true");
                if is_pref {
                    self.proxy_preferred_detected = true;
                }
                if let Some(ref id) = slot_id {
                    self.slot_proxy_preferred.insert(id.clone(), is_pref);
                }
            }

            if line.contains("completed") {
                let addrs = extract_addresses(line);
                if let (Some(h), false) = (host, addrs.is_empty()) {
                    let entry = self.observed_hosts.entry(h).or_default();
                    for ip in addrs {
                        if !entry.contains(&ip) {
                            entry.push(ip);
                        }
                    }
                }
            }
            return;
        }

        // 4. ConnectUpdater.PeerConnect started / complete -> mark slot ACTIVE.
        if line.contains("ConnectUpdater.PeerConnect")
            && (line.contains("started") || line.contains("complete"))
        {
            if let (Some(id), Some(addr_raw)) = (extract_kv(line, "id="), extract_kv(line, "address=")) {
                let cleaned = addr_raw.trim_end_matches([',', ';', '.']);
                if let Ok(sa) = cleaned.parse::<SocketAddrV4>() {
                    let ip = *sa.ip();
                    let port = sa.port();
                    let host = self.slot_hosts.get(id).cloned();
                    if let Some(region) = host.as_deref().and_then(extract_region_from_host) {
                        self.current_region = Some(region);
                    }
                    let role = classify_static_ip(ip);
                    let proxy_pref = self.slot_proxy_preferred.get(id).copied().unwrap_or(false);
                    let is_proxy = role == SubnetRole::Relay
                        || (proxy_pref && !matches!(role, SubnetRole::EuGame | SubnetRole::Center));
                    if id == "battle" && self.last_battle_ip != Some(ip) {
                        self.last_battle_ip = Some(ip);
                        if !self.suppress_anomalies {
                            self.pending_match_transition = true;
                        }
                    }
                    self.active_peers.insert(
                        id.to_string(),
                        ActivePeer {
                            slot_id: id.to_string(),
                            ip,
                            port,
                            host,
                            is_proxy,
                        },
                    );
                }
            }
            return;
        }

        // 5. Peer disconnect events unlock Flow Pinning for that slot's /24.
        if let Some(idx) = line.find("DisconnectedNetworkPeerPacket") {
            if !self.suppress_anomalies {
                self.pending_match_transition = true;
            }
            let after = line[idx + "DisconnectedNetworkPeerPacket".len()..].trim_start();
            if let Some(id) = after.split_whitespace().next() {
                let cleaned = id.trim_end_matches(['.', ',', ';']);
                if !cleaned.is_empty() {
                    if cleaned == "battle" {
                        self.last_battle_ip = None;
                    }
                    self.active_peers.remove(cleaned);
                }
            }
            return;
        }

        if line.contains("StoppedHostPacket") {
            if let Some(id) = extract_kv(line, "hostName=") {
                let cleaned = id.trim_end_matches(['.', ',', ';']);
                self.active_peers.remove(cleaned);
            }
            return;
        }

        // 6. Fallback check if isProxyPreferred=True appears on any other network line.
        if extract_kv(line, "isProxyPreferred=")
            .is_some_and(|pref| pref.eq_ignore_ascii_case("true"))
        {
            self.proxy_preferred_detected = true;
        }
    }
}

/// Reads a compact, high-signal digest of `%USERPROFILE%\AppData\LocalLow\Kefir\ROB RUN\Player.log`
/// by reading the last ~96 KB and stripping repetitive Unity C# stack-trace boilerplate
/// (`System.Threading.*`, `UnityEngine.DebugLogHandler`, `Utils.CustomLoggers`, obfuscated frames)
/// so 12-16 KB holds 10x more real timestamped network/EOS/error events.
pub fn read_robrun_player_log_tail(max_bytes: usize) -> String {
    let Some(profile) = std::env::var_os("USERPROFILE") else {
        return String::from("(USERPROFILE yok)");
    };
    let path = PathBuf::from(profile).join(r"AppData\LocalLow\Kefir\ROB RUN\Player.log");
    if !path.exists() {
        return String::from("(ROB RUN Player.log bulunamadı)");
    }
    let raw = crate::diag::read_tail(&path, max_bytes.saturating_mul(6).max(65_536));
    let filtered = compact_unity_player_log(&raw, max_bytes);
    crate::diag::redact(&filtered)
}

/// Parses `[YYYY-MM-DD HH:MM:SS.mmm] [frame]` pairs + `Use target:` / `Change state:` / Unity GC
/// `Total: XX.X ms (FindLiveObjects:...)` lines from ROB RUN `Player.log` into a compact header
/// so every Blackbox report shows real match FPS and exact loot/state/GC events.
pub fn summarize_unity_fps_and_events(raw: &str) -> String {
    let lines: Vec<&str> = raw.lines().collect();
    let mut match_fps: Vec<f32> = Vec::new();
    let mut menu_peak_fps: f32 = 0.0;
    let mut prev_sample: Option<(f64, u64)> = None;
    let mut events: Vec<String> = Vec::new();
    let mut last_ts: &str = "";

    fn parse_hms_secs(s: &str) -> Option<f64> {
        let mut p = s.split(':');
        let h: f64 = p.next()?.parse().ok()?;
        let m: f64 = p.next()?.parse().ok()?;
        let sec: f64 = p.next()?.parse().ok()?;
        Some(h * 3600.0 + m * 60.0 + sec)
    }

    for (i, line) in lines.iter().enumerate() {
        let t = line.trim();
        if t.starts_with('[') && t.len() >= 28 {
            if let Some(end_ts) = t.find("] [") {
                let ts_full = &t[1..end_ts];
                let rest = &t[end_ts + 3..];
                if let Some(end_f) = rest.find(']') {
                    if let (Some(hms), Ok(frame)) = (
                        ts_full.split_whitespace().nth(1),
                        rest[..end_f].parse::<u64>(),
                    ) {
                        last_ts = hms;
                        if let Some(cur_s) = parse_hms_secs(hms) {
                            if let Some((prev_s, prev_f)) = prev_sample {
                                let dt = cur_s - prev_s;
                                if dt >= 0.8 && frame >= prev_f {
                                    let fps = ((frame - prev_f) as f64 / dt) as f32;
                                    if fps > 700.0 {
                                        if fps > menu_peak_fps {
                                            menu_peak_fps = fps;
                                        }
                                    } else if fps >= 15.0 {
                                        match_fps.push(fps);
                                    }
                                    prev_sample = Some((cur_s, frame));
                                } else if dt < 0.0 {
                                    prev_sample = Some((cur_s, frame));
                                }
                            } else {
                                prev_sample = Some((cur_s, frame));
                            }
                        }
                        if let Some(nxt) = lines.get(i + 1).map(|s| s.trim()) {
                            if nxt.contains("[Info] Use target:")
                                || nxt.contains("[Info] Change state:")
                                || nxt.contains("[Info] Init role:")
                            {
                                events.push(format!("[{hms}] {nxt}"));
                            }
                        }
                    }
                }
            }
        } else if t.starts_with("Total:") && t.contains("FindLiveObjects:") {
            if let Some(ms_tok) = t.strip_prefix("Total:").and_then(|r| r.split_whitespace().next()) {
                events.push(format!("[{last_ts}] UNITY_GC_UNLOAD {ms_tok}ms"));
            }
        }
    }

    let mut out = String::new();
    if !match_fps.is_empty() || menu_peak_fps > 0.0 {
        let min_f = match_fps.iter().copied().fold(f32::INFINITY, f32::min);
        let max_f = match_fps.iter().copied().fold(0.0f32, f32::max);
        let avg_f = if match_fps.is_empty() {
            0.0
        } else {
            match_fps.iter().sum::<f32>() / match_fps.len() as f32
        };
        out.push_str(&format!(
            "[FPS_OZET] mac_min={:.0} ort={:.0} maks={:.0} FPS | menu_tepe={:.0} FPS\n",
            if min_f.is_finite() { min_f } else { 0.0 },
            avg_f,
            max_f,
            menu_peak_fps
        ));
    }
    if !events.is_empty() {
        let start = events.len().saturating_sub(14);
        out.push_str("[OYUN_OLAYLARI] (Use target / Change state / Unity GC)\n");
        for ev in &events[start..] {
            out.push_str("  ");
            out.push_str(ev);
            out.push('\n');
        }
    }
    out
}

/// Strips noisy Unity C# stack-trace lines while keeping every timestamped event,
/// `[Network]`, `[EOS]`, `[Loading]`, `[Info]`, `[Error]`, `[Warning]`, and exception header.
pub fn compact_unity_player_log(raw: &str, max_bytes: usize) -> String {
    let summary_hdr = summarize_unity_fps_and_events(raw);
    let mut kept: Vec<&str> = Vec::with_capacity(256);
    for line in raw.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        // Skip boilerplate C# async / Unity logger stack frames
        if t.starts_with("System.")
            || t.starts_with("UnityEngine.")
            || t.starts_with("Utils.CustomLoggers.")
            || t.starts_with("Framework.Async.")
            || t.starts_with("Epic.OnlineServices.Bindings:")
        {
            continue;
        }
        // Skip short obfuscated Unity call frames like `yer:cfeu()`, `gwu:MoveNext()`, `oby:eext(...)`
        if !t.starts_with('[') && t.contains(':') && t.ends_with(')') && !t.contains(' ') {
            if let Some((lhs, _)) = t.split_once(':') {
                if lhs.len() <= 8 {
                    continue;
                }
            }
        }
        kept.push(t);
    }
    // Keep the tail fitting within remaining `max_bytes`
    let tail_budget = max_bytes.saturating_sub(summary_hdr.len() + 1);
    let mut total = 0usize;
    let mut start_idx = kept.len();
    for (i, line) in kept.iter().enumerate().rev() {
        let add = line.len() + 1;
        if total + add > tail_budget && start_idx < kept.len() {
            break;
        }
        total += add;
        start_idx = i;
    }
    let tail = kept[start_idx..].join("\n");
    if summary_hdr.is_empty() {
        tail
    } else {
        format!("{summary_hdr}{tail}")
    }
}

fn detect_running_games() -> (Option<String>, bool, HashSet<u32>, Vec<u32>) {
    let procs = crate::get_running_processes();
    let mut detected: Option<String> = None;
    let mut is_robrun = false;
    let mut robrun_pids = HashSet::new();
    let mut all_game_pids = Vec::new();

    for p in procs {
        let lower = p.name.to_ascii_lowercase();
        for &(exe, label) in MONITORED_GAME_EXES {
            if lower == exe {
                if !all_game_pids.contains(&p.pid) {
                    all_game_pids.push(p.pid);
                }
                if exe == "rob run.exe" {
                    robrun_pids.insert(p.pid);
                    is_robrun = true;
                    detected = Some("ROB RUN".to_string());
                } else if exe == "start_protected_game.exe" {
                    is_robrun = true;
                    if detected.is_none() {
                        detected = Some("ROB RUN".to_string());
                    }
                } else if detected.is_none() {
                    detected = Some(label.to_string());
                }
                break;
            }
        }
    }

    (detected, is_robrun, robrun_pids, all_game_pids)
}

fn extract_quoted_kv<'a>(line: &'a str, key_with_quote: &str) -> Option<&'a str> {
    let idx = line.find(key_with_quote)?;
    let rest = &line[idx + key_with_quote.len()..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn extract_kv<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find(key) {
        let pos = search_from + rel;
        let boundary_ok = pos == 0
            || line[..pos]
                .chars()
                .next_back()
                .is_none_or(|c| c.is_whitespace() || c == '[' || c == '(' || c == ',');
        if boundary_ok {
            let val_start = pos + key.len();
            let rest = &line[val_start..];
            let token = rest.split_whitespace().next()?;
            return Some(token);
        }
        search_from = pos + key.len();
    }
    None
}

fn extract_addresses(line: &str) -> Vec<Ipv4Addr> {
    let Some(pos) = line.find("addresses=") else {
        return Vec::new();
    };
    let rest = &line[pos + "addresses=".len()..];
    let mut ips = Vec::new();
    for raw in rest.split(|c: char| c == ',' || c.is_whitespace()) {
        if raw.is_empty() {
            continue;
        }
        if raw.contains('=') {
            break;
        }
        let ip_part = raw.split(':').next().unwrap_or(raw).trim_end_matches('.');
        if let Ok(ip) = ip_part.parse::<Ipv4Addr>() {
            if !ips.contains(&ip) {
                ips.push(ip);
            }
        }
    }
    ips
}

fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_end_matches(['.', ',', ';'])
        .to_ascii_lowercase()
}

fn extract_region_from_host(host: &str) -> Option<String> {
    let h = normalize_host(host);
    let idx = h.find("prod-game-")?;
    let after = &h[idx + "prod-game-".len()..];
    let mut parts = after.split('-');
    let first = parts.next()?;
    if first == "center" || first.is_empty() {
        return None;
    }
    if let Some(second) = parts.next() {
        if !second.is_empty() && second.chars().all(|c| c.is_ascii_digit()) {
            return Some(format!("{first}-{second}"));
        }
    }
    match first {
        "eu" | "us" | "ap" | "asia" | "na" | "sa" => Some(first.to_string()),
        _ => None,
    }
}

#[cfg(target_os = "windows")]
fn count_udp_sockets_for_pids(pids: &HashSet<u32>) -> usize {
    use std::ffi::c_void;

    const AF_INET: u32 = 2;
    const UDP_TABLE_OWNER_PID: u32 = 1;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    #[link(name = "iphlpapi")]
    extern "system" {
        fn GetExtendedUdpTable(
            pUdpTable: *mut c_void,
            pdwSize: *mut u32,
            bOrder: i32,
            ulAf: u32,
            TableClass: u32,
            Reserved: u32,
        ) -> u32;
    }

    let mut size: u32 = 0;
    let first_rc = unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if first_rc != ERROR_INSUFFICIENT_BUFFER && first_rc != 0 {
        return 0;
    }

    let mut buf: Vec<u32> = Vec::new();
    for _ in 0..3 {
        let alloc_bytes = (size as usize).saturating_add(4096);
        let words = alloc_bytes.div_ceil(4).max(16);
        buf.resize(words, 0);
        let mut buf_bytes = (buf.len() * 4) as u32;
        let rc = unsafe {
            GetExtendedUdpTable(
                buf.as_mut_ptr().cast::<c_void>(),
                &mut buf_bytes,
                0,
                AF_INET,
                UDP_TABLE_OWNER_PID,
                0,
            )
        };
        if rc == 0 {
            // MIB_UDPTABLE_OWNER_PID: u32 dwNumEntries followed by N x [dwLocalAddr, dwLocalPort, dwOwningPid]
            let count = buf[0] as usize;
            let mut matched = 0usize;
            for i in 0..count {
                let pid_idx = 1 + i * 3 + 2;
                if pid_idx >= buf.len() {
                    break;
                }
                if pids.contains(&buf[pid_idx]) {
                    matched += 1;
                }
            }
            return matched;
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return 0;
        }
        size = buf_bytes;
    }
    0
}

#[cfg(not(target_os = "windows"))]
fn count_udp_sockets_for_pids(_pids: &HashSet<u32>) -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_authentic_robrun_player_log_state_machine() {
        let mut watcher = GameWatcher::new();

        // Phase 1: Initial login + eu-0 region_user + battle join (modeled on Player-prev.log)
        let phase1 = "\
[Network] GameRequestUpdater Request completed. Host = prod-game-center-17.rob-run.kefir.games., Port = 36005, Uid = e63d84b5
[Network] ConnectUpdater.GetAddress started id=user host=prod-game-center-17.rob-run.kefir.games.
[Network] ConnectUpdater.GetAddress completed id=user host=prod-game-center-17.rob-run.kefir.games. dnsAddresses=1 isProxyPreferred=False addresses=35.205.106.110, 5.188.212.182
[Network] ConnectUpdater.PeerConnect started id=user address=35.205.106.110:36005 rtt=66 attempts=0
[Network] ConnectUpdater.PeerConnect complete id=user address=35.205.106.110:36005
[Network] ConnectUpdater.GetAddress started id=region_user host=prod-game-eu-0-meta-gcore-25.rob-run.kefir.games.
[Network] ConnectUpdater.GetAddress completed id=region_user host=prod-game-eu-0-meta-gcore-25.rob-run.kefir.games. dnsAddresses=1 isProxyPreferred=False addresses=178.107.12.77, 5.188.179.50
[Network] ConnectUpdater.PeerConnect started id=region_user address=178.107.12.77:36500 rtt=58 attempts=0
[Network] ConnectUpdater.PeerConnect complete id=region_user address=178.107.12.77:36500
[Network] ConnectUpdater.GetAddress started id=battle host=prod-game-eu-0-shooter-g1-ext-gcore-2.rob-run.kefir.games.
[Network] ConnectUpdater.GetAddress completed id=battle host=prod-game-eu-0-shooter-g1-ext-gcore-2.rob-run.kefir.games. dnsAddresses=1 isProxyPreferred=False addresses=178.107.12.219, 37.128.167.135
[Network] ConnectUpdater.PeerConnect started id=battle address=178.107.12.219:38201 rtt=60 attempts=0
[Network] ConnectUpdater.PeerConnect complete id=battle address=178.107.12.219:38201
";

        let snap1 = watcher.parse_log_chunk_for_test(phase1, true);
        assert!(snap1.is_robrun);
        assert_eq!(snap1.detected_game.as_deref(), Some("ROB RUN"));
        assert_eq!(snap1.current_region.as_deref(), Some("eu-0"));
        assert!(!snap1.proxy_preferred_detected);
        assert_eq!(snap1.active_peers.len(), 3);

        let battle = snap1.active_peers.iter().find(|p| p.slot_id == "battle").unwrap();
        assert_eq!(battle.ip, Ipv4Addr::new(178, 107, 12, 219));
        assert_eq!(battle.port, 38201);
        assert!(!battle.is_proxy);

        let region_user = snap1.active_peers.iter().find(|p| p.slot_id == "region_user").unwrap();
        assert_eq!(region_user.ip, Ipv4Addr::new(178, 107, 12, 77));
        assert_eq!(region_user.port, 36500);
        assert!(!region_user.is_proxy);

        let user = snap1.active_peers.iter().find(|p| p.slot_id == "user").unwrap();
        assert_eq!(user.ip, Ipv4Addr::new(35, 205, 106, 110));
        assert_eq!(user.port, 36005);
        assert!(!user.is_proxy);

        assert!(snap1.observed_hosts.iter().any(|(h, ips)| {
            h == "prod-game-eu-0-meta-gcore-25.rob-run.kefir.games"
                && ips.contains(&Ipv4Addr::new(178, 107, 12, 77))
                && ips.contains(&Ipv4Addr::new(5, 188, 179, 50))
        }));

        // Phase 2: Battle disconnects cleanly -> unlocks battle slot while user & region_user stay active
        let phase2 = "[Network] RoomConnection.DisconnectedNetworkPeerPacket battle\n";
        let snap2 = watcher.parse_log_chunk_for_test(phase2, true);
        assert_eq!(snap2.active_peers.len(), 2);
        assert!(snap2.active_peers.iter().all(|p| p.slot_id != "battle"));

        // Phase 3: Quick disconnect triggers ROB RUN proxy penalty -> relay 37.128.167.37
        let phase3 = "\
[Network] ConnectUpdater direct connection lost quickly, proxy preferred id=battle host=prod-game-eu-0-shooter-g1-ext-gcore-6.rob-run.kefir.games. lifetimeMs=12993
[Network] ConnectUpdater.GetAddress completed id=battle host=prod-game-eu-0-shooter-g1-ext-gcore-6.rob-run.kefir.games. dnsAddresses=1 isProxyPreferred=True addresses=37.128.167.37, 178.107.11.19
[Network] ClientNetworkHost.ProcessPackets StoppedHostPacket hostName=battle
[Network] ConnectUpdater.PeerConnect started id=battle address=37.128.167.37:38200 rtt=107 attempts=0
[Network] ConnectUpdater.PeerConnect complete id=battle address=37.128.167.37:38200
";
        let snap3 = watcher.parse_log_chunk_for_test(phase3, true);
        assert!(snap3.proxy_preferred_detected);
        assert_eq!(snap3.current_region.as_deref(), Some("eu-0"));
        let relay_battle = snap3.active_peers.iter().find(|p| p.slot_id == "battle").unwrap();
        assert_eq!(relay_battle.ip, Ipv4Addr::new(37, 128, 167, 37));
        assert_eq!(relay_battle.port, 38200);
        assert!(relay_battle.is_proxy);

        // Phase 4: ShutdownInvoked clears active peers and resets proxy_preferred_detected
        let phase4 = "[EOS] battle-b5b9d470 - NotifyDisconnected ShutdownInvoked.\n";
        let snap4 = watcher.parse_log_chunk_for_test(phase4, true);
        assert!(snap4.active_peers.is_empty());
        assert!(!snap4.proxy_preferred_detected);
        assert_eq!(snap4.current_region.as_deref(), Some("eu-0"));
    }

    #[test]
    fn detects_match_loading_transitions_and_resets_flag() {
        let mut watcher = GameWatcher::new();
        let s1 = watcher.parse_log_chunk_for_test("[Info] StartGameProcessor starting match\n", true);
        assert!(s1.match_transition_detected);

        let s2 = watcher.parse_log_chunk_for_test("[Info] unrelated quiet line\n", true);
        assert!(!s2.match_transition_detected);

        let s3 = watcher.parse_log_chunk_for_test("[Loading] LoadingScreenUpdater hide\n", true);
        assert!(s3.match_transition_detected);

        let s4 = watcher.parse_log_chunk_for_test(
            "[Network] ConnectUpdater.PeerConnect started id=battle address=178.107.12.219:38201 rtt=50\n",
            true,
        );
        assert!(s4.match_transition_detected);

        // Re-logging the same battle IP complete should NOT re-trigger transition
        let s5 = watcher.parse_log_chunk_for_test(
            "[Network] ConnectUpdater.PeerConnect complete id=battle address=178.107.12.219:38201\n",
            true,
        );
        assert!(!s5.match_transition_detected);

        let s6 = watcher.parse_log_chunk_for_test(
            "[Network] RoomConnection.DisconnectedNetworkPeerPacket battle\n",
            true,
        );
        assert!(s6.match_transition_detected);
    }

    #[test]
    fn parses_rocket_league_preconnect_game_url_and_browse() {
        let mut watcher = GameWatcher::new();
        watcher.ingest_rocket_league_chunk(
            "[4601.39] Party: HandleServerReserved (Reservation=(ServerName=\"EU5-Supernova\"),PingURL=\"18.156.213.242:15005\",GameURL=\"18.156.213.242:9005\")\n",
        );
        let snap1 = watcher.build_snapshot(Some("Rocket League".into()), false, vec![9624]);
        assert_eq!(snap1.preconnect_game_ips, vec![Ipv4Addr::new(18, 156, 213, 242)]);
        assert!(snap1.active_peers.is_empty());

        watcher.ingest_rocket_league_chunk(
            "[4604.75] DevNet: Browse: 18.156.213.242:9005/MENU_Main_p?Name=TEST\n",
        );
        let snap2 = watcher.build_snapshot(Some("Rocket League".into()), false, vec![9624]);
        assert_eq!(snap2.active_peers.len(), 1);
        assert_eq!(snap2.active_peers[0].ip, Ipv4Addr::new(18, 156, 213, 242));
        assert_eq!(snap2.active_peers[0].port, 9005);

        watcher.ingest_rocket_league_chunk(
            "[5032.86] NetComeGo: TcpipConnection_9 Control channel closed, reason=Disconnect command\n",
        );
        let snap3 = watcher.build_snapshot(Some("Rocket League".into()), false, vec![9624]);
        assert!(snap3.active_peers.is_empty());
    }
}

//! SmartLag v2 Autonomous Game Route Accelerator, EU-Only Lock & Anti-Stutter Controller.
//!
//! Architectural invariants:
//! - Wintun adapter + session (`NlMtuBytes = 1280`) are created ONCE per enable; `rescan()`
//!   NEVER tears down Wintun, NEVER touches OS tweaks, and NEVER deletes active routes.
//! - Flow Pinning freezes any `/24` while ROB RUN has an active peer in it OR Wintun TX
//!   forwarded traffic to it within the last 30s; route and POP transitions queue cleanly
//!   until the next idle window.
//! - Direct ISP baselines always use physical-NIC source-bound `IcmpSendEcho2Ex`, never
//!   the OS route table.
//! - Only verified `<35ms` Istanbul POPs are accepted (zero slow 80ms EU POP fallback).
//! - Operations are serialized via `SMARTLAG_OP`; concurrent `rescan()` clicks return the
//!   current status immediately via `try_lock()`.

pub mod blackbox;
pub mod etw_net;
pub mod fleet;
pub mod gamewatch;
pub mod packet;
pub mod probe;
pub mod routes;
pub mod sys_telemetry;
pub mod tunnel;
pub mod tweaks;
pub mod wintun;

use blackbox::{BlackboxRecorder, BlackboxStatusView};
use fleet::{FleetCatalog, Prefix24, SubnetRole};
use gamewatch::{GameWatchSnapshot, GameWatcher};
use probe::{BackboneIdentity, PingStats, SelectedPopSlot};
use routes::{PrefixEvalInput, RouteManager, RouteVia};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, OnceLock, RwLock,
    },
    thread,
    time::Duration,
};
use tunnel::TunnelDataPlane;
use wintun::WintunSession;

/// Canonical ROB RUN EU-0 GCore probe server (`prod-game-eu-0-meta-gcore-25`).
const PRIMARY_EU_PROBE: Ipv4Addr = Ipv4Addr::new(178, 107, 12, 77);
/// Flow-pinning TX recency window in milliseconds.
const FLOW_PIN_TX_WINDOW_MS: u64 = 30_000;
/// Minimum latency gain (ms) required for a Rescan candidate POP to replace the active POP.
const RESCAN_MIN_IMPROVEMENT_MS: u32 = 4;
/// Controller loop cadence (10 × 250ms = 2.5s, responsive stop).
const CONTROLLER_SLEEP_STEPS: usize = 10;
const CONTROLLER_SLEEP_STEP_MS: u64 = 250;
/// Idle route re-evaluation cadence (12 × 2.5s = 30s).
const ROUTE_REEVAL_EVERY_TICKS: u32 = 12;

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteView {
    pub subnet: String,
    pub role: String, // "eu-game" | "relay" | "non-eu-block"
    pub via: String,  // "tunnel" | "direct" | "sinkhole"
    pub direct_ms: Option<u32>,
    pub tunnel_ms: Option<u32>,
    pub loss_pct: u8,
    pub pinned: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct SmartLagStatus {
    pub enabled: bool,
    pub phase: String, // "off" | "standby" | "starting" | "active" | "direct-fallback" | "error"
    pub mode: String,  // "off" | "waiting-robrun" | "smart-backbone" | "direct-eu-shield"
    pub robrun_only: bool,
    pub active_endpoint: String,
    pub active_provider: String,
    pub standby_provider: Option<String>,
    pub pop_ingress_ms: Option<u32>,
    pub direct_ping_ms: Option<u32>,
    pub smart_ping_ms: Option<u32>,
    pub ping_saved_ms: i32,
    pub jitter_ms: Option<f32>,
    pub swap_pending: bool,
    pub eu_lock_active: bool,
    pub blocked_non_eu_packets: u64,
    pub burst_absorbed_packets: u64,
    pub current_region: Option<String>,
    pub detected_game: Option<String>,
    pub active_server_ip: Option<String>,
    pub routed_subnets_count: usize,
    pub packets_accelerated: u64,
    pub anti_stutter_active: bool,
    pub robrun_tip: bool,
    pub routes: Vec<RouteView>,
    pub blackbox: BlackboxStatusView,
    pub message: String,
}

impl Default for SmartLagStatus {
    fn default() -> Self {
        Self {
            enabled: false,
            phase: "off".into(),
            mode: "off".into(),
            robrun_only: false,
            active_endpoint: String::new(),
            active_provider: String::new(),
            standby_provider: None,
            pop_ingress_ms: None,
            direct_ping_ms: None,
            smart_ping_ms: None,
            ping_saved_ms: 0,
            jitter_ms: None,
            swap_pending: false,
            eu_lock_active: true,
            blocked_non_eu_packets: 0,
            burst_absorbed_packets: 0,
            current_region: None,
            detected_game: None,
            active_server_ip: None,
            routed_subnets_count: 0,
            packets_accelerated: 0,
            anti_stutter_active: false,
            robrun_tip: false,
            routes: Vec::new(),
            blackbox: BlackboxStatusView {
                hotkey_hint: "Ctrl+F9".into(),
                ..Default::default()
            },
            message: String::new(),
        }
    }
}

#[derive(Clone, Debug)]
struct PrefixTelemetry {
    role: SubnetRole,
    probe_ip: Ipv4Addr,
    direct: Option<PingStats>,
    tunnel: Option<PingStats>,
    via: RouteVia,
    pinned: bool,
}

struct SmartLagRuntime {
    data_dir: PathBuf,
    engine_dir: PathBuf,
    physical_ip: Ipv4Addr,
    physical_if_index: u32,
    _wintun: Arc<WintunSession>,
    dataplane: Arc<RwLock<Option<TunnelDataPlane>>>,
    fleet: Arc<Mutex<FleetCatalog>>,
    routes: Mutex<RouteManager>,
    watcher: Mutex<GameWatcher>,
    sinkhole_prefixes: Arc<RwLock<HashSet<[u8; 3]>>>,
    telemetry: Mutex<HashMap<Prefix24, PrefixTelemetry>>,
    eu_lock: AtomicBool,
    swap_pending: AtomicBool,
    standby_replenishing: AtomicBool,
    probe_lock: Mutex<()>,
    mode_is_backbone: AtomicBool,
    stop_flag: AtomicBool,
    active_target_ip: Mutex<Ipv4Addr>,
    identities: Mutex<Option<(BackboneIdentity, BackboneIdentity)>>,
    recent_rtts: Mutex<Vec<u32>>,
    last_direct_ms: Mutex<Option<u32>>,
    last_jitter_ms: Mutex<Option<f32>>,
    last_gw_snap: Mutex<GameWatchSnapshot>,
    live_etw_game_ip: Mutex<Option<(Ipv4Addr, std::time::Instant)>>,
    blackbox: Mutex<Option<BlackboxRecorder>>,
}

static SMARTLAG_OP: Mutex<()> = Mutex::new(());
static DESIRED_ENABLED: AtomicBool = AtomicBool::new(false);
static DESIRED_EU_LOCK: AtomicBool = AtomicBool::new(true);
static DESIRED_ROBRUN_ONLY: AtomicBool = AtomicBool::new(false);
static STANDBY_STOP: AtomicBool = AtomicBool::new(false);
static GLOBAL_STATUS: OnceLock<Mutex<SmartLagStatus>> = OnceLock::new();
static GLOBAL_RUNTIME: OnceLock<Mutex<Option<Arc<SmartLagRuntime>>>> = OnceLock::new();
static CONTROLLER_THREAD: OnceLock<Mutex<Option<thread::JoinHandle<()>>>> = OnceLock::new();
static STANDBY_THREAD: OnceLock<Mutex<Option<thread::JoinHandle<()>>>> = OnceLock::new();

fn standby_thread_lock() -> &'static Mutex<Option<thread::JoinHandle<()>>> {
    STANDBY_THREAD.get_or_init(|| Mutex::new(None))
}

fn stop_standby_thread() {
    STANDBY_STOP.store(true, Ordering::SeqCst);
    if let Some(jh) = standby_thread_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
    {
        crate::diag::join_timeout(jh, Duration::from_secs(1), "smartlag-standby");
    }
}

/// Syncs initial persisted preferences on boot so `get_status()` reflects saved toggles even while OFF.
pub fn init_preferences(eu_lock: bool, robrun_only: bool) {
    DESIRED_EU_LOCK.store(eu_lock, Ordering::SeqCst);
    DESIRED_ROBRUN_ONLY.store(robrun_only, Ordering::SeqCst);
    let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
    st.eu_lock_active = eu_lock;
    st.robrun_only = robrun_only;
}

fn status_lock() -> &'static Mutex<SmartLagStatus> {
    GLOBAL_STATUS.get_or_init(|| Mutex::new(SmartLagStatus::default()))
}

fn runtime_lock() -> &'static Mutex<Option<Arc<SmartLagRuntime>>> {
    GLOBAL_RUNTIME.get_or_init(|| Mutex::new(None))
}

fn controller_thread_lock() -> &'static Mutex<Option<thread::JoinHandle<()>>> {
    CONTROLLER_THREAD.get_or_init(|| Mutex::new(None))
}

pub fn get_status() -> SmartLagStatus {
    status_lock().lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Cleans any stale SmartLag v2 or legacy v1 routes and leftover tweak backups on app startup.
pub fn cleanup_stale_routes_on_boot(data_dir: &Path) {
    RouteManager::cleanup_stale_routes_on_boot(data_dir);
    if data_dir.join("smart_lag_tweaks.json").exists()
        || data_dir.join("smart_lag_backup.json").exists()
    {
        tweaks::restore(data_dir);
    }
}

fn role_to_str(role: SubnetRole) -> &'static str {
    match role {
        SubnetRole::EuGame | SubnetRole::MultiGameEu => "eu-game",
        SubnetRole::Relay => "relay",
        SubnetRole::NonEu => "non-eu-block",
        SubnetRole::Center => "center",
        SubnetRole::Unknown => "unknown",
    }
}

fn via_to_str(via: RouteVia) -> &'static str {
    match via {
        RouteVia::Tunnel => "tunnel",
        RouteVia::Direct => "direct",
        RouteVia::Sinkhole => "sinkhole",
    }
}

fn any_istanbul_pop_icmp_reachable(physical_ip: Ipv4Addr) -> bool {
    const CHECK_POPS: &[Ipv4Addr] = &[
        Ipv4Addr::new(162, 159, 193, 13),
        Ipv4Addr::new(162, 159, 195, 1),
        Ipv4Addr::new(162, 159, 192, 14),
    ];
    CHECK_POPS.iter().any(|&ip| {
        probe::ping_physical(physical_ip, ip, 2, 350)
            .map(|s| s.samples > 0 && s.median_ms < 35)
            .unwrap_or(false)
    })
}

fn select_pops_pair_with_single_identity_refresh(
    data_dir: &Path,
    physical_ip: Ipv4Addr,
    physical_if_index: u32,
    eu_probe_ip: Ipv4Addr,
) -> (
    Ipv4Addr,
    Vec<SelectedPopSlot>,
    Option<(BackboneIdentity, BackboneIdentity)>,
) {
    let (mut id_a, mut id_b) = match probe::ensure_backbone_identity_pair(data_dir) {
        Ok(pair) => pair,
        Err(e) => {
            crate::diag::warn("smartlag", &format!("Çift omurga kimliği yüklenemedi: {e}"));
            return (Ipv4Addr::new(172, 16, 0, 2), Vec::new(), None);
        }
    };
    let mut tun_ip = id_a
        .tun_ipv4
        .parse::<Ipv4Addr>()
        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));

    match probe::select_istanbul_pops_multi_backbone(
        Some(data_dir),
        "primary",
        true,
        &id_a,
        Some(&id_b),
        physical_ip,
        physical_if_index,
        eu_probe_ip,
    ) {
        Ok(slots) if !slots.is_empty() => (tun_ip, slots, Some((id_a, id_b))),
        Err(first_err) => {
            crate::diag::warn(
                "smartlag",
                &format!("İstanbul POP seçimi ilk deneme: {first_err}"),
            );
            // Refresh identities ONCE only if physical ICMP to IST POPs succeeded (<35ms) yet 0 handshakes succeeded
            if any_istanbul_pop_icmp_reachable(physical_ip) {
                if let Ok((new_a, new_b)) =
                    probe::ensure_backbone_identity_pair_with_refresh(data_dir, true)
                {
                    id_a = new_a;
                    id_b = new_b;
                    tun_ip = id_a
                        .tun_ipv4
                        .parse::<Ipv4Addr>()
                        .unwrap_or(Ipv4Addr::new(172, 16, 0, 2));
                    if let Ok(slots) = probe::select_istanbul_pops_multi_backbone(
                        Some(data_dir),
                        "primary",
                        true,
                        &id_a,
                        Some(&id_b),
                        physical_ip,
                        physical_if_index,
                        eu_probe_ip,
                    ) {
                        if !slots.is_empty() {
                            return (tun_ip, slots, Some((id_a, id_b)));
                        }
                    }
                }
            }
            (tun_ip, Vec::new(), Some((id_a, id_b)))
        }
        Ok(_) => (tun_ip, Vec::new(), Some((id_a, id_b))),
    }
}

fn is_prefix_pinned(
    prefix: Prefix24,
    gw_snap: &GameWatchSnapshot,
    dp: Option<&TunnelDataPlane>,
    etw_live_ip: Option<Ipv4Addr>,
) -> bool {
    let peer_active = gw_snap
        .active_peers
        .iter()
        .any(|peer| Prefix24::from_ip(peer.ip) == prefix);
    if peer_active {
        return true;
    }
    if let Some(ip) = etw_live_ip {
        if Prefix24::from_ip(ip) == prefix {
            return true;
        }
    }
    dp.and_then(|d| d.last_tx_age_ms(prefix.0))
        .map(|age| age < FLOW_PIN_TX_WINDOW_MS)
        .unwrap_or(false)
}

fn current_etw_pinned_ip(rt: &SmartLagRuntime) -> Option<Ipv4Addr> {
    rt.live_etw_game_ip
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .and_then(|(ip, seen_at)| {
            (seen_at.elapsed() < Duration::from_millis(FLOW_PIN_TX_WINDOW_MS)).then_some(ip)
        })
}

fn any_game_flow_currently_pinned(
    rt: &SmartLagRuntime,
    gw_snap: &GameWatchSnapshot,
    dp: Option<&TunnelDataPlane>,
) -> bool {
    if !gw_snap.active_peers.is_empty() || current_etw_pinned_ip(rt).is_some() {
        return true;
    }
    any_tunneled_prefix_pinned(rt, gw_snap, dp)
}

fn any_tunneled_prefix_pinned(
    rt: &SmartLagRuntime,
    gw_snap: &GameWatchSnapshot,
    dp: Option<&TunnelDataPlane>,
) -> bool {
    let etw_ip = current_etw_pinned_ip(rt);
    let tunneled_prefixes: Vec<Prefix24> = {
        let rm = rt.routes.lock().unwrap_or_else(|e| e.into_inner());
        let tel = rt.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        tel.keys()
            .copied()
            .filter(|&p| rm.current_via(p) == RouteVia::Tunnel)
            .collect()
    };
    tunneled_prefixes
        .into_iter()
        .any(|p| is_prefix_pinned(p, gw_snap, dp, etw_ip))
}

fn sync_sinkhole_set(routes: &RouteManager, shared: &Arc<RwLock<HashSet<[u8; 3]>>>) {
    let set = routes.sinkhole_set();
    if let Ok(mut w) = shared.write() {
        *w = set;
    }
}

fn pick_active_target_ip(
    gw_snap: &GameWatchSnapshot,
    fleet: &FleetCatalog,
    routes: &RouteManager,
    etw_live_ip: Option<Ipv4Addr>,
) -> Ipv4Addr {
    // 1. Prefer active EU-0 battle peer
    if let Some(p) = gw_snap
        .active_peers
        .iter()
        .find(|p| p.slot_id == "battle" && fleet.classify_ip(p.ip) == SubnetRole::EuGame)
    {
        return p.ip;
    }
    // 2. Prefer active EU-0 region_user peer
    if let Some(p) = gw_snap
        .active_peers
        .iter()
        .find(|p| p.slot_id == "region_user" && fleet.classify_ip(p.ip) == SubnetRole::EuGame)
    {
        return p.ip;
    }
    // 3. Any active peer in an EU-0 or currently tunneled prefix
    if let Some(p) = gw_snap.active_peers.iter().find(|p| {
        let pref = Prefix24::from_ip(p.ip);
        fleet.classify_prefix(pref) == SubnetRole::EuGame
            || routes.current_via(pref) == RouteVia::Tunnel
    }) {
        return p.ip;
    }
    // 4. Non-ROB-RUN live multiplayer game server IP discovered via Kernel ETW
    if !gw_snap.is_robrun && gw_snap.detected_game.is_some() {
        if let Some(ip) = etw_live_ip {
            return ip;
        }
    }
    PRIMARY_EU_PROBE
}

/// Returns the *actually observed* live primary game server IP for Wintun & ETW jitter filtering,
/// or `None` when no live peer has been observed yet.
///
/// CRITICAL: Unlike `pick_active_target_ip`, this NEVER falls back to synthetic `PRIMARY_EU_PROBE`
/// (`178.107.12.77`), preventing Wintun/ETW jitter filters from discarding real battle packets on
/// other servers before `Player.log` or ETW latches.
fn pick_observed_primary_server_ip(
    gw_snap: &GameWatchSnapshot,
    etw_live_ip: Option<Ipv4Addr>,
) -> Option<Ipv4Addr> {
    if let Some(p) = gw_snap.active_peers.iter().find(|p| p.slot_id == "battle") {
        return Some(p.ip);
    }
    if let Some(p) = gw_snap
        .active_peers
        .iter()
        .find(|p| p.slot_id == "region_user")
    {
        return Some(p.ip);
    }
    if !gw_snap.is_robrun && gw_snap.detected_game.is_some() {
        return etw_live_ip;
    }
    None
}

fn is_candidate_multigame_udp_ip(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return false;
    }
    if (a == 192 && b == 168)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 169 && b == 254)
        || (a == 100 && (64..=127).contains(&b))
    {
        return false;
    }
    // Never classify our own WireGuard backbones as game servers
    if ip == probe::TRVPS_PUBLIC_IPV4 || (a == 162 && b == 159) || (a == 188 && b == 114) {
        return false;
    }
    true
}

fn sync_etw_multigame_flow(rt: &SmartLagRuntime, gw_snap: &GameWatchSnapshot) {
    if DESIRED_ROBRUN_ONLY.load(Ordering::SeqCst) || gw_snap.is_robrun || gw_snap.detected_game.is_none() {
        if gw_snap.detected_game.is_none() {
            *rt.live_etw_game_ip.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
        return;
    }
    let observed = {
        let bb_g = rt.blackbox.lock().unwrap_or_else(|e| e.into_inner());
        bb_g.as_ref().and_then(|bb| bb.latest_etw_remote_udp())
    };
    let Some((ip, port)) = observed else {
        return;
    };
    if matches!(port, 53 | 80 | 123 | 443 | 1900 | 5353) || !is_candidate_multigame_udp_ip(ip) {
        return;
    }

    *rt.live_etw_game_ip.lock().unwrap_or_else(|e| e.into_inner()) =
        Some((ip, std::time::Instant::now()));

    let p = Prefix24::from_ip(ip);
    let known_robrun = {
        let fl = rt.fleet.lock().unwrap_or_else(|e| e.into_inner());
        fl.classify_prefix(p) != SubnetRole::Unknown
    };
    if known_robrun {
        return;
    }

    let mut tel = rt.telemetry.lock().unwrap_or_else(|e| e.into_inner());
    let dynamic_count = tel
        .values()
        .filter(|t| t.role == SubnetRole::MultiGameEu)
        .count();
    if !tel.contains_key(&p) && dynamic_count < 16 {
        tel.insert(
            p,
            PrefixTelemetry {
                role: SubnetRole::MultiGameEu,
                probe_ip: ip,
                direct: None,
                tunnel: None,
                via: RouteVia::Direct,
                pinned: true,
            },
        );
    }
}

fn ingest_observed_hosts(rt: &SmartLagRuntime, gw_snap: &GameWatchSnapshot) -> Vec<Prefix24> {
    let mut newly_added_non_eu = Vec::new();
    let mut newly_observed_relays = Vec::new();

    {
        let mut fleet = rt.fleet.lock().unwrap_or_else(|e| e.into_inner());
        for (host, ips) in &gw_snap.observed_hosts {
            let host_role = FleetCatalog::classify_hostname(host);
            if matches!(host_role, SubnetRole::EuGame | SubnetRole::NonEu) {
                for &ip in ips {
                    let p = Prefix24::from_ip(ip);
                    if fleet.classify_prefix(p) == SubnetRole::Unknown {
                        fleet.register_dynamic_prefix(p, ip, host_role);
                        if host_role == SubnetRole::NonEu {
                            newly_added_non_eu.push(p);
                        }
                    }
                }
            }
        }
        // Track any actively used relay subnet so idle re-evaluation can measure it
        for peer in &gw_snap.active_peers {
            let p = Prefix24::from_ip(peer.ip);
            if fleet.classify_prefix(p) == SubnetRole::Relay {
                newly_observed_relays.push((p, peer.ip));
            }
        }
    }

    if !newly_observed_relays.is_empty() {
        let mut tel = rt.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        for (p, ip) in newly_observed_relays {
            tel.entry(p).or_insert(PrefixTelemetry {
                role: SubnetRole::Relay,
                probe_ip: ip,
                direct: None,
                tunnel: None,
                via: RouteVia::Direct,
                pinned: true,
            });
        }
    }

    newly_added_non_eu
}

/// Evaluates all `NonEu` prefixes for EU-Only Lock (respecting Flow Pinning) and syncs
/// `sinkhole_prefixes` in race-free order (pre-insert before adding OS route; delete OS route before clearing).
fn apply_non_eu_sinkholes(rt: &SmartLagRuntime, gw_snap: &GameWatchSnapshot) {
    // Only enforce ROB RUN US-0 sinkholes (`178.107.13/14.0/24`) when ROB RUN is running,
    // `robrun_only` is set, or no other game is running — never install sinkhole routes while
    // playing a different game (Roblox, CS2, Valorant, etc.).
    let other_game_active = !gw_snap.is_robrun && gw_snap.detected_game.is_some();
    let eu_lock = rt.eu_lock.load(Ordering::SeqCst) && !other_game_active;
    let tunnel_healthy = rt.mode_is_backbone.load(Ordering::SeqCst);
    let etw_ip = current_etw_pinned_ip(rt);
    let non_eu_list: Vec<Prefix24> = {
        let fleet = rt.fleet.lock().unwrap_or_else(|e| e.into_inner());
        fleet.non_eu_prefixes()
    };

    let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
    let dp_ref = dp_guard.as_ref();

    let mut updated_vias: Vec<(Prefix24, RouteVia, bool)> = Vec::with_capacity(non_eu_list.len());
    {
        let mut rm = rt.routes.lock().unwrap_or_else(|e| e.into_inner());
        for p in non_eu_list {
            let pinned = is_prefix_pinned(p, gw_snap, dp_ref, etw_ip);
            // If enabling sinkhole and unpinned, pre-insert into TX sinkhole set before installing OS route
            if eu_lock && !pinned {
                if let Ok(mut w) = rt.sinkhole_prefixes.write() {
                    w.insert(p.0);
                }
            }
            let via = rm.update_prefix(
                p,
                PrefixEvalInput {
                    role: SubnetRole::NonEu,
                    direct: None,
                    tunnel: None,
                    pmtu_ok: true,
                    pinned,
                    eu_lock,
                    tunnel_healthy,
                },
            );
            updated_vias.push((p, via, pinned));
        }
        sync_sinkhole_set(&rm, &rt.sinkhole_prefixes);
    }
    drop(dp_guard);

    let mut tel = rt.telemetry.lock().unwrap_or_else(|e| e.into_inner());
    for (p, via, pinned) in updated_vias {
        let probe_ip = Ipv4Addr::new(p.0[0], p.0[1], p.0[2], 100);
        let entry = tel.entry(p).or_insert(PrefixTelemetry {
            role: SubnetRole::NonEu,
            probe_ip,
            direct: None,
            tunnel: None,
            via,
            pinned,
        });
        entry.via = via;
        entry.pinned = pinned;
    }
}

/// Evaluates `EuGame` (and any tracked `Relay`) `/24` prefixes.
/// When `skip_pinned_probes` is true (periodic 30s re-eval), prefixes that are currently pinned
/// are NOT probed or mutated so zero extra traffic hits live match subnets.
fn evaluate_game_and_relay_prefixes(
    rt: &SmartLagRuntime,
    gw_snap: &GameWatchSnapshot,
    skip_pinned_probes: bool,
) {
    let eu_lock = rt.eu_lock.load(Ordering::SeqCst);
    let tunnel_healthy = rt.mode_is_backbone.load(Ordering::SeqCst);
    let etw_ip = current_etw_pinned_ip(rt);

    // Collect candidates: ROB RUN EU-0 prefixes + verified multi-game EU clusters (when All-Games mode)
    // + any dynamically observed MultiGameEu / Relay subnets
    let mut targets: Vec<(Prefix24, Ipv4Addr, SubnetRole)> = {
        let fleet = rt.fleet.lock().unwrap_or_else(|e| e.into_inner());
        fleet
            .eu_game_prefixes()
            .into_iter()
            .map(|(p, ip)| (p, ip, SubnetRole::EuGame))
            .collect()
    };
    if !DESIRED_ROBRUN_ONLY.load(Ordering::SeqCst) {
        if let Some(ref game) = gw_snap.detected_game {
            for (p, ip) in fleet::verified_extra_game_prefixes(game) {
                if !targets.iter().any(|(tp, _, _)| *tp == p) {
                    targets.push((p, ip, SubnetRole::MultiGameEu));
                }
            }
        }
    }
    {
        let tel = rt.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        for (&p, info) in tel.iter() {
            if matches!(info.role, SubnetRole::Relay | SubnetRole::MultiGameEu)
                && !targets.iter().any(|(tp, _, _)| *tp == p)
            {
                targets.push((p, info.probe_ip, info.role));
            }
        }
    }

    // Probe unpinned prefixes in parallel (4 EU-0 /24s complete in ~700ms instead of ~3s)
    struct ProbeOutcome {
        prefix: Prefix24,
        probe_ip: Ipv4Addr,
        role: SubnetRole,
        pinned: bool,
        skipped: bool,
        direct: Option<PingStats>,
        tunnel: Option<PingStats>,
        pmtu_ok: bool,
    }

    let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
    let dp_ref = dp_guard.as_ref();

    let outcomes: Vec<ProbeOutcome> = thread::scope(|s| {
        let mut handles = Vec::with_capacity(targets.len());
        for (idx, (prefix, probe_ip, role)) in targets.into_iter().enumerate() {
            let pinned = is_prefix_pinned(prefix, gw_snap, dp_ref, etw_ip);
            let phys_ip = rt.physical_ip;
            handles.push(s.spawn(move || {
                if skip_pinned_probes && pinned {
                    return ProbeOutcome {
                        prefix,
                        probe_ip,
                        role,
                        pinned,
                        skipped: true,
                        direct: None,
                        tunnel: None,
                        pmtu_ok: true,
                    };
                }
                // Stagger parallel /24 probes slightly so ISP ICMP burst policers never false-drop
                if idx > 0 {
                    thread::sleep(Duration::from_millis((idx as u64) * 35));
                }
                let direct = probe::ping_physical(phys_ip, probe_ip, 3, 500);
                let (tunnel, pmtu_ok) = if tunnel_healthy {
                    if let Some(dp) = dp_ref {
                        let small = dp.probe_in_tunnel(probe_ip, 36, 3, 550);
                        // PMTU gate: exact unfragmented INNER_MTU (28B IP/ICMP + 1252B payload = 1280B)
                        let pmtu = dp
                            .probe_in_tunnel(probe_ip, 1252, 2, 650)
                            .map(|st| st.samples > 0)
                            .unwrap_or(false);
                        (small, pmtu)
                    } else {
                        (None, false)
                    }
                } else {
                    (None, false)
                };
                ProbeOutcome {
                    prefix,
                    probe_ip,
                    role,
                    pinned,
                    skipped: false,
                    direct,
                    tunnel,
                    pmtu_ok,
                }
            }));
        }
        handles
            .into_iter()
            .filter_map(|h| h.join().ok())
            .collect()
    });
    drop(dp_guard);

    // Apply route policy updates + update telemetry
    let mut rm = rt.routes.lock().unwrap_or_else(|e| e.into_inner());
    let mut tel = rt.telemetry.lock().unwrap_or_else(|e| e.into_inner());
    for o in outcomes {
        if o.skipped {
            if let Some(entry) = tel.get_mut(&o.prefix) {
                entry.pinned = true;
                entry.via = rm.current_via(o.prefix);
            }
            continue;
        }
        let via = rm.update_prefix(
            o.prefix,
            PrefixEvalInput {
                role: o.role,
                direct: o.direct,
                tunnel: o.tunnel,
                pmtu_ok: o.pmtu_ok,
                pinned: o.pinned,
                eu_lock,
                tunnel_healthy,
            },
        );
        if tunnel_healthy && o.tunnel.is_some() && !o.pmtu_ok {
            crate::diag::warn(
                "smartlag",
                &format!("PMTU 1280B testi başarısız ({}); doğrudan rota korunuyor", o.prefix),
            );
        }
        tel.insert(
            o.prefix,
            PrefixTelemetry {
                role: o.role,
                probe_ip: o.probe_ip,
                direct: o.direct,
                tunnel: o.tunnel,
                via,
                pinned: o.pinned,
            },
        );
    }
    sync_sinkhole_set(&rm, &rt.sinkhole_prefixes);
}

fn compute_median_and_jitter(samples: &[u32]) -> (Option<u32>, Option<f32>) {
    if samples.is_empty() {
        return (None, None);
    }
    let mut sorted = samples.to_vec();
    sorted.sort_unstable();
    let med = sorted[sorted.len() / 2];
    let jit = if sorted.len() >= 2 {
        ((sorted[sorted.len() - 1] - sorted[0]) as f32 * 0.5 * 10.0).round() / 10.0
    } else {
        0.4
    };
    (Some(med), Some(jit))
}

fn build_status_snapshot(rt: &SmartLagRuntime) -> SmartLagStatus {
    let gw_snap = rt.last_gw_snap.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let eu_lock = rt.eu_lock.load(Ordering::SeqCst);
    let swap_pending = rt.swap_pending.load(Ordering::SeqCst);
    let active_target = *rt
        .active_target_ip
        .lock()
        .unwrap_or_else(|e| e.into_inner());

    let (dp_stats, active_ep, pop_ingress_ms, active_prov, standby_info) = {
        let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
        if let Some(dp) = dp_guard.as_ref() {
            (
                dp.stats(),
                dp.active_endpoint(),
                dp.active_ingress_ms(),
                dp.active_provider().unwrap_or_default().to_string(),
                dp.standby_provider_and_endpoint()
                    .map(|(p, _ep)| p.to_string()),
            )
        } else {
            (Default::default(), None, None, String::new(), None)
        }
    };

    let bb_view = rt
        .blackbox
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|bb| bb.status_view())
        .unwrap_or_default();

    let is_backbone = rt.mode_is_backbone.load(Ordering::SeqCst) && active_ep.is_some();

    let (smart_ping_ms, jitter_ms) = if is_backbone {
        let samples = rt.recent_rtts.lock().unwrap_or_else(|e| e.into_inner());
        let (med, jit) = compute_median_and_jitter(&samples);
        let fallback_jit = *rt.last_jitter_ms.lock().unwrap_or_else(|e| e.into_inner());
        (med, jit.or(fallback_jit))
    } else {
        (None, None)
    };

    let direct_ping_ms = *rt.last_direct_ms.lock().unwrap_or_else(|e| e.into_inner());
    let ping_saved_ms = match (direct_ping_ms, smart_ping_ms) {
        (Some(d), Some(s)) => (d as i32) - (s as i32),
        _ => 0,
    };

    let routed_subnets_count = {
        let rm = rt.routes.lock().unwrap_or_else(|e| e.into_inner());
        rm.routed_tunnel_count()
    };

    // Build sorted per-/24 RouteView table
    let etw_ip = current_etw_pinned_ip(rt);
    let mut route_views: Vec<RouteView> = {
        let tel = rt.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        let rm = rt.routes.lock().unwrap_or_else(|e| e.into_inner());
        let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
        let dp_ref = dp_guard.as_ref();

        tel.iter()
            .filter(|(_, info)| !matches!(info.role, SubnetRole::Center | SubnetRole::Unknown))
            .map(|(&prefix, info)| {
                let via = rm.current_via(prefix);
                let pinned = is_prefix_pinned(prefix, &gw_snap, dp_ref, etw_ip);
                let loss_pct = match via {
                    RouteVia::Tunnel => info.tunnel.map(|t| t.loss_pct).unwrap_or(0),
                    RouteVia::Direct => info.direct.map(|d| d.loss_pct).unwrap_or(0),
                    RouteVia::Sinkhole => 100,
                };
                RouteView {
                    subnet: prefix.to_cidr_string(),
                    role: role_to_str(info.role).into(),
                    via: via_to_str(via).into(),
                    direct_ms: info.direct.map(|d| d.median_ms),
                    tunnel_ms: info.tunnel.map(|t| t.median_ms),
                    loss_pct,
                    pinned,
                }
            })
            .collect()
    };

    route_views.sort_by(|a, b| {
        let rank = |r: &str| match r {
            "eu-game" => 0,
            "non-eu-block" => 1,
            "relay" => 2,
            _ => 3,
        };
        rank(&a.role)
            .cmp(&rank(&b.role))
            .then_with(|| a.subnet.cmp(&b.subnet))
    });

    let (phase, mode) = if is_backbone {
        ("active".to_string(), "smart-backbone".to_string())
    } else {
        ("direct-fallback".to_string(), "direct-eu-shield".to_string())
    };

    let prov_tag = if active_prov.is_empty() {
        "Özel Omurga"
    } else {
        active_prov.as_str()
    };

    let mut message = if swap_pending {
        "Maç aktif: Daha hızlı düğüm hazırlandı, maç bitiminde kesintisiz geçilecek".to_string()
    } else if is_backbone {
        match (direct_ping_ms, smart_ping_ms) {
            (Some(d), Some(s)) if d > s => format!(
                "{prov_tag} aktif: Ping {} ms → {} ms (-{} ms){}",
                d,
                s,
                d - s,
                if eu_lock { " | EU-0 Kilidi" } else { "" }
            ),
            (_, Some(s)) => format!(
                "{prov_tag} aktif ({} ms sabit){}",
                s,
                if eu_lock { " | EU-0 Kilidi" } else { "" }
            ),
            _ => format!("{prov_tag} & 100ms Kara Kutu Kalkanı aktif"),
        }
    } else if eu_lock {
        "Doğrudan Bağlantı + EU-0 Kalkanı aktif (Yakın <35ms İstanbul düğümü yok; ABD sunucuları engelli)"
            .to_string()
    } else {
        "Doğrudan Bağlantı modu aktif (Yakın <35ms İstanbul düğümü şu an erişilebilir değil)"
            .to_string()
    };

    if gw_snap.proxy_preferred_detected {
        message.push_str(
            " | Not: ROB RUN önceki oturumdan isProxyPreferred (relay) modunda kalmış olabilir; doğrudan EU-0 için oyunu bir kez yeniden başlatın.",
        );
    }

    SmartLagStatus {
        enabled: true,
        phase,
        mode,
        robrun_only: DESIRED_ROBRUN_ONLY.load(Ordering::SeqCst),
        active_endpoint: active_ep.map(|e| e.to_string()).unwrap_or_default(),
        active_provider: active_prov,
        standby_provider: standby_info,
        pop_ingress_ms,
        direct_ping_ms,
        smart_ping_ms,
        ping_saved_ms,
        jitter_ms,
        swap_pending,
        eu_lock_active: eu_lock,
        blocked_non_eu_packets: dp_stats.blocked_non_eu_packets,
        burst_absorbed_packets: dp_stats.burst_absorbed_packets,
        current_region: gw_snap.current_region,
        detected_game: gw_snap.detected_game,
        active_server_ip: Some(active_target.to_string()),
        routed_subnets_count,
        packets_accelerated: dp_stats.packets_accelerated,
        anti_stutter_active: true,
        robrun_tip: gw_snap.is_robrun,
        routes: route_views,
        blackbox: bb_view,
        message,
    }
}

fn publish_status(status: &SmartLagStatus) {
    *status_lock().lock().unwrap_or_else(|e| e.into_inner()) = status.clone();
}

fn refresh_direct_baseline_for_target(rt: &SmartLagRuntime, target_ip: Ipv4Addr) {
    let pref = Prefix24::from_ip(target_ip);
    let from_tel = {
        let tel = rt.telemetry.lock().unwrap_or_else(|e| e.into_inner());
        tel.get(&pref).and_then(|t| t.direct.map(|d| d.median_ms))
    };
    if let Some(ms) = from_tel {
        *rt.last_direct_ms.lock().unwrap_or_else(|e| e.into_inner()) = Some(ms);
    } else if let Some(st) = probe::ping_physical(rt.physical_ip, target_ip, 3, 450) {
        *rt.last_direct_ms.lock().unwrap_or_else(|e| e.into_inner()) = Some(st.median_ms);
    }
}

fn stop_inner(data_dir: &Path) -> SmartLagStatus {
    let rt_opt = runtime_lock().lock().unwrap_or_else(|e| e.into_inner()).take();
    let ctrl_jh = controller_thread_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take();

    if let Some(rt) = rt_opt {
        rt.stop_flag.store(true, Ordering::SeqCst);

        // 1. Wait for controller thread to exit cleanly before stopping dataplane/routes
        if let Some(jh) = ctrl_jh {
            crate::diag::join_timeout(jh, Duration::from_secs(2), "smartlag-ctrl");
        }

        // 1.5. Stop 100ms Blackbox Flight Recorder cleanly
        {
            let mut bb_g = rt.blackbox.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mut bb) = bb_g.take() {
                bb.stop();
            }
        }

        // 2. Delete all owned OS routes BEFORE tearing down Wintun so traffic falls back seamlessly
        {
            let mut rm = rt.routes.lock().unwrap_or_else(|e| e.into_inner());
            rm.clear_all();
            sync_sinkhole_set(&rm, &rt.sinkhole_prefixes);
        }

        // 3. Stop TunnelDataPlane threads (TX/RX/Timer/Pacer exit in <50ms via stop_ev)
        {
            let mut dp_w = rt.dataplane.write().unwrap_or_else(|e| e.into_inner());
            if let Some(mut dp) = dp_w.take() {
                dp.stop();
            }
        }

        let restore_dir = rt.data_dir.clone();
        // 4. Drop runtime (closes Wintun session & adapter on final Arc drop)
        drop(rt);

        // 5. Restore reversible kernel tweaks (0.5ms timer & URO snapshot)
        tweaks::restore(&restore_dir);
    } else {
        if let Some(jh) = ctrl_jh {
            crate::diag::join_timeout(jh, Duration::from_secs(1), "smartlag-ctrl");
        }
        RouteManager::cleanup_stale_routes_on_boot(data_dir);
        if data_dir.join("smart_lag_tweaks.json").exists()
            || data_dir.join("smart_lag_backup.json").exists()
        {
            tweaks::restore(data_dir);
        }
    }

    let eu_lock = DESIRED_EU_LOCK.load(Ordering::SeqCst);
    let robrun_only = DESIRED_ROBRUN_ONLY.load(Ordering::SeqCst);
    let off = SmartLagStatus {
        enabled: false,
        phase: "off".into(),
        mode: "off".into(),
        robrun_only,
        eu_lock_active: eu_lock,
        message: "SmartLag kapatıldı; ağ rotaları ve ayarlar varsayılana döndürüldü.".into(),
        ..Default::default()
    };
    publish_status(&off);
    off
}

fn enter_robrun_standby_locked(data_dir: &Path, engine_dir: &Path) -> SmartLagStatus {
    stop_standby_thread();
    let eu_lock = DESIRED_EU_LOCK.load(Ordering::SeqCst);
    let standby = SmartLagStatus {
        enabled: true,
        phase: "standby".into(),
        mode: "waiting-robrun".into(),
        robrun_only: true,
        eu_lock_active: eu_lock,
        anti_stutter_active: false,
        message: "Sadece ROB RUN modu aktif — ROB RUN açıldığında otomatik devreye girecek."
            .into(),
        ..Default::default()
    };
    publish_status(&standby);

    STANDBY_STOP.store(false, Ordering::SeqCst);
    let d_dir = data_dir.to_path_buf();
    let e_dir = engine_dir.to_path_buf();
    if let Ok(jh) = thread::Builder::new()
        .name("smartlag-standby".into())
        .spawn(move || {
            while !STANDBY_STOP.load(Ordering::Acquire) {
                for _ in 0..8 {
                    if STANDBY_STOP.load(Ordering::Acquire) {
                        return;
                    }
                    thread::sleep(Duration::from_millis(250));
                }
                if !DESIRED_ENABLED.load(Ordering::SeqCst)
                    || !DESIRED_ROBRUN_ONLY.load(Ordering::SeqCst)
                {
                    return;
                }
                if gamewatch::is_robrun_process_running() {
                    let _op = SMARTLAG_OP.lock().unwrap_or_else(|e| e.into_inner());
                    if STANDBY_STOP.load(Ordering::Acquire)
                        || !DESIRED_ENABLED.load(Ordering::SeqCst)
                    {
                        return;
                    }
                    let eu = DESIRED_EU_LOCK.load(Ordering::SeqCst);
                    if let Err(e) = start_active_inner(&d_dir, &e_dir, eu) {
                        crate::diag::warn(
                            "smartlag",
                            &format!("ROB RUN algılandı ancak SmartLag başlatılamadı: {e}"),
                        );
                    }
                    return;
                }
            }
        })
    {
        *standby_thread_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = Some(jh);
    }

    standby
}

/// Starts SmartLag (serialized via `SMARTLAG_OP`).
/// When `robrun_only == true` and ROB RUN is not currently running, enters ultra-lightweight
/// standby (`0` routes, `0` Wintun, `0` tweaks) and activates automatically when ROB RUN launches.
pub fn start(
    data_dir: &Path,
    engine_dir: &Path,
    eu_lock: bool,
    robrun_only: bool,
) -> Result<SmartLagStatus, String> {
    let _op = SMARTLAG_OP.lock().unwrap_or_else(|e| e.into_inner());
    DESIRED_ENABLED.store(true, Ordering::SeqCst);
    DESIRED_EU_LOCK.store(eu_lock, Ordering::SeqCst);
    DESIRED_ROBRUN_ONLY.store(robrun_only, Ordering::SeqCst);

    stop_standby_thread();
    let _ = stop_inner(data_dir);

    if robrun_only && !gamewatch::is_robrun_process_running() {
        crate::diag::info(
            "smartlag",
            "Sadece ROB RUN modu beklemede (oyun açıldığında otomatik aktifleşecek)",
        );
        return Ok(enter_robrun_standby_locked(data_dir, engine_dir));
    }

    start_active_inner(data_dir, engine_dir, eu_lock)
}

fn start_active_inner(
    data_dir: &Path,
    engine_dir: &Path,
    eu_lock: bool,
) -> Result<SmartLagStatus, String> {
    let robrun_only = DESIRED_ROBRUN_ONLY.load(Ordering::SeqCst);
    {
        let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.enabled = true;
        st.phase = "starting".into();
        st.mode = "off".into();
        st.robrun_only = robrun_only;
        st.eu_lock_active = eu_lock;
        st.swap_pending = false;
        st.message =
            "Doğrulanmış <35ms İstanbul düğümleri taranıyor ve oyun kalkanı hazırlanıyor...".into();
    }

    // 1. Detect physical NIC egress before creating Wintun
    let (physical_ip, physical_if_index) = probe::detect_physical_egress().inspect_err(|e| {
        let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.enabled = false;
        st.phase = "error".into();
        st.message = e.clone();
    })?;

    // 2. Load fleet catalog immediately and refresh from CDN asynchronously in background
    let fleet = Arc::new(Mutex::new(FleetCatalog::load_or_default(data_dir)));
    {
        let fleet_bg = Arc::clone(&fleet);
        let dir_bg = data_dir.to_path_buf();
        let _ = thread::Builder::new()
            .name("smartlag-fleet-cdn".into())
            .spawn(move || {
                let mut fresh = FleetCatalog::load_or_default(&dir_bg);
                fresh.refresh_from_cdn_cached(&dir_bg);
                if let Ok(mut guard) = fleet_bg.lock() {
                    *guard = fresh;
                }
            });
    }

    // 3. Select verified <35ms Istanbul POPs using dual distinct identities (active=id_a, standby=id_b)
    let (tun_ip, slots, identity_pair) = select_pops_pair_with_single_identity_refresh(
        data_dir,
        physical_ip,
        physical_if_index,
        PRIMARY_EU_PROBE,
    );
    let mut slot_iter = slots.into_iter();
    let active_seed = slot_iter.next();
    let standby_seed = slot_iter.next();
    let mode_is_backbone = active_seed.is_some();
    let seed_game_rtt = active_seed.as_ref().map(|s| s.game_rtt_ms);
    let seed_jitter = active_seed.as_ref().map(|s| s.jitter_ms);

    // 4. Apply safe, zero-churn reversible kernel anti-stutter tweaks ONCE
    tweaks::apply_once(data_dir);

    // 5. Open or create Wintun session ONCE (NlMtuBytes = 1280)
    let wintun_dll = engine_dir.join("wintun.dll");
    let wintun = match WintunSession::open_or_create(&wintun_dll, tun_ip, physical_if_index) {
        Ok(wt) => wt,
        Err(e) => {
            tweaks::restore(data_dir);
            let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
            st.enabled = false;
            st.phase = "error".into();
            st.mode = "off".into();
            st.message = e.clone();
            return Err(e);
        }
    };

    // 6. Initialize RouteManager, GameWatcher (poll immediately for Flow Pinning!), and TunnelDataPlane
    let route_mgr = RouteManager::new(data_dir, wintun.luid(), wintun.if_index(), tun_ip);
    let mut watcher = GameWatcher::new();
    let initial_gw = watcher.poll();

    let sinkhole_prefixes = Arc::new(RwLock::new(HashSet::new()));
    let dataplane = match TunnelDataPlane::start(
        Arc::clone(&wintun),
        tun_ip,
        active_seed,
        standby_seed,
        Arc::clone(&sinkhole_prefixes),
    ) {
        Ok(dp) => dp,
        Err(e) => {
            drop(wintun);
            tweaks::restore(data_dir);
            let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
            st.enabled = false;
            st.phase = "error".into();
            st.mode = "off".into();
            st.message = e.clone();
            return Err(e);
        }
    };

    let initial_target = {
        let fl = fleet.lock().unwrap_or_else(|e| e.into_inner());
        pick_active_target_ip(&initial_gw, &fl, &route_mgr, None)
    };
    let initial_primary_filter = pick_observed_primary_server_ip(&initial_gw, None);
    dataplane.set_primary_server_ip(initial_primary_filter.unwrap_or(Ipv4Addr::UNSPECIFIED));
    let initial_rtts = seed_game_rtt.into_iter().collect::<Vec<u32>>();

    let dp_arc = Arc::new(RwLock::new(Some(dataplane)));
    let bb_recorder = BlackboxRecorder::start(
        data_dir.to_path_buf(),
        physical_ip,
        physical_if_index,
        Arc::clone(&dp_arc),
        initial_target,
    );

    let runtime = Arc::new(SmartLagRuntime {
        data_dir: data_dir.to_path_buf(),
        engine_dir: engine_dir.to_path_buf(),
        physical_ip,
        physical_if_index,
        _wintun: wintun,
        dataplane: dp_arc,
        fleet,
        routes: Mutex::new(route_mgr),
        watcher: Mutex::new(watcher),
        sinkhole_prefixes,
        telemetry: Mutex::new(HashMap::new()),
        eu_lock: AtomicBool::new(eu_lock),
        swap_pending: AtomicBool::new(false),
        standby_replenishing: AtomicBool::new(false),
        probe_lock: Mutex::new(()),
        mode_is_backbone: AtomicBool::new(mode_is_backbone),
        stop_flag: AtomicBool::new(false),
        active_target_ip: Mutex::new(initial_target),
        identities: Mutex::new(identity_pair),
        recent_rtts: Mutex::new(initial_rtts),
        last_direct_ms: Mutex::new(None),
        last_jitter_ms: Mutex::new(seed_jitter),
        last_gw_snap: Mutex::new(initial_gw.clone()),
        live_etw_game_ip: Mutex::new(None),
        blackbox: Mutex::new(Some(bb_recorder)),
    });

    // 7. Ingest any already-observed ROB RUN hosts, evaluate EU-0 /24s + PMTU gate, install NonEu sinkhole
    let _ = ingest_observed_hosts(&runtime, &initial_gw);
    evaluate_game_and_relay_prefixes(&runtime, &initial_gw, false);
    apply_non_eu_sinkholes(&runtime, &initial_gw);
    refresh_direct_baseline_for_target(&runtime, initial_target);

    let initial_status = build_status_snapshot(&runtime);
    sync_blackbox_from_runtime(&runtime, &initial_gw, &initial_status);
    publish_status(&initial_status);

    // 8. Spawn 2.5s background controller loop
    let rt_ctrl = Arc::clone(&runtime);
    let ctrl_handle = thread::Builder::new()
        .name("smartlag-controller".into())
        .spawn(move || {
            controller_loop(rt_ctrl);
        })
        .map_err(|e| format!("SmartLag kontrol iş parçacığı başlatılamadı: {e}"))?;

    *runtime_lock().lock().unwrap_or_else(|e| e.into_inner()) = Some(runtime);
    *controller_thread_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(ctrl_handle);

    crate::diag::info("smartlag", &initial_status.message);
    Ok(initial_status)
}

fn sync_blackbox_from_runtime(
    rt: &SmartLagRuntime,
    gw_snap: &GameWatchSnapshot,
    status: &SmartLagStatus,
) {
    let target_ip = *rt
        .active_target_ip
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let etw_ip = current_etw_pinned_ip(rt);
    let primary_filter_ip = pick_observed_primary_server_ip(gw_snap, etw_ip);
    let standby_txt = {
        let dp_g = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
        dp_g.as_ref()
            .and_then(|dp| dp.standby_provider_and_endpoint())
            .map(|(p, ep)| format!("{p} ({ep})"))
            .unwrap_or_else(|| "Yok".into())
    };
    let bb_g = rt.blackbox.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(ref bb) = *bb_g {
        bb.update_context(
            gw_snap.detected_game.clone(),
            gw_snap.active_game_pids.clone(),
            gw_snap.current_region.clone(),
            target_ip,
            primary_filter_ip,
            status.active_provider.clone(),
            status.active_endpoint.clone(),
            standby_txt,
            status.routes.clone(),
            gw_snap.recent_network_lines.clone(),
            gw_snap.anomalies.clone(),
        );
    }
}

fn controller_loop(rt: Arc<SmartLagRuntime>) {
    let mut tick: u32 = 0;
    let mut robrun_absent_ticks: u32 = 0;

    while !rt.stop_flag.load(Ordering::Relaxed) {
        for _ in 0..CONTROLLER_SLEEP_STEPS {
            if rt.stop_flag.load(Ordering::Relaxed) {
                return;
            }
            thread::sleep(Duration::from_millis(CONTROLLER_SLEEP_STEP_MS));
        }
        tick = tick.wrapping_add(1);

        // 1. Poll ROB RUN / game watcher
        let gw_snap = {
            let mut w = rt.watcher.lock().unwrap_or_else(|e| e.into_inner());
            w.poll()
        };
        if gw_snap.match_transition_detected {
            let bb_g = rt.blackbox.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(ref bb) = *bb_g {
                bb.notify_match_transition();
            }
        }
        *rt.last_gw_snap.lock().unwrap_or_else(|e| e.into_inner()) = gw_snap.clone();

        // 1.5. If "Sadece ROB RUN" mode is active and ROB RUN stayed closed for ~7.5s,
        //      cleanly tear down routes/Wintun and return to zero-footprint standby.
        if DESIRED_ROBRUN_ONLY.load(Ordering::SeqCst) {
            if gw_snap.is_robrun {
                robrun_absent_ticks = 0;
            } else {
                robrun_absent_ticks = robrun_absent_ticks.saturating_add(1);
                if robrun_absent_ticks >= 3 {
                    let d_dir = rt.data_dir.clone();
                    let e_dir = rt.engine_dir.clone();
                    let _ = thread::Builder::new()
                        .name("smartlag-to-standby".into())
                        .spawn(move || {
                            let _op = SMARTLAG_OP.lock().unwrap_or_else(|e| e.into_inner());
                            if DESIRED_ENABLED.load(Ordering::SeqCst)
                                && DESIRED_ROBRUN_ONLY.load(Ordering::SeqCst)
                                && !gamewatch::is_robrun_process_running()
                            {
                                let _ = stop_inner(&d_dir);
                                let _ = enter_robrun_standby_locked(&d_dir, &e_dir);
                                crate::diag::info(
                                    "smartlag",
                                    "ROB RUN kapandı; SmartLag sıfır kaynaklı bekleme moduna döndü",
                                );
                            }
                        });
                    return;
                }
            }
        } else {
            robrun_absent_ticks = 0;
        }

        // 2. Register dynamically discovered hosts, sync ETW multi-game UDP flows, and apply NonEu sinkholes safely
        sync_etw_multigame_flow(&rt, &gw_snap);
        let new_non_eu = ingest_observed_hosts(&rt, &gw_snap);
        if !new_non_eu.is_empty() {
            apply_non_eu_sinkholes(&rt, &gw_snap);
        }

        // 3. Auto-failover check, Blackbox autonomous self-heal & queued pending POP hot-swap when idle
        let bb_wants_failover = {
            let bb_g = rt.blackbox.lock().unwrap_or_else(|e| e.into_inner());
            bb_g.as_ref()
                .map(|bb| bb.take_standby_promote_request())
                .unwrap_or(false)
        };
        let mut should_try_trvps_recovery = false;
        {
            let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
            if let Some(dp) = dp_guard.as_ref() {
                if let Some(new_ep) = dp.check_and_auto_failover() {
                    rt.swap_pending.store(false, Ordering::SeqCst);
                    crate::diag::warn(
                        "smartlag",
                        &format!("Aktif omurga yanıt vermedi; yedek İstanbul düğümüne geçildi: {new_ep}"),
                    );
                } else if bb_wants_failover {
                    // Verify active backbone is genuinely down via 1.1.1.1 before demoting TR-VPS Özel
                    let active_really_dead = dp
                        .probe_in_tunnel(Ipv4Addr::new(1, 1, 1, 1), 32, 2, 500)
                        .map(|st| st.samples == 0)
                        .unwrap_or(true);
                    if active_really_dead {
                        if let Some(new_ep) = dp.promote_standby_if_available() {
                            rt.swap_pending.store(false, Ordering::SeqCst);
                            crate::diag::warn(
                                "smartlag",
                                &format!("Kara Kutu omurga kopması doğruladı; sıcak yedek düğüme geçildi: {new_ep}"),
                            );
                        }
                    }
                }

                // Check whether TR-VPS self-recovery should run AFTER releasing `dp_guard`
                if tick.is_multiple_of(24)
                    && dp.active_provider() != Some("TR-VPS Özel")
                    && !any_game_flow_currently_pinned(&rt, &gw_snap, Some(dp))
                {
                    should_try_trvps_recovery = true;
                }

                if rt.swap_pending.load(Ordering::SeqCst)
                    && !any_game_flow_currently_pinned(&rt, &gw_snap, Some(dp))
                {
                    if let Some(new_ep) = dp.promote_standby_if_available() {
                        rt.swap_pending.store(false, Ordering::SeqCst);
                        rt.mode_is_backbone.store(true, Ordering::SeqCst);
                        crate::diag::info(
                            "smartlag",
                            &format!("Maç bitti; bekleyen daha hızlı düğüme kesintisiz geçildi: {new_ep}"),
                        );
                    } else {
                        rt.swap_pending.store(false, Ordering::SeqCst);
                    }
                }

                // Asynchronous diverse warm-standby replenishment: if failover or promotion left
                // `standby_slot = None`, replenish a diverse standby off the controller thread
                // once unpinned so `standby` is never permanently "Yok".
                if !should_try_trvps_recovery
                    && tick.is_multiple_of(12)
                    && dp.active_endpoint().is_some()
                    && dp.standby_provider_and_endpoint().is_none()
                    && !any_game_flow_currently_pinned(&rt, &gw_snap, Some(dp))
                    && rt
                        .standby_replenishing
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                {
                    let rt_rep = Arc::clone(&rt);
                    let active_prov = dp.active_provider();
                    let active_res = dp.active_reserved();
                    let probe_target = *rt
                        .active_target_ip
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    let spawned = thread::Builder::new()
                        .name("smartlag-standby-replenish".into())
                        .spawn(move || {
                            replenish_standby_async(rt_rep, active_prov, active_res, probe_target);
                        });
                    if spawned.is_err() {
                        rt.standby_replenishing.store(false, Ordering::Release);
                    }
                }
            }
        }

        // Self-healing TR-VPS recovery runs STRICTLY outside `dp_guard` and serialized with
        // `probe_lock` so `stop()` is never blocked on `dataplane.write()` and rescan/replenish
        // never collide on the same identity.
        if should_try_trvps_recovery && !rt.stop_flag.load(Ordering::Acquire) {
            if let Ok(_probe_g) = rt.probe_lock.try_lock() {
                let targets = [PRIMARY_EU_PROBE, Ipv4Addr::new(178, 107, 10, 199)];
                if let Some((loss, trvps_slot)) = probe::probe_private_trvps_slot(
                    &rt.data_dir,
                    "primary",
                    rt.physical_ip,
                    rt.physical_if_index,
                    &targets,
                ) {
                    if loss == 0 && !rt.stop_flag.load(Ordering::Acquire) {
                        let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
                        if let Some(dp) = dp_guard.as_ref() {
                            if dp.active_provider() != Some("TR-VPS Özel")
                                && !any_game_flow_currently_pinned(&rt, &gw_snap, Some(dp))
                            {
                                let ep_log = trvps_slot.endpoint;
                                let rtt = trvps_slot.game_rtt_ms;
                                dp.swap_or_set_standby(trvps_slot, true);
                                rt.mode_is_backbone.store(true, Ordering::SeqCst);
                                rt.swap_pending.store(false, Ordering::SeqCst);
                                crate::diag::info(
                                    "smartlag",
                                    &format!("Özel TR-VPS omurgası tekrar sağlıklı; kesintisiz geri geçildi: {ep_log} ({rtt} ms)"),
                                );
                            }
                        }
                    }
                }
            }
        }

        // 4. Determine active EU target & read live RTT directly from Blackbox (zero duplicate in-tunnel probe contention!)
        let etw_ip = current_etw_pinned_ip(&rt);
        let target_ip = {
            let fl = rt.fleet.lock().unwrap_or_else(|e| e.into_inner());
            let rm = rt.routes.lock().unwrap_or_else(|e| e.into_inner());
            pick_active_target_ip(&gw_snap, &fl, &rm, etw_ip)
        };
        let primary_filter_ip = pick_observed_primary_server_ip(&gw_snap, etw_ip);
        *rt.active_target_ip.lock().unwrap_or_else(|e| e.into_inner()) = target_ip;
        {
            let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
            if let Some(dp) = dp_guard.as_ref() {
                dp.set_primary_server_ip(primary_filter_ip.unwrap_or(Ipv4Addr::UNSPECIFIED));
            }
        }

        let (bb_dir_ms, bb_tun_ms) = {
            let bb_g = rt.blackbox.lock().unwrap_or_else(|e| e.into_inner());
            bb_g.as_ref()
                .map(|bb| bb.latest_probe_snapshot())
                .unwrap_or((None, None))
        };
        if let Some(d_ms) = bb_dir_ms {
            *rt.last_direct_ms.lock().unwrap_or_else(|e| e.into_inner()) = Some(d_ms);
        }

        if rt.mode_is_backbone.load(Ordering::SeqCst) {
            let sample_ms = if let Some(t_ms) = bb_tun_ms {
                Some(t_ms)
            } else {
                let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
                dp_guard
                    .as_ref()
                    .and_then(|dp| dp.probe_in_tunnel(target_ip, 32, 1, 500))
                    .map(|st| st.median_ms)
            };
            if let Some(ms) = sample_ms {
                let mut rtts = rt.recent_rtts.lock().unwrap_or_else(|e| e.into_inner());
                rtts.push(ms);
                if rtts.len() > 8 {
                    rtts.remove(0);
                }
            }
        } else if bb_dir_ms.is_none() && tick.is_multiple_of(5) {
            if let Some(st) = probe::ping_physical(rt.physical_ip, target_ip, 2, 450) {
                *rt.last_direct_ms.lock().unwrap_or_else(|e| e.into_inner()) = Some(st.median_ms);
            }
        }

        // 5. Every 30s (ONLY when no live game match is pinned!): re-evaluate unpinned /24 routes.
        //    Prevents parallel 1280B PMTU blasts and `slot.tunn.lock()` contention during active matches!
        if tick.is_multiple_of(ROUTE_REEVAL_EVERY_TICKS) {
            let match_pinned = {
                let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
                any_game_flow_currently_pinned(&rt, &gw_snap, dp_guard.as_ref())
            };
            apply_non_eu_sinkholes(&rt, &gw_snap);
            if !match_pinned {
                evaluate_game_and_relay_prefixes(&rt, &gw_snap, true);
                refresh_direct_baseline_for_target(&rt, target_ip);
            }
        }

        // 6. Sync Blackbox runtime context & publish latest UI snapshot
        let mut snap = build_status_snapshot(&rt);
        sync_blackbox_from_runtime(&rt, &gw_snap, &snap);
        snap.blackbox = rt
            .blackbox
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .map(|bb| bb.status_view())
            .unwrap_or_default();
        publish_status(&snap);
    }
}

/// Asynchronously probes and installs a diverse warm standby POP slot whenever failover or
/// promotion emptied `standby_slot`, strictly using an inactive identity so active traffic is
/// completely untouched.
fn replenish_standby_async(
    rt: Arc<SmartLagRuntime>,
    active_prov: Option<&'static str>,
    active_res: Option<[u8; 3]>,
    probe_target: Ipv4Addr,
) {
    struct ClearGuard(Arc<SmartLagRuntime>);
    impl Drop for ClearGuard {
        fn drop(&mut self) {
            self.0.standby_replenishing.store(false, Ordering::Release);
        }
    }
    let _guard = ClearGuard(Arc::clone(&rt));

    if rt.stop_flag.load(Ordering::Acquire) {
        return;
    }

    // Serialize probing with `rescan()` and TR-VPS recovery without blocking `stop()`
    let Ok(_probe_g) = rt.probe_lock.try_lock() else {
        return;
    };

    let pair_opt = {
        let mut g = rt.identities.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            if let Ok(pair) = probe::ensure_backbone_identity_pair(&rt.data_dir) {
                *g = Some(pair);
            }
        }
        g.clone()
    };

    let Some((id_a, id_b)) = pair_opt else {
        return;
    };

    let inactive_id = match active_res {
        Some(res) if Some(res) == id_a.reserved_bytes() => &id_b,
        _ => &id_a,
    };
    let allow_trvps = active_prov != Some("TR-VPS Özel");

    let candidates = probe::select_istanbul_pops_multi_backbone(
        Some(&rt.data_dir),
        "standby",
        allow_trvps,
        inactive_id,
        None,
        rt.physical_ip,
        rt.physical_if_index,
        probe_target,
    )
    .unwrap_or_default();

    let Some(standby_slot) = candidates.into_iter().next() else {
        return;
    };

    if rt.stop_flag.load(Ordering::Acquire) {
        return;
    }

    let mut installed = false;
    {
        let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
        if let Some(dp) = dp_guard.as_ref() {
            let collides_active = standby_slot.reserved != [0, 0, 0]
                && dp.active_reserved() == Some(standby_slot.reserved);
            if dp.standby_provider_and_endpoint().is_none() && !collides_active {
                let prov = standby_slot.provider;
                let ep = standby_slot.endpoint;
                let rtt = standby_slot.game_rtt_ms;
                dp.swap_or_set_standby(standby_slot, false);
                installed = true;
                crate::diag::info(
                    "smartlag",
                    &format!("Sıcak yedek düğüm yenilendi: {prov} ({ep}, {rtt} ms)"),
                );
            }
        }
    }
    if installed {
        let snap = build_status_snapshot(&rt);
        publish_status(&snap);
    }
}

/// Non-disruptive hot-swap Rescan:
/// NEVER calls `stop()`, NEVER closes Wintun, NEVER touches tweaks/NIC, NEVER deletes active routes.
/// Concurrent invocations return current status immediately via `SMARTLAG_OP.try_lock()`.
pub fn rescan(data_dir: &Path, _engine_dir: &Path) -> Result<SmartLagStatus, String> {
    let Ok(_op) = SMARTLAG_OP.try_lock() else {
        return Ok(get_status());
    };

    let rt_opt = runtime_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(rt) = rt_opt else {
        return Ok(get_status());
    };
    let Ok(_probe_g) = rt.probe_lock.try_lock() else {
        return Ok(get_status());
    };

    let gw_snap = {
        let mut w = rt.watcher.lock().unwrap_or_else(|e| e.into_inner());
        w.poll()
    };
    if gw_snap.match_transition_detected {
        let bb_g = rt.blackbox.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ref bb) = *bb_g {
            bb.notify_match_transition();
        }
    }
    *rt.last_gw_snap.lock().unwrap_or_else(|e| e.into_inner()) = gw_snap.clone();

    let target_ip = {
        let etw_ip = current_etw_pinned_ip(&rt);
        let fl = rt.fleet.lock().unwrap_or_else(|e| e.into_inner());
        let rm = rt.routes.lock().unwrap_or_else(|e| e.into_inner());
        pick_active_target_ip(&gw_snap, &fl, &rm, etw_ip)
    };
    let primary_filter_ip = pick_observed_primary_server_ip(&gw_snap, current_etw_pinned_ip(&rt));
    *rt.active_target_ip.lock().unwrap_or_else(|e| e.into_inner()) = target_ip;
    {
        let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
        if let Some(dp) = dp_guard.as_ref() {
            dp.set_primary_server_ip(primary_filter_ip.unwrap_or(Ipv4Addr::UNSPECIFIED));
        }
    }

    // 1. Re-measure true physical direct RTT without touching routes
    if let Some(dir_stats) = probe::ping_physical(rt.physical_ip, target_ip, 3, 450) {
        *rt.last_direct_ms.lock().unwrap_or_else(|e| e.into_inner()) = Some(dir_stats.median_ms);
    }

    // 2. Measure current live tunnel RTT (if backbone is active)
    let was_backbone = rt.mode_is_backbone.load(Ordering::SeqCst);
    let current_smart_ms = if was_backbone {
        let live_probe = {
            let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
            dp_guard
                .as_ref()
                .and_then(|dp| dp.probe_in_tunnel(target_ip, 36, 3, 500))
        };
        if let Some(st) = live_probe {
            let mut rtts = rt.recent_rtts.lock().unwrap_or_else(|e| e.into_inner());
            rtts.push(st.median_ms);
            if rtts.len() > 8 {
                rtts.remove(0);
            }
            Some(st.median_ms)
        } else {
            let rtts = rt.recent_rtts.lock().unwrap_or_else(|e| e.into_inner());
            compute_median_and_jitter(&rtts).0
        }
    } else {
        None
    };

    // 3. Re-scan Istanbul POPs strictly on physical NIC using ONLY the INACTIVE identity
    //    so Cloudflare WARP's active WireGuard session is 100% untouched (zero session stomp!).
    let pair_opt = {
        let mut g = rt.identities.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_none() {
            if let Ok(pair) = probe::ensure_backbone_identity_pair(data_dir) {
                *g = Some(pair);
            }
        }
        g.clone()
    };

    let candidates: Vec<SelectedPopSlot> = if let Some((id_a, id_b)) = pair_opt {
        let (active_res, active_prov) = {
            let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
            (
                dp_guard.as_ref().and_then(|dp| dp.active_reserved()),
                dp_guard.as_ref().and_then(|dp| dp.active_provider()),
            )
        };

        if let Some(act_res) = active_res {
            // Active backbone slot exists: pick an INACTIVE WARP identity and avoid re-probing TR-VPS if TR-VPS is already active
            let inactive_id = if Some(act_res) == id_a.reserved_bytes() {
                &id_b
            } else {
                &id_a
            };
            if let Some(inact_res) = inactive_id.reserved_bytes() {
                let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
                if let Some(dp) = dp_guard.as_ref() {
                    dp.retire_standby_if_reserved(inact_res);
                }
            }
            let allow_trvps = active_prov != Some("TR-VPS Özel");
            probe::select_istanbul_pops_multi_backbone(
                Some(data_dir),
                "standby",
                allow_trvps,
                inactive_id,
                None,
                rt.physical_ip,
                rt.physical_if_index,
                target_ip,
            )
            .unwrap_or_default()
        } else {
            // Direct-eu-shield mode (no active WG session): probe both TR-VPS + Cloudflare IST
            probe::select_istanbul_pops_multi_backbone(
                Some(data_dir),
                "primary",
                true,
                &id_a,
                Some(&id_b),
                rt.physical_ip,
                rt.physical_if_index,
                target_ip,
            )
            .unwrap_or_default()
        }
    } else {
        Vec::new()
    };

    let mut cand_iter = candidates.into_iter();
    if let Some(new_best) = cand_iter.next() {
        let second_opt = cand_iter.next();

        let dp_guard = rt.dataplane.read().unwrap_or_else(|e| e.into_inner());
        if let Some(dp) = dp_guard.as_ref() {
            let beats_current = !was_backbone
                || current_smart_ms
                    .map(|cur| new_best.game_rtt_ms + RESCAN_MIN_IMPROVEMENT_MS <= cur)
                    .unwrap_or(true);

            if beats_current {
                let pinned = was_backbone && any_tunneled_prefix_pinned(&rt, &gw_snap, Some(dp));
                if pinned {
                    // Active match / recent TX: keep faster POP warm in standby and promote once idle!
                    let ep_log = new_best.endpoint;
                    dp.swap_or_set_standby(new_best, false);
                    rt.swap_pending.store(true, Ordering::SeqCst);
                    crate::diag::info(
                        "smartlag",
                        &format!(
                            "Maç aktif: Daha hızlı İstanbul düğümü ({ep_log}) yedekte hazırlandı, maç bitiminde kesintisiz geçilecek"
                        ),
                    );
                } else {
                    // Idle (or upgrading from direct-eu-shield): hot-swap in <5ms with zero Wintun teardown!
                    let ep_log = new_best.endpoint;
                    let best_rtt = new_best.game_rtt_ms;
                    let best_jit = new_best.jitter_ms;
                    dp.swap_or_set_standby(new_best, true);
                    if let Some(second) = second_opt {
                        dp.swap_or_set_standby(second, false);
                    }
                    rt.mode_is_backbone.store(true, Ordering::SeqCst);
                    rt.swap_pending.store(false, Ordering::SeqCst);
                    {
                        let mut rtts = rt.recent_rtts.lock().unwrap_or_else(|e| e.into_inner());
                        rtts.clear();
                        rtts.push(best_rtt);
                    }
                    *rt.last_jitter_ms.lock().unwrap_or_else(|e| e.into_inner()) = Some(best_jit);
                    crate::diag::info(
                        "smartlag",
                        &format!("Kesintisiz sıcak geçiş tamamlandı -> {ep_log} ({best_rtt} ms)"),
                    );
                }
            } else {
                // Keep standby fresh with the newly handshaked inactive identity without disturbing active
                dp.swap_or_set_standby(new_best, false);
            }
        }
    }

    // 4. Re-evaluate unpinned /24 routes (pinned prefixes stay untouched!)
    evaluate_game_and_relay_prefixes(&rt, &gw_snap, true);
    apply_non_eu_sinkholes(&rt, &gw_snap);

    let snap = build_status_snapshot(&rt);
    publish_status(&snap);
    Ok(snap)
}

/// Toggles EU-Only Lock live without restarting the tunnel or touching active pinned flows.
pub fn set_eu_lock(_data_dir: &Path, enable: bool) -> SmartLagStatus {
    DESIRED_EU_LOCK.store(enable, Ordering::SeqCst);

    let rt_opt = runtime_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    if let Some(rt) = rt_opt {
        if !rt.stop_flag.load(Ordering::SeqCst) {
            rt.eu_lock.store(enable, Ordering::SeqCst);
            let gw_snap = rt.last_gw_snap.lock().unwrap_or_else(|e| e.into_inner()).clone();
            apply_non_eu_sinkholes(&rt, &gw_snap);
            let snap = build_status_snapshot(&rt);
            publish_status(&snap);
            return snap;
        }
    }

    let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
    st.eu_lock_active = enable;
    st.clone()
}

/// Toggles "Sadece ROB RUN'da Çalış" mode live.
pub fn set_robrun_only(
    data_dir: &Path,
    engine_dir: &Path,
    enable: bool,
) -> Result<SmartLagStatus, String> {
    let _op = SMARTLAG_OP.lock().unwrap_or_else(|e| e.into_inner());
    DESIRED_ROBRUN_ONLY.store(enable, Ordering::SeqCst);

    if !DESIRED_ENABLED.load(Ordering::SeqCst) {
        let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.robrun_only = enable;
        return Ok(st.clone());
    }

    let is_active = runtime_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .is_some();

    if enable {
        if is_active && !gamewatch::is_robrun_process_running() {
            let _ = stop_inner(data_dir);
            return Ok(enter_robrun_standby_locked(data_dir, engine_dir));
        }
        let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.robrun_only = true;
        Ok(st.clone())
    } else {
        if !is_active {
            stop_standby_thread();
            let eu = DESIRED_EU_LOCK.load(Ordering::SeqCst);
            return start_active_inner(data_dir, engine_dir, eu);
        }
        let mut st = status_lock().lock().unwrap_or_else(|e| e.into_inner());
        st.robrun_only = false;
        Ok(st.clone())
    }
}

/// Cleanly stops SmartLag, removes owned OS routes, closes Wintun, and restores kernel tweaks.
pub fn stop(data_dir: &Path) -> SmartLagStatus {
    let _op = SMARTLAG_OP.lock().unwrap_or_else(|e| e.into_inner());
    DESIRED_ENABLED.store(false, Ordering::SeqCst);
    stop_standby_thread();
    stop_inner(data_dir)
}

/// Triggers an immediate Blackbox Flight-Recorder capture & dual TR-VPS + Discord upload.
pub fn capture_blackbox_now(data_dir: &Path, note: Option<String>) -> Result<SmartLagStatus, String> {
    let rt_opt = runtime_lock()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    if let Some(rt) = rt_opt {
        let bb_res = {
            let bb_g = rt.blackbox.lock().unwrap_or_else(|e| e.into_inner());
            (*bb_g)
                .as_ref()
                .map(|bb| bb.capture_manual_blocking(note.clone()))
        };
        if let Some(res) = bb_res {
            let _ = res?;
            let snap = build_status_snapshot(&rt);
            publish_status(&snap);
            return Ok(snap);
        }
    }

    // Fallback when SmartLag tunnel is currently OFF: spin a temporary 6-layer snapshot capture
    let (phys_ip, phys_if) = probe::detect_physical_egress().unwrap_or((Ipv4Addr::new(0, 0, 0, 0), 0));
    let mut temp_bb = BlackboxRecorder::start(
        data_dir.to_path_buf(),
        phys_ip,
        phys_if,
        Arc::new(RwLock::new(None)),
        PRIMARY_EU_PROBE,
    );
    thread::sleep(Duration::from_millis(600));
    let view = temp_bb.capture_manual_blocking(note)?;
    temp_bb.stop();

    let mut st = get_status();
    st.blackbox = view;
    publish_status(&st);
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::c_void;
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    #[test]
    fn test_smart_lag_status_default_and_serialization() {
        let st = SmartLagStatus::default();
        assert!(!st.enabled);
        assert_eq!(st.phase, "off");
        assert_eq!(st.mode, "off");
        assert!(st.eu_lock_active);
        let json = serde_json::to_string(&st).expect("SmartLagStatus must serialize");
        assert!(json.contains("\"eu_lock_active\":true"));
        assert!(json.contains("\"burst_absorbed_packets\":0"));
        assert!(json.contains("\"blocked_non_eu_packets\":0"));
        assert!(json.contains("\"swap_pending\":false"));
        assert!(json.contains("\"routes\":[]"));
    }

    #[test]
    fn test_compute_median_and_jitter() {
        let (med, jit) = compute_median_and_jitter(&[58, 56, 60, 57, 57]);
        assert_eq!(med, Some(57));
        assert_eq!(jit, Some(2.0));
        assert_eq!(compute_median_and_jitter(&[]), (None, None));
    }

    // =========================================================================
    // LIVE ADMIN NETWORK & TORTURE TESTS (L1..L5, run with `--ignored --nocapture`)
    // =========================================================================

    #[cfg(target_os = "windows")]
    #[repr(C)]
    struct IpOptionInformation {
        ttl: u8,
        tos: u8,
        flags: u8,
        options_size: u8,
        options_data: *mut u8,
    }

    #[cfg(target_os = "windows")]
    #[repr(C)]
    struct IcmpEchoReply {
        address: u32,
        status: u32,
        round_trip_time: u32,
        data_size: u16,
        reserved: u16,
        data: *mut c_void,
        options: IpOptionInformation,
    }

    #[cfg(target_os = "windows")]
    #[link(name = "iphlpapi")]
    extern "system" {
        fn IcmpCreateFile() -> isize;
        fn IcmpCloseHandle(handle: isize) -> i32;
        fn IcmpSendEcho(
            icmp_handle: isize,
            dest_addr: u32,
            request_data: *const c_void,
            request_size: u16,
            request_options: *const IpOptionInformation,
            reply_buffer: *mut c_void,
            reply_size: u32,
            timeout: u32,
        ) -> u32;
    }

    /// Sends a single OS-routed ICMP echo (following Windows routing table -> Wintun when routed).
    /// Returns `(win32_ip_status, rtt_ms)` where `status == 0` is `IP_SUCCESS`,
    /// `11009` is `IP_PACKET_TOO_BIG`, and `11010` is `IP_REQ_TIMED_OUT`.
    #[cfg(target_os = "windows")]
    fn os_icmp_echo(dst: Ipv4Addr, payload_len: usize, df: bool, timeout_ms: u32) -> (u32, u32) {
        let handle = unsafe { IcmpCreateFile() };
        if handle == 0 || handle == -1 {
            return (11050, 0);
        }
        let payload = vec![0x53u8; payload_len];
        let mut reply_buf = vec![0u8; std::mem::size_of::<IcmpEchoReply>() + payload_len + 64];
        let opts = IpOptionInformation {
            ttl: 64,
            tos: 0,
            flags: if df { 0x02 } else { 0x00 }, // IP_FLAG_DF = 0x02
            options_size: 0,
            options_data: std::ptr::null_mut(),
        };
        let dst_be = u32::from_ne_bytes(dst.octets());
        // Windows iphlpapi IcmpSendEcho uses a 500ms kernel sweep timer that can fire premature
        // IP_REQ_TIMED_OUT (11010) when Timeout < 1000ms; always clamp to >= 1000ms.
        let effective_timeout = timeout_ms.max(1000);
        let count = unsafe {
            IcmpSendEcho(
                handle,
                dst_be,
                payload.as_ptr() as *const c_void,
                payload.len() as u16,
                &opts,
                reply_buf.as_mut_ptr() as *mut c_void,
                reply_buf.len() as u32,
                effective_timeout,
            )
        };
        let reply = unsafe { &*(reply_buf.as_ptr() as *const IcmpEchoReply) };
        let res = if count > 0 {
            (reply.status, reply.round_trip_time)
        } else {
            let err = reply.status;
            (if err != 0 { err } else { 11010 }, 0)
        };
        unsafe { IcmpCloseHandle(handle) };
        res
    }

    struct LiveTestGuard {
        data_dir: PathBuf,
    }

    impl LiveTestGuard {
        fn shared_id_cache_dir() -> PathBuf {
            std::env::temp_dir().join("slipstream_smartlag_v2_test_id_cache")
        }

        fn new(tag: &str) -> (Self, PathBuf) {
            let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
            let eng_dir = manifest_dir.join("engine");
            let data_dir = std::env::temp_dir().join(format!(
                "slipstream_smartlag_v2_{tag}_{}",
                std::process::id()
            ));
            let _ = std::fs::remove_dir_all(&data_dir);
            let _ = std::fs::create_dir_all(&data_dir);

            // Seed dual cached identities from temp test cache or Portable\data so sequential tests never spam /reg
            let cache_dir = Self::shared_id_cache_dir();
            let _ = std::fs::create_dir_all(&cache_dir);
            let portable_data = manifest_dir
                .parent()
                .map(|r| r.join("Portable").join("data"));

            for fname in [
                "smart_route_identity.json",
                "smart_route_standby_identity.json",
                "smart_route_trvps_primary.json",
                "smart_route_trvps_standby.json",
            ] {
                let dst = data_dir.join(fname);
                let cached = cache_dir.join(fname);
                if cached.exists() {
                    let _ = std::fs::copy(&cached, &dst);
                } else if let Some(ref pd) = portable_data {
                    let src = pd.join(fname);
                    if src.exists() {
                        let _ = std::fs::copy(&src, &dst);
                        let _ = std::fs::copy(&src, &cached);
                    }
                }
            }
            (Self { data_dir }, eng_dir)
        }
    }

    impl Drop for LiveTestGuard {
        fn drop(&mut self) {
            let _ = stop(&self.data_dir);
            // Persist any newly registered test identities into temp cache (never touches Portable\data)
            let cache_dir = Self::shared_id_cache_dir();
            let _ = std::fs::create_dir_all(&cache_dir);
            for fname in [
                "smart_route_identity.json",
                "smart_route_standby_identity.json",
                "smart_route_trvps_primary.json",
                "smart_route_trvps_standby.json",
            ] {
                let src = self.data_dir.join(fname);
                let dst = cache_dir.join(fname);
                if src.exists() && !dst.exists() {
                    let _ = std::fs::copy(&src, &dst);
                }
            }
            let _ = std::fs::remove_dir_all(&self.data_dir);
        }
    }

    fn route_print_v4() -> String {
        Command::new("route")
            .args(["print", "-4"])
            .creation_flags(0x0800_0000)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
            .unwrap_or_default()
    }

    #[test]
    fn test_pick_observed_primary_server_ip_never_falls_back_to_synthetic_probe() {
        let empty = GameWatchSnapshot::default();
        assert_eq!(
            pick_observed_primary_server_ip(&empty, None),
            None,
            "No live peer must yield None (0.0.0.0 filter), never synthetic PRIMARY_EU_PROBE"
        );

        // Non-EU/relay battle peer must still be selected over region_user for jitter filtering
        let mut robrun_snap = GameWatchSnapshot {
            detected_game: Some("ROB RUN".into()),
            is_robrun: true,
            ..Default::default()
        };
        robrun_snap.active_peers.push(gamewatch::ActivePeer {
            slot_id: "region_user".into(),
            ip: Ipv4Addr::new(178, 107, 12, 77),
            port: 37000,
            host: None,
            is_proxy: false,
        });
        assert_eq!(
            pick_observed_primary_server_ip(&robrun_snap, None),
            Some(Ipv4Addr::new(178, 107, 12, 77))
        );
        robrun_snap.active_peers.push(gamewatch::ActivePeer {
            slot_id: "battle".into(),
            ip: Ipv4Addr::new(146, 59, 10, 20),
            port: 38201,
            host: None,
            is_proxy: true,
        });
        assert_eq!(
            pick_observed_primary_server_ip(&robrun_snap, None),
            Some(Ipv4Addr::new(146, 59, 10, 20))
        );

        // Non-ROBRUN game uses ETW live server IP once observed
        let roblox_snap = GameWatchSnapshot {
            detected_game: Some("Roblox".into()),
            is_robrun: false,
            ..Default::default()
        };
        assert_eq!(pick_observed_primary_server_ip(&roblox_snap, None), None);
        assert_eq!(
            pick_observed_primary_server_ip(&roblox_snap, Some(Ipv4Addr::new(128, 116, 13, 34))),
            Some(Ipv4Addr::new(128, 116, 13, 34))
        );
    }

    #[test]
    #[ignore]
    fn test_live_l1_physical_vs_tunnel() {
        let (guard, eng_dir) = LiveTestGuard::new("l1");
        let (phys_ip, _phys_if) = probe::detect_physical_egress().expect("physical egress");
        let st = start(&guard.data_dir, &eng_dir, true, false).expect("SmartLag v2 start");
        println!("[L1] Started: mode={} ep={} ingress={:?}ms", st.mode, st.active_endpoint, st.pop_ingress_ms);
        assert_eq!(st.mode, "smart-backbone", "Must connect via <35ms Istanbul POP");
        assert!(
            st.pop_ingress_ms.unwrap_or(999) < 35,
            "POP ingress RTT must be < 35ms, got {:?}",
            st.pop_ingress_ms
        );

        let target = Ipv4Addr::new(178, 107, 12, 77);
        let phys = probe::ping_physical(phys_ip, target, 5, 1000)
            .expect("Physical source-bound ping must succeed");
        let mut tun_rtts = Vec::new();
        for _ in 0..5 {
            let (status, rtt) = os_icmp_echo(target, 32, false, 1000);
            if status == 0 {
                tun_rtts.push(rtt);
            }
            thread::sleep(Duration::from_millis(80));
        }
        tun_rtts.sort_unstable();
        println!(
            "[L1] 178.107.12.77 -> Physical(IcmpSendEcho2Ex src={phys_ip})={}ms (loss {}%) | OS Tunnel={:?}ms",
            phys.median_ms, phys.loss_pct, tun_rtts
        );
        assert_eq!(tun_rtts.len(), 5, "Tunnel OS pings must have 0% loss");
        let tun_med = tun_rtts[tun_rtts.len() / 2];
        assert!(
            tun_med < phys.median_ms,
            "Tunnel median ({tun_med}ms) must beat physical direct ({}ms)",
            phys.median_ms
        );
    }

    #[test]
    #[ignore]
    fn test_live_l2_l3_exact_routes_and_us0_sinkhole() {
        let (guard, eng_dir) = LiveTestGuard::new("l2l3");
        let st = start(&guard.data_dir, &eng_dir, true, false).expect("SmartLag v2 start");
        println!("[L2/L3] Started: routes={:?}", st.routes);

        let table = route_print_v4();
        // L2: ZERO /21 and ZERO GCP Center routes!
        assert!(!table.contains("178.107.8.0"), "Forbidden legacy /21 route found!");
        assert!(!table.contains("34.34.177.0"), "Forbidden GCP Center route 34.34.177.0 found!");
        assert!(!table.contains("35.205.106.0"), "Forbidden GCP Center route 35.205.106.0 found!");
        assert!(!table.contains("207.175.68.0"), "Forbidden GCP Center route 207.175.68.0 found!");
        // Verified EU-0 + US-0 sinkhole /24 routes must be present
        assert!(table.contains("178.107.12.0"), "Expected EU-0 178.107.12.0/24 route!");
        assert!(table.contains("178.107.13.0"), "Expected US-0 sinkhole 178.107.13.0/24 route!");
        assert!(table.contains("178.107.14.0"), "Expected US-0 sinkhole 178.107.14.0/24 route!");

        // L3: US-0 IPs must 100% time out while EU-0 succeeds cleanly
        let (us1_st, _) = os_icmp_echo(Ipv4Addr::new(178, 107, 13, 102), 32, false, 600);
        let (us2_st, _) = os_icmp_echo(Ipv4Addr::new(178, 107, 14, 100), 32, false, 600);
        println!("[L3] US-0 178.107.13.102 status={us1_st}, 178.107.14.100 status={us2_st}");
        assert_ne!(us1_st, 0, "US-0 178.107.13.102 must be silently blocked by sinkhole");
        assert_ne!(us2_st, 0, "US-0 178.107.14.100 must be silently blocked by sinkhole");

        let mut eu_ok = 0;
        let mut eu_rtts = Vec::new();
        for _ in 0..3 {
            let (s, rtt) = os_icmp_echo(Ipv4Addr::new(178, 107, 12, 77), 32, false, 800);
            if s == 0 {
                eu_ok += 1;
                eu_rtts.push(rtt);
            }
        }
        println!("[L3] EU-0 178.107.12.77 ok={eu_ok}/3 rtts={eu_rtts:?}");
        assert_eq!(eu_ok, 3, "EU-0 178.107.12.77 must succeed 3/3");

        // Wait briefly for stats update or check directly via dataplane status
        thread::sleep(Duration::from_millis(300));
        let blocked = runtime_lock()
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|rt| {
                rt.dataplane
                    .read()
                    .unwrap()
                    .as_ref()
                    .map(|dp| dp.stats().blocked_non_eu_packets)
            })
            .unwrap_or(0);
        println!("[L3] blocked_non_eu_packets={blocked}");
        assert!(blocked >= 2, "Expected blocked_non_eu_packets >= 2, got {blocked}");

        let _ = stop(&guard.data_dir);
        let after = route_print_v4();
        assert!(!after.contains("178.107.12.0"), "EU-0 route must be cleaned on stop");
        assert!(!after.contains("178.107.13.0"), "US-0 route must be cleaned on stop");
        assert!(!after.contains("178.107.14.0"), "US-0 route must be cleaned on stop");
    }

    #[test]
    #[ignore]
    fn test_live_l4_rescan_torture_zero_loss() {
        let (guard, eng_dir) = LiveTestGuard::new("l4");
        let st = start(&guard.data_dir, &eng_dir, true, false).expect("SmartLag v2 start");
        assert_eq!(st.mode, "smart-backbone");

        let if_before = WintunSession::find_existing_if_index().expect("Wintun ifIndex before");
        let routes_before: Vec<String> = route_print_v4()
            .lines()
            .filter(|l| l.contains("172.16.0.1"))
            .map(|l| l.trim().to_string())
            .collect();
        assert!(
            routes_before.iter().any(|l| l.contains("178.107.12.0")),
            "178.107.12.0/24 must be routed through Wintun before L4 torture: {routes_before:?}"
        );

        // Warm TX pinning on 178.107.12.0/24 before torture begins
        let target = Ipv4Addr::new(178, 107, 12, 77);
        let (warm_st, _) = os_icmp_echo(target, 32, false, 800);
        assert_eq!(warm_st, 0, "Warmup ping must succeed");

        // 20 Hz continuous OS ICMP stream (60 packets)
        let pinger = thread::spawn(move || {
            let mut rtts = Vec::with_capacity(60);
            for _ in 0..60 {
                let (s, rtt) = os_icmp_echo(target, 32, false, 800);
                if s == 0 {
                    rtts.push(rtt);
                }
                thread::sleep(Duration::from_millis(50));
            }
            rtts
        });

        // 5 back-to-back rescans + concurrent contention test
        let d_c1 = guard.data_dir.clone();
        let e_c1 = eng_dir.clone();
        let concurrent = thread::spawn(move || rescan(&d_c1, &e_c1));

        for i in 0..5 {
            let r = rescan(&guard.data_dir, &eng_dir).expect("rescan must not fail");
            println!("[L4] Rescan #{}/5 -> mode={} swap_pending={}", i + 1, r.mode, r.swap_pending);
        }
        let _ = concurrent.join().expect("concurrent rescan thread").expect("concurrent rescan ok");

        let mut rtts = pinger.join().expect("pinger thread");
        let ok = rtts.len();
        rtts.sort_unstable();
        let med_rtt = rtts.get(ok / 2).copied().unwrap_or(999);
        let max_rtt = rtts.last().copied().unwrap_or(999);
        let if_after = WintunSession::find_existing_if_index().expect("Wintun ifIndex after");
        let routes_after: Vec<String> = route_print_v4()
            .lines()
            .filter(|l| l.contains("172.16.0.1"))
            .map(|l| l.trim().to_string())
            .collect();

        println!(
            "[L4] Torture result: {ok}/60 replies received (med_rtt={med_rtt}ms max_rtt={max_rtt}ms), ifIndex {if_before}->{if_after}, routes unchanged={}",
            routes_before == routes_after
        );
        assert_eq!(ok, 60, "Rescan torture must achieve 60/60 (0% packet loss), got {ok}/60");
        assert!(med_rtt < 70, "Tunneled median RTT must stay < 70ms during torture, got {med_rtt}ms");
        assert_eq!(if_before, if_after, "Wintun ifIndex must NEVER change during Rescan");
        assert_eq!(routes_before, routes_after, "Pinned routes must NEVER change during Rescan");
    }

    #[test]
    #[ignore]
    fn test_live_l5_pmtu_1280_and_icmp34() {
        let (guard, eng_dir) = LiveTestGuard::new("l5");
        let st = start(&guard.data_dir, &eng_dir, true, false).expect("SmartLag v2 start");
        assert_eq!(st.mode, "smart-backbone");

        let target = Ipv4Addr::new(178, 107, 12, 77);
        // 1200B payload + 28B IP/ICMP = 1228B <= 1280B MTU -> must succeed with DF=1
        let (ok_1200, rtt_1200) = os_icmp_echo(target, 1200, true, 1000);
        println!("[L5] DF=1 1200B -> status={ok_1200} rtt={rtt_1200}ms");
        assert_eq!(ok_1200, 0, "DF=1 1200B echo must succeed under MTU 1280");

        // 1252B payload + 28B IP/ICMP = 1280B == INNER_MTU -> exact boundary must succeed with DF=1
        let (ok_1252, rtt_1252) = os_icmp_echo(target, 1252, true, 1000);
        println!("[L5] DF=1 1252B (exact 1280B MTU) -> status={ok_1252} rtt={rtt_1252}ms");
        assert_eq!(ok_1252, 0, "DF=1 1252B (exact 1280B IPv4) echo must succeed");

        // 1300B payload + 28B IP/ICMP = 1328B > 1280B MTU -> must return IP_PACKET_TOO_BIG (11009) cleanly
        let (big_1300, _) = os_icmp_echo(target, 1300, true, 1000);
        println!("[L5] DF=1 1300B -> status={big_1300} (expected 11009 IP_PACKET_TOO_BIG)");
        assert_eq!(
            big_1300, 11009,
            "DF=1 1300B echo must trigger IP_PACKET_TOO_BIG (11009), got {big_1300}"
        );

        let _ = stop(&guard.data_dir);
        let after = route_print_v4();
        assert!(!after.contains("172.16.0.1"), "All Wintun routes must be removed after stop()");
    }

    #[test]
    #[ignore]
    fn test_live_l6_blackbox_dual_upload_and_trvps_backbone() {
        let (guard, eng_dir) = LiveTestGuard::new("l6");
        let st = start(&guard.data_dir, &eng_dir, true, false).expect("SmartLag v3.0 start");
        println!(
            "[L6] Started: provider={} ep={} standby={:?} ingress={:?}ms smart_ping={:?}ms",
            st.active_provider, st.active_endpoint, st.standby_provider, st.pop_ingress_ms, st.smart_ping_ms
        );
        assert_eq!(st.mode, "smart-backbone");
        assert_eq!(
            st.active_provider, "TR-VPS Özel",
            "Dedicated single-tenant TR-VPS Özel must win primary backbone selection"
        );

        // Verify EU-0 game /24s where tunnel genuinely improves ping are routed via tunnel
        let tun_eu = st
            .routes
            .iter()
            .filter(|r| r.role == "eu-game" && r.via == "tunnel")
            .count();
        println!("[L6] EU-game subnets on tunnel: {tun_eu} | routes={:?}", st.routes);
        assert!(tun_eu >= 1, "EU-0 game /24 subnets faster via TR-VPS must route via tunnel");

        // Verify ALL 4 ROB RUN config CDNs return HTTP 200 OK while Wintun (Metric 500) is active
        // (regression test for E-0101 LoadingFailedConfigError Request timeout)
        let http = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("reqwest client");
        for url in [
            "https://edgecenter-cdn-game-public.rob-run.kefir.games/prod/config.json",
            "https://rob-run-game-public.cachefly.net/prod/config.json",
            "https://gcore-cdn-game-public.rob-run.kefir.games/prod/config.json",
            "https://rob-run-game-public.ams3.cdn.digitaloceanspaces.com/prod/config.json",
        ] {
            let resp = http.head(url).send().expect("ROB RUN CDN must be reachable");
            println!("[L6] CDN {url} -> {}", resp.status());
            assert!(
                resp.status().is_success(),
                "ROB RUN CDN failed while Wintun active: {url} -> {}",
                resp.status()
            );
        }

        // Wait briefly for Kernel ETW first flush + 5-point probes + send 10 real OS pings through tunnel
        let target = Ipv4Addr::new(178, 107, 12, 77);
        for _ in 0..12 {
            let (s, _) = os_icmp_echo(target, 64, false, 1000);
            assert_eq!(s, 0);
            thread::sleep(Duration::from_millis(160));
        }

        let after_cap = capture_blackbox_now(
            &guard.data_dir,
            Some("Canlı L6 v3.0 doğrulama testi (6-Katmanlı Çekirdek ETW + Modem + İSS + TR-VPS Cross-Probe)".into()),
        )
        .expect("capture_blackbox_now must succeed");

        println!(
            "[L6] Blackbox captured: count={} trvps={} discord={} cause={:?}",
            after_cap.blackbox.incidents_captured,
            after_cap.blackbox.trvps_synced,
            after_cap.blackbox.discord_synced,
            after_cap.blackbox.last_root_cause_code
        );
        assert!(after_cap.blackbox.incidents_captured >= 1);
        assert!(after_cap.blackbox.trvps_synced, "TR-VPS upload must succeed");
        let txt_path = guard.data_dir.join("blackbox").join("latest-incident.txt");
        assert!(txt_path.exists());
        let txt = std::fs::read_to_string(&txt_path).expect("read incident txt");
        assert!(txt.contains("ETW=AKTIF"), "Kernel ETW must be active in Blackbox v3.0 report");
        assert!(txt.contains("modem_gw"), "Modem gateway section must be present");
        assert!(txt.contains("iss_ilk_hop"), "ISP first hop section must be present");
        assert!(txt.contains("SLIPSTREAM DPI / DNS"), "Slipstream forensic section must be present");
    }
}

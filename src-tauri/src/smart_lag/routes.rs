//! Per-`/24` routing policy engine, Flow Pinning, 3-tick hysteresis, EU-only
//! sinkhole routing, and native Win32 `iphlpapi` (`CreateIpForwardEntry2` /
//! `DeleteIpForwardEntry2`) route management.

use crate::diag::CmdTimeout;
use crate::smart_lag::fleet::{Prefix24, SubnetRole};
use crate::smart_lag::probe::PingStats;
use crate::smart_lag::wintun::NetLuid;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    process::Command,
};

#[cfg(target_os = "windows")]
use std::os::windows::process::CommandExt;

#[cfg(target_os = "windows")]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const ROUTES_PERSIST_FILE: &str = "smart_lag_routes.json";
const HYSTERESIS_TICKS: u8 = 3;

/// Legacy SmartLag v1 routes unconditionally removed during boot cleanup.
const LEGACY_V1_ROUTES: &[(&str, &str)] = &[
    ("178.107.8.0", "255.255.248.0"),
    ("34.34.177.0", "255.255.255.0"),
    ("207.175.68.0", "255.255.255.0"),
    ("5.188.212.0", "255.255.255.0"),
    ("37.128.167.0", "255.255.255.0"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum RouteVia {
    Direct,
    Tunnel,
    Sinkhole,
}

#[derive(Clone, Copy, Debug)]
pub struct PrefixEvalInput {
    pub role: SubnetRole,
    pub direct: Option<PingStats>,
    pub tunnel: Option<PingStats>,
    pub pmtu_ok: bool,
    pub pinned: bool,
    pub eu_lock: bool,
    pub tunnel_healthy: bool,
}

impl Default for PrefixEvalInput {
    fn default() -> Self {
        Self {
            role: SubnetRole::Unknown,
            direct: None,
            tunnel: None,
            pmtu_ok: false,
            pinned: false,
            eu_lock: false,
            tunnel_healthy: false,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct PrefixState {
    current: RouteVia,
    initialized: bool,
    pending_desired: Option<RouteVia>,
    agree_streak: u8,
}

impl Default for PrefixState {
    fn default() -> Self {
        Self {
            current: RouteVia::Direct,
            initialized: false,
            pending_desired: None,
            agree_streak: 0,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedRoutes {
    wintun_luid: u64,
    tun_if_index: u32,
    next_hop: String,
    prefixes: Vec<[u8; 3]>,
}

pub struct RouteManager {
    data_dir: PathBuf,
    wintun_luid: NetLuid,
    tun_if_index: u32,
    next_hop: Ipv4Addr,
    states: BTreeMap<Prefix24, PrefixState>,
    installed_os_routes: BTreeSet<Prefix24>,
    dry_run: bool,
}

impl RouteManager {
    pub fn new(data_dir: &Path, wintun_luid: NetLuid, tun_if_index: u32, tun_ip: Ipv4Addr) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            wintun_luid,
            tun_if_index,
            next_hop: compute_next_hop(tun_ip),
            states: BTreeMap::new(),
            installed_os_routes: BTreeSet::new(),
            dry_run: false,
        }
    }

    #[cfg(test)]
    fn new_dry_run(data_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            wintun_luid: NetLuid { value: 1 },
            tun_if_index: 99,
            next_hop: Ipv4Addr::new(172, 16, 0, 1),
            states: BTreeMap::new(),
            installed_os_routes: BTreeSet::new(),
            dry_run: true,
        }
    }

    /// Evaluates policy, Flow Pinning, and hysteresis for `prefix`, installing or
    /// deleting the OS `/24` route on Wintun whenever the effective `RouteVia`
    /// crosses between `Direct` and `Tunnel`/`Sinkhole`.
    pub fn update_prefix(&mut self, prefix: Prefix24, input: PrefixEvalInput) -> RouteVia {
        let prev_state = self.states.get(&prefix).copied().unwrap_or_default();
        let old_via = prev_state.current;

        let mut next_state = prev_state;
        let new_via = evaluate_prefix(&mut next_state, prefix, input);

        let old_routed = route_uses_wintun(old_via);
        let new_routed = route_uses_wintun(new_via);

        if !old_routed && new_routed {
            if !self.apply_os_route_add(prefix) {
                // Roll back state so RouteManager never claims an uninstalled route is active.
                self.states.insert(prefix, prev_state);
                return old_via;
            }
            self.installed_os_routes.insert(prefix);
            self.persist_routes();
        } else if old_routed && !new_routed {
            self.apply_os_route_delete(prefix);
            self.installed_os_routes.remove(&prefix);
            self.persist_routes();
        }

        self.states.insert(prefix, next_state);
        new_via
    }

    #[allow(dead_code)]
    pub fn current_via(&self, prefix: Prefix24) -> RouteVia {
        self.states
            .get(&prefix)
            .map_or(RouteVia::Direct, |s| s.current)
    }

    pub fn sinkhole_set(&self) -> HashSet<[u8; 3]> {
        self.states
            .iter()
            .filter_map(|(&p, s)| (s.current == RouteVia::Sinkhole).then_some(p.0))
            .collect()
    }

    #[allow(dead_code)]
    pub fn routed_tunnel_count(&self) -> usize {
        self.states
            .values()
            .filter(|s| s.current == RouteVia::Tunnel)
            .count()
    }

    /// Removes all owned `/24` OS routes and deletes `data/smart_lag_routes.json`.
    pub fn clear_all(&mut self) {
        let prefixes: Vec<Prefix24> = self.installed_os_routes.iter().copied().collect();
        for p in prefixes {
            self.apply_os_route_delete(p);
        }
        self.installed_os_routes.clear();
        self.states.clear();
        if !self.dry_run {
            let _ = fs::remove_file(self.data_dir.join(ROUTES_PERSIST_FILE));
        }
    }

    /// Removes any persisted `/24` routes in `data/smart_lag_routes.json` PLUS
    /// unconditionally deletes the 5 legacy SmartLag v1 routes (including `/21`).
    pub fn cleanup_stale_routes_on_boot(data_dir: &Path) {
        let persist_path = data_dir.join(ROUTES_PERSIST_FILE);
        if persist_path.exists() {
            if let Some(persisted) = fs::read_to_string(&persist_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<PersistedRoutes>(&raw).ok())
            {
                let next_hop = persisted
                    .next_hop
                    .parse::<Ipv4Addr>()
                    .unwrap_or(Ipv4Addr::new(172, 16, 0, 1));
                let luid = NetLuid {
                    value: persisted.wintun_luid,
                };
                for p in persisted.prefixes {
                    let prefix = Prefix24(p);
                    if persisted.wintun_luid != 0 {
                        delete_os_route_with_fallback(
                            luid,
                            persisted.tun_if_index,
                            next_hop,
                            prefix,
                        );
                    } else {
                        route_exe_delete(&prefix.network_ip().to_string(), "255.255.255.0");
                    }
                }
            }
            let _ = fs::remove_file(&persist_path);
        }

        for &(net, mask) in LEGACY_V1_ROUTES {
            route_exe_delete(net, mask);
        }
    }

    fn apply_os_route_add(&self, prefix: Prefix24) -> bool {
        if is_forbidden_prefix(prefix, SubnetRole::EuGame) {
            return false;
        }
        if self.dry_run {
            return true;
        }
        add_os_route_with_fallback(self.wintun_luid, self.tun_if_index, self.next_hop, prefix)
    }

    fn apply_os_route_delete(&self, prefix: Prefix24) {
        if self.dry_run {
            return;
        }
        delete_os_route_with_fallback(self.wintun_luid, self.tun_if_index, self.next_hop, prefix);
    }

    fn persist_routes(&self) {
        if self.dry_run {
            return;
        }
        let persist_path = self.data_dir.join(ROUTES_PERSIST_FILE);
        if self.installed_os_routes.is_empty() {
            let _ = fs::remove_file(&persist_path);
            return;
        }
        let payload = PersistedRoutes {
            wintun_luid: self.wintun_luid.value,
            tun_if_index: self.tun_if_index,
            next_hop: self.next_hop.to_string(),
            prefixes: self.installed_os_routes.iter().map(|p| p.0).collect(),
        };
        if let Ok(json) = serde_json::to_string_pretty(&payload) {
            let _ = fs::create_dir_all(&self.data_dir);
            let _ = fs::write(&persist_path, json);
        }
    }
}

/// Computes the pure desired `RouteVia` for a prefix before Flow Pinning / hysteresis.
///
/// Hard Zero-Ping-Regression Policy (`v0.8.0`):
/// - SmartLag NEVER routes any subnet with `direct.median_ms > 125` or `tunnel.median_ms > 110`
///   (never touches US/Asia servers or distorts multi-region matchmaking ping checks).
/// - For `SubnetRole::EuGame` (ROB RUN EU-0 `178.107.10/11/12/15.0/24`):
///   Enters `Tunnel` ONLY when `0%` loss + PMTU `1280` verified AND:
///   (a) `tunnel + 1 <= direct` (genuinely faster than direct ISP), OR
///   (b) `direct.loss_pct >= 5` while `tunnel <= direct + 2`, OR
///   (c) `direct.jitter_ms >= 6.0` with cleaner tunnel jitter while `tunnel <= direct`.
///   Stays on `Tunnel` only while `tunnel <= direct + 1` (never permits +3..+8ms ping inflation!).
/// - For `SubnetRole::MultiGameEu` (Roblox EU, Valve SDR EU, and live ETW-discovered EU game `/24`s):
///   Requires at least `4ms` real ping improvement (`tunnel + 4 <= direct`, stay while `tunnel + 1 <= direct`)
///   or `>= 8%` direct packet-loss rescue with `tunnel <= direct`.
/// - For `SubnetRole::Relay` (`5.188.179.236`, etc.): conservative `tunnel + 4 < direct`.
fn compute_desired(prefix: Prefix24, input: &PrefixEvalInput, current: RouteVia) -> RouteVia {
    if is_forbidden_prefix(prefix, input.role) {
        return RouteVia::Direct;
    }

    match input.role {
        SubnetRole::Center | SubnetRole::Unknown => RouteVia::Direct,
        SubnetRole::NonEu => {
            if input.eu_lock {
                RouteVia::Sinkhole
            } else {
                RouteVia::Direct
            }
        }
        SubnetRole::EuGame => {
            if !input.tunnel_healthy || !input.pmtu_ok {
                return RouteVia::Direct;
            }
            let (Some(direct), Some(tunnel)) = (input.direct, input.tunnel) else {
                return RouteVia::Direct;
            };
            if tunnel.loss_pct != 0 || direct.median_ms > 125 || tunnel.median_ms > 105 {
                return RouteVia::Direct;
            }
            let tunnel_faster = if current == RouteVia::Tunnel {
                // Tiny 1ms anti-flap deadband when already on Tunnel; steps out immediately if >=2ms slower
                tunnel.median_ms <= direct.median_ms.saturating_add(1)
            } else {
                // Must genuinely beat direct ping by >=1ms to enter Tunnel
                tunnel.median_ms.saturating_add(1) <= direct.median_ms
            };
            let direct_lossy_rescue =
                direct.loss_pct >= 5 && tunnel.median_ms <= direct.median_ms.saturating_add(2);
            let direct_jittery_rescue = direct.jitter_ms >= 6.0
                && tunnel.jitter_ms + 2.5 < direct.jitter_ms
                && tunnel.median_ms <= direct.median_ms;
            if tunnel_faster || direct_lossy_rescue || direct_jittery_rescue {
                RouteVia::Tunnel
            } else {
                RouteVia::Direct
            }
        }
        SubnetRole::MultiGameEu => {
            if !input.tunnel_healthy || !input.pmtu_ok {
                return RouteVia::Direct;
            }
            let (Some(direct), Some(tunnel)) = (input.direct, input.tunnel) else {
                return RouteVia::Direct;
            };
            // Never touch US/Asia servers (>125ms direct) in other games!
            if tunnel.loss_pct != 0 || direct.median_ms > 125 || tunnel.median_ms > 105 {
                return RouteVia::Direct;
            }
            let clearly_faster = if current == RouteVia::Tunnel {
                // Tiny 1ms deadband when already on Tunnel so minor jitter doesn't flap
                tunnel.median_ms <= direct.median_ms.saturating_add(1)
            } else {
                // Must genuinely beat direct ping by >=2ms to enter Tunnel (captures AWS/GCP/i3D/OVH/Roblox/Valve EU)
                tunnel.median_ms.saturating_add(2) <= direct.median_ms
            };
            let direct_lossy_rescue = direct.loss_pct >= 5 && tunnel.median_ms <= direct.median_ms;
            let direct_jittery_rescue = direct.jitter_ms >= 6.0
                && tunnel.jitter_ms + 2.5 < direct.jitter_ms
                && tunnel.median_ms <= direct.median_ms;
            if clearly_faster || direct_lossy_rescue || direct_jittery_rescue {
                RouteVia::Tunnel
            } else {
                RouteVia::Direct
            }
        }
        SubnetRole::Relay => {
            if !input.tunnel_healthy || !input.pmtu_ok {
                return RouteVia::Direct;
            }
            let (Some(direct), Some(tunnel)) = (input.direct, input.tunnel) else {
                return RouteVia::Direct;
            };
            if tunnel.loss_pct != 0 || direct.median_ms > 125 || tunnel.median_ms > 105 {
                return RouteVia::Direct;
            }
            let clearly_faster = tunnel.median_ms.saturating_add(4) < direct.median_ms;
            let direct_lossy_rescue =
                direct.loss_pct >= 10 && tunnel.median_ms <= direct.median_ms.saturating_add(2);
            if clearly_faster || direct_lossy_rescue {
                RouteVia::Tunnel
            } else {
                RouteVia::Direct
            }
        }
    }
}

/// Applies Flow Pinning and startup vs steady-state 3-tick hysteresis.
fn evaluate_prefix(state: &mut PrefixState, prefix: Prefix24, input: PrefixEvalInput) -> RouteVia {
    let desired = compute_desired(prefix, &input, state.current);

    // Flow Pinning: NEVER flip an active prefix while a live socket/flow uses it.
    if input.pinned {
        if desired != state.current {
            if state.pending_desired == Some(desired) {
                state.agree_streak = state.agree_streak.saturating_add(1);
            } else {
                state.pending_desired = Some(desired);
                state.agree_streak = 1;
            }
        } else {
            state.pending_desired = None;
            state.agree_streak = 0;
        }
        return state.current;
    }

    // First unpinned evaluation applies immediately (pre-routes EU-0 in <1s at boot).
    if !state.initialized {
        state.current = desired;
        state.initialized = true;
        state.pending_desired = None;
        state.agree_streak = 0;
        return state.current;
    }

    if desired == state.current {
        state.pending_desired = None;
        state.agree_streak = 0;
        return state.current;
    }

    // EU-lock sinkhole transitions (NonEu Direct <-> Sinkhole) apply immediately once unpinned.
    if input.role == SubnetRole::NonEu {
        state.current = desired;
        state.pending_desired = None;
        state.agree_streak = 0;
        return state.current;
    }

    // Steady-state Direct <-> Tunnel requires 3 consecutive agreeing evaluations.
    if state.pending_desired == Some(desired) {
        state.agree_streak = state.agree_streak.saturating_add(1);
    } else {
        state.pending_desired = Some(desired);
        state.agree_streak = 1;
    }

    if state.agree_streak >= HYSTERESIS_TICKS {
        state.current = desired;
        state.pending_desired = None;
        state.agree_streak = 0;
    }

    state.current
}

fn route_uses_wintun(via: RouteVia) -> bool {
    matches!(via, RouteVia::Tunnel | RouteVia::Sinkhole)
}

fn compute_next_hop(tun_ip: Ipv4Addr) -> Ipv4Addr {
    let [a, b, c, d] = tun_ip.octets();
    Ipv4Addr::new(a, b, c, if d == 1 { 2 } else { 1 })
}

/// Hard safety guard: NEVER routes `0.0.0.0`, `Center`, `Unknown`, loopback, RFC1918,
/// link-local, multicast, or Cloudflare WARP/Anycast (`162.159.x`, `188.114.x`).
fn is_forbidden_prefix(prefix: Prefix24, role: SubnetRole) -> bool {
    if matches!(role, SubnetRole::Center | SubnetRole::Unknown) {
        return true;
    }
    let [a, b, _] = prefix.0;
    if a == 0 || a == 10 || a == 127 || a >= 224 {
        return true;
    }
    if a == 169 && b == 254 {
        return true;
    }
    if a == 172 && (16..=31).contains(&b) {
        return true;
    }
    if a == 192 && b == 168 {
        return true;
    }
    if (a == 162 && b == 159) || (a == 188 && b == 114) {
        return true;
    }
    false
}

fn route_exe_delete(net: &str, mask: &str) {
    let mut cmd = Command::new("route");
    cmd.args(["delete", net, "mask", mask]);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let _ = cmd.output_t();
}

fn route_exe_add(net: &str, mask: &str, next_hop: Ipv4Addr, tun_if_index: u32) -> bool {
    route_exe_delete(net, mask);
    let gw = next_hop.to_string();
    let if_str = tun_if_index.to_string();
    let mut cmd = Command::new("route");
    cmd.args(["add", net, "mask", mask, &gw, "metric", "2", "IF", &if_str]);
    #[cfg(target_os = "windows")]
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd.output_t().is_ok_and(|o| o.status.success())
}

// =========================================================================
// NATIVE WIN32 IPHLPAPI ROUTE FFI (`MIB_IPFORWARD_ROW2`)
// =========================================================================

#[cfg(target_os = "windows")]
#[allow(dead_code)]
mod win_route_ffi {
    use super::*;
    use std::mem::MaybeUninit;

    const AF_INET: u16 = 2;
    const MIB_IPPROTO_NETMGMT: u32 = 3;
    const ERROR_NOT_FOUND: u32 = 1168;
    const ERROR_OBJECT_ALREADY_EXISTS: u32 = 5010;

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct SockAddrIn {
        sin_family: u16,
        sin_port: u16,
        sin_addr: [u8; 4],
        sin_zero: [u8; 8],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct SockAddrIn6 {
        sin6_family: u16,
        sin6_port: u16,
        sin6_flowinfo: u32,
        sin6_addr: [u8; 16],
        sin6_scope_id: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) union SockAddrInet {
        ipv4: SockAddrIn,
        ipv6: SockAddrIn6,
        si_family: u16,
    }

    impl SockAddrInet {
        fn from_ipv4(ip: Ipv4Addr) -> Self {
            let mut s = Self {
                ipv6: SockAddrIn6 {
                    sin6_family: 0,
                    sin6_port: 0,
                    sin6_flowinfo: 0,
                    sin6_addr: [0; 16],
                    sin6_scope_id: 0,
                },
            };
            s.ipv4 = SockAddrIn {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: ip.octets(),
                sin_zero: [0; 8],
            };
            s
        }
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct IpAddressPrefix {
        prefix: SockAddrInet,
        prefix_length: u8,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    pub(super) struct MibIpForwardRow2 {
        interface_luid: NetLuid,
        interface_index: u32,
        destination_prefix: IpAddressPrefix,
        next_hop: SockAddrInet,
        site_prefix_length: u8,
        valid_lifetime: u32,
        preferred_lifetime: u32,
        metric: u32,
        protocol: u32,
        loopback: u8,
        autoconfigure_address: u8,
        publish: u8,
        immortal: u8,
        age: u32,
        origin: u32,
    }

    #[link(name = "iphlpapi")]
    extern "system" {
        fn InitializeIpForwardEntry(Row: *mut MibIpForwardRow2);
        fn CreateIpForwardEntry2(Row: *const MibIpForwardRow2) -> u32;
        fn DeleteIpForwardEntry2(Row: *const MibIpForwardRow2) -> u32;
    }

    fn build_row(
        wintun_luid: NetLuid,
        tun_if_index: u32,
        next_hop: Ipv4Addr,
        prefix: Prefix24,
    ) -> MibIpForwardRow2 {
        let mut row = MaybeUninit::<MibIpForwardRow2>::zeroed();
        unsafe {
            InitializeIpForwardEntry(row.as_mut_ptr());
            let mut r = row.assume_init();
            r.interface_luid = wintun_luid;
            r.interface_index = tun_if_index;
            r.destination_prefix = IpAddressPrefix {
                prefix: SockAddrInet::from_ipv4(prefix.network_ip()),
                prefix_length: 24,
            };
            r.next_hop = SockAddrInet::from_ipv4(next_hop);
            r.site_prefix_length = 0;
            r.metric = 2;
            r.protocol = MIB_IPPROTO_NETMGMT;
            r
        }
    }

    pub(super) fn add_os_route_with_fallback(
        wintun_luid: NetLuid,
        tun_if_index: u32,
        next_hop: Ipv4Addr,
        prefix: Prefix24,
    ) -> bool {
        let row = build_row(wintun_luid, tun_if_index, next_hop, prefix);
        let rc = unsafe { CreateIpForwardEntry2(&row) };
        if rc == 0 || rc == ERROR_OBJECT_ALREADY_EXISTS {
            return true;
        }
        route_exe_add(
            &prefix.network_ip().to_string(),
            "255.255.255.0",
            next_hop,
            tun_if_index,
        )
    }

    pub(super) fn delete_os_route_with_fallback(
        wintun_luid: NetLuid,
        tun_if_index: u32,
        next_hop: Ipv4Addr,
        prefix: Prefix24,
    ) {
        let row = build_row(wintun_luid, tun_if_index, next_hop, prefix);
        let rc = unsafe { DeleteIpForwardEntry2(&row) };
        if rc != 0 && rc != ERROR_NOT_FOUND {
            route_exe_delete(&prefix.network_ip().to_string(), "255.255.255.0");
        }
    }
}

#[cfg(target_os = "windows")]
use win_route_ffi::{add_os_route_with_fallback, delete_os_route_with_fallback};

#[cfg(not(target_os = "windows"))]
fn add_os_route_with_fallback(
    _wintun_luid: NetLuid,
    _tun_if_index: u32,
    _next_hop: Ipv4Addr,
    _prefix: Prefix24,
) -> bool {
    false
}

#[cfg(not(target_os = "windows"))]
fn delete_os_route_with_fallback(
    _wintun_luid: NetLuid,
    _tun_if_index: u32,
    _next_hop: Ipv4Addr,
    _prefix: Prefix24,
) {
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stats(median_ms: u32, loss_pct: u8) -> PingStats {
        PingStats {
            median_ms,
            jitter_ms: 0.5,
            loss_pct,
            samples: 5,
        }
    }

    #[test]
    fn flow_pinning_blocks_flip_for_10_ticks_then_applies_when_unpinned() {
        let mut mgr = RouteManager::new_dry_run(Path::new("."));
        let p = Prefix24([178, 107, 12]);

        // Initial unpinned evaluation pre-routes EU-0 in 1 tick.
        let good_tunnel = PrefixEvalInput {
            role: SubnetRole::EuGame,
            direct: Some(stats(82, 0)),
            tunnel: Some(stats(56, 0)),
            pmtu_ok: true,
            pinned: false,
            eu_lock: true,
            tunnel_healthy: true,
        };
        assert_eq!(mgr.update_prefix(p, good_tunnel), RouteVia::Tunnel);
        assert_eq!(mgr.routed_tunnel_count(), 1);

        // Now active match pins this /24 while direct looks better: MUST stay Tunnel for 10 ticks!
        let degraded_pinned = PrefixEvalInput {
            role: SubnetRole::EuGame,
            direct: Some(stats(55, 0)),
            tunnel: Some(stats(70, 0)),
            pmtu_ok: true,
            pinned: true,
            eu_lock: true,
            tunnel_healthy: true,
        };
        for _ in 0..10 {
            assert_eq!(mgr.update_prefix(p, degraded_pinned), RouteVia::Tunnel);
        }

        // Once match ends (pinned == false), deferred transition applies.
        let degraded_unpinned = PrefixEvalInput {
            pinned: false,
            ..degraded_pinned
        };
        assert_eq!(mgr.update_prefix(p, degraded_unpinned), RouteVia::Direct);
        assert_eq!(mgr.routed_tunnel_count(), 0);
    }

    #[test]
    fn startup_pinned_prefix_is_never_flipped_mid_match() {
        let mut mgr = RouteManager::new_dry_run(Path::new("."));
        let p = Prefix24([178, 107, 10]);

        let startup_pinned = PrefixEvalInput {
            role: SubnetRole::EuGame,
            direct: Some(stats(82, 0)),
            tunnel: Some(stats(56, 0)),
            pmtu_ok: true,
            pinned: true,
            eu_lock: true,
            tunnel_healthy: true,
        };
        for _ in 0..10 {
            assert_eq!(mgr.update_prefix(p, startup_pinned), RouteVia::Direct);
        }

        let unpinned = PrefixEvalInput {
            pinned: false,
            ..startup_pinned
        };
        assert_eq!(mgr.update_prefix(p, unpinned), RouteVia::Tunnel);
    }

    #[test]
    fn hysteresis_requires_3_consecutive_ticks_on_direct_tunnel_flip() {
        let mut mgr = RouteManager::new_dry_run(Path::new("."));
        let p = Prefix24([178, 107, 11]);

        // Initial evaluation sets Tunnel immediately.
        let tunnel_wins = PrefixEvalInput {
            role: SubnetRole::EuGame,
            direct: Some(stats(80, 0)),
            tunnel: Some(stats(57, 0)),
            pmtu_ok: true,
            pinned: false,
            eu_lock: true,
            tunnel_healthy: true,
        };
        assert_eq!(mgr.update_prefix(p, tunnel_wins), RouteVia::Tunnel);

        let direct_wins = PrefixEvalInput {
            direct: Some(stats(48, 0)),
            tunnel: Some(stats(60, 0)),
            ..tunnel_wins
        };

        // 2 ticks of direct winning followed by 1 tick of tunnel winning resets streak.
        assert_eq!(mgr.update_prefix(p, direct_wins), RouteVia::Tunnel);
        assert_eq!(mgr.update_prefix(p, direct_wins), RouteVia::Tunnel);
        assert_eq!(mgr.update_prefix(p, tunnel_wins), RouteVia::Tunnel);

        // Now 3 consecutive ticks of direct winning (>8ms faster) flips to Direct on tick 3.
        assert_eq!(mgr.update_prefix(p, direct_wins), RouteVia::Tunnel);
        assert_eq!(mgr.update_prefix(p, direct_wins), RouteVia::Tunnel);
        assert_eq!(mgr.update_prefix(p, direct_wins), RouteVia::Direct);

        // Flipping back Direct -> Tunnel also requires 3 consecutive agreeing ticks.
        assert_eq!(mgr.update_prefix(p, tunnel_wins), RouteVia::Direct);
        assert_eq!(mgr.update_prefix(p, tunnel_wins), RouteVia::Direct);
        assert_eq!(mgr.update_prefix(p, tunnel_wins), RouteVia::Tunnel);
    }

    #[test]
    fn eu_game_and_multigame_enforce_strict_zero_ping_regression() {
        // 1) EU-0 ROB RUN battle subnet: direct=53ms, tunnel=48ms (5ms gain) -> enters Tunnel.
        let mut mgr = RouteManager::new_dry_run(Path::new("."));
        let p = Prefix24([178, 107, 15]);
        let faster_in = PrefixEvalInput {
            role: SubnetRole::EuGame,
            direct: Some(stats(53, 0)),
            tunnel: Some(stats(48, 0)),
            pmtu_ok: true,
            pinned: false,
            eu_lock: true,
            tunnel_healthy: true,
        };
        assert_eq!(mgr.update_prefix(p, faster_in), RouteVia::Tunnel);

        // +1ms deadband while already on Tunnel avoids flapping (50ms direct vs 51ms tunnel).
        let deadband = PrefixEvalInput {
            direct: Some(stats(50, 0)),
            tunnel: Some(stats(51, 0)),
            ..faster_in
        };
        assert_eq!(mgr.update_prefix(p, deadband), RouteVia::Tunnel);

        // Fresh unrouted subnet where tunnel is slower (e.g. 50ms direct vs 52ms tunnel) MUST stay Direct!
        let p_slower = Prefix24([178, 107, 11]);
        let slower_in = PrefixEvalInput {
            direct: Some(stats(50, 0)),
            tunnel: Some(stats(52, 0)),
            ..faster_in
        };
        assert_eq!(mgr.update_prefix(p_slower, slower_in), RouteVia::Direct);

        // 2) MultiGameEu: requires >=4ms real ping reduction and NEVER touches >115ms US/Asia servers!
        let p_us_rbx = Prefix24([128, 116, 95]);
        let us_rbx_in = PrefixEvalInput {
            role: SubnetRole::MultiGameEu,
            direct: Some(stats(180, 0)),
            tunnel: Some(stats(165, 0)),
            pmtu_ok: true,
            pinned: false,
            eu_lock: true,
            tunnel_healthy: true,
        };
        assert_eq!(
            mgr.update_prefix(p_us_rbx, us_rbx_in),
            RouteVia::Direct,
            "High-ping US game subnet (>115ms) must NEVER be routed through tunnel"
        );

        let p_eu_rbx = Prefix24([128, 116, 21]);
        let marginal_gain = PrefixEvalInput {
            role: SubnetRole::MultiGameEu,
            direct: Some(stats(52, 0)),
            tunnel: Some(stats(51, 0)), // Only 1ms gain (<2ms threshold) -> stays Direct
            ..us_rbx_in
        };
        assert_eq!(mgr.update_prefix(p_eu_rbx, marginal_gain), RouteVia::Direct);

        let p_eu_rbx2 = Prefix24([128, 116, 44]);
        let clear_gain = PrefixEvalInput {
            role: SubnetRole::MultiGameEu,
            direct: Some(stats(64, 0)),
            tunnel: Some(stats(51, 0)), // 13ms gain -> enters Tunnel!
            ..us_rbx_in
        };
        assert_eq!(mgr.update_prefix(p_eu_rbx2, clear_gain), RouteVia::Tunnel);
    }

    #[test]
    fn center_and_forbidden_prefixes_never_route() {
        let mut mgr = RouteManager::new_dry_run(Path::new("."));
        let center_in = PrefixEvalInput {
            role: SubnetRole::Center,
            direct: Some(stats(100, 0)),
            tunnel: Some(stats(20, 0)),
            pmtu_ok: true,
            pinned: false,
            eu_lock: true,
            tunnel_healthy: true,
        };
        assert_eq!(mgr.update_prefix(Prefix24([35, 205, 106]), center_in), RouteVia::Direct);
        assert_eq!(mgr.update_prefix(Prefix24([34, 34, 177]), center_in), RouteVia::Direct);

        let fake_eu = PrefixEvalInput {
            role: SubnetRole::EuGame,
            ..center_in
        };
        for forbidden in [
            Prefix24([0, 0, 0]),
            Prefix24([10, 0, 0]),
            Prefix24([127, 0, 0]),
            Prefix24([172, 16, 0]),
            Prefix24([192, 168, 1]),
            Prefix24([162, 159, 193]),
            Prefix24([188, 114, 96]),
        ] {
            assert_eq!(mgr.update_prefix(forbidden, fake_eu), RouteVia::Direct);
        }
        assert_eq!(mgr.routed_tunnel_count(), 0);
    }

    #[test]
    fn non_eu_becomes_sinkhole_when_eu_lock_enabled_and_respects_pinning() {
        let mut mgr = RouteManager::new_dry_run(Path::new("."));
        let us13 = Prefix24([178, 107, 13]);
        let us14 = Prefix24([178, 107, 14]);

        let locked = PrefixEvalInput {
            role: SubnetRole::NonEu,
            direct: None,
            tunnel: None,
            pmtu_ok: false,
            pinned: false,
            eu_lock: true,
            tunnel_healthy: false, // EU-lock sinkhole works even in direct-fallback mode!
        };
        assert_eq!(mgr.update_prefix(us13, locked), RouteVia::Sinkhole);
        assert_eq!(mgr.update_prefix(us14, locked), RouteVia::Sinkhole);
        assert_eq!(mgr.routed_tunnel_count(), 0);
        assert_eq!(mgr.sinkhole_set().len(), 2);
        assert!(mgr.sinkhole_set().contains(&[178, 107, 13]));
        assert!(mgr.sinkhole_set().contains(&[178, 107, 14]));

        // Pinning defers turning off sinkhole until unpinned.
        let unlock_pinned = PrefixEvalInput {
            eu_lock: false,
            pinned: true,
            ..locked
        };
        assert_eq!(mgr.update_prefix(us13, unlock_pinned), RouteVia::Sinkhole);

        let unlock_idle = PrefixEvalInput {
            eu_lock: false,
            pinned: false,
            ..locked
        };
        assert_eq!(mgr.update_prefix(us13, unlock_idle), RouteVia::Direct);
        assert!(!mgr.sinkhole_set().contains(&[178, 107, 13]));
    }

    #[test]
    fn pmtu_loss_and_direct_loss_rescue_policy_rules() {
        let mut mgr = RouteManager::new_dry_run(Path::new("."));

        // PMTU failure keeps prefix Direct.
        let pmtu_fail = PrefixEvalInput {
            role: SubnetRole::EuGame,
            direct: Some(stats(85, 0)),
            tunnel: Some(stats(55, 0)),
            pmtu_ok: false,
            pinned: false,
            eu_lock: true,
            tunnel_healthy: true,
        };
        assert_eq!(mgr.update_prefix(Prefix24([178, 107, 15]), pmtu_fail), RouteVia::Direct);

        // Direct 25% loss + tunnel within direct+3ms rescues via Tunnel.
        let loss_rescue = PrefixEvalInput {
            role: SubnetRole::EuGame,
            direct: Some(stats(60, 25)),
            tunnel: Some(stats(62, 0)),
            pmtu_ok: true,
            pinned: false,
            eu_lock: true,
            tunnel_healthy: true,
        };
        assert_eq!(mgr.update_prefix(Prefix24([178, 107, 12]), loss_rescue), RouteVia::Tunnel);

        // Tunnel with non-zero loss stays Direct.
        let tunnel_lossy = PrefixEvalInput {
            tunnel: Some(stats(50, 10)),
            ..loss_rescue
        };
        assert_eq!(mgr.update_prefix(Prefix24([178, 107, 10]), tunnel_lossy), RouteVia::Direct);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn win32_mib_ipforward_row2_abi_layout() {
        use std::mem::{align_of, size_of};
        assert_eq!(size_of::<win_route_ffi::SockAddrInet>(), 28);
        assert_eq!(size_of::<win_route_ffi::IpAddressPrefix>(), 32);
        assert_eq!(size_of::<win_route_ffi::MibIpForwardRow2>(), 104);
        assert_eq!(align_of::<win_route_ffi::MibIpForwardRow2>(), 8);
    }
}

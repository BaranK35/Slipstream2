# Slipstream State (`v0.9.11`)

## Done
- **v0.9.11 Built, Tested (`187/187` passing), Installed Locally & Published to GitHub (`BaranK35/Slipstream2` tag `v0.9.11`, asset `Slipstream_0.9.11_x64-setup.exe` `6.37 MiB`, UTF-8 verified)**:
  - **Universal Multi-Game SmartLag Ping Engine (`probe.rs`, `packet.rs`, `tunnel.rs`, `fleet.rs`, `routes.rs`, `blackbox.rs`, `mod.rs`)**: Added dual-path TCP-443 SYN probing (`tcp_ping_physical` vs `probe_tcp_syn_in_tunnel` with clean RST teardown) and regional EU cloud/game probe anchors (`AWS Frankfurt/Paris/Milan/Zurich/Ireland/Stockholm/London/Spain`, `GCP Europe`, `i3D EU`, `OVH EU`, `Riot Frankfurt`, all 13 `Roblox EU` `/24`s, expanded `Valve SDR EU`, plus GeoIP EU city fallback while strictly excluding Non-EU and local TR servers like Riot Istanbul `14ms`). Fixes the ICMP-blocked blindness (`direct=None, tunnel=None`) that kept 0/7 Rocket League servers routed. Lowered `MultiGameEu` entry gain to `>=2ms` + loss/jitter rescue (`-4ms` to `-18ms` verified across EU clusters on TR-VPS).
  - **Zero-Disconnect Pre-Connect Routing & Persistent Learned EU Clusters (`gamewatch.rs`, `mod.rs`)**: Added read-only Rocket League `Launch.log` tailer (`HandleServerReserved` `GameURL` logged `~3.3s` before `Browse:`) so SmartLag installs the winning `/24` route BEFORE packet #1 leaves the PC; added 7-day per-game learned EU route persistence (`smart_lag_learned_routes.json`), instant pre-match routing trigger on game launch, and expanded monitored game catalog to 50+ competitive titles.
  - **Dominant ETW Flow Tracker (`etw_net.rs`, `blackbox.rs`)**: Replaced single-slot overwrite with a 16-entry sliding UDP flow tracker that picks sustained high-PPS match flows over 1-packet cross-region ping probes (preventing Sydney `3.26.120.254:15015` from hijacking UI display or firing false ping spikes), and cleared stale ROB RUN `eu-0` region labels on non-ROB-RUN games.
- **v0.9.11** is the latest published GitHub release (`https://github.com/BaranK35/Slipstream2/releases/tag/v0.9.11`).

## Current
- `Slipstream v0.9.11` running detached locally, `187/187` Rust unit tests + `tsc`/`vite` passing, NSIS installer `Slipstream_0.9.11_x64-setup.exe` (`6.37 MiB`) published on GitHub.

## Next
- User tests `v0.9.11` in Rocket League, Roblox, CS2, Valorant, and ROB RUN; monitor Blackbox telemetry if any game needs additional pre-connect/regional refinements.

## Constraints
- 100% Anti-Cheat safe: zero `OpenProcess` handles on game PIDs, zero DLL/memory hooks.
- Single NSIS Setup (`Slipstream_<VERSION>_x64-setup.exe`), never portable.
- Never bounce NIC while an active game flow is pinned; GitHub releases require explicit user approval.

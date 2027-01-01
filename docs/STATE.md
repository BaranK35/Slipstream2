# Slipstream State (`v0.9.10`)

## Done
- **v0.9.10 Built, Tested (`186/186` passing), Installed Locally (`C:\Users\Administrator\AppData\Local\Slipstream\slipstream.exe`, `PID 4044`, NOT YET published to GitHub — awaiting user approval)**:
  - **Restored Realtek NIC `*FlowControl = 3` (`Rx & Tx Enabled`) & Balanced Priority (`tweaks.rs`)**: Reverted the `v0.9.9` `*FlowControl=0` regression by auto-restoring `0 -> 3` (verified `Ndi\params\*FlowControl\enum\3`, keeping `*EEE=0`, `EnableGreenEthernet=0`, `*InterruptModeration=1`, `*TransmitBuffers=1024`). Lowered overall `slipstream.exe` priority class during active SmartLag from `HIGH_PRIORITY_CLASS` to `ABOVE_NORMAL_PRIORITY_CLASS` while keeping the 4 data-plane threads at MMCSS `KernelPrio 26`.
  - **CoDel-Spaced Adaptive-Depth Upload SQM v5 & 4x Lower Kernel Pool Footprint (`bg_shaper.rs`, `probe.rs`, `auto_heal.rs`)**: Replaced fixed `256 KB` tail-drop upload queue (`341ms` at `6 Mbps` -> `4,205` drops & `584` TCP retransmits) with bandwidth-scaled `~55ms` depth (`32–160 KB`), `90ms` max age, `35ms` CoDel drop spacing, and TCP SYN/FIN/RST exemption. Reduced WinDivert kernel queues (`8192/8 MB -> 2048/2 MB`) and outer WireGuard UDP buffers (`8/8 MB -> 4 MB RX / 2 MB TX`) to prevent `WSAENOBUFS (10055)` under KernelOS `1 MB` AFD defaults. Schema v6 resets stuck `6000 Kbps` profiles back to `8000 Kbps` upload / `22000 Kbps` on-demand download; `H3` now requires `>=2` errors or `>=1` under active load.
  - **Accurate Active-Movement Rollback Telemetry & Loading-Screen Grace Fix (`tunnel.rs`, `blackbox.rs`, `auto_heal.rs`)**: Fixed the `15:05:56Z` bug where `recent_1s_max_rx_gap` was updated before checking `in_match_transition_grace` (which leaked loading-screen `471ms` gaps and locked `3x FEC` from second 1). Filtered `<=44B` TX / `<=60B` RX ENet ACKs so `rx_jitter_ms` reports true `0–3ms` wire jitter (threshold `>=15ms`), and added stride-confirmed `>=90B` active movement TX IAT tracking (`peak_move_tx_iat_ms`) to catch real `>=62ms` movement rollbacks while ignoring idle `33B` standing-still `57–60ms` jitter (`>=72ms` idle threshold).
  - **85%+ Lower Idle & In-Match Kernel CPU (`main.rs`, `process_tracker.rs`, `smart_lag/mod.rs`)**: Added a `1200ms` TTL process snapshot cache in `get_running_processes()`, paused the UI `detected_processes_changed` disk+process watchdog whenever tray-hidden or during `is_combat_quiesced()`, and slowed `smartlag-standby` polling from `2s -> 3s`. Verified live idle standby CPU: `15.6 ms` across `5s` (`~0.02%` total CPU, `38.9 MB` RAM).
- **v0.9.8** remains the latest published GitHub release (`BaranK35/Slipstream2`).

## Current
- `Slipstream v0.9.10` running detached locally (`PID 4044`, `38.9 MB` RAM, `15.6 ms / 5s` idle CPU, Realtek 2.5GbE verified `*FlowControl={3}`, `*InterruptModeration={1}`, `*TransmitBuffers={1024}`, `*EEE={0}`), `186/186` Rust unit tests + `tsc`/`vite` passing, NSIS installer `Slipstream_0.9.10_x64-setup.exe` (`6.36 MiB`) ready locally.

## Next
- User tests `v0.9.10` locally in ROB RUN (ideally without heavy background uploaders like Antigravity running simultaneously, or testing CoDel SQM protection); once confirmed and explicitly approved, sync & publish `v0.9.10` to GitHub (`BaranK35/Slipstream2`).

## Constraints
- 100% Anti-Cheat safe: zero `OpenProcess` handles on game PIDs, zero DLL/memory hooks.
- Single NSIS Setup (`Slipstream_<VERSION>_x64-setup.exe`), never portable.
- Never bounce NIC while an active game flow is pinned; GitHub releases require explicit user approval.

# Slipstream Architecture (`v0.9.4`)

## Stack
- **Desktop Shell**: Rust + Tauri v2 + React/TypeScript (`src/App.tsx`, `src/styles.css`).
- **DPI Bypass Engine**: User-mode Rust over WinDivert (`src-tauri/src/native_engine/`) — narrow TLS ClientHello / HTTP filter (`priority 1000`), DNS Shield (`priority 500`), zero impact on unrelated bulk traffic.
- **SmartLag v0.9.4 Engine** (`src-tauri/src/smart_lag/`):
  - `fec.rs`: Bidirectional In-Order Micro-FEC Resequencer (`+3.0ms` Copy #2, `+8.0ms` Copy #3 `<=1320B`, `4.2ms` reorder hold, Win32 `HIGH_RESOLUTION` waitable timer, 256-slot recycled frame pool).
  - `tunnel.rs` & `packet.rs`: Wintun (`MTU 1400` on TR-VPS, `1280` on WARP), lock-free 4-flow `FastNatCache`, `AtomicPrefixTracker`, MMCSS `KernelPrio 26`, `8 MiB` `CS0` UDP sockets, combat-quiesced `probe_in_tunnel`, TCP LSOv2 sub-segmenter (`<=1500B`).
  - `bg_shaper.rs` & `fleet.rs`: WinDivert `priority 400` outbound shaper (`18 Mbps` default) with `0.0 µs` bypass for all 30 Kefir direct account/inventory/HTTPS/relay `/24`s and 250ms read-only `GetExtendedTcpTable`/`UdpTable` 65,536-port game-PID bitsets.
  - `auto_heal.rs`: Schema v2 delta wire-loss & throughput-gated self-healer (`>=8 Mbps` floor, wire-loss-only `3x` Storm-Shield, `180s` clean recovery).
  - `tweaks.rs`: Autonomous NIC `*InterruptModeration` pure-Win32 `<0.3ms` detection & locale-independent `InterfaceGuid` auto-enable watchdog (boot, standby 60s, active 60s match-safe), plus reversible `IFEO\ROB RUN.exe\PerfOptions` (`CpuPriorityClass=6`), zero-flap NIC `TcpAckFrequency=1` + `TCPNoDelay=1`, `URO/USO=disabled`, `0.5ms` kernel timer.
  - `blackbox.rs`, `sys_telemetry.rs`, `etw_net.rs`: 100ms 6-layer forensic ring + Kernel ETW + `IntMod` reporting + `56ms` TX `InputTimeBuffer` starvation detector, uploading to TR-VPS (`89.144.10.75:27088`).
- **TR-VPS Relay (`89.144.10.75`)**: `slipstream-fec-relay.c` v3 (`UDP 27090 -> wg-smartlag 27089`, `timerfd`, `4.2ms` upstream resequencer, dual `+3ms`/`+8ms` downstream rings).

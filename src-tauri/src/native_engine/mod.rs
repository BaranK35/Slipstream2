//! Slipstream Native DPI Packet Engine (`slipstream-core` / `native_engine`).
//! Provides in-process, high-performance packet interception, TLS/HTTP zero-copy parsing,
//! and advanced desync manipulation using direct WinDivert FFI bindings.

pub mod desync;
pub mod dns_shield;
pub mod filter;
pub mod packet;
pub mod process_tracker;
pub mod tls;
pub mod user_proxy;
pub mod windivert;

use std::{
    collections::HashSet,
    fs::OpenOptions,
    io::Write,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    thread,
    time::Duration,
};

use desync::{apply_desync, DesyncParams};
use filter::DomainMatcher;
use packet::parse_packet;
use process_tracker::ProcessTracker;
use tls::{parse_http_request, parse_tls_client_hello};
use windivert::{
    WinDivertAddress, WinDivertApi, WinDivertHandle, WINDIVERT_LAYER_NETWORK,
    WINDIVERT_PARAM_QUEUE_LENGTH, WINDIVERT_PARAM_QUEUE_SIZE, WINDIVERT_PARAM_QUEUE_TIME,
};

#[derive(Debug, Default)]
pub struct EngineStats {
    pub packets_intercepted: AtomicU64,
    pub packets_desynced: AtomicU64,
    pub packets_bypassed: AtomicU64,
    pub bytes_processed: AtomicU64,
    pub errors: AtomicU64,
}

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct EngineStatsSnapshot {
    pub packets_intercepted: u64,
    pub packets_desynced: u64,
    pub packets_bypassed: u64,
    pub bytes_processed: u64,
    pub errors: u64,
}

#[derive(Clone, Debug)]
pub struct NativeEngineConfig {
    pub dll_path: Option<PathBuf>,
    pub hostlist: Vec<String>,
    pub custom_exes: Vec<String>,
    pub desync_params: DesyncParams,
    pub log_file: Option<PathBuf>,
    /// When true, runs as a priority-1000 sidecar alongside winws.exe:
    /// lets winws.exe handle static `hostlist` domains, while this worker handles
    /// all `custom_exes` (browsers/apps/games) and dynamically DNS-poisoned domains.
    pub sidecar_mode: bool,
    /// Shared set of domains dynamically discovered as ISP-poisoned by `dns_shield`.
    pub dynamic_domains: Arc<RwLock<HashSet<String>>>,
}

/// Protected unblocked domains (Steam, Akamai CDN, Turkish e-Gov, local networks)
/// that must NEVER be desynced by wildcard browser/app rules unless explicitly added
/// to the user's hostlist — prevents white screens / broken CSS on Steam and Akamai.
pub fn is_protected_unblocked_domain(host: &str) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    const PROTECTED: &[&str] = &[
        "steampowered.com",
        "steamcommunity.com",
        "steamstatic.com",
        "steamcontent.com",
        "steamserver.net",
        "steamgames.com",
        "akamaihd.net",
        "akamaized.net",
        "akamai.net",
        "turkiye.gov.tr",
        "gov.tr",
        "edevlet.gov.tr",
        "localhost",
        "local",
        "lan",
    ];
    PROTECTED
        .iter()
        .any(|&p| h == p || h.ends_with(&format!(".{p}")))
}

pub struct NativeWorkerHandle {
    stop_signal: Arc<AtomicBool>,
    join_handle: Option<thread::JoinHandle<()>>,
    active_handle: Arc<Mutex<Option<Arc<WinDivertHandle>>>>,
    pub stats: Arc<EngineStats>,
}

impl NativeWorkerHandle {
    pub fn is_running(&self) -> bool {
        if self.stop_signal.load(Ordering::Relaxed) {
            return false;
        }
        if let Some(ref h) = self.join_handle {
            !h.is_finished()
        } else {
            false
        }
    }

    pub fn stats_snapshot(&self) -> EngineStatsSnapshot {
        EngineStatsSnapshot {
            packets_intercepted: self.stats.packets_intercepted.load(Ordering::Relaxed),
            packets_desynced: self.stats.packets_desynced.load(Ordering::Relaxed),
            packets_bypassed: self.stats.packets_bypassed.load(Ordering::Relaxed),
            bytes_processed: self.stats.bytes_processed.load(Ordering::Relaxed),
            errors: self.stats.errors.load(Ordering::Relaxed),
        }
    }

    /// Stops the worker thread cleanly, immediately unblocking any pending WinDivert recv.
    pub fn stop(&mut self) {
        self.stop_signal.store(true, Ordering::SeqCst);
        if let Ok(guard) = self.active_handle.lock() {
            if let Some(ref handle) = *guard {
                handle.close();
            }
        }
        if let Some(jh) = self.join_handle.take() {
            // Never block the caller forever if the driver refuses to release a pending recv.
            crate::diag::join_timeout(jh, Duration::from_secs(3), "native-engine");
        }
    }
}

impl Drop for NativeWorkerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn SetThreadPriority(hThread: isize, nPriority: i32) -> i32;
    fn GetCurrentThread() -> isize;
}

/// Spawns the native packet engine worker on a high-priority background OS thread.
pub fn start_native_engine(config: NativeEngineConfig) -> Result<NativeWorkerHandle, String> {
    let dll_p = config.dll_path.clone();
    let api = WinDivertApi::load(dll_p.as_deref())?;

    // WinDivert filter: capture ONLY the packets that can matter for DPI bypass — the first payload packet of a
    // TLS handshake (ClientHello, record type 22) on 443 and HTTP requests on 80. Bulk data / ACK-only / application
    // data packets never enter user space, so unrelated traffic keeps native speed with zero added latency.
    // Falls back to the broad filter only if the driver cannot compile payload expressions.
    let narrow = "outbound && !loopback && !impostor && tcp && tcp.PayloadLength > 0 && ((tcp.DstPort == 443 && tcp.Payload[0] == 22) || tcp.DstPort == 80)";
    let wide = "outbound && !loopback && !impostor && (tcp.DstPort == 80 || tcp.DstPort == 443)";
    let handle = match api.open(narrow, WINDIVERT_LAYER_NETWORK, 1000, 0) {
        Ok(h) => {
            crate::diag::info("engine", "Dar paket filtresi (sadece TLS ClientHello / HTTP istek) aktif");
            Arc::new(h)
        }
        Err(e) => {
            crate::diag::warn("engine", &format!("Dar filtre açılamadı ({e}); geniş filtreye dönülüyor"));
            Arc::new(api.open(wide, WINDIVERT_LAYER_NETWORK, 1000, 0)?)
        }
    };

    // Maximize WinDivert driver queue capacity and timeout to prevent dropped packets under heavy traffic
    handle.set_param(WINDIVERT_PARAM_QUEUE_LENGTH, 16384);
    handle.set_param(WINDIVERT_PARAM_QUEUE_TIME, 8000);
    handle.set_param(WINDIVERT_PARAM_QUEUE_SIZE, 33554432); // 32 MB buffer

    let stop_signal = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(EngineStats::default());
    let active_handle = Arc::new(Mutex::new(Some(Arc::clone(&handle))));

    let thread_stop = Arc::clone(&stop_signal);
    let thread_stats = Arc::clone(&stats);
    let thread_handle = Arc::clone(&handle);
    let thread_active_slot = Arc::clone(&active_handle);

    let join_handle = thread::Builder::new()
        .name("slipstream-native-engine".into())
        .spawn(move || {
            // Set thread priority to THREAD_PRIORITY_HIGHEST (2) for sub-millisecond packet latency
            unsafe {
                SetThreadPriority(GetCurrentThread(), 2);
            }

            let matcher = DomainMatcher::from_domains(&config.hostlist);
            let process_tracker = ProcessTracker::new(&config.custom_exes);
            let mut log_writer = config.log_file.as_ref().and_then(|p| {
                OpenOptions::new().create(true).append(true).open(p).ok()
            });

            if let Some(ref mut w) = log_writer {
                let _ = writeln!(
                    w,
                    "[Slipstream Core] Native Rust DPI Engine started (Hostlist domains: {}, Custom EXEs: {}, Desync: {:?})",
                    matcher.len(),
                    config.custom_exes.len(),
                    config.desync_params
                );
            }

            let mut packet_buf = vec![0u8; 65536];
            let mut addr = WinDivertAddress::default();

            let mut panic_count: u32 = 0;
            let mut consecutive_errors: u32 = 0;
            crate::diag::info("engine", &format!("Yerel DPI motoru döngüsü başladı (hostlist={}, exe={})", matcher.len(), config.custom_exes.len()));

            // Supervised receive loop: a panic while handling one packet must never kill the engine.
            loop {
            let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            while !thread_stop.load(Ordering::Relaxed) {
                match thread_handle.recv(&mut packet_buf, &mut addr) {
                    Ok(len) => {
                        consecutive_errors = 0;
                        thread_stats.packets_intercepted.fetch_add(1, Ordering::Relaxed);
                        thread_stats.bytes_processed.fetch_add(len as u64, Ordering::Relaxed);

                        let raw = &packet_buf[..len];
                        if len < 20 {
                            let _ = thread_handle.send(raw, &addr);
                            thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        let version = raw[0] >> 4;
                        let (proto, ihl, total_len) = if version == 4 {
                            let ihl = ((raw[0] & 0x0f) * 4) as usize;
                            if len < ihl {
                                let _ = thread_handle.send(raw, &addr);
                                thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let proto = raw[9];
                            let total_len = u16::from_be_bytes([raw[2], raw[3]]) as usize;
                            (proto, ihl, total_len)
                        } else if version == 6 {
                            if len < 40 {
                                let _ = thread_handle.send(raw, &addr);
                                thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }
                            let proto = raw[6];
                            let payload_len = u16::from_be_bytes([raw[4], raw[5]]) as usize;
                            (proto, 40, 40 + payload_len)
                        } else {
                            let _ = thread_handle.send(raw, &addr);
                            thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };

                        // Non-TCP protocols: pass through untouched in nanoseconds
                        if proto != 6 {
                            let _ = thread_handle.send(raw, &addr);
                            thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        // === FAST PATH: TCP Traffic (Protocol 6) ===
                        if proto == 6 {
                            if len < ihl + 20 {
                                let _ = thread_handle.send(raw, &addr);
                                thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }

                            let tcp_data_offset = ((raw[ihl + 12] >> 4) * 4) as usize;
                            let header_len = ihl + tcp_data_offset;
                            let payload_len = total_len
                                .saturating_sub(header_len)
                                .min(len.saturating_sub(header_len));

                            // Pure TCP ACKs, SYN, FIN, RST, Window probes: zero payload.
                            // 90% of all TCP traffic has zero payload. Re-inject in 5ns without heap allocations!
                            if payload_len == 0 {
                                let _ = thread_handle.send(raw, &addr);
                                thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }

                            let src_port = u16::from_be_bytes([raw[ihl], raw[ihl + 1]]);
                            let dst_port = u16::from_be_bytes([raw[ihl + 2], raw[ihl + 3]]);
                            let payload = &raw[header_len..header_len + payload_len];

                            // Fast bypass for non-target ports
                            if dst_port != 80 && dst_port != 443 {
                                let _ = thread_handle.send(raw, &addr);
                                thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }

                            // Fast bypass for TLS Application Data (0x17) and non-ClientHello records
                            // (99.9% of TLS traffic is 0x17 application data)
                            if dst_port == 443
                                && (payload.len() < 47
                                    || payload[0] != 0x16
                                    || payload[1] != 0x03
                                    || payload[5] != 0x01)
                            {
                                let _ = thread_handle.send(raw, &addr);
                                thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }

                            // Fast bypass for non-HTTP request verbs on port 80
                            if dst_port == 80
                                && !(payload.starts_with(b"GET ")
                                    || payload.starts_with(b"POST ")
                                    || payload.starts_with(b"HEAD ")
                                    || payload.starts_with(b"CONNECT ")
                                    || payload.starts_with(b"PUT ")
                                    || payload.starts_with(b"OPTIONS "))
                            {
                                let _ = thread_handle.send(raw, &addr);
                                thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }

                            // === CANDIDATE PACKET: TLS ClientHello or HTTP Request ===
                            let is_custom_exe = process_tracker.is_custom_exe_port(src_port);
                            let mut matched_domain: Option<String> = None;
                            let mut is_tls = false;
                            let mut tls_info_holder = None;
                            let mut http_info_holder = None;

                            if dst_port == 443 {
                                if let Some(tls) = parse_tls_client_hello(payload) {
                                    let sni_opt = tls.sni;
                                    let in_static_hostlist = sni_opt.map(|s| matcher.matches(s)).unwrap_or(false);
                                    let in_dynamic_poison = sni_opt
                                        .map(|s| dns_shield::matches_dynamic_domain(&config.dynamic_domains, s))
                                        .unwrap_or(false);
                                    let is_protected = sni_opt
                                        .map(is_protected_unblocked_domain)
                                        .unwrap_or(false);

                                    let should_desync = if config.sidecar_mode {
                                        if in_static_hostlist {
                                            // Already handled by winws.exe at priority 0 — avoid double-desync
                                            false
                                        } else if in_dynamic_poison {
                                            true
                                        } else if is_custom_exe && !is_protected {
                                            true
                                        } else {
                                            false
                                        }
                                    } else {
                                        in_static_hostlist || in_dynamic_poison || (is_custom_exe && !is_protected)
                                    };

                                    if should_desync {
                                        matched_domain = Some(sni_opt.unwrap_or("custom_exe_app").to_string());
                                        is_tls = true;
                                        tls_info_holder = Some(tls);
                                    }
                                } else if is_custom_exe {
                                    matched_domain = Some("custom_exe_app".to_string());
                                    is_tls = true;
                                }
                            } else if dst_port == 80 {
                                if let Some(http) = parse_http_request(payload) {
                                    let in_static_hostlist = matcher.matches(http.host);
                                    let in_dynamic_poison = dns_shield::matches_dynamic_domain(&config.dynamic_domains, http.host);
                                    let is_protected = is_protected_unblocked_domain(http.host);

                                    let should_desync = if config.sidecar_mode {
                                        if in_static_hostlist {
                                            false
                                        } else if in_dynamic_poison {
                                            true
                                        } else if is_custom_exe && !is_protected {
                                            true
                                        } else {
                                            false
                                        }
                                    } else {
                                        in_static_hostlist || in_dynamic_poison || (is_custom_exe && !is_protected)
                                    };

                                    if should_desync {
                                        matched_domain = Some(http.host.to_string());
                                        http_info_holder = Some(http);
                                    }
                                } else if is_custom_exe {
                                    matched_domain = Some("custom_exe_app".to_string());
                                }
                            }

                            if let Some(domain) = matched_domain {
                                if let Some(parsed) = parse_packet(raw) {
                                    let injected = apply_desync(
                                        &parsed,
                                        tls_info_holder.as_ref(),
                                        http_info_holder.as_ref(),
                                        &config.desync_params,
                                    );

                                    if !injected.is_empty() {
                                        let mut send_addr = addr;
                                        send_addr.set_impostor(true);
                                        // build_packet() already computed exact IP/TCP checksums (including intentional badsum if requested);
                                        // mark checksums valid so Windows NIC offload transmits our packets verbatim.
                                        send_addr.set_ip_checksum(true);
                                        send_addr.set_tcp_checksum(true);
                                        send_addr.set_udp_checksum(true);

                                        for pkt in injected {
                                            let _ = thread_handle.send(&pkt, &send_addr);
                                        }

                                        thread_stats.packets_desynced.fetch_add(1, Ordering::Relaxed);

                                        if let (Some(w), true) = (
                                            log_writer.as_mut(),
                                            thread_stats.packets_desynced.load(Ordering::Relaxed) < 400,
                                        ) {
                                            let proto_tag = if is_tls { "TLS SNI" } else { "HTTP Host" };
                                            let exe_tag = if is_custom_exe { " [Custom EXE Tunnel]" } else { "" };
                                            let _ = writeln!(
                                                w,
                                                "[Slipstream Core] Desync applied -> {proto_tag}: {domain}{exe_tag} (Dst: {}:{})",
                                                parsed.ip.dst_ip(),
                                                parsed.tcp.dst_port
                                            );
                                        }
                                        continue;
                                    }
                                }
                            }

                            // Candidate packet not matched or desync empty: reinject untouched
                            let _ = thread_handle.send(raw, &addr);
                            thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }

                        // Other protocols: reinject untouched
                        let _ = thread_handle.send(raw, &addr);
                        thread_stats.packets_bypassed.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(code) => {
                        if thread_stop.load(Ordering::Relaxed) || code == 995 || code == 6 || code == 232 {
                            // 995 = ERROR_OPERATION_ABORTED, 6 = ERROR_INVALID_HANDLE, 232 = ERROR_NO_DATA
                            break;
                        }
                        thread_stats.errors.fetch_add(1, Ordering::Relaxed);
                        consecutive_errors += 1;
                        if consecutive_errors > 500 {
                            crate::diag::error("engine", &format!("WinDivert recv sürekli hata veriyor (son kod {code}); motor yeniden başlatılacak"));
                            break;
                        }
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
            }));
            match run {
                Ok(_) => break,
                Err(_) => {
                    panic_count += 1;
                    thread_stats.errors.fetch_add(1, Ordering::Relaxed);
                    crate::diag::error("engine", &format!("Paket işleme paniği yakalandı ({panic_count}); döngü sürdürülüyor"));
                    if panic_count >= 25 || thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
            }

            if let Some(ref mut w) = log_writer {
                let _ = writeln!(w, "[Slipstream Core] Native Rust DPI Engine stopped cleanly.");
            }

            // Cleanup handle on thread exit
            if let Ok(mut guard) = thread_active_slot.lock() {
                if let Some(h) = guard.take() {
                    h.close();
                }
            }
        })
        .map_err(|e| format!("İş parçacığı başlatılamadı: {e}"))?;

    Ok(NativeWorkerHandle {
        stop_signal,
        join_handle: Some(join_handle),
        active_handle,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_native_engine_stats_defaults() {
        let stats = EngineStats::default();
        assert_eq!(stats.packets_intercepted.load(Ordering::Relaxed), 0);
        assert_eq!(stats.packets_desynced.load(Ordering::Relaxed), 0);
        assert_eq!(stats.packets_bypassed.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn test_protected_unblocked_domains_never_desynced() {
        assert!(is_protected_unblocked_domain("store.steampowered.com"));
        assert!(is_protected_unblocked_domain("shared.fastly.steamstatic.com"));
        assert!(is_protected_unblocked_domain("cdn.akamaihd.net"));
        assert!(is_protected_unblocked_domain("www.turkiye.gov.tr"));
        assert!(!is_protected_unblocked_domain("example.com"));
        assert!(!is_protected_unblocked_domain("store1.example.com"));
        assert!(!is_protected_unblocked_domain("discord.com"));
    }
}

#[cfg(test)]
mod tests_deep;

//! Kernel-Level 6-Layer 10Hz (`100ms`) Game Stutter & Lag Flight-Recorder Blackbox v3.0 (`blackbox.rs`).
//!
//! Full-stack forensic observability across EVERY layer (100% Anti-Cheat Safe — zero hooks,
//! zero `OpenProcess` calls on games, zero driver injection):
//! - **Layer 1 (Local PC / OS / Hardware):** 100ms OS scheduler/DPC drift (`sched_hitch_ms`),
//!   system CPU % (`GetSystemTimes`), anti-cheat-safe game CPU/RAM/threads/page-faults
//!   (`NtQuerySystemInformation`), CPU frequency & thermal throttle (`CallNtPowerInformation`),
//!   free RAM & load %, Top 6 CPU/RAM processes.
//! - **Layer 2 (Modem / Router / Wi-Fi / LAN):** Auto-discovered Default Gateway (`192.168.x.1`)
//!   probed continuously via physical ICMP, physical NIC 10Hz RX/TX Kbps & hardware
//!   `InErrors`/`InDiscards`/`OutErrors`/`OutDiscards` (`GetIfEntry2`), Wi-Fi signal/band/channel,
//!   and **ETW Top Bandwidth-Hog PIDs** catching background downloads saturating the modem.
//! - **Layer 3 (ISP Line / Multi-Hop):** Auto-discovered First Public ISP Hop (TTL 2..5 BRAS/OLT)
//!   + Istanbul Peering Reference (`162.159.193.13`) + kernel IPv4 TCP retransmissions.
//! - **Layer 4 (Backbone / WireGuard Tunnel):** Direct vs In-Tunnel Game Server RTT differential,
//!   active/standby POP health, 16 MB Micro-Burst Shock Absorber queue peak, automatic hot failover.
//! - **Layer 5 (Kernel Socket & Game Flow — Tunnel AND Direct!):** Built-in Microsoft Kernel ETW
//!   (`Microsoft-Windows-Kernel-Network` IPv4) merged with Wintun per-packet telemetry -> exact
//!   TX/RX packets, bytes, RX inter-arrival freeze gap (`rx_gap_ms`), RFC 3550 RX jitter
//!   (`rx_jitter_ms`), `UdpInErrors`, active remote `IP:port`, and compact stack-free ROB RUN
//!   `Player.log` digest + Slipstream DPI/DNS/Interfaces/Routes state dump.
//! - **Layer 6 (Server-Side Cross-Probe on TR-VPS):** Uploads simultaneously to **TR-VPS
//!   (`89.144.10.75:27088`)** (which immediately cross-pings `server_ip` from Istanbul and
//!   appends WG peer & drop stats!) and **Discord**.

use crate::smart_lag::{
    etw_net::EtwNetMonitor,
    gamewatch::{read_robrun_player_log_tail, GameLogAnomaly},
    probe::{self, TRVPS_API_KEY, TRVPS_TELEMETRY_BASE},
    sys_telemetry::{
        self, BandwidthHogRow, HostEnvironmentSnapshot, ProcessForensicRow, SlipstreamRuntimeDiag,
        SysTelemetrySampler,
    },
    tunnel::TunnelDataPlane,
    RouteView,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, VecDeque},
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const RING_CAPACITY: usize = 300; // 30.0s @ 100ms resolution
const SAMPLE_INTERVAL_MS: u64 = 100;
const AUTO_COOLDOWN_PER_CLASS_SECS: u64 = 75;
const MAX_AUTO_UPLOADS_PER_HOUR: usize = 16;
const MANUAL_DEBOUNCE_SECS: u64 = 4;
const MATCH_TRANSITION_SUPPRESS_MS: u64 = 8_000;
const ISTANBUL_REF_TARGET: Ipv4Addr = Ipv4Addr::new(162, 159, 193, 13);

// Detection thresholds (tuned to eliminate lobby-heartbeat/ETW-flush false positives while catching every real match stutter)
const RX_FREEZE_GAP_THRESHOLD_MS: u32 = 320;
const RX_MICRO_STUTTER_GAP_MS: u32 = 135;
const RX_JITTER_HIGH_MS: u16 = 45;
const BURST_FLOOD_THRESHOLD_KB: u32 = 32;
const SCHED_HITCH_THRESHOLD_MS: u16 = 65;
const LOW_RAM_THRESHOLD_MB: u32 = 900;
const HIGH_MEM_LOAD_PCT: u8 = 93;
const GW_SPIKE_DELTA_MS: u16 = 15;
const ISP_SPIKE_DELTA_MS: u16 = 25;
const RTT_SPIKE_DELTA_MS: u16 = 30;
const RTT_ABSOLUTE_HIGH_MS: u16 = 115;
const LAN_FLOOD_KBPS: u32 = 30_000; // >= 30 Mbps local LAN surge

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default)]
pub struct MicroBucket {
    pub age_ms: u32,
    pub tx_pkts: u32,
    pub rx_pkts: u32,
    pub tx_kb: u16,
    pub rx_kb: u16,
    pub rx_gap_ms: u32,
    pub rx_jitter_ms: u16,
    pub burst_q_kb: u32,
    pub gw_ms: Option<u16>,
    pub isp_hop_ms: Option<u16>,
    pub game_direct_ms: Option<u16>,
    pub game_tun_ms: Option<u16>,
    pub nic_rx_kbps: u32,
    pub nic_tx_kbps: u32,
    pub nic_drop_delta: u16,
    pub udp_err_delta: u16,
    pub tcp_retrans_delta: u16,
    pub sys_cpu_pct: u8,
    pub game_cpu_pct: u8,
    pub sched_hitch_ms: u16,
    pub avail_ram_mb: u32,
    pub mem_load_pct: u8,
    #[serde(default)]
    pub tx_iat_ms: u32,
    #[serde(default)]
    pub tx_err_delta: u16,
    #[serde(default)]
    pub fec_unrec_delta: u16,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct BlackboxStatusView {
    pub active: bool,
    pub incidents_captured: u32,
    pub last_incident_time: Option<String>,
    pub last_trigger: Option<String>,
    pub last_root_cause_code: Option<String>,
    pub last_root_cause_tr: Option<String>,
    pub last_summary_tr: Option<String>,
    #[serde(default)]
    pub last_confidence_pct: u8,
    #[serde(default)]
    pub last_recommended_fix_tr: Option<String>,
    #[serde(default)]
    pub last_metrics_line: Option<String>,
    #[serde(default)]
    pub last_culprit_process: Option<String>,
    #[serde(default)]
    pub last_game_event_hint: Option<String>,
    #[serde(default)]
    pub bad_server_warning: Option<String>,
    pub trvps_synced: bool,
    pub discord_synced: bool,
    pub hotkey_hint: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ClassificationResult {
    pub root_cause_code: String,
    pub root_cause_tr: String,
    pub confidence_pct: u8,
    pub summary_tr: String,
    pub recommended_fix_tr: String,
    pub should_promote_standby: bool,
}

#[derive(Clone, Debug, Default)]
pub struct WindowDiagnosticsInput {
    pub trigger: String,
    pub baseline_gw_ms: u16,
    pub max_gw_ms: Option<u16>,
    pub gw_probe_losses: u8,
    pub baseline_isp_ms: u16,
    pub max_isp_ms: Option<u16>,
    pub isp_probe_losses: u8,
    pub baseline_game_direct_ms: u16,
    pub max_game_direct_ms: Option<u16>,
    pub baseline_game_ms: u16,
    pub max_game_ms: Option<u16>,
    pub game_probe_losses: u8,
    pub max_rx_gap_ms: u32,
    pub max_rx_jitter_ms: u16,
    pub max_burst_q_kb: u32,
    pub max_nic_kbps: u32,
    pub total_nic_drops: u32,
    pub total_udp_errors: u32,
    pub total_tcp_retrans: u32,
    pub max_sys_cpu_pct: u8,
    pub cpu_throttled: bool,
    pub max_sched_hitch_ms: u16,
    pub min_avail_ram_mb: u32,
    pub max_mem_load_pct: u8,
    pub robrun_anomalies: Vec<GameLogAnomaly>,
    pub wg_estimated_loss_pct: f32,
    pub window_unrecovered_gaps: u64,
    pub tx_send_errors: u64,
    pub tx_send_last_os_err: i32,
    pub fec_enabled: bool,
    pub fec_recovered_rx: u64,
    pub fec_reordered_rx: u64,
    pub max_tx_pkt_bytes: u16,
    pub max_rx_pkt_bytes: u16,
    pub max_tx_iat_ms: u32,
    pub active_inner_mtu: u16,
}

/// Pure 6-Layer Mathematical Root-Cause Attribution Engine (deterministic & unit-tested).
pub fn classify_incident(inp: &WindowDiagnosticsInput) -> ClassificationResult {
    let gw_spike = inp
        .max_gw_ms
        .map(|m| m.saturating_sub(inp.baseline_gw_ms))
        .unwrap_or(0);
    let isp_spike = inp
        .max_isp_ms
        .map(|m| m.saturating_sub(inp.baseline_isp_ms))
        .unwrap_or(0);
    let game_spike = inp
        .max_game_ms
        .map(|m| m.saturating_sub(inp.baseline_game_ms))
        .unwrap_or(0);

    // Layer 1: Home Modem / Wi-Fi / Local Router / LAN Bandwidth Saturation
    if inp.gw_probe_losses >= 1
        || gw_spike >= GW_SPIKE_DELTA_MS
        || (inp.max_nic_kbps >= LAN_FLOOD_KBPS && (gw_spike >= 6 || inp.max_rx_gap_ms >= RX_MICRO_STUTTER_GAP_MS))
    {
        let summary_tr = if inp.gw_probe_losses == 0 && gw_spike < 6 {
            format!(
                "Yerel ağda {:.1} Mbps yüksek arka plan trafiği algılandı (modem pingi {}ms sabit). Eşzamanlı indirme veya yüksek bit hızlı yayın akışı oyun paketlerinde boşluk oluşturdu.",
                inp.max_nic_kbps as f32 / 1000.0,
                inp.baseline_gw_ms
            )
        } else {
            format!(
                "Yerel modem/ağ geçidi pingi {}ms tabanından +{}ms sıçradı (kayıp: {}, LAN tepe hız: {:.1} Mbps). Paketler İSS'ye bile ulaşmadan ev modemi veya Wi-Fi kuyruğunda birikti.",
                inp.baseline_gw_ms,
                gw_spike,
                inp.gw_probe_losses,
                inp.max_nic_kbps as f32 / 1000.0
            )
        };
        return ClassificationResult {
            root_cause_code: "LOCAL_MODEM_WIFI_OR_LAN_SATURATION".into(),
            root_cause_tr: "Ev Modemi / Wi-Fi / Yerel Ağ (LAN) Doygunluğu".into(),
            confidence_pct: 97,
            summary_tr,
            recommended_fix_tr: "Wi-Fi yerine Ethernet kablosu kullanın, arka planda indirme/yükleme yapan uygulamayı durdurun ve modem QoS/SQM ayarını açın.".into(),
            should_promote_standby: false,
        };
    }

    // Layer 2: Kernel Socket / NIC Hardware Drops (UdpInErrors or NIC InDiscards/InErrors)
    if inp.total_udp_errors > 0 || inp.total_nic_drops > 0 {
        return ClassificationResult {
            root_cause_code: "KERNEL_SOCKET_OR_NIC_DROP".into(),
            root_cause_tr: "Windows Çekirdek UDP Soket veya Ağ Kartı (NIC) Paket Kaybı".into(),
            confidence_pct: 96,
            summary_tr: format!(
                "Olay penceresinde Windows çekirdeği {} adet UDP tampon taşması (UdpInErrors) ve {} adet NIC donanım/sürücü düşüşü (InErrors/InDiscards) kaydetti.",
                inp.total_udp_errors,
                inp.total_nic_drops
            ),
            recommended_fix_tr: "Ağ kartı sürücüsünü güncelleyin, kablo/port temassızlığını kontrol edin ve SmartLag'in 16MB Mikro-Burst Emicisinin oyun sunucusunda aktif olduğundan emin olun.".into(),
            should_promote_standby: false,
        };
    }

    // Layer 3: Local ISP First-Hop (BRAS/OLT/DSLAM) or Peering Bufferbloat
    if inp.isp_probe_losses >= 1 || isp_spike >= ISP_SPIKE_DELTA_MS {
        return ClassificationResult {
            root_cause_code: "LOCAL_ISP_HOP_CONGESTION_OR_BUFFERBLOAT".into(),
            root_cause_tr: "İSS İlk Atlama / Hat Sıkışması (ISP Bufferbloat)".into(),
            confidence_pct: 95,
            summary_tr: format!(
                "Ev modemi temiz ({}ms) kalırken İSS ilk atlama gecikmesi {}ms tabanından +{}ms sıçradı (kayıp: {}, TCP retrans: {}). Sorun yerel İSS santrali/CGNAT hattında oluştu.",
                inp.max_gw_ms.unwrap_or(inp.baseline_gw_ms),
                inp.baseline_isp_ms,
                isp_spike,
                inp.isp_probe_losses,
                inp.total_tcp_retrans
            ),
            recommended_fix_tr: "Ev ağınızda eşzamanlı yükleme (upload) yoksa İSS kaynaklı anlık hat sıkışmasıdır; SmartLag temiz omurga hattı otomatik izler.".into(),
            should_promote_standby: false,
        };
    }

    // Layer 4: Backbone POP Congestion / Tunnel Loss (Modem, ISP & Direct Game steady; Tunnel spiked/dropped)
    let direct_game_spike = inp
        .max_game_direct_ms
        .map(|m| m.saturating_sub(inp.baseline_game_direct_ms))
        .unwrap_or(0);
    if inp.trigger == "backbone_auto_failover"
        || (inp.game_probe_losses >= 3
            && inp.gw_probe_losses == 0
            && inp.isp_probe_losses == 0
            && inp.max_nic_kbps < LAN_FLOOD_KBPS)
        || (game_spike >= RTT_SPIKE_DELTA_MS
            && isp_spike < 15
            && gw_spike < 8
            && direct_game_spike < 20)
    {
        return ClassificationResult {
            root_cause_code: "BACKBONE_NODE_ANOMALY".into(),
            root_cause_tr: "Omurga Düğümü Dalgalanması (Otomatik Yedek Düğüme Geçildi)".into(),
            confidence_pct: 93,
            summary_tr: format!(
                "Modem ({}ms) ve İSS hattı ({}ms) temiz kalırken tünel içi oyun RTT +{}ms yükseldi (probe kaybı: {}). SmartLag sıcak yedek omurga düğümüne geçiyor.",
                inp.max_gw_ms.unwrap_or(inp.baseline_gw_ms),
                inp.max_isp_ms.unwrap_or(inp.baseline_isp_ms),
                game_spike,
                inp.game_probe_losses
            ),
            recommended_fix_tr: "Otomatik sıcak geçiş (TR-VPS Özel <-> Cloudflare IST) tetiklendi; kullanıcı müdahalesi gerekmez.".into(),
            should_promote_standby: true,
        };
    }

    // Layer 5: Local PC CPU / OS Scheduler / DPC / Thermal / RAM Thrashing Hitch
    let severe_ram = inp.min_avail_ram_mb > 0
        && inp.min_avail_ram_mb < LOW_RAM_THRESHOLD_MB
        && inp.max_mem_load_pct >= HIGH_MEM_LOAD_PCT;
    let cpu_saturated = inp.max_sys_cpu_pct >= 96 && inp.max_sched_hitch_ms >= 25;
    if (inp.max_sched_hitch_ms >= SCHED_HITCH_THRESHOLD_MS || severe_ram || cpu_saturated)
        && inp.max_rx_gap_ms < RX_FREEZE_GAP_THRESHOLD_MS
    {
        let throttle_note = if inp.cpu_throttled { " [CPU Termal/Güç Kısıtlaması!]" } else { "" };
        return ClassificationResult {
            root_cause_code: "LOCAL_PC_CPU_OR_RAM_HITCH".into(),
            root_cause_tr: "Yerel PC İşlemci / DPC / Bellek (RAM) Takılması".into(),
            confidence_pct: 95,
            summary_tr: format!(
                "Modem ({}ms), İSS ({}ms) ve oyun hattı ({}ms) tamamen stabil olmasına rağmen PC zamanlayıcısı {}ms gecikti (CPU: %{}, Boş RAM: {} MB / %{}){}.",
                inp.max_gw_ms.unwrap_or(inp.baseline_gw_ms),
                inp.max_isp_ms.unwrap_or(inp.baseline_isp_ms),
                inp.max_game_ms.unwrap_or(inp.baseline_game_ms),
                inp.max_sched_hitch_ms,
                inp.max_sys_cpu_pct,
                inp.min_avail_ram_mb,
                inp.max_mem_load_pct,
                throttle_note
            ),
            recommended_fix_tr: "Ağda sorun yok; rapordaki en çok CPU/RAM tüketen arka plan uygulamasını kapatın ve ROB RUN'da fare Hz değerini <=1000Hz tutun.".into(),
            should_promote_standby: false,
        };
    }

    // Layer 6: Game Server (Kefir / GCore) Tick Freeze, World-State Micro-Burst, or Engine Error
    if inp.max_rx_gap_ms >= RX_FREEZE_GAP_THRESHOLD_MS
        || inp.max_rx_jitter_ms >= RX_JITTER_HIGH_MS
        || inp.max_burst_q_kb >= BURST_FLOOD_THRESHOLD_KB
        || !inp.robrun_anomalies.is_empty()
    {
        let anomaly_note = if inp.robrun_anomalies.is_empty() {
            String::new()
        } else {
            let kinds: Vec<&str> = inp
                .robrun_anomalies
                .iter()
                .map(|a| a.kind.as_str())
                .collect();
            format!(" | Player.log: {}", kinds.join(", "))
        };
        return ClassificationResult {
            root_cause_code: "GAME_SERVER_TICK_FREEZE_OR_BURST".into(),
            root_cause_tr: "Oyun Sunucusu (Kefir/GCore) Tick Donması veya Veri Patlaması".into(),
            confidence_pct: 97,
            summary_tr: format!(
                "Modem ({}ms), İSS ({}ms) ve sunucu makine pingi ({}ms, %0 kayıp) sabitken oyun UDP akışı {}ms sustu (jitter: {}ms, burst: {} KB){}.",
                inp.max_gw_ms.unwrap_or(inp.baseline_gw_ms),
                inp.max_isp_ms.unwrap_or(inp.baseline_isp_ms),
                inp.max_game_ms.unwrap_or(inp.baseline_game_ms),
                inp.max_rx_gap_ms,
                inp.max_rx_jitter_ms,
                inp.max_burst_q_kb,
                anomaly_note
            ),
            recommended_fix_tr: "16MB Mikro-Burst Emici paketi yumuşattı; TR-VPS çapraz ping doğrulamasıyla birlikte kesin kaynak rapora işlendi.".into(),
            should_promote_standby: false,
        };
    }

    // Layer 6b: Confirmed Unrecovered Wire Packet Loss or Socket TX Send Error
    // Uses true per-window unrecovered FEC sequence gaps when FEC is active (never boringtun's
    // 120s cumulative session ratio when FEC already recovered all packets in-order!).
    let confirmed_wire_loss = if inp.fec_enabled {
        inp.window_unrecovered_gaps > 0
    } else {
        inp.wg_estimated_loss_pct >= 0.05
    };
    if confirmed_wire_loss || inp.tx_send_errors > 0 {
        let fec_note = if inp.fec_enabled {
            format!(
                " | FEC Kurtarılan: {} pkt (Sıralanan: {}, Kayıp: {})",
                inp.fec_recovered_rx, inp.fec_reordered_rx, inp.window_unrecovered_gaps
            )
        } else {
            format!(" | FEC Pasif (WG Kayıp: %{:.2})", inp.wg_estimated_loss_pct)
        };
        let os_err_note = if inp.tx_send_errors > 0 {
            format!(
                " | Soket TX Hatası: {} (Win32={})",
                inp.tx_send_errors, inp.tx_send_last_os_err
            )
        } else {
            String::new()
        };
        return ClassificationResult {
            root_cause_code: "WIRE_PACKET_LOSS_MICRO_DROP".into(),
            root_cause_tr: "Hat / Tünel Mikro Paket Kaybı (Rollback Tetikleyicisi)".into(),
            confidence_pct: 95,
            summary_tr: format!(
                "Ping sabit ({}ms) görünse de pencerede doğrulanmış paket kaybı veya TX hatası saptandı (Maks RX boşluk: {}ms, Maks TX boşluk: {}ms, Maks paket: TX={}B/RX={}B, MTU={}){}{}.",
                inp.max_game_ms.unwrap_or(inp.baseline_game_ms),
                inp.max_rx_gap_ms,
                inp.max_tx_iat_ms,
                inp.max_tx_pkt_bytes,
                inp.max_rx_pkt_bytes,
                inp.active_inner_mtu,
                os_err_note,
                fec_note
            ),
            recommended_fix_tr: "Sıralı FEC mikro-resequencer (+3ms / 4.2ms), 8MB soket tamponu ve LSOv2 uyumlu Upload Kalkanı aktif; eşzamanlı ağır yüklemeleri azaltın.".into(),
            should_promote_standby: false,
        };
    }

    // Layer 6c (Layer 10): Upstream Client InputTimeBuffer Starvation Detector
    // Catches >=62ms active movement/battle TX gaps (idle 33B standing-still heartbeats naturally
    // jitter 57-60ms, so 62ms prevents idle false alerts while catching genuine rollbacks!)
    if inp.max_tx_iat_ms >= 62 {
        let low_cpu = inp.max_sys_cpu_pct < 55;
        let rec_fix = if low_cpu {
            "Ağ/tünel %0 kayıp ve sistem yükü düşükken oyun kendi hareket/girdi gönderiminde 62ms+ boşluk oluşturdu. 3x FEC + Yüksek Öncelik koruması otomatik aktif edildi.".into()
        } else {
            "Oyun CPU/I/O önceliği (ABOVE_NORMAL + High I/O) ve Çift Yönlü CoDel SQM Kalkanı devrede; arka planda yüksek CPU tüketen işlemleri azaltın.".into()
        };
        return ClassificationResult {
            root_cause_code: "UPSTREAM_INPUT_BUFFER_STARVATION".into(),
            root_cause_tr: "İstemci Girdi Tamponu Sınırı (TX ≥ 62ms Rollback)".into(),
            confidence_pct: 94,
            summary_tr: format!(
                "Aktif maç sırasında istemci->sunucu girdi paket aralığı {}ms değerine ulaştı (sunucu InputTimeBufferSize=56ms sınırı; CPU: %{}, Oyun ping: {}ms, Maks RX boşluğu: {}ms).",
                inp.max_tx_iat_ms,
                inp.max_sys_cpu_pct,
                inp.max_game_ms.unwrap_or(inp.baseline_game_ms),
                inp.max_rx_gap_ms
            ),
            recommended_fix_tr: rec_fix,
            should_promote_standby: false,
        };
    }

    // Layer 6d: Pure Game Server Tick Delay (Modem/ISP/FEC clean, RX gap >= 68ms vs 50ms 20Hz tick)
    if inp.max_rx_gap_ms >= 68 {
        return ClassificationResult {
            root_cause_code: "GAME_SERVER_TICK_FREEZE_OR_BURST".into(),
            root_cause_tr: "Oyun Sunucusu Tick Gecikmesi (RX ≥ 68ms)".into(),
            confidence_pct: 92,
            summary_tr: format!(
                "Modem ({}ms), İSS ({}ms) ve FEC (%0 kayıp) temizken oyun sunucusu paketi {}ms gecikmeli yolladı (20Hz/50ms tick sapması, jitter: {}ms).",
                inp.max_gw_ms.unwrap_or(inp.baseline_gw_ms),
                inp.max_isp_ms.unwrap_or(inp.baseline_isp_ms),
                inp.max_rx_gap_ms,
                inp.max_rx_jitter_ms
            ),
            recommended_fix_tr: "Ağınız temiz; takılma doğrudan oyun sunucusunun anlık tick gecikmesinden kaynaklandı. Tekrarlarsa yeni maça geçin.".into(),
            should_promote_standby: false,
        };
    }

    // Layer 7: Nominal Manual Snapshot (with transparent micro-jitter & in-order FEC recovery disclosure)
    let mut nominal_summary = format!(
        "Son 30sn 100ms telemetride paket kaybı veya donma yok (Modem: {}ms, İSS: {}ms, Oyun: {}ms, Maks RX boşluğu: {}ms, Maks TX aralığı: {}ms, Maks TX/RX: {}B/{}B, MTU: {}, CPU: %{}, Boş RAM: {} MB).",
        inp.max_gw_ms.unwrap_or(inp.baseline_gw_ms),
        inp.max_isp_ms.unwrap_or(inp.baseline_isp_ms),
        inp.max_game_ms.unwrap_or(inp.baseline_game_ms),
        inp.max_rx_gap_ms,
        inp.max_tx_iat_ms,
        inp.max_tx_pkt_bytes,
        inp.max_rx_pkt_bytes,
        inp.active_inner_mtu,
        inp.max_sys_cpu_pct,
        inp.min_avail_ram_mb
    );
    if inp.fec_enabled && inp.fec_recovered_rx > 0 {
        nominal_summary.push_str(&format!(
            " [FEC Kalkanı {} kayıp paketi +3ms'de sıralı kurtardı]",
            inp.fec_recovered_rx
        ));
    }
    if inp.max_rx_gap_ms >= 68 {
        nominal_summary.push_str(&format!(
            " [Not: {}ms sunucu tick düzensizliği — Kefir ENet rollback eşiğine yakın]",
            inp.max_rx_gap_ms
        ));
    }
    ClassificationResult {
        root_cause_code: "NOMINAL_FLOW_SNAPSHOT".into(),
        root_cause_tr: "Manuel Anlık Kayıt — Ağ ve Sistem Akıcı".into(),
        confidence_pct: 100,
        summary_tr: nominal_summary,
        recommended_fix_tr: "Herhangi bir ağ veya sistem anomalisi saptanmadı; 6 katmanlı tam çekirdek telemetrisi incelenmek üzere TR-VPS'e yüklendi.".into(),
        should_promote_standby: false,
    }
}

struct SharedRuntimeContext {
    detected_game: Option<String>,
    active_game_pids: Vec<u32>,
    current_region: Option<String>,
    active_target_ip: Ipv4Addr,
    active_backbone_ep: String,
    active_backbone_provider: String,
    standby_backbone_info: String,
    routes: Vec<RouteView>,
    recent_log_lines: Vec<String>,
}

impl Default for SharedRuntimeContext {
    fn default() -> Self {
        Self {
            detected_game: None,
            active_game_pids: Vec::new(),
            current_region: None,
            active_target_ip: Ipv4Addr::UNSPECIFIED,
            active_backbone_ep: String::new(),
            active_backbone_provider: String::new(),
            standby_backbone_info: String::new(),
            routes: Vec::new(),
            recent_log_lines: Vec::new(),
        }
    }
}

struct MultiHopProbeState {
    gateway_ip: Option<Ipv4Addr>,
    isp_hop: Option<(Ipv4Addr, u8)>,
    cached_wifi: Option<String>,

    latest_gw_ms: Option<u16>,
    latest_isp_ms: Option<u16>,
    latest_game_direct_ms: Option<u16>,
    latest_game_tun_ms: Option<u16>,
    last_probed_target_prefix: Option<[u8; 3]>,
    active_target_icmp_blocked: bool,

    gw_history: VecDeque<u16>,
    isp_history: VecDeque<u16>,
    game_direct_history: VecDeque<u16>,
    game_tun_history: VecDeque<u16>,

    consecutive_gw_loss: u8,
    consecutive_isp_loss: u8,
    consecutive_game_loss: u8,
    recent_gw_losses: u8,
    recent_isp_losses: u8,
    recent_game_losses: u8,
}

impl Default for MultiHopProbeState {
    fn default() -> Self {
        Self {
            gateway_ip: None,
            isp_hop: None,
            cached_wifi: None,
            latest_gw_ms: None,
            latest_isp_ms: None,
            latest_game_direct_ms: None,
            latest_game_tun_ms: None,
            last_probed_target_prefix: None,
            active_target_icmp_blocked: false,
            gw_history: VecDeque::with_capacity(16),
            isp_history: VecDeque::with_capacity(16),
            game_direct_history: VecDeque::with_capacity(16),
            game_tun_history: VecDeque::with_capacity(16),
            consecutive_gw_loss: 0,
            consecutive_isp_loss: 0,
            consecutive_game_loss: 0,
            recent_gw_losses: 0,
            recent_isp_losses: 0,
            recent_game_losses: 0,
        }
    }
}

impl MultiHopProbeState {
    fn baseline_gw(&self) -> u16 {
        median_u16(&self.gw_history).unwrap_or(1)
    }

    fn baseline_isp(&self) -> u16 {
        median_u16(&self.isp_history).unwrap_or(15)
    }

    fn baseline_game_direct(&self) -> u16 {
        median_u16(&self.game_direct_history).unwrap_or(56)
    }

    fn baseline_game(&self) -> u16 {
        median_u16(&self.game_tun_history)
            .or_else(|| median_u16(&self.game_direct_history))
            .unwrap_or(52)
    }
}

fn median_u16(q: &VecDeque<u16>) -> Option<u16> {
    if q.is_empty() {
        return None;
    }
    let mut v: Vec<u16> = q.iter().copied().collect();
    v.sort_unstable();
    Some(v[v.len() / 2])
}

#[derive(Default)]
struct LiveForensicExtras {
    etw_active: bool,
    etw_events_total: u64,
    etw_remote_endpoint: Option<String>,
    etw_remote_ip_port: Option<(Ipv4Addr, u16)>,
    etw_recent_endpoints: Vec<(Ipv4Addr, u16)>,
    etw_game_tcp_kb: u64,
    etw_other_kb: u64,
    etw_game_tcp_retrans: u64,
    etw_sys_tcp_retrans: u64,
    etw_game_net_fails: u64,
    wg_handshake_age_s: Option<u64>,
    wg_estimated_loss_pct: f32,
    wg_estimated_rtt_ms: Option<u32>,
    tx_send_errors: u64,
    tx_send_last_os_err: i32,
    wintun_send_drops: u64,
    fec_enabled: bool,
    storm_mode: bool,
    fec_recovered_rx: u64,
    fec_reordered_rx: u64,
    fec_unrecovered_gaps: u64,
    fec_dups_suppressed_rx: u64,
    max_tx_pkt_bytes: u16,
    max_rx_pkt_bytes: u16,
    max_tx_iat_ms: u32,
    active_inner_mtu: u16,
    recent_max_rx_gap_ms: u32,
    recent_max_rx_jitter_ms: u16,
    recent_max_tx_iat_ms: u32,
    recent_max_nic_rx_kbps: u32,
    recent_max_nic_tx_kbps: u32,
    recent_max_sched_hitch_ms: u16,
    sustained_battle_flow: bool,
    bg_shaper_active: bool,
    bg_shaper_cap_kbps: u32,
    bg_shaper_shaped_pkts: u64,
    bg_shaper_drops: u64,
    bg_shaper_bypassed_game_pkts: u64,
    bg_shaper_lso_splits: u64,
    auto_heal_count: u32,
    last_auto_heal: Option<String>,
    top_processes: Vec<ProcessForensicRow>,
    bandwidth_hogs: Vec<BandwidthHogRow>,
}

pub struct BlackboxRecorder {
    data_dir: PathBuf,
    physical_if_index: u32,
    started_at: Instant,
    stop_flag: Arc<AtomicBool>,
    ring: Arc<Mutex<VecDeque<(u64, MicroBucket)>>>,
    ctx: Arc<RwLock<SharedRuntimeContext>>,
    probes: Arc<Mutex<MultiHopProbeState>>,
    extras: Arc<Mutex<LiveForensicExtras>>,
    etw: Arc<Mutex<Option<EtwNetMonitor>>>,
    pending_anomalies: Arc<Mutex<Vec<GameLogAnomaly>>>,
    status_view: Arc<Mutex<BlackboxStatusView>>,
    standby_promote_requested: Arc<AtomicBool>,
    match_transition_suppress_until_ms: Arc<AtomicU64>,
    incidents_count: Arc<AtomicU32>,
    rate_limit_state: Arc<Mutex<RateLimitState>>,
    sampler_thread: Option<JoinHandle<()>>,
    prober_thread: Option<JoinHandle<()>>,
    hotkey_thread: Option<JoinHandle<()>>,
}

#[derive(Default)]
struct RateLimitState {
    last_by_class: HashMap<String, u64>,
    auto_sent_epochs: VecDeque<u64>,
    last_manual_epoch: u64,
}

impl RateLimitState {
    fn allow_auto(&mut self, class: &str, now_secs: u64) -> bool {
        while let Some(&front) = self.auto_sent_epochs.front() {
            if now_secs.saturating_sub(front) >= 3600 {
                self.auto_sent_epochs.pop_front();
            } else {
                break;
            }
        }
        if self.auto_sent_epochs.len() >= MAX_AUTO_UPLOADS_PER_HOUR {
            return false;
        }
        if let Some(&prev) = self.last_by_class.get(class) {
            if now_secs.saturating_sub(prev) < AUTO_COOLDOWN_PER_CLASS_SECS {
                return false;
            }
        }
        self.last_by_class.insert(class.to_string(), now_secs);
        self.auto_sent_epochs.push_back(now_secs);
        true
    }

    fn allow_manual(&mut self, now_secs: u64) -> bool {
        if now_secs.saturating_sub(self.last_manual_epoch) < MANUAL_DEBOUNCE_SECS {
            return false;
        }
        self.last_manual_epoch = now_secs;
        true
    }
}

impl BlackboxRecorder {
    pub fn start(
        data_dir: PathBuf,
        physical_ip: Ipv4Addr,
        physical_if_index: u32,
        dataplane: Arc<RwLock<Option<TunnelDataPlane>>>,
        initial_target: Ipv4Addr,
    ) -> Self {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let ring = Arc::new(Mutex::new(VecDeque::with_capacity(RING_CAPACITY + 8)));
        let ctx = Arc::new(RwLock::new(SharedRuntimeContext {
            active_target_ip: initial_target,
            ..Default::default()
        }));

        let gateway_ip = sys_telemetry::discover_default_gateway(physical_if_index);
        let probes = Arc::new(Mutex::new(MultiHopProbeState {
            gateway_ip,
            ..Default::default()
        }));
        let extras = Arc::new(Mutex::new(LiveForensicExtras::default()));

        // Start zero-driver anti-cheat-safe Windows Kernel Network ETW monitor
        let etw_mon = EtwNetMonitor::start();
        etw_mon.set_targets(&[], initial_target);
        let etw = Arc::new(Mutex::new(Some(etw_mon)));

        // Background 1-shot discovery of First Public ISP Hop (TTL 2..5) + Wi-Fi details
        {
            let pr_disc = Arc::clone(&probes);
            let phys_idx = physical_if_index;
            let _ = thread::Builder::new()
                .name("smartlag-bb-hopdisc".into())
                .spawn(move || {
                    let isp_hop = sys_telemetry::discover_first_public_isp_hop(physical_ip);
                    let wifi = sys_telemetry::query_nic_counters(phys_idx)
                        .filter(|n| n.is_wifi)
                        .and_then(|_| sys_telemetry::query_wifi_interface_details());
                    let mut g = pr_disc.lock().unwrap_or_else(|e| e.into_inner());
                    g.isp_hop = isp_hop;
                    g.cached_wifi = wifi;
                });
        }

        let pending_anomalies = Arc::new(Mutex::new(Vec::new()));
        let status_view = Arc::new(Mutex::new(BlackboxStatusView {
            active: true,
            last_summary_tr: Some("6 Katmanlı Çekirdek Kara Kutu v3.1 aktif • Sıfır takılma izleniyor".into()),
            hotkey_hint: "Ctrl+F9".into(),
            ..Default::default()
        }));
        let standby_promote_requested = Arc::new(AtomicBool::new(false));
        let match_transition_suppress_until_ms = Arc::new(AtomicU64::new(0));
        let last_tx_activity_epoch_ms = Arc::new(AtomicU64::new(0));
        let incidents_count = Arc::new(AtomicU32::new(0));
        let rate_limit_state = Arc::new(Mutex::new(RateLimitState::default()));
        let hotkey_fired = Arc::new(AtomicBool::new(false));

        // 0) 100% Anti-Cheat-Invisible OS-Managed Hotkey Thread (`RegisterHotKey` Ctrl+F9)
        let hk_stop = Arc::clone(&stop_flag);
        let hk_fired = Arc::clone(&hotkey_fired);
        let hotkey_thread = thread::Builder::new()
            .name("smartlag-hotkey".into())
            .spawn(move || {
                run_os_hotkey_loop(&hk_stop, &hk_fired);
            })
            .ok();

        // 1) Zero-Thread-Spawn Sequential Differential Prober Thread:
        //    Modem Gateway -> First Public ISP Hop / Istanbul Ref -> Direct Game Server (2s) ->
        //    In-Tunnel Game Server (throttled to every 5s during active gameplay so `slot.tunn`
        //    lock contention & OS thread creation churn stay near zero).
        let pr_stop = Arc::clone(&stop_flag);
        let pr_dp = Arc::clone(&dataplane);
        let pr_ctx = Arc::clone(&ctx);
        let pr_state = Arc::clone(&probes);
        let pr_last_tx = Arc::clone(&last_tx_activity_epoch_ms);
        let started_t0 = Instant::now();

        let prober_thread = thread::Builder::new()
            .name("smartlag-bb-probe".into())
            .spawn(move || {
                let mut loop_idx: u64 = 0;
                while !pr_stop.load(Ordering::Acquire) {
                    for _ in 0..5 {
                        if pr_stop.load(Ordering::Acquire) {
                            return;
                        }
                        thread::sleep(Duration::from_millis(200));
                    }
                    loop_idx = loop_idx.wrapping_add(1);

                    let (game_running, target_ip) = {
                        let g = pr_ctx.read().unwrap_or_else(|e| e.into_inner());
                        (g.detected_game.is_some(), g.active_target_ip)
                    };
                    let now_el = started_t0.elapsed().as_millis() as u64;
                    let tx_recent =
                        now_el.saturating_sub(pr_last_tx.load(Ordering::Relaxed)) <= 15_000;
                    let active_gameplay = game_running || tx_recent;

                    // Fast 1.0s GW/ISP cadence during active gameplay/traffic; 4.0s cadence when idle
                    if !active_gameplay && loop_idx != 1 && !loop_idx.is_multiple_of(4) {
                        continue;
                    }

                    let (gw_target, isp_target) = {
                        let p = pr_state.lock().unwrap_or_else(|e| e.into_inner());
                        (
                            p.gateway_ip,
                            p.isp_hop.map(|(ip, _)| ip).unwrap_or(ISTANBUL_REF_TARGET),
                        )
                    };
                    // Probe direct physical game server every 2nd tick (plus first tick)
                    let probe_direct_game =
                        (loop_idx == 1 || loop_idx.is_multiple_of(2)) && !target_ip.is_unspecified();
                    // Throttle in-tunnel ICMP probes to every 5s during active gameplay (always run
                    // on tick 1 so initial baseline populates immediately), avoiding 1 Hz lock
                    // contention on `slot.tunn` from a Normal-priority thread.
                    let probe_tunnel_now = loop_idx == 1 || loop_idx.is_multiple_of(5);
                    // Probe the ACTUAL active game server IP honestly!
                    // For Roblox EU `/24`s where `.33` blocks ICMP, fall back to the verified `.3` edge
                    // in the SAME `/24` datacenter — NEVER substitute ROB RUN's Luxembourg `178.107.12.77`
                    // as the displayed ping of a Roblox / CS2 / Valorant server!
                    let target_is_robrun_eu = {
                        let [a, b, c, _] = target_ip.octets();
                        a == 178 && b == 107 && matches!(c, 10 | 11 | 12 | 15)
                    };
                    let active_is_other_game = {
                        let g = pr_ctx.read().unwrap_or_else(|e| e.into_inner());
                        g.detected_game
                            .as_deref()
                            .map(|name| !name.eq_ignore_ascii_case("ROB RUN"))
                            .unwrap_or(false)
                    };
                    let game_probe_target = if !target_ip.is_unspecified() {
                        let geo = crate::smart_lag::fleet::lookup_or_queue_server_geo(target_ip);
                        crate::smart_lag::fleet::regional_probe_anchor_for_ip(
                            target_ip,
                            geo.as_ref(),
                        )
                        .unwrap_or(crate::smart_lag::fleet::ProbeTarget::Icmp(target_ip))
                    } else {
                        crate::smart_lag::fleet::ProbeTarget::Icmp(Ipv4Addr::new(178, 107, 12, 77))
                    };
                    let game_probe_ip = game_probe_target.ip();
                    // Backbone liveness check uses ROB RUN EU-0 Luxembourg only when checking tunnel health
                    // independently of ICMP-blocked game servers (prevents false TR-VPS failover).
                    let backbone_health_ip = if target_is_robrun_eu {
                        target_ip
                    } else {
                        Ipv4Addr::new(178, 107, 12, 77)
                    };

                    // Run probes sequentially on this single persistent thread — ZERO OS thread
                    // creation/destruction churn per second!
                    let gw_res = gw_target.and_then(|gw| {
                        probe::ping_physical(physical_ip, gw, 1, 600)
                            .filter(|st| st.samples > 0)
                            .map(|st| st.median_ms.min(9999) as u16)
                    });
                    if pr_stop.load(Ordering::Acquire) {
                        return;
                    }
                    let isp_res = probe::ping_physical(physical_ip, isp_target, 1, 800)
                        .filter(|st| st.samples > 0)
                        .map(|st| st.median_ms.min(9999) as u16);
                    if pr_stop.load(Ordering::Acquire) {
                        return;
                    }
                    let dir_game_res = if probe_direct_game {
                        match game_probe_target {
                            crate::smart_lag::fleet::ProbeTarget::Icmp(ip) => {
                                probe::ping_physical(physical_ip, ip, 1, 900)
                            }
                            crate::smart_lag::fleet::ProbeTarget::Tcp(ip, port) => {
                                probe::tcp_ping_physical(physical_ip, ip, port, 1, 800)
                            }
                        }
                        .filter(|st| st.samples > 0)
                        .map(|st| st.median_ms.min(9999) as u16)
                    } else {
                        None
                    };
                    if pr_stop.load(Ordering::Acquire) {
                        return;
                    }
                    // Layer 3: Skip in-tunnel probes during active bidirectional combat (< 1.5s TX+RX flow)
                    // once an initial tunnel RTT baseline exists!
                    let existing_tun_baseline = {
                        let p = pr_state.lock().unwrap_or_else(|e| e.into_inner());
                        p.latest_game_tun_ms
                    };
                    let (tun_game_res, tun_backbone_res) = if probe_tunnel_now {
                        let dp_g = pr_dp.read().unwrap_or_else(|e| e.into_inner());
                        let combat_flowing = dp_g
                            .as_ref()
                            .is_some_and(|dp| dp.has_recent_bidirectional_flow(1_500));
                        if combat_flowing && existing_tun_baseline.is_some() {
                            (existing_tun_baseline, existing_tun_baseline)
                        } else {
                            let g_res = dp_g
                                .as_ref()
                                .and_then(|dp| match game_probe_target {
                                    crate::smart_lag::fleet::ProbeTarget::Icmp(ip) => {
                                        dp.probe_in_tunnel(ip, 32, 1, 900)
                                    }
                                    crate::smart_lag::fleet::ProbeTarget::Tcp(ip, port) => {
                                        dp.probe_tcp_syn_in_tunnel(ip, port, 1, 800)
                                    }
                                })
                                .filter(|st| st.samples > 0)
                                .map(|st| st.median_ms.min(9999) as u16);
                            let b_res = if game_probe_ip == backbone_health_ip {
                                g_res
                            } else {
                                dp_g.as_ref()
                                    .and_then(|dp| {
                                        dp.probe_in_tunnel(backbone_health_ip, 32, 1, 900)
                                    })
                                    .filter(|st| st.samples > 0)
                                    .map(|st| st.median_ms.min(9999) as u16)
                            };
                            (g_res, b_res)
                        }
                    } else {
                        (None, None)
                    };

                    let mut st = pr_state.lock().unwrap_or_else(|e| e.into_inner());
                    let cur_pref = [
                        game_probe_ip.octets()[0],
                        game_probe_ip.octets()[1],
                        game_probe_ip.octets()[2],
                    ];
                    if st.last_probed_target_prefix != Some(cur_pref) {
                        st.last_probed_target_prefix = Some(cur_pref);
                        st.latest_game_direct_ms = None;
                        st.latest_game_tun_ms = None;
                        st.game_direct_history.clear();
                        st.game_tun_history.clear();
                        st.active_target_icmp_blocked = false;
                    }

                    if gw_target.is_some() {
                        match gw_res {
                            Some(ms) => {
                                st.latest_gw_ms = Some(ms);
                                st.consecutive_gw_loss = 0;
                                st.recent_gw_losses = st.recent_gw_losses.saturating_sub(1);
                                if ms < 25 {
                                    if st.gw_history.len() >= 15 {
                                        st.gw_history.pop_front();
                                    }
                                    st.gw_history.push_back(ms);
                                }
                            }
                            None => {
                                st.consecutive_gw_loss = st.consecutive_gw_loss.saturating_add(1);
                                st.recent_gw_losses = (st.recent_gw_losses + 1).min(10);
                            }
                        }
                    }

                    match isp_res {
                        Some(ms) => {
                            st.latest_isp_ms = Some(ms);
                            st.consecutive_isp_loss = 0;
                            st.recent_isp_losses = st.recent_isp_losses.saturating_sub(1);
                            if ms < 60 {
                                if st.isp_history.len() >= 15 {
                                    st.isp_history.pop_front();
                                }
                                st.isp_history.push_back(ms);
                            }
                        }
                        None => {
                            st.consecutive_isp_loss = st.consecutive_isp_loss.saturating_add(1);
                            st.recent_isp_losses = (st.recent_isp_losses + 1).min(10);
                        }
                    }

                    if probe_direct_game {
                        if let Some(ms) = dir_game_res {
                            st.latest_game_direct_ms = Some(ms);
                            st.active_target_icmp_blocked = false;
                            if ms < 130 {
                                if st.game_direct_history.len() >= 15 {
                                    st.game_direct_history.pop_front();
                                }
                                st.game_direct_history.push_back(ms);
                            }
                        } else if active_is_other_game && !target_is_robrun_eu {
                            // Server blocks ICMP (e.g. Roblox US/Asia 128.116.63.33): NEVER display stale ROB RUN ping!
                            st.latest_game_direct_ms = None;
                            st.latest_game_tun_ms = None;
                            st.active_target_icmp_blocked = true;
                        }
                    }

                    if probe_tunnel_now {
                        if let Some(ms) = tun_game_res {
                            st.latest_game_tun_ms = Some(ms);
                            st.active_target_icmp_blocked = false;
                            if ms < 110 {
                                if st.game_tun_history.len() >= 15 {
                                    st.game_tun_history.pop_front();
                                }
                                st.game_tun_history.push_back(ms);
                            }
                        } else if active_is_other_game && !target_is_robrun_eu {
                            st.latest_game_tun_ms = None;
                            st.active_target_icmp_blocked = true;
                        }

                        // Tunnel liveness loss counters strictly track `tun_backbone_res` so ICMP-blocked
                        // Roblox servers never falsely demote TR-VPS Özel.
                        match tun_backbone_res {
                            Some(_) => {
                                st.consecutive_game_loss = 0;
                                st.recent_game_losses = st.recent_game_losses.saturating_sub(1);
                            }
                            None => {
                                let has_active_ep = {
                                    let dp_g = pr_dp.read().unwrap_or_else(|e| e.into_inner());
                                    dp_g.as_ref()
                                        .and_then(|dp| dp.active_endpoint())
                                        .is_some()
                                };
                                if has_active_ep {
                                    st.consecutive_game_loss =
                                        st.consecutive_game_loss.saturating_add(1);
                                    st.recent_game_losses = (st.recent_game_losses + 1).min(10);
                                }
                            }
                        }
                    }
                }
            })
            .ok();

        // 2) 100ms (10Hz) Full-Stack Flight-Recorder Sampler & Auto-Stutter Detector Thread
        let sm_stop = Arc::clone(&stop_flag);
        let sm_dp = Arc::clone(&dataplane);
        let sm_etw = Arc::clone(&etw);
        let sm_ring = Arc::clone(&ring);
        let sm_ctx = Arc::clone(&ctx);
        let sm_probes = Arc::clone(&probes);
        let sm_extras = Arc::clone(&extras);
        let sm_anom = Arc::clone(&pending_anomalies);
        let sm_status = Arc::clone(&status_view);
        let sm_promote = Arc::clone(&standby_promote_requested);
        let sm_suppress_until = Arc::clone(&match_transition_suppress_until_ms);
        let sm_last_tx = Arc::clone(&last_tx_activity_epoch_ms);
        let sm_count = Arc::clone(&incidents_count);
        let sm_rl = Arc::clone(&rate_limit_state);
        let sm_hk = Arc::clone(&hotkey_fired);
        let sm_dir = data_dir.clone();
        let sm_if_idx = physical_if_index;

        let sampler_thread = thread::Builder::new()
            .name("smartlag-blackbox".into())
            .spawn(move || {
                let mut sys_sampler = SysTelemetrySampler::new(sm_if_idx);
                let mut prev_tun_tx_pkts: u64 = 0;
                let mut prev_tun_rx_pkts: u64 = 0;
                let mut prev_tun_tx_bytes: u64 = 0;
                let mut prev_tun_rx_bytes: u64 = 0;
                let mut prev_etw_tx_pkts: u64 = 0;
                let mut prev_etw_rx_pkts: u64 = 0;
                let mut prev_etw_tx_bytes: u64 = 0;
                let mut prev_etw_rx_bytes: u64 = 0;
                let mut prev_tx_send_errors: u64 = 0;
                let mut prev_fec_unrec: u64 = 0;
                let mut prev_failovers: u64 = 0;
                let mut prev_move_tx_pkts: u64 = 0;
                let mut recent_1s_tx: VecDeque<u32> = VecDeque::with_capacity(12);
                let mut recent_1s_tun_tx: VecDeque<u32> = VecDeque::with_capacity(12);
                let mut recent_1s_move_tx: VecDeque<u32> = VecDeque::with_capacity(12);
                let mut recent_2s_tun_rx: VecDeque<u32> = VecDeque::with_capacity(24);
                let mut recent_2s_rx: VecDeque<u32> = VecDeque::with_capacity(24);
                let mut recent_2s_micro_gaps: VecDeque<bool> = VecDeque::with_capacity(24);
                let mut recent_2s_tx_starve: VecDeque<bool> = VecDeque::with_capacity(24);
                let mut recent_1s_max_rx_gap: u32 = 0;
                let mut recent_1s_max_rx_jitter: u16 = 0;
                let mut recent_1s_max_tx_iat: u32 = 0;
                let mut recent_1s_max_nic_rx: u32 = 0;
                let mut recent_1s_max_nic_tx: u32 = 0;
                let mut recent_1s_max_sched_hitch: u16 = 0;
                let mut tun_tx_burst_start_ms: u64 = 0;
                let mut last_tick = Instant::now();
                let mut tick_idx: u64 = 0;

                while !sm_stop.load(Ordering::Acquire) {
                    thread::sleep(Duration::from_millis(SAMPLE_INTERVAL_MS));
                    if sm_stop.load(Ordering::Acquire) {
                        break;
                    }
                    tick_idx = tick_idx.wrapping_add(1);

                    let now_inst = Instant::now();
                    let actual_ms = now_inst.duration_since(last_tick).as_millis() as u64;
                    last_tick = now_inst;
                    let sched_hitch_ms =
                        actual_ms.saturating_sub(SAMPLE_INTERVAL_MS).min(60_000) as u16;

                    let (avail_ram_mb, mem_load_pct) = query_system_memory();
                    let (game_running_ctx, game_pids) = {
                        let g = sm_ctx.read().unwrap_or_else(|e| e.into_inner());
                        (g.detected_game.is_some(), g.active_game_pids.clone())
                    };
                    let sys_delta = sys_sampler.sample_tick(actual_ms, &game_pids);

                    let micro = {
                        let dp_g = sm_dp.read().unwrap_or_else(|e| e.into_inner());
                        dp_g.as_ref()
                            .map(|dp| dp.take_micro_telemetry())
                            .unwrap_or_default()
                    };
                    let etw_snap = {
                        let eg = sm_etw.lock().unwrap_or_else(|e| e.into_inner());
                        eg.as_ref().map(|e| e.take_snapshot()).unwrap_or_default()
                    };

                    // Compute Wintun deltas
                    let d_tun_tx_p = micro.tx_packets.saturating_sub(prev_tun_tx_pkts) as u32;
                    let d_tun_rx_p = micro.rx_packets.saturating_sub(prev_tun_rx_pkts) as u32;
                    let d_tun_tx_b = micro.tx_bytes.saturating_sub(prev_tun_tx_bytes);
                    let d_tun_rx_b = micro.rx_bytes.saturating_sub(prev_tun_rx_bytes);
                    let d_tx_err = micro
                        .tx_send_errors
                        .saturating_sub(prev_tx_send_errors)
                        .min(u16::MAX as u64) as u16;
                    let d_fec_unrec = micro
                        .fec_unrecovered_gaps
                        .saturating_sub(prev_fec_unrec)
                        .min(u16::MAX as u64) as u16;
                    let d_move_tx_p = micro.move_tx_packets.saturating_sub(prev_move_tx_pkts) as u32;
                    prev_tun_tx_pkts = micro.tx_packets;
                    prev_tun_rx_pkts = micro.rx_packets;
                    prev_tun_tx_bytes = micro.tx_bytes;
                    prev_tun_rx_bytes = micro.rx_bytes;
                    prev_tx_send_errors = micro.tx_send_errors;
                    prev_fec_unrec = micro.fec_unrecovered_gaps;
                    prev_move_tx_pkts = micro.move_tx_packets;

                    // Compute Kernel ETW deltas (covers BOTH Tunnel AND Direct connections!)
                    let d_etw_tx_p = etw_snap.game_udp_tx_pkts.saturating_sub(prev_etw_tx_pkts) as u32;
                    let d_etw_rx_p = etw_snap.game_udp_rx_pkts.saturating_sub(prev_etw_rx_pkts) as u32;
                    let d_etw_tx_b = etw_snap.game_udp_tx_bytes.saturating_sub(prev_etw_tx_bytes);
                    let d_etw_rx_b = etw_snap.game_udp_rx_bytes.saturating_sub(prev_etw_rx_bytes);
                    prev_etw_tx_pkts = etw_snap.game_udp_tx_pkts;
                    prev_etw_rx_pkts = etw_snap.game_udp_rx_pkts;
                    prev_etw_tx_bytes = etw_snap.game_udp_tx_bytes;
                    prev_etw_rx_bytes = etw_snap.game_udp_rx_bytes;

                    // Unified game packet counts (max prevents double-counting when both Wintun & ETW see the same flow)
                    let d_tx_pkts = d_tun_tx_p.max(d_etw_tx_p);
                    let d_rx_pkts = d_tun_rx_p.max(d_etw_rx_p);
                    let d_tx_kb = (d_tun_tx_b.max(d_etw_tx_b) / 1024).min(65_535) as u16;
                    let d_rx_kb = (d_tun_rx_b.max(d_etw_rx_b) / 1024).min(65_535) as u16;

                    if recent_1s_tx.len() >= 10 {
                        recent_1s_tx.pop_front();
                    }
                    recent_1s_tx.push_back(d_tx_pkts);
                    let tx_pkts_last_1s: u32 = recent_1s_tx.iter().sum();
                    let active_tx_ticks_1s: usize = recent_1s_tx.iter().filter(|&&c| c > 0).count();

                    // Track strictly Wintun TX packets separately from ETW direct packets so
                    // direct-routed games NEVER produce fake 12-238s Wintun `rx_gap_ms`!
                    if recent_1s_tun_tx.len() >= 10 {
                        recent_1s_tun_tx.pop_front();
                    }
                    recent_1s_tun_tx.push_back(d_tun_tx_p);
                    let tun_tx_pkts_last_1s: u32 = recent_1s_tun_tx.iter().sum();
                    let active_tun_tx_ticks_1s: usize =
                        recent_1s_tun_tx.iter().filter(|&&c| c > 0).count();
                    if tun_tx_pkts_last_1s == 0 {
                        tun_tx_burst_start_ms = 0;
                    } else if tun_tx_burst_start_ms == 0 {
                        tun_tx_burst_start_ms = micro.last_tx_ms.max(micro.elapsed_ms);
                    }

                    if recent_1s_move_tx.len() >= 10 {
                        recent_1s_move_tx.pop_front();
                    }
                    recent_1s_move_tx.push_back(d_move_tx_p);
                    let move_tx_pkts_last_1s: u32 = recent_1s_move_tx.iter().sum();

                    if recent_2s_tun_rx.len() >= 20 {
                        recent_2s_tun_rx.pop_front();
                    }
                    recent_2s_tun_rx.push_back(d_tun_rx_p);
                    let tun_rx_pkts_last_2s: u32 = recent_2s_tun_rx.iter().sum();

                    if recent_2s_rx.len() >= 20 {
                        recent_2s_rx.pop_front();
                    }
                    recent_2s_rx.push_back(d_rx_pkts);
                    let rx_pkts_last_2s: u32 = recent_2s_rx.iter().sum();

                    if d_tx_pkts > 0 {
                        sm_last_tx.store(started_t0.elapsed().as_millis() as u64, Ordering::Relaxed);
                    }

                    // Layer 10: On Wintun-routed games (`tun_tx_pkts_last_1s > 0 || micro.tx_packets > 0`),
                    // evaluate `sustained_battle_flow` strictly from real-time 100ms Wintun counters so
                    // 1Hz batched ETW flushes NEVER false-arm battle detection during loading screens!
                    let sustained_battle_flow = if tun_tx_pkts_last_1s > 0 || tun_rx_pkts_last_2s > 0
                    {
                        tun_tx_pkts_last_1s >= 12
                            && active_tun_tx_ticks_1s >= 5
                            && tun_rx_pkts_last_2s >= 16
                    } else {
                        tx_pkts_last_1s >= 12 && active_tx_ticks_1s >= 5 && rx_pkts_last_2s >= 16
                    };
                    crate::native_engine::process_tracker::set_combat_quiesce(
                        sustained_battle_flow,
                    );

                    // Strictly pass Wintun-only `tun_tx_pkts_last_1s` (NEVER ETW direct packet counts)
                    // and floor `last_rx_ms` at `tun_tx_burst_start_ms` so idle gaps between matches
                    // or direct-routed games NEVER produce fake multi-minute `rx_gap_ms` spikes.
                    let effective_tun_last_rx = if micro.last_rx_ms > 0 {
                        micro.last_rx_ms.max(tun_tx_burst_start_ms)
                    } else {
                        0
                    };
                    let tun_unanswered = compute_unanswered_rx_gap_ms(
                        tun_tx_pkts_last_1s,
                        micro.elapsed_ms,
                        micro.last_tx_ms,
                        effective_tun_last_rx,
                    );
                    // Compute loading-screen transition grace window FIRST so loading-screen RX
                    // gaps (e.g. 471ms) NEVER leak into `recent_1s_max_rx_gap` or lock 3x FEC!
                    let mono_ms = started_t0.elapsed().as_millis() as u64;
                    let in_match_transition_grace = is_in_match_transition_grace(
                        mono_ms,
                        sm_suppress_until.load(Ordering::Acquire),
                    );
                    let in_active_battle = !in_match_transition_grace && sustained_battle_flow;

                    let peak_iat = if in_active_battle {
                        micro.peak_rx_iat_ms.max(etw_snap.peak_udp_rx_iat_ms)
                    } else {
                        0
                    };
                    let rx_gap_ms = if in_active_battle {
                        tun_unanswered.max(peak_iat)
                    } else {
                        0
                    };
                    let rx_jitter_ms = if in_active_battle {
                        micro.rx_jitter_ms.max(etw_snap.udp_rx_jitter_ms)
                    } else {
                        0
                    };
                    recent_1s_max_rx_gap = recent_1s_max_rx_gap.max(rx_gap_ms);
                    recent_1s_max_rx_jitter = recent_1s_max_rx_jitter.max(rx_jitter_ms);
                    recent_1s_max_nic_rx = recent_1s_max_nic_rx.max(sys_delta.nic_rx_kbps);
                    recent_1s_max_nic_tx = recent_1s_max_nic_tx.max(sys_delta.nic_tx_kbps);
                    recent_1s_max_sched_hitch = recent_1s_max_sched_hitch.max(sched_hitch_ms);

                    if recent_2s_micro_gaps.len() >= 20 {
                        recent_2s_micro_gaps.pop_front();
                    }
                    recent_2s_micro_gaps.push_back(should_record_micro_stutter_hit(
                        in_match_transition_grace,
                        sustained_battle_flow,
                        rx_gap_ms,
                        rx_jitter_ms,
                    ));
                    let micro_stutter_hits_2s = recent_2s_micro_gaps.iter().filter(|&&f| f).count();

                    // Separate active movement (>=10 large >=90B movement pkts/s -> 62ms threshold,
                    // using isolated `peak_move_tx_iat_ms`) from standing still (33B idle heartbeats
                    // naturally jitter to 57-60ms -> require >=72ms to prevent idle false alerts!).
                    let actively_moving = move_tx_pkts_last_1s >= 10;
                    let battle_tx_iat_ms = if in_active_battle {
                        if actively_moving {
                            micro.peak_move_tx_iat_ms.max(micro.peak_tx_iat_ms)
                        } else {
                            micro.peak_tx_iat_ms
                        }
                    } else {
                        0
                    };
                    let tx_starve_threshold = if actively_moving { 62 } else { 72 };
                    let actionable_tx_iat = if battle_tx_iat_ms >= tx_starve_threshold {
                        battle_tx_iat_ms
                    } else {
                        0
                    };
                    recent_1s_max_tx_iat = recent_1s_max_tx_iat.max(actionable_tx_iat);
                    if recent_2s_tx_starve.len() >= 20 {
                        recent_2s_tx_starve.pop_front();
                    }
                    recent_2s_tx_starve.push_back(if actively_moving {
                        battle_tx_iat_ms >= 58
                    } else {
                        battle_tx_iat_ms >= 70
                    });
                    let tx_starve_hits_2s = recent_2s_tx_starve.iter().filter(|&&f| f).count();

                    let burst_q_kb = (micro.peak_burst_queue_bytes.div_ceil(1024)) as u32;

                    let (
                        gw_ms,
                        isp_ms,
                        game_direct_ms,
                        game_tun_ms,
                        consec_gw_loss,
                        consec_isp_loss,
                        consec_game_loss,
                        base_gw,
                        base_isp,
                        base_game,
                    ) = {
                        let p = sm_probes.lock().unwrap_or_else(|e| e.into_inner());
                        (
                            p.latest_gw_ms,
                            p.latest_isp_ms,
                            p.latest_game_direct_ms,
                            p.latest_game_tun_ms,
                            p.consecutive_gw_loss,
                            p.consecutive_isp_loss,
                            p.consecutive_game_loss,
                            p.baseline_gw(),
                            p.baseline_isp(),
                            p.baseline_game(),
                        )
                    };

                    let bucket = MicroBucket {
                        age_ms: 0,
                        tx_pkts: d_tx_pkts,
                        rx_pkts: d_rx_pkts,
                        tx_kb: d_tx_kb,
                        rx_kb: d_rx_kb,
                        rx_gap_ms,
                        rx_jitter_ms,
                        burst_q_kb,
                        gw_ms,
                        isp_hop_ms: isp_ms,
                        game_direct_ms,
                        game_tun_ms,
                        nic_rx_kbps: sys_delta.nic_rx_kbps,
                        nic_tx_kbps: sys_delta.nic_tx_kbps,
                        nic_drop_delta: sys_delta.nic_drop_delta,
                        udp_err_delta: sys_delta.udp_err_delta,
                        tcp_retrans_delta: sys_delta.tcp_retrans_delta,
                        sys_cpu_pct: sys_delta.sys_cpu_pct,
                        game_cpu_pct: sys_delta.game_cpu_pct,
                        sched_hitch_ms,
                        avail_ram_mb,
                        mem_load_pct,
                        tx_iat_ms: battle_tx_iat_ms,
                        tx_err_delta: d_tx_err,
                        fec_unrec_delta: d_fec_unrec,
                    };

                    {
                        let mut rg = sm_ring.lock().unwrap_or_else(|e| e.into_inner());
                        if rg.len() >= RING_CAPACITY {
                            rg.pop_front();
                        }
                        rg.push_back((mono_ms, bucket));
                    }

                    // Refresh live forensic extras once per second (top_processes every 2s to halve CPU!)
                    if tick_idx.is_multiple_of(10) {
                        let refresh_procs = tick_idx.is_multiple_of(20);
                        let top_procs = if refresh_procs {
                            Some(sys_sampler.top_processes())
                        } else {
                            None
                        };
                        let (bw_hogs, recent_eps) = {
                            let eg = sm_etw.lock().unwrap_or_else(|e| e.into_inner());
                            let raw_pids = eg
                                .as_ref()
                                .map(|e| e.top_bandwidth_pids(5))
                                .unwrap_or_default();
                            let eps = eg
                                .as_ref()
                                .map(|e| e.recent_remote_udp_endpoints())
                                .unwrap_or_default();
                            (sys_sampler.resolve_bandwidth_hogs(&raw_pids), eps)
                        };
                        let mut ex = sm_extras.lock().unwrap_or_else(|e| e.into_inner());
                        ex.etw_active = etw_snap.active;
                        ex.etw_events_total = etw_snap.events_processed;
                        ex.etw_remote_endpoint = etw_snap
                            .active_remote_ip
                            .map(|ip| format!("{ip}:{}", etw_snap.active_remote_port));
                        ex.etw_remote_ip_port = etw_snap
                            .active_remote_ip
                            .filter(|_| etw_snap.active_remote_port > 0)
                            .map(|ip| (ip, etw_snap.active_remote_port));
                        ex.etw_recent_endpoints = recent_eps;
                        ex.etw_game_tcp_kb =
                            (etw_snap.game_tcp_tx_bytes + etw_snap.game_tcp_rx_bytes) / 1024;
                        ex.etw_other_kb =
                            (etw_snap.other_tx_bytes + etw_snap.other_rx_bytes) / 1024;
                        ex.etw_game_tcp_retrans = etw_snap.game_tcp_retrans;
                        ex.etw_sys_tcp_retrans = etw_snap.sys_tcp_retrans;
                        ex.etw_game_net_fails = etw_snap.game_net_fails;
                        ex.wg_handshake_age_s = micro.wg_handshake_age_s;
                        ex.wg_estimated_loss_pct = micro.wg_estimated_loss_pct;
                        ex.wg_estimated_rtt_ms = micro.wg_estimated_rtt_ms;
                        ex.tx_send_errors = micro.tx_send_errors;
                        ex.tx_send_last_os_err = micro.tx_send_last_os_err;
                        ex.wintun_send_drops = micro.wintun_send_drops;
                        ex.fec_enabled = micro.fec_enabled;
                        ex.storm_mode = micro.storm_mode;
                        ex.fec_recovered_rx = micro.fec_recovered_rx;
                        ex.fec_reordered_rx = micro.fec_reordered_rx;
                        ex.fec_unrecovered_gaps = micro.fec_unrecovered_gaps;
                        ex.fec_dups_suppressed_rx = micro.fec_dups_suppressed_rx;
                        ex.max_tx_pkt_bytes = ex.max_tx_pkt_bytes.max(micro.max_tx_pkt_bytes);
                        ex.max_rx_pkt_bytes = ex.max_rx_pkt_bytes.max(micro.max_rx_pkt_bytes);
                        ex.max_tx_iat_ms = battle_tx_iat_ms;
                        ex.active_inner_mtu = micro.active_inner_mtu;
                        ex.recent_max_rx_gap_ms = recent_1s_max_rx_gap;
                        ex.recent_max_rx_jitter_ms = recent_1s_max_rx_jitter;
                        ex.recent_max_tx_iat_ms = recent_1s_max_tx_iat;
                        ex.recent_max_nic_rx_kbps = recent_1s_max_nic_rx;
                        ex.recent_max_nic_tx_kbps = recent_1s_max_nic_tx;
                        ex.recent_max_sched_hitch_ms = recent_1s_max_sched_hitch;
                        ex.sustained_battle_flow = in_active_battle;
                        recent_1s_max_rx_gap = 0;
                        recent_1s_max_rx_jitter = 0;
                        recent_1s_max_tx_iat = 0;
                        recent_1s_max_nic_rx = 0;
                        recent_1s_max_nic_tx = 0;
                        recent_1s_max_sched_hitch = 0;
                        if let Some(procs) = top_procs {
                            ex.top_processes = procs;
                        }
                        ex.bandwidth_hogs = bw_hogs;
                    }

                    // OS-managed RegisterHotKey Ctrl + F9 instant in-game capture
                    if sm_hk.swap(false, Ordering::AcqRel) {
                        let now_secs = crate::diag::unix_secs();
                        let allowed = sm_rl
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .allow_manual(now_secs);
                        if allowed {
                            crate::sound::play("toggle");
                            let anoms = {
                                let mut ag = sm_anom.lock().unwrap_or_else(|e| e.into_inner());
                                std::mem::take(&mut *ag)
                            };
                            spawn_incident_dispatch(
                                sm_dir.clone(),
                                sm_if_idx,
                                "user_hotkey_ctrl_f9".into(),
                                Some("Oyun içinden Ctrl+F9 ile anlık yakalandı".into()),
                                anoms,
                                Arc::clone(&sm_ring),
                                Arc::clone(&sm_ctx),
                                Arc::clone(&sm_probes),
                                Arc::clone(&sm_extras),
                                Arc::clone(&sm_status),
                                Arc::clone(&sm_promote),
                                Arc::clone(&sm_count),
                            );
                            continue;
                        }
                    }

                    // Automatic Ultra-Sensitive 6-Layer Stutter & Network Anomaly Detection
                    let game_active = game_running_ctx || tx_pkts_last_1s >= 5;
                    let drained_anoms: Vec<GameLogAnomaly> = {
                        let mut ag = sm_anom.lock().unwrap_or_else(|e| e.into_inner());
                        std::mem::take(&mut *ag)
                    };

                    let mut auto_trigger: Option<(String, String)> = None;
                    let total_nic_kbps = sys_delta.nic_rx_kbps.saturating_add(sys_delta.nic_tx_kbps);

                    if micro.auto_failovers > prev_failovers {
                        prev_failovers = micro.auto_failovers;
                        auto_trigger = Some((
                            "backbone_auto_failover".into(),
                            "Aktif omurga yanıt vermedi; sıcak yedek düğüme geçildi".into(),
                        ));
                    } else if !drained_anoms.is_empty() {
                        let first = &drained_anoms[0];
                        auto_trigger = Some((
                            format!("robrun_log_{}", first.kind),
                            first.detail.clone(),
                        ));
                    } else if !in_match_transition_grace
                        && sustained_battle_flow
                        && rx_gap_ms >= RX_FREEZE_GAP_THRESHOLD_MS
                    {
                        auto_trigger = Some((
                            "rx_freeze_during_active_tx".into(),
                            format!(
                                "Aktif maç akışında ({tx_pkts_last_1s} TX/sn) sunucu UDP RX akışı {rx_gap_ms}ms sustu (jitter={rx_jitter_ms}ms)"
                            ),
                        ));
                    } else if !in_match_transition_grace
                        && sustained_battle_flow
                        && micro_stutter_hits_2s >= 3
                    {
                        auto_trigger = Some((
                            "rx_jitter_microstutter".into(),
                            format!(
                                "Son 2 saniyede {micro_stutter_hits_2s} kez mikro-takılma saptandı (RX boşluk={rx_gap_ms}ms, jitter={rx_jitter_ms}ms)"
                            ),
                        ));
                    } else if in_active_battle
                        && (battle_tx_iat_ms >= tx_starve_threshold || tx_starve_hits_2s >= 2)
                    {
                        auto_trigger = Some((
                            "tx_input_starvation".into(),
                            format!(
                                "Aktif maç akışında istemci girdi paket aralığı {battle_tx_iat_ms}ms oldu (eşik={tx_starve_threshold}ms, hareket={actively_moving}, hits={tx_starve_hits_2s})"
                            ),
                        ));
                    } else if game_active && burst_q_kb >= BURST_FLOOD_THRESHOLD_KB {
                        auto_trigger = Some((
                            "server_microburst_absorbed".into(),
                            format!(
                                "Sunucu anlık {burst_q_kb} KB veri patlaması gönderdi (16MB Mikro-Burst Emici devreye girdi)"
                            ),
                        ));
                    } else if game_active
                        && (sys_delta.udp_err_delta > 0 || sys_delta.nic_drop_delta > 0)
                    {
                        auto_trigger = Some((
                            "kernel_udp_or_nic_drop".into(),
                            format!(
                                "Çekirdek UDP taşması ({}) veya NIC paket düşüşü ({}) algılandı",
                                sys_delta.udp_err_delta, sys_delta.nic_drop_delta
                            ),
                        ));
                    } else if game_active
                        && (consec_gw_loss >= 1
                            || gw_ms
                                .map(|m| m >= base_gw.saturating_add(GW_SPIKE_DELTA_MS))
                                .unwrap_or(false))
                    {
                        auto_trigger = Some((
                            "modem_gateway_spike".into(),
                            format!(
                                "Ev modemi/ağ geçidi pingi {}ms -> {:?}ms sıçradı (kayıp={}, LAN={:.1}Mbps)",
                                base_gw,
                                gw_ms,
                                consec_gw_loss,
                                total_nic_kbps as f32 / 1000.0
                            ),
                        ));
                    } else if game_active
                        && total_nic_kbps >= LAN_FLOOD_KBPS
                        && (rx_gap_ms >= RX_MICRO_STUTTER_GAP_MS
                            || gw_ms.map(|m| m >= base_gw.saturating_add(6)).unwrap_or(false))
                    {
                        auto_trigger = Some((
                            "lan_bandwidth_flood".into(),
                            format!(
                                "Yerel ağda ani {:.1} Mbps trafik patlaması oyun akışını etkiledi",
                                total_nic_kbps as f32 / 1000.0
                            ),
                        ));
                    } else if game_active && consec_game_loss >= 2 {
                        auto_trigger = Some((
                            "in_tunnel_probe_loss_burst".into(),
                            format!(
                                "Tünel içi oyun sunucusu yoklamasında üst üste {consec_game_loss} kayıp"
                            ),
                        ));
                    } else if game_active
                        && game_tun_ms
                            .or(game_direct_ms)
                            .map(|m| {
                                m >= base_game.saturating_add(RTT_SPIKE_DELTA_MS)
                                    || m >= RTT_ABSOLUTE_HIGH_MS
                            })
                            .unwrap_or(false)
                    {
                        let cur_m = game_tun_ms.or(game_direct_ms).unwrap_or(0);
                        auto_trigger = Some((
                            "game_rtt_spike".into(),
                            format!("Oyun pingi {base_game}ms tabanından {cur_m}ms değerine sıçradı"),
                        ));
                    } else if game_active
                        && (consec_isp_loss >= 1
                            || isp_ms
                                .map(|m| m >= base_isp.saturating_add(ISP_SPIKE_DELTA_MS))
                                .unwrap_or(false))
                    {
                        auto_trigger = Some((
                            "local_isp_first_hop_spike".into(),
                            format!(
                                "İSS ilk atlama gecikmesi {base_isp}ms tabanından {:?}ms değerine sıçradı (kayıp={consec_isp_loss})",
                                isp_ms
                            ),
                        ));
                    } else if game_active
                        && (sched_hitch_ms >= SCHED_HITCH_THRESHOLD_MS
                            || (avail_ram_mb > 0
                                && avail_ram_mb < LOW_RAM_THRESHOLD_MB
                                && mem_load_pct >= HIGH_MEM_LOAD_PCT))
                    {
                        auto_trigger = Some((
                            "local_pc_scheduler_or_ram_hitch".into(),
                            format!(
                                "Yerel PC takılması: OS={sched_hitch_ms}ms, CPU=%{}, Boş RAM={avail_ram_mb}MB (%{mem_load_pct})",
                                sys_delta.sys_cpu_pct
                            ),
                        ));
                    }

                    if let Some((trig_class, trig_note)) = auto_trigger {
                        let now_secs = crate::diag::unix_secs();
                        let allowed = sm_rl
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .allow_auto(&trig_class, now_secs);
                        if allowed {
                            spawn_incident_dispatch(
                                sm_dir.clone(),
                                sm_if_idx,
                                trig_class,
                                Some(trig_note),
                                drained_anoms,
                                Arc::clone(&sm_ring),
                                Arc::clone(&sm_ctx),
                                Arc::clone(&sm_probes),
                                Arc::clone(&sm_extras),
                                Arc::clone(&sm_status),
                                Arc::clone(&sm_promote),
                                Arc::clone(&sm_count),
                            );
                        }
                    }
                }
            })
            .ok();

        Self {
            data_dir,
            physical_if_index,
            started_at: started_t0,
            stop_flag,
            ring,
            ctx,
            probes,
            extras,
            etw,
            pending_anomalies,
            status_view,
            standby_promote_requested,
            match_transition_suppress_until_ms,
            incidents_count,
            rate_limit_state,
            sampler_thread,
            prober_thread,
            hotkey_thread,
        }
    }

    /// Suppresses `rx_freeze` / `rx_jitter` auto-triggers for 8 seconds after ROB RUN match or
    /// loading-screen transitions (`StartGameProcessor`, `LoadingScreenUpdater`, peer changes).
    pub fn notify_match_transition(&self) {
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        self.match_transition_suppress_until_ms.store(
            now_ms.saturating_add(MATCH_TRANSITION_SUPPRESS_MS),
            Ordering::Release,
        );
    }

    /// Updates game, PID, server, backbone, and route context from the 2.5s controller loop.
    /// `primary_filter_ip` is the *actually observed* live game server IP (or `None` when not yet
    /// observed) so ETW jitter filtering is never blinded by a synthetic fallback probe IP.
    #[allow(clippy::too_many_arguments)]
    pub fn update_context(
        &self,
        detected_game: Option<String>,
        active_game_pids: Vec<u32>,
        current_region: Option<String>,
        active_target_ip: Ipv4Addr,
        primary_filter_ip: Option<Ipv4Addr>,
        active_backbone_provider: String,
        active_backbone_ep: String,
        standby_backbone_info: String,
        routes: Vec<RouteView>,
        recent_log_lines: Vec<String>,
        new_anomalies: Vec<GameLogAnomaly>,
    ) {
        if let Ok(eg) = self.etw.lock() {
            if let Some(ref mon) = *eg {
                mon.set_targets(
                    &active_game_pids,
                    primary_filter_ip.unwrap_or(Ipv4Addr::UNSPECIFIED),
                );
            }
        }
        {
            let mut g = self.ctx.write().unwrap_or_else(|e| e.into_inner());
            g.detected_game = detected_game;
            g.active_game_pids = active_game_pids;
            g.current_region = current_region;
            g.active_target_ip = active_target_ip;
            g.active_backbone_provider = active_backbone_provider;
            g.active_backbone_ep = active_backbone_ep;
            g.standby_backbone_info = standby_backbone_info;
            g.routes = routes;
            g.recent_log_lines = recent_log_lines;
        }
        if !new_anomalies.is_empty() {
            let mut ag = self
                .pending_anomalies
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for a in new_anomalies {
                if ag.len() < 16 {
                    ag.push(a);
                }
            }
        }
    }

    /// Consumes a standby promotion request raised by Layer 4 backbone anomaly detection.
    pub fn take_standby_promote_request(&self) -> bool {
        self.standby_promote_requested.swap(false, Ordering::AcqRel)
    }

    /// Updates background upload shaper, 3x Storm-Shield, and AutoHealer state for forensic reports.
    #[allow(clippy::too_many_arguments)]
    pub fn update_shield_telemetry(
        &self,
        bg_shaper_active: bool,
        bg_shaper_cap_kbps: u32,
        bg_shaper_shaped_pkts: u64,
        bg_shaper_drops: u64,
        bg_shaper_bypassed_game_pkts: u64,
        bg_shaper_lso_splits: u64,
        storm_mode: bool,
        auto_heal_count: u32,
        last_auto_heal: Option<String>,
    ) {
        let mut ex = self.extras.lock().unwrap_or_else(|e| e.into_inner());
        ex.bg_shaper_active = bg_shaper_active;
        ex.bg_shaper_cap_kbps = bg_shaper_cap_kbps;
        ex.bg_shaper_shaped_pkts = bg_shaper_shaped_pkts;
        ex.bg_shaper_drops = bg_shaper_drops;
        ex.bg_shaper_bypassed_game_pkts = bg_shaper_bypassed_game_pkts;
        ex.bg_shaper_lso_splits = bg_shaper_lso_splits;
        ex.storm_mode = storm_mode;
        ex.auto_heal_count = auto_heal_count;
        ex.last_auto_heal = last_auto_heal;
    }

    /// Returns full live 1Hz signals for `AutoHealer v3`:
    /// `(gw_losses, isp_losses, isp_spike_ms, rx_gap_ms, rx_jitter_ms, tx_iat_ms, nic_rx_kbps, nic_tx_kbps, sched_hitch_ms, battle_flow, culprit_proc)`.
    #[allow(clippy::type_complexity)]
    pub fn latest_auto_heal_signals(
        &self,
    ) -> (u8, u8, u16, u32, u16, u32, u32, u32, u16, bool, Option<String>) {
        let (gw_losses, isp_losses, isp_spike_ms) = {
            let p = self.probes.lock().unwrap_or_else(|e| e.into_inner());
            let spike = p
                .latest_isp_ms
                .map(|cur| cur.saturating_sub(p.baseline_isp()))
                .unwrap_or(0);
            (p.recent_gw_losses, p.recent_isp_losses, spike)
        };
        let (rx_gap, rx_jit, tx_iat, nic_rx, nic_tx, hitch, battle, culprit) = {
            let ex = self.extras.lock().unwrap_or_else(|e| e.into_inner());
            let hog = ex
                .bandwidth_hogs
                .iter()
                .find(|h| {
                    let low = h.name.to_ascii_lowercase();
                    !low.contains("rob run")
                        && !low.contains("roblox")
                        && !low.contains("slipstream")
                })
                .map(|h| h.name.clone());
            (
                ex.recent_max_rx_gap_ms,
                ex.recent_max_rx_jitter_ms,
                ex.recent_max_tx_iat_ms,
                ex.recent_max_nic_rx_kbps,
                ex.recent_max_nic_tx_kbps,
                ex.recent_max_sched_hitch_ms,
                ex.sustained_battle_flow,
                hog,
            )
        };
        (
            gw_losses,
            isp_losses,
            isp_spike_ms,
            rx_gap,
            rx_jit,
            tx_iat,
            nic_rx,
            nic_tx,
            hitch,
            battle,
            culprit,
        )
    }

    /// Returns the latest 1Hz `(direct_game_ms, tunnel_game_ms, active_target_icmp_blocked)`
    /// probe readings so `smart_lag/mod.rs` can display honest per-game ping without leaking
    /// ROB RUN's Luxembourg RTT into ICMP-blocked Roblox / multi-game servers.
    pub fn latest_probe_snapshot(&self) -> (Option<u32>, Option<u32>, bool) {
        let p = self.probes.lock().unwrap_or_else(|e| e.into_inner());
        (
            p.latest_game_direct_ms.map(|v| v as u32),
            p.latest_game_tun_ms.map(|v| v as u32),
            p.active_target_icmp_blocked,
        )
    }

    /// Generates an evidence-backed, contextual gameplay stutter tip from live ETW bandwidth hogs
    /// and running overlays (e.g. concurrent 14 Mbps Discord stream or NVIDIA Overlay during ROB RUN).
    pub fn heist_advisor_tip(&self, is_robrun: bool) -> Option<String> {
        let ex = self.extras.lock().unwrap_or_else(|e| e.into_inner());
        // Check if Discord or another app is pulling >8 Mbps concurrently while gaming
        if let Some(hog) = ex
            .bandwidth_hogs
            .iter()
            .find(|h| h.rx_kbps >= 8_000 || h.tx_kbps >= 4_000)
        {
            let mbps = (hog.rx_kbps.max(hog.tx_kbps)) as f32 / 1000.0;
            let dir = if hog.tx_kbps >= 4_000 { "yükleme" } else { "yayın/indirme" };
            return Some(format!(
                "Arka planda {} ({:.1} Mbps {}) hattı yoğunlaştırıyor; soygun/maç sırasında kapatmanız mikro-takılmaları azaltır.",
                hog.name, mbps, dir
            ));
        }
        if is_robrun {
            let has_nv_overlay = ex
                .bandwidth_hogs
                .iter()
                .any(|h| h.name.to_ascii_lowercase().contains("overlay"))
                || ex
                    .top_processes
                    .iter()
                    .any(|p| p.name.to_ascii_lowercase().contains("overlay"));
            if has_nv_overlay {
                return Some(
                    "ROB RUN ipucu: NVIDIA/Discord Overlay aktif görünüyor. Unity motoru soygunlarda yüksek fare polling (>1000Hz) ve overlay ile mikro-takılma yapabilir; 500–1000Hz fare ve kapalı overlay önerilir.".into()
                );
            }
        }
        None
    }

    /// Returns the most recently observed dominant remote game UDP `(IPv4, port)` from Kernel ETW,
    /// enabling zero-config live game server discovery & Flow Pinning across ALL games.
    pub fn latest_etw_remote_udp(&self) -> Option<(Ipv4Addr, u16)> {
        let ex = self.extras.lock().unwrap_or_else(|e| e.into_inner());
        ex.etw_remote_ip_port
    }

    /// Returns all unique game UDP `(IPv4, port)` endpoints seen over the last 60s so SmartLag
    /// can learn and pre-route every EU game cluster without being hijacked by 1-packet ping probes.
    pub fn recent_etw_remote_udp(&self) -> Vec<(Ipv4Addr, u16)> {
        let ex = self.extras.lock().unwrap_or_else(|e| e.into_inner());
        ex.etw_recent_endpoints.clone()
    }

    pub fn status_view(&self) -> BlackboxStatusView {
        self.status_view
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Manual 1-click UI capture.
    pub fn capture_manual_blocking(
        &self,
        user_note: Option<String>,
    ) -> Result<BlackboxStatusView, String> {
        let now_secs = crate::diag::unix_secs();
        let allowed = self
            .rate_limit_state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .allow_manual(now_secs);
        if !allowed {
            return Ok(self.status_view());
        }
        let anoms = {
            let mut ag = self
                .pending_anomalies
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            std::mem::take(&mut *ag)
        };
        execute_incident_capture_and_upload(
            &self.data_dir,
            self.physical_if_index,
            "manual_ui_capture",
            user_note.as_deref(),
            anoms,
            &self.ring,
            &self.ctx,
            &self.probes,
            &self.extras,
            &self.status_view,
            &self.standby_promote_requested,
            &self.incidents_count,
            false,
        )?;
        Ok(self.status_view())
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        crate::native_engine::process_tracker::set_combat_quiesce(false);
        if let Ok(mut eg) = self.etw.lock() {
            if let Some(mut mon) = eg.take() {
                mon.stop();
            }
        }
        if let Some(jh) = self.sampler_thread.take() {
            crate::diag::join_timeout(jh, Duration::from_millis(450), "smartlag-blackbox");
        }
        if let Some(jh) = self.prober_thread.take() {
            crate::diag::join_timeout(jh, Duration::from_millis(500), "smartlag-bb-probe");
        }
        if let Some(jh) = self.hotkey_thread.take() {
            crate::diag::join_timeout(jh, Duration::from_millis(400), "smartlag-hotkey");
        }
    }
}

impl Drop for BlackboxRecorder {
    fn drop(&mut self) {
        self.stop();
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_incident_dispatch(
    data_dir: PathBuf,
    physical_if_index: u32,
    trigger: String,
    note: Option<String>,
    anomalies: Vec<GameLogAnomaly>,
    ring: Arc<Mutex<VecDeque<(u64, MicroBucket)>>>,
    ctx: Arc<RwLock<SharedRuntimeContext>>,
    probes: Arc<Mutex<MultiHopProbeState>>,
    extras: Arc<Mutex<LiveForensicExtras>>,
    status_view: Arc<Mutex<BlackboxStatusView>>,
    standby_promote: Arc<AtomicBool>,
    incidents_count: Arc<AtomicU32>,
) {
    let _ = thread::Builder::new()
        .name("smartlag-bb-upload".into())
        .spawn(move || {
            let _ = execute_incident_capture_and_upload(
                &data_dir,
                physical_if_index,
                &trigger,
                note.as_deref(),
                anomalies,
                &ring,
                &ctx,
                &probes,
                &extras,
                &status_view,
                &standby_promote,
                &incidents_count,
                true,
            );
        });
}

#[allow(clippy::too_many_arguments)]
fn execute_incident_capture_and_upload(
    data_dir: &Path,
    physical_if_index: u32,
    trigger: &str,
    note: Option<&str>,
    anomalies: Vec<GameLogAnomaly>,
    ring: &Arc<Mutex<VecDeque<(u64, MicroBucket)>>>,
    ctx: &Arc<RwLock<SharedRuntimeContext>>,
    probes: &Arc<Mutex<MultiHopProbeState>>,
    extras: &Arc<Mutex<LiveForensicExtras>>,
    status_view: &Arc<Mutex<BlackboxStatusView>>,
    standby_promote: &Arc<AtomicBool>,
    incidents_count: &Arc<AtomicU32>,
    capture_post_context: bool,
) -> Result<(), String> {
    if capture_post_context {
        thread::sleep(Duration::from_millis(800));
    }

    let buckets: Vec<MicroBucket> = {
        let rg = ring.lock().unwrap_or_else(|e| e.into_inner());
        let latest_ms = rg.back().map(|(ts, _)| *ts).unwrap_or(0);
        rg.iter()
            .map(|(ts, b)| {
                let mut copy = *b;
                copy.age_ms = latest_ms.saturating_sub(*ts) as u32;
                copy
            })
            .collect()
    };

    let (
        gateway_ip,
        isp_hop,
        cached_wifi,
        base_gw,
        base_isp,
        base_game_direct,
        base_game,
        gw_losses,
        isp_losses,
        game_losses,
    ) = {
        let p = probes.lock().unwrap_or_else(|e| e.into_inner());
        (
            p.gateway_ip,
            p.isp_hop,
            p.cached_wifi.clone(),
            p.baseline_gw(),
            p.baseline_isp(),
            p.baseline_game_direct(),
            p.baseline_game(),
            p.recent_gw_losses,
            p.recent_isp_losses,
            p.recent_game_losses,
        )
    };

    let host_env: HostEnvironmentSnapshot = sys_telemetry::build_host_environment(
        physical_if_index,
        gateway_ip,
        isp_hop,
        cached_wifi.as_deref(),
    );
    let slipstream_diag: SlipstreamRuntimeDiag = sys_telemetry::capture_slipstream_diag();

    // Manual captures (`manual_ui_capture` / `user_hotkey_ctrl_f9`) retain the full 30s (300 buckets)
    // in both attribution (`focus_slice`) and uploaded JSON timeline; auto-triggers inspect 8s / upload 10s.
    let (focus_slice, upload_buckets) = select_report_windows(&buckets, trigger);

    let max_gw_ms = focus_slice.iter().filter_map(|b| b.gw_ms).max();
    let max_isp_ms = focus_slice.iter().filter_map(|b| b.isp_hop_ms).max();
    let max_game_direct_ms = focus_slice.iter().filter_map(|b| b.game_direct_ms).max();
    let max_game_ms = focus_slice
        .iter()
        .filter_map(|b| b.game_tun_ms.or(b.game_direct_ms))
        .max();
    let max_rx_gap_ms = focus_slice.iter().map(|b| b.rx_gap_ms).max().unwrap_or(0);
    let max_rx_jitter_ms = focus_slice.iter().map(|b| b.rx_jitter_ms).max().unwrap_or(0);
    let max_burst_q_kb = focus_slice.iter().map(|b| b.burst_q_kb).max().unwrap_or(0);
    let max_nic_kbps = focus_slice
        .iter()
        .map(|b| b.nic_rx_kbps.saturating_add(b.nic_tx_kbps))
        .max()
        .unwrap_or(0);
    let total_nic_drops: u32 = focus_slice.iter().map(|b| b.nic_drop_delta as u32).sum();
    let total_udp_errors: u32 = focus_slice.iter().map(|b| b.udp_err_delta as u32).sum();
    let total_tcp_retrans: u32 = focus_slice.iter().map(|b| b.tcp_retrans_delta as u32).sum();
    let max_sys_cpu_pct = focus_slice.iter().map(|b| b.sys_cpu_pct).max().unwrap_or(0);
    let max_game_cpu_pct = focus_slice.iter().map(|b| b.game_cpu_pct).max().unwrap_or(0);
    let max_sched_hitch_ms = focus_slice
        .iter()
        .map(|b| b.sched_hitch_ms)
        .max()
        .unwrap_or(0);
    let min_avail_ram_mb = focus_slice
        .iter()
        .map(|b| b.avail_ram_mb)
        .filter(|&v| v > 0)
        .min()
        .unwrap_or(0);
    let max_mem_load_pct = focus_slice
        .iter()
        .map(|b| b.mem_load_pct)
        .max()
        .unwrap_or(0);
    // Per-window accurate TX send errors, unrecovered FEC gaps & battle TX inter-arrival peak
    let window_tx_send_errors: u64 = focus_slice.iter().map(|b| b.tx_err_delta as u64).sum();
    let window_unrecovered_gaps: u64 = focus_slice.iter().map(|b| b.fec_unrec_delta as u64).sum();
    let window_max_tx_iat_ms: u32 = focus_slice.iter().map(|b| b.tx_iat_ms).max().unwrap_or(0);

    let (
        etw_active,
        etw_events_total,
        etw_remote_ep,
        etw_game_tcp_kb,
        etw_other_kb,
        etw_game_tcp_retrans,
        etw_sys_tcp_retrans,
        etw_game_net_fails,
        wg_handshake_age_s,
        wg_estimated_loss_pct,
        wg_estimated_rtt_ms,
        session_tx_send_errors,
        tx_send_last_os_err,
        wintun_send_drops,
        fec_enabled,
        storm_mode,
        fec_recovered_rx,
        fec_reordered_rx,
        session_unrecovered_gaps,
        fec_dups_suppressed_rx,
        max_tx_pkt_bytes,
        max_rx_pkt_bytes,
        active_inner_mtu,
        bg_shaper_active,
        bg_shaper_cap_kbps,
        bg_shaper_shaped_pkts,
        bg_shaper_drops,
        bg_shaper_bypassed_game_pkts,
        bg_shaper_lso_splits,
        auto_heal_count,
        last_auto_heal,
        top_procs,
        bw_hogs,
    ) = {
        let ex = extras.lock().unwrap_or_else(|e| e.into_inner());
        (
            ex.etw_active,
            ex.etw_events_total,
            ex.etw_remote_endpoint.clone(),
            ex.etw_game_tcp_kb,
            ex.etw_other_kb,
            ex.etw_game_tcp_retrans,
            ex.etw_sys_tcp_retrans,
            ex.etw_game_net_fails,
            ex.wg_handshake_age_s,
            ex.wg_estimated_loss_pct,
            ex.wg_estimated_rtt_ms,
            ex.tx_send_errors,
            ex.tx_send_last_os_err,
            ex.wintun_send_drops,
            ex.fec_enabled,
            ex.storm_mode,
            ex.fec_recovered_rx,
            ex.fec_reordered_rx,
            ex.fec_unrecovered_gaps,
            ex.fec_dups_suppressed_rx,
            ex.max_tx_pkt_bytes,
            ex.max_rx_pkt_bytes,
            ex.active_inner_mtu,
            ex.bg_shaper_active,
            ex.bg_shaper_cap_kbps,
            ex.bg_shaper_shaped_pkts,
            ex.bg_shaper_drops,
            ex.bg_shaper_bypassed_game_pkts,
            ex.bg_shaper_lso_splits,
            ex.auto_heal_count,
            ex.last_auto_heal.clone(),
            ex.top_processes.clone(),
            ex.bandwidth_hogs.clone(),
        )
    };

    let diag_input = WindowDiagnosticsInput {
        trigger: trigger.to_string(),
        baseline_gw_ms: base_gw,
        max_gw_ms,
        gw_probe_losses: gw_losses,
        baseline_isp_ms: base_isp,
        max_isp_ms,
        isp_probe_losses: isp_losses,
        baseline_game_direct_ms: base_game_direct,
        max_game_direct_ms,
        baseline_game_ms: base_game,
        max_game_ms,
        game_probe_losses: game_losses,
        max_rx_gap_ms,
        max_rx_jitter_ms,
        max_burst_q_kb,
        max_nic_kbps,
        total_nic_drops,
        total_udp_errors,
        total_tcp_retrans,
        max_sys_cpu_pct,
        cpu_throttled: host_env.cpu_throttled,
        max_sched_hitch_ms,
        min_avail_ram_mb,
        max_mem_load_pct,
        robrun_anomalies: anomalies.clone(),
        wg_estimated_loss_pct,
        window_unrecovered_gaps,
        tx_send_errors: window_tx_send_errors,
        tx_send_last_os_err: if window_tx_send_errors > 0 { tx_send_last_os_err } else { 0 },
        fec_enabled,
        fec_recovered_rx,
        fec_reordered_rx,
        max_tx_pkt_bytes,
        max_rx_pkt_bytes,
        max_tx_iat_ms: window_max_tx_iat_ms,
        active_inner_mtu,
    };

    let mut verdict = classify_incident(&diag_input);
    if verdict.should_promote_standby {
        standby_promote.store(true, Ordering::Release);
    }

    let (
        game_name,
        region,
        server_ip,
        active_ep,
        active_prov,
        standby_info,
        routes,
        recent_lines,
    ) = {
        let g = ctx.read().unwrap_or_else(|e| e.into_inner());
        (
            g.detected_game
                .clone()
                .unwrap_or_else(|| "Yok / Beklemede".into()),
            g.current_region.clone().unwrap_or_else(|| "eu-0".into()),
            g.active_target_ip.to_string(),
            g.active_backbone_ep.clone(),
            g.active_backbone_provider.clone(),
            g.standby_backbone_info.clone(),
            g.routes.clone(),
            g.recent_log_lines.clone(),
        )
    };

    let max_nic_tx_kbps = focus_slice.iter().map(|b| b.nic_tx_kbps).max().unwrap_or(0);
    if let Some(up_hog) = bw_hogs.iter().find(|h| h.tx_kbps >= 5_000) {
        verdict.summary_tr.push_str(&format!(
            " [Arka Plan Upload: {} {:.1} Mbps TX]",
            up_hog.name,
            up_hog.tx_kbps as f32 / 1000.0
        ));
    }

    let identity = crate::get_system_identity();
    let ts_utc = crate::diag::timestamp();
    let player_log_digest = read_robrun_player_log_tail(16_000);
    let slipstream_log_tail = crate::diag::read_tail(&data_dir.join("slipstream.log"), 4_000);

    // Build comprehensive 6-layer forensic report (.txt)
    let mut txt = String::with_capacity(24_576);
    txt.push_str("=== SLIPSTREAM SMARTLAG v3.0 6-KATMANLI ÇEKİRDEK KARA KUTU RAPORU ===\n");
    txt.push_str(&format!("zaman_utc      : {ts_utc}\n"));
    txt.push_str(&format!("makine_id      : {}\n", identity.short_machine_id));
    txt.push_str(&format!("surum          : v{}\n", identity.app_version));
    txt.push_str(&format!("tetikleyici    : {trigger}\n"));
    if let Some(n) = note {
        txt.push_str(&format!("not            : {}\n", crate::diag::redact(n)));
    }
    txt.push_str(&format!(
        "kok_neden      : {} ({}) [Guven: %{}]\n",
        verdict.root_cause_tr, verdict.root_cause_code, verdict.confidence_pct
    ));
    txt.push_str(&format!("ozet           : {}\n", verdict.summary_tr));
    txt.push_str(&format!("cozum_aksiyon  : {}\n", verdict.recommended_fix_tr));
    txt.push_str(&format!(
        "oyun / bolge   : {game_name} / {region} | sunucu={server_ip} | etw_uzak={}\n",
        etw_remote_ep.as_deref().unwrap_or("-")
    ));
    txt.push_str(&format!(
        "aktif_omurga   : {} ({}) | yedek: {}\n",
        active_prov,
        if active_ep.is_empty() { "dogrudan" } else { &active_ep },
        standby_info
    ));

    txt.push_str("\n--- 1. MODEM / DONANIM / İSS / CPU ORTAMI ---\n");
    txt.push_str(&format!(
        "ag_karti       : {} [{}] | Hız={}Mbps | MTU={} | IntMod={} | ({})\n",
        host_env.nic_alias,
        host_env.nic_media,
        host_env.nic_link_mbps,
        host_env.nic_mtu,
        if host_env.nic_interrupt_moderation.is_empty() {
            "Bilinmiyor"
        } else {
            &host_env.nic_interrupt_moderation
        },
        host_env.nic_description
    ));
    if let Some(ref wf) = host_env.wifi_details {
        txt.push_str(&format!("wifi_detay     : {wf}\n"));
    }
    txt.push_str(&format!(
        "modem_gw       : {} (taban={}ms, maks={:?}ms, kayıp={})\n",
        host_env.default_gateway_ip.as_deref().unwrap_or("bulunamadı"),
        base_gw,
        max_gw_ms,
        gw_losses
    ));
    txt.push_str(&format!(
        "iss_ilk_hop    : {} (TTL={:?}) -> taban={}ms, maks={:?}ms, kayıp={}\n",
        host_env
            .isp_public_hop_ip
            .as_deref()
            .unwrap_or("162.159.193.13 (Ref)"),
        host_env.isp_public_hop_ttl,
        base_isp,
        max_isp_ms,
        isp_losses
    ));
    txt.push_str(&format!(
        "oyun_ping      : Dogrudan(taban={}ms, maks={:?}ms) | Tunel(taban={}ms, maks={:?}ms, kayıp={})\n",
        base_game_direct, max_game_direct_ms, base_game, max_game_ms, game_losses
    ));
    txt.push_str(&format!(
        "cekirdek_ag    : ETW={} (olay={}) | max_rx_gap={}ms | max_jitter={}ms | max_burst={}KB | LAN_tepe={:.1}Mbps | Diger_ETW={}KB\n",
        if etw_active { "AKTIF" } else { "PASIF" },
        etw_events_total,
        max_rx_gap_ms,
        max_rx_jitter_ms,
        max_burst_q_kb,
        max_nic_kbps as f32 / 1000.0,
        etw_other_kb
    ));
    txt.push_str(&format!(
        "cekirdek_hata  : UdpInErrors={} | NIC_Drops={} | Sys_TcpRetrans={} (ETW={}) | Oyun_TcpRetrans={} | Oyun_TCP={}KB | Oyun_NetFail={}\n",
        total_udp_errors, total_nic_drops, total_tcp_retrans, etw_sys_tcp_retrans, etw_game_tcp_retrans, etw_game_tcp_kb, etw_game_net_fails
    ));
    txt.push_str(&format!(
        "wg_tunel_saglik: handshake_yasi={:?}s | tahmini_kayip={:.2}% | wg_rtt={:?}ms | tx_send_err={} (oturum={}, os_err={}) | wintun_drop={} | inner_mtu={}\n",
        wg_handshake_age_s, wg_estimated_loss_pct, wg_estimated_rtt_ms, window_tx_send_errors, session_tx_send_errors, tx_send_last_os_err, wintun_send_drops, active_inner_mtu
    ));
    txt.push_str(&format!(
        "fec_ve_boyut   : fec={} | storm_3x={} | fec_kurtarilan={} | fec_siralanan={} | fec_kayip={} (oturum={}) | fec_kopya_elendi={} | maks_tx_pkt={}B | maks_rx_pkt={}B | maks_battle_tx_iat={}ms\n",
        if fec_enabled { "AKTIF" } else { "PASIF" },
        if storm_mode { "AKTIF" } else { "PASIF" },
        fec_recovered_rx,
        fec_reordered_rx,
        window_unrecovered_gaps,
        session_unrecovered_gaps,
        fec_dups_suppressed_rx,
        max_tx_pkt_bytes,
        max_rx_pkt_bytes,
        window_max_tx_iat_ms
    ));
    txt.push_str(&format!(
        "kalkan_koruma  : upload_kalkani={} (limit={:.1}Mbps, sekillenen={} pkt, lso_bolunen={} pkt, oyun_muaf={} pkt, asiri_engellenen={} pkt) | otonom_onarim={} | son_onarim={}\n",
        if bg_shaper_active { "AKTIF" } else { "PASIF" },
        bg_shaper_cap_kbps as f32 / 1000.0,
        bg_shaper_shaped_pkts,
        bg_shaper_lso_splits,
        bg_shaper_bypassed_game_pkts,
        bg_shaper_drops,
        auto_heal_count,
        last_auto_heal.as_deref().unwrap_or("-")
    ));
    txt.push_str(&format!(
        "yerel_pc       : CPU_maks=%{} (Oyun=%{}) | Frekans={}/{}MHz (Throttle={}) | OS_Hitch={}ms | Min_RAM={}MB (%{})\n",
        max_sys_cpu_pct,
        max_game_cpu_pct,
        host_env.cpu_current_mhz,
        host_env.cpu_max_mhz,
        host_env.cpu_throttled,
        max_sched_hitch_ms,
        min_avail_ram_mb,
        max_mem_load_pct
    ));

    let window_secs_label = if is_manual_capture_trigger(trigger) {
        "30.0"
    } else {
        "8.0"
    };
    txt.push_str(&format!(
        "\n--- 2. SON {window_secs_label} SANİYE (100ms MİKRO-ZAMAN ÇİZELGESİ) ---\n"
    ));
    txt.push_str("  T-ms | TX/RX |  GAP  | JIT | BRST | GW  | ISP | DIR/TUN | NIC_Kb | D/U/R | CPU/G | HITCH | RAM\n");
    for b in focus_slice {
        txt.push_str(&format!(
            "-{:>5} | {:>2}/{:<2} |{:>4}ms |{:>3}ms|{:>4}K |{:>3} |{:>3} | {:>3}/{:<3} |{:>7} |{}/{}/{:<2}| {:>2}/{:<2}% | {:>4}ms |{:>5}M\n",
            b.age_ms,
            b.tx_pkts.min(99),
            b.rx_pkts.min(99),
            b.rx_gap_ms.min(9999),
            b.rx_jitter_ms.min(999),
            b.burst_q_kb.min(9999),
            b.gw_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            b.isp_hop_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            b.game_direct_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            b.game_tun_ms.map(|v| v.to_string()).unwrap_or_else(|| "-".into()),
            b.nic_rx_kbps.saturating_add(b.nic_tx_kbps),
            b.nic_drop_delta.min(9),
            b.udp_err_delta.min(9),
            b.tcp_retrans_delta.min(99),
            b.sys_cpu_pct,
            b.game_cpu_pct,
            b.sched_hitch_ms.min(9999),
            b.avail_ram_mb
        ));
    }

    if !top_procs.is_empty() || !bw_hogs.is_empty() {
        txt.push_str("\n--- 3. EN ÇOK CPU / RAM / BANT GENİŞLİĞİ TÜKETEN SÜREÇLER ---\n");
        for p in &top_procs {
            txt.push_str(&format!(
                "  CPU {:>5.1}% | RAM {:>5}MB | Thr {:>3} | PF {:>6} | {} (PID {})\n",
                p.cpu_pct, p.ram_mb, p.threads, p.page_faults, p.name, p.pid
            ));
        }
        for h in &bw_hogs {
            txt.push_str(&format!(
                "  NET RX {:>6} Kbps | TX {:>6} Kbps | {} (PID {})\n",
                h.rx_kbps, h.tx_kbps, h.name, h.pid
            ));
        }
    }

    txt.push_str("\n--- 4. SLIPSTREAM DPI / DNS / ARAYÜZLER & AKTİF /24 ROTALAR ---\n");
    txt.push_str(&format!(
        "dpi={} (mod={}) | manage_dns={} ({}) | gaming={} | smartlag={} (robrun_only={}, eu_lock={}) | hostlist={} | custom_exes={:?}\n",
        slipstream_diag.dpi_enabled,
        slipstream_diag.dpi_mode,
        slipstream_diag.manage_dns,
        slipstream_diag.doh_provider,
        slipstream_diag.gaming_mode,
        slipstream_diag.smart_lag_enabled,
        slipstream_diag.smart_lag_robrun_only,
        slipstream_diag.smart_lag_eu_lock,
        slipstream_diag.hostlist_count,
        slipstream_diag.custom_exes
    ));
    txt.push_str(&format!(
        "dpi_stats      : intercepted={} desynced={} bypassed={} err={} send_err={} | dns_seen={} dns_poison={}\n",
        slipstream_diag.dpi_packets_intercepted,
        slipstream_diag.dpi_packets_desynced,
        slipstream_diag.dpi_packets_bypassed,
        slipstream_diag.dpi_errors,
        slipstream_diag.dpi_send_errors,
        slipstream_diag.dns_packets_seen,
        slipstream_diag.dns_poisoned_intercepted
    ));
    for iface in &host_env.interfaces_summary {
        txt.push_str(&format!("  IFACE: {iface}\n"));
    }
    for r in &routes {
        txt.push_str(&format!(
            "  ROUTE: {:<18} role={:<13} via={:<9} direct={:?}ms tunnel={:?}ms pinned={}\n",
            r.subnet, r.role, r.via, r.direct_ms, r.tunnel_ms, r.pinned
        ));
    }

    if !anomalies.is_empty() {
        txt.push_str("\n--- 5. ROB RUN ANOMALİ OLAYLARI ---\n");
        for a in &anomalies {
            txt.push_str(&format!("[{}] {}\n", a.kind, a.detail));
        }
    }

    if !recent_lines.is_empty() {
        txt.push_str("\n--- 6. SON ROB RUN AĞ SATIRLARI ---\n");
        for ln in &recent_lines {
            txt.push_str(ln);
            txt.push('\n');
        }
    }

    if !slipstream_log_tail.trim().is_empty() {
        txt.push_str("\n--- 7. SLIPSTREAM MOTOR LOGU (SON KISIM) ---\n");
        txt.push_str(&crate::diag::redact(&slipstream_log_tail));
        txt.push('\n');
    }

    txt.push_str("\n--- 8. ROB RUN Player.log (SIKIŞTIRILMIŞ ÖZET) ---\n");
    txt.push_str(&player_log_digest);

    // 1) Save local offline copy immediately before any network upload
    let bb_dir = data_dir.join("blackbox");
    let _ = fs::create_dir_all(&bb_dir);
    let _ = fs::write(bb_dir.join("latest-incident.txt"), txt.as_bytes());

    // If an automated capture fired while the user's uplink is saturated (>= 6 Mbps TX,
    // e.g. 15 Mbps Discord screen share), wait 3.5s on this background thread before
    // uploading our compact JSON report so we never add upload contention mid-fight!
    if capture_post_context && max_nic_tx_kbps >= 6_000 {
        thread::sleep(Duration::from_millis(3500));
    }

    // 2) Build Discord embed payload
    let cfg = crate::engine::Config::load(&data_dir.to_path_buf());
    let custom_wh = cfg.feedback_webhook.trim().to_string();
    let discord_payload = build_discord_embed_payload(
        &identity.short_machine_id,
        &identity.app_version,
        trigger,
        &verdict,
        &game_name,
        &server_ip,
        &active_prov,
        &active_ep,
        &host_env,
        focus_slice,
    );

    // 3) Upload structured JSON + full report_text to TR-VPS (`89.144.10.75:27088`)
    let mut metrics_summary = serde_json::json!({
        "baseline_gw_ms": base_gw,
        "max_gw_ms": max_gw_ms,
        "gw_probe_losses": gw_losses,
        "baseline_isp_ms": base_isp,
        "max_isp_ms": max_isp_ms,
        "isp_probe_losses": isp_losses,
        "baseline_game_direct_ms": base_game_direct,
        "max_game_direct_ms": max_game_direct_ms,
        "baseline_game_ms": base_game,
        "max_game_ms": max_game_ms,
        "game_probe_losses": game_losses,
        "max_rx_gap_ms": max_rx_gap_ms,
        "max_rx_jitter_ms": max_rx_jitter_ms,
        "max_burst_q_kb": max_burst_q_kb,
        "max_nic_kbps": max_nic_kbps,
        "total_nic_drops": total_nic_drops,
        "total_udp_errors": total_udp_errors,
        "total_tcp_retrans": total_tcp_retrans,
        "max_sys_cpu_pct": max_sys_cpu_pct,
        "max_game_cpu_pct": max_game_cpu_pct,
        "max_sched_hitch_ms": max_sched_hitch_ms,
        "min_avail_ram_mb": min_avail_ram_mb,
        "max_mem_load_pct": max_mem_load_pct,
        "etw_active": etw_active,
    });
    if let Some(obj) = metrics_summary.as_object_mut() {
        let extra_metrics = serde_json::json!({
            "wg_handshake_age_s": wg_handshake_age_s,
            "wg_estimated_loss_pct": wg_estimated_loss_pct,
            "wg_estimated_rtt_ms": wg_estimated_rtt_ms,
            "tx_send_errors": window_tx_send_errors,
            "session_tx_send_errors": session_tx_send_errors,
            "tx_send_last_os_err": tx_send_last_os_err,
            "wintun_send_drops": wintun_send_drops,
            "fec_enabled": fec_enabled,
            "storm_mode": storm_mode,
            "fec_recovered_rx": fec_recovered_rx,
            "fec_reordered_rx": fec_reordered_rx,
            "window_unrecovered_gaps": window_unrecovered_gaps,
            "session_unrecovered_gaps": session_unrecovered_gaps,
            "fec_dups_suppressed_rx": fec_dups_suppressed_rx,
            "max_tx_pkt_bytes": max_tx_pkt_bytes,
            "max_rx_pkt_bytes": max_rx_pkt_bytes,
            "max_tx_iat_ms": window_max_tx_iat_ms,
            "active_inner_mtu": active_inner_mtu,
            "bg_shaper_active": bg_shaper_active,
            "bg_shaper_cap_kbps": bg_shaper_cap_kbps,
            "bg_shaper_shaped_pkts": bg_shaper_shaped_pkts,
            "bg_shaper_drops": bg_shaper_drops,
            "bg_shaper_bypassed_game_pkts": bg_shaper_bypassed_game_pkts,
            "bg_shaper_lso_splits": bg_shaper_lso_splits,
            "auto_heal_count": auto_heal_count,
            "last_auto_heal": last_auto_heal,
        });
        if let Some(ext) = extra_metrics.as_object() {
            for (k, v) in ext {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    let trvps_payload = serde_json::json!({
        "schema_version": 3,
        "timestamp_utc": ts_utc,
        "machine_id": identity.short_machine_id,
        "app_version": identity.app_version,
        "trigger": trigger,
        "note": note.map(crate::diag::redact),
        "root_cause": verdict.root_cause_code,
        "root_cause_tr": verdict.root_cause_tr,
        "confidence_pct": verdict.confidence_pct,
        "summary_tr": verdict.summary_tr,
        "recommended_fix_tr": verdict.recommended_fix_tr,
        "game_name": game_name,
        "region": region,
        "server_ip": server_ip,
        "etw_remote_endpoint": etw_remote_ep,
        "active_backbone": format!("{active_prov} ({active_ep})"),
        "standby_backbone": standby_info,
        "host_environment": host_env,
        "slipstream_diag": slipstream_diag,
        "top_processes": top_procs,
        "bandwidth_hogs": bw_hogs,
        "metrics_summary": metrics_summary,
        "robrun_anomalies": anomalies,
        "routes_snapshot": routes,
        "timeline_100ms": upload_buckets,
        "report_text": txt,
        "discord_webhook_url": if custom_wh.starts_with("https://") { Some(custom_wh.clone()) } else { None },
        "discord_payload": discord_payload,
    });

    let (trvps_ok, trvps_discord_ok) = upload_to_trvps(&trvps_payload);

    let discord_ok = if trvps_discord_ok {
        true
    } else {
        let target_wh = if custom_wh.starts_with("https://") {
            custom_wh
        } else {
            crate::get_default_feedback_endpoint()
        };
        upload_discord_direct(&target_wh, &discord_payload)
    };

    let total = incidents_count.fetch_add(1, Ordering::Relaxed) + 1;
    let short_time = ts_utc
        .split_whitespace()
        .nth(1)
        .unwrap_or(&ts_utc)
        .to_string();

    let metrics_line = format!(
        "Modem {}ms · İSS {}→{}ms · Oyun {}ms · TX {}ms / RX {}ms · FEC Kayıp {} (Kurt. {}) · LAN {:.1} Mbps · TCP Retrans {}",
        max_gw_ms.unwrap_or(base_gw),
        base_isp,
        max_isp_ms.unwrap_or(base_isp),
        max_game_ms.unwrap_or(base_game),
        window_max_tx_iat_ms,
        max_rx_gap_ms,
        window_unrecovered_gaps,
        fec_recovered_rx,
        max_nic_kbps as f32 / 1000.0,
        total_tcp_retrans
    );
    let culprit_process = bw_hogs
        .iter()
        .find(|h| {
            let low = h.name.to_ascii_lowercase();
            !low.contains("rob run") && !low.contains("roblox") && !low.contains("slipstream")
        })
        .map(|h| {
            format!(
                "{} (TX {:.1} Mbps / RX {:.1} Mbps)",
                h.name,
                h.tx_kbps as f32 / 1000.0,
                h.rx_kbps as f32 / 1000.0
            )
        })
        .or_else(|| {
            if max_nic_kbps >= 4_000 {
                top_procs
                    .iter()
                    .find(|p| {
                        let low = p.name.to_ascii_lowercase();
                        !low.contains("rob run")
                            && !low.contains("roblox")
                            && !low.contains("slipstream")
                    })
                    .map(|p| format!("{} (CPU %{:.1}, RAM {} MB)", p.name, p.cpu_pct, p.ram_mb))
            } else {
                None
            }
        });
    let game_event_hint = {
        let mut parts: Vec<String> = Vec::new();
        for l in player_log_digest.lines().take(18) {
            let lt = l.trim();
            if lt.starts_with("[FPS_OZET]") {
                parts.push(lt.trim_start_matches("[FPS_OZET]").trim().to_string());
            } else if lt.contains("Use target:") || lt.contains("UNITY_GC_UNLOAD") {
                parts.push(lt.to_string());
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.into_iter().rev().take(2).collect::<Vec<_>>().into_iter().rev().collect::<Vec<_>>().join(" | "))
        }
    };

    // Track repeated pure server-side freezes on the exact same game server IP -> Bad-Server Radar!
    static SERVER_FREEZE_COUNTS: std::sync::OnceLock<Mutex<std::collections::HashMap<String, u32>>> =
        std::sync::OnceLock::new();
    let bad_server_warning = {
        let map = SERVER_FREEZE_COUNTS.get_or_init(|| Mutex::new(std::collections::HashMap::new()));
        let pure_server_stall = verdict.root_cause_code == "GAME_SERVER_TICK_FREEZE_OR_BURST"
            || (max_rx_gap_ms >= 110
                && window_unrecovered_gaps == 0
                && max_gw_ms.unwrap_or(base_gw).saturating_sub(base_gw) < 6
                && max_isp_ms.unwrap_or(base_isp).saturating_sub(base_isp) < 15);
        if let Ok(mut g) = map.lock() {
            if pure_server_stall && !server_ip.is_empty() {
                let cnt = g.entry(server_ip.clone()).or_insert(0);
                *cnt = cnt.saturating_add(1);
                if *cnt >= 2 {
                    Some(format!(
                        "⚠️ {} oyun sunucusu üst üste {} kez kendi içinden tick donması yaşadı (senin ağın temiz). Bu sunucu yoğun — yeni lobi/maça geçmen önerilir.",
                        server_ip, *cnt
                    ))
                } else {
                    None
                }
            } else if !server_ip.is_empty() {
                let cur = g.get(&server_ip).copied().unwrap_or(0);
                if cur >= 2 {
                    Some(format!(
                        "⚠️ {} oyun sunucusu bu oturumda {} kez kendi içinden dondu (ağın temiz) — yeni sunucu önerilir.",
                        server_ip, cur
                    ))
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        }
    };

    {
        let mut sv = status_view.lock().unwrap_or_else(|e| e.into_inner());
        sv.incidents_captured = total;
        sv.last_incident_time = Some(short_time);
        sv.last_trigger = Some(trigger.to_string());
        sv.last_root_cause_code = Some(verdict.root_cause_code.clone());
        sv.last_root_cause_tr = Some(verdict.root_cause_tr.clone());
        sv.last_summary_tr = Some(verdict.summary_tr.clone());
        sv.last_confidence_pct = verdict.confidence_pct;
        sv.last_recommended_fix_tr = Some(verdict.recommended_fix_tr.clone());
        sv.last_metrics_line = Some(metrics_line);
        sv.last_culprit_process = culprit_process;
        sv.last_game_event_hint = game_event_hint;
        sv.bad_server_warning = bad_server_warning;
        sv.trvps_synced = trvps_ok;
        sv.discord_synced = discord_ok;
    }

    crate::diag::info(
        "blackbox",
        &format!(
            "Kara Kutu v3.0 olayı kaydedildi ({trigger} -> {} | TR-VPS={trvps_ok} Discord={discord_ok})",
            verdict.root_cause_code
        ),
    );

    if !trvps_ok && !discord_ok {
        return Err("Kara kutu raporu yerel diske kaydedildi ancak uzak sunuculara ulaşılamadı.".into());
    }
    Ok(())
}

#[inline]
pub(crate) fn is_manual_capture_trigger(trigger: &str) -> bool {
    matches!(trigger, "manual_ui_capture" | "user_hotkey_ctrl_f9")
}

#[inline]
pub(crate) fn is_in_match_transition_grace(now_ms: u64, suppress_until_ms: u64) -> bool {
    suppress_until_ms > 0 && now_ms < suppress_until_ms
}

#[inline]
pub(crate) fn should_record_micro_stutter_hit(
    in_match_transition_grace: bool,
    sustained_battle_flow: bool,
    rx_gap_ms: u32,
    rx_jitter_ms: u16,
) -> bool {
    !in_match_transition_grace
        && sustained_battle_flow
        && (rx_gap_ms >= RX_MICRO_STUTTER_GAP_MS || rx_jitter_ms >= RX_JITTER_HIGH_MS)
}

/// Selects `(focus_slice, upload_buckets)` from the 30s (`300`-bucket) ring.
/// Manual captures preserve the full 30s (`300` buckets) in both attribution & JSON upload;
/// automated captures use 8s (`80` buckets) for focus and 10s (`100` buckets) for upload.
pub(crate) fn select_report_windows<'a>(
    buckets: &'a [MicroBucket],
    trigger: &str,
) -> (&'a [MicroBucket], &'a [MicroBucket]) {
    if is_manual_capture_trigger(trigger) {
        let full = if buckets.len() > RING_CAPACITY {
            &buckets[buckets.len() - RING_CAPACITY..]
        } else {
            buckets
        };
        (full, full)
    } else {
        let focus = if buckets.len() > 80 {
            &buckets[buckets.len() - 80..]
        } else {
            buckets
        };
        let upload = if buckets.len() > 100 {
            &buckets[buckets.len() - 100..]
        } else {
            buckets
        };
        (focus, upload)
    }
}

/// Computes unanswered inbound RX silence gap (ms) strictly from Wintun data-plane TX/RX counters.
/// Never accepts ETW direct-route counts and never reports multi-minute gaps when `last_rx_ms == 0`.
pub(crate) fn compute_unanswered_rx_gap_ms(
    wintun_tx_pkts_last_1s: u32,
    elapsed_ms: u64,
    last_tx_ms: u64,
    last_rx_ms: u64,
) -> u32 {
    if wintun_tx_pkts_last_1s < 5 || last_tx_ms == 0 || last_rx_ms == 0 {
        return 0;
    }
    if elapsed_ms.saturating_sub(last_tx_ms) > 250 {
        return 0;
    }
    if last_rx_ms >= last_tx_ms {
        return 0;
    }
    elapsed_ms.saturating_sub(last_rx_ms).min(u32::MAX as u64) as u32
}

fn upload_to_trvps(payload: &serde_json::Value) -> (bool, bool) {
    let Ok(client) = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .no_proxy()
        .build()
    else {
        return (false, false);
    };
    let Ok(bytes) = serde_json::to_vec(payload) else {
        return (false, false);
    };
    let Ok(resp) = client
        .post(format!("{TRVPS_TELEMETRY_BASE}/api/blackbox"))
        .header("Content-Type", "application/json; charset=utf-8")
        .header("X-Slipstream-Key", TRVPS_API_KEY)
        .body(bytes)
        .send()
    else {
        return (false, false);
    };
    if !resp.status().is_success() {
        return (false, false);
    }
    let discord_fwd = resp
        .json::<serde_json::Value>()
        .ok()
        .and_then(|v| v.get("discord_forwarded").and_then(|b| b.as_bool()))
        .unwrap_or(false);
    (true, discord_fwd)
}

#[allow(clippy::too_many_arguments)]
fn build_discord_embed_payload(
    machine_id: &str,
    version: &str,
    trigger: &str,
    verdict: &ClassificationResult,
    game_name: &str,
    server_ip: &str,
    active_prov: &str,
    active_ep: &str,
    host_env: &HostEnvironmentSnapshot,
    tail_buckets: &[MicroBucket],
) -> serde_json::Value {
    let color = match verdict.root_cause_code.as_str() {
        "NOMINAL_FLOW_SNAPSHOT" => 3_447_003,
        "GAME_SERVER_TICK_FREEZE_OR_BURST" => 16_753_920,
        "WIRE_PACKET_LOSS_MICRO_DROP" => 15_105_570,
        "BACKBONE_NODE_ANOMALY" => 15_844_367,
        _ => 15_548_997,
    };

    let mini_slice = if tail_buckets.len() > 12 {
        &tail_buckets[tail_buckets.len() - 12..]
    } else {
        tail_buckets
    };
    let mut mini_tbl = String::from("T-ms |TX/RX| GAP |GW/ISP/GM|NIC_Mb|CPU|HTCH\n");
    for b in mini_slice {
        let lan_mb = b.nic_rx_kbps.saturating_add(b.nic_tx_kbps) as f32 / 1000.0;
        mini_tbl.push_str(&format!(
            "-{:>4}|{:>2}/{:<2}|{:>4} |{:>2}/{:>2}/{:<3} |{:>5.1}M|{:>2}%|{:>3}m\n",
            b.age_ms,
            b.tx_pkts.min(99),
            b.rx_pkts.min(99),
            b.rx_gap_ms.min(9999),
            b.gw_ms.unwrap_or(0).min(99),
            b.isp_hop_ms.unwrap_or(0).min(99),
            b.game_tun_ms.or(b.game_direct_ms).unwrap_or(0).min(999),
            lan_mb.min(999.9),
            b.sys_cpu_pct,
            b.sched_hitch_ms.min(999)
        ));
    }

    serde_json::json!({
        "username": "Slipstream Kara Kutu",
        "embeds": [{
            "title": format!("🎯 [Kara Kutu v3] {}", verdict.root_cause_tr),
            "description": format!("**Özet:** {}\n**Öneri/Aksiyon:** {}", verdict.summary_tr, verdict.recommended_fix_tr),
            "color": color,
            "fields": [
                {
                    "name": "🖥️ İstemci & Bağlantı",
                    "value": format!("`{machine_id}` • v{version} • **{}** ({}Mbps)\nTetik: `{trigger}` (Güven: **%{}**)", host_env.nic_media, host_env.nic_link_mbps, verdict.confidence_pct),
                    "inline": true
                },
                {
                    "name": "🎮 Oyun & Omurga",
                    "value": format!("**{game_name}** (`{server_ip}`)\nOmurga: **{}** (`{}`)", active_prov, if active_ep.is_empty() { "Doğrudan" } else { active_ep }),
                    "inline": true
                },
                {
                    "name": "📊 100ms 6-Katmanlı Çizelge (Tam Çekirdek Raporu TR-VPS'te)",
                    "value": format!("```text\n{}\n```", mini_tbl.trim()),
                    "inline": false
                }
            ],
            "footer": {
                "text": "Slipstream SmartLag v3.0 • Kernel ETW + Modem + İSS + TR-VPS Çapraz Doğrulama"
            }
        }]
    })
}

fn upload_discord_direct(webhook: &str, embed_payload: &serde_json::Value) -> bool {
    if !webhook.starts_with("https://") {
        return false;
    }
    let Ok(client) = reqwest::blocking::Client::builder()
        .user_agent("Slipstream-Blackbox/3.0")
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(6))
        .no_proxy()
        .build()
    else {
        return false;
    };
    let Ok(bytes) = serde_json::to_vec(embed_payload) else {
        return false;
    };
    client
        .post(webhook)
        .header("Content-Type", "application/json; charset=utf-8")
        .body(bytes)
        .send()
        .map(|r| r.status().is_success())
        .unwrap_or(false)
}

#[cfg(target_os = "windows")]
fn query_system_memory() -> (u32, u8) {
    #[repr(C)]
    struct MemoryStatusEx {
        dw_length: u32,
        dw_memory_load: u32,
        ull_total_phys: u64,
        ull_avail_phys: u64,
        ull_total_page_file: u64,
        ull_avail_page_file: u64,
        ull_total_virtual: u64,
        ull_avail_virtual: u64,
        ull_avail_extended_virtual: u64,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalMemoryStatusEx(lpBuffer: *mut MemoryStatusEx) -> i32;
    }

    let mut mem = MemoryStatusEx {
        dw_length: std::mem::size_of::<MemoryStatusEx>() as u32,
        dw_memory_load: 0,
        ull_total_phys: 0,
        ull_avail_phys: 0,
        ull_total_page_file: 0,
        ull_avail_page_file: 0,
        ull_total_virtual: 0,
        ull_avail_virtual: 0,
        ull_avail_extended_virtual: 0,
    };
    let ok = unsafe { GlobalMemoryStatusEx(&mut mem) };
    if ok != 0 {
        let avail_mb = (mem.ull_avail_phys / (1024 * 1024)).min(u32::MAX as u64) as u32;
        let load = mem.dw_memory_load.min(100) as u8;
        (avail_mb, load)
    } else {
        (0, 0)
    }
}

#[cfg(not(target_os = "windows"))]
fn query_system_memory() -> (u32, u8) {
    (8192, 40)
}

/// OS-managed Win32 `RegisterHotKey` loop for `Ctrl + F9`.
#[cfg(target_os = "windows")]
fn run_os_hotkey_loop(stop_flag: &AtomicBool, fired: &AtomicBool) {
    #[repr(C)]
    struct Point {
        x: i32,
        y: i32,
    }
    #[repr(C)]
    struct Msg {
        hwnd: isize,
        message: u32,
        w_param: usize,
        l_param: isize,
        time: u32,
        pt: Point,
        l_private: u32,
    }

    #[link(name = "user32")]
    extern "system" {
        fn RegisterHotKey(hWnd: isize, id: i32, fsModifiers: u32, vk: u32) -> i32;
        fn UnregisterHotKey(hWnd: isize, id: i32) -> i32;
        fn PeekMessageW(
            lpMsg: *mut Msg,
            hWnd: isize,
            wMsgFilterMin: u32,
            wMsgFilterMax: u32,
            wRemoveMsg: u32,
        ) -> i32;
    }

    const HOTKEY_ID: i32 = 0x534C;
    const MOD_CONTROL: u32 = 0x0002;
    const MOD_NOREPEAT: u32 = 0x4000;
    const VK_F9: u32 = 0x78;
    const WM_HOTKEY: u32 = 0x0312;
    const PM_REMOVE: u32 = 0x0001;

    let registered = unsafe { RegisterHotKey(0, HOTKEY_ID, MOD_CONTROL | MOD_NOREPEAT, VK_F9) } != 0;
    if !registered {
        return;
    }

    let mut msg = Msg {
        hwnd: 0,
        message: 0,
        w_param: 0,
        l_param: 0,
        time: 0,
        pt: Point { x: 0, y: 0 },
        l_private: 0,
    };

    while !stop_flag.load(Ordering::Acquire) {
        while unsafe { PeekMessageW(&mut msg, 0, WM_HOTKEY, WM_HOTKEY, PM_REMOVE) } != 0 {
            if msg.message == WM_HOTKEY && msg.w_param == HOTKEY_ID as usize {
                fired.store(true, Ordering::Release);
            }
        }
        thread::sleep(Duration::from_millis(75));
    }

    unsafe {
        UnregisterHotKey(0, HOTKEY_ID);
    }
}

#[cfg(not(target_os = "windows"))]
fn run_os_hotkey_loop(_stop_flag: &AtomicBool, _fired: &AtomicBool) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_input() -> WindowDiagnosticsInput {
        WindowDiagnosticsInput {
            trigger: "auto".into(),
            baseline_gw_ms: 1,
            max_gw_ms: Some(1),
            gw_probe_losses: 0,
            baseline_isp_ms: 12,
            max_isp_ms: Some(13),
            isp_probe_losses: 0,
            baseline_game_direct_ms: 54,
            max_game_direct_ms: Some(55),
            baseline_game_ms: 50,
            max_game_ms: Some(51),
            game_probe_losses: 0,
            max_rx_gap_ms: 40,
            max_rx_jitter_ms: 3,
            max_burst_q_kb: 0,
            max_nic_kbps: 1_200,
            total_nic_drops: 0,
            total_udp_errors: 0,
            total_tcp_retrans: 0,
            max_sys_cpu_pct: 32,
            cpu_throttled: false,
            max_sched_hitch_ms: 2,
            min_avail_ram_mb: 16_000,
            max_mem_load_pct: 38,
            robrun_anomalies: Vec::new(),
            ..Default::default()
        }
    }

    #[test]
    fn test_classifier_separates_all_six_layers_accurately() {
        // 1) Home Modem / Wi-Fi / LAN Saturation
        let mut gw_case = base_input();
        gw_case.max_gw_ms = Some(48);
        gw_case.max_isp_ms = Some(60);
        gw_case.max_game_ms = Some(98);
        let r_gw = classify_incident(&gw_case);
        assert_eq!(r_gw.root_cause_code, "LOCAL_MODEM_WIFI_OR_LAN_SATURATION");
        assert!(!r_gw.should_promote_standby);

        // 2) Kernel UDP Socket / NIC Hardware Drop
        let mut drop_case = base_input();
        drop_case.total_udp_errors = 3;
        let r_drop = classify_incident(&drop_case);
        assert_eq!(r_drop.root_cause_code, "KERNEL_SOCKET_OR_NIC_DROP");

        // 3) Local ISP Hop Bufferbloat (Gateway flat 1ms, ISP spiked +45ms)
        let mut isp_case = base_input();
        isp_case.max_isp_ms = Some(58);
        isp_case.max_game_ms = Some(96);
        let r_isp = classify_incident(&isp_case);
        assert_eq!(r_isp.root_cause_code, "LOCAL_ISP_HOP_CONGESTION_OR_BUFFERBLOAT");
        assert!(!r_isp.should_promote_standby);

        // 4) Backbone POP Anomaly (Gateway 1ms, ISP 13ms, Tunnel spiked to 95ms) -> promotes standby!
        let mut bb_case = base_input();
        bb_case.max_game_ms = Some(95);
        let r_bb = classify_incident(&bb_case);
        assert_eq!(r_bb.root_cause_code, "BACKBONE_NODE_ANOMALY");
        assert!(r_bb.should_promote_standby);

        // 5) Local PC CPU / OS Scheduler Hitch
        let mut pc_case = base_input();
        pc_case.max_sched_hitch_ms = 120;
        let r_pc = classify_incident(&pc_case);
        assert_eq!(r_pc.root_cause_code, "LOCAL_PC_CPU_OR_RAM_HITCH");

        // 6) Game Server Tick Freeze / Micro-Stutter / Burst (all network & OS layers flat!)
        let mut srv_case = base_input();
        srv_case.max_rx_gap_ms = 310;
        srv_case.max_burst_q_kb = 48;
        let r_srv = classify_incident(&srv_case);
        assert_eq!(r_srv.root_cause_code, "GAME_SERVER_TICK_FREEZE_OR_BURST");
        assert!(!r_srv.should_promote_standby);

        // 7) Wire / Tunnel Micro Packet Loss (e.g. 0.24% loss causing ENet rollback with <120ms gap!)
        let mut loss_case = base_input();
        loss_case.wg_estimated_loss_pct = 0.24;
        loss_case.tx_send_errors = 1;
        loss_case.tx_send_last_os_err = 10035;
        let r_loss = classify_incident(&loss_case);
        assert_eq!(r_loss.root_cause_code, "WIRE_PACKET_LOSS_MICRO_DROP");
        assert!(r_loss.summary_tr.contains("0.24"));
        assert!(r_loss.summary_tr.contains("10035"));

        // 7b) Stale 120s boringtun wg_estimated_loss_pct=0.26% when FEC recovered 100% in-window
        //     (`window_unrecovered_gaps == 0`) MUST NOT false-positive as WIRE_PACKET_LOSS_MICRO_DROP!
        let mut fec_clean_case = base_input();
        fec_clean_case.fec_enabled = true;
        fec_clean_case.fec_recovered_rx = 4;
        fec_clean_case.fec_reordered_rx = 2;
        fec_clean_case.window_unrecovered_gaps = 0;
        fec_clean_case.wg_estimated_loss_pct = 0.26;
        let r_fec_clean = classify_incident(&fec_clean_case);
        assert_eq!(r_fec_clean.root_cause_code, "NOMINAL_FLOW_SNAPSHOT");

        // 7c) Upstream Client InputTimeBuffer (56ms) Starvation (`max_tx_iat_ms >= 58ms`)
        let mut tx_starve = base_input();
        tx_starve.max_tx_iat_ms = 66;
        let r_starve = classify_incident(&tx_starve);
        assert_eq!(r_starve.root_cause_code, "UPSTREAM_INPUT_BUFFER_STARVATION");
        assert!(r_starve.summary_tr.contains("66ms"));

        // 8) Nominal Manual Snapshot (with transparent FEC recovery count when active)
        let mut clean = base_input();
        clean.fec_enabled = true;
        clean.fec_recovered_rx = 7;
        let r_ok = classify_incident(&clean);
        assert_eq!(r_ok.root_cause_code, "NOMINAL_FLOW_SNAPSHOT");
        assert!(r_ok.summary_tr.contains("7 kayıp paketi"));
    }

    #[test]
    fn test_rate_limiter_enforces_cooldown_and_hourly_cap() {
        let mut rl = RateLimitState::default();
        assert!(rl.allow_auto("rx_freeze", 1_000));
        assert!(!rl.allow_auto("rx_freeze", 1_030));
        assert!(rl.allow_auto("burst_flood", 1_030));
        assert!(rl.allow_auto("rx_freeze", 1_080));

        assert!(rl.allow_manual(2_000));
        assert!(!rl.allow_manual(2_002));
        assert!(rl.allow_manual(2_005));
    }

    #[test]
    fn test_rx_gap_zero_when_both_tx_and_rx_go_idle_together() {
        assert_eq!(compute_unanswered_rx_gap_ms(12, 1570, 1000, 1056), 0);
        assert_eq!(compute_unanswered_rx_gap_ms(18, 1570, 1520, 1040), 530);
        // Direct-routed game (0 Wintun TX packets) -> MUST report 0ms even with old Wintun timestamps
        assert_eq!(compute_unanswered_rx_gap_ms(0, 238_977, 238_950, 10_000), 0);
        // No Wintun RX ever seen (`last_rx_ms == 0`) -> MUST report 0ms (never 238,977ms!)
        assert_eq!(compute_unanswered_rx_gap_ms(25, 238_977, 238_950, 0), 0);
    }

    #[test]
    fn test_manual_captures_preserve_full_300_buckets_while_auto_stays_compact() {
        let ring = vec![MicroBucket::default(); 300];
        let (f_ui, u_ui) = select_report_windows(&ring, "manual_ui_capture");
        assert_eq!(f_ui.len(), 300);
        assert_eq!(u_ui.len(), 300);

        let (f_hk, u_hk) = select_report_windows(&ring, "user_hotkey_ctrl_f9");
        assert_eq!(f_hk.len(), 300);
        assert_eq!(u_hk.len(), 300);

        let (f_auto, u_auto) = select_report_windows(&ring, "rx_freeze_during_active_tx");
        assert_eq!(f_auto.len(), 80);
        assert_eq!(u_auto.len(), 100);
    }

    #[test]
    fn test_match_transition_grace_suppresses_for_8_seconds() {
        assert!(!is_in_match_transition_grace(10_000, 0));
        assert!(is_in_match_transition_grace(10_000, 18_000));
        assert!(is_in_match_transition_grace(17_999, 18_000));
        assert!(!is_in_match_transition_grace(18_000, 18_000));

        // Loading-screen jitter hits during grace MUST NOT accumulate into recent_2s_micro_gaps
        assert!(!should_record_micro_stutter_hit(true, true, 260, 60));
        // Real post-grace micro-stutter hits MUST record normally at/above thresholds (135ms / 45ms)
        assert!(should_record_micro_stutter_hit(false, true, 135, 5));
        assert!(should_record_micro_stutter_hit(false, true, 30, 45));
        assert!(!should_record_micro_stutter_hit(false, true, 134, 44));
        assert!(!should_record_micro_stutter_hit(false, false, 260, 60));
    }
}

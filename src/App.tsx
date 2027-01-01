import { useEffect, useState, useRef, useMemo } from "react";
import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import "./styles.css";
import logoSvg from "./assets/logo.svg";
import { translations, LANGUAGES, type LangCode, type Translations } from "./translations";
import { getReleaseHighlights } from "./releaseNotes";

type CustomPlatform = {
  id: string;
  name: string;
  category: "app" | "game";
  icon: string;
  domains: string[];
  exe_name?: string;
  exe_path?: string;
};

type ScannedApp = {
  id: string;
  name: string;
  exe_name: string;
  exe_path: string | null;
  category: "game" | "app";
  is_running: boolean;
  icon: string;
  domains: string[];
};

type Cfg = {
  isp: string;
  strategy: string | null;
  service_strategies?: Record<string, string>;
  enabled_apps: string[];
  custom_platforms: CustomPlatform[];
  custom_domains: string[];
  custom_exes: string[];
  manage_dns?: boolean;

  // System & Startup
  auto_start_pc: boolean;
  start_minimized: boolean;
  auto_connect: boolean;
  minimize_to_tray: boolean;
  hide_on_blur: boolean;
  sound_enabled?: boolean;

  // Advanced Network & Gaming
  doh_provider: string;
  gaming_mode: boolean;
  game_priority_boost?: boolean;
  auto_healing: boolean;
  auto_update?: boolean;
  process_detection_mode?: boolean;
  feedback_webhook?: string;
  app_defaults_version?: number;
  auto_send_diagnostics?: boolean;
  smart_lag_enabled?: boolean;
  smart_lag_robrun_only?: boolean;
  smart_lag_eu_lock?: boolean;
};

interface SystemIdentity {
  username: string;
  computer_name: string;
  machine_id: string;
  short_machine_id: string;
  os_info: string;
  app_version: string;
  is_portable: boolean;
}

type DomainSuggestionResult = {
  input: string;
  base_domain: string;
  display_name: string;
  suggestions: string[];
  explanation: string;
};

type AppProfile = {
  id: string;
  name: string;
  category: "app" | "game";
  tag: string;
  icon: string;
  domains: string[];
  exes?: string[];
  voice: boolean;
  probe: string;
};

type Catalog = {
  isps: { id: string; name: string; order?: string[] }[];
  apps: AppProfile[];
  strategies: { id: string; name: string }[];
};

type DohBenchmarkResult = {
  provider: string;
  name: string;
  latency: number | null;
};

type DiscordDiagnosis = {
  installed: boolean;
  patched: boolean;
  running: boolean;
  relay_ok: boolean;
};

type NetworkHealth = {
  proxy_clean: boolean;
  doh_ok: boolean;
  discord_relay_ok: boolean;
  windivert_driver_ok: boolean;
  active_doh_provider: string;
};

function playTone(type: "on" | "off" | "click" | "toggle") {
  invoke("play_sound", { sound: type }).catch(() => {});
}

type LatencyStats = {
  discord: number | null;
  discord_voice: number | null;
  cloudflare: number | null;
  google: number | null;
};

type RouteView = {
  subnet: string;
  role: string;
  via: string;
  direct_ms: number | null;
  tunnel_ms: number | null;
  loss_pct: number;
  pinned: boolean;
};

type BlackboxStatusView = {
  active: boolean;
  incidents_captured: number;
  last_incident_time: string | null;
  last_trigger: string | null;
  last_root_cause_code: string | null;
  last_root_cause_tr: string | null;
  last_summary_tr: string | null;
  last_confidence_pct: number;
  last_recommended_fix_tr: string | null;
  last_metrics_line: string | null;
  last_culprit_process: string | null;
  last_game_event_hint: string | null;
  bad_server_warning: string | null;
  trvps_synced: boolean;
  discord_synced: boolean;
  hotkey_hint: string;
};

type ServiceOptimizeResult = {
  id: string;
  name: string;
  host: string;
  direct_blocked: boolean;
  accessible: boolean;
  strategy_id: string | null;
  strategy_name: string | null;
  is_override: boolean;
  median_ms: number | null;
  jitter_ms: number | null;
};

type SmartLagStatus = {
  enabled: boolean;
  phase: string; // "off" | "standby" | "starting" | "active" | "direct-fallback" | "error"
  mode: string;  // "off" | "waiting-robrun" | "smart-backbone" | "direct-eu-shield"
  robrun_only: boolean;
  active_endpoint: string;
  active_provider: string;
  standby_provider: string | null;
  pop_ingress_ms: number | null;
  direct_ping_ms: number | null;
  smart_ping_ms: number | null;
  ping_saved_ms: number;
  jitter_ms: number | null;
  swap_pending: boolean;
  eu_lock_active: boolean;
  blocked_non_eu_packets: number;
  burst_absorbed_packets: number;
  current_region: string | null;
  detected_game: string | null;
  active_server_ip: string | null;
  server_region_label: string | null;
  server_is_non_eu: boolean;
  server_ping_icmp_blocked: boolean;
  high_ping_warning: string | null;
  heist_advisor_tip: string | null;
  routed_subnets_count: number;
  packets_accelerated: number;
  anti_stutter_active: boolean;
  fec_active: boolean;
  fec_recovered_packets: number;
  active_mtu: number;
  bg_shaper_active: boolean;
  bg_shaper_cap_mbps: number;
  bg_shaper_blocked_bursts: number;
  bg_shaper_dl_active: boolean;
  bg_shaper_dl_cap_mbps: number;
  bg_shaper_dl_blocked_bursts: number;
  storm_shield_active: boolean;
  auto_heal_count: number;
  last_auto_heal_action: string | null;
  interrupt_mod_state: string;
  robrun_tip: boolean;
  routes: RouteView[];
  blackbox: BlackboxStatusView;
  message: string;
};

const DEFAULT_BLACKBOX_STATUS: BlackboxStatusView = {
  active: false,
  incidents_captured: 0,
  last_incident_time: null,
  last_trigger: null,
  last_root_cause_code: null,
  last_root_cause_tr: null,
  last_summary_tr: null,
  last_confidence_pct: 0,
  last_recommended_fix_tr: null,
  last_metrics_line: null,
  last_culprit_process: null,
  last_game_event_hint: null,
  bad_server_warning: null,
  trvps_synced: false,
  discord_synced: false,
  hotkey_hint: "Ctrl+F9",
};

const DEFAULT_SMART_LAG_STATUS: SmartLagStatus = {
  enabled: false,
  phase: "off",
  mode: "off",
  robrun_only: false,
  active_endpoint: "",
  active_provider: "",
  standby_provider: null,
  pop_ingress_ms: null,
  direct_ping_ms: null,
  smart_ping_ms: null,
  ping_saved_ms: 0,
  jitter_ms: null,
  swap_pending: false,
  eu_lock_active: true,
  blocked_non_eu_packets: 0,
  burst_absorbed_packets: 0,
  current_region: null,
  detected_game: null,
  active_server_ip: null,
  server_region_label: null,
  server_is_non_eu: false,
  server_ping_icmp_blocked: false,
  high_ping_warning: null,
  heist_advisor_tip: null,
  routed_subnets_count: 0,
  packets_accelerated: 0,
  anti_stutter_active: false,
  fec_active: false,
  fec_recovered_packets: 0,
  active_mtu: 1280,
  bg_shaper_active: false,
  bg_shaper_cap_mbps: 8,
  bg_shaper_blocked_bursts: 0,
  bg_shaper_dl_active: false,
  bg_shaper_dl_cap_mbps: 22,
  bg_shaper_dl_blocked_bursts: 0,
  storm_shield_active: false,
  auto_heal_count: 0,
  last_auto_heal_action: null,
  interrupt_mod_state: "",
  robrun_tip: false,
  routes: [],
  blackbox: DEFAULT_BLACKBOX_STATUS,
  message: "",
};

function normalizeSmartLagStatus(raw: Partial<SmartLagStatus> | null | undefined): SmartLagStatus {
  if (!raw) return DEFAULT_SMART_LAG_STATUS;
  return {
    ...DEFAULT_SMART_LAG_STATUS,
    ...raw,
    robrun_only: Boolean(raw.robrun_only),
    active_provider: typeof raw.active_provider === "string" ? raw.active_provider : "",
    standby_provider: typeof raw.standby_provider === "string" ? raw.standby_provider : null,
    routes: Array.isArray(raw.routes) ? raw.routes : [],
    blackbox: raw.blackbox
      ? { ...DEFAULT_BLACKBOX_STATUS, ...raw.blackbox }
      : DEFAULT_BLACKBOX_STATUS,
    blocked_non_eu_packets: typeof raw.blocked_non_eu_packets === "number" ? raw.blocked_non_eu_packets : 0,
    burst_absorbed_packets: typeof raw.burst_absorbed_packets === "number" ? raw.burst_absorbed_packets : 0,
    ping_saved_ms: typeof raw.ping_saved_ms === "number" ? raw.ping_saved_ms : 0,
    routed_subnets_count: typeof raw.routed_subnets_count === "number" ? raw.routed_subnets_count : 0,
    packets_accelerated: typeof raw.packets_accelerated === "number" ? raw.packets_accelerated : 0,
    fec_active: Boolean(raw.fec_active),
    fec_recovered_packets: typeof raw.fec_recovered_packets === "number" ? raw.fec_recovered_packets : 0,
    active_mtu: typeof raw.active_mtu === "number" && raw.active_mtu > 0 ? raw.active_mtu : 1280,
    bg_shaper_active: Boolean(raw.bg_shaper_active),
    bg_shaper_cap_mbps:
      typeof raw.bg_shaper_cap_mbps === "number" && raw.bg_shaper_cap_mbps > 0
        ? raw.bg_shaper_cap_mbps
        : 8,
    bg_shaper_blocked_bursts:
      typeof raw.bg_shaper_blocked_bursts === "number" ? raw.bg_shaper_blocked_bursts : 0,
    bg_shaper_dl_active: Boolean(raw.bg_shaper_dl_active),
    bg_shaper_dl_cap_mbps:
      typeof raw.bg_shaper_dl_cap_mbps === "number" && raw.bg_shaper_dl_cap_mbps > 0
        ? raw.bg_shaper_dl_cap_mbps
        : 22,
    bg_shaper_dl_blocked_bursts:
      typeof raw.bg_shaper_dl_blocked_bursts === "number" ? raw.bg_shaper_dl_blocked_bursts : 0,
    storm_shield_active: Boolean(raw.storm_shield_active),
    auto_heal_count: typeof raw.auto_heal_count === "number" ? raw.auto_heal_count : 0,
    last_auto_heal_action:
      typeof raw.last_auto_heal_action === "string" ? raw.last_auto_heal_action : null,
    interrupt_mod_state: typeof raw.interrupt_mod_state === "string" ? raw.interrupt_mod_state : "",
    swap_pending: Boolean(raw.swap_pending),
    eu_lock_active: typeof raw.eu_lock_active === "boolean" ? raw.eu_lock_active : true,
    server_region_label: typeof raw.server_region_label === "string" ? raw.server_region_label : null,
    server_is_non_eu: Boolean(raw.server_is_non_eu),
    server_ping_icmp_blocked: Boolean(raw.server_ping_icmp_blocked),
    high_ping_warning: typeof raw.high_ping_warning === "string" ? raw.high_ping_warning : null,
    heist_advisor_tip: typeof raw.heist_advisor_tip === "string" ? raw.heist_advisor_tip : null,
    message: typeof raw.message === "string" ? raw.message : "",
  };
}

export default function App() {
  const [cat, setCat] = useState<Catalog | null>(null);
  const [cfg, setCfg] = useState<Cfg | null>(null);
  const [on, setOn] = useState(false);
  const [busy, setBusy] = useState(false);
  const [sendingDiag, setSendingDiag] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [log, setLog] = useState<string[]>([]);
  const [showLog, setShowLog] = useState(false);
  const [activeTab, setActiveTab] = useState<"services" | "settings" | "rules" | "preferences">("services");
  const [platformFilter, setPlatformFilter] = useState<"all" | "apps" | "games">("all");
  const [searchQuery, setSearchQuery] = useState("");

  const [lang, setLang] = useState<LangCode>(() => {
    try {
      const saved = localStorage.getItem("slipstream_lang") as LangCode;
      if (saved && LANGUAGES.some((l) => l.code === saved)) {
        return saved;
      }
      return "en";
    } catch {
      return "en";
    }
  });

  const isRtl = LANGUAGES.find((l) => l.code === lang)?.rtl ?? false;

  useEffect(() => {
    try {
      localStorage.setItem("slipstream_lang", lang);
    } catch {}
    if (typeof document !== "undefined") {
      document.documentElement.dir = isRtl ? "rtl" : "ltr";
      document.documentElement.lang = lang;
    }
  }, [lang, isRtl]);

  const t: Translations = translations[lang] || translations.en;

  // Appearance, Themes & Personalization
  type ThemeId = "cyber" | "erkek" | "amoled" | "emerald" | "crimson" | "violet" | "frost";

  const THEMES: { id: ThemeId; name: string; accent: string; bg: string; dot: string }[] = [
    { id: "cyber", name: t.theme_cyber, accent: "#6366f1", bg: "#0f1424", dot: "#6366f1" },
    { id: "erkek", name: t.theme_erkek, accent: "#f43f85", bg: "#170713", dot: "#f43f85" },
    { id: "amoled", name: t.theme_amoled, accent: "#3b82f6", bg: "#050505", dot: "#3b82f6" },
    { id: "emerald", name: t.theme_emerald, accent: "#10b981", bg: "#06150e", dot: "#10b981" },
    { id: "crimson", name: t.theme_crimson, accent: "#f43f5e", bg: "#16070a", dot: "#f43f5e" },
    { id: "violet", name: t.theme_violet, accent: "#a855f7", bg: "#12091f", dot: "#a855f7" },
    { id: "frost", name: t.theme_frost, accent: "#06b6d4", bg: "#07131d", dot: "#06b6d4" },
  ];

  const [theme, setTheme] = useState<ThemeId>(() => {
    try {
      return (localStorage.getItem("slipstream_theme") as ThemeId) || "cyber";
    } catch {
      return "cyber";
    }
  });

  const [prefSubTab, setPrefSubTab] = useState<"genel" | "gelismis" | "kisisellestir">("genel");

  const [cardDensity, setCardDensity] = useState<"comfortable" | "compact">(() => {
    try {
      return (localStorage.getItem("slipstream_density") as "comfortable" | "compact") || "compact";
    } catch {
      return "compact";
    }
  });

  const [ambientGlow, setAmbientGlow] = useState<boolean>(() => {
    try {
      const v = localStorage.getItem("slipstream_glow");
      return v === null ? true : v === "true";
    } catch {
      return true;
    }
  });

  // Sound effects default strictly OFF (synced with Rust Config.sound_enabled)
  const [soundEnabled, setSoundEnabled] = useState<boolean>(false);
  const soundEnabledRef = useRef<boolean>(false);
  useEffect(() => {
    soundEnabledRef.current = soundEnabled;
  }, [soundEnabled]);

  // SmartLag v2.1 State (off by default, lives at top of Gelişmiş & Performans)
  const [smartLag, setSmartLag] = useState<SmartLagStatus>(DEFAULT_SMART_LAG_STATUS);
  const [smartLagBusy, setSmartLagBusy] = useState(false);
  const [rescanBusy, setRescanBusy] = useState(false);
  const [euLockBusy, setEuLockBusy] = useState(false);
  const [robrunOnlyBusy, setRobrunOnlyBusy] = useState(false);
  const [blackboxBusy, setBlackboxBusy] = useState(false);
  const [showSmartLagRoutes, setShowSmartLagRoutes] = useState(false);
  const smartLagActionSeqRef = useRef(0);

  // Diagnostics & Benchmarks
  const [dohBenchmarks, setDohBenchmarks] = useState<DohBenchmarkResult[]>([]);
  const [discordDiag, setDiscordDiag] = useState<DiscordDiagnosis | null>(null);
  const [repairingDiscord, setRepairingDiscord] = useState(false);
  const [showHealthModal, setShowHealthModal] = useState(false);
  const [networkHealth, setNetworkHealth] = useState<NetworkHealth | null>(null);
  const [checkingHealth, setCheckingHealth] = useState(false);


  // Live Latency Radar
  const [latency, setLatency] = useState<LatencyStats>({
    discord: null,
    discord_voice: null,
    cloudflare: null,
    google: null,
  });

  // Custom domain in Tab 3
  const [domainDraft, setDomainDraft] = useState("");
  const [domainSuggestion, setDomainSuggestion] = useState<DomainSuggestionResult | null>(null);
  const [selectedSuggestions, setSelectedSuggestions] = useState<string[]>([]);
  const [showSuggestionModal, setShowSuggestionModal] = useState(false);
  const [suggestingDomain, setSuggestingDomain] = useState(false);

  // Portable & Live process detection
  const [isPortable, setIsPortable] = useState(false);
  const [detectedProcesses, setDetectedProcesses] = useState<string[]>([]);
  const [isWindowVisible, setIsWindowVisible] = useState<boolean>(!document.hidden);
  const lastUpdateAttemptRef = useRef<number>(0);
  const busyRef = useRef<boolean>(false);

  // Custom Language Picker dropdown
  const [isLangMenuOpen, setIsLangMenuOpen] = useState(false);
  const langMenuRef = useRef<HTMLDivElement>(null);

  // Add Platform Modal state
  const [showAddModal, setShowAddModal] = useState(false);
  const [addModalTab, setAddModalTab] = useState<"scan" | "manual">("scan");
  const [scannedApps, setScannedApps] = useState<ScannedApp[]>([]);
  const [loadingScannedApps, setLoadingScannedApps] = useState(false);
  const [scannedSearch, setScannedSearch] = useState("");
  const [scannedFilter, setScannedFilter] = useState<"all" | "games" | "apps" | "running" | "stopped">("all");
  const [addName, setAddName] = useState("");
  const [addCategory, setAddCategory] = useState<"app" | "game">("app");
  const [addUrl, setAddUrl] = useState("");
  const [addManualExe, setAddManualExe] = useState<{ name: string; path: string } | null>(null);
  const [manualDomainDraft, setManualDomainDraft] = useState("");
  const [manualExtraDomains, setManualExtraDomains] = useState<string[]>([]);
  const [excludedPreviewDomains, setExcludedPreviewDomains] = useState<string[]>([]);
  const [expandedPreview, setExpandedPreview] = useState<string[]>([]);
  const [modalAddedCount, setModalAddedCount] = useState(0);
  const scanSearchInputRef = useRef<HTMLInputElement>(null);

  const logContainerRef = useRef<HTMLDivElement>(null);
  const contentScrollRef = useRef<HTMLDivElement>(null);
  const windowFrameRef = useRef<HTMLDivElement>(null);
  const [autoTuneStage, setAutoTuneStage] = useState<number>(0);
  const [autoTuneSummary, setAutoTuneSummary] = useState<{
    strategyName: string;
    ispName: string | null;
    ispOrg: string | null;
    bestDnsName: string | null;
    bestDnsMs: number | null;
    medianMs: number | null;
    jitterMs: number | null;
    passedTargets: number;
    totalTargets: number;
    serviceResults: ServiceOptimizeResult[];
    overrideCount: number;
  } | null>(null);
  const prevNetworkKeyRef = useRef<string | null>(null);
  const skipNextAutoRestartRef = useRef<boolean>(false);

  // Update and EULA state
  const [updateInfo, setUpdateInfo] = useState<{
    has_update: boolean;
    current_version: string;
    latest_version: string;
    release_notes: string;
    download_url: string;
  } | null>(null);
  const [updating, setUpdating] = useState(false);
  const updatingRef = useRef(false);
  const [checkingUpdates, setCheckingUpdates] = useState(false);
  const [justUpdatedVersion, setJustUpdatedVersion] = useState<string | null>(null);
  const cfgRef = useRef<Cfg | null>(null);
  useEffect(() => {
    cfgRef.current = cfg;
  }, [cfg]);
  const [showEulaModal, setShowEulaModal] = useState(false);
  const [showReleaseNotesModal, setShowReleaseNotesModal] = useState(false);

  // Feedback & Discord Webhook State
  const [showFeedbackModal, setShowFeedbackModal] = useState(false);
  const [showClearAllConfirmModal, setShowClearAllConfirmModal] = useState(false);
  const [feedbackCategory, setFeedbackCategory] = useState<"bug" | "feature" | "general">("bug");
  const [feedbackSender, setFeedbackSender] = useState<string>(() => {
    try {
      return localStorage.getItem("slipstream_feedback_sender") || "";
    } catch {
      return "";
    }
  });
  const [feedbackMessage, setFeedbackMessage] = useState("");
  const [attachSysInfo, setAttachSysInfo] = useState(true);
  const [sendingFeedback, setSendingFeedback] = useState(false);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);
  const [systemIdentity, setSystemIdentity] = useState<SystemIdentity | null>(null);
  const [robloxCandidate, setRobloxCandidate] = useState<{
    place_id: string;
    job_id: string;
    ping_ms: number;
    fps: number;
    playing: number;
    max_players: number;
    eu_likely: boolean;
    total_open_scanned: number;
    message_tr: string;
  } | null>(null);
  const [robloxSearching, setRobloxSearching] = useState(false);
  const [robloxJoining, setRobloxJoining] = useState(false);
  const [robloxStatusMsg, setRobloxStatusMsg] = useState<string | null>(null);
  const [showBlackboxDetail, setShowBlackboxDetail] = useState(false);
  const lastSeenBbCountRef = useRef(0);

  useEffect(() => {
    const cnt = smartLag.blackbox.incidents_captured || 0;
    if (
      cnt > lastSeenBbCountRef.current &&
      smartLag.blackbox.last_root_cause_code &&
      smartLag.blackbox.last_root_cause_code !== "NOMINAL_FLOW_SNAPSHOT"
    ) {
      setShowBlackboxDetail(true);
    }
    lastSeenBbCountRef.current = cnt;
  }, [smartLag.blackbox.incidents_captured, smartLag.blackbox.last_root_cause_code]);

  async function handleFindRobloxEuServer() {
    if (robloxSearching || robloxJoining) return;
    setRobloxSearching(true);
    setRobloxStatusMsg(null);
    try {
      const cand = await invoke<NonNullable<typeof robloxCandidate>>("find_best_roblox_eu_server");
      setRobloxCandidate(cand);
      setRobloxStatusMsg(cand.message_tr);
    } catch (e) {
      setRobloxCandidate(null);
      setRobloxStatusMsg(String(e));
    } finally {
      setRobloxSearching(false);
    }
  }

  async function handleJoinRobloxServer(placeId: string, jobId: string) {
    if (robloxJoining) return;
    setRobloxJoining(true);
    try {
      await invoke<string>("join_roblox_server", { placeId, jobId });
      setRobloxStatusMsg(
        lang === "tr"
          ? "Roblox seçilen en düşük pingli sunucuya yönlendirildi."
          : "Roblox launched into the selected lowest-ping server."
      );
      setRobloxCandidate(null);
    } catch (e) {
      setRobloxStatusMsg(String(e));
    } finally {
      setRobloxJoining(false);
    }
  }

  useEffect(() => {
    if (showFeedbackModal) {
      invoke<SystemIdentity>("get_system_identity")
        .then((id) => setSystemIdentity(id))
        .catch(() => {});
      setFeedbackError(null);
    }
  }, [showFeedbackModal]);

  // Theme & Personalization synchronization
  useEffect(() => {
    try {
      document.documentElement.dataset.theme = theme;
      localStorage.setItem("slipstream_theme", theme);
    } catch {}
  }, [theme]);

  useEffect(() => {
    try {
      localStorage.setItem("slipstream_density", cardDensity);
    } catch {}
  }, [cardDensity]);

  useEffect(() => {
    try {
      localStorage.setItem("slipstream_glow", String(ambientGlow));
      if (ambientGlow) {
        document.documentElement.removeAttribute("data-glow");
      } else {
        document.documentElement.setAttribute("data-glow", "minimal");
      }
    } catch {}
  }, [ambientGlow]);

  useEffect(() => {
    try {
      localStorage.setItem("slipstream_sound", String(soundEnabled));
    } catch {}
  }, [soundEnabled]);

  useEffect(() => {
    if (!isLangMenuOpen) return;
    const handleClickOutside = (e: MouseEvent) => {
      if (langMenuRef.current && !langMenuRef.current.contains(e.target as Node)) {
        setIsLangMenuOpen(false);
      }
    };
    document.addEventListener("mousedown", handleClickOutside);
    return () => document.removeEventListener("mousedown", handleClickOutside);
  }, [isLangMenuOpen]);

  const getDisplayVersion = (rawVer?: string) => {
    const v = (rawVer || "0.9.0").replace(/^v/, "");
    const parts = v.split(/[.+]/);
    if (parts.length > 3) {
      return `${parts[0]}.${parts[1]}.${parts[2]}`;
    }
    return v;
  };

  // Auto-dismiss alerts
  useEffect(() => {
    if (err) {
      const timer = setTimeout(() => setErr(null), 5000);
      return () => clearTimeout(timer);
    }
  }, [err]);

  useEffect(() => {
    if (successMsg) {
      const timer = setTimeout(() => setSuccessMsg(null), 3500);
      return () => clearTimeout(timer);
    }
  }, [successMsg]);

  // Reset file dialog lock on window focus
  useEffect(() => {
    const handleFocus = () => {
      invoke("set_file_dialog_active", { active: false }).catch(() => {});
    };
    window.addEventListener("focus", handleFocus);
    return () => window.removeEventListener("focus", handleFocus);
  }, []);


  // Initial Load
  useEffect(() => {
    (async () => {
      try {
        const [c, loadedCfg, engineState] = await Promise.all([
          invoke<Catalog>("catalog"),
          invoke<Cfg>("load_config"),
          invoke<boolean>("is_engine_on"),
        ]);
        setCat(c);
        const initialCfg: Cfg = {
          ...loadedCfg,
          custom_platforms: loadedCfg.custom_platforms || [],
          auto_start_pc: loadedCfg.auto_start_pc ?? true,
          start_minimized: loadedCfg.start_minimized ?? true,
          auto_connect: loadedCfg.auto_connect ?? true,
          minimize_to_tray: loadedCfg.minimize_to_tray ?? true,
          hide_on_blur: loadedCfg.hide_on_blur ?? true,
          sound_enabled: loadedCfg.sound_enabled ?? false,
          doh_provider: loadedCfg.doh_provider || "cloudflare",
          gaming_mode: loadedCfg.gaming_mode ?? false,
          game_priority_boost: loadedCfg.game_priority_boost ?? false,
          auto_healing: loadedCfg.auto_healing ?? true,
          auto_update: loadedCfg.auto_update ?? true,
          process_detection_mode: loadedCfg.process_detection_mode ?? false,
          feedback_webhook: loadedCfg.feedback_webhook || "",
          app_defaults_version: loadedCfg.app_defaults_version ?? 7,
          auto_send_diagnostics: loadedCfg.auto_send_diagnostics ?? true,
          smart_lag_enabled: loadedCfg.smart_lag_enabled ?? false,
          smart_lag_robrun_only: loadedCfg.smart_lag_robrun_only ?? false,
          smart_lag_eu_lock: loadedCfg.smart_lag_eu_lock ?? true,
        };
        setCfg(initialCfg);
        setSoundEnabled(Boolean(initialCfg.sound_enabled));
        setOn(engineState);

        // Check if running in portable mode
        invoke<boolean>("is_portable").then(setIsPortable).catch(() => {});

        // Fetch initial active detected processes
        invoke<string[]>("get_detected_active_apps", { cfg: initialCfg })
          .then(setDetectedProcesses)
          .catch(() => {});

        // Check for updates on boot immediately with persistent cooldown protection
        invoke<{
          has_update: boolean;
          current_version: string;
          latest_version: string;
          release_notes: string;
          download_url: string;
        }>("check_for_updates")
          .then(async (info) => {
            setUpdateInfo(info);

            // Check if app was just updated to current_version
            try {
              const INSTALLED_VER_KEY = "slipstream_installed_version";
              const prevInstalledVer = localStorage.getItem(INSTALLED_VER_KEY);
              if (prevInstalledVer && prevInstalledVer !== info.current_version) {
                setJustUpdatedVersion(info.current_version);
              } else if (!prevInstalledVer) {
                localStorage.setItem(INSTALLED_VER_KEY, info.current_version);
              }
            } catch {}

            if (info.has_update) {
              if (initialCfg.auto_update && info.download_url) {
                // If auto_update is ON, check if user is playing a game before background update
                const isGameActive = await invoke<boolean>("is_game_running").catch(() => false);
                if (!isGameActive) {
                  const LAST_UPDATE_KEY = "slipstream_last_auto_update_ts";
                  const LAST_UPDATE_VER_KEY = "slipstream_last_auto_update_ver";
                  const lastAttempt = Number(localStorage.getItem(LAST_UPDATE_KEY) || "0");
                  const lastAttemptVer = localStorage.getItem(LAST_UPDATE_VER_KEY) || "";
                  const now = Date.now();

                  // Prevent infinite update loop:
                  // 1) Never auto-update to the same target version more than once within 2 hours
                  // 2) Never trigger auto-update within 30 minutes of any previous auto-update
                  const isSameVersionRecent = lastAttemptVer === info.latest_version && (now - lastAttempt < 2 * 60 * 60 * 1000);
                  const isRecentAttempt = (now - lastAttempt < 30 * 60 * 1000);

                  if (!isSameVersionRecent && !isRecentAttempt) {
                    localStorage.setItem(LAST_UPDATE_KEY, String(now));
                    localStorage.setItem(LAST_UPDATE_VER_KEY, info.latest_version);
                    handleApplyUpdate(info.download_url, true);
                  }
                }
              }
            }
          })
          .catch(() => {});
      } catch (e) {
        setErr(String(e));
      }
    })();

    const unlistenAutotune = listen<string>("autotune", (e) => {
      const msg = e.payload || "";
      if (msg.includes("Aşama 1/4")) setAutoTuneStage(1);
      else if (msg.includes("Aşama 2/4")) setAutoTuneStage(2);
      else if (msg.includes("Aşama 3/4")) setAutoTuneStage(3);
      else if (msg.includes("Aşama 4/4") || msg.includes("🏁") || msg.includes("🏆")) setAutoTuneStage(4);
      setLog((l) => [...l.slice(-40), msg]);
    });

    const unlistenWatchdog = listen<string>("watchdog_recovery", (e) => {
      setSuccessMsg(`🩺 ${e.payload}`);
    });

    const unlistenState = listen<boolean>("engine_state_changed", (e) => {
      setOn((prev) => {
        if (prev !== e.payload && soundEnabledRef.current && !busyRef.current) {
          playTone(e.payload ? "on" : "off");
        }
        return e.payload;
      });
    });

    const unlistenDns = listen("dns_flushed", () => {
      setSuccessMsg(t.suc_dnsFlushed);
    });

    const unlistenDetected = listen<string[]>("detected_processes_changed", (e) => {
      setDetectedProcesses(e.payload || []);
    });

    const unlistenAutoBypass = listen<string>("auto_bypass_recovered", (e) => {
      setSuccessMsg(e.payload);
    });

    const unlistenStrategy = listen<string>("strategy_changed", (e) => {
      // Backend already applied & restarted with this strategy; sync UI without triggering a duplicate start.
      skipNextAutoRestartRef.current = true;
      setCfg((prev) => (prev ? { ...prev, strategy: e.payload } : null));
    });

    const unlistenVis = listen<boolean>("app_window_visibility", (e) => {
      const vis = Boolean(e.payload);
      setIsWindowVisible(vis);
      if (vis) {
        document.documentElement.classList.remove("window-hidden");
      } else {
        document.documentElement.classList.add("window-hidden");
      }
    });

    const unlistenUpdateStatus = listen<string>("update_status", (e) => {
      const status = e.payload;
      if (status === "downloading" || status === "installing") {
        updatingRef.current = true;
        setUpdating(true);
      } else if (status === "idle" || status === "failed") {
        updatingRef.current = false;
        setUpdating(false);
      }
    });

    const onVisibilityChange = () => {
      const vis = !document.hidden;
      setIsWindowVisible(vis);
      if (vis) {
        document.documentElement.classList.remove("window-hidden");
      } else {
        document.documentElement.classList.add("window-hidden");
      }
    };
    document.addEventListener("visibilitychange", onVisibilityChange);

    // Sync initial visibility directly with backend window state
    invoke<boolean>("is_window_visible")
      .then((vis) => {
        setIsWindowVisible(vis);
        if (vis) {
          document.documentElement.classList.remove("window-hidden");
        } else {
          document.documentElement.classList.add("window-hidden");
        }
      })
      .catch(() => {});

    // Check initial Discord diagnosis
    invoke<DiscordDiagnosis>("diagnose_discord").then(setDiscordDiag).catch(() => {});

    // Periodic background update check (every 45 minutes)
    const periodicUpdateTimer = setInterval(async () => {
      try {
        const info = await invoke<{
          has_update: boolean;
          current_version: string;
          latest_version: string;
          release_notes: string;
          download_url: string;
        }>("check_for_updates");
        setUpdateInfo(info);
        if (info.has_update) {
          const autoUp = cfgRef.current?.auto_update ?? true;
          if (autoUp && info.download_url) {
            const isGameActive = await invoke<boolean>("is_game_running").catch(() => false);
            if (!isGameActive) {
              handleApplyUpdate(info.download_url, true);
            }
          }
        }
      } catch {}
    }, 45 * 60 * 1000);

    return () => {
      clearInterval(periodicUpdateTimer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      unlistenVis.then((f) => f());
      unlistenUpdateStatus.then((f) => f());
      unlistenAutotune.then((f) => f());
      unlistenWatchdog.then((f) => f());
      unlistenStrategy.then((f) => f());
      unlistenState.then((f) => f());
      unlistenDns.then((f) => f());
      unlistenDetected.then((f) => f());
      unlistenAutoBypass.then((f) => f());
    };
  }, []);

  // Latency Ping Radar - only checks once on window display, zero continuous polling
  useEffect(() => {
    if (!isWindowVisible) return;
    let active = true;
    const fetchLatency = async () => {
      try {
        const res = await invoke<LatencyStats>("check_latency");
        if (active) {
          setLatency(res);
        }
      } catch {
        // silent ping failure
      }
    };

    fetchLatency();
    return () => {
      active = false;
    };
  }, [on, isWindowVisible]);

  // Discord diagnosis polling - periodically refreshes status when viewing preferences
  useEffect(() => {
    if (!isWindowVisible || activeTab !== "preferences") return;
    let active = true;
    const pollDiag = async () => {
      try {
        const diag = await invoke<DiscordDiagnosis>("diagnose_discord");
        if (active) setDiscordDiag(diag);
      } catch {
        // silent
      }
    };
    pollDiag();
    const interval = setInterval(pollDiag, 1500);
    return () => {
      active = false;
      clearInterval(interval);
    };
  }, [activeTab, isWindowVisible]);

  useEffect(() => {
    if (showLog && logContainerRef.current) {
      // Scroll strictly the inner log box — NEVER use scrollIntoView() which scrolls
      // overflow:hidden parent containers (.window-frame / #root) and hides .titlebar/.tab-bar!
      logContainerRef.current.scrollTop = logContainerRef.current.scrollHeight;
    }
  }, [log, showLog]);

  useEffect(() => {
    if (windowFrameRef.current) {
      windowFrameRef.current.scrollTop = 0;
    }
    if (contentScrollRef.current) {
      contentScrollRef.current.scrollTop = 0;
    }
  }, [activeTab, prefSubTab]);

  // Auto-save configuration on change
  useEffect(() => {
    if (!cfg) return;
    invoke("save_config", { cfg });
    if (!on) {
      prevNetworkKeyRef.current = null;
      return;
    }
    const currentNetworkKey = JSON.stringify([
      cfg.isp,
      cfg.strategy,
      cfg.enabled_apps,
      cfg.custom_platforms,
      cfg.custom_domains,
      cfg.custom_exes,
      cfg.manage_dns,
      cfg.doh_provider,
      cfg.gaming_mode,
    ]);
    if (prevNetworkKeyRef.current === null) {
      prevNetworkKeyRef.current = currentNetworkKey;
      return;
    }
    if (prevNetworkKeyRef.current === currentNetworkKey) {
      return;
    }
    prevNetworkKeyRef.current = currentNetworkKey;
    if (skipNextAutoRestartRef.current) {
      skipNextAutoRestartRef.current = false;
      return;
    }
    const t = setTimeout(() => {
      invoke("start", { cfg }).catch((e) => setErr(String(e)));
    }, 400);
    return () => clearTimeout(t);
  }, [cfg, on]);

  // When adding URL or Platform Name, dynamically predict and expand domains
  useEffect(() => {
    const rawTarget = addUrl.trim() || addName.trim();
    if (!rawTarget) {
      setExpandedPreview([]);
      return;
    }
    const t = setTimeout(async () => {
      try {
        let res = await invoke<string[]>("expand_url", { raw: rawTarget });
        // If both addUrl and addName are provided and distinct, merge predictions
        if (addUrl.trim() && addName.trim() && addUrl.trim() !== addName.trim()) {
          try {
            const res2 = await invoke<string[]>("expand_url", { raw: addName.trim() });
            res = Array.from(new Set([...res, ...res2])).sort();
          } catch {}
        }
        setExpandedPreview(res);
      } catch {
        setExpandedPreview([]);
      }
    }, 200);
    return () => clearTimeout(t);
  }, [addUrl, addName]);

  // SmartLag live status polling (zero cost while window is hidden)
  useEffect(() => {
    if (!isWindowVisible) return;
    let alive = true;
    const poll = () => {
      const seqAtStart = smartLagActionSeqRef.current;
      invoke<SmartLagStatus>("get_smart_lag_status")
        .then((st) => {
          if (alive && st && seqAtStart === smartLagActionSeqRef.current) {
            setSmartLag(normalizeSmartLagStatus(st));
          }
        })
        .catch(() => {});
    };
    poll();
    const id = setInterval(poll, 2000);
    return () => {
      alive = false;
      clearInterval(id);
    };
  }, [isWindowVisible]);

  // Prevent hide-on-blur whenever ANY modal is open (fixes window vanishing/shrinking on Alt+Tab!)
  const anyModalOpen =
    showAddModal ||
    showHealthModal ||
    showEulaModal ||
    showSuggestionModal ||
    showReleaseNotesModal ||
    showFeedbackModal ||
    showClearAllConfirmModal;

  useEffect(() => {
    invoke("set_modal_open", { open: anyModalOpen }).catch(() => {});
  }, [anyModalOpen]);

  // Keep expanded window geometry strictly synchronized with showAddModal across visibility restores
  useEffect(() => {
    if (!isWindowVisible) return;
    invoke("set_window_expanded", { expanded: showAddModal }).catch(() => {});
  }, [showAddModal, isWindowVisible]);

  // Auto-scan installed/running apps & focus search bar immediately on opening Add Platform Studio
  useEffect(() => {
    if (showAddModal) {
      setModalAddedCount(0);
      if (scannedApps.length === 0 && !loadingScannedApps) {
        loadScannedApps();
      }
      const focusTimer = setTimeout(() => {
        scanSearchInputRef.current?.focus();
      }, 90);
      return () => clearTimeout(focusTimer);
    }
  }, [showAddModal]);

  useEffect(() => {
    function onKeyDown(e: KeyboardEvent) {
      if (e.key === "Escape") {
        if (showAddModal) setShowAddModal(false);
        else if (showHealthModal) setShowHealthModal(false);
        else if (showFeedbackModal) setShowFeedbackModal(false);
        else if (showSuggestionModal) setShowSuggestionModal(false);
        else if (showClearAllConfirmModal) setShowClearAllConfirmModal(false);
        else if (showReleaseNotesModal) setShowReleaseNotesModal(false);
        else if (showEulaModal) setShowEulaModal(false);
      }
    }
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [
    showAddModal,
    showHealthModal,
    showFeedbackModal,
    showSuggestionModal,
    showClearAllConfirmModal,
    showReleaseNotesModal,
    showEulaModal,
  ]);

  async function loadScannedApps() {
    setLoadingScannedApps(true);
    try {
      const list = await invoke<ScannedApp[]>("scan_apps");
      setScannedApps(list || []);
    } catch (e) {
      console.error("Failed to scan apps:", e);
    } finally {
      setLoadingScannedApps(false);
    }
  }

  const filteredScannedApps = useMemo(() => {
    const isAddedItem = (item: ScannedApp) => {
      const itemExeLower = item.exe_name.toLowerCase();
      return (
        Boolean(
          cfg?.custom_platforms.some(
            (cp) => cp.exe_name?.toLowerCase() === itemExeLower || cp.id === item.id
          )
        ) ||
        Boolean(
          cat?.apps.some(
            (ca) => ca.id === item.id || ca.exes?.some((e) => e.toLowerCase() === itemExeLower)
          )
        )
      );
    };

    return scannedApps
      .filter((a) => {
        if (scannedFilter === "games" && a.category !== "game") return false;
        if (scannedFilter === "apps" && a.category !== "app") return false;
        if (scannedFilter === "running" && !a.is_running) return false;
        if (scannedFilter === "stopped" && a.is_running) return false;
        if (scannedSearch.trim()) {
          const q = scannedSearch.toLowerCase();
          return a.name.toLowerCase().includes(q) || a.exe_name.toLowerCase().includes(q);
        }
        return true;
      })
      .sort((a, b) => {
        const aAdded = isAddedItem(a) ? 1 : 0;
        const bAdded = isAddedItem(b) ? 1 : 0;
        if (aAdded !== bAdded) return aAdded - bAdded;
        if (a.is_running !== b.is_running) return a.is_running ? -1 : 1;
        return a.name.localeCompare(b.name);
      });
  }, [scannedApps, scannedFilter, scannedSearch, cfg?.custom_platforms, cat?.apps]);

  const effectiveManualDomains = useMemo(() => {
    const excluded = new Set(excludedPreviewDomains);
    return Array.from(new Set([...expandedPreview, ...manualExtraDomains]))
      .filter((d) => !excluded.has(d))
      .sort();
  }, [expandedPreview, manualExtraDomains, excludedPreviewDomains]);

  const runningScannedCount = useMemo(() => scannedApps.filter((a) => a.is_running).length, [scannedApps]);
  const stoppedScannedCount = useMemo(() => scannedApps.filter((a) => !a.is_running).length, [scannedApps]);

  // Combine built-in apps and custom user platforms
  const allPlatforms = useMemo(() => {
    if (!cat || !cfg) return [];
    return [
      ...cat.apps.map((a) => ({
        id: a.id,
        name: a.name,
        category: a.category,
        tag: a.tag,
        icon: a.icon,
        domains: a.domains,
        probe: a.probe,
        isCustom: false,
        exe_name: undefined as string | undefined,
        exe_path: undefined as string | undefined,
      })),
      ...(cfg.custom_platforms || []).map((cp) => ({
        id: cp.id,
        name: cp.name,
        category: cp.category,
        tag: cp.exe_name ? cp.exe_name : t.customPlatformTag(cp.domains.length),
        icon: cp.icon || (cp.category === "game" ? "🎮" : "🌐"),
        domains: cp.domains,
        probe: cp.domains[0] ? `https://${cp.domains[0]}` : "https://google.com",
        isCustom: true,
        exe_name: cp.exe_name,
        exe_path: cp.exe_path,
      })),
    ];
  }, [cat, cfg]);

  const filteredPlatforms = useMemo(() => {
    const enabledSet = new Set(cfg?.enabled_apps || []);
    const detectedSet = new Set(cfg?.process_detection_mode ? detectedProcesses : []);
    return allPlatforms
      .filter((p) => {
        if (platformFilter === "apps" && p.category !== "app") return false;
        if (platformFilter === "games" && p.category !== "game") return false;
        if (searchQuery.trim()) {
          const q = searchQuery.toLowerCase();
          return p.name.toLowerCase().includes(q) || p.tag.toLowerCase().includes(q);
        }
        return true;
      })
      .sort((a, b) => {
        // Running process priority in 3. Yöntem
        const isADetected = detectedSet.has(a.id);
        const isBDetected = detectedSet.has(b.id);
        if (isADetected && !isBDetected) return -1;
        if (!isADetected && isBDetected) return 1;

        const isAEnabled = enabledSet.has(a.id);
        const isBEnabled = enabledSet.has(b.id);
        if (isAEnabled && !isBEnabled) return -1;
        if (!isAEnabled && isBEnabled) return 1;
        return 0;
      });
  }, [allPlatforms, platformFilter, searchQuery, cfg?.enabled_apps, cfg?.process_detection_mode, detectedProcesses]);

  if (!isWindowVisible) {
    return <div id="hibernation-sleep-node" style={{ display: "none" }} />;
  }

  if (!cat || !cfg) {
    return (
      <div className="window-frame" dir={isRtl ? "rtl" : "ltr"}>
        <div className="titlebar" data-tauri-drag-region>
          <div className="brand" data-tauri-drag-region>
            <img src={logoSvg} alt="Slipstream" className="brand-logo" />
            <div className="status-indicator busy" />
            <span className="brand-name" data-tauri-drag-region>{t.appName}</span>
            <span className="version-pill" title={t.versionPrefix(updateInfo?.current_version || "0.9.0")}>v{getDisplayVersion(updateInfo?.current_version)}</span>
          </div>
          <div className="window-controls">
            <button className="win-btn minimize" title={t.minimizeTitle} onClick={() => invoke("hide_window")}>
              <svg viewBox="0 0 10 10">
                <path d="M1 5h8" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
              </svg>
            </button>
          </div>
        </div>
        <div className="boot-container">
          <div className="spinner" />
          <p>{t.loadingText}</p>
          {err && (
            <p style={{ color: "#ff5252", fontSize: 11, padding: "0 16px", textAlign: "center" }}>
              {err}
            </p>
          )}
        </div>
      </div>
    );
  }

  const patch = (p: Partial<Cfg>) => {
    setCfg((prev) => (prev ? { ...prev, ...p } : null));
  };

  async function handleToggleSmartLag() {
    if (smartLagBusy) return;
    smartLagActionSeqRef.current += 1;
    setSmartLagBusy(true);
    setErr(null);
    const next = !smartLag.enabled;
    if (soundEnabled) playTone(next ? "on" : "off");
    try {
      const st = await invoke<SmartLagStatus>("toggle_smart_lag", { enable: next });
      const normalized = normalizeSmartLagStatus(st);
      setSmartLag(normalized);
      setCfg((prev) => (prev ? { ...prev, smart_lag_enabled: next } : prev));
      if (!normalized.enabled) {
        setShowSmartLagRoutes(false);
      }
      setSuccessMsg(
        next
          ? normalized.phase === "standby"
            ? (lang === "tr"
                ? "SmartLag hazır: ROB RUN açıldığında otomatik devreye girecek."
                : "SmartLag armed: will auto-activate when ROB RUN launches.")
            : (lang === "tr"
                ? "Akıllı Oyun & Ping Kalkanı aktif edildi!"
                : "SmartLag Ping & Stutter Shield enabled!")
          : (lang === "tr"
              ? "Akıllı Oyun & Ping Kalkanı kapatıldı."
              : "SmartLag Ping & Stutter Shield disabled.")
      );
    } catch (e: any) {
      setErr(String(e));
    } finally {
      setSmartLagBusy(false);
    }
  }

  async function handleReoptimizeSmartLag() {
    if (rescanBusy || smartLagBusy || !smartLag.enabled || smartLag.phase === "standby") return;
    smartLagActionSeqRef.current += 1;
    setRescanBusy(true);
    setErr(null);
    if (soundEnabled) playTone("click");
    try {
      const st = await invoke<SmartLagStatus>("reoptimize_smart_lag");
      const normalized = normalizeSmartLagStatus(st);
      setSmartLag(normalized);
      if (!normalized.swap_pending) {
        setSuccessMsg(
          lang === "tr"
            ? "Omurga düğümü kesintisiz optimize edildi."
            : "Backbone node seamlessly optimized."
        );
      }
    } catch (e: any) {
      setErr(String(e));
    } finally {
      setRescanBusy(false);
    }
  }

  async function handleToggleSmartLagEuLock() {
    if (euLockBusy) return;
    smartLagActionSeqRef.current += 1;
    const currentLock = smartLag.enabled
      ? smartLag.eu_lock_active
      : (cfg?.smart_lag_eu_lock ?? smartLag.eu_lock_active ?? true);
    const next = !currentLock;
    setEuLockBusy(true);
    setErr(null);
    if (soundEnabled) playTone("toggle");
    try {
      const st = await invoke<SmartLagStatus>("set_smart_lag_eu_lock", { enable: next });
      setSmartLag(normalizeSmartLagStatus(st));
      setCfg((prev) => (prev ? { ...prev, smart_lag_eu_lock: next } : prev));
    } catch (e: any) {
      setErr(String(e));
    } finally {
      setEuLockBusy(false);
    }
  }

  async function handleToggleSmartLagRobrunOnly() {
    if (robrunOnlyBusy) return;
    smartLagActionSeqRef.current += 1;
    const currentOnly = smartLag.enabled
      ? smartLag.robrun_only
      : (cfg?.smart_lag_robrun_only ?? smartLag.robrun_only ?? false);
    const next = !currentOnly;
    setRobrunOnlyBusy(true);
    setErr(null);
    if (soundEnabled) playTone("toggle");
    try {
      const st = await invoke<SmartLagStatus>("set_smart_lag_robrun_only", { enable: next });
      setSmartLag(normalizeSmartLagStatus(st));
      setCfg((prev) => (prev ? { ...prev, smart_lag_robrun_only: next } : prev));
    } catch (e: any) {
      setErr(String(e));
    } finally {
      setRobrunOnlyBusy(false);
    }
  }

  async function handleCaptureBlackbox() {
    if (blackboxBusy) return;
    setBlackboxBusy(true);
    setErr(null);
    if (soundEnabled) playTone("click");
    try {
      const st = await invoke<SmartLagStatus>("capture_smart_lag_blackbox", {
        note: "Kullanıcı arayüzden anlık Kara Kutu takılma kaydı gönderdi",
      });
      const normalized = normalizeSmartLagStatus(st);
      setSmartLag(normalized);
      const cause = normalized.blackbox.last_root_cause_tr;
      setSuccessMsg(
        lang === "tr"
          ? `Kara Kutu gönderildi (TR-VPS)${cause ? `: ${cause}` : ""}`
          : `Blackbox report uploaded (TR-VPS)${cause ? `: ${cause}` : ""}`
      );
    } catch (e: any) {
      setErr(String(e));
    } finally {
      setBlackboxBusy(false);
    }
  }

  const handleTabChange = (tab: "services" | "settings" | "rules" | "preferences") => {
    if (tab !== activeTab && soundEnabled) {
      playTone("click");
    }
    setActiveTab(tab);
  };

  const toggleApp = (id: string) => {
    if (soundEnabled) playTone("toggle");
    const list = cfg.enabled_apps.includes(id)
      ? cfg.enabled_apps.filter((x) => x !== id)
      : [...cfg.enabled_apps, id];
    patch({ enabled_apps: list });
  };

  const toggleSelectAll = (select: boolean) => {
    if (soundEnabled) playTone("click");
    if (select) {
      const allIds = [
        ...cat.apps.map((a) => a.id),
        ...cfg.custom_platforms.map((cp) => cp.id),
      ];
      patch({ enabled_apps: Array.from(new Set(allIds)) });
    } else {
      patch({ enabled_apps: [] });
    }
  };


  async function handleToggleAutostart() {
    if (soundEnabled) playTone("toggle");
    if (!cfg) return;
    const newVal = !cfg.auto_start_pc;
    try {
      await invoke("set_autostart", { enable: newVal });
      patch({ auto_start_pc: newVal });
      setSuccessMsg(
        newVal
          ? t.suc_startupAdded
          : t.suc_startupRemoved
      );
    } catch (e) {
      setErr(t.err_startupFailed(String(e)));
    }
  }

  async function handleRepairDiscord() {
    setRepairingDiscord(true);
    setErr(null);
    try {
      await invoke("repair_discord");
      setSuccessMsg(t.suc_discordRepaired);
      // Fast polling after repair to immediately catch the spawned Discord process
      for (let i = 0; i < 6; i++) {
        const diag = await invoke<DiscordDiagnosis>("diagnose_discord");
        setDiscordDiag(diag);
        if (diag.running) break;
        await new Promise((r) => setTimeout(r, 500));
      }
    } catch (e) {
      setErr(t.err_discordFailed(String(e)));
    } finally {
      setRepairingDiscord(false);
    }
  }

  async function handleRunHealthCheck() {
    setCheckingHealth(true);
    setShowHealthModal(true);
    try {
      const res = await invoke<NetworkHealth>("check_network_health", {
        provider: cfg?.doh_provider || "cloudflare",
      });
      setNetworkHealth(res);
    } catch (e) {
      setErr(t.err_healthFailed(String(e)));
    }
    setCheckingHealth(false);
  }

  async function handlePower() {
    setBusy(true);
    busyRef.current = true;
    setErr(null);
    setSuccessMsg(null);
    const nextState = !on;
    if (soundEnabled) {
      playTone(nextState ? "on" : "off");
    }
    // Instant optimistic update in 0ms
    setOn(nextState);
    try {
      if (on) {
        await invoke("stop");
      } else {
        await invoke("start", { cfg });
      }
    } catch (e) {
      setErr(String(e));
      setOn(!nextState);
    }
    setBusy(false);
    setTimeout(() => {
      busyRef.current = false;
    }, 600);
  }

  async function handleAutoTune() {
    if (busy || !cfg) return;
    setBusy(true);
    busyRef.current = true;
    setAutoTuneStage(1);
    setErr(null);
    setSuccessMsg(null);
    setAutoTuneSummary(null);
    setLog([]);
    try {
      const res = await invoke<{
        best_strategy: string | null;
        best_strategy_name: string | null;
        detected_isp: string | null;
        detected_isp_name: string | null;
        detected_isp_org: string | null;
        best_dns: string | null;
        best_dns_name: string | null;
        best_dns_ms: number | null;
        dns_results: DohBenchmarkResult[];
        median_ms: number | null;
        jitter_ms: number | null;
        passed_targets: number;
        total_targets: number;
        service_results: ServiceOptimizeResult[];
        service_strategies: Record<string, string>;
      }>("autotune", { cfg });

      if (Array.isArray(res?.dns_results) && res.dns_results.length > 0) {
        setDohBenchmarks(res.dns_results);
      }

      if (res && res.best_strategy) {
        // Backend already applied & persisted ISP + DoH + global & per-service strategies cleanly
        skipNextAutoRestartRef.current = true;
        const nextPatch: Partial<Cfg> = {
          strategy: res.best_strategy,
          service_strategies: res.service_strategies || {},
        };
        if (res.detected_isp) {
          nextPatch.isp = res.detected_isp;
        }
        if (res.best_dns) {
          nextPatch.doh_provider = res.best_dns;
        }
        patch(nextPatch);
        setOn(true);

        const stratLabel =
          res.best_strategy_name ||
          cat?.strategies.find((s) => s.id === res.best_strategy)?.name ||
          res.best_strategy;
        const ovCount = Object.keys(res.service_strategies || {}).length;
        setAutoTuneSummary({
          strategyName: stratLabel,
          ispName: res.detected_isp_name,
          ispOrg: res.detected_isp_org,
          bestDnsName: res.best_dns_name,
          bestDnsMs: res.best_dns_ms,
          medianMs: res.median_ms,
          jitterMs: res.jitter_ms,
          passedTargets: res.passed_targets,
          totalTargets: res.total_targets,
          serviceResults: Array.isArray(res.service_results) ? res.service_results : [],
          overrideCount: ovCount,
        });
        const suffix =
          res.median_ms !== null ? `${stratLabel} (${res.median_ms}ms)` : stratLabel;
        setSuccessMsg(t.suc_bestStrategy(suffix));
      } else {
        setAutoTuneSummary({
          strategyName: lang === "tr" ? "Uygun strateji bulunamadı" : "No working strategy found",
          ispName: res?.detected_isp_name || null,
          ispOrg: res?.detected_isp_org || null,
          bestDnsName: res?.best_dns_name || null,
          bestDnsMs: res?.best_dns_ms ?? null,
          medianMs: null,
          jitterMs: null,
          passedTargets: 0,
          totalTargets: res?.total_targets || 0,
          serviceResults: Array.isArray(res?.service_results) ? res.service_results : [],
          overrideCount: 0,
        });
        setErr(t.suc_noStrategy);
      }
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
      setAutoTuneStage(0);
      setTimeout(() => {
        busyRef.current = false;
      }, 500);
    }
  }

  async function handleAddScannedApp(app: ScannedApp) {
    if (!cfg) return;

    const id = "custom_" + app.exe_name.toLowerCase().replace(/[^a-z0-9]/g, "_");

    if (cfg.custom_platforms.some((p) => p.id === id || p.exe_name?.toLowerCase() === app.exe_name.toLowerCase())) {
      setErr(t.err_alreadyAdded(app.name));
      return;
    }

    // Intelligently predict and expand domains in background using app name & exe name
    let generatedDomains: string[] = [];
    try {
      const fromExe = await invoke<string[]>("expand_url", { raw: app.exe_name });
      const fromName = await invoke<string[]>("expand_url", { raw: app.name });
      generatedDomains = Array.from(new Set([...(app.domains || []), ...fromExe, ...fromName])).sort();
    } catch {
      generatedDomains = app.domains || [];
    }

    if (generatedDomains.length === 0) {
      const fallback = app.name.toLowerCase().replace(/[^a-z0-9]/g, "") + ".com";
      generatedDomains = [fallback];
    }

    const newPlatform: CustomPlatform = {
      id,
      name: app.name,
      category: app.category as "app" | "game",
      icon: app.icon || (app.category === "game" ? "🎮" : "📱"),
      exe_name: app.exe_name,
      exe_path: app.exe_path || undefined,
      domains: generatedDomains,
    };

    const nextExes = [...(cfg.custom_exes || [])];
    if (!nextExes.some((x) => x.toLowerCase() === app.exe_name.toLowerCase())) {
      nextExes.push(app.exe_name);
    }

    patch({
      custom_platforms: [...(cfg.custom_platforms || []), newPlatform],
      custom_exes: nextExes,
      enabled_apps: [...(cfg.enabled_apps || []), id],
    });

    if (soundEnabled) playTone("toggle");
    setModalAddedCount((c) => c + 1);
    setSuccessMsg(t.suc_addedWithDomains(app.name, generatedDomains.length));
  }

  async function handlePickManualExe() {
    try {
      const pickedPath = await invoke<string | null>("pick_exe_file");
      if (!pickedPath) return;
      const normalized = pickedPath.replace(/\\/g, "/");
      const exeName = normalized.split("/").pop() || "app.exe";
      const baseName = exeName.replace(/\.exe$/i, "");
      setAddManualExe({ name: exeName, path: pickedPath });
      if (!addName.trim()) {
        setAddName(baseName);
      }
      const isLauncher = /steam|epic|riot|battle\.net|ea|origin|ubisoft|galaxy/i.test(exeName) && /launcher|client|services|helper|steam\.exe/i.test(exeName);
      const isGame = !isLauncher && /game|play|valve|craft|sim|strike|auto|combat|racing/i.test(pickedPath);
      setAddCategory(isGame ? "game" : "app");
    } catch (e) {
      setErr(t.err_fileNotFound(String(e)));
    }
  }

  async function handlePickExeFile() {
    try {
      const pickedPath = await invoke<string | null>("pick_exe_file");
      if (!pickedPath) return;

      const normalized = pickedPath.replace(/\\/g, "/");
      const exeName = normalized.split("/").pop() || "app.exe";
      const baseName = exeName.replace(/\.exe$/i, "");

      // Classify store launchers (Steam, Epic, Riot, etc.) as 'app' rather than 'game'
      const isLauncher = /steam|epic|riot|battle\.net|ea|origin|ubisoft|galaxy/i.test(exeName) && /launcher|client|services|helper|steam\.exe/i.test(exeName);
      const isGame = !isLauncher && /game|play|valve|craft|sim|strike|auto|combat|racing/i.test(pickedPath);
      const category: "app" | "game" = isGame ? "game" : "app";
      const icon = isGame ? "🎮" : "📱";
      const id = "custom_" + exeName.toLowerCase().replace(/[^a-z0-9]/g, "_");

      if (cfg?.custom_platforms.some((p) => p.id === id || p.exe_name?.toLowerCase() === exeName.toLowerCase())) {
        setErr(t.err_alreadyAdded(baseName));
        return;
      }

      // Intelligently predict and expand domains in background
      let generatedDomains: string[] = [];
      try {
        const fromExe = await invoke<string[]>("expand_url", { raw: exeName });
        const fromBase = await invoke<string[]>("expand_url", { raw: baseName });
        generatedDomains = Array.from(new Set([...fromExe, ...fromBase])).sort();
      } catch {
        generatedDomains = [];
      }
      if (generatedDomains.length === 0) {
        generatedDomains = [baseName.toLowerCase().replace(/[^a-z0-9]/g, "") + ".com"];
      }

      const newPlatform: CustomPlatform = {
        id,
        name: baseName,
        category,
        icon,
        exe_name: exeName,
        exe_path: pickedPath,
        domains: generatedDomains,
      };

      const nextExes = [...(cfg?.custom_exes || [])];
      if (!nextExes.some((x) => x.toLowerCase() === exeName.toLowerCase())) {
        nextExes.push(exeName);
      }

      patch({
        custom_platforms: [...(cfg?.custom_platforms || []), newPlatform],
        custom_exes: nextExes,
        enabled_apps: [...(cfg?.enabled_apps || []), id],
      });

      if (soundEnabled) playTone("toggle");
      setModalAddedCount((c) => c + 1);
      setSuccessMsg(t.suc_addedWithDomains(baseName, generatedDomains.length));
    } catch (e) {
      setErr(t.err_fileNotFound(String(e)));
    }
  }

  async function handleQuitApp() {
    try {
      await invoke("close_app");
    } catch {}
  }

  async function handleSaveCustomPlatform() {
    const name = addName.trim();
    const rawTarget = addUrl.trim() || name || addManualExe?.name || "";
    if (!name && !rawTarget && effectiveManualDomains.length === 0) {
      setErr(t.err_invalidInput);
      return;
    }

    const displayName =
      name ||
      addManualExe?.name.replace(/\.exe$/i, "") ||
      rawTarget.replace(/^https?:\/\//i, "").split(/[\/?#]/)[0];

    let finalDomains = effectiveManualDomains;
    if (finalDomains.length === 0 && rawTarget) {
      try {
        finalDomains = await invoke<string[]>("expand_url", { raw: rawTarget });
      } catch {
        finalDomains = [];
      }
    }
    if (finalDomains.length === 0) {
      finalDomains = [displayName.toLowerCase().replace(/[^a-z0-9]/g, "") + ".com"];
    }

    const id = "custom_" + Date.now().toString(36);
    const icon = addCategory === "game" ? "🎮" : addManualExe ? "📱" : "🌐";
    const newPlatform: CustomPlatform = {
      id,
      name: displayName,
      category: addCategory,
      icon,
      exe_name: addManualExe?.name,
      exe_path: addManualExe?.path,
      domains: finalDomains,
    };

    const nextExes = [...(cfg?.custom_exes || [])];
    if (addManualExe && !nextExes.some((x) => x.toLowerCase() === addManualExe.name.toLowerCase())) {
      nextExes.push(addManualExe.name);
    }

    patch({
      custom_platforms: [...(cfg?.custom_platforms || []), newPlatform],
      custom_exes: nextExes,
      enabled_apps: [...(cfg?.enabled_apps || []), id],
    });

    if (soundEnabled) playTone("toggle");
    setAddName("");
    setAddUrl("");
    setAddManualExe(null);
    setManualDomainDraft("");
    setManualExtraDomains([]);
    setExcludedPreviewDomains([]);
    setExpandedPreview([]);
    setModalAddedCount((c) => c + 1);
    setSuccessMsg(t.suc_addedWithDomains(displayName, finalDomains.length));
  }

  async function handleRestartDiscord() {
    try {
      await invoke("restart_discord");
      setSuccessMsg(t.suc_discordRestarting);
    } catch (e) {
      setErr(t.err_discordRestartFailed(String(e)));
    }
  }



  async function handleFlushDns() {
    try {
      await invoke("flush_dns_cache");
      setSuccessMsg(t.suc_dnsFlush);
    } catch (e) {
      setErr(t.err_dnsFlushFailed(String(e)));
    }
  }

  async function handleResetAdapterDns() {
    try {
      await invoke("reset_dns");
      setSuccessMsg(t.suc_adapterReset);
    } catch (e) {
      setErr(t.err_adapterFailed(String(e)));
    }
  }

  async function handleCheckUpdates(manual: boolean = false) {
    if (manual) setCheckingUpdates(true);
    try {
      const info = await invoke<{
        has_update: boolean;
        current_version: string;
        latest_version: string;
        release_notes: string;
        download_url: string;
      }>("check_for_updates");
      setUpdateInfo(info);
      if (info.has_update) {
        if (cfg?.auto_update && info.download_url) {
          const isGame = await invoke<boolean>("is_game_running").catch(() => false);
          if (!isGame) {
            handleApplyUpdate(info.download_url, true);
          }
        } else if (manual) {
          setSuccessMsg(t.suc_updateFound(info.latest_version));
        }
      } else if (manual) {
        setSuccessMsg(t.suc_upToDate(info.current_version));
      }
    } catch {
      if (manual) setErr(t.err_updateServerUnreachable);
    }
    if (manual) setCheckingUpdates(false);
  }

  async function handleApplyUpdate(downloadUrl?: string, silent: boolean = false) {
    if (updatingRef.current) return;
    let url = downloadUrl || updateInfo?.download_url;
    if (!url) {
      try {
        const info = await invoke<{
          has_update: boolean;
          current_version: string;
          latest_version: string;
          release_notes: string;
          download_url: string;
        }>("check_for_updates");
        setUpdateInfo(info);
        if (info.download_url) {
          url = info.download_url;
        }
      } catch {}
    }
    if (!url) return;
    const now = Date.now();
    lastUpdateAttemptRef.current = now;
    try {
      localStorage.setItem("slipstream_last_auto_update_ts", String(now));
      if (updateInfo?.latest_version) {
        localStorage.setItem("slipstream_last_auto_update_ver", updateInfo.latest_version);
      }
    } catch {}
    updatingRef.current = true;
    setUpdating(true);
    if (!silent) {
      setSuccessMsg(t.suc_updatingNotice);
    }
    try {
      await invoke("apply_update", { downloadUrl: url });
    } catch (e) {
      if (!silent) {
        setErr(t.err_updateFailed(String(e)));
      }
      setUpdating(false);
      updatingRef.current = false;
    }
  }

  async function handleSendFeedback() {
    const trimmedMsg = feedbackMessage.trim();
    if (!trimmedMsg) {
      setFeedbackError(t.feedbackEmptyMsgErr);
      return;
    }
    setSendingFeedback(true);
    setFeedbackError(null);

    if (feedbackSender.trim()) {
      try {
        localStorage.setItem("slipstream_feedback_sender", feedbackSender.trim());
      } catch {}
    }

    try {
      await invoke("send_discord_feedback", {
        payload: {
          category: feedbackCategory,
          sender: feedbackSender.trim(),
          message: trimmedMsg,
          attach_sys_info: attachSysInfo,
          custom_webhook: null,
        },
      });

      setFeedbackMessage("");
      setShowFeedbackModal(false);
      if (soundEnabled) playTone("click");
      setSuccessMsg(t.feedbackSuccessToast);
    } catch (err: any) {
      setFeedbackError(typeof err === "string" ? err : String(err));
    } finally {
      setSendingFeedback(false);
    }
  }

  function removeCustomPlatform(id: string) {
    if (!cfg) return;
    const removed = cfg.custom_platforms.find((p) => p.id === id);
    const removedExe = removed?.exe_name?.toLowerCase();
    patch({
      custom_platforms: cfg.custom_platforms.filter((p) => p.id !== id),
      custom_exes: removedExe
        ? (cfg.custom_exes || []).filter((x) => x.toLowerCase() !== removedExe)
        : cfg.custom_exes,
      enabled_apps: cfg.enabled_apps.filter((x) => x !== id),
    });
  }

  async function handleAddDomain() {
    const v = domainDraft.trim();
    if (!v || !cfg) return;
    setSuggestingDomain(true);
    try {
      const res = await invoke<DomainSuggestionResult>("suggest_related_domains", { domain: v });
      if (res && res.suggestions && res.suggestions.length > 1) {
        setDomainSuggestion(res);
        setSelectedSuggestions(res.suggestions);
        setShowSuggestionModal(true);
      } else {
        const toAdd = res?.base_domain || v;
        patch({
          custom_domains: Array.from(new Set([...cfg.custom_domains, toAdd])),
        });
        setDomainDraft("");
        setSuccessMsg(t.suc_domainAdded(toAdd));
      }
    } catch {
      patch({
        custom_domains: Array.from(new Set([...cfg.custom_domains, v])),
      });
      setDomainDraft("");
      setSuccessMsg(t.suc_domainAdded(v));
    }
    setSuggestingDomain(false);
  }

  function addRule() {
    handleAddDomain();
  }

  function handleConfirmSuggestions(selectedOnly: boolean = false) {
    if (!cfg || !domainSuggestion) return;
    const toAdd = selectedOnly ? [domainSuggestion.base_domain] : selectedSuggestions;
    patch({
      custom_domains: Array.from(new Set([...cfg.custom_domains, ...toAdd])),
    });
    setSuccessMsg(
      selectedOnly
        ? t.suc_domainAdded(domainSuggestion.base_domain)
        : t.suc_suggestionsAdded(domainSuggestion.display_name, toAdd.length)
    );
    setDomainDraft("");
    setShowSuggestionModal(false);
    setDomainSuggestion(null);
  }

  function removeRule(domain: string) {
    if (!cfg) return;
    patch({
      custom_domains: cfg.custom_domains.filter((x) => x !== domain),
    });
  }

  function clearAllCustomDomains() {
    if (!cfg || cfg.custom_domains.length === 0) return;
    if (soundEnabled) playTone("click");
    setShowClearAllConfirmModal(true);
  }

  function handleConfirmClearAllDomains() {
    if (!cfg) return;
    if (soundEnabled) playTone("toggle");
    patch({ custom_domains: [] });
    setShowClearAllConfirmModal(false);
    setSuccessMsg(t.suc_allCustomDomainsCleared);
  }


  const appCount = allPlatforms.filter((p) => p.category === "app").length;
  const gameCount = allPlatforms.filter((p) => p.category === "game").length;

  const activeIspDefaultStrategyId =
    cat.isps.find((i) => i.id === cfg.isp)?.order?.[0] || "fake-split-ttl4";
  const effectiveStrategyId = cfg.strategy || activeIspDefaultStrategyId;
  const currentStrategy =
    cat.strategies.find((s) => s.id === effectiveStrategyId)?.name ||
    t.defaultStrategyName;

  return (
    <div ref={windowFrameRef} className="window-frame" dir={isRtl ? "rtl" : "ltr"}>
      {/* Title Bar for System Tray Flyout */}
      <div className="titlebar" data-tauri-drag-region>
        <div className="brand" data-tauri-drag-region>
          <img src={logoSvg} alt="Slipstream" className="brand-logo" />
          <div className={`status-indicator ${busy ? "busy" : on ? "active" : "inactive"}`} />
          <span className="brand-name" data-tauri-drag-region>{t.appName}</span>
          <span className="version-pill" title={t.versionPrefix(updateInfo?.current_version || "0.9.0")}>v{getDisplayVersion(updateInfo?.current_version)}</span>
        </div>
        <div className="window-controls">
          <button
            type="button"
            className="win-btn feedback"
            title={t.feedbackBtnTitle}
            onClick={() => {
              if (soundEnabled) playTone("click");
              setShowFeedbackModal(true);
            }}
          >
            💬
          </button>
          <button
            className="win-btn minimize"
            title={t.minimizeTitle}
            onClick={() => invoke("hide_window")}
          >
            <svg viewBox="0 0 10 10">
              <path d="M1 5h8" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
            </svg>
          </button>
        </div>
      </div>

      {/* Pinned Top Shell: Update Banners + Primary Tab Navigation (NEVER scrolls out of view) */}
      <div className="top-nav-shell">
        {justUpdatedVersion && (
          <div className="update-success-banner">
            <div className="update-success-left">
              <span className="update-success-icon">🎉</span>
              <div className="update-success-text-col">
                <span className="update-success-title">
                  {lang === "tr" ? "Slipstream Güncellendi!" : "Slipstream Updated!"}
                </span>
                <span className="update-success-desc">
                  {lang === "tr"
                    ? `Uygulama başarıyla v${justUpdatedVersion} sürümüne güncellendi.`
                    : `App successfully updated to v${justUpdatedVersion}.`}
                </span>
              </div>
            </div>
            <div className="update-success-actions">
              <button
                type="button"
                className="update-notes-btn"
                onClick={() => setShowReleaseNotesModal(true)}
              >
                {lang === "tr" ? "Yenilikler" : "What's New"}
              </button>
              <button
                type="button"
                className="update-success-close-btn"
                title={lang === "tr" ? "Bildirimi Kapat" : "Close Notification"}
                onClick={() => {
                  try {
                    localStorage.setItem("slipstream_installed_version", justUpdatedVersion);
                  } catch {}
                  setJustUpdatedVersion(null);
                }}
              >
                ✕
              </button>
            </div>
          </div>
        )}

        {updateInfo?.has_update && (
          <div className="update-banner">
            <div className="update-content">
              <div className="update-header-row">
                <span className={`update-badge ${updating ? "updating" : ""}`}>
                  {updating
                    ? (lang === "tr" ? "⚡ GÜNCELLENİYOR" : "⚡ UPDATING")
                    : (lang === "tr" ? "⚡ YENİ SÜRÜM" : "⚡ NEW VERSION")}
                </span>
                <span className="update-version-tag">v{updateInfo.latest_version}</span>
              </div>
              <div className="update-summary-row">
                <span className="update-compact-desc">
                  {updating
                    ? (lang === "tr" ? "Yeni sürüm indiriliyor ve kuruluyor..." : "Downloading and installing new version...")
                    : (lang === "tr" ? `v${updateInfo.latest_version} güncellemesi hazır.` : `v${updateInfo.latest_version} update is ready.`)}
                </span>
                <button
                  type="button"
                  className="update-details-link-btn"
                  onClick={() => setShowReleaseNotesModal(true)}
                >
                  {t.detailsLink}
                </button>
              </div>
            </div>
            <button
              type="button"
              className={`update-action-btn ${updating ? "updating" : ""}`}
              onClick={() => handleApplyUpdate(undefined, false)}
              disabled={updating}
            >
              {updating
                ? (lang === "tr" ? "⚡ Güncelleniyor..." : "⚡ Updating...")
                : (lang === "tr" ? "⚡ Şimdi Güncelle" : "⚡ Update Now")}
            </button>
          </div>
        )}

        <div className="tab-bar">
          <button
            type="button"
            className={`tab-item ${activeTab === "services" ? "active" : ""}`}
            onClick={() => handleTabChange("services")}
          >
            {t.tabPlatforms(cfg.enabled_apps.length)}
          </button>
          <button
            type="button"
            className={`tab-item ${activeTab === "settings" ? "active" : ""}`}
            onClick={() => handleTabChange("settings")}
          >
            {t.tabSettings}
          </button>
          <button
            type="button"
            className={`tab-item ${activeTab === "rules" ? "active" : ""}`}
            onClick={() => handleTabChange("rules")}
          >
            {t.tabCustomRules(cfg.custom_domains.length)}
          </button>
          <button
            type="button"
            className={`tab-item ${activeTab === "preferences" ? "active" : ""}`}
            onClick={() => handleTabChange("preferences")}
          >
            {t.tabPreferences}
          </button>
        </div>
      </div>

      {/* Pinned Sub-tab Bar for Preferences (outside .content-scroll so it NEVER overlaps content mid-scroll!) */}
      {activeTab === "preferences" && (
        <div className="subtabs-header-wrap">
          <div className="subtabs-bar">
            <button
              type="button"
              className={`subtab-btn ${prefSubTab === "genel" ? "active" : ""}`}
              onClick={() => {
                if (soundEnabled) playTone("click");
                setPrefSubTab("genel");
                contentScrollRef.current?.scrollTo({ top: 0 });
              }}
            >
              {t.generalSubTab}
            </button>
            <button
              type="button"
              className={`subtab-btn ${prefSubTab === "gelismis" ? "active" : ""}`}
              onClick={() => {
                if (soundEnabled) playTone("click");
                setPrefSubTab("gelismis");
                contentScrollRef.current?.scrollTo({ top: 0 });
              }}
            >
              {t.advancedSubTab}
            </button>
            <button
              type="button"
              className={`subtab-btn ${prefSubTab === "kisisellestir" ? "active" : ""}`}
              onClick={() => {
                if (soundEnabled) playTone("click");
                setPrefSubTab("kisisellestir");
                contentScrollRef.current?.scrollTo({ top: 0 });
              }}
            >
              {t.personalizeSubTab}
            </button>
          </div>
        </div>
      )}

      <div ref={contentScrollRef} className="content-scroll">

        {/* TAB 1: SERVICES (Compact Horizontal Hero + Unified Toolbar + Platform List) */}
        {activeTab === "services" && (
          <section className="tab-pane">
            {/* Compact Horizontal Hero Power Card */}
            <section className={`hero-card hero-compact ${on ? "hero-on" : ""}`}>
              <div className="hero-top-row">
                <button
                  className={`power-button power-compact ${busy ? "busy" : on ? "on" : "off"}`}
                  onClick={handlePower}
                  disabled={busy}
                  aria-label={on ? t.powerOnAria : t.powerOffAria}
                >
                  <svg viewBox="0 0 100 100" className="power-svg">
                    <circle cx="50" cy="50" r="42" className="power-ring" />
                    <path d="M50 24v24M34 35a22 22 0 1 0 32 0" className="power-glyph" />
                  </svg>
                </button>

                <div className="hero-status-compact">
                  <div className="hero-badges-line">
                    <div className={`state-badge ${busy ? "busy" : on ? "on" : "off"}`}>
                      <span className={`status-dot ${busy ? "busy" : on ? "on" : "off"}`} />
                      {busy ? t.powerBusy : on ? t.bypassActive : t.protectionOff}
                    </div>
                    {smartLag.enabled && (
                      <button
                        type="button"
                        className={`hero-smartlag-chip ${smartLag.phase === "standby" ? "standby" : "on"}`}
                        onClick={() => {
                          if (soundEnabled) playTone("click");
                          setActiveTab("preferences");
                          setPrefSubTab("gelismis");
                        }}
                        title={smartLag.message}
                      >
                        🚀{" "}
                        {smartLag.phase === "standby"
                          ? (lang === "tr" ? "ROB RUN Bekl." : "ROB RUN Wait")
                          : smartLag.smart_ping_ms !== null
                          ? `${smartLag.smart_ping_ms}ms`
                          : "SmartLag"}
                      </button>
                    )}
                  </div>
                  <p className="hero-subtitle-compact">
                    {on ? t.heroPitchOn : t.heroPitchOff}
                  </p>
                </div>
              </div>

              {/* Ultra-Compact Single-Row Tabular Ping Strip */}
              <div className="latency-radar-bar latency-compact">
                <div className="latency-badge" title={t.discordPingTitle}>
                  <span className="latency-dot discord" />
                  <span className="latency-label">DC</span>
                  <span className="latency-val">
                    {latency.discord !== null ? `${latency.discord}ms` : "—"}
                  </span>
                </div>
                <div className="latency-badge" title={t.discordVoicePingTitle}>
                  <span className="latency-dot voice" />
                  <span className="latency-label">{lang === "tr" ? "Ses" : "Voice"}</span>
                  <span className="latency-val">
                    {latency.discord_voice !== null ? `${latency.discord_voice}ms` : "—"}
                  </span>
                </div>
                <div className="latency-badge" title={t.dohDnsTitle}>
                  <span className="latency-dot cloudflare" />
                  <span className="latency-label">DoH</span>
                  <span className="latency-val">
                    {latency.cloudflare !== null ? `${latency.cloudflare}ms` : "—"}
                  </span>
                </div>
                <div className="latency-badge zero-overhead" title={t.noExtraLatencyTitle}>
                  <span className="latency-dot zero" />
                  <span className="latency-val zero">0ms</span>
                </div>
              </div>
            </section>

            {/* Search + Add Platform Row */}
            <div className="search-toolbar">
              <div className="search-bar">
                <span className="search-icon">🔍</span>
                <input
                  className="search-input"
                  placeholder={t.searchPlaceholder}
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                />
                {searchQuery && (
                  <button className="search-clear" onClick={() => setSearchQuery("")} aria-label="Clear search">
                    ✕
                  </button>
                )}
              </div>
              <button
                className="add-platform-btn"
                onClick={() => {
                  if (soundEnabled) playTone("click");
                  setShowAddModal(true);
                }}
                title={t.addPlatformTitle}
              >
                {t.addPlatformBtn}
              </button>
            </div>

            {/* Unified Category Filter Pills + Compact Bulk Actions */}
            <div className="unified-filter-row">
              <div className="category-pills">
                <button
                  className={`pill-btn ${platformFilter === "all" ? "active" : ""}`}
                  onClick={() => {
                    if (soundEnabled) playTone("click");
                    setPlatformFilter("all");
                  }}
                >
                  {t.allFilter(allPlatforms.length)}
                </button>
                <button
                  className={`pill-btn ${platformFilter === "apps" ? "active" : ""}`}
                  onClick={() => {
                    if (soundEnabled) playTone("click");
                    setPlatformFilter("apps");
                  }}
                >
                  {t.appsFilter(appCount)}
                </button>
                <button
                  className={`pill-btn ${platformFilter === "games" ? "active" : ""}`}
                  onClick={() => {
                    if (soundEnabled) playTone("click");
                    setPlatformFilter("games");
                  }}
                >
                  {t.gamesFilter(gameCount)}
                </button>
              </div>
              <div className="bulk-mini-actions">
                <button
                  className="bulk-icon-btn"
                  onClick={() => toggleSelectAll(true)}
                  title={t.selectAllTitle}
                >
                  ✓
                </button>
                <button
                  className="bulk-icon-btn danger"
                  onClick={() => toggleSelectAll(false)}
                  title={t.clearAllTitle}
                >
                  ✕
                </button>
              </div>
            </div>

            {/* Platform List */}
            <div className={`app-list ${cardDensity === "compact" ? "density-compact" : ""}`}>
              {filteredPlatforms.length === 0 ? (
                <div className="empty-state">
                  <p>{t.noPlatformsFound}</p>
                </div>
              ) : (
                filteredPlatforms.map((a) => {
                  const isChecked = cfg.enabled_apps.includes(a.id);

                  return (
                    <div
                      key={a.id}
                      className={`app-card ${isChecked ? "active" : ""}`}
                      onClick={() => toggleApp(a.id)}
                    >
                      <div className="app-card-left">
                        <div className="app-icon">{a.icon}</div>
                        <div className="app-meta">
                          <div className="app-title-row">
                            <span className="app-title">{a.name}</span>
                            {a.isCustom && <span className="custom-badge">{t.customBadge}</span>}
                            {cfg.process_detection_mode && detectedProcesses.includes(a.id) && (
                              <span className="live-process-badge" title={t.liveProcessTitle}>
                                {t.liveProcessBadge}
                              </span>
                            )}
                          </div>
                          <span className="app-desc">{a.tag}</span>
                        </div>
                      </div>

                      <div className="app-card-right">

                        {a.id === "discord" && isChecked && (
                          <button
                            className="discord-restart-pill"
                            title={t.restartDiscordTitle}
                            onClick={(e) => {
                              e.stopPropagation();
                              handleRestartDiscord();
                            }}
                          >
                            {t.restartDiscordBtn}
                          </button>
                        )}
                        {a.isCustom && (
                          <button
                            className="delete-custom-btn"
                            title={t.deletePlatformTitle}
                            onClick={(e) => {
                              e.stopPropagation();
                              removeCustomPlatform(a.id);
                            }}
                          >
                            ✕
                          </button>
                        )}
                        <div className={`switch ${isChecked ? "checked" : ""}`}>
                          <div className="switch-thumb" />
                        </div>
                      </div>
                    </div>
                  );
                })
              )}
            </div>
          </section>
        )}

        {/* TAB 2: UNIFIED SMART NETWORK OPTIMIZER & MANUAL STRATEGY/DNS */}
        {activeTab === "settings" && (
          <section className="tab-pane strategy-pane">
            {/* Hero Unified Single-Button Optimizer Card */}
            <div className="optimizer-hero-card">
              <div className="optimizer-hero-top">
                <div className="optimizer-hero-meta">
                  <span className="optimizer-hero-title">
                    ⚡ {lang === "tr" ? "Akıllı Çoklu Servis İSS & Strateji Motoru" : "Smart Multi-Service ISP & Strategy Engine"}
                  </span>
                  <span className="optimizer-hero-desc">
                    {lang === "tr"
                      ? "Tek tıkla İSS'nizi 3 kaynaktan doğrular, en hızlı DoH DNS'i bulur ve her uygulama için (Discord, Roblox, özel siteler) en düşük pingli bypass stratejisini otomatik atar."
                      : "One click verifies your ISP via 3-source consensus, picks the fastest DoH DNS, and assigns the lowest-latency working bypass per service (Discord, Roblox, custom sites)."}
                  </span>
                </div>
              </div>

              <button
                type="button"
                className={`primary-btn optimizer-cta-btn ${busy ? "running" : ""}`}
                onClick={() => {
                  if (soundEnabled) playTone("click");
                  handleAutoTune();
                }}
                disabled={busy}
              >
                {busy
                  ? (lang === "tr"
                      ? `⚡ Analiz Ediliyor (Aşama ${Math.max(autoTuneStage, 1)}/4)...`
                      : `⚡ Analyzing (Stage ${Math.max(autoTuneStage, 1)}/4)...`)
                  : (lang === "tr"
                      ? "⚡ Akıllı Tam Analiz & En İyi Ayarı Bul"
                      : "⚡ Run Full Smart Analysis & Auto-Optimize")}
              </button>

              {busy && (
                <div className="optimizer-stage-bar" role="status" aria-live="polite">
                  {[
                    { n: 1, label: lang === "tr" ? "İSS" : "ISP" },
                    { n: 2, label: "DNS" },
                    { n: 3, label: lang === "tr" ? "Erişim" : "Access" },
                    { n: 4, label: lang === "tr" ? "Strateji" : "Strategy" },
                  ].map((st) => (
                    <span
                      key={st.n}
                      className={`opt-stage-pill ${
                        autoTuneStage > st.n ? "done" : autoTuneStage === st.n ? "active" : ""
                      }`}
                    >
                      {autoTuneStage > st.n ? "✓" : st.n}. {st.label}
                    </span>
                  ))}
                </div>
              )}

              {autoTuneSummary && !busy && (
                <div className="optimizer-result-panel" role="status">
                  <div className="opt-summary-chips">
                    <div className="opt-chip">
                      <span className="opt-chip-lbl">{lang === "tr" ? "İSS" : "ISP"}</span>
                      <span className="opt-chip-val" title={autoTuneSummary.ispOrg || undefined}>
                        {autoTuneSummary.ispName ||
                          cat.isps.find((i) => i.id === cfg.isp)?.name ||
                          cfg.isp}
                      </span>
                    </div>
                    <div className="opt-chip">
                      <span className="opt-chip-lbl">DoH DNS</span>
                      <span className="opt-chip-val">
                        {autoTuneSummary.bestDnsName
                          ? `${autoTuneSummary.bestDnsName.split(" ")[0]}${
                              autoTuneSummary.bestDnsMs !== null ? ` · ${autoTuneSummary.bestDnsMs}ms` : ""
                            }`
                          : cfg.doh_provider.toUpperCase()}
                      </span>
                    </div>
                    <div className="opt-chip accent">
                      <span className="opt-chip-lbl">{lang === "tr" ? "Medyan Hız" : "Median"}</span>
                      <span className="opt-chip-val">
                        {autoTuneSummary.medianMs !== null
                          ? `${autoTuneSummary.medianMs}ms${
                              autoTuneSummary.jitterMs !== null ? ` ±${autoTuneSummary.jitterMs}` : ""
                            }`
                          : "—"}
                      </span>
                    </div>
                  </div>

                  <div className="opt-global-strat-row">
                    <span className="opt-global-lbl">
                      🏆 {lang === "tr" ? "Ana Strateji:" : "Global Strategy:"}
                    </span>
                    <span className="opt-global-val" title={autoTuneSummary.strategyName}>
                      {autoTuneSummary.strategyName}
                    </span>
                    {autoTuneSummary.overrideCount > 0 && (
                      <span className="opt-override-count">
                        +{autoTuneSummary.overrideCount} {lang === "tr" ? "özel" : "custom"}
                      </span>
                    )}
                  </div>

                  {autoTuneSummary.serviceResults.length > 0 && (
                    <div className="service-matrix-list">
                      {autoTuneSummary.serviceResults.map((svc) => (
                        <div
                          key={svc.id}
                          className={`service-matrix-row ${svc.accessible ? "ok" : "fail"}`}
                        >
                          <div className="svc-row-left">
                            <span className="svc-row-name">{svc.name}</span>
                            <span className="svc-row-host">{svc.host}</span>
                          </div>
                          <div className="svc-row-right">
                            <span
                              className={`svc-status-pill ${
                                !svc.accessible
                                  ? "blocked"
                                  : svc.direct_blocked
                                  ? "bypassed"
                                  : "open"
                              }`}
                            >
                              {!svc.accessible
                                ? (lang === "tr" ? "Erişilemedi" : "Blocked")
                                : svc.direct_blocked
                                ? (lang === "tr" ? "Engel Aşıldı" : "Bypassed")
                                : (lang === "tr" ? "Açık" : "Open")}
                            </span>
                            {svc.is_override && (
                              <span
                                className="svc-override-pill"
                                title={svc.strategy_name || svc.strategy_id || undefined}
                              >
                                ⚡ {lang === "tr" ? "Özel" : "Dedicated"}
                              </span>
                            )}
                            <span className="svc-ms-val">
                              {svc.median_ms !== null ? `${svc.median_ms}ms` : "—"}
                            </span>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}

              <div className="optimizer-log-footer">
                <button
                  type="button"
                  className="text-btn"
                  onClick={() => {
                    if (soundEnabled) playTone("click");
                    setShowLog(!showLog);
                  }}
                >
                  {showLog ? t.hideLogBtn : t.showLogBtn}
                </button>
              </div>

              {showLog && (
                <div ref={logContainerRef} className="log-container">
                  {log.length === 0 ? (
                    <p className="empty-log">{t.noTestYet}</p>
                  ) : (
                    log.map((line, idx) => (
                      <div key={idx} className="log-line">
                        {line}
                      </div>
                    ))
                  )}
                </div>
              )}
            </div>

            {/* Clean Manual Overrides Card (ISP, Global Strategy & Safe DNS) */}
            <div className="pref-section-title" style={{ marginTop: 10 }}>
              {lang === "tr" ? "Manuel İSS, Strateji & Güvenli DNS" : "Manual ISP, Strategy & Safe DNS"}
            </div>
            <div className="pref-card">
              <div className="field-group" style={{ marginBottom: 10 }}>
                <label className="field-label">{t.ispLabel}</label>
                <select
                  className="select-input"
                  value={cfg.isp}
                  disabled={busy}
                  onChange={(e) => {
                    const newIsp = e.target.value;
                    const firstStrat = cat.isps.find((i) => i.id === newIsp)?.order?.[0] || "fake-split-ttl4";
                    const stratName = cat.strategies.find((s) => s.id === firstStrat)?.name || firstStrat;
                    patch({ isp: newIsp, strategy: firstStrat, service_strategies: {} });
                    const ispName = cat.isps.find((i) => i.id === newIsp)?.name || newIsp;
                    setSuccessMsg(t.suc_ispChanged(ispName, stratName));
                  }}
                >
                  {cat.isps.map((i) => (
                    <option key={i.id} value={i.id}>
                      {i.name}
                    </option>
                  ))}
                </select>
              </div>

              <div className="field-group" style={{ marginBottom: 10 }}>
                <label className="field-label">{t.strategyLabel}</label>
                <select
                  className="select-input"
                  value={effectiveStrategyId}
                  disabled={busy}
                  onChange={(e) => {
                    const newStrat = e.target.value;
                    patch({ strategy: newStrat, service_strategies: {} });
                    const stratName = cat.strategies.find((s) => s.id === newStrat)?.name || newStrat;
                    setSuccessMsg(t.suc_strategyChanged(stratName));
                  }}
                >
                  {cat.strategies.map((s) => (
                    <option key={s.id} value={s.id}>
                      {s.name}
                    </option>
                  ))}
                </select>
                <span className="field-hint">
                  {t.activeStrategy} <b>{currentStrategy}</b>
                  {cfg.service_strategies && Object.keys(cfg.service_strategies).length > 0 && (
                    <span className="field-override-note">
                      {" "}
                      • +{Object.keys(cfg.service_strategies).length}{" "}
                      {lang === "tr" ? "servis özel strateji" : "per-service override(s)"}
                    </span>
                  )}
                </span>
              </div>

              <div className="pref-divider" />

              <div className="pref-row" style={{ marginBottom: 10 }}>
                <div className="pref-meta">
                  <span className="pref-name">{t.autoSafeDns}</span>
                  <span className="pref-desc">{t.autoSafeDnsDesc}</span>
                </div>
                <div
                  className={`switch ${cfg.manage_dns ? "checked" : ""}`}
                  onClick={() => {
                    if (soundEnabled) playTone("toggle");
                    patch({ manage_dns: !cfg.manage_dns });
                  }}
                >
                  <div className="switch-thumb" />
                </div>
              </div>

              <div className="field-group" style={{ marginBottom: 6 }}>
                <label className="field-label">{t.dohProviderLabel}</label>
                <select
                  className="select-input"
                  value={cfg.doh_provider}
                  disabled={busy}
                  onChange={(e) => {
                    if (soundEnabled) playTone("click");
                    patch({ doh_provider: e.target.value });
                  }}
                >
                  <option value="cloudflare">Cloudflare (1.1.1.1)</option>
                  <option value="google">Google DNS (dns.google)</option>
                  <option value="quad9">Quad9 (9.9.9.9)</option>
                  <option value="adguard">AdGuard (dns.adguard-dns.com)</option>
                  <option value="yandex">Yandex DNS (77.88.8.8)</option>
                </select>
              </div>

              {dohBenchmarks.length > 0 && (
                <div className="doh-bench-grid">
                  {dohBenchmarks.map((b) => {
                    const isSelected = cfg.doh_provider === b.provider;
                    return (
                      <div
                        key={b.provider}
                        className={`doh-bench-card ${isSelected ? "selected" : ""}`}
                        onClick={() => {
                          if (soundEnabled) playTone("click");
                          patch({ doh_provider: b.provider });
                        }}
                      >
                        <div className="doh-card-header">
                          <span className="doh-card-title">{b.provider.toUpperCase()}</span>
                          <span
                            className={`doh-card-ping ${
                              b.latency === null
                                ? "error"
                                : b.latency < 100
                                ? "fast"
                                : "slow"
                            }`}
                          >
                            {b.latency !== null ? `${b.latency}ms` : t.benchError}
                          </span>
                        </div>
                        {isSelected && <span className="doh-best-tag">{t.dohActiveTag}</span>}
                      </div>
                    );
                  })}
                </div>
              )}

              <div className="tool-buttons-row">
                <button className="tool-btn" onClick={() => { if (soundEnabled) playTone("click"); handleFlushDns(); }} title={t.flushDnsTitle}>
                  {t.flushDnsBtn}
                </button>
                <button className="tool-btn" onClick={() => { if (soundEnabled) playTone("click"); handleResetAdapterDns(); }} title={t.resetAdaptersTitle}>
                  {t.resetAdaptersBtn}
                </button>
                <button className="tool-btn" onClick={() => { if (soundEnabled) playTone("click"); handleRunHealthCheck(); }} title={t.networkDiagTitle}>
                  {t.networkDiagBtn}
                </button>
              </div>
            </div>
          </section>
        )}

        {/* TAB 3: CUSTOM RULES */}
        {activeTab === "rules" && (
          <section className="tab-pane">
            <div className="field-group">
              <label className="field-label">{t.customDomainLabel}</label>
              <div className="add-row">
                <input
                  className="text-input"
                  value={domainDraft}
                  placeholder={t.customDomainPlaceholder}
                  onChange={(e) => setDomainDraft(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && handleAddDomain()}
                  disabled={suggestingDomain}
                />
                <button
                  className="primary-btn add-btn"
                  onClick={handleAddDomain}
                  disabled={suggestingDomain || !domainDraft.trim()}
                >
                  {suggestingDomain ? t.addingDomain : t.addBtn}
                </button>
              </div>
              <span className="field-hint">
                {t.customDomainHint}
              </span>
            </div>

            <div className="rules-list">
              {cfg.custom_domains.length === 0 ? (
                <p className="empty-state">{t.noCustomDomains}</p>
              ) : (
                <>
                  <div className="rules-header-row" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", marginBottom: 10, width: "100%" }}>
                    <span style={{ fontSize: 12, color: "var(--text-dim, #94a3b8)" }}>
                      {t.tabCustomRules(cfg.custom_domains.length)}
                    </span>
                    <button
                      type="button"
                      className="clear-all-domains-btn"
                      style={{
                        background: "rgba(239, 68, 68, 0.12)",
                        border: "1px solid rgba(239, 68, 68, 0.35)",
                        color: "#ef4444",
                        fontSize: "11.5px",
                        fontWeight: 600,
                        padding: "4px 10px",
                        borderRadius: "6px",
                        cursor: "pointer",
                        transition: "all 0.15s ease",
                        display: "inline-flex",
                        alignItems: "center",
                        gap: "5px"
                      }}
                      onClick={clearAllCustomDomains}
                      title={t.clearAllDomainsConfirm}
                    >
                      🗑️ {t.clearAllDomainsBtn}
                    </button>
                  </div>
                  {cfg.custom_domains.map((dom) => (
                    <div key={dom} className="rule-chip">
                      <span className="chip-text">{dom}</span>
                      <button
                        className="chip-remove"
                        onClick={() => removeRule(dom)}
                        title={t.removeRuleTitle}
                      >
                        ×
                      </button>
                    </div>
                  ))}
                </>
              )}
            </div>
          </section>
        )}

        {/* TAB 4: ADVANCED PREFERENCES (Ayarlar & Sistem) */}
        {activeTab === "preferences" && (
          <section className="tab-pane">
            {/* SUBTAB 1: GENEL */}
            {prefSubTab === "genel" && (
              <>
                {/* Sistem ve Başlangıç */}
                <div className="pref-section-title">{t.systemSectionTitle}</div>
                <div className="pref-card">
                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.autoStartPcLabel}</span>
                      <span className="pref-desc">{t.autoStartPcDesc}</span>
                    </div>
                    <div
                      className={`switch ${cfg.auto_start_pc ? "checked" : ""}`}
                      onClick={handleToggleAutostart}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.autoConnectLabel}</span>
                      <span className="pref-desc">{t.autoConnectDesc}</span>
                    </div>
                    <div
                      className={`switch ${cfg.auto_connect ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        patch({ auto_connect: !cfg.auto_connect });
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.startMinimizedLabel}</span>
                      <span className="pref-desc">{t.startMinimizedDesc}</span>
                    </div>
                    <div
                      className={`switch ${cfg.start_minimized ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        patch({ start_minimized: !cfg.start_minimized });
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.hideOnBlurLabel}</span>
                      <span className="pref-desc">{t.hideOnBlurDesc}</span>
                    </div>
                    <div
                      className={`switch ${cfg.hide_on_blur ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        const nextVal = !cfg.hide_on_blur;
                        patch({ hide_on_blur: nextVal });
                        invoke("set_hide_on_blur", { enabled: nextVal }).catch(() => {});
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>
                </div>

                {/* Canlı Oyun & Uygulama Algılayıcı */}
                <div className="pref-section-title">{t.liveDetectionSectionTitle}</div>
                <div className="pref-card">
                  <div className="pref-row" style={{ alignItems: "flex-start" }}>
                    <div className="pref-meta" style={{ flex: 1 }}>
                      <div className="pref-badge-row">
                        <span className="pref-name">{t.processDetectionLabel}</span>
                      </div>
                      <span className="pref-desc">
                        {t.processDetectionDesc}
                      </span>
                      <span className="pref-desc" style={{ marginTop: 6, display: "block", color: "var(--cyan, #38bdf8)", fontSize: 11.5 }}>
                        💡 <strong>{t.processDetectionOffTitle}:</strong> <span style={{ color: "var(--text-dim, #94a3b8)" }}>{t.processDetectionOffDesc}</span>
                      </span>
                    </div>
                    <div
                      className={`switch ${cfg.process_detection_mode ? "checked" : ""}`}
                      style={{ flexShrink: 0, marginTop: 1 }}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        patch({ process_detection_mode: !cfg.process_detection_mode });
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="process-status-box" style={{ marginTop: 10 }}>
                    <div className="process-status-header">
                      <span className={`process-status-dot ${cfg.process_detection_mode ? "active" : ""}`} />
                      <span className="process-status-title">{t.detectedProcessesTitle}</span>
                    </div>
                    <div className="process-status-tags">
                      {detectedProcesses.length > 0 ? (
                        detectedProcesses.map((pId) => {
                          const found = cat?.apps.find((a) => a.id === pId) || cfg.custom_platforms.find((cp) => cp.id === pId);
                          return (
                            <span key={pId} className="proc-tag active">
                              {t.processRunningTag(found ? found.name : pId)}
                            </span>
                          );
                        })
                      ) : (
                        <span className="proc-tag empty">{t.noProcessesRunningTag}</span>
                      )}
                    </div>
                  </div>
                </div>

                {/* Güncelleme Yönetimi */}
                <div className="pref-section-title">{t.updateMgmtSectionTitle}</div>
                <div className="pref-card">
                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.autoUpdateLabel}</span>
                      <span className="pref-desc">{t.autoUpdateDesc}</span>
                    </div>
                    <div
                      className={`switch ${cfg.auto_update ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        patch({ auto_update: !cfg.auto_update });
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.versionCheckLabel}</span>
                      <span className="pref-desc">
                        {t.currentVersionPrefix} v{updateInfo?.current_version || "0.9.0"}
                        {updateInfo?.has_update ? (
                          <span style={{ color: "var(--cyan)", fontWeight: 600, marginLeft: 6 }}>
                            {t.newVersionLiveTag(updateInfo.latest_version)}
                          </span>
                        ) : (
                          <span style={{ color: "var(--text-muted)", marginLeft: 6 }}>
                            {t.latestVersionTag}
                          </span>
                        )}
                      </span>
                    </div>
                    <div style={{ display: "flex", gap: 6 }}>
                      <button
                        className="secondary-btn"
                        style={{ padding: "6px 10px", fontSize: 11 }}
                        onClick={() => {
                          if (soundEnabled) playTone("click");
                          invoke("open_url", { url: "https://github.com/BaranK35/Slipstream2/releases" });
                        }}
                        title={t.githubBtnTitle}
                      >
                        GitHub
                      </button>
                      <button
                        className="secondary-btn"
                        style={{ padding: "6px 12px", fontSize: 11 }}
                        onClick={() => {
                          if (soundEnabled) playTone("click");
                          handleCheckUpdates(true);
                        }}
                        disabled={checkingUpdates}
                      >
                        {checkingUpdates ? t.checkingUpdatesText : t.checkUpdatesBtn}
                      </button>
                    </div>
                  </div>
                </div>

                {/* Dil Seçimi / Language Selector */}
                <div className="pref-section-title">🌐 {t.languageSectionTitle}</div>
                <div className="pref-card" ref={langMenuRef}>
                  <div className="pref-row" style={{ alignItems: "center" }}>
                    <div className="pref-meta">
                      <span className="pref-name">{t.languageLabel}</span>
                      <span className="pref-desc">{t.languageDesc}</span>
                    </div>
                  </div>

                  <div className="custom-lang-container">
                    <button
                      type="button"
                      className={`custom-lang-trigger ${isLangMenuOpen ? "open" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("click");
                        setIsLangMenuOpen(!isLangMenuOpen);
                      }}
                    >
                      <div className="custom-lang-current">
                        <span className="custom-lang-flag">{LANGUAGES.find((l) => l.code === lang)?.flag || "🌐"}</span>
                        <div className="custom-lang-labels">
                          <span className="custom-lang-native">{LANGUAGES.find((l) => l.code === lang)?.nativeName}</span>
                          <span className="custom-lang-sub">({LANGUAGES.find((l) => l.code === lang)?.name})</span>
                        </div>
                      </div>
                      <span className={`custom-lang-chevron ${isLangMenuOpen ? "open" : ""}`}>▾</span>
                    </button>

                    {isLangMenuOpen && (
                      <div className="custom-lang-dropdown">
                        <div className="custom-lang-grid">
                          {LANGUAGES.map((l) => {
                            const isSelected = l.code === lang;
                            return (
                              <div
                                key={l.code}
                                className={`custom-lang-item ${isSelected ? "selected" : ""}`}
                                onClick={() => {
                                  if (soundEnabled) playTone("click");
                                  setLang(l.code);
                                  setIsLangMenuOpen(false);
                                }}
                              >
                                <span className="custom-lang-flag">{l.flag}</span>
                                <div className="custom-lang-item-names">
                                  <span className="custom-lang-item-native">{l.nativeName}</span>
                                  <span className="custom-lang-item-en">{l.name}</span>
                                </div>
                                {isSelected && <span className="custom-lang-check">✓</span>}
                              </div>
                            );
                          })}
                        </div>
                      </div>
                    )}
                  </div>
                </div>

                {/* Yasal Şartlar & Gizlilik */}
                <div className="pref-section-title">{t.eulaSectionTitle}</div>
                <div className="pref-card">
                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.eulaLabel}</span>
                      <span className="pref-desc">{t.eulaDesc}</span>
                    </div>
                    <button
                      className="secondary-btn"
                      style={{ padding: "6px 12px", fontSize: 11 }}
                      onClick={() => {
                        if (soundEnabled) playTone("click");
                        setShowEulaModal(true);
                      }}
                    >
                      {t.readEulaBtn}
                    </button>
                  </div>
                </div>
              </>
            )}

            {/* SUBTAB 2: GELİŞMİŞ & PERFORMANS */}
            {prefSubTab === "gelismis" && (
              <>
                {/* SMARTLAG v2.1: AT THE VERY TOP OF ADVANCED & PERFORMANCE (OFF BY DEFAULT) */}
                {(() => {
                  const euLockEffective = smartLag.enabled
                    ? smartLag.eu_lock_active
                    : (cfg.smart_lag_eu_lock ?? smartLag.eu_lock_active ?? true);
                  const robrunOnlyEffective = smartLag.enabled
                    ? smartLag.robrun_only
                    : (cfg.smart_lag_robrun_only ?? smartLag.robrun_only ?? false);
                  const isStandby =
                    smartLag.enabled &&
                    (smartLag.phase === "standby" || smartLag.mode === "waiting-robrun");
                  const isDirectShield =
                    smartLag.enabled &&
                    (smartLag.phase === "direct-fallback" || smartLag.mode === "direct-eu-shield");
                  const isErrorPhase = !smartLagBusy && smartLag.phase === "error";
                  const isRunningTunnel = smartLag.enabled && !isStandby;

                  const pillClass = smartLagBusy
                    ? "busy"
                    : isStandby
                    ? "standby"
                    : isDirectShield
                    ? "fallback"
                    : smartLag.enabled
                    ? "on"
                    : isErrorPhase
                    ? "err"
                    : "off";
                  const pillText = smartLagBusy
                    ? (lang === "tr" ? "KURULUYOR" : "STARTING")
                    : isStandby
                    ? (lang === "tr" ? "BEKLEMEDE" : "STANDBY")
                    : isDirectShield
                    ? (lang === "tr" ? "EU KALKAN" : "EU SHIELD")
                    : smartLag.enabled
                    ? (lang === "tr" ? "AKTİF" : "ACTIVE")
                    : isErrorPhase
                    ? (lang === "tr" ? "HATA" : "ERROR")
                    : (lang === "tr" ? "KAPALI" : "OFF");

                  const regionLabel = (() => {
                    if (smartLag.server_region_label) {
                      return smartLag.server_region_label;
                    }
                    if (smartLag.current_region) {
                      const hasLockWord = /kilit|lock/i.test(smartLag.current_region);
                      if (euLockEffective && !hasLockWord && (!smartLag.detected_game || smartLag.detected_game === "ROB RUN")) {
                        return `${smartLag.current_region} ${lang === "tr" ? "Kilitli" : "Locked"}`;
                      }
                      return smartLag.current_region;
                    }
                    if (smartLag.detected_game && smartLag.detected_game !== "ROB RUN") {
                      return smartLag.active_server_ip || (lang === "tr" ? "Sunucu İzleniyor" : "Tracking Server");
                    }
                    return euLockEffective
                      ? (lang === "tr" ? "EU-0 Kilitli" : "EU-0 Locked")
                      : (lang === "tr" ? "Tüm Bölgeler" : "All Regions");
                  })();
                  const hasProxyPreferredHint =
                    isRunningTunnel && /isProxyPreferred/i.test(smartLag.message || "");
                  const pinnedRoutesCount = smartLag.routes.filter((r) => r.pinned).length;

                  return (
                    <section
                      className={`smartlag-card ${smartLag.enabled ? "active" : ""} ${
                        isStandby ? "standby" : ""
                      } ${isDirectShield ? "fallback" : ""} ${isErrorPhase ? "error" : ""}`}
                    >
                      <div className="smartlag-header">
                        <div className="smartlag-title-group">
                          <div className="smartlag-title-row">
                            <span className="smartlag-icon">🚀</span>
                            <span className="smartlag-title">
                              {lang === "tr" ? "Akıllı Oyun & Ping Kalkanı" : "SmartLag Ping & Stutter Shield"}
                            </span>
                            <span className={`smartlag-pill ${pillClass}`}>{pillText}</span>
                          </div>
                          <p className="smartlag-sub">
                            {smartLag.enabled || isErrorPhase
                              ? smartLag.message ||
                                (lang === "tr"
                                  ? "Özel oyun omurgası ve 100ms takılma koruması devrede."
                                  : "Private game backbone & 100ms stutter shield active.")
                              : lang === "tr"
                              ? "Özel TR-VPS + İstanbul omurgası, 16MB takılma emici ve 100ms kara kutu. Varsayılan kapalıdır."
                              : "Private Istanbul backbone, 16MB micro-burst absorber & 100ms blackbox. Off by default."}
                          </p>
                        </div>

                        <div className="smartlag-actions">
                          {isRunningTunnel && (
                            <button
                              type="button"
                              className={`smartlag-rescan-btn ${rescanBusy ? "spinning" : ""}`}
                              onClick={handleReoptimizeSmartLag}
                              disabled={rescanBusy || smartLagBusy}
                              aria-label={
                                lang === "tr"
                                  ? "En hızlı omurga düğümünü kesintisiz yeniden tara"
                                  : "Non-disruptively rescan fastest backbone node"
                              }
                              title={
                                lang === "tr"
                                  ? "En hızlı omurgayı kesintisiz yeniden tara"
                                  : "Non-disruptively rescan fastest backbone"
                              }
                            >
                              <span className="rescan-glyph">🔄</span>
                            </button>
                          )}
                          <button
                            type="button"
                            className={`smartlag-toggle-btn ${smartLag.enabled ? "on" : "off"}`}
                            onClick={handleToggleSmartLag}
                            disabled={smartLagBusy}
                          >
                            {smartLagBusy
                              ? (lang === "tr" ? "Kuruluyor..." : "Starting...")
                              : smartLag.enabled
                              ? (lang === "tr" ? "Kapat" : "Disable")
                              : (lang === "tr" ? "⚡ Aktif Et" : "⚡ Enable")}
                          </button>
                        </div>
                      </div>

                      {/* Anti-Cheat Zero-Ban Safety Strip */}
                      <div className="smartlag-safety-strip">
                        <span>🛡️</span>
                        <span>
                          {lang === "tr"
                            ? "Anti-Cheat Güvenli (Ban Riski 0): EAC · Vanguard · BattlEye · VAC uyumlu, sıfır oyun belleği müdahalesi"
                            : "Anti-Cheat Safe (Zero Ban Risk): EAC · Vanguard · BattlEye · VAC compatible, zero memory access"}
                        </span>
                      </div>

                      {/* Toggle 1: Sadece ROB RUN'da Çalış */}
                      <button
                        type="button"
                        role="switch"
                        aria-checked={robrunOnlyEffective}
                        className={`smartlag-mode-bar ${robrunOnlyEffective ? "locked" : "unlocked"}`}
                        onClick={handleToggleSmartLagRobrunOnly}
                        disabled={robrunOnlyBusy}
                      >
                        <div className="eulock-left">
                          <span className="eulock-title">
                            🎮 {lang === "tr" ? "Sadece ROB RUN Oyununda Çalış" : "Run Only for ROB RUN"}
                          </span>
                          <span className="eulock-desc">
                            {robrunOnlyEffective
                              ? lang === "tr"
                                ? "Yalnızca ROB RUN açıldığında otomatik devreye girer; kapanınca sıfır yükle bekler."
                                : "Activates automatically only while ROB RUN is running; zero footprint when closed."
                              : lang === "tr"
                              ? "Kapalı: Tüm oyunlarda (ROB RUN, CS2, Valorant, Roblox, PUBG, LoL vb.) güvenli çalışır."
                              : "Off: Runs safely across all multiplayer games (ROB RUN, CS2, Valorant, Roblox, etc.)."}
                          </span>
                        </div>
                        <div className="eulock-right">
                          <span className={`eulock-state-tag ${robrunOnlyEffective ? "on" : "off"}`}>
                            {robrunOnlyBusy
                              ? "..."
                              : robrunOnlyEffective
                              ? (lang === "tr" ? "AÇIK" : "ON")
                              : (lang === "tr" ? "TÜM OYUN" : "ALL GAMES")}
                          </span>
                          <span className={`eulock-mini-switch ${robrunOnlyEffective ? "on" : ""}`}>
                            <span className="eulock-mini-thumb" />
                          </span>
                        </div>
                      </button>

                      {/* Toggle 2: Sadece EU Sunucu (ROB RUN) */}
                      <button
                        type="button"
                        role="switch"
                        aria-checked={euLockEffective}
                        className={`smartlag-eulock-bar ${euLockEffective ? "locked" : "unlocked"}`}
                        onClick={handleToggleSmartLagEuLock}
                        disabled={euLockBusy}
                      >
                        <div className="eulock-left">
                          <span className="eulock-title">
                            🔒 {lang === "tr" ? "Sadece EU Sunucu (ROB RUN)" : "EU-Only Server Lock (ROB RUN)"}
                          </span>
                          <span className="eulock-desc">
                            {euLockEffective
                              ? lang === "tr"
                                ? "150+ ms US sunucuları engellenir; diğer oyunların sunucularına dokunmaz."
                                : "Blocks 150+ ms US ROB RUN servers; never blocks other games."
                              : lang === "tr"
                              ? "Kapalı: Yüksek pingli US sunucularına eşleşebilir."
                              : "Off: May match into high-ping US servers."}
                          </span>
                        </div>
                        <div className="eulock-right">
                          <span className={`eulock-state-tag ${euLockEffective ? "on" : "off"}`}>
                            {euLockBusy
                              ? "..."
                              : euLockEffective
                              ? (lang === "tr" ? "AÇIK" : "ON")
                              : (lang === "tr" ? "KAPALI" : "OFF")}
                          </span>
                          <span className={`eulock-mini-switch ${euLockEffective ? "on" : ""}`}>
                            <span className="eulock-mini-thumb" />
                          </span>
                        </div>
                      </button>

                      {isRunningTunnel && smartLag.swap_pending && (
                        <div className="smartlag-swap-banner" role="status">
                          <span className="swap-dot" />
                          <span>
                            {lang === "tr"
                              ? "Maç aktif: Daha hızlı düğüm maç bitiminde kesintisiz devreye girecek"
                              : "Match active: Faster node queued for seamless switch after match"}
                          </span>
                        </div>
                      )}

                      {/* Live Telemetry Grid (only when tunnel/shield is active) */}
                      {isRunningTunnel && (
                        <div className="smartlag-metrics">
                          <div className="smartlag-metric-box">
                            <span className="sm-label">{lang === "tr" ? "Oyun Pingi" : "Game Ping"}</span>
                            <span className={`sm-val ${smartLag.server_is_non_eu ? "warn-val" : "highlight"}`}>
                              {smartLag.server_ping_icmp_blocked
                                ? (lang === "tr" ? "ICMP Kapalı" : "No ICMP")
                                : smartLag.direct_ping_ms !== null &&
                                  smartLag.smart_ping_ms !== null &&
                                  smartLag.direct_ping_ms > smartLag.smart_ping_ms
                                ? `${smartLag.direct_ping_ms}→${smartLag.smart_ping_ms}ms`
                                : smartLag.smart_ping_ms !== null
                                ? `${smartLag.smart_ping_ms} ms`
                                : smartLag.direct_ping_ms !== null
                                ? `${smartLag.direct_ping_ms} ms`
                                : "—"}
                            </span>
                            {smartLag.server_ping_icmp_blocked ? (
                              <span className="sm-sub-muted" title={smartLag.active_server_ip || undefined}>
                                {smartLag.server_is_non_eu
                                  ? (lang === "tr" ? "Yüksek Bölge" : "Far Region")
                                  : (lang === "tr" ? "Oyun içi ping" : "In-game ping")}
                              </span>
                            ) : smartLag.ping_saved_ms > 0 ? (
                              <span className="sm-gain">-{smartLag.ping_saved_ms} ms</span>
                            ) : (
                              <span className="sm-sub-muted">
                                {isDirectShield
                                  ? (lang === "tr" ? "Doğrudan EU" : "Direct EU")
                                  : smartLag.routed_subnets_count > 0
                                  ? (lang === "tr"
                                      ? `${smartLag.routed_subnets_count} rota`
                                      : `${smartLag.routed_subnets_count} routes`)
                                  : (lang === "tr" ? "Ölçülüyor" : "Measuring")}
                              </span>
                            )}
                          </div>

                          <div className="smartlag-metric-box">
                            <span className="sm-label">Jitter &amp; Omurga</span>
                            <span className="sm-val">
                              {smartLag.jitter_ms !== null
                                ? `${Number(smartLag.jitter_ms.toFixed(1))} ms`
                                : "0.4 ms"}
                            </span>
                            {smartLag.pop_ingress_ms !== null ? (
                              <span
                                className="sm-pop-badge"
                                title={`${smartLag.active_provider || "IST"} (${smartLag.active_endpoint})${
                                  smartLag.standby_provider ? ` | Yedek: ${smartLag.standby_provider}` : ""
                                }`}
                              >
                                {smartLag.active_provider === "TR-VPS Özel" ? "TR-VPS" : "CF-IST"}{" "}
                                {smartLag.pop_ingress_ms}ms
                              </span>
                            ) : (
                              <span className="sm-sub-muted">
                                {lang === "tr" ? "Doğrudan" : "Direct"}
                              </span>
                            )}
                          </div>

                          <div className="smartlag-metric-box">
                            <span className="sm-label">{lang === "tr" ? "Oyun / Sunucu" : "Game / Server"}</span>
                            <span className="sm-val" title={smartLag.detected_game || regionLabel}>
                              {smartLag.detected_game || (robrunOnlyEffective ? "ROB RUN" : (lang === "tr" ? "Tüm Oyunlar" : "All Games"))}
                            </span>
                            <span
                              className={`sm-sub-muted ${smartLag.server_is_non_eu ? "region-warn" : ""}`}
                              title={smartLag.active_server_ip ? `Sunucu IP: ${smartLag.active_server_ip}` : undefined}
                            >
                              {smartLag.server_is_non_eu ? "⚠ " : ""}
                              {regionLabel}
                            </span>
                          </div>
                        </div>
                      )}

                      {isRunningTunnel && smartLag.high_ping_warning && (
                        <div className="smartlag-non-eu-alert" role="alert">
                          <span>{smartLag.high_ping_warning}</span>
                          {smartLag.detected_game?.toLowerCase() === "roblox" && (
                            <div className="roblox-eu-actions">
                              <button
                                type="button"
                                className="roblox-eu-btn"
                                disabled={robloxSearching || robloxJoining}
                                onClick={handleFindRobloxEuServer}
                              >
                                {robloxSearching
                                  ? (lang === "tr" ? "EU Sunucular Taranıyor..." : "Scanning EU Servers...")
                                  : (lang === "tr" ? "EU / En Düşük Pingli Sunucu Bul" : "Find Lowest-Ping EU Server")}
                              </button>
                              {robloxCandidate && (
                                <button
                                  type="button"
                                  className="roblox-eu-btn join"
                                  disabled={robloxJoining}
                                  onClick={() => handleJoinRobloxServer(robloxCandidate.place_id, robloxCandidate.job_id)}
                                >
                                  {robloxJoining
                                    ? (lang === "tr" ? "Bağlanıyor..." : "Joining...")
                                    : (lang === "tr"
                                      ? `Geç (~${robloxCandidate.ping_ms}ms · ${robloxCandidate.playing}/${robloxCandidate.max_players})`
                                      : `Switch (~${robloxCandidate.ping_ms}ms · ${robloxCandidate.playing}/${robloxCandidate.max_players})`)}
                                </button>
                              )}
                              {robloxStatusMsg && (
                                <div className="roblox-eu-note">{robloxStatusMsg}</div>
                              )}
                            </div>
                          )}
                        </div>
                      )}

                      {isRunningTunnel &&
                        !smartLag.high_ping_warning &&
                        smartLag.detected_game?.toLowerCase() === "roblox" && (
                          <div className="roblox-eu-inline">
                            <button
                              type="button"
                              className="roblox-eu-btn subtle"
                              disabled={robloxSearching || robloxJoining}
                              onClick={handleFindRobloxEuServer}
                            >
                              {robloxSearching
                                ? (lang === "tr" ? "Sunucular Taranıyor..." : "Scanning...")
                                : (lang === "tr" ? "Daha Düşük Pingli Roblox Sunucusu Bul" : "Find Lower-Ping Roblox Server")}
                            </button>
                            {robloxCandidate && (
                              <button
                                type="button"
                                className="roblox-eu-btn join"
                                disabled={robloxJoining}
                                onClick={() => handleJoinRobloxServer(robloxCandidate.place_id, robloxCandidate.job_id)}
                              >
                                {robloxJoining
                                  ? (lang === "tr" ? "Bağlanıyor..." : "Joining...")
                                  : (lang === "tr"
                                    ? `Geç (~${robloxCandidate.ping_ms}ms · ${robloxCandidate.playing}/${robloxCandidate.max_players})`
                                    : `Switch (~${robloxCandidate.ping_ms}ms · ${robloxCandidate.playing}/${robloxCandidate.max_players})`)}
                              </button>
                            )}
                            {robloxStatusMsg && <div className="roblox-eu-note">{robloxStatusMsg}</div>}
                          </div>
                        )}

                      {isRunningTunnel && smartLag.heist_advisor_tip && (
                        <div className="smartlag-advisor-tip" role="note">
                          <span>💡 {smartLag.heist_advisor_tip}</span>
                        </div>
                      )}

                      {/* Active Protection Chips */}
                      {isRunningTunnel && (
                        <div className="smartlag-shields">
                          {smartLag.eu_lock_active && (
                            <span className="shield-chip eu">
                              {lang === "tr"
                                ? `✓ EU-0 Kilidi${
                                    smartLag.blocked_non_eu_packets > 0
                                      ? ` (${smartLag.blocked_non_eu_packets} blok)`
                                      : ""
                                  }`
                                : `✓ EU-0 Lock${
                                    smartLag.blocked_non_eu_packets > 0
                                      ? ` (${smartLag.blocked_non_eu_packets} blocked)`
                                      : ""
                                  }`}
                            </span>
                          )}
                          <span className="shield-chip">
                            {lang === "tr"
                              ? `✓ 16MB Burst Emici${
                                  smartLag.burst_absorbed_packets > 0
                                    ? ` (${smartLag.burst_absorbed_packets})`
                                    : ""
                                }`
                              : `✓ 16MB Burst Shield${
                                  smartLag.burst_absorbed_packets > 0
                                    ? ` (${smartLag.burst_absorbed_packets})`
                                    : ""
                                }`}
                          </span>
                          {smartLag.bg_shaper_active && (
                            <span
                              className="shield-chip shaper"
                              title={
                                lang === "tr"
                                  ? smartLag.bg_shaper_dl_active
                                    ? `Çekirdek Çift Yönlü CoDel SQM Kalkanı (↓${smartLag.bg_shaper_dl_cap_mbps}M / ↑${smartLag.bg_shaper_cap_mbps}M): Yoğun arka plan indirme/yükleme patlamaları otonom olarak sınırlandırılıyor; oyun ve sesli sohbet 0.0µs muaf.${
                                        smartLag.bg_shaper_blocked_bursts + smartLag.bg_shaper_dl_blocked_bursts > 0
                                          ? ` Engellenen patlama: ↑${smartLag.bg_shaper_blocked_bursts} / ↓${smartLag.bg_shaper_dl_blocked_bursts} pkt.`
                                          : ""
                                      }`
                                    : `Akıllı Çekirdek SQM Kalkanı (↑${smartLag.bg_shaper_cap_mbps}M aktif · ↓${smartLag.bg_shaper_dl_cap_mbps}M sıfır-CPU bekleme): Normal video/tarayıcı trafiğinde 0% CPU harcar; 22+ Mbps arka plan indirme fırtınası algılandığında CoDel kalkanını otonom açar.${
                                        smartLag.bg_shaper_blocked_bursts > 0
                                          ? ` Engellenen yükleme: ${smartLag.bg_shaper_blocked_bursts} pkt.`
                                          : ""
                                      }`
                                  : smartLag.bg_shaper_dl_active
                                    ? `Kernel Bidirectional CoDel SQM Shield (↓${smartLag.bg_shaper_dl_cap_mbps}M / ↑${smartLag.bg_shaper_cap_mbps}M): Actively curbing background download & upload floods while bypassing games & voice at 0.0µs.${
                                        smartLag.bg_shaper_blocked_bursts + smartLag.bg_shaper_dl_blocked_bursts > 0
                                          ? ` Curbed bursts: ↑${smartLag.bg_shaper_blocked_bursts} / ↓${smartLag.bg_shaper_dl_blocked_bursts} pkts.`
                                          : ""
                                      }`
                                    : `Smart Kernel SQM Shield (↑${smartLag.bg_shaper_cap_mbps}M active · ↓${smartLag.bg_shaper_dl_cap_mbps}M zero-CPU standby): Uses 0% CPU during normal browsing/video and engages CoDel download guard automatically on 22+ Mbps floods.${
                                        smartLag.bg_shaper_blocked_bursts > 0
                                          ? ` Curbed uploads: ${smartLag.bg_shaper_blocked_bursts} pkts.`
                                          : ""
                                      }`
                              }
                            >
                              {smartLag.bg_shaper_dl_active
                                ? (lang === "tr"
                                    ? `✓ Çift Yönlü SQM (↓${smartLag.bg_shaper_dl_cap_mbps}M ↑${smartLag.bg_shaper_cap_mbps}M${
                                        smartLag.bg_shaper_blocked_bursts + smartLag.bg_shaper_dl_blocked_bursts > 0
                                          ? ` · ${smartLag.bg_shaper_blocked_bursts + smartLag.bg_shaper_dl_blocked_bursts} engel`
                                          : ""
                                      })`
                                    : `✓ Dual SQM (↓${smartLag.bg_shaper_dl_cap_mbps}M ↑${smartLag.bg_shaper_cap_mbps}M${
                                        smartLag.bg_shaper_blocked_bursts + smartLag.bg_shaper_dl_blocked_bursts > 0
                                          ? ` · ${smartLag.bg_shaper_blocked_bursts + smartLag.bg_shaper_dl_blocked_bursts} cap`
                                          : ""
                                      })`)
                                : (lang === "tr"
                                    ? `✓ Akıllı SQM (↑${smartLag.bg_shaper_cap_mbps}M · ↓Oto${
                                        smartLag.bg_shaper_blocked_bursts > 0
                                          ? ` · ${smartLag.bg_shaper_blocked_bursts} engel`
                                          : ""
                                      })`
                                    : `✓ Smart SQM (↑${smartLag.bg_shaper_cap_mbps}M · ↓Auto${
                                        smartLag.bg_shaper_blocked_bursts > 0
                                          ? ` · ${smartLag.bg_shaper_blocked_bursts} cap`
                                          : ""
                                      })`)}
                            </span>
                          )}
                          {smartLag.fec_active && (
                            <span
                              className={`shield-chip${smartLag.storm_shield_active ? " storm" : ""}`}
                              title={
                                lang === "tr"
                                  ? smartLag.storm_shield_active
                                    ? "3x FEC Fırtına Kalkanı aktif (0ms + 3ms + 8ms): Yoğun hat dalgalanması algılandı, her oyun paketi 3 kopya ve sıralı teslimatla korunuyor."
                                    : "Sıfır gecikmeli çift-kopya sıralı UDP paket kurtarma (+3ms / 4.2ms): İSS/hat mikro paket kayıplarını rollback oluşmadan kurtarır."
                                  : smartLag.storm_shield_active
                                    ? "3x FEC Storm-Shield active (0ms + 3ms + 8ms): line disturbance detected, protecting every game frame with 3 in-order copies."
                                    : "Zero-latency in-order staggered UDP packet recovery (+3ms / 4.2ms): recovers ISP micro-drops before rollback occurs."
                              }
                            >
                              {smartLag.storm_shield_active
                                ? lang === "tr"
                                  ? `⚡ FEC Fırtına 3x${
                                      smartLag.fec_recovered_packets > 0
                                        ? ` (${smartLag.fec_recovered_packets})`
                                        : ""
                                    }`
                                  : `⚡ FEC Storm 3x${
                                      smartLag.fec_recovered_packets > 0
                                        ? ` (${smartLag.fec_recovered_packets})`
                                        : ""
                                    }`
                                : lang === "tr"
                                  ? `✓ FEC Paket Kurtarma${
                                      smartLag.fec_recovered_packets > 0
                                        ? ` (${smartLag.fec_recovered_packets} kurtarıldı)`
                                        : ""
                                    }`
                                  : `✓ Zero-Loss FEC${
                                      smartLag.fec_recovered_packets > 0
                                        ? ` (${smartLag.fec_recovered_packets} saved)`
                                        : ""
                                    }`}
                            </span>
                          )}
                          <span className="shield-chip">
                            {smartLag.active_provider === "TR-VPS Özel"
                              ? `✓ TR-VPS MTU ${smartLag.active_mtu || 1400} & CS0`
                              : (lang === "tr"
                                  ? `✓ PMTU ${smartLag.active_mtu || 1280} & Akış Sabitleme`
                                  : `✓ PMTU ${smartLag.active_mtu || 1280} & Flow Pin`)}
                          </span>
                          {(smartLag.interrupt_mod_state === "enabled" ||
                            smartLag.interrupt_mod_state === "fixed") && (
                            <span
                              className="shield-chip"
                              title={
                                lang === "tr"
                                  ? smartLag.interrupt_mod_state === "fixed"
                                    ? "Ethernet kartınızda kapalı bulunan Interrupt Moderation ayarı otomatik olarak Etkin (Enabled) yapıldı ve sürekli izleniyor."
                                    : "Ağ kartı Interrupt Moderation (Kesme Yumuşatma) ayarı Etkin doğrulandı; ileride kapanırsa otomatik onarılır."
                                  : smartLag.interrupt_mod_state === "fixed"
                                    ? "Disabled NIC Interrupt Moderation was automatically healed to Enabled and is continuously monitored."
                                    : "NIC Interrupt Moderation verified Enabled; automatically restored if ever disabled."
                              }
                            >
                              {smartLag.interrupt_mod_state === "fixed"
                                ? (lang === "tr" ? "✓ NIC IntMod Onarıldı" : "✓ NIC IntMod Healed")
                                : (lang === "tr" ? "✓ NIC Interrupt Mod" : "✓ NIC Interrupt Mod")}
                            </span>
                          )}
                        </div>
                      )}

                      {isRunningTunnel && smartLag.last_auto_heal_action && (
                        <div
                          className="smartlag-autoheal-note"
                          role="status"
                          title={smartLag.last_auto_heal_action}
                        >
                          <span className="autoheal-badge">
                            {lang === "tr"
                              ? `🛡 Otonom Onarım #${smartLag.auto_heal_count}`
                              : `🛡 Auto-Heal #${smartLag.auto_heal_count}`}
                          </span>
                          <span className="autoheal-text">{smartLag.last_auto_heal_action}</span>
                        </div>
                      )}

                      {/* 100ms Flight-Recorder Blackbox Bar (always accessible for instant VPS capture) */}
                      <div className="smartlag-blackbox-bar">
                        <div className="bb-left">
                          <div className="bb-title-row">
                            <span className={`bb-dot ${isRunningTunnel ? "live" : "idle"}`} />
                            <span className="bb-title">
                              {lang === "tr" ? "100ms Kara Kutu Takip" : "100ms Blackbox Radar"}
                            </span>
                            {smartLag.blackbox.incidents_captured > 0 && (
                              <span className="bb-count-badge">
                                {smartLag.blackbox.incidents_captured}{" "}
                                {lang === "tr" ? "kayıt" : "logs"}
                              </span>
                            )}
                            {smartLag.blackbox.trvps_synced && (
                              <span className="bb-sync-tag" title="TR-VPS Otomatik Senkron">
                                VPS ✓
                              </span>
                            )}
                          </div>
                          <span
                            className="bb-sub"
                            title={smartLag.blackbox.last_summary_tr || undefined}
                          >
                            {smartLag.blackbox.last_root_cause_tr
                              ? (() => {
                                  const prefix = smartLag.blackbox.last_incident_time
                                    ? `[${smartLag.blackbox.last_incident_time}] `
                                    : "";
                                  const uploadTag = smartLag.blackbox.last_summary_tr?.match(
                                    /\[Arka Plan Upload:[^\]]+\]/
                                  )?.[0];
                                  return `${prefix}${smartLag.blackbox.last_root_cause_tr}${uploadTag ? ` • ${uploadTag}` : ""}`;
                                })()
                              : lang === "tr"
                              ? "En ufak takılmada kök nedeni bulup otomatik VPS'e yollar (Oyun içi: Ctrl+F9)"
                              : "Auto-detects micro-stutters & sends forensic log to VPS (In-game: Ctrl+F9)"}
                          </span>
                        </div>
                        <div className="bb-actions-col">
                          {smartLag.blackbox.last_root_cause_tr && (
                            <button
                              type="button"
                              className="bb-detail-btn"
                              aria-expanded={showBlackboxDetail}
                              onClick={() => setShowBlackboxDetail((v) => !v)}
                            >
                              {showBlackboxDetail
                                ? (lang === "tr" ? "Gizle" : "Hide")
                                : (lang === "tr" ? "🔍 Detay" : "🔍 Details")}
                            </button>
                          )}
                          <button
                            type="button"
                            className="bb-capture-btn"
                            onClick={handleCaptureBlackbox}
                            disabled={blackboxBusy}
                            title={
                              lang === "tr"
                                ? "Son 30 saniyelik 100ms takılma kaydını hemen gönder (Ctrl+F9)"
                                : "Upload last 30s 100ms blackbox snapshot now (Ctrl+F9)"
                            }
                          >
                            {blackboxBusy ? "..." : lang === "tr" ? "🎯 Yakala" : "🎯 Capture"}
                          </button>
                        </div>
                      </div>

                      {smartLag.blackbox.bad_server_warning && (
                        <div className="bb-bad-server-alert" role="alert">
                          {smartLag.blackbox.bad_server_warning}
                        </div>
                      )}

                      {showBlackboxDetail && smartLag.blackbox.last_root_cause_tr && (
                        <div className="bb-detail-card" role="region" aria-label="Stutter Diagnostics">
                          <div className="bb-detail-head">
                            <strong>{smartLag.blackbox.last_root_cause_tr}</strong>
                            {smartLag.blackbox.last_confidence_pct > 0 && (
                              <span className="bb-conf-pill">%{smartLag.blackbox.last_confidence_pct}</span>
                            )}
                          </div>
                          {smartLag.blackbox.last_summary_tr && (
                            <p className="bb-detail-summary">{smartLag.blackbox.last_summary_tr}</p>
                          )}
                          {smartLag.blackbox.last_metrics_line && (
                            <div className="bb-detail-metrics">{smartLag.blackbox.last_metrics_line}</div>
                          )}
                          {smartLag.blackbox.last_culprit_process && (
                            <div className="bb-detail-row">
                              <span className="bb-detail-k">{lang === "tr" ? "Arka Plan Süreç:" : "Background Proc:"}</span>
                              <span>{smartLag.blackbox.last_culprit_process}</span>
                            </div>
                          )}
                          {smartLag.blackbox.last_game_event_hint && (
                            <div className="bb-detail-row">
                              <span className="bb-detail-k">{lang === "tr" ? "Oyun / FPS:" : "Game / FPS:"}</span>
                              <span>{smartLag.blackbox.last_game_event_hint}</span>
                            </div>
                          )}
                          {smartLag.blackbox.last_recommended_fix_tr && (
                            <div className="bb-detail-fix">💡 {smartLag.blackbox.last_recommended_fix_tr}</div>
                          )}
                        </div>
                      )}

                      {/* Collapsible Per-Subnet Route Details */}
                      {isRunningTunnel && smartLag.routes.length > 0 && (
                        <div className="smartlag-routes-section">
                          <button
                            type="button"
                            className="smartlag-routes-toggle"
                            aria-expanded={showSmartLagRoutes}
                            onClick={() => {
                              if (soundEnabled) playTone("click");
                              setShowSmartLagRoutes((v) => !v);
                            }}
                          >
                            <span className="routes-toggle-left">
                              <span>
                                {lang === "tr"
                                  ? `Rota Detayları (${smartLag.routes.length})`
                                  : `Route Details (${smartLag.routes.length})`}
                              </span>
                              {pinnedRoutesCount > 0 && (
                                <span className="routes-pin-summary">📌 {pinnedRoutesCount}</span>
                              )}
                            </span>
                            <span className={`routes-chevron ${showSmartLagRoutes ? "open" : ""}`}>▾</span>
                          </button>

                          {showSmartLagRoutes && (
                            <div className="smartlag-routes-list">
                              {smartLag.routes.map((r) => {
                                const isBlocked = r.via === "sinkhole" || r.role === "non-eu-block";
                                const viaText =
                                  r.via === "tunnel"
                                    ? lang === "tr" ? "Özel Omurga" : "Backbone"
                                    : r.via === "sinkhole"
                                    ? lang === "tr" ? "EU Blok" : "EU Block"
                                    : lang === "tr" ? "Doğrudan" : "Direct";
                                return (
                                  <div
                                    key={`${r.subnet}-${r.role}`}
                                    className={`smartlag-route-row ${isBlocked ? "blocked" : ""}`}
                                  >
                                    <div className="route-left">
                                      <span className="route-subnet">{r.subnet}</span>
                                      {r.pinned && <span className="route-pin-badge">📌</span>}
                                    </div>
                                    <div className="route-right">
                                      {!isBlocked && (
                                        <span className="route-ms">
                                          {r.direct_ms !== null && r.tunnel_ms !== null
                                            ? `${r.direct_ms}→${r.tunnel_ms}ms`
                                            : r.tunnel_ms !== null
                                            ? `${r.tunnel_ms}ms`
                                            : r.direct_ms !== null
                                            ? `${r.direct_ms}ms`
                                            : "—"}
                                        </span>
                                      )}
                                      <span className={`route-via-badge ${r.via}`}>{viaText}</span>
                                    </div>
                                  </div>
                                );
                              })}
                            </div>
                          )}
                        </div>
                      )}

                      {hasProxyPreferredHint && (
                        <div className="smartlag-info-hint" role="note">
                          <span>ℹ️</span>
                          <span>
                            {lang === "tr"
                              ? "ROB RUN önceki oturumdan aktarma (relay) modunda kalmış olabilir; doğrudan EU-0 için oyunu bir kez yeniden başlatın."
                              : "ROB RUN may be in relay mode from a prior session; restart ROB RUN once for direct EU-0."}
                          </span>
                        </div>
                      )}
                    </section>
                  );
                })()}

                {/* Performans & Oyun Modu */}
                <div className="pref-section-title">{t.gamingModeSectionTitle}</div>
                <div className="pref-card">
                  <div className="pref-row">
                    <div className="pref-meta">
                      <div className="pref-badge-row">
                        <span className="pref-name">{t.gamingModeLabel}</span>
                        <span className="pill-badge pill-emerald">{t.networkPingBadge}</span>
                      </div>
                      <span className="pref-desc">
                        {t.gamingModeDesc}
                      </span>
                    </div>
                    <div
                      className={`switch ${cfg.gaming_mode ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        patch({ gaming_mode: !cfg.gaming_mode });
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <div className="pref-badge-row">
                        <span className="pref-name">{t.gamePriorityBoostLabel}</span>
                        <span className="pill-badge pill-cyan">{t.extraSettingBadge}</span>
                      </div>
                      <span className="pref-desc">
                        {t.gamePriorityBoostDescPart1}
                        {t.gamePriorityBoostDescStrong1 ? <strong>{t.gamePriorityBoostDescStrong1}</strong> : null}
                        {t.gamePriorityBoostDescPart3}
                      </span>
                    </div>
                    <div
                      className={`switch ${cfg.game_priority_boost ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        patch({ game_priority_boost: !cfg.game_priority_boost });
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.autoHealingLabel}</span>
                      <span className="pref-desc">{t.autoHealingDesc}</span>
                    </div>
                    <div
                      className={`switch ${cfg.auto_healing ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        patch({ auto_healing: !cfg.auto_healing });
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{lang === "tr" ? "Hata Raporunu Otomatik Gönder" : "Auto-send error reports"}</span>
                      <span className="pref-desc">
                        {lang === "tr"
                          ? "Motor ciddi bir hata verirse tanı logu geliştiriciye gönderilir (kişisel bilgi içermez)."
                          : "If the engine hits a serious error, a diagnostic log is sent to the developer (no personal data)."}
                      </span>
                    </div>
                    <div
                      className={`switch ${cfg.auto_send_diagnostics !== false ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        patch({ auto_send_diagnostics: cfg.auto_send_diagnostics === false });
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{lang === "tr" ? "Logları Şimdi Gönder" : "Send logs now"}</span>
                      <span className="pref-desc">
                        {lang === "tr" ? "Sorun yaşıyorsan tanı raporunu tek tıkla gönder." : "Having trouble? Send the diagnostic report in one click."}
                      </span>
                    </div>
                    <button
                      className="scanned-add-btn"
                      disabled={sendingDiag}
                      onClick={async () => {
                        setSendingDiag(true);
                        try {
                          await invoke<string>("send_diagnostics_now");
                          setSuccessMsg(lang === "tr" ? "Tanı raporu gönderildi, teşekkürler!" : "Diagnostic report sent, thank you!");
                        } catch (e) {
                          setErr(String(e));
                        } finally {
                          setSendingDiag(false);
                        }
                      }}
                    >
                      {sendingDiag ? "..." : lang === "tr" ? "Gönder" : "Send"}
                    </button>
                  </div>
                </div>

                {/* Discord Onarım Merkezi */}
                <div className="pref-section-title">{t.discordRepairSectionTitle}</div>
                <div className="pref-card">
                  <div className="discord-diag-card">
                    <div className="diag-row">
                      <span className="diag-label">{t.discordRelay18809}</span>
                      <span className={`diag-val ${discordDiag?.relay_ok ? "ok" : "warn"}`}>
                        {discordDiag?.relay_ok ? t.discordRelayReady : t.discordRelayWaiting}
                      </span>
                    </div>
                    <div className="diag-row">
                      <span className="diag-label">{t.discordSettingsJson}</span>
                      <span className={`diag-val ${discordDiag?.patched ? "ok" : "warn"}`}>
                        {discordDiag?.patched ? t.discordSettingsPatched : t.discordSettingsStandard}
                      </span>
                    </div>
                    <div className="diag-row">
                      <span className="diag-label">{t.discordProcessStatus}</span>
                      <span className={`diag-val ${discordDiag?.running ? "ok" : "warn"}`}>
                        {discordDiag?.running ? t.discordProcessRunning : t.discordProcessStopped}
                      </span>
                    </div>
                  </div>

                  <div className="tool-buttons-row" style={{ marginTop: 6 }}>
                    <button
                      className="tool-btn"
                      onClick={() => {
                        if (soundEnabled) playTone("click");
                        handleRepairDiscord();
                      }}
                      disabled={repairingDiscord}
                      title={t.discordRepairTitle}
                    >
                      {repairingDiscord ? t.discordRepairBusy : t.discordRepairBtn}
                    </button>
                  </div>
                </div>
              </>
            )}

            {/* SUBTAB 3: KİŞİSELLEŞTİRME */}
            {prefSubTab === "kisisellestir" && (
              <>
                {/* Görsel Temalar */}
                <div className="pref-section-title">{t.visualThemesSectionTitle}</div>
                <div className="pref-card">
                  <div className="field-group">
                    <label className="field-label" style={{ marginBottom: 6 }}>{t.themeLabel}</label>
                    <div className="theme-grid">
                      {THEMES.map((itemTheme) => {
                        const isActive = theme === itemTheme.id;
                        return (
                          <button
                            key={itemTheme.id}
                            type="button"
                            className={`theme-badge-btn ${isActive ? "active" : ""}`}
                            style={{
                              background: itemTheme.bg,
                              borderColor: isActive ? itemTheme.accent : `${itemTheme.accent}44`,
                              color: isActive ? "#ffffff" : "#c5cbd8",
                            }}
                            onClick={() => {
                              if (soundEnabled) playTone("click");
                              setTheme(itemTheme.id);
                            }}
                          >
                            <span
                              className="theme-color-dot"
                              style={{
                                background: itemTheme.dot,
                                boxShadow: isActive ? `0 0 8px ${itemTheme.dot}` : `0 0 4px ${itemTheme.dot}88`,
                              }}
                            />
                            <span className="theme-badge-name">{itemTheme.name}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>
                </div>

                {/* Görünüm & Deneyim Tercihleri */}
                <div className="pref-section-title">{t.appearanceSectionTitle}</div>
                <div className="pref-card">
                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.densityLabel}</span>
                      <span className="pref-desc">{t.densityDesc}</span>
                    </div>
                    <div style={{ display: "flex", gap: 6 }}>
                      <button
                        className={`secondary-btn ${cardDensity === "comfortable" ? "active" : ""}`}
                        style={{
                          padding: "5px 10px",
                          fontSize: 11,
                          borderColor: cardDensity === "comfortable" ? "var(--accent)" : "var(--border)",
                          background: cardDensity === "comfortable" ? "rgba(99, 102, 241, 0.18)" : "transparent",
                        }}
                        onClick={() => {
                          if (soundEnabled) playTone("click");
                          setCardDensity("comfortable");
                        }}
                      >
                        {t.densityComfortable}
                      </button>
                      <button
                        className={`secondary-btn ${cardDensity === "compact" ? "active" : ""}`}
                        style={{
                          padding: "5px 10px",
                          fontSize: 11,
                          borderColor: cardDensity === "compact" ? "var(--accent)" : "var(--border)",
                          background: cardDensity === "compact" ? "rgba(99, 102, 241, 0.18)" : "transparent",
                        }}
                        onClick={() => {
                          if (soundEnabled) playTone("click");
                          setCardDensity("compact");
                        }}
                      >
                        {t.densityCompact}
                      </button>
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.ambientGlowLabel}</span>
                      <span className="pref-desc">{t.ambientGlowDesc}</span>
                    </div>
                    <div
                      className={`switch ${ambientGlow ? "checked" : ""}`}
                      onClick={() => {
                        if (soundEnabled) playTone("toggle");
                        setAmbientGlow(!ambientGlow);
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>

                  <div className="pref-divider" />

                  <div className="pref-row">
                    <div className="pref-meta">
                      <span className="pref-name">{t.soundEffectsLabel}</span>
                      <span className="pref-desc">{t.soundEffectsDesc}</span>
                    </div>
                    <div
                      className={`switch ${soundEnabled ? "checked" : ""}`}
                      onClick={() => {
                        const next = !soundEnabled;
                        setSoundEnabled(next);
                        patch({ sound_enabled: next });
                        if (next) {
                          setTimeout(() => playTone("toggle"), 40);
                        }
                      }}
                    >
                      <div className="switch-thumb" />
                    </div>
                  </div>
                </div>
              </>
            )}
          </section>
        )}

        {/* Floating Notification Toasts */}
        {err && (
          <div className="alert-toast alert-error" role="alert">
            <span className="alert-icon">⚠️</span>
            <span className="alert-text">{err}</span>
            <button className="toast-close" onClick={() => setErr(null)}>✕</button>
          </div>
        )}

        {successMsg && (
          <div className="alert-toast alert-success" role="alert">
            <span className="alert-icon">✅</span>
            <span className="alert-text">{successMsg}</span>
            <button className="toast-close" onClick={() => setSuccessMsg(null)}>✕</button>
          </div>
        )}
      </div>

      {/* Rebuilt Zero-Bug Add Platform / Game Studio Modal */}
      {showAddModal && (
        <div
          className="modal-backdrop modal-backdrop-sheet"
          role="dialog"
          aria-modal="true"
          aria-label={t.addModalTitle}
          onClick={() => setShowAddModal(false)}
        >
          <div className="modal-dialog modal-wide add-platform-sheet" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header add-sheet-header">
              <div className="add-sheet-title-group">
                <h3 className="modal-title">{t.addModalTitle}</h3>
                {modalAddedCount > 0 && (
                  <span className="sheet-added-counter">
                    +{modalAddedCount} {lang === "tr" ? "eklendi" : "added"}
                  </span>
                )}
              </div>

              <div className="add-sheet-header-right">
                <div className="modal-segmented compact-segmented">
                  <button
                    type="button"
                    className={`segment-btn ${addModalTab === "scan" ? "active" : ""}`}
                    onClick={() => {
                      if (soundEnabled) playTone("click");
                      setAddModalTab("scan");
                    }}
                  >
                    {t.scanTab}
                  </button>
                  <button
                    type="button"
                    className={`segment-btn ${addModalTab === "manual" ? "active" : ""}`}
                    onClick={() => {
                      if (soundEnabled) playTone("click");
                      setAddModalTab("manual");
                    }}
                  >
                    {t.manualTab}
                  </button>
                </div>

                <button
                  type="button"
                  className="modal-close"
                  aria-label={t.closeBtn}
                  onClick={() => setShowAddModal(false)}
                >
                  ✕
                </button>
              </div>
            </div>

            <div className="modal-body add-sheet-body">
              {addModalTab === "scan" ? (
                <div className="scanned-controls">
                  <div className="scanned-search-row">
                    <div className="scanned-search-wrap">
                      <span className="scanned-search-glyph">🔍</span>
                      <input
                        ref={scanSearchInputRef}
                        className="scanned-search-input"
                        placeholder={t.scannedSearchPlaceholder}
                        value={scannedSearch}
                        onChange={(e) => setScannedSearch(e.target.value)}
                      />
                      {scannedSearch && (
                        <button
                          type="button"
                          className="scanned-search-clear"
                          onClick={() => setScannedSearch("")}
                          aria-label="Clear search"
                        >
                          ✕
                        </button>
                      )}
                    </div>
                    <button
                      type="button"
                      className="pick-exe-btn"
                      onClick={handlePickExeFile}
                      title={t.pickExeTitle}
                    >
                      {t.pickExeBtn}
                    </button>
                    <button
                      type="button"
                      className={`refresh-scan-btn ${loadingScannedApps ? "spinning" : ""}`}
                      onClick={loadScannedApps}
                      disabled={loadingScannedApps}
                      title={t.refreshScanTitle}
                      aria-label={t.refreshScanTitle}
                    >
                      <span className="rescan-glyph">🔄</span>
                    </button>
                  </div>

                  <div className="scanned-filter-pills">
                    <button
                      type="button"
                      className={`scanned-filter-pill ${scannedFilter === "all" ? "active" : ""}`}
                      onClick={() => setScannedFilter("all")}
                    >
                      {t.scannedAllFilter(scannedApps.length)}
                    </button>
                    <button
                      type="button"
                      className={`scanned-filter-pill ${scannedFilter === "running" ? "active" : ""}`}
                      onClick={() => setScannedFilter("running")}
                    >
                      {t.scannedRunningFilter(runningScannedCount)}
                    </button>
                    <button
                      type="button"
                      className={`scanned-filter-pill ${scannedFilter === "games" ? "active" : ""}`}
                      onClick={() => setScannedFilter("games")}
                    >
                      {t.scannedGamesFilter(scannedApps.filter((a) => a.category === "game").length)}
                    </button>
                    <button
                      type="button"
                      className={`scanned-filter-pill ${scannedFilter === "apps" ? "active" : ""}`}
                      onClick={() => setScannedFilter("apps")}
                    >
                      {t.scannedAppsFilter(scannedApps.filter((a) => a.category === "app").length)}
                    </button>
                    <button
                      type="button"
                      className={`scanned-filter-pill ${scannedFilter === "stopped" ? "active" : ""}`}
                      onClick={() => setScannedFilter("stopped")}
                    >
                      {t.scannedStoppedFilter(stoppedScannedCount)}
                    </button>
                  </div>

                  <div className="scanned-list">
                    {loadingScannedApps ? (
                      <>
                        {[0, 1, 2, 3, 4, 5].map((sk) => (
                          <div key={sk} className="scanned-skeleton-card">
                            <div className="sk-icon" />
                            <div className="sk-lines">
                              <div className="sk-line wide" />
                              <div className="sk-line narrow" />
                            </div>
                          </div>
                        ))}
                      </>
                    ) : scannedApps.length === 0 ? (
                      <div className="scanned-empty-box">
                        <span className="scanned-empty-ico">🔍</span>
                        <p>
                          {lang === "tr"
                            ? "Uygulamalar henüz listelenmedi veya bulunamadı."
                            : "No applications found yet."}
                        </p>
                        <button type="button" className="primary-btn" onClick={loadScannedApps}>
                          ⚡ {lang === "tr" ? "Yeniden Tara" : "Scan Again"}
                        </button>
                      </div>
                    ) : filteredScannedApps.length === 0 ? (
                      <div className="scanned-empty-box">
                        <p>{t.noAppsFound}</p>
                        {scannedSearch && (
                          <button
                            type="button"
                            className="secondary-btn"
                            onClick={() => {
                              setScannedSearch("");
                              setScannedFilter("all");
                            }}
                          >
                            {lang === "tr" ? "Filtreyi Temizle" : "Clear Filter"}
                          </button>
                        )}
                      </div>
                    ) : (
                      filteredScannedApps.map((item) => {
                        const itemExeLower = item.exe_name.toLowerCase();
                        const matchedCustom = cfg.custom_platforms.find(
                          (cp) =>
                            cp.exe_name?.toLowerCase() === itemExeLower ||
                            cp.id === item.id
                        );
                        const isBuiltIn = cat.apps.some(
                          (ca) =>
                            ca.id === item.id ||
                            ca.exes?.some((e) => e.toLowerCase() === itemExeLower)
                        );

                        return (
                          <div
                            key={item.id}
                            className={`scanned-app-item ${matchedCustom || isBuiltIn ? "is-added" : ""}`}
                          >
                            <div className="scanned-app-left">
                              <span className="scanned-app-icon">{item.icon}</span>
                              <div className="scanned-app-info">
                                <div className="scanned-name-line">
                                  <span className="scanned-app-name" title={item.name}>
                                    {item.name}
                                  </span>
                                  {item.is_running && (
                                    <span
                                      className="scanned-live-dot"
                                      title={lang === "tr" ? "Şu an çalışıyor" : "Running now"}
                                    />
                                  )}
                                </div>
                                <span className="scanned-app-exe" title={item.exe_path || item.exe_name}>
                                  {item.exe_name}
                                </span>
                              </div>
                            </div>

                            <div className="scanned-app-right">
                              {isBuiltIn ? (
                                <span className="scanned-builtin-badge">
                                  ✓ {lang === "tr" ? "Yerleşik" : "Built-in"}
                                </span>
                              ) : matchedCustom ? (
                                <button
                                  type="button"
                                  className="scanned-added-toggle"
                                  onClick={() => {
                                    if (soundEnabled) playTone("click");
                                    removeCustomPlatform(matchedCustom.id);
                                  }}
                                  title={lang === "tr" ? "Listeden kaldırmak için tıkla" : "Click to remove"}
                                >
                                  <span className="added-default">{t.alreadyAddedBadge}</span>
                                  <span className="added-hover">
                                    ✕ {lang === "tr" ? "Kaldır" : "Remove"}
                                  </span>
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  className="scanned-add-btn"
                                  onClick={() => handleAddScannedApp(item)}
                                  title={t.addToListTitle(item.name)}
                                >
                                  {t.addToListBtn}
                                </button>
                              )}
                            </div>
                          </div>
                        );
                      })
                    )}
                  </div>
                </div>
              ) : (
                <div className="manual-web-grid">
                  <div className="manual-col-left">
                    <div className="field-group">
                      <label className="field-label">{t.categoryLabel}</label>
                      <div className="modal-segmented">
                        <button
                          type="button"
                          className={`segment-btn ${addCategory === "app" ? "active" : ""}`}
                          onClick={() => setAddCategory("app")}
                        >
                          {t.appCategoryBtn}
                        </button>
                        <button
                          type="button"
                          className={`segment-btn ${addCategory === "game" ? "active" : ""}`}
                          onClick={() => setAddCategory("game")}
                        >
                          {t.gameCategoryBtn}
                        </button>
                      </div>
                    </div>

                    <div className="field-group">
                      <label className="field-label">{t.platformNameLabel}</label>
                      <input
                        className="text-input"
                        placeholder={t.platformNamePlaceholder}
                        value={addName}
                        onChange={(e) => setAddName(e.target.value)}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") handleSaveCustomPlatform();
                        }}
                      />
                    </div>

                    <div className="field-group">
                      <label className="field-label">{t.websiteLabel}</label>
                      <input
                        className="text-input"
                        placeholder={t.websitePlaceholder}
                        value={addUrl}
                        onChange={(e) => {
                          setAddUrl(e.target.value);
                          setExcludedPreviewDomains([]);
                        }}
                        onKeyDown={(e) => {
                          if (e.key === "Enter") handleSaveCustomPlatform();
                        }}
                      />
                      <span className="field-hint">{t.websiteHint}</span>
                    </div>

                    <div className="field-group">
                      <label className="field-label">
                        {lang === "tr" ? "İsteğe Bağlı Uygulama (.exe)" : "Optional Executable (.exe)"}
                      </label>
                      <div className="manual-exe-row">
                        <button
                          type="button"
                          className="pick-exe-btn"
                          onClick={handlePickManualExe}
                        >
                          📁 {addManualExe ? addManualExe.name : (lang === "tr" ? ".exe Dosyası Bağla" : "Attach .exe")}
                        </button>
                        {addManualExe && (
                          <button
                            type="button"
                            className="manual-exe-clear"
                            onClick={() => setAddManualExe(null)}
                            title={lang === "tr" ? "Bağlı .exe dosyasını kaldır" : "Detach .exe"}
                          >
                            ✕
                          </button>
                        )}
                      </div>
                    </div>
                  </div>

                  <div className="manual-col-right">
                    <div className="manual-preview-panel">
                      <div className="preview-panel-head">
                        <span className="preview-label">
                          {t.detectedDomainsLabel(effectiveManualDomains.length)}
                        </span>
                        {excludedPreviewDomains.length > 0 && (
                          <button
                            type="button"
                            className="chip-action-btn"
                            onClick={() => setExcludedPreviewDomains([])}
                          >
                            {lang === "tr" ? "Geri Al" : "Restore"}
                          </button>
                        )}
                      </div>

                      <div className="manual-extra-domain-row">
                        <input
                          className="text-input manual-extra-input"
                          placeholder={lang === "tr" ? "Ek alan adı ekle (ör. cdn.site.com)" : "Add domain (e.g. cdn.site.com)"}
                          value={manualDomainDraft}
                          onChange={(e) => setManualDomainDraft(e.target.value)}
                          onKeyDown={(e) => {
                            if (e.key === "Enter" && manualDomainDraft.trim()) {
                              e.preventDefault();
                              const clean = manualDomainDraft.trim().replace(/^https?:\/\//i, "").split("/")[0].toLowerCase();
                              if (clean) {
                                setManualExtraDomains((prev) => Array.from(new Set([...prev, clean])));
                                setExcludedPreviewDomains((prev) => prev.filter((x) => x !== clean));
                                setManualDomainDraft("");
                              }
                            }
                          }}
                        />
                        <button
                          type="button"
                          className="scanned-add-btn"
                          onClick={() => {
                            const clean = manualDomainDraft.trim().replace(/^https?:\/\//i, "").split("/")[0].toLowerCase();
                            if (clean) {
                              setManualExtraDomains((prev) => Array.from(new Set([...prev, clean])));
                              setExcludedPreviewDomains((prev) => prev.filter((x) => x !== clean));
                              setManualDomainDraft("");
                            }
                          }}
                        >
                          +
                        </button>
                      </div>

                      <div className="preview-chips-scroll">
                        {effectiveManualDomains.length === 0 ? (
                          <span className="preview-empty-hint">
                            {lang === "tr"
                              ? "Web adresi veya platform adı yazdığınızda ilgili tüm alt alan adları burada otomatik listelenir."
                              : "Type a website or name to auto-discover related domains here."}
                          </span>
                        ) : (
                          effectiveManualDomains.map((d) => (
                            <span key={d} className="preview-chip removable">
                              <span>{d}</span>
                              <button
                                type="button"
                                className="preview-chip-x"
                                onClick={() => setExcludedPreviewDomains((prev) => [...prev, d])}
                                aria-label={`Remove ${d}`}
                              >
                                ×
                              </button>
                            </span>
                          ))
                        )}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>

            <div className="modal-footer add-sheet-footer">
              <span className="sheet-footer-hint">
                {addModalTab === "scan"
                  ? (lang === "tr"
                      ? "Birden fazla uygulama veya oyunu pencere kapanmadan ekleyebilirsiniz."
                      : "Add multiple apps or games without closing this window.")
                  : (lang === "tr"
                      ? "Kaydettiğiniz platform anında aktif listeye eklenir."
                      : "Saved platforms are activated immediately.")}
              </span>
              <div className="sheet-footer-actions">
                <button type="button" className="secondary-btn" onClick={() => setShowAddModal(false)}>
                  {modalAddedCount > 0 ? (lang === "tr" ? "Tamam" : "Done") : t.closeBtn}
                </button>
                {addModalTab === "manual" && (
                  <button
                    type="button"
                    className="primary-btn"
                    onClick={handleSaveCustomPlatform}
                    disabled={!addName.trim() && !addUrl.trim() && !addManualExe && effectiveManualDomains.length === 0}
                  >
                    {t.saveActivateBtn}
                  </button>
                )}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Health Check Modal */}
      {showHealthModal && (
        <div className="modal-backdrop" onClick={() => setShowHealthModal(false)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <h3 className="modal-title">{t.healthTitle}</h3>
              <button className="modal-close" onClick={() => setShowHealthModal(false)}>
                ✕
              </button>
            </div>

            <div className="modal-body">
              {checkingHealth ? (
                <div className="boot-container" style={{ height: 160 }}>
                  <div className="spinner" />
                  <p>{t.healthTesting}</p>
                </div>
              ) : networkHealth ? (
                <div className="health-list">
                  <div className="health-item">
                    <div className="health-item-left">
                      <div>
                        <div className="health-item-title">{t.windivertLabel}</div>
                        <div className="health-item-desc">{t.windivertDesc}</div>
                      </div>
                    </div>
                    <span className={`health-status-badge ${networkHealth.windivert_driver_ok ? "ok" : "fail"}`}>
                      {networkHealth.windivert_driver_ok ? t.healthActive : t.healthError}
                    </span>
                  </div>

                  <div className="health-item">
                    <div className="health-item-left">
                      <div>
                        <div className="health-item-title">{t.proxyLabel}</div>
                        <div className="health-item-desc">{t.proxyDesc}</div>
                      </div>
                    </div>
                    <span className={`health-status-badge ${networkHealth.proxy_clean ? "ok" : "fail"}`}>
                      {networkHealth.proxy_clean ? t.healthClean : t.healthProxyDetected}
                    </span>
                  </div>

                  <div className="health-item">
                    <div className="health-item-left">
                      <div>
                        <div className="health-item-title">{t.dohLabel}</div>
                        <div className="health-item-desc">{t.dohDesc(networkHealth.active_doh_provider)}</div>
                      </div>
                    </div>
                    <span className={`health-status-badge ${networkHealth.doh_ok ? "ok" : "fail"}`}>
                      {networkHealth.doh_ok ? t.healthOk : t.healthFail}
                    </span>
                  </div>

                  <div className="health-item">
                    <div className="health-item-left">
                      <div>
                        <div className="health-item-title">{t.discordRelayLabel}</div>
                        <div className="health-item-desc">{t.discordRelayDesc}</div>
                      </div>
                    </div>
                    <span className={`health-status-badge ${networkHealth.discord_relay_ok ? "ok" : "fail"}`}>
                      {networkHealth.discord_relay_ok ? t.healthListening : t.healthClosed}
                    </span>
                  </div>
                </div>
              ) : (
                <p className="empty-state">{t.noHealthData}</p>
              )}
            </div>

            <div className="modal-footer">
              <button className="primary-btn" onClick={() => setShowHealthModal(false)}>
                {t.okBtn}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* EULA & Kullanım Şartları Modal */}
      {showEulaModal && (
        <div className="modal-backdrop" onClick={() => setShowEulaModal(false)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 440 }}>
            <div className="modal-header">
              <h3 className="modal-title">{t.eulaTitle}</h3>
              <button type="button" className="modal-close" onClick={() => setShowEulaModal(false)}>✕</button>
            </div>
            <div className="modal-body">
              <div className="eula-modal-body">
                <h4>{t.eulaSection1}</h4>
                <p>{t.eulaSection1Text}</p>

                <h4>{t.eulaSection2}</h4>
                <p>{t.eulaSection2Text}</p>

                <h4>{t.eulaSection3}</h4>
                <p>{t.eulaSection3Text}</p>

                <h4>{t.eulaSection4}</h4>
                <p>{t.eulaSection4Text}</p>
              </div>
            </div>
            <div className="modal-footer">
              <button className="primary-btn" onClick={() => setShowEulaModal(false)}>
                {t.agreeBtn}
              </button>
            </div>
          </div>
        </div>
      )}



      {/* Domain Suggestion & CDN Discovery Modal */}
      {showSuggestionModal && domainSuggestion && (
        <div className="modal-backdrop" onClick={() => setShowSuggestionModal(false)}>
          <div className="modal-dialog suggestion-modal" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div className="modal-title-with-badge">
                <span className="suggestion-sparkle">✨</span>
                <h3 className="modal-title">{t.suggestionTitle}</h3>
              </div>
              <button className="modal-close" onClick={() => setShowSuggestionModal(false)}>
                ✕
              </button>
            </div>

            <div className="modal-body">
              <div className="suggestion-intro-card">
                <div className="suggestion-target">
                  <span className="target-label">{t.targetDomainLabel}</span>
                  <span className="target-domain">{domainSuggestion.base_domain}</span>
                </div>
                <p className="suggestion-explanation">
                  {domainSuggestion.explanation}
                </p>
              </div>

              <div className="suggestion-list-header">
                <span className="suggestion-list-title">
                  {t.detectedServers(selectedSuggestions.length, domainSuggestion.suggestions.length)}
                </span>
                <div className="suggestion-select-actions">
                  <button
                    className="chip-action-btn"
                    onClick={() => setSelectedSuggestions(domainSuggestion.suggestions)}
                  >
                    {t.selectAllSuggestions}
                  </button>
                  <button
                    className="chip-action-btn"
                    onClick={() => setSelectedSuggestions([])}
                  >
                    {t.clearSuggestions}
                  </button>
                </div>
              </div>

              <div className="suggestion-scroll-list">
                {domainSuggestion.suggestions.map((dom) => {
                  const isChecked = selectedSuggestions.includes(dom);
                  return (
                    <label key={dom} className={`suggestion-row ${isChecked ? "checked" : ""}`}>
                      <input
                        type="checkbox"
                        checked={isChecked}
                        onChange={() => {
                          if (isChecked) {
                            setSelectedSuggestions(selectedSuggestions.filter((s) => s !== dom));
                          } else {
                            setSelectedSuggestions([...selectedSuggestions, dom]);
                          }
                        }}
                      />
                      <span className="suggestion-domain-name">{dom}</span>
                      {dom === domainSuggestion.base_domain && (
                        <span className="domain-primary-tag">{t.primaryDomainTag}</span>
                      )}
                    </label>
                  );
                })}
              </div>
            </div>

            <div className="modal-footer suggestion-footer">
              <button
                className="secondary-btn"
                onClick={() => handleConfirmSuggestions(true)}
                title={t.addOnlyMain(domainSuggestion.base_domain)}
              >
                {t.addOnlyMain(domainSuggestion.base_domain)}
              </button>
              <button
                className="primary-btn"
                onClick={() => handleConfirmSuggestions(false)}
                disabled={selectedSuggestions.length === 0}
              >
                {selectedSuggestions.length > 1
                  ? t.addSelectedBtn(selectedSuggestions.length)
                  : t.addSelectedSingle}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Release Notes Modal */}
      {showReleaseNotesModal && (
        <div className="modal-backdrop" onClick={() => setShowReleaseNotesModal(false)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 440 }}>
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 16 }}>🚀</span>
                <h3 className="modal-title">
                  {t.releaseNotesTitle(
                    justUpdatedVersion || updateInfo?.latest_version || updateInfo?.current_version || "0.9.0"
                  )}
                </h3>
              </div>
              <button className="modal-close" onClick={() => setShowReleaseNotesModal(false)}>✕</button>
            </div>
            <div className="modal-body" style={{ maxHeight: "320px", overflowY: "auto", padding: "14px 16px" }}>
              <div className="release-notes-list">
                {(() => {
                  const targetVer = justUpdatedVersion || updateInfo?.latest_version || updateInfo?.current_version || "0.9.0";
                  const notesText = updateInfo?.release_notes?.trim();

                  if (notesText && notesText.length > 0) {
                    return notesText.split("\n").map((line, idx) => {
                      const trimmed = line.trim();
                      if (!trimmed) return <div key={idx} style={{ height: 6 }} />;
                      if (trimmed.startsWith("-") || trimmed.startsWith("•") || trimmed.startsWith("*")) {
                        return (
                          <div key={idx} className="release-note-item" style={{ display: "flex", gap: 8, marginBottom: 8, fontSize: 12.5, lineHeight: 1.45, color: "var(--text-main)" }}>
                            <span style={{ color: "#10b981", fontWeight: "bold" }}>•</span>
                            <span>{trimmed.replace(/^[-•*]\s*/, "")}</span>
                          </div>
                        );
                      }
                      if (trimmed.startsWith("###") || trimmed.startsWith("##") || trimmed.endsWith(":")) {
                        return (
                          <div key={idx} style={{ fontWeight: 700, fontSize: 13, color: "var(--primary-color, #10b981)", marginTop: idx > 0 ? 10 : 0, marginBottom: 6 }}>
                            {trimmed.replace(/^#+\s*/, "")}
                          </div>
                        );
                      }
                      return (
                        <p key={idx} style={{ fontSize: 12.5, color: "var(--text-muted)", marginBottom: 8, lineHeight: 1.4 }}>
                          {trimmed}
                        </p>
                      );
                    });
                  }

                  // Fallback to built-in highlights
                  const fallbackList = getReleaseHighlights(targetVer, lang);
                  return fallbackList.map((item, idx) => (
                    <div key={idx} className="release-note-item" style={{ display: "flex", gap: 8, marginBottom: 8, fontSize: 12.5, lineHeight: 1.45, color: "var(--text-main)" }}>
                      <span style={{ color: "#10b981", fontWeight: "bold" }}>•</span>
                      <span>{item}</span>
                    </div>
                  ));
                })()}
              </div>
            </div>
            <div className="modal-footer" style={{ display: "flex", justifyContent: "space-between", alignItems: "center", paddingTop: 10 }}>
              <div style={{ display: "flex", gap: 8, alignItems: "center" }}>
                <button className="secondary-btn" onClick={() => setShowReleaseNotesModal(false)}>
                  {t.closeBtn2}
                </button>
                <button
                  className="secondary-btn"
                  onClick={() => {
                    invoke("open_url", { url: "https://github.com/BaranK35/Slipstream2/releases" }).catch(() => {});
                  }}
                  style={{ fontSize: 11, opacity: 0.85, padding: "6px 10px" }}
                  title="GitHub Releases"
                >
                  GitHub ↗
                </button>
              </div>
              {updateInfo?.has_update && (
                <button
                  className="primary-btn"
                  onClick={() => {
                    setShowReleaseNotesModal(false);
                    handleApplyUpdate();
                  }}
                  disabled={updating}
                  style={{ padding: "8px 16px" }}
                >
                  {updating ? t.downloadingText : t.updateNowBtn2}
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* Discord Feedback Modal */}
      {showFeedbackModal && (
        <div className="modal-backdrop" onClick={() => setShowFeedbackModal(false)}>
          <div className="modal-dialog feedback-modal-dialog" onClick={(e) => e.stopPropagation()}>
            <div className="modal-header">
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 16 }}>💬</span>
                <h3 className="modal-title">{t.feedbackModalTitle}</h3>
              </div>
              <button
                className="modal-close"
                onClick={() => {
                  if (soundEnabled) playTone("click");
                  setShowFeedbackModal(false);
                }}
              >
                ✕
              </button>
            </div>

            <div className="modal-body feedback-modal-body">
              {/* Category Selector */}
              <div className="feedback-field">
                <label className="feedback-label">{t.feedbackCategoryLabel}</label>
                <div className="feedback-cat-pills">
                  <button
                    type="button"
                    className={`feedback-cat-btn bug ${feedbackCategory === "bug" ? "active" : ""}`}
                    onClick={() => {
                      if (soundEnabled) playTone("click");
                      setFeedbackCategory("bug");
                    }}
                  >
                    {t.feedbackCategoryBug}
                  </button>
                  <button
                    type="button"
                    className={`feedback-cat-btn feature ${feedbackCategory === "feature" ? "active" : ""}`}
                    onClick={() => {
                      if (soundEnabled) playTone("click");
                      setFeedbackCategory("feature");
                    }}
                  >
                    {t.feedbackCategoryFeature}
                  </button>
                  <button
                    type="button"
                    className={`feedback-cat-btn general ${feedbackCategory === "general" ? "active" : ""}`}
                    onClick={() => {
                      if (soundEnabled) playTone("click");
                      setFeedbackCategory("general");
                    }}
                  >
                    {t.feedbackCategoryGeneral}
                  </button>
                </div>
              </div>

              {/* Sender Name / Discord Username */}
              <div className="feedback-field">
                <label className="feedback-label">{t.feedbackSenderLabel}</label>
                <input
                  type="text"
                  className="feedback-input"
                  placeholder={t.feedbackSenderPlaceholder}
                  value={feedbackSender}
                  onChange={(e) => setFeedbackSender(e.target.value)}
                />
                {systemIdentity && (
                  <div className="feedback-identity-hint">
                    🖥️ {systemIdentity.username} @ {systemIdentity.computer_name} ({systemIdentity.short_machine_id})
                  </div>
                )}
              </div>

              {/* Message / Description */}
              <div className="feedback-field">
                <label className="feedback-label">{t.feedbackMessageLabel}</label>
                <textarea
                  className="feedback-textarea"
                  rows={4}
                  placeholder={t.feedbackMessagePlaceholder}
                  value={feedbackMessage}
                  onChange={(e) => setFeedbackMessage(e.target.value)}
                />
              </div>

              {/* Attach Diagnostics Checkbox */}
              <div className="feedback-checkbox-row" onClick={() => setAttachSysInfo(!attachSysInfo)}>
                <input
                  type="checkbox"
                  checked={attachSysInfo}
                  onChange={(e) => setAttachSysInfo(e.target.checked)}
                  onClick={(e) => e.stopPropagation()}
                />
                <div>
                  <div className="feedback-checkbox-label">{t.feedbackAttachSysInfoLabel}</div>
                  <div className="feedback-checkbox-desc">{t.feedbackSysInfoHint}</div>
                </div>
              </div>

              {/* Error Banner */}
              {feedbackError && (
                <div className="feedback-error-banner">
                  ⚠️ {feedbackError}
                </div>
              )}
            </div>

            <div className="modal-footer" style={{ display: "flex", justifyContent: "space-between", alignItems: "center" }}>
              <button
                type="button"
                className="secondary-btn"
                onClick={() => {
                  if (soundEnabled) playTone("click");
                  setShowFeedbackModal(false);
                }}
              >
                {t.closeBtn}
              </button>
              <button
                type="button"
                className="primary-btn feedback-submit-btn"
                onClick={handleSendFeedback}
                disabled={sendingFeedback}
              >
                {sendingFeedback ? t.feedbackSendingBtn : t.feedbackSendBtn}
              </button>
            </div>
          </div>
        </div>
      )}

            {/* Clear All Custom Domains Confirmation Modal */}
      {showClearAllConfirmModal && cfg && (
        <div className="modal-backdrop" onClick={() => setShowClearAllConfirmModal(false)}>
          <div className="modal-dialog" onClick={(e) => e.stopPropagation()} style={{ maxWidth: 420, border: "1px solid rgba(239, 68, 68, 0.4)" }}>
            <div className="modal-header" style={{ borderBottom: "1px solid rgba(239, 68, 68, 0.2)" }}>
              <div style={{ display: "flex", alignItems: "center", gap: 8 }}>
                <span style={{ fontSize: 18 }}>⚠️</span>
                <h3 className="modal-title" style={{ color: "#f87171" }}>
                  {t.clearAllDomainsTitle}
                </h3>
              </div>
              <button
                className="modal-close"
                onClick={() => {
                  if (soundEnabled) playTone("click");
                  setShowClearAllConfirmModal(false);
                }}
              >
                ✕
              </button>
            </div>
            <div className="modal-body" style={{ padding: "16px", fontSize: "13px", color: "var(--text-main, #e2e8f0)", lineHeight: 1.6 }}>
              <p style={{ margin: "0 0 12px 0" }}>
                {t.clearAllDomainsDesc(cfg.custom_domains.length)}
              </p>
              <div style={{
                background: "rgba(239, 68, 68, 0.08)",
                border: "1px dashed rgba(239, 68, 68, 0.3)",
                borderRadius: "8px",
                padding: "10px 12px",
                fontSize: "12px",
                color: "#fca5a5",
                display: "flex",
                alignItems: "center",
                gap: 8
              }}>
                <span>🗑️</span>
                <span>{t.tabCustomRules(cfg.custom_domains.length)}</span>
              </div>
            </div>
            <div className="modal-footer" style={{ display: "flex", justifyContent: "flex-end", gap: 10, padding: "12px 16px" }}>
              <button
                type="button"
                className="secondary-btn"
                onClick={() => {
                  if (soundEnabled) playTone("click");
                  setShowClearAllConfirmModal(false);
                }}
                style={{ padding: "8px 16px" }}
              >
                {t.cancelBtn}
              </button>
              <button
                type="button"
                className="primary-btn"
                onClick={handleConfirmClearAllDomains}
                style={{
                  background: "linear-gradient(135deg, #ef4444 0%, #b91c1c 100%)",
                  border: "none",
                  boxShadow: "0 0 16px rgba(239, 68, 68, 0.4)",
                  padding: "8px 18px",
                  fontWeight: 600
                }}
              >
                🗑️ {t.clearAllDomainsBtn}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Compact Flyout Footer */}
      <footer className="footer">
        <div className="footer-status-group">
          <span className="footer-status">
            {on ? t.protectionActive : t.serviceOff}
          </span>
          {smartLag.enabled && (
            <span className={`footer-smartlag-pill ${smartLag.phase === "standby" ? "standby" : "on"}`}>
              🚀 {smartLag.phase === "standby" ? "ROB RUN" : "SmartLag"}
            </span>
          )}
        </div>
        <button
          className="quit-btn"
          title={t.quitAppTitle}
          onClick={handleQuitApp}
        >
          {t.quitAppBtn}
        </button>
      </footer>
    </div>
  );
}

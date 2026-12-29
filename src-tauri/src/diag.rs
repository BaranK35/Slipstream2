//! Diagnostics, structured logging, crash capture, bounded command execution and
//! automatic (rate-limited) log reporting for Slipstream.
//!
//! Goals:
//! * Every important engine event is written to `slipstream.log` (rotating, size capped).
//! * Panics are captured to the log and reported on the next start even if the process died.
//! * No external command or thread join can ever block the engine forever (`output_t`, `join_timeout`).
//! * On real failures a full diagnostic report is uploaded (opt-out via `auto_send_diagnostics`),
//!   with user name / computer name redacted and the webhook URL never included.

use std::{
    collections::HashMap,
    fs,
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
    sync::{mpsc, Mutex, OnceLock},
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const LOG_FILE: &str = "slipstream.log";
const LOG_FILE_OLD: &str = "slipstream.log.old";
const CRASH_FILE: &str = "crash_pending.txt";
const SENT_FILE: &str = "diag_sent.txt";
const MAX_LOG_BYTES: u64 = 1_000_000;
const MAX_REPORTS_PER_HOUR: usize = 6;
const SAME_SIGNATURE_COOLDOWN_SECS: u64 = 20 * 60;
const DEFAULT_CMD_TIMEOUT: Duration = Duration::from_secs(20);

static LOG_DIR: OnceLock<PathBuf> = OnceLock::new();
static ENGINE_DIR: OnceLock<PathBuf> = OnceLock::new();
static LOG_WRITE_LOCK: Mutex<()> = Mutex::new(());
static LAST_SIGNATURES: OnceLock<Mutex<HashMap<String, u64>>> = OnceLock::new();

// ---------------------------------------------------------------------------
// Time helpers (no external crate): UTC civil time from the unix epoch.
// ---------------------------------------------------------------------------

pub fn unix_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

/// Converts days since 1970-01-01 to (year, month, day) in the proleptic Gregorian calendar.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn format_timestamp(secs: u64) -> String {
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let (y, m, d) = civil_from_days(days);
    format!(
        "{y:04}-{m:02}-{d:02} {:02}:{:02}:{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

pub fn timestamp() -> String {
    format_timestamp(unix_secs())
}

// ---------------------------------------------------------------------------
// Bounded command execution & thread joins (anti-hang primitives)
// ---------------------------------------------------------------------------

/// `Command::output()` replacement that can never block forever.
pub trait CmdTimeout {
    fn output_t(&mut self) -> io::Result<Output>;
    fn output_timeout(&mut self, limit: Duration) -> io::Result<Output>;
}

impl CmdTimeout for Command {
    fn output_t(&mut self) -> io::Result<Output> {
        self.output_timeout(DEFAULT_CMD_TIMEOUT)
    }

    fn output_timeout(&mut self, limit: Duration) -> io::Result<Output> {
        self.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = self.spawn()?;
        let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
        if let Some(mut s) = child.stdout.take() {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut b = Vec::new();
                let _ = s.read_to_end(&mut b);
                let _ = tx.send((true, b));
            });
        }
        if let Some(mut s) = child.stderr.take() {
            let tx = tx.clone();
            thread::spawn(move || {
                let mut b = Vec::new();
                let _ = s.read_to_end(&mut b);
                let _ = tx.send((false, b));
            });
        }
        drop(tx);

        let deadline = Instant::now() + limit;
        let status = loop {
            match child.try_wait()? {
                Some(st) => break Some(st),
                None => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        break None;
                    }
                    thread::sleep(Duration::from_millis(15));
                }
            }
        };

        let mut out = Vec::new();
        let mut err = Vec::new();
        let collect_deadline = Instant::now() + Duration::from_secs(2);
        while let Ok((is_out, buf)) = rx.recv_timeout(collect_deadline.saturating_duration_since(Instant::now())) {
            if is_out {
                out = buf;
            } else {
                err = buf;
            }
        }

        match status {
            Some(st) => Ok(Output { status: st, stdout: out, stderr: err }),
            None => {
                warn("cmd", &format!("Komut {limit:?} içinde bitmedi ve sonlandırıldı"));
                Err(io::Error::new(io::ErrorKind::TimedOut, "command timed out"))
            }
        }
    }
}

/// Waits for a thread to finish for at most `limit`; otherwise detaches it. Returns true if joined.
pub fn join_timeout(handle: thread::JoinHandle<()>, limit: Duration, what: &str) -> bool {
    let deadline = Instant::now() + limit;
    while !handle.is_finished() {
        if Instant::now() >= deadline {
            warn("thread", &format!("{what} {limit:?} içinde durmadı, arka planda bırakıldı"));
            return false;
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = handle.join();
    true
}

// ---------------------------------------------------------------------------
// Logging
// ---------------------------------------------------------------------------

pub fn set_engine_dir(p: PathBuf) {
    let _ = ENGINE_DIR.set(p);
}

fn log_path() -> Option<PathBuf> {
    LOG_DIR.get().map(|d| d.join(LOG_FILE))
}

pub fn log(level: &str, component: &str, msg: &str) {
    let Some(path) = log_path() else { return };
    let _guard = LOG_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() > MAX_LOG_BYTES {
            let old = path.with_file_name(LOG_FILE_OLD);
            let _ = fs::remove_file(&old);
            let _ = fs::rename(&path, &old);
        }
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{} [{level}] [{component}] {msg}", timestamp());
    }
}

pub fn info(component: &str, msg: &str) {
    log("INFO", component, msg);
}
pub fn warn(component: &str, msg: &str) {
    log("WARN", component, msg);
}
pub fn error(component: &str, msg: &str) {
    log("ERROR", component, msg);
}

/// Initializes logging + panic capture. Reports a crash captured during the previous run.
pub fn init(dir: &Path) {
    let _ = fs::create_dir_all(dir);
    let _ = LOG_DIR.set(dir.to_path_buf());
    info("boot", &format!("Slipstream v{} başlatıldı", env!("CARGO_PKG_VERSION")));

    let crash_dir = dir.to_path_buf();
    std::panic::set_hook(Box::new(move |pi| {
        let loc = pi
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "?".into());
        let payload = pi
            .payload()
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| pi.payload().downcast_ref::<String>().cloned())
            .unwrap_or_else(|| "(payload yok)".into());
        let thread_name = thread::current().name().unwrap_or("unnamed").to_string();
        let text = format!("PANIC thread={thread_name} at {loc}: {payload}");
        error("panic", &text);
        let _ = fs::write(crash_dir.join(CRASH_FILE), format!("{} {text}\n", timestamp()));
    }));

    let crash_path = dir.join(CRASH_FILE);
    if let Ok(prev) = fs::read_to_string(&crash_path) {
        let _ = fs::remove_file(&crash_path);
        warn("boot", &format!("Önceki oturumda çökme tespit edildi: {}", prev.trim()));
        report(dir, "previous_crash", prev.trim(), "yeniden başlatıldı");
    }
}

pub fn read_tail(path: &Path, max_bytes: usize) -> String {
    let Ok(data) = fs::read(path) else { return String::from("(dosya yok)") };
    let start = data.len().saturating_sub(max_bytes);
    let mut s = String::from_utf8_lossy(&data[start..]).to_string();
    if start > 0 {
        if let Some(idx) = s.find('\n') {
            s = s[idx + 1..].to_string();
        }
    }
    s
}

/// Removes personal information (Windows user name / computer name / profile path).
pub fn redact(input: &str) -> String {
    let mut s = input.to_string();
    for (var, repl) in [("USERNAME", "<user>"), ("COMPUTERNAME", "<pc>")] {
        if let Ok(val) = std::env::var(var) {
            let v = val.trim();
            if v.len() >= 3 {
                let lower_v = v.to_ascii_lowercase();
                let mut out = String::with_capacity(s.len());
                let lower_s = s.to_ascii_lowercase();
                let mut i = 0;
                while let Some(pos) = lower_s[i..].find(&lower_v) {
                    out.push_str(&s[i..i + pos]);
                    out.push_str(repl);
                    i += pos + v.len();
                }
                out.push_str(&s[i..]);
                s = out;
            }
        }
    }
    s
}

// ---------------------------------------------------------------------------
// Network probing used both by the report and by the supervisor
// ---------------------------------------------------------------------------

fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut cur = e.source();
    while let Some(c) = cur {
        s.push_str(" <- ");
        s.push_str(&c.to_string());
        cur = c.source();
    }
    s
}

fn blocking_client(timeout: Duration) -> Option<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
        .timeout(timeout)
        .no_proxy()
        .pool_max_idle_per_host(0)
        .build()
        .ok()
}

/// True when general internet access works (independent of any blocked service).
pub fn control_ok() -> bool {
    let Some(c) = blocking_client(Duration::from_secs(5)) else { return false };
    for url in [
        "https://www.cloudflare.com/cdn-cgi/trace",
        "http://connectivitycheck.gstatic.com/generate_204",
        "https://www.microsoft.com/",
    ] {
        if c.get(url).send().is_ok() {
            return true;
        }
    }
    false
}

/// Human readable DNS + TCP + TLS/HTTP check for the given hosts.
pub fn network_probe(hosts: &[&str]) -> String {
    let mut out = String::new();
    out.push_str(&format!("control_internet_ok = {}\n", control_ok()));
    let client = blocking_client(Duration::from_secs(6));
    for host in hosts {
        out.push_str(&format!("--- {host} ---\n"));
        let addrs: Vec<SocketAddr> = match (*host, 443u16).to_socket_addrs() {
            Ok(a) => a.collect(),
            Err(e) => {
                out.push_str(&format!("system_dns: HATA {e}\n"));
                continue;
            }
        };
        let list: Vec<String> = addrs
            .iter()
            .map(|a| {
                let poisoned = match a.ip() {
                    std::net::IpAddr::V4(v4) => crate::native_engine::dns_shield::is_poisoned_ipv4(v4),
                    std::net::IpAddr::V6(v6) => crate::native_engine::dns_shield::is_poisoned_ipv6(v6),
                };
                format!("{}{}", a.ip(), if poisoned { " (ZEHIRLI)" } else { "" })
            })
            .collect();
        out.push_str(&format!("system_dns: {}\n", list.join(", ")));
        for a in addrs.iter().filter(|a| a.is_ipv4()).take(2) {
            let t = Instant::now();
            match TcpStream::connect_timeout(a, Duration::from_secs(3)) {
                Ok(_) => out.push_str(&format!("tcp443 {a}: OK {}ms\n", t.elapsed().as_millis())),
                Err(e) => out.push_str(&format!("tcp443 {a}: HATA {e}\n")),
            }
        }
        if let Some(c) = &client {
            let t = Instant::now();
            match c.get(format!("https://{host}/")).send() {
                Ok(r) => out.push_str(&format!("https: HTTP {} {}ms\n", r.status().as_u16(), t.elapsed().as_millis())),
                Err(e) => out.push_str(&format!("https: HATA {}\n", error_chain(&e))),
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Report building / upload
// ---------------------------------------------------------------------------

fn sanitized_config_summary(dir: &Path) -> String {
    let cfg = crate::engine::Config::load(&dir.to_path_buf());
    let mut v = serde_json::to_value(&cfg).unwrap_or_default();
    if let Some(obj) = v.as_object_mut() {
        obj.remove("feedback_webhook");
        if let Some(plats) = obj.get_mut("custom_platforms").and_then(|p| p.as_array_mut()) {
            for p in plats.iter_mut() {
                if let Some(po) = p.as_object_mut() {
                    let n = po.get("domains").and_then(|d| d.as_array()).map(|d| d.len()).unwrap_or(0);
                    po.remove("domains");
                    po.remove("exe_path");
                    po.insert("domains_count".into(), serde_json::json!(n));
                }
            }
        }
        if let Some(d) = obj.get("custom_domains").and_then(|d| d.as_array()).map(|d| d.len()) {
            obj.insert("custom_domains".into(), serde_json::json!(format!("{d} adet")));
        }
    }
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

fn hosts_summary() -> String {
    let hosts = fs::read_to_string(r"C:\Windows\System32\drivers\etc\hosts").unwrap_or_default();
    let mut in_block = false;
    let mut n = 0;
    for l in hosts.lines() {
        if l.contains("SLIPSTREAM BYPASS HOSTS START") {
            in_block = true;
            continue;
        }
        if l.contains("SLIPSTREAM BYPASS HOSTS END") {
            in_block = false;
            continue;
        }
        if in_block && !l.trim().is_empty() {
            n += 1;
        }
    }
    format!("hosts_slipstream_entries = {n}")
}

fn sc_state(name: &str) -> String {
    match Command::new("sc.exe")
        .args(["query", name])
        .creation_flags_hidden()
        .output_t()
    {
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout).to_string();
            s.lines()
                .find(|l| l.contains("STATE"))
                .map(|l| l.trim().to_string())
                .unwrap_or_else(|| "yok / kurulu değil".into())
        }
        Err(e) => format!("sorgulanamadı: {e}"),
    }
}

trait HiddenWindow {
    fn creation_flags_hidden(&mut self) -> &mut Self;
}
impl HiddenWindow for Command {
    fn creation_flags_hidden(&mut self) -> &mut Self {
        use std::os::windows::process::CommandExt;
        self.creation_flags(0x0800_0000)
    }
}

pub fn build_report(dir: &Path, reason: &str, detail: &str, engine_state: &str, with_probe: bool) -> String {
    let id = crate::get_system_identity();
    let mut r = String::new();
    r.push_str("=== SLIPSTREAM TANI RAPORU ===\n");
    r.push_str(&format!("zaman        : {}\n", timestamp()));
    r.push_str(&format!("sebep        : {reason}\n"));
    r.push_str(&format!("detay        : {detail}\n"));
    r.push_str(&format!("surum        : v{} ({})\n", id.app_version, if id.is_portable { "portable" } else { "setup" }));
    r.push_str(&format!("makine_id    : {}\n", id.short_machine_id));
    r.push_str(&format!("yonetici     : {}\n", crate::resilience::is_elevated_admin()));
    r.push_str(&format!("motor_durumu : {engine_state}\n"));
    if let Ok(o) = Command::new("cmd.exe").args(["/C", "ver"]).creation_flags_hidden().output_t() {
        r.push_str(&format!("os           : {}\n", String::from_utf8_lossy(&o.stdout).trim()));
    }
    r.push_str(&format!("windivert    : {}\n", sc_state("windivert")));
    r.push_str(&format!("bfe          : {}\n", sc_state("BFE")));
    r.push_str(&format!("{}\n", hosts_summary()));

    r.push_str("\n--- WFP ---\n");
    r.push_str(&serde_json::to_string(&crate::resilience::diagnose_wfp_health()).unwrap_or_default());
    r.push_str("\n\n--- ANTIVIRUS / MOTOR DOSYALARI ---\n");
    if let Some(ed) = ENGINE_DIR.get() {
        r.push_str(&serde_json::to_string(&crate::resilience::check_antivirus_status(ed)).unwrap_or_default());
    }
    r.push_str("\n\n--- CAKISAN ARACLAR ---\n");
    let procs = crate::get_running_processes();
    r.push_str(&serde_json::to_string(&crate::resilience::detect_network_conflicts(&procs, None)).unwrap_or_default());

    r.push_str("\n\n--- AYARLAR (ozet) ---\n");
    r.push_str(&sanitized_config_summary(dir));

    if with_probe {
        r.push_str("\n\n--- AG TESTI ---\n");
        let cfg = crate::engine::Config::load(&dir.to_path_buf());
        let mut hosts: Vec<&str> = vec!["discord.com", "gateway.discord.gg"];
        if cfg.enabled_apps.iter().any(|a| a == "roblox") {
            hosts.push("www.roblox.com");
        }
        r.push_str(&network_probe(&hosts));
    }

    r.push_str("\n\n--- slipstream.log (son) ---\n");
    r.push_str(&read_tail(&dir.join(LOG_FILE), 60_000));
    r.push_str("\n\n--- slipstream.log.old (son) ---\n");
    r.push_str(&read_tail(&dir.join(LOG_FILE_OLD), 20_000));
    r.push_str("\n\n--- native_engine.log (son) ---\n");
    r.push_str(&read_tail(&dir.join("native_engine.log"), 25_000));
    redact(&r)
}

fn sent_recently(dir: &Path) -> usize {
    let now = unix_secs();
    fs::read_to_string(dir.join(SENT_FILE))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<u64>().ok())
        .filter(|t| now.saturating_sub(*t) < 3600)
        .count()
}

fn record_sent(dir: &Path) {
    let now = unix_secs();
    let mut keep: Vec<u64> = fs::read_to_string(dir.join(SENT_FILE))
        .unwrap_or_default()
        .lines()
        .filter_map(|l| l.trim().parse::<u64>().ok())
        .filter(|t| now.saturating_sub(*t) < 3600)
        .collect();
    keep.push(now);
    let body = keep.iter().map(|t| t.to_string()).collect::<Vec<_>>().join("\n");
    let _ = fs::write(dir.join(SENT_FILE), body);
}

/// Pure rate-limit decision (unit tested).
pub fn allow_send(sent_in_last_hour: usize, last_same_signature_age_secs: Option<u64>) -> bool {
    if sent_in_last_hour >= MAX_REPORTS_PER_HOUR {
        return false;
    }
    match last_same_signature_age_secs {
        Some(age) => age >= SAME_SIGNATURE_COOLDOWN_SECS,
        None => true,
    }
}

fn post_report(webhook: &str, content: &str, filename: &str, body: Vec<u8>) -> Result<(), String> {
    let client = reqwest::blocking::Client::builder()
        .user_agent("Slipstream-Diag/1.0")
        .timeout(Duration::from_secs(30))
        .no_proxy()
        .build()
        .map_err(|e| e.to_string())?;

    // 1) Try multipart upload with full .txt attachment (works on direct Discord webhooks & full relays)
    let payload = serde_json::json!({
        "username": "Slipstream Diagnostics",
        "content": content.chars().take(1800).collect::<String>(),
    });
    if let Ok(part) = reqwest::blocking::multipart::Part::bytes(body.clone())
        .file_name(filename.to_string())
        .mime_str("text/plain; charset=utf-8")
    {
        let form = reqwest::blocking::multipart::Form::new()
            .text("payload_json", payload.to_string())
            .part("files[0]", part);
        if let Ok(resp) = client.post(webhook).multipart(form).send() {
            if resp.status().is_success() {
                return Ok(());
            }
        }
    }

    // 2) Fallback to pure application/json embed (works on JSON-only Cloudflare Worker relays)
    let body_str = String::from_utf8_lossy(&body);
    let head: String = body_str.chars().take(1800).collect();
    let tail_chars: Vec<char> = body_str.chars().collect();
    let tail: String = if tail_chars.len() > 2800 {
        tail_chars[tail_chars.len() - 950..].iter().collect()
    } else {
        String::new()
    };

    let mut fields = Vec::new();
    if !tail.trim().is_empty() {
        fields.push(serde_json::json!({
            "name": "Son Loglar",
            "value": format!("```text\n{}\n```", tail.trim()),
            "inline": false
        }));
    }

    let json_payload = serde_json::json!({
        "username": "Slipstream Diagnostics",
        "content": content.chars().take(1800).collect::<String>(),
        "embeds": [{
            "title": filename,
            "description": format!("```text\n{}\n```", head.trim()),
            "color": 15548997,
            "fields": fields
        }]
    });
    let json_bytes = serde_json::to_vec(&json_payload).map_err(|e| e.to_string())?;
    let resp = client
        .post(webhook)
        .header("Content-Type", "application/json")
        .body(json_bytes)
        .send()
        .map_err(|e| error_chain(&e))?;
    if resp.status().is_success() {
        Ok(())
    } else {
        Err(format!("HTTP {}", resp.status()))
    }
}

fn upload(dir: &Path, reason: &str, detail: &str, engine_state: &str, with_probe: bool) -> Result<String, String> {
    let webhook = crate::get_default_feedback_endpoint();
    if !webhook.starts_with("https://") {
        return Err("Rapor uç noktası yok".into());
    }
    let body = build_report(dir, reason, detail, engine_state, with_probe);
    let id = crate::get_system_identity();
    let content = format!(
        "🩺 **{reason}** • v{} • `{}`\n{}",
        id.app_version,
        id.short_machine_id,
        redact(detail).chars().take(400).collect::<String>()
    );
    let fname = format!("slipstream-{}-{}.txt", id.short_machine_id.trim_start_matches('#'), unix_secs());
    post_report(&webhook, &content, &fname, body.into_bytes())?;
    record_sent(dir);
    info("diag", &format!("Tanı raporu gönderildi: {reason}"));
    Ok(fname)
}

/// Fire-and-forget automatic report (respects the user setting and rate limits).
pub fn report(dir: &Path, reason: &str, detail: &str, engine_state: &str) {
    let dir = dir.to_path_buf();
    let reason = reason.to_string();
    let detail = detail.to_string();
    let engine_state = engine_state.to_string();
    let _ = thread::Builder::new().name("slipstream-diag-report".into()).spawn(move || {
        let cfg = crate::engine::Config::load(&dir);
        if !cfg.auto_send_diagnostics {
            info("diag", &format!("Otomatik rapor kapalı, gönderilmedi: {reason}"));
            return;
        }
        let sig = reason.clone();
        let age = {
            let map = LAST_SIGNATURES.get_or_init(|| Mutex::new(HashMap::new()));
            let g = map.lock().unwrap_or_else(|e| e.into_inner());
            g.get(&sig).map(|t| unix_secs().saturating_sub(*t))
        };
        if !allow_send(sent_recently(&dir), age) {
            info("diag", &format!("Rapor sınırlandı (rate limit): {reason}"));
            return;
        }
        {
            let map = LAST_SIGNATURES.get_or_init(|| Mutex::new(HashMap::new()));
            map.lock().unwrap_or_else(|e| e.into_inner()).insert(sig, unix_secs());
        }
        if let Err(e) = upload(&dir, &reason, &detail, &engine_state, true) {
            warn("diag", &format!("Rapor gönderilemedi: {e}"));
        }
    });
}

/// Manual, forced report ("send logs now"). Blocking; call from a blocking context.
pub fn report_now(dir: &Path, engine_state: &str) -> Result<String, String> {
    upload(dir, "manual_report", "Kullanıcı tarafından manuel gönderildi", engine_state, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_timestamp_formatting_known_dates() {
        assert_eq!(format_timestamp(0), "1970-01-01 00:00:00Z");
        assert_eq!(format_timestamp(1_000_000_000), "2001-09-09 01:46:40Z");
        assert_eq!(format_timestamp(1_782_864_000), "2026-07-01 00:00:00Z");
        assert_eq!(civil_from_days(19_782), (2024, 2, 29));
    }

    #[test]
    fn test_rate_limit_decisions() {
        assert!(allow_send(0, None));
        assert!(allow_send(5, None));
        assert!(!allow_send(6, None));
        assert!(!allow_send(0, Some(60)));
        assert!(allow_send(0, Some(SAME_SIGNATURE_COOLDOWN_SECS + 1)));
    }

    #[test]
    fn test_redact_removes_user_and_computer_name() {
        std::env::set_var("USERNAME", "TestKullanici");
        std::env::set_var("COMPUTERNAME", "DESKTOP-ABC123");
        let r = redact(r"C:\Users\TestKullanici\AppData on DESKTOP-ABC123 (testkullanici)");
        assert!(!r.to_lowercase().contains("testkullanici"));
        assert!(!r.contains("DESKTOP-ABC123"));
        assert!(r.contains("<user>") && r.contains("<pc>"));
    }

    #[test]
    fn test_output_timeout_kills_hung_command() {
        let t = Instant::now();
        let res = Command::new("cmd.exe")
            .args(["/C", "ping -n 30 127.0.0.1 >nul"])
            .output_timeout(Duration::from_millis(600));
        assert!(res.is_err());
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn test_output_timeout_returns_output_for_fast_command() {
        let o = Command::new("cmd.exe").args(["/C", "echo hello"]).output_t().unwrap();
        assert!(String::from_utf8_lossy(&o.stdout).contains("hello"));
    }

    #[test]
    fn test_join_timeout_detaches_stuck_thread() {
        let h = thread::spawn(|| thread::sleep(Duration::from_secs(3)));
        let t = Instant::now();
        assert!(!join_timeout(h, Duration::from_millis(200), "test"));
        assert!(t.elapsed() < Duration::from_secs(2));
        let h2 = thread::spawn(|| {});
        assert!(join_timeout(h2, Duration::from_secs(2), "test"));
    }

    #[test]
    fn test_read_tail_trims_to_line_boundary() {
        let p = std::env::temp_dir().join(format!("slipstream_tail_{}.txt", unix_secs()));
        fs::write(&p, "line-one\nline-two\nline-three\n").unwrap();
        let t = read_tail(&p, 14);
        assert!(t.starts_with("line-three"));
        let _ = fs::remove_file(&p);
    }
}

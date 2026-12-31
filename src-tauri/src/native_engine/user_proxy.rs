//! Pure User-Mode DPI Bypass Fallback Engine (`user_proxy`).
//!
//! Automatically activates whenever the WinDivert kernel driver cannot open a
//! `WINDIVERT_LAYER_NETWORK` handle (for example: when EasyAntiCheat / Vanguard
//! locks WFP with `0x8032000A` (`FWP_E_IN_USE`), or when HVCI / 3rd-party AV
//! restricts kernel drivers).
//!
//! Architecture:
//! - Listens on `127.0.0.1:<port>` (preferred 18443, ephemeral fallback).
//! - Serves `/proxy.pac` via Windows `AutoConfigURL` so ONLY domains in the user's
//!   active hostlist traverse the local relay; all other sites (Steam, YouTube,
//!   games, banking, LAN) go `DIRECT` with zero latency overhead.
//! - Handles both HTTP `CONNECT` / plain HTTP and `SOCKS5` on the same port.
//! - Resolves target domains via Slipstream's cached DoH resolver (bypassing ISP
//!   DNS poisoning without changing system DNS).
//! - Applies RFC-5246 compliant TLS ClientHello record fragmentation (2-byte
//!   leading record + `TCP_NODELAY`) to bypass SNI-based DPI cleanly in user mode.

use std::{
    collections::HashSet,
    net::{IpAddr, SocketAddr, TcpListener as StdTcpListener},
    sync::{
        atomic::{AtomicBool, AtomicU16, Ordering},
        Arc,
    },
    thread,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

use super::is_protected_unblocked_domain;

pub const PREFERRED_PROXY_PORT: u16 = 18443;

/// Active fallback proxy port (`0` when Tier 1 WinDivert mode is active or engine is stopped).
static ACTIVE_PROXY_PORT: AtomicU16 = AtomicU16::new(0);

pub fn active_proxy_port() -> u16 {
    ACTIVE_PROXY_PORT.load(Ordering::SeqCst)
}

pub struct UserProxyHandle {
    stop_signal: Arc<AtomicBool>,
    join_handle: Option<thread::JoinHandle<()>>,
    port: u16,
}

impl UserProxyHandle {
    pub fn is_running(&self) -> bool {
        if self.stop_signal.load(Ordering::Relaxed) {
            return false;
        }
        self.join_handle.as_ref().map(|h| !h.is_finished()).unwrap_or(false)
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn stop(&mut self) {
        self.stop_signal.store(true, Ordering::SeqCst);
        if ACTIVE_PROXY_PORT.load(Ordering::SeqCst) == self.port {
            ACTIVE_PROXY_PORT.store(0, Ordering::SeqCst);
        }
        clear_windows_pac_url();
        // Poke the local accept loop so it exits immediately
        let _ = std::net::TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], self.port)),
            Duration::from_millis(120),
        );
        if let Some(jh) = self.join_handle.take() {
            crate::diag::join_timeout(jh, Duration::from_secs(2), "user-proxy");
        }
    }
}

impl Drop for UserProxyHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Splits a TLS Handshake ClientHello record (`0x16 0x03 0x01..0x04`) into two valid
/// RFC-5246 TLS records (first 2 bytes of handshake header, then the remainder).
/// This defeats ISP SNI DPI inspection cleanly over standard TCP sockets without needing
/// raw packets or kernel drivers.
pub fn fragment_tls_client_hello(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if data.len() < 12 || data[0] != 0x16 || data[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([data[3], data[4]]) as usize;
    if rec_len <= 6 || 5 + rec_len > data.len() {
        return None;
    }
    let payload = &data[5..5 + rec_len];
    let tail = &data[5 + rec_len..];
    let split_pos = 2usize;

    let mut first = Vec::with_capacity(5 + split_pos);
    first.push(0x16);
    first.push(data[1]);
    first.push(data[2]);
    first.extend_from_slice(&(split_pos as u16).to_be_bytes());
    first.extend_from_slice(&payload[..split_pos]);

    let rem = rec_len - split_pos;
    let mut second = Vec::with_capacity(5 + rem + tail.len());
    second.push(0x16);
    second.push(data[1]);
    second.push(data[2]);
    second.extend_from_slice(&(rem as u16).to_be_bytes());
    second.extend_from_slice(&payload[split_pos..]);
    second.extend_from_slice(tail);

    Some((first, second))
}

/// Generates a minimal, ultra-fast PAC script matching ONLY active hostlist domains.
/// Unlisted domains return `"DIRECT"` immediately in O(labels) time with zero regex overhead.
pub fn generate_pac_script(hostlist: &[String], port: u16) -> String {
    let mut domains: Vec<String> = hostlist
        .iter()
        .map(|d| d.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase())
        .filter(|d| {
            !d.is_empty()
                && d.contains('.')
                && !d.contains('\'')
                && !d.contains('\\')
                && !d.contains('"')
                && !is_protected_unblocked_domain(d)
        })
        .collect();
    domains.sort();
    domains.dedup();

    let mut map_entries = String::with_capacity(domains.len() * 24);
    for (i, d) in domains.iter().enumerate() {
        if i > 0 {
            map_entries.push(',');
        }
        map_entries.push('"');
        map_entries.push_str(d);
        map_entries.push_str("\":1");
    }

    format!(
        "var D={{{map_entries}}};\n\
function FindProxyForURL(url,host){{\n\
  if(!host)return \"DIRECT\";\n\
  var h=host.toLowerCase();\n\
  if(h===\"localhost\"||h===\"127.0.0.1\"||h.indexOf(\".\")===-1)return \"DIRECT\";\n\
  if(D[h])return \"PROXY 127.0.0.1:{port}; DIRECT\";\n\
  var idx=h.indexOf(\".\");\n\
  while(idx!==-1){{\n\
    h=h.substring(idx+1);\n\
    if(D[h])return \"PROXY 127.0.0.1:{port}; DIRECT\";\n\
    idx=h.indexOf(\".\");\n\
  }}\n\
  return \"DIRECT\";\n\
}}\n"
    )
}

#[cfg(target_os = "windows")]
fn notify_wininet_proxy_changed() {
    #[link(name = "wininet")]
    extern "system" {
        fn InternetSetOptionW(
            h_internet: *mut std::ffi::c_void,
            dw_option: u32,
            lp_buffer: *mut std::ffi::c_void,
            dw_buffer_length: u32,
        ) -> i32;
    }
    const INTERNET_OPTION_REFRESH: u32 = 37;
    const INTERNET_OPTION_SETTINGS_CHANGED: u32 = 39;
    unsafe {
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_SETTINGS_CHANGED, std::ptr::null_mut(), 0);
        InternetSetOptionW(std::ptr::null_mut(), INTERNET_OPTION_REFRESH, std::ptr::null_mut(), 0);
    }
}

/// Registers `AutoConfigURL = http://127.0.0.1:<port>/proxy.pac` via native Win32 Registry API
/// (no `reg.exe` subprocesses) while keeping global `ProxyEnable = 0` so unlisted traffic stays DIRECT.
#[cfg(target_os = "windows")]
pub fn set_windows_pac_url(pac_url: &str) {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegSetValueExW(
            hKey: isize,
            lpValueName: *const u16,
            Reserved: u32,
            dwType: u32,
            lpData: *const u8,
            cbData: u32,
        ) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_SET_VALUE: u32 = 0x0002;
    const REG_SZ: u32 = 1;
    const REG_DWORD: u32 = 4;

    let subkey: Vec<u16> = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let val_pac: Vec<u16> = "AutoConfigURL\0".encode_utf16().collect();
    let val_enable: Vec<u16> = "ProxyEnable\0".encode_utf16().collect();
    let data_pac: Vec<u16> = pac_url.encode_utf16().chain(std::iter::once(0)).collect();
    let zero_dword: u32 = 0;

    let mut hkey: isize = 0;
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) == 0 {
            RegSetValueExW(
                hkey,
                val_pac.as_ptr(),
                0,
                REG_SZ,
                data_pac.as_ptr() as *const u8,
                (data_pac.len() * 2) as u32,
            );
            RegSetValueExW(
                hkey,
                val_enable.as_ptr(),
                0,
                REG_DWORD,
                &zero_dword as *const u32 as *const u8,
                4,
            );
            RegCloseKey(hkey);
        }
    }
    notify_wininet_proxy_changed();
}

#[cfg(not(target_os = "windows"))]
pub fn set_windows_pac_url(_pac_url: &str) {}

/// Removes `AutoConfigURL` cleanly when it points to localhost (`127.0.0.1` / `localhost`).
#[cfg(target_os = "windows")]
pub fn clear_windows_pac_url() {
    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            hKey: isize,
            lpSubKey: *const u16,
            ulOptions: u32,
            samDesired: u32,
            phkResult: *mut isize,
        ) -> i32;
        fn RegDeleteValueW(hKey: isize, lpValueName: *const u16) -> i32;
        fn RegCloseKey(hKey: isize) -> i32;
    }

    const HKEY_CURRENT_USER: isize = 0x8000_0001u32 as i32 as isize;
    const KEY_SET_VALUE: u32 = 0x0002;
    const SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings";

    let cur = crate::query_registry_string(HKEY_CURRENT_USER, SUBKEY, "AutoConfigURL")
        .unwrap_or_default();
    if !cur.contains("127.0.0.1") && !cur.to_ascii_lowercase().contains("localhost") {
        return;
    }

    let subkey: Vec<u16> = SUBKEY.encode_utf16().chain(std::iter::once(0)).collect();
    let val_pac: Vec<u16> = "AutoConfigURL\0".encode_utf16().collect();
    let mut hkey: isize = 0;
    unsafe {
        if RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_SET_VALUE, &mut hkey) == 0 {
            RegDeleteValueW(hkey, val_pac.as_ptr());
            RegCloseKey(hkey);
        }
    }
    notify_wininet_proxy_changed();
}

#[cfg(not(target_os = "windows"))]
pub fn clear_windows_pac_url() {}

async fn resolve_target(host: &str, port: u16, doh_provider: &str) -> Result<SocketAddr, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }
    if let Ok(ipv4) = crate::proxy::resolve_doh_with_provider(host, doh_provider).await {
        return Ok(SocketAddr::new(IpAddr::V4(ipv4), port));
    }
    // Fallback to OS resolver (e.g. LAN hostnames)
    let mut addrs = tokio::net::lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS çözümlenemedi ({host}): {e}"))?;
    addrs
        .next()
        .ok_or_else(|| format!("DNS kaydı bulunamadı ({host})"))
}

fn host_in_set(host: &str, set: &HashSet<String>) -> bool {
    let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if set.contains(&h) {
        return true;
    }
    let mut rest = h.as_str();
    while let Some(pos) = rest.find('.') {
        rest = &rest[pos + 1..];
        if set.contains(rest) {
            return true;
        }
    }
    false
}

async fn relay_with_tls_split(
    mut client: TcpStream,
    mut upstream: TcpStream,
    should_desync: bool,
) {
    let _ = client.set_nodelay(true);
    let _ = upstream.set_nodelay(true);

    let mut first = vec![0u8; 16384];
    let n = match tokio::time::timeout(Duration::from_secs(5), client.read(&mut first)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let slice = &first[..n];

    if should_desync {
        if let Some((r1, r2)) = fragment_tls_client_hello(slice) {
            if upstream.write_all(&r1).await.is_err() {
                return;
            }
            let _ = upstream.flush().await;
            tokio::time::sleep(Duration::from_millis(3)).await;
            if upstream.write_all(&r2).await.is_err() {
                return;
            }
            let _ = upstream.flush().await;
        } else if slice.len() > 4 {
            // Plain HTTP or non-standard first packet: 2-byte TCP segment split
            if upstream.write_all(&slice[..2]).await.is_err() {
                return;
            }
            let _ = upstream.flush().await;
            tokio::time::sleep(Duration::from_millis(2)).await;
            if upstream.write_all(&slice[2..]).await.is_err() {
                return;
            }
            let _ = upstream.flush().await;
        } else if upstream.write_all(slice).await.is_err() {
            return;
        }
    } else if upstream.write_all(slice).await.is_err() {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

async fn handle_socks5(
    mut client: TcpStream,
    host_set: Arc<HashSet<String>>,
    doh_provider: Arc<String>,
) {
    let mut hdr = [0u8; 2];
    if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
        return;
    }
    let nmethods = hdr[1] as usize;
    let mut methods = vec![0u8; nmethods];
    if client.read_exact(&mut methods).await.is_err() {
        return;
    }
    // Reply NO AUTH (0x00)
    if client.write_all(&[0x05, 0x00]).await.is_err() {
        return;
    }

    let mut req = [0u8; 4];
    if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
        return;
    }

    let host = match req[3] {
        0x01 => {
            let mut b = [0u8; 4];
            if client.read_exact(&mut b).await.is_err() {
                return;
            }
            std::net::Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            if client.read_exact(&mut len).await.is_err() {
                return;
            }
            let mut dom = vec![0u8; len[0] as usize];
            if client.read_exact(&mut dom).await.is_err() {
                return;
            }
            String::from_utf8_lossy(&dom).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            if client.read_exact(&mut b).await.is_err() {
                return;
            }
            std::net::Ipv6Addr::from(b).to_string()
        }
        _ => return,
    };

    let mut port_b = [0u8; 2];
    if client.read_exact(&mut port_b).await.is_err() {
        return;
    }
    let port = u16::from_be_bytes(port_b);

    let target = match resolve_target(&host, port, &doh_provider).await {
        Ok(addr) => addr,
        Err(_) => {
            let _ = client.write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return;
        }
    };

    let upstream = match tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(target)).await {
        Ok(Ok(s)) => s,
        _ => {
            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await;
            return;
        }
    };

    if client.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).await.is_err() {
        return;
    }

    let should_desync = !is_protected_unblocked_domain(&host) || host_in_set(&host, &host_set);
    relay_with_tls_split(client, upstream, should_desync).await;
}

fn parse_host_port(authority: &str, default_port: u16) -> Option<(String, u16)> {
    let trimmed = authority.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|p| p.parse::<u16>().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return Some((h.to_string(), port));
        }
    }
    Some((trimmed.to_string(), default_port))
}

async fn handle_http_client(
    mut client: TcpStream,
    pac_body: Arc<String>,
    host_set: Arc<HashSet<String>>,
    doh_provider: Arc<String>,
) {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end = loop {
        match tokio::time::timeout(Duration::from_secs(5), client.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => return,
            Ok(Err(_)) => return,
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 16384 {
                    return;
                }
            }
        }
    };

    let head = String::from_utf8_lossy(&buf[..header_end]);
    let first_line = head.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    // 1) Serve PAC script
    if method.eq_ignore_ascii_case("GET") && (target == "/proxy.pac" || target.starts_with("/proxy.pac?")) {
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nCache-Control: no-cache, no-store\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            pac_body.len(),
            pac_body
        );
        let _ = client.write_all(resp.as_bytes()).await;
        return;
    }

    // 2) HTTPS CONNECT tunnel
    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_host_port(target, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return;
        };
        let Ok(addr) = resolve_target(&host, port, &doh_provider).await else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return;
        };
        let Ok(Ok(upstream)) = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr)).await else {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return;
        };
        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .is_err()
        {
            return;
        }
        let should_desync = !is_protected_unblocked_domain(&host) || host_in_set(&host, &host_set);
        relay_with_tls_split(client, upstream, should_desync).await;
        return;
    }

    // 3) Plain HTTP proxy request (e.g. GET http://example.com/path HTTP/1.1)
    let stripped = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("HTTP://"));
    let (host, port, req_path) = if let Some(rest) = stripped {
        let (auth, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let Some((h, p)) = parse_host_port(auth, 80) else {
            return;
        };
        (h, p, path.to_string())
    } else {
        // Check Host header
        let host_hdr = head
            .lines()
            .skip(1)
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                if k.trim().eq_ignore_ascii_case("host") {
                    Some(v.trim().to_string())
                } else {
                    None
                }
            })
            .unwrap_or_default();
        let Some((h, p)) = parse_host_port(&host_hdr, 80) else {
            let _ = client.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
            return;
        };
        (h, p, target.to_string())
    };

    let Ok(addr) = resolve_target(&host, port, &doh_provider).await else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };
    let Ok(Ok(mut upstream)) = tokio::time::timeout(Duration::from_secs(6), TcpStream::connect(addr)).await else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };
    let _ = upstream.set_nodelay(true);

    let version = parts.next().unwrap_or("HTTP/1.1");
    let mut rebuilt = format!("{method} {req_path} {version}\r\n");
    for line in head.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        if line.to_ascii_lowercase().starts_with("proxy-connection:") {
            continue;
        }
        rebuilt.push_str(line);
        rebuilt.push_str("\r\n");
    }
    rebuilt.push_str("\r\n");

    let mut out = rebuilt.into_bytes();
    if header_end < buf.len() {
        out.extend_from_slice(&buf[header_end..]);
    }
    if out.len() > 4 {
        if upstream.write_all(&out[..2]).await.is_err() {
            return;
        }
        let _ = upstream.flush().await;
        tokio::time::sleep(Duration::from_millis(2)).await;
        if upstream.write_all(&out[2..]).await.is_err() {
            return;
        }
    } else if upstream.write_all(&out).await.is_err() {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

/// Starts the pure user-mode TLS-fragmentation local proxy + PAC server.
pub fn start_user_proxy(hostlist: Vec<String>, doh_provider: String) -> Result<UserProxyHandle, String> {
    let std_listener = StdTcpListener::bind(("127.0.0.1", PREFERRED_PROXY_PORT))
        .or_else(|_| StdTcpListener::bind(("127.0.0.1", 0)))
        .map_err(|e| format!("Yerel DPI proxy portu açılamadı: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("Proxy soketi yapılandırılamadı: {e}"))?;

    let port = std_listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .port();

    let pac_body = Arc::new(generate_pac_script(&hostlist, port));
    let host_set: Arc<HashSet<String>> = Arc::new(
        hostlist
            .into_iter()
            .map(|d| d.trim().trim_start_matches('.').trim_end_matches('.').to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect(),
    );
    let doh_provider = Arc::new(doh_provider);
    let stop_signal = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop_signal);

    let join_handle = thread::Builder::new()
        .name("slipstream-user-proxy".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            else {
                return;
            };

            rt.block_on(async move {
                let Ok(listener) = TcpListener::from_std(std_listener) else {
                    return;
                };

                while !thread_stop.load(Ordering::Relaxed) {
                    let accept = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
                    let Ok(Ok((stream, _))) = accept else {
                        continue;
                    };
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    let pac = Arc::clone(&pac_body);
                    let hosts = Arc::clone(&host_set);
                    let doh = Arc::clone(&doh_provider);

                    tokio::spawn(async move {
                        let mut peek = [0u8; 1];
                        let Ok(Ok(1)) = tokio::time::timeout(Duration::from_secs(3), stream.peek(&mut peek)).await else {
                            return;
                        };
                        if peek[0] == 0x05 {
                            handle_socks5(stream, hosts, doh).await;
                        } else {
                            handle_http_client(stream, pac, hosts, doh).await;
                        }
                    });
                }
            });
        })
        .map_err(|e| format!("Yerel DPI proxy iş parçacığı başlatılamadı: {e}"))?;

    let pac_url = format!("http://127.0.0.1:{port}/proxy.pac");
    set_windows_pac_url(&pac_url);
    ACTIVE_PROXY_PORT.store(port, Ordering::SeqCst);

    crate::diag::info(
        "engine",
        &format!("Kullanıcı modu TLS-parçalama motoru aktif (PAC: {pac_url})"),
    );

    Ok(UserProxyHandle {
        stop_signal,
        join_handle: Some(join_handle),
        port,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fragment_tls_client_hello_produces_two_valid_records() {
        let mut fake_ch = vec![0x16, 0x03, 0x01, 0x00, 0x20];
        fake_ch.extend((0u8..32).collect::<Vec<u8>>());

        let (r1, r2) = fragment_tls_client_hello(&fake_ch).expect("must split valid TLS record");
        assert_eq!(r1.len(), 7);
        assert_eq!(&r1[..5], &[0x16, 0x03, 0x01, 0x00, 0x02]);
        assert_eq!(&r1[5..], &[0, 1]);

        assert_eq!(r2.len(), 5 + 30);
        assert_eq!(&r2[..5], &[0x16, 0x03, 0x01, 0x00, 30]);
        assert_eq!(&r2[5..], &(2u8..32).collect::<Vec<u8>>()[..]);
    }

    #[test]
    fn test_generate_pac_script_targets_only_hostlist() {
        let pac = generate_pac_script(
            &["discord.com".into(), "roblox.com".into(), "gofile.io".into()],
            18443,
        );
        assert!(pac.contains("\"discord.com\":1"));
        assert!(pac.contains("\"roblox.com\":1"));
        assert!(pac.contains("PROXY 127.0.0.1:18443; DIRECT"));
        assert!(pac.contains("return \"DIRECT\""));
        assert!(!pac.contains("steampowered.com"));
    }
}

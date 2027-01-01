//! Official EV-signed `wintun.dll` Layer-3 virtual NIC wrapper (`wintun.rs`).
//!
//! Invariant I1 (SmartLag v2):
//! - The Wintun adapter (`SlipstreamSmartRoute`) and 4 MiB ring session are opened ONCE per
//!   SmartLag enable and torn down ONLY on `Drop` (disable).
//! - Hot-swap Rescan NEVER closes the session or re-runs PowerShell/netsh IP configuration.
//! - Interface MTU is strictly configured to `1280` bytes (matching Cloudflare WARP's inner MTU
//!   so outer WireGuard UDP frames stay <= 1360 bytes and fit cleanly inside PPPoE 1492 links).

use crate::diag::CmdTimeout;
use std::{
    ffi::{c_char, c_void, CString, OsStr},
    net::Ipv4Addr,
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::Path,
    process::Command,
    sync::{
        atomic::{AtomicU16, Ordering},
        Arc, Mutex,
    },
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const WINTUN_RING_CAPACITY: u32 = 0x0040_0000; // 4 MiB ring buffer

pub const ADAPTER_NAME: &str = "SlipstreamSmartRoute";
pub const TUNNEL_TYPE: &str = "SmartRoute";

/// Windows `NET_LUID` (64-bit locally unique network interface identifier).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct NetLuid {
    pub value: u64,
}

type FnWintunCreateAdapter =
    unsafe extern "system" fn(*const u16, *const u16, *const c_void) -> isize;
type FnWintunOpenAdapter = unsafe extern "system" fn(*const u16) -> isize;
type FnWintunCloseAdapter = unsafe extern "system" fn(isize);
type FnWintunGetAdapterLuid = unsafe extern "system" fn(isize, *mut NetLuid);
type FnWintunStartSession = unsafe extern "system" fn(isize, u32) -> isize;
type FnWintunEndSession = unsafe extern "system" fn(isize);
type FnWintunGetReadWaitEvent = unsafe extern "system" fn(isize) -> isize;
type FnWintunReceivePacket = unsafe extern "system" fn(isize, *mut u32) -> *mut u8;
type FnWintunReleaseReceivePacket = unsafe extern "system" fn(isize, *const u8);
type FnWintunAllocateSendPacket = unsafe extern "system" fn(isize, u32) -> *mut u8;
type FnWintunSendPacket = unsafe extern "system" fn(isize, *const u8);

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryW(lpLibFileName: *const u16) -> isize;
    fn GetProcAddress(hModule: isize, lpProcName: *const c_char) -> *const c_void;
    fn FreeLibrary(hLibModule: isize) -> i32;
    fn GetLastError() -> u32;
}

#[link(name = "iphlpapi")]
extern "system" {
    fn ConvertInterfaceAliasToLuid(
        InterfaceAlias: *const u16,
        InterfaceLuid: *mut NetLuid,
    ) -> u32;
    fn ConvertInterfaceLuidToIndex(
        InterfaceLuid: *const NetLuid,
        InterfaceIndex: *mut u32,
    ) -> u32;
}

struct WintunDll {
    h_mod: isize,
    create_adapter: FnWintunCreateAdapter,
    open_adapter: FnWintunOpenAdapter,
    close_adapter: FnWintunCloseAdapter,
    get_luid: FnWintunGetAdapterLuid,
    start_session: FnWintunStartSession,
    end_session: FnWintunEndSession,
    get_read_event: FnWintunGetReadWaitEvent,
    recv_packet: FnWintunReceivePacket,
    release_recv: FnWintunReleaseReceivePacket,
    alloc_send: FnWintunAllocateSendPacket,
    send_packet: FnWintunSendPacket,
}

unsafe impl Send for WintunDll {}
unsafe impl Sync for WintunDll {}

impl Drop for WintunDll {
    fn drop(&mut self) {
        if self.h_mod != 0 {
            unsafe {
                FreeLibrary(self.h_mod);
            }
            self.h_mod = 0;
        }
    }
}

impl WintunDll {
    fn load(dll_path: &Path) -> Result<Self, String> {
        if !dll_path.exists() {
            return Err(format!("wintun.dll bulunamadı: {}", dll_path.display()));
        }
        let wide: Vec<u16> = dll_path.as_os_str().encode_wide().chain(Some(0)).collect();
        let h_mod = unsafe { LoadLibraryW(wide.as_ptr()) };
        if h_mod == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!("wintun.dll yüklenemedi (Win32 Hata: {err})"));
        }

        let sym = |name: &str| -> Result<*const c_void, String> {
            let c = CString::new(name).map_err(|_| format!("Geçersiz sembol adı: {name}"))?;
            let p = unsafe { GetProcAddress(h_mod, c.as_ptr()) };
            if p.is_null() {
                Err(format!("wintun sembolü eksik: {name}"))
            } else {
                Ok(p)
            }
        };

        let result = (|| -> Result<Self, String> {
            unsafe {
                Ok(Self {
                    h_mod,
                    create_adapter: std::mem::transmute::<*const c_void, FnWintunCreateAdapter>(
                        sym("WintunCreateAdapter")?,
                    ),
                    open_adapter: std::mem::transmute::<*const c_void, FnWintunOpenAdapter>(sym(
                        "WintunOpenAdapter",
                    )?),
                    close_adapter: std::mem::transmute::<*const c_void, FnWintunCloseAdapter>(sym(
                        "WintunCloseAdapter",
                    )?),
                    // Exact upstream export casing: WintunGetAdapterLUID (uppercase LUID)
                    get_luid: std::mem::transmute::<*const c_void, FnWintunGetAdapterLuid>(sym(
                        "WintunGetAdapterLUID",
                    )?),
                    start_session: std::mem::transmute::<*const c_void, FnWintunStartSession>(sym(
                        "WintunStartSession",
                    )?),
                    end_session: std::mem::transmute::<*const c_void, FnWintunEndSession>(sym(
                        "WintunEndSession",
                    )?),
                    get_read_event: std::mem::transmute::<*const c_void, FnWintunGetReadWaitEvent>(
                        sym("WintunGetReadWaitEvent")?,
                    ),
                    recv_packet: std::mem::transmute::<*const c_void, FnWintunReceivePacket>(sym(
                        "WintunReceivePacket",
                    )?),
                    release_recv: std::mem::transmute::<
                        *const c_void,
                        FnWintunReleaseReceivePacket,
                    >(sym("WintunReleaseReceivePacket")?),
                    alloc_send: std::mem::transmute::<*const c_void, FnWintunAllocateSendPacket>(
                        sym("WintunAllocateSendPacket")?,
                    ),
                    send_packet: std::mem::transmute::<*const c_void, FnWintunSendPacket>(sym(
                        "WintunSendPacket",
                    )?),
                })
            }
        })();

        if result.is_err() {
            unsafe {
                FreeLibrary(h_mod);
            }
        }
        result
    }
}

/// Active Wintun Layer-3 adapter + 4 MiB ring buffer session.
///
/// The session and adapter remain alive for the entire lifetime of `Arc<WintunSession>` and are
/// closed exclusively in `Drop`, guaranteeing zero adapter churn during hot-swap rescans.
pub struct WintunSession {
    dll: WintunDll,
    adapter: isize,
    session: isize,
    luid: NetLuid,
    if_index: u32,
    read_event: isize,
    send_lock: Mutex<()>,
    current_mtu: AtomicU16,
}

unsafe impl Send for WintunSession {}
unsafe impl Sync for WintunSession {}

impl Drop for WintunSession {
    fn drop(&mut self) {
        // Close session & adapter BEFORE `self.dll` drops and calls `FreeLibrary`.
        if self.session != 0 {
            unsafe {
                (self.dll.end_session)(self.session);
            }
            self.session = 0;
        }
        if self.adapter != 0 {
            unsafe {
                (self.dll.close_adapter)(self.adapter);
            }
            self.adapter = 0;
        }
    }
}

impl WintunSession {
    /// Opens an existing `SlipstreamSmartRoute` adapter or creates a new one, starts a 4 MiB ring
    /// session, and configures IPv4 (`tun_ip/24`, `NlMtuBytes 1280`, `Dhcp Disabled`,
    /// `DadTransmits 0`, `WeakHostReceive/Send Enabled`, `SkipAsSource $false`,
    /// `InterfaceMetric 500`) plus `WeakHostReceive Enabled` on `physical_if_index`.
    ///
    /// Called ONCE when enabling SmartLag; NEVER invoked on rescan.
    pub fn open_or_create(
        dll_path: &Path,
        tun_ip: Ipv4Addr,
        physical_if_index: u32,
        mtu_bytes: u16,
    ) -> Result<Arc<Self>, String> {
        let dll = WintunDll::load(dll_path)?;

        let name_w: Vec<u16> = OsStr::new(ADAPTER_NAME)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let type_w: Vec<u16> = OsStr::new(TUNNEL_TYPE)
            .encode_wide()
            .chain(Some(0))
            .collect();

        let adapter = unsafe {
            let existing = (dll.open_adapter)(name_w.as_ptr());
            if existing != 0 {
                existing
            } else {
                (dll.create_adapter)(name_w.as_ptr(), type_w.as_ptr(), std::ptr::null())
            }
        };
        if adapter == 0 {
            let err = unsafe { GetLastError() };
            return Err(format!(
                "Wintun sanal ağ adaptörü oluşturulamadı (Win32 Hata: {err})"
            ));
        }

        let mut luid = NetLuid::default();
        unsafe {
            (dll.get_luid)(adapter, &mut luid);
        }

        let mut if_index: u32 = 0;
        let rc = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut if_index) };
        if rc != 0 || if_index == 0 {
            unsafe {
                (dll.close_adapter)(adapter);
            }
            return Err(format!(
                "Wintun arayüz indeksi alınamadı (rc={rc}, luid={:#x})",
                luid.value
            ));
        }

        let mut session = unsafe { (dll.start_session)(adapter, WINTUN_RING_CAPACITY) };
        if session == 0 {
            let mut err = unsafe { GetLastError() };
            // ERROR_ALREADY_INITIALIZED (1247): previous process instance is releasing its Wintun handle
            if err == 1247 {
                for _ in 0..10 {
                    std::thread::sleep(std::time::Duration::from_millis(150));
                    session = unsafe { (dll.start_session)(adapter, WINTUN_RING_CAPACITY) };
                    if session != 0 {
                        break;
                    }
                    err = unsafe { GetLastError() };
                }
            }
            if session == 0 {
                unsafe {
                    (dll.close_adapter)(adapter);
                }
                return Err(format!(
                    "Wintun oturumu başlatılamadı (Win32 Hata: {err})"
                ));
            }
        }

        let read_event = unsafe { (dll.get_read_event)(session) };

        let effective_mtu = mtu_bytes.clamp(1280, 1420);
        let handle = Arc::new(Self {
            dll,
            adapter,
            session,
            luid,
            if_index,
            read_event,
            send_lock: Mutex::new(()),
            current_mtu: AtomicU16::new(effective_mtu),
        });

        configure_wintun_interface(if_index, tun_ip, physical_if_index, effective_mtu);
        Ok(handle)
    }

    /// Updates Wintun IPv4 `NlMtuBytes` atomically only when switching between backbones with
    /// different inner MTUs (e.g. `TR-VPS Özel` `1400` <-> `Cloudflare IST` `1280`).
    pub fn set_mtu(&self, mtu_bytes: u16) {
        let clamped = mtu_bytes.clamp(1280, 1420);
        let prev = self.current_mtu.swap(clamped, Ordering::AcqRel);
        if prev == clamped {
            return;
        }
        let if_idx = self.if_index;
        let ps = format!(
            "Set-NetIPInterface -InterfaceIndex {if_idx} -AddressFamily IPv4 -NlMtuBytes {clamped} -ErrorAction SilentlyContinue"
        );
        let ok = Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
            .creation_flags(CREATE_NO_WINDOW)
            .output_t()
            .map(|o| o.status.success())
            .unwrap_or(false);
        if !ok {
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "subinterface",
                    &if_idx.to_string(),
                    &format!("mtu={clamped}"),
                    "store=active",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t();
        }
    }

    #[inline]
    pub fn luid(&self) -> NetLuid {
        self.luid
    }

    #[inline]
    pub fn if_index(&self) -> u32 {
        self.if_index
    }

    #[inline]
    pub fn read_wait_event(&self) -> isize {
        self.read_event
    }

    /// Drains a single packet from the Wintun ring buffer into `out_buf` and immediately releases
    /// the ring slot via `WintunReleaseReceivePacket`. Returns `false` when the ring is empty.
    #[inline]
    pub fn try_recv_into(&self, out_buf: &mut Vec<u8>) -> bool {
        let mut pkt_size: u32 = 0;
        let pkt_ptr = unsafe { (self.dll.recv_packet)(self.session, &mut pkt_size) };
        if pkt_ptr.is_null() {
            return false;
        }
        out_buf.clear();
        if pkt_size > 0 {
            let slice = unsafe { std::slice::from_raw_parts(pkt_ptr, pkt_size as usize) };
            out_buf.extend_from_slice(slice);
        }
        unsafe {
            (self.dll.release_recv)(self.session, pkt_ptr);
        }
        true
    }

    /// Injects a raw IPv4/IPv6 packet into the Wintun receive ring for Windows delivery.
    #[inline]
    pub fn send_ip_packet(&self, ip_pkt: &[u8]) -> bool {
        if ip_pkt.is_empty() || ip_pkt.len() > u32::MAX as usize {
            return false;
        }
        let _guard = self.send_lock.lock().unwrap_or_else(|e| e.into_inner());
        let dst = unsafe { (self.dll.alloc_send)(self.session, ip_pkt.len() as u32) };
        if dst.is_null() {
            return false;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(ip_pkt.as_ptr(), dst, ip_pkt.len());
            (self.dll.send_packet)(self.session, dst);
        }
        true
    }

    /// Queries Windows `iphlpapi` for the current `ifIndex` of `"SlipstreamSmartRoute"` without
    /// loading `wintun.dll`, enabling the WinDivert DPI filter to exclude Wintun traffic cleanly.
    pub fn find_existing_if_index() -> Option<u32> {
        let alias_w: Vec<u16> = OsStr::new(ADAPTER_NAME)
            .encode_wide()
            .chain(Some(0))
            .collect();
        let mut luid = NetLuid::default();
        let rc1 = unsafe { ConvertInterfaceAliasToLuid(alias_w.as_ptr(), &mut luid) };
        if rc1 != 0 || luid.value == 0 {
            return None;
        }
        let mut idx: u32 = 0;
        let rc2 = unsafe { ConvertInterfaceLuidToIndex(&luid, &mut idx) };
        if rc2 == 0 && idx != 0 {
            Some(idx)
        } else {
            None
        }
    }
}

/// One-shot IPv4 + MTU 1280 + High-Metric (`500`) configuration with post-write verification.
///
/// CRITICAL NETWORK SAFETY:
/// - `InterfaceMetric 500` (higher than Ethernet `25` / Wi-Fi `35`): guarantees Windows, Unity
///   `HttpClient`, DNS, and Epic Online Services (EOS Voice WebRTC/ICE) NEVER pick
///   `SlipstreamSmartRoute` as default/primary interface (eliminating `E-0101` CDN timeouts and
///   `EOS Can't join voice room. NoConnection`).
/// - Explicit `/24` routes installed by `routes.rs` still strictly win by longest-prefix match
///   (`/24` > `/0`), while `WeakHostReceive/Send Enabled` + `SkipAsSource $false` allow existing
///   sockets & routed `/24` traffic to traverse Wintun cleanly (`tunnel.rs` SNATs outbound packets
///   to `tun_ip`).
/// - Verifies actual resulting IPv4, `NlMtuBytes == 1280`, and `InterfaceMetric == 500` before
///   reporting success so the `netsh` fallback genuinely runs if NetTCPIP cmdlets fail.
fn configure_wintun_interface(
    tun_if_index: u32,
    tun_ip: Ipv4Addr,
    physical_if_index: u32,
    mtu_bytes: u16,
) {
    let tun_ip_str = tun_ip.to_string();
    let phys_cmd = if physical_if_index != 0 {
        format!(
            "Set-NetIPInterface -InterfaceIndex {physical_if_index} -AddressFamily IPv4 -WeakHostReceive Enabled -ErrorAction SilentlyContinue; "
        )
    } else {
        String::new()
    };

    // Match active backbone's verified inner MTU (`1400` for TR-VPS Özel, `1280` for Cloudflare WARP).
    let ps_script = format!(
        "Set-NetIPInterface -InterfaceIndex {tun_if_index} -AddressFamily IPv4 -Dhcp Disabled -NlMtuBytes {mtu_bytes} -DadTransmits 0 -WeakHostReceive Enabled -WeakHostSend Enabled -AutomaticMetric Disabled -InterfaceMetric 500 -ErrorAction SilentlyContinue; \
         {phys_cmd}\
         $existing = @(Get-NetIPAddress -InterfaceIndex {tun_if_index} -AddressFamily IPv4 -ErrorAction SilentlyContinue); \
         $match = $existing | Where-Object {{ $_.IPAddress -eq '{tun_ip_str}' -and $_.PrefixLength -eq 24 }}; \
         if (-not $match -or ($existing.Count -ne 1)) {{ \
           Remove-NetIPAddress -InterfaceIndex {tun_if_index} -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue; \
           New-NetIPAddress -InterfaceIndex {tun_if_index} -IPAddress '{tun_ip_str}' -PrefixLength 24 -SkipAsSource $false -ErrorAction SilentlyContinue | Out-Null; \
         }}; \
         Set-NetIPInterface -InterfaceIndex {tun_if_index} -AddressFamily IPv4 -NlMtuBytes {mtu_bytes} -AutomaticMetric Disabled -InterfaceMetric 500 -ErrorAction SilentlyContinue; \
         $ipOk = @(Get-NetIPAddress -InterfaceIndex {tun_if_index} -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object {{ $_.IPAddress -eq '{tun_ip_str}' -and $_.PrefixLength -eq 24 }}).Count -ge 1; \
         $ifCfg = Get-NetIPInterface -InterfaceIndex {tun_if_index} -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
         $mtuOk = ($null -ne $ifCfg) -and ($ifCfg.NlMtu -eq {mtu_bytes}); \
         $metricOk = ($null -ne $ifCfg) -and ($ifCfg.InterfaceMetric -eq 500); \
         if (-not ($ipOk -and $mtuOk -and $metricOk)) {{ exit 1 }}"
    );

    let ps_ok = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps_script])
        .creation_flags(CREATE_NO_WINDOW)
        .output_t()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !ps_ok {
        crate::diag::warn(
            "smartlag",
            &format!("Wintun PowerShell doğrulaması başarısız (if={tun_if_index}); netsh yedeği uygulanıyor"),
        );
        // Fallback for systems where NetTCPIP PowerShell cmdlets are restricted or failed verification
        let _ = Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "address",
                &format!("name={ADAPTER_NAME}"),
                "static",
                &tun_ip_str,
                "255.255.255.0",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output_t();
        let _ = Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "interface",
                &tun_if_index.to_string(),
                "metric=500",
                "weakhostreceive=enabled",
                "weakhostsend=enabled",
                "store=active",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output_t();
        let _ = Command::new("netsh")
            .args([
                "interface",
                "ipv4",
                "set",
                "subinterface",
                &tun_if_index.to_string(),
                &format!("mtu={mtu_bytes}"),
                "store=active",
            ])
            .creation_flags(CREATE_NO_WINDOW)
            .output_t();
        if physical_if_index != 0 {
            let _ = Command::new("netsh")
                .args([
                    "interface",
                    "ipv4",
                    "set",
                    "interface",
                    &physical_if_index.to_string(),
                    "weakhostreceive=enabled",
                    "store=active",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .output_t();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_net_luid_layout_and_constants() {
        assert_eq!(std::mem::size_of::<NetLuid>(), 8);
        assert_eq!(ADAPTER_NAME, "SlipstreamSmartRoute");
        assert_eq!(TUNNEL_TYPE, "SmartRoute");
        let l = NetLuid { value: 0x0102_0304 };
        assert_eq!(l.value, 0x0102_0304);
    }

    #[test]
    fn test_find_existing_if_index_never_panics() {
        // Safe to invoke whether or not the Wintun adapter currently exists on the host.
        let _ = WintunSession::find_existing_if_index();
    }
}

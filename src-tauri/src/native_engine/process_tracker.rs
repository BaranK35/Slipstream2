//! Ultra-high performance, 100% anti-cheat-safe process and port tracking for Custom EXE DPI bypass.
//! Maps TCP local ports to process executable names using atomic bitsets, read-only
//! `NtQuerySystemInformation(SystemProcessInformation = 5)` (ZERO `OpenProcess` calls on games!),
//! and background Windows Extended TCP Table (IPv4 + IPv6) polling with pure lock-free hot lookups.

use std::{
    collections::{HashMap, HashSet},
    ffi::c_void,
    path::Path,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Condvar, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

#[repr(C)]
#[derive(Copy, Clone)]
struct MIB_TCPROW_OWNER_PID {
    dw_state: u32,
    dw_local_addr: u32,
    dw_local_port: u32, // Network byte order in lower 16 bits
    dw_remote_addr: u32,
    dw_remote_port: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
struct MIB_TCPTABLE_OWNER_PID {
    dw_num_entries: u32,
    table: [MIB_TCPROW_OWNER_PID; 1],
}

#[repr(C)]
#[derive(Copy, Clone)]
struct MIB_TCP6ROW_OWNER_PID {
    uc_local_addr: [u8; 16],
    dw_local_scope_id: u32,
    dw_local_port: u32, // Network byte order in lower 16 bits
    uc_remote_addr: [u8; 16],
    dw_remote_scope_id: u32,
    dw_remote_port: u32,
    dw_state: u32,
    dw_owning_pid: u32,
}

#[repr(C)]
struct MIB_TCP6TABLE_OWNER_PID {
    dw_num_entries: u32,
    table: [MIB_TCP6ROW_OWNER_PID; 1],
}

const AF_INET: u32 = 2;
const AF_INET6: u32 = 23;
const TCP_TABLE_OWNER_PID_ALL: u32 = 5;
const BG_POLL_INTERVAL_MS: u64 = 300;
const BG_COMBAT_QUIESCE_POLL_MS: u64 = 1_500;
const ASYNC_WAKE_MIN_GAP_MS: u64 = 50;

static COMBAT_QUIESCE: AtomicBool = AtomicBool::new(false);

/// Layer 8: Relaxes background TCP-table / process polling from 300ms -> 1500ms during active
/// combat (`sustained_battle_flow`) so background kernel queries stay near-zero under 100% CPU.
#[inline]
pub fn set_combat_quiesce(active: bool) {
    COMBAT_QUIESCE.store(active, Ordering::Relaxed);
}

#[inline]
pub fn is_combat_quiesced() -> bool {
    COMBAT_QUIESCE.load(Ordering::Relaxed)
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetExtendedTcpTable(
        pTcpTable: *mut c_void,
        pdwSize: *mut u32,
        bOrder: i32,
        ulAf: u32,
        TableClass: u32,
        Reserved: u32,
    ) -> u32;
}

/// Tracks target custom executables and checks if a local TCP port belongs to one of them.
/// Uses an atomic bitset for 65536 ports for pure lock-free sub-nanosecond lookups on the
/// WinDivert hot packet thread, refreshed asynchronously via read-only `NtQuerySystemInformation`.
pub struct ProcessTracker {
    target_exes: Vec<String>,
    // 65536 ports mapped to 1024 * 64 bits. If bit `port` is 1, it belongs to a target custom exe.
    port_bits: Arc<[AtomicU64; 1024]>,
    // Cache for pid -> (exe_name, expiry) populated purely via NtQuerySystemInformation(5)
    pid_cache: Arc<Mutex<HashMap<u32, (String, Instant)>>>,
    started_at: Instant,
    last_wake_ms: AtomicU64,
    wake_requested: Arc<AtomicBool>,
    wake_gate: Arc<(Mutex<()>, Condvar)>,
    stop_signal: Arc<AtomicBool>,
    _worker_thread: Option<thread::JoinHandle<()>>,
}

impl ProcessTracker {
    pub fn new(custom_exes: &[String]) -> Self {
        let targets: Vec<String> = custom_exes
            .iter()
            .map(|s| {
                let trimmed = s.trim().to_lowercase();
                Path::new(&trimmed)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(&trimmed)
                    .to_string()
            })
            .filter(|s| !s.is_empty())
            .collect();

        // Safe allocation of 1024 AtomicU64 elements in Arc
        let port_bits: Arc<[AtomicU64; 1024]> = Arc::new(std::array::from_fn(|_| AtomicU64::new(0)));

        let pid_cache = Arc::new(Mutex::new(HashMap::new()));
        let wake_requested = Arc::new(AtomicBool::new(false));
        let wake_gate = Arc::new((Mutex::new(()), Condvar::new()));
        let stop_signal = Arc::new(AtomicBool::new(false));

        let mut tracker = Self {
            target_exes: targets,
            port_bits,
            pid_cache,
            started_at: Instant::now(),
            last_wake_ms: AtomicU64::new(0),
            wake_requested,
            wake_gate,
            stop_signal,
            _worker_thread: None,
        };

        if !tracker.is_empty() {
            // Initial synchronous scan (once on startup, outside hot packet loop)
            Self::scan_and_update(&tracker.target_exes, &tracker.port_bits, &tracker.pid_cache);

            // Background updater thread every 300ms (or sooner when woken asynchronously)
            let bg_targets = tracker.target_exes.clone();
            let bg_bits = Arc::clone(&tracker.port_bits);
            let bg_pids = Arc::clone(&tracker.pid_cache);
            let bg_wake_req = Arc::clone(&tracker.wake_requested);
            let bg_wake_gate = Arc::clone(&tracker.wake_gate);
            let bg_stop = Arc::clone(&tracker.stop_signal);

            let handle = thread::Builder::new()
                .name("slipstream-proc-tracker".into())
                .spawn(move || {
                    while !bg_stop.load(Ordering::Acquire) {
                        if !bg_wake_req.swap(false, Ordering::AcqRel) {
                            let (mu, cv) = &*bg_wake_gate;
                            let guard = mu.lock().unwrap_or_else(|e| e.into_inner());
                            if !bg_wake_req.load(Ordering::Acquire)
                                && !bg_stop.load(Ordering::Acquire)
                            {
                                let poll_ms = if COMBAT_QUIESCE.load(Ordering::Relaxed) {
                                    BG_COMBAT_QUIESCE_POLL_MS
                                } else {
                                    BG_POLL_INTERVAL_MS
                                };
                                let _ = cv.wait_timeout(
                                    guard,
                                    Duration::from_millis(poll_ms),
                                );
                            }
                            bg_wake_req.store(false, Ordering::Release);
                        }
                        if bg_stop.load(Ordering::Acquire) {
                            break;
                        }
                        Self::scan_and_update(&bg_targets, &bg_bits, &bg_pids);
                    }
                })
                .ok();

            tracker._worker_thread = handle;
        }

        tracker
    }

    pub fn is_empty(&self) -> bool {
        self.target_exes.is_empty()
    }

    /// Pure lock-free atomic bitset check for whether `local_port` belongs to a `custom_exes` app.
    /// NEVER calls `GetExtendedTcpTable` or `OpenProcess` on the hot WinDivert packet thread;
    /// on a miss, signals the background thread asynchronously (rate-limited to 50ms).
    #[inline]
    pub fn is_custom_exe_port(&self, local_port: u16) -> bool {
        if self.target_exes.is_empty() {
            return false;
        }

        let idx = (local_port as usize) / 64;
        let bit = 1u64 << ((local_port as usize) % 64);

        let word = self.port_bits[idx].load(Ordering::Relaxed);
        if (word & bit) != 0 {
            return true;
        }

        self.request_async_refresh();
        false
    }

    #[inline]
    fn request_async_refresh(&self) {
        let now_ms = self.started_at.elapsed().as_millis() as u64;
        let prev = self.last_wake_ms.load(Ordering::Relaxed);
        if now_ms == 0 || now_ms.saturating_sub(prev) >= ASYNC_WAKE_MIN_GAP_MS {
            if self
                .last_wake_ms
                .compare_exchange(prev, now_ms.max(1), Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                self.wake_requested.store(true, Ordering::Release);
                self.wake_gate.1.notify_one();
            }
        }
    }

    fn matches_target_name(exe_name: &str, targets: &[String]) -> bool {
        let lower = exe_name.to_ascii_lowercase();
        targets.iter().any(|target| {
            lower == *target
                || lower == format!("{target}.exe")
                || target == &format!("{lower}.exe")
        })
    }

    fn scan_and_update(
        targets: &[String],
        bits: &[AtomicU64; 1024],
        pid_cache: &Mutex<HashMap<u32, (String, Instant)>>,
    ) {
        if targets.is_empty() {
            return;
        }

        // Single read-only NtQuerySystemInformation(5) snapshot: zero OpenProcess handles!
        let pid_map = crate::smart_lag::sys_telemetry::query_pid_exe_map();
        let now = Instant::now();
        let expiry = now + Duration::from_secs(15);

        let mut target_pids: HashSet<u32> = HashSet::new();
        for (&pid, name) in &pid_map {
            if pid != 0 && pid != 4 && Self::matches_target_name(name, targets) {
                target_pids.insert(pid);
            }
        }

        if let Ok(mut cache) = pid_cache.lock() {
            cache.clear();
            for (pid, name) in pid_map {
                cache.insert(pid, (name, expiry));
            }
        }

        // Temporary bitset array for new scan state
        let mut new_bits = [0u64; 1024];

        if !target_pids.is_empty() {
            // 1. Scan IPv4 Extended TCP Table
            Self::scan_table_v4(&target_pids, &mut new_bits);

            // 2. Scan IPv6 Extended TCP Table
            Self::scan_table_v6(&target_pids, &mut new_bits);
        }

        // Atomically update bits (only modify changed words for cache coherence)
        for i in 0..1024 {
            let cur = bits[i].load(Ordering::Relaxed);
            let next = new_bits[i];
            if cur != next {
                bits[i].store(next, Ordering::Relaxed);
            }
        }
    }

    fn scan_table_v4(target_pids: &HashSet<u32>, new_bits: &mut [u64; 1024]) {
        let mut size = 0u32;
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }

        if size == 0 {
            return;
        }

        let mut buf = vec![0u8; size as usize];
        let ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };

        if ret != 0 {
            return;
        }

        let table_ptr = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let num_entries = unsafe { (*table_ptr).dw_num_entries as usize };
        let entries_ptr =
            unsafe { std::ptr::addr_of!((*table_ptr).table) as *const MIB_TCPROW_OWNER_PID };

        for i in 0..num_entries {
            let entry = unsafe { *entries_ptr.add(i) };
            let pid = entry.dw_owning_pid;
            if pid == 0 || pid == 4 {
                continue;
            }

            if target_pids.contains(&pid) {
                let port = u16::from_be((entry.dw_local_port & 0xFFFF) as u16);
                let idx = (port as usize) / 64;
                let bit = 1u64 << ((port as usize) % 64);
                new_bits[idx] |= bit;
            }
        }
    }

    fn scan_table_v6(target_pids: &HashSet<u32>, new_bits: &mut [u64; 1024]) {
        let mut size = 0u32;
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }

        if size == 0 {
            return;
        }

        let mut buf = vec![0u8; size as usize];
        let ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };

        if ret != 0 {
            return;
        }

        let table_ptr = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
        let num_entries = unsafe { (*table_ptr).dw_num_entries as usize };
        let entries_ptr =
            unsafe { std::ptr::addr_of!((*table_ptr).table) as *const MIB_TCP6ROW_OWNER_PID };

        for i in 0..num_entries {
            let entry = unsafe { *entries_ptr.add(i) };
            let pid = entry.dw_owning_pid;
            if pid == 0 || pid == 4 {
                continue;
            }

            if target_pids.contains(&pid) {
                let port = u16::from_be((entry.dw_local_port & 0xFFFF) as u16);
                let idx = (port as usize) / 64;
                let bit = 1u64 << ((port as usize) % 64);
                new_bits[idx] |= bit;
            }
        }
    }

    pub fn get_exe_name_for_pid(&self, pid: u32) -> Option<String> {
        let now = Instant::now();
        if let Ok(guard) = self.pid_cache.lock() {
            if let Some((name, expiry)) = guard.get(&pid) {
                if now < *expiry {
                    return Some(name.clone());
                }
            }
        }

        let pid_map = crate::smart_lag::sys_telemetry::query_pid_exe_map();
        let found = pid_map.get(&pid).cloned();
        if let Ok(mut guard) = self.pid_cache.lock() {
            let expiry = now + Duration::from_secs(15);
            guard.clear();
            for (p, n) in pid_map {
                guard.insert(p, (n, expiry));
            }
        }
        found
    }

    pub fn lookup_pid_for_port(&self, local_port: u16) -> Option<u32> {
        // 1. Try IPv4 TCP table
        if let Some(pid) = Self::lookup_pid_ipv4(local_port) {
            return Some(pid);
        }
        // 2. Fallback to IPv6 TCP table
        Self::lookup_pid_ipv6(local_port)
    }

    fn lookup_pid_ipv4(local_port: u16) -> Option<u32> {
        let mut size = 0u32;
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }

        if size == 0 {
            return None;
        }

        let mut buf = vec![0u8; size as usize];
        let ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                AF_INET,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };

        if ret != 0 {
            return None;
        }

        let table_ptr = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
        let num_entries = unsafe { (*table_ptr).dw_num_entries as usize };
        let entries_ptr =
            unsafe { std::ptr::addr_of!((*table_ptr).table) as *const MIB_TCPROW_OWNER_PID };

        for i in 0..num_entries {
            let entry = unsafe { *entries_ptr.add(i) };
            let port = u16::from_be((entry.dw_local_port & 0xFFFF) as u16);
            if port == local_port {
                return Some(entry.dw_owning_pid);
            }
        }

        None
    }

    fn lookup_pid_ipv6(local_port: u16) -> Option<u32> {
        let mut size = 0u32;
        unsafe {
            GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            );
        }

        if size == 0 {
            return None;
        }

        let mut buf = vec![0u8; size as usize];
        let ret = unsafe {
            GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
                0,
                AF_INET6,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };

        if ret != 0 {
            return None;
        }

        let table_ptr = buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID;
        let num_entries = unsafe { (*table_ptr).dw_num_entries as usize };
        let entries_ptr =
            unsafe { std::ptr::addr_of!((*table_ptr).table) as *const MIB_TCP6ROW_OWNER_PID };

        for i in 0..num_entries {
            let entry = unsafe { *entries_ptr.add(i) };
            let port = u16::from_be((entry.dw_local_port & 0xFFFF) as u16);
            if port == local_port {
                return Some(entry.dw_owning_pid);
            }
        }

        None
    }
}

impl Drop for ProcessTracker {
    fn drop(&mut self) {
        self.stop_signal.store(true, Ordering::SeqCst);
        let _g = self.wake_gate.0.lock().unwrap_or_else(|e| e.into_inner());
        self.wake_gate.1.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_tracker_empty_returns_false() {
        let tracker = ProcessTracker::new(&[]);
        assert!(tracker.is_empty());
        assert!(!tracker.is_custom_exe_port(80));
        assert!(!tracker.is_custom_exe_port(443));
    }

    #[test]
    fn test_process_tracker_normalizes_names() {
        let tracker = ProcessTracker::new(&[
            r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe".to_string(),
            "discord".to_string(),
        ]);
        assert_eq!(tracker.target_exes, vec!["brave.exe", "discord"]);
    }

    #[test]
    fn test_process_tracker_current_pid_query() {
        let current_pid = std::process::id();
        let tracker = ProcessTracker::new(&[]);
        let exe_name = tracker.get_exe_name_for_pid(current_pid);
        assert!(exe_name.is_some(), "Must be able to query current process name");
        let name = exe_name.unwrap().to_lowercase();
        assert!(name.contains("slipstream") || name.contains("cargo") || name.ends_with(".exe"));
    }

    #[test]
    fn test_lookup_pid_for_bound_socket() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind");
        let port = listener.local_addr().unwrap().port();
        let tracker = ProcessTracker::new(&[]);
        let pid = tracker.lookup_pid_for_port(port);
        assert_eq!(pid, Some(std::process::id()));
    }

    #[test]
    fn test_process_tracker_with_active_socket() {
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind");
        let port = listener.local_addr().unwrap().port();

        // Get own executable name
        let tracker_tmp = ProcessTracker::new(&[]);
        let current_pid = std::process::id();
        let exe_name = tracker_tmp.get_exe_name_for_pid(current_pid).unwrap();

        // Create tracker targeting our own process
        let tracker = ProcessTracker::new(&[exe_name]);
        // Fast check should find our port
        let is_match = tracker.is_custom_exe_port(port);
        assert!(is_match, "Port belonging to target exe must match");
    }

    #[test]
    fn test_check_and_register_subsequent_socket() {
        use std::net::TcpListener;
        let tracker_tmp = ProcessTracker::new(&[]);
        let current_pid = std::process::id();
        let exe_name = tracker_tmp.get_exe_name_for_pid(current_pid).unwrap();

        let tracker = ProcessTracker::new(&[exe_name]);

        // Bind a new socket AFTER tracker was created
        let new_listener = TcpListener::bind("127.0.0.1:0").expect("Failed to bind new socket");
        let new_port = new_listener.local_addr().unwrap().port();

        // First call is pure lock-free atomic lookup + triggers async background refresh
        let mut matched = tracker.is_custom_exe_port(new_port);
        let deadline = Instant::now() + Duration::from_millis(600);
        while !matched && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
            matched = tracker.is_custom_exe_port(new_port);
        }
        assert!(
            matched,
            "Newly bound socket must be matched asynchronously by background NtQuerySystemInformation scanner"
        );
        // Subsequent call hits the atomic bitset cache in sub-nanoseconds
        assert!(tracker.is_custom_exe_port(new_port), "Cached bit must remain true");
    }
}


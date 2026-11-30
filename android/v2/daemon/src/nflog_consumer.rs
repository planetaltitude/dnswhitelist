//! NFLOG netlink consumer — Rust port of `_nflog_consumer` + the socket
//! bind via raw syscalls (std has no AF_NETLINK). Binds group 1
//! (NETLINK_NETFILTER), receives kernel frames with a 1s timeout, parses
//! with the hardened parser, dedups (src,dst) pairs on a 60s window with
//! a bounded cache (256 entries), logs `[-] Raw block (<tap>): <src> ->
//! <dst>` (see [format_block_line] — THE log contract with the app).

use crate::nflog::parse_nfulnl_packet;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

pub const NETLINK_NETFILTER: i32 = 12;
pub const AF_NETLINK: i32 = 16;
pub const SOCK_RAW: i32 = 3;
const RECV_BUF: usize = 65535;
const DEDUP_WINDOW_SECS: f64 = 60.0;
const DEDUP_CAP: usize = 256;

// netlink socket syscalls (extern decls — no libc crate)
unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const core::ffi::c_void, len: u32) -> i32;
    fn recvfrom(
        fd: i32,
        buf: *mut core::ffi::c_void,
        len: usize,
        flags: i32,
        src: *mut core::ffi::c_void,
        addrlen: *mut u32,
    ) -> isize;
    fn close(fd: i32) -> i32;
}

/// sockaddr_nl: nl_family(2) nl_pad(2) nl_pid(4) nl_groups(4)
#[repr(C)]
pub struct SockaddrNl {
    pub family: u16,
    pub pad: u16,
    pub pid: u32,
    pub groups: u32,
}

/// Bind an NFLOG netlink socket for `group`. Returns the raw fd or None
/// (EPERM without CAP_NET_ADMIN — caller logs and degrades gracefully).
pub fn bind_nflog(group: u32) -> Option<i32> {
    unsafe {
        let fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
        if fd < 0 {
            return None;
        }
        let addr = SockaddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0, // kernel assigns
            groups: 1 << (group - 1),
        };
        if bind(
            fd,
            &addr as *const SockaddrNl as *const core::ffi::c_void,
            std::mem::size_of::<SockaddrNl>() as u32,
        ) < 0
        {
            close(fd);
            return None;
        }
        Some(fd)
    }
}

/// One receive with timeout. Returns Ok(Some(bytes)), Ok(None) on timeout
/// (poll continues), Err on fatal socket error (loop breaks).
pub fn recv_nflog(fd: i32, timeout_secs: f64) -> Result<Option<Vec<u8>>, std::io::Error> {
    // SO_RCVTIMEO: timeval { secs, usecs }
    #[repr(C)]
    struct Timeval {
        secs: i64,
        usecs: i64,
    }
    unsafe extern "C" {
        fn setsockopt(
            fd: i32,
            level: i32,
            optname: i32,
            optval: *const core::ffi::c_void,
            optlen: u32,
        ) -> i32;
    }
    const SOL_SOCKET: i32 = 1;
    const SO_RCVTIMEO: i32 = 20;
    let tv = Timeval {
        secs: timeout_secs as i64,
        usecs: ((timeout_secs - timeout_secs.floor()) * 1_000_000.0) as i64,
    };
    unsafe {
        if setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const Timeval as *const core::ffi::c_void,
            std::mem::size_of::<Timeval>() as u32,
        ) != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        let mut buf = vec![0u8; RECV_BUF];
        let mut srclen: u32 = 0;
        let n = recvfrom(fd, buf.as_mut_ptr() as *mut _, buf.len(), 0, std::ptr::null_mut(), &mut srclen);
        if n < 0 {
            let err = std::io::Error::last_os_error();
            // timeout (EAGAIN/EWOULDBLOCK) → continue polling
            if err.raw_os_error() == Some(11) || err.raw_os_error() == Some(4) {
                return Ok(None);
            }
            return Err(err);
        }
        if n == 0 {
            return Ok(None);
        }
        buf.truncate(n as usize);
        Ok(Some(buf))
    }
}

/// Dedup cache with the python semantics: 60s window, hard-capped at 256
/// entries, stale sweep + most-recent-256 retention under flood.
pub struct DedupCache {
    last_logged: HashMap<(String, String), Instant>,
}

impl Default for DedupCache {
    fn default() -> Self {
        DedupCache {
            last_logged: HashMap::new(),
        }
    }
}

impl DedupCache {
    /// Returns true when this (src,dst) should be logged now.
    pub fn should_log(&mut self, src: &str, dst: &str, now: Instant) -> bool {
        let key = (src.to_string(), dst.to_string());
        if let Some(t) = self.last_logged.get(&key) {
            if now.duration_since(*t).as_secs_f64() < DEDUP_WINDOW_SECS {
                return false;
            }
        }
        self.last_logged.insert(key, now);
        if self.last_logged.len() > DEDUP_CAP {
            self.last_logged
                .retain(|_, t| now.duration_since(*t).as_secs_f64() < DEDUP_WINDOW_SECS);
            if self.last_logged.len() > DEDUP_CAP {
                // keep the most recent DEDUP_CAP (ties broken by truncation:
                // fully-simultaneous floods still bound the cache)
                let mut items: Vec<((String, String), Instant)> = self
                    .last_logged
                    .iter()
                    .map(|(k, t)| (k.clone(), *t))
                    .collect();
                items.sort_by_key(|(_, t)| std::cmp::Reverse(*t));
                items.truncate(DEDUP_CAP);
                self.last_logged = items.into_iter().collect();
            }
        }
        true
    }

    pub fn len(&self) -> usize {
        self.last_logged.len()
    }
}

/// The raw-block line format — THE log contract with the app's IPs page
/// (`LogParser` in android/v2/app/.../ui/IpsPage.kt) and the Logs page's
/// filter chips. The prefix discriminates the tap: raw53 = raw-table
/// pre-DNS drop, tail = WHITELIST-tail reject (silent unlearned-IP
/// block), in = INPUT baseline, dot853 = DoT probe. Without it every
/// line logged as a bare 'Raw block' and the two failure modes were
/// indistinguishable (the wlan1-vs-eth0 github incident cost a full
/// session of guesswork).
///
/// Every shape this function can emit MUST be listed in
/// `tests/fixtures/raw_block_lines.txt` — the daemon-side contract test
/// (`tests/log_contract.rs`) asserts emitted lines against that file,
/// and the app-side contract test parses the SAME file into (src, dst).
/// Changing this format REQUIRES updating the fixture and the app's
/// LogParser in the same change: the Nov-2026 regression shipped a
/// format change here without touching the app regex, which silently
/// emptied the IPs tab (the Logs page's substring filter kept working,
/// so the lines were visible while the tab stayed "(no raw blocks
/// logged yet)").
pub fn format_block_line(prefix: Option<&str>, src: &str, dst: &str) -> String {
    let tap = prefix.unwrap_or("?");
    let tag = match tap {
        "tail" => "Tail reject",
        _ => "Raw block",
    };
    format!("[-] {} ({}): {} -> {}", tag, tap, src, dst)
}

/// Run the consumer loop until `stop` is set. `log_raw_block` receives the
/// formatted message; failures degrade (return) without panicking.
pub fn run_consumer(
    fd: i32,
    stop: Arc<AtomicBool>,
    mut log_raw_block: impl FnMut(String),
) {
    let mut dedup = DedupCache::default();
    while !stop.load(Ordering::Relaxed) {
        match recv_nflog(fd, 1.0) {
            Ok(Some(raw)) => {
                if raw.is_empty() || raw.len() > RECV_BUF {
                    continue;
                }
                let parsed = match parse_nfulnl_packet(&raw) {
                    Some(p) => p,
                    None => continue,
                };
                let now = Instant::now();
                if dedup.should_log(&parsed.src, &parsed.dst, now) {
                    log_raw_block(format_block_line(
                        parsed.prefix.as_deref(),
                        &parsed.src,
                        &parsed.dst,
                    ));
                }
            }
            Ok(None) => continue, // timeout: keep polling
            Err(_) => break,      // fatal socket error
        }
    }
    unsafe {
        close(fd);
    }
}

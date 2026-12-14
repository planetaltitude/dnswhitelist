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
// SAFETY (declaration): netlink + socket syscall declarations —
// socket/bind/sendto/recvfrom/close per POSIX/linux, stable on
// bionic; contracts upheld at the call sites below (bind_nflog,
// open_ctnetlink, sendto_kernel, recv_ack, recv_nflog, run_consumer).
unsafe extern "C" {
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const core::ffi::c_void, len: u32) -> i32;
    fn sendto(
        fd: i32,
        buf: *const core::ffi::c_void,
        len: usize,
        flags: i32,
        dest: *const core::ffi::c_void,
        addrlen: u32,
    ) -> isize;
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

/// Bind an NFLOG netlink socket for `group`, then CONFIGURE the group
/// instance (copy packets, 64K range). Returns the raw fd or None
/// (EPERM without CAP_NET_ADMIN — caller logs and degrades gracefully).
///
/// The config is NOT optional: the kernel unicasts NFLOG packet frames
/// to the instance's `peer_portid` — the socket that last sent a
/// NFULNL_CFG_CMD for the group. Binding alone does not claim the peer;
/// without the config the daemon's frames depend on whatever foreign
/// process configured the group last (observed on-device: netd's
/// tether-accounting config — mode=packets with NFULNL_CFG_F_SEQ —
/// delivered prefix-less frames; every line logged as `Raw block (?)`).
/// The instance config is per-group SHARED state: the last configurator
/// wins, so the daemon re-asserts on every start (a later foreign
/// config would steal delivery again — the watchdog's bind-check will
/// surface it as (?) regression).
pub fn bind_nflog(group: u32) -> Option<i32> {
    // SAFETY: one syscall sequence over locals — `socket(NETLINK_NETFILTER)`,
    // `bind` with a fully-initialized `SockaddrNl` of exactly its own
    // `size_of` (matches sockaddr_nl: 2×u16 + 2×u32), `sendto` of the
    // `build_mode_config` vector (length = its own len()) to the
    // kernel peer. The config-send failure is deliberately tolerated
    // (see the comment inside — the (?) canary catches the degraded
    // shape). Every early-exit path closes the fd before returning.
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
        // claim the instance peer + copy mode: NFULNL_CFG_CMD_MODE
        let msg = build_mode_config(group, COPY_MODE_PACKET, COPY_RANGE);
        let send_addr = SockaddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0, // kernel
            groups: 0,
        };
        if sendto(
            fd,
            msg.as_ptr() as *const core::ffi::c_void,
            msg.len(),
            0,
            &send_addr as *const SockaddrNl as *const core::ffi::c_void,
            std::mem::size_of::<SockaddrNl>() as u32,
        ) < 0
        {
            // config rejected: the bind alone may still work if a peer
            // with a sane config exists — degrade, don't fail the bind
            // (pre-H6 behavior). The (?) canary in harness_live.sh
            // catches the degraded shape.
        }
        Some(fd)
    }
}

pub const NFULNL_COPY_NONE: u8 = 0;
pub const NFULNL_COPY_META: u8 = 1;
pub const NFULNL_COPY_PACKET: u8 = 2;

/// Open a plain ctnetlink socket (no group subscription — we only SEND
/// CT-DELETE and read ACKs). Returns the raw fd or None on failure.
pub fn open_ctnetlink() -> Option<i32> {
    // SAFETY: `socket(NETLINK_NETFILTER)` + `bind` of a fully-
    // initialized `SockaddrNl` of exactly its own `size_of`; the
    // failure path closes the fd. Read/write access to the fd happens
    // only through the annotated helpers below.
    unsafe {
        let fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
        if fd < 0 {
            return None;
        }
        let addr = SockaddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0,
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

/// sendto a prebuilt netlink message to the kernel (portid 0).
pub fn sendto_kernel(fd: i32, msg: &[u8]) -> Result<(), String> {
    let addr = SockaddrNl {
        family: AF_NETLINK as u16,
        pad: 0,
        pid: 0,
        groups: 0,
    };
    // SAFETY: `sendto` per POSIX — msg's pointer+len describe a live
    // read-only buffer, dest is a fully-initialized `SockaddrNl` of
    // exactly its own `size_of`.
    let n = unsafe {
        sendto(
            fd,
            msg.as_ptr() as *const core::ffi::c_void,
            msg.len(),
            0,
            &addr as *const SockaddrNl as *const core::ffi::c_void,
            std::mem::size_of::<SockaddrNl>() as u32,
        )
    };
    if n < 0 {
        return Err(format!("{}", std::io::Error::last_os_error()));
    }
    Ok(())
}

/// Receive one netlink reply with a millisecond timeout. Returns
/// Ok(errno) for NLMSG_ERROR (0 = ack, >0 = the positive errno), Err on
/// timeout/socket failure.
pub fn recv_ack(fd: i32, timeout_ms: u32) -> Result<i32, String> {
    #[repr(C)]
    struct Timeval {
        secs: i64,
        usecs: i64,
    }
    // SAFETY (declaration): setsockopt — BSD sockets ABI (same shape
    // as listeners.rs's declaration); contract upheld at the call site.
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
        secs: (timeout_ms / 1000) as i64,
        usecs: ((timeout_ms % 1000) * 1000) as i64,
    };
    // SAFETY: setsockopt with a live fd + a live, exactly-sized
    // Timeval; then recvfrom into a 256-byte Vec (the kernel writes at
    // most buf.len() bytes) whose fixed-offset reads at 4, 5 and
    // 16..20 are guarded by the `n >= 20` check on the returned count
    // — every index stays inside the buffer.
    unsafe {
        if setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const Timeval as *const core::ffi::c_void,
            std::mem::size_of::<Timeval>() as u32,
        ) != 0
        {
            return Err(format!("{}", std::io::Error::last_os_error()));
        }
        let mut buf = vec![0u8; 256];
        let mut srclen: u32 = 0;
        let n = recvfrom(
            fd,
            buf.as_mut_ptr() as *mut _,
            buf.len(),
            0,
            std::ptr::null_mut(),
            &mut srclen,
        );
        if n < 0 {
            let err = std::io::Error::last_os_error();
            // EAGAIN = timeout — treated as no-ack (best-effort callers)
            return Err(format!("{}", err));
        }
        if (n as usize) < 20 {
            return Err("short reply".to_string());
        }
        let nlmsg_type = u16::from_le_bytes([buf[4], buf[5]]);
        if nlmsg_type == 2 {
            // NLMSG_ERROR: payload = i32 errno (0 = ack)
            let err = i32::from_le_bytes([buf[16], buf[17], buf[18], buf[19]]);
            return Ok(err);
        }
        Ok(0) // any other reply = the op happened
    }
}

/// Close a raw fd (the daemon's consumers own their sockets).
pub fn close_fd(fd: i32) {
    // SAFETY: close(2) on an fd this daemon opened and owns; no alias
    // (each consumer's fd is single-owner by construction).
    unsafe {
        close(fd);
    }
}
const COPY_MODE_PACKET: u8 = NFULNL_COPY_PACKET;
/// 64KB — the full NFQUEUE/NFLOG copy ceiling; frames are capped by the
/// rule's --nflog-size snaplen (512) anyway.
const COPY_RANGE: u32 = 0xFFFF;

/// Build one NFULNL_CFG_CMD_MODE message (the byte layout the on-device
/// capture harness validated 2026-10-26, nfdump18.py):
/// 16B nlmsghdr {len, type=(NFNL_SUBSYS_ULOG<<8)|NFULNL_MSG_CONFIG,
/// flags NLM_F_REQUEST, seq, pid} + 4B nfgenmsg {family=2, version=0,
/// res_id=htons(group)} + nested NFULA_CFG { NFULA_CFG_CMD(1)=NFULNL_CFG_CMD_MODE(1),
/// NFULA_CFG_MODE(2)=nested{ NFULA_CFG_SIZE(1)=u32 range,
/// NFULA_CFG_TIMER? no — copy_mode u8 in NFULA_CFG_MODE's u32? } }.
///
/// Kernel uapi (nfnetlink_log.h):
///   struct nfulnl_msg_config_cmd { u8 command; }  — 1 byte
///   struct nfulnl_msg_config_mode { __be32 copy_range; u8 copy_mode; }  — 5 bytes
/// NFULA_CFG_CMD=1, NFULA_CFG_MODE=2, NFULA_CFG_NLBUFSIZ=3, NFULA_CFG_TIMEOUT=4,
/// NFULA_CFG_QTHRESH=5, NFULA_CFG_FLAGS=6.
/// The config attributes are PLAIN (not nested) — the whole cfg block is
/// appended to the nfgenmsg at top level.
pub fn build_mode_config(group: u32, copy_mode: u8, copy_range: u32) -> Vec<u8> {
    // nla helper: len(TypeLE) + value, padded to 4
    fn nla(t: u16, val: &[u8]) -> Vec<u8> {
        let mut b = Vec::with_capacity(((4 + val.len()) + 3) & !3);
        b.extend_from_slice(&((4 + val.len()) as u16).to_le_bytes());
        b.extend_from_slice(&t.to_le_bytes());
        b.extend_from_slice(val);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }
    let mut body = Vec::new();
    // nfgenmsg: family=2 (AF_INET), version=0, res_id=htons(group)
    body.push(2u8);
    body.push(0u8);
    body.extend_from_slice(&(group as u16).to_be_bytes());
    // NFULA_CFG_CMD: command = NFULNL_CFG_CMD_MODE (1)
    body.extend(&nla(1, &[1u8]));
    // NFULA_CFG_MODE: copy_range (BE) + copy_mode
    let mut mode = Vec::with_capacity(5);
    mode.extend_from_slice(&copy_range.to_be_bytes());
    mode.push(copy_mode);
    body.extend(&nla(2, &mode));
    // nlmsghdr: len, type, flags, seq, pid — host order (on-device parity)
    let nl_type: u16 = (12u16 << 8) | 1u8 as u16; // NFNL_SUBSYS_ULOG | NFULNL_MSG_CONFIG
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    msg.extend_from_slice(&nl_type.to_le_bytes());
    msg.extend_from_slice(&5u16.to_le_bytes()); // NLM_F_REQUEST
    msg.extend_from_slice(&1u32.to_le_bytes()); // seq
    msg.extend_from_slice(&0u32.to_le_bytes()); // pid
    msg.extend(body);
    msg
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
    // SAFETY (declaration): setsockopt — BSD sockets ABI (same shape
    // as listeners.rs's declaration); contract upheld at the call site.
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
    // SAFETY: setsockopt with a live fd + a live, exactly-sized
    // Timeval; then recvfrom into a RECV_BUF-sized Vec — the kernel
    // writes at most buf.len() bytes, so the `truncate(n)` below is
    // in-bounds (the same bound as listeners.rs's recvmsg).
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

/// The event's proto byte → the contract's proto label.
pub fn proto_name_num(p: u8) -> &'static str {
    match p {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        _ => "other",
    }
}

/// The conntrack EVENT line (`[.] Flow (conntrack): src -> dst:port
/// (proto)`) — informational flow observability (the subsys-1 CT
/// frames this daemon receives: NEW/UPDATE/DESTROY for confirmed
/// flows). NOT a block label: most events are allowed/infra flows
/// (the client's DNS to the daemon, whitelisted-domain conns); the
/// app's isRawBlockLine excludes them from the IPs page.
pub fn format_flow_line(src: &str, dst: &str, dport: u16, proto: &str) -> String {
    format!("[.] Flow (conntrack): {} -> {}:{} ({})", src, dst, dport, proto)
}

/// Is this datagram a CTNETLINK event (subsys 1)? The device's
/// nfnetlink.h: NFNL_SUBSYS_CTNETLINK=1 (NFLOG=4, NFQUEUE=3) — the
/// subsys lives in the nlmsg_type's HIGH byte.
fn is_ct_event(raw: &[u8]) -> bool {
    raw.len() >= 6 && u16::from_le_bytes([raw[4], raw[5]]) >> 8 == 1
}

/// Minimal CTA walk for the event's identity: the FIRST nested
/// CTA_TUPLE_ORIG (attr 4? — the event message's TLVs: the tuple
/// attrs nest CTA_TUPLE_IP(1) {CTA_IP_V4_SRC(1), CTA_IP_V4_DST(2)}
/// + CTA_TUPLE_PROTO(2) {CTA_PROTO_NUM(1), DST_PORT(3)}).
/// Returns (src, dst, proto_num, dport) — best-effort; None for
/// frames without a v4 tuple (v6 rows are out of scope by design).
pub fn parse_ct_event(raw: &[u8]) -> Option<(String, String, u8, u16)> {
    if !is_ct_event(raw) {
        return None;
    }
    let nl_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    // nl_len must span the 16B nlmsghdr + 4B nfgenmsg and fit the
    // datagram (a bogus short length would make `raw[20..nl_len]` a
    // reversed range — the fuzzer found this class in minutes)
    if nl_len > raw.len() || nl_len < 20 || raw.len() < 20 {
        return None;
    }
    let body = &raw[20..nl_len];
    let mut src = None;
    let mut dst = None;
    let mut proto = 0u8;
    let mut dport = 0u16;

    // iterative walk (depth ≤ 4): tuple attrs may nest deeper; collect
    // the plain CTA_IP_V4_SRC(1)/V4_DST(2) 4-byte TLVs + the proto/
    // port TLVs wherever they appear inside a TUPLE_ORIG subtree
    let mut stack = vec![(body, 0u8)];
    while let Some((buf, depth)) = stack.pop() {
        if depth > 4 {
            continue;
        }
        let mut off = 0usize;
        while off + 4 <= buf.len() {
            let alen = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
            let atype = u16::from_le_bytes([buf[off + 2], buf[off + 3]]) & 0x3FFF;
            let nested = u16::from_le_bytes([buf[off + 2], buf[off + 3]]) & 0x8000 != 0;
            if alen < 4 || off + alen > buf.len() {
                break;
            }
            let val = &buf[off + 4..off + alen];
            match (atype, nested) {
                (4, true) => stack.push((val, depth + 1)), // CTA_TUPLE_ORIG
                (1, true) => stack.push((val, depth + 1)), // CTA_TUPLE_IP
                (2, true) => stack.push((val, depth + 1)), // CTA_TUPLE_PROTO
                (1, false) if val.len() == 4 => {
                    // CTA_IP_V4_SRC
                    if src.is_none() {
                        src = Some(format!("{}.{}.{}.{}", val[0], val[1], val[2], val[3]));
                    }
                }
                (2, false) if val.len() == 4 => {
                    // CTA_IP_V4_DST
                    if dst.is_none() {
                        dst = Some(format!("{}.{}.{}.{}", val[0], val[1], val[2], val[3]));
                    }
                }
                (1, false) if val.len() == 1 => proto = val[0], // CTA_PROTO_NUM (in PROTO subtree)
                (3, false) if val.len() == 2 => {
                    // CTA_PROTO_DST_PORT
                    dport = u16::from_be_bytes([val[0], val[1]]);
                }
                _ => {}
            }
            off += (alen + 3) & !3;
        }
    }
    // the walk visits ALL nested TLVs — a DESTROY event's payload also
    // carries CTA_TUPLE_REPLY (the reply tuple): its IPs would overwrite
    // the orig's... the reply's src/dst are SWAPPED: prefer the FIRST
    // seen (orig comes first in the message — the None-guards above
    // already keep the first)
    Some((src?, dst?, proto, dport))
}

/// Run the consumer loop until `stop` is set. `log_raw_block` receives the
/// formatted message; failures degrade (return) without panicking.
///
/// Diagnostics: when DNSWHITELIST_NFLOG_DEBUG is set in the environment,
/// every raw frame that FAILS to parse or parses prefix-less is hex-dumped
/// (bounded, first 64 bytes) to stderr — the supervisor captures stderr
/// into daemon.log. This is the on-device instrument for the TLV/prefix
/// questions (the 2026-12-10 session's step-4 tool, shipped in the binary
/// instead of a debug rebuild).
pub fn run_consumer(
    fd: i32,
    stop: Arc<AtomicBool>,
    mut log_raw_block: impl FnMut(String),
) {
    let debug = std::env::var_os("DNSWHITELIST_NFLOG_DEBUG").is_some();
    let mut dedup = DedupCache::default();
    while !stop.load(Ordering::Relaxed) {
        match recv_nflog(fd, 1.0) {
            Ok(Some(raw)) => {
                if raw.is_empty() || raw.len() > RECV_BUF {
                    continue;
                }
                // ROUTE BY SUBSYSTEM: the subsys-1 frames = CTNETLINK
                // events (flow observability — mostly allowed/infra
                // flows), NOT blocks; NFLOG frames (subsys 4) = the
                // block taps (none delivered on this kernel, but the
                // path stays for stock kernels). Labeling honesty:
                // events emit [.] Flow lines; blocks keep [-].
                if is_ct_event(&raw) {
                    if let Some((src, dst, proto, dport)) = parse_ct_event(&raw) {
                        let now = Instant::now();
                        if dedup.should_log(&src, &dst, now) {
                            log_raw_block(format_flow_line(
                                &src,
                                &dst,
                                dport,
                                proto_name_num(proto),
                            ));
                        }
                    }
                    continue;
                }
                let parsed = match parse_nfulnl_packet(&raw) {
                    Some(p) => p,
                    None => {
                        if debug {
                            eprintln!(
                                "[!] nflog-debug: unparsed frame len={} head={}",
                                raw.len(),
                                hex_head(&raw, 64)
                            );
                        }
                        continue;
                    }
                };
                if debug && parsed.prefix.is_none() {
                    eprintln!(
                        "[!] nflog-debug: prefix-less frame src={} dst={} head={}",
                        parsed.src,
                        parsed.dst,
                        hex_head(&raw, 64)
                    );
                }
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
    // SAFETY: closing the NFLOG fd this consumer opened and owns.
    unsafe {
        close(fd);
    }
}

/// Lowercase hex of the first `max` bytes (bounded debug dumps).
fn hex_head(raw: &[u8], max: usize) -> String {
    let n = raw.len().min(max);
    let mut s = String::with_capacity(n * 3);
    for b in &raw[..n] {
        s.push_str(&format!("{:02x} ", b));
    }
    s.push_str("...");
    s
}

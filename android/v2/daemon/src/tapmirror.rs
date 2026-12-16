//! TEE-mirror consumer — the reject-moment log plane that WORKS on this
//! kernel (NFLOG: no IPv4 backend; NFQUEUE: queue-create blocked; eBPF:
//! Lockdown — see notes/nflog-raw-block-logging.md).
//!
//! Mechanics (empirically validated on-device 2026-12-10): the
//! WHITELIST tail carries `-j TEE --gateway 127.0.0.1` before the
//! terminal REJECT. TEE clones each doomed packet and the clone
//! surfaces on eth0 with FULL ORIGINAL HEADERS (the kernel routes the
//! mirror out the device — the loopback target just picks the route).
//! This consumer AF_PACKET-taps eth0, parses the mirrored packets'
//! IPv4 identity, applies the same blocked-candidate predicate as the
//! conntrack poller, and logs through the contract:
//!   [-] Raw block (tee): src -> dst:port (proto)
//!
//! Read-only semantics: TEE is verdict-neutral (the original packet
//! continues to the in-chain REJECT — iptables does the blocking; the
//! daemon never blocks). Allowed traffic mirrors too when the rule
//! sits above the tail — the predicate filters those out (pair/ipset
//! checks). Fail-closed unchanged: TEE adds no verdict path.
//!
//! The 30/min limit on the TEE rule keeps the mirror rate bounded like
//! the old NFLOG tap; the dedup window (60s per (src,dst)) keeps the
//! log volume contract-shaped.

use crate::conntrack_poll::AllowState;
use crate::daemon_loop::Shared;
use crate::listeners::StopFlag;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// ETH_P_IP — the kernel-side filter: only IPv4 frames hit the buffer.
const ETH_P_IP: u16 = 0x0800;
const AF_PACKET: i32 = 17;
const SOCK_RAW: i32 = 3;
/// The wire-capture mode's frame budget per tap (bounded log volume;
/// the capture answers presence/absence, not forensics).
const CAPTURE_CAP: usize = 400;

/// Mirror sniffer interfaces: ALL configured tether interfaces (wlan1,
/// eth0, ...). The TEE clones surface on the interface the clone routes
/// through — empirically the tether iface the original arrived on
/// (validated on eth0; wlan1 mirrors identically by symmetry). The
/// consumer opens one tap per interface; whichever surfaces the clone,
/// the tap sees it.
pub fn mirror_ifaces(cfg: &crate::config::Config) -> Vec<String> {
    if cfg.tether_interfaces.is_empty() {
        vec![MIRROR_IFACE_FALLBACK.to_string()]
    } else {
        cfg.tether_interfaces.clone()
    }
}

/// Fallback when no tether interfaces are configured (the probe's
/// validated surface).
pub const MIRROR_IFACE_FALLBACK: &str = "eth0";

/// Whether at least one AF_PACKET tap bound at bring-up — read by the
/// firewall setup to decide the TEE rule emission (the mirror rule
/// only exists while a listener exists). Set once by the daemon loop's
/// tap-bind step BEFORE init_firewall; not re-evaluated mid-run (a
/// mid-run tap death leaves the rule in place — harmless: the mirror
/// goes unread, the REJECT blocks regardless).
pub static TAP_ARMED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub fn tap_armed() -> bool {
    TAP_ARMED.load(std::sync::atomic::Ordering::Relaxed)
}

/// One parsed mirror frame — the identity the contract needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MirrorFrame {
    pub src: String,
    pub dst: String,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

/// Parse one AF_PACKET frame from `iface`. On eth0 (and any real
/// device) frames carry a 14-byte ethernet header; on lo there is
/// none (IPv4 starts at 0) — the parser auto-detects via the
/// ethertype position. Returns None for non-IPv4/short frames.
pub fn parse_frame(raw: &[u8]) -> Option<MirrorFrame> {
    // locate the IPv4 start: try the ethernet-header offset first
    // (14B: 6B dst mac + 6B src mac + 2B ethertype), then offset 0
    // (lo-style headerless frames)
    for off in [14usize, 0] {
        if raw.len() < off + 20 {
            continue;
        }
        if off == 14 {
            let et = u16::from_be_bytes([raw[12], raw[13]]);
            if et != ETH_P_IP {
                continue;
            }
        }
        let pkt = &raw[off..];
        if (pkt[0] >> 4) != 4 {
            continue;
        }
        let ihl = ((pkt[0] & 0x0F) as usize) * 4;
        if pkt.len() < ihl {
            continue;
        }
        let proto = pkt[9];
        let src = format!("{}.{}.{}.{}", pkt[12], pkt[13], pkt[14], pkt[15]);
        let dst = format!("{}.{}.{}.{}", pkt[16], pkt[17], pkt[18], pkt[19]);
        let (sport, dport) = if (proto == 6 || proto == 17) && pkt.len() >= ihl + 4 {
            (
                u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
                u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
            )
        } else {
            (0, 0)
        };
        return Some(MirrorFrame {
            src,
            dst,
            proto,
            sport,
            dport,
        });
    }
    None
}

/// Proto byte → contract label (the blocked-flow log contract).
pub fn proto_name(p: u8) -> &'static str {
    match p {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        _ => "other",
    }
}

/// The contract line for a mirrored blocked flow.
pub fn format_tee_line(f: &MirrorFrame) -> String {
    format!(
        "[-] Raw block (tee): {} -> {}:{} ({})",
        f.src,
        f.dst,
        f.dport,
        proto_name(f.proto)
    )
}

// ---------------------------------------------------------------- //
// socket + loop (syscall style mirrors nflog_consumer)             //
// ---------------------------------------------------------------- //

#[repr(C)]
struct SockaddrLl {
    family: u16,
    protocol: u16,
    ifindex: i32,
    hatype: u16,
    pkttype: u8,
    halen: u8,
    addr: [u8; 8],
}

// SAFETY (declaration): AF_PACKET socket syscall declarations —
// socket/bind/recvfrom/setsockopt/close/if_nametoindex per POSIX/linux,
// stable on bionic; the contracts are upheld at the call sites below
// (open_tap + the tap recv loop).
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
    fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const core::ffi::c_void,
        optlen: u32,
    ) -> i32;
    fn close(fd: i32) -> i32;
    fn if_nametoindex(name: *const i8) -> u32;
}

fn open_tap(iface: &str) -> Option<i32> {
    // SAFETY: one syscall sequence over locals — `socket(AF_PACKET,
    // SOCK_RAW, htons(ETH_P_IP))`, `if_nametoindex` on a NUL-terminated
    // copy of the iface name (its pointer stays live through the call),
    // `bind` with a fully-initialized `SockaddrLl` of exactly its own
    // `size_of` (matches sockaddr_ll: u16+u16+int+u16+u8+u8+8B addr),
    // `setsockopt(SO_RCVTIMEO)` with a live `Timeval`. Every failure
    // path closes the fd before returning.
    unsafe {
        // the socket-level protocol filter is also network order
        let fd = socket(AF_PACKET, SOCK_RAW, ETH_P_IP.swap_bytes() as i32);
        if fd < 0 {
            return None;
        }
        let cname: Vec<i8> = iface
            .bytes()
            .chain(std::iter::once(0))
            .map(|b| b as i8)
            .collect();
        let ifidx = if_nametoindex(cname.as_ptr());
        if ifidx == 0 {
            close(fd);
            return None;
        }
        let addr = SockaddrLl {
            family: AF_PACKET as u16,
            // sll_protocol is __be16 (network order): htons(0x0800) —
            // on LE the field must hold the byte-swapped value (0x0008
            // native). The unswapped 0x0800 filters EVERYTHING out
            // (the silent-tap bug: the socket matched no frames).
            protocol: ETH_P_IP.swap_bytes(),
            ifindex: ifidx as i32,
            hatype: 0,
            pkttype: 0,
            halen: 0,
            addr: [0; 8],
        };
        if bind(
            fd,
            &addr as *const SockaddrLl as *const core::ffi::c_void,
            std::mem::size_of::<SockaddrLl>() as u32,
        ) < 0
        {
            close(fd);
            return None;
        }
        // 1s poll timeout (SO_RCVTIMEO)
        #[repr(C)]
        struct Timeval {
            secs: i64,
            usecs: i64,
        }
        const SOL_SOCKET: i32 = 1;
        const SO_RCVTIMEO: i32 = 20;
        let tv = Timeval { secs: 1, usecs: 0 };
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const Timeval as *const core::ffi::c_void,
            std::mem::size_of::<Timeval>() as u32,
        );
        Some(fd)
    }
}

/// Open taps on ALL tether interfaces (one thread per tap — clones
/// surface on whichever iface the original arrived through).
/// `tap_ok` reports whether AT LEAST ONE bound (the TEE rule is only
/// emitted when this is true — see the daemon_loop wiring).
/// Bind the taps UP FRONT (the daemon loop calls this BEFORE
/// init_firewall so the TEE rule's emission can consult TAP_ARMED).
/// Returns the bound (iface, fd) pairs.
pub fn bind_taps(
    ifaces: &[String],
    log: &Arc<dyn Fn(String) + Send + Sync>,
) -> Vec<(String, i32)> {
    let mut bound = Vec::new();
    for iface in ifaces {
        if let Some(fd) = open_tap(iface) {
            bound.push((iface.clone(), fd));
        }
    }
    TAP_ARMED.store(!bound.is_empty(), std::sync::atomic::Ordering::Relaxed);
    for (iface, fd) in &bound {
        (log)(format!("[*] tapmirror: tap {iface} bound (fd {fd})"));
    }
    if bound.is_empty() {
        (log)(format!(
            "[!] tapmirror: AF_PACKET bind failed on all of {ifaces:?}; tee-plane disabled"
        ));
    }
    bound
}

/// Spawn the per-tap recv loops over the PRE-BOUND taps.
pub fn run_tapmirror(
    shared: Arc<Shared>,
    stop: StopFlag,
    bound: Vec<(String, i32)>,
    allow_fn: Arc<dyn Fn() -> AllowState + Send + Sync>,
) {
    if bound.is_empty() {
        return;
    }
    (shared.log)(format!(
        "[*] tapmirror: sniffing {:?} for tee-mirrored blocked flows",
        bound.iter().map(|(i, _)| i.clone()).collect::<Vec<_>>()
    ));

    // one dedup per interface thread (per-(src,dst) 60s windows are
    // per-tap; the app dedups by pair anyway)
    let mut threads = Vec::new();
    for (iface, fd) in bound {
        let shared = shared.clone();
        let stop = stop.clone();
        let allow_fn = allow_fn.clone();
        threads.push(std::thread::spawn(move || {
            tap_loop(shared, stop, iface, fd, allow_fn);
        }));
    }
    for t in threads {
        let _ = t.join();
    }
}

/// The tap-death response, extracted pure for tests.
#[derive(Debug, PartialEq, Eq)]
pub enum TapAction {
    /// transient (EAGAIN/EINTR): keep polling
    Retry,
    /// rebind the socket on the same iface (attempt counter carried)
    Rebind { attempt: u32 },
    /// give up: escalate to the daemon self-exit (supervisor respawns)
    Escalate,
}

/// Decide the response to a recv error. `attempts_used` = rebinds tried
/// so far (0 on the first fatal error).
pub fn tap_death_action(err: i32, attempts_used: u32) -> TapAction {
    // transient poll interruptions: not deaths
    if err == 11 || err == 4 {
        return TapAction::Retry;
    }
    // a vanished iface (ENODEV=19): the iface is gone — rebinds can't
    // succeed until it returns; still retry (bounded) in case it's a
    // vpnhotspot renumber blip, then escalate
    if attempts_used < 3 {
        return TapAction::Rebind { attempt: attempts_used + 1 };
    }
    TapAction::Escalate
}

/// One interface's recv loop (per-tap dedup cache). LIFECYCLE LOGGING:
/// every transition (bind, rebind attempts, give-up) is logged — the
/// daemon's Logs page is the operator's window into the tee plane.
fn tap_loop(
    shared: Arc<Shared>,
    stop: StopFlag,
    iface: String,
    mut fd: i32,
    allow_fn: Arc<dyn Fn() -> AllowState + Send + Sync>,
) {
    let mut dedup: HashMap<(String, String), Instant> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    let mut srclen: u32 = 0;
    let mut rebind_attempts: u32 = 0;
    // the wire-capture mode: ALWAYS ON, bounded — every parsed frame's
    // identity logged up to CAPTURE_CAP per tap, then silent (the
    // stats-heartbeat continues). The window covers the walk's opening
    // minutes: the client's queries AND the resolver's replies, seen
    // from the wire, both directions.
    let mut captured: usize = 0;
    // stage counters: the 30s heartbeat reveals WHERE frames die
    // (recv / parse / predicate / dedup) — the 2026-12-10 session's
    // silent-consumer debug instrument, kept as a permanent heartbeat
    let (mut seen, mut parsed, mut pass, mut dup, mut logged) = (0u64, 0u64, 0u64, 0u64, 0u64);
    let mut last_heartbeat = Instant::now();

    loop {
        if stop.is_set() {
            (shared.log)(format!(
                "[*] tapmirror[{iface}]: stop flag — tap closing (clean) [seen={seen} parsed={parsed} pass={pass} dup={dup} logged={logged}]"
            ));
            // SAFETY: fd is this thread's live AF_PACKET tap; close
            // (a valid fd) is unconditionally sound.
            unsafe { close(fd) };
            return;
        }
        // SAFETY: recvfrom per POSIX — buf is a live `len`-sized
        // local; src_addr is NULL (Linux ignores addrlen then; the
        // mirror frame's identity comes from the packet payload, not
        // the peer — srclen stays 0). The kernel writes at most
        // buf.len() bytes; `n ≤ buf.len()` bounds every later slice.
        let n = unsafe {
            recvfrom(
                fd,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len(),
                0,
                std::ptr::null_mut(),
                &mut srclen,
            )
        };
        if n <= 0 {
            let err = if n < 0 {
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            } else {
                // recv returned 0 on a raw socket: treat as transient
                continue;
            };
            match tap_death_action(err, rebind_attempts) {
                TapAction::Retry => continue,
                TapAction::Rebind { attempt } => {
                    (shared.log)(format!(
                        "[!] tapmirror[{iface}]: recv error {err} — rebind attempt {attempt}/3"
                    ));
                    // SAFETY: closing the tap fd this loop owns (see
                    // the recvfrom note — valid-fd close is sound).
                    unsafe { close(fd) };
                    std::thread::sleep(Duration::from_secs(5));
                    match open_tap(&iface) {
                        Some(new_fd) => {
                            (shared.log)(format!(
                                "[+] tapmirror[{iface}]: rebind OK (attempt {attempt}) — mirror resumed"
                            ));
                            fd = new_fd;
                            rebind_attempts = 0;
                        }
                        None => {
                            rebind_attempts = attempt;
                            (shared.log)(format!(
                                "[!] tapmirror[{iface}]: rebind {attempt}/3 failed (iface down?)"
                            ));
                        }
                    }
                    continue;
                }
                TapAction::Escalate => {
                    (shared.log)(format!(
                        "[!] tapmirror[{iface}]: rebind failed 3x — FAIL-CLOSED RESTART: tearing down and exiting for supervisor respawn"
                    ));
                    // SAFETY: closing the tap fd this loop owns (see
                    // the recvfrom note — valid-fd close is sound).
                    unsafe { close(fd) };
                    // the daemon's clean-stop path: stop flag → the main
                    // loop exits → teardown_firewall → process exit →
                    // the supervisor's pid-watch respawns fresh (re-binds,
                    // re-arms, re-inits)
                    shared.stop.set();
                    return;
                }
            }
        }
        rebind_attempts = 0; // healthy recv: the rebind counter resets
        seen += 1;
        let Some(frame) = parse_frame(&buf[..n as usize]) else {
            continue;
        };
        parsed += 1;
        // the wire-capture: every parsed frame's identity, bounded —
        // the walk-level instrument that answers "did the reply frames
        // exist on the wire at all" (the tap sees BOTH directions of
        // eth0 traffic; the tee clones are only the doomed FORWARD
        // subset).
        if captured < CAPTURE_CAP {
            captured += 1;
            (shared.log)(format!(
                "tap: {}:{} -> {}:{} {}",
                frame.src,
                frame.sport,
                frame.dst,
                frame.dport,
                proto_name(frame.proto),
            ));
            if captured == CAPTURE_CAP {
                (shared.log)("[*] tap capture window closed (400 frames)".to_string());
            }
        }
        // predicate + dedup: log one line per (src,dst) per 60s
        let allow = allow_fn();
        // mirrored flows: the mark check doesn't apply (no connmark in
        // a packet) — candidates are judged by the pair/ipset/subnet
        // checks only
        let is_candidate = allow.in_tether(&frame.src)
            && !allow.ipset_granted(proto_name(frame.proto), &frame.dst)
            && !allow.dns_pairs.contains(&(frame.src.clone(), frame.dst.clone()));
        let key = (frame.src.clone(), frame.dst.clone());
        let now = Instant::now();
        let fresh = dedup
            .get(&key)
            .map(|t| now.duration_since(*t) > Duration::from_secs(60))
            .unwrap_or(true);
        if !is_candidate {
            continue;
        }
        pass += 1;
        if !fresh {
            dup += 1;
            continue;
        }
        dedup.insert(key, now);
        (shared.log)(format_tee_line(&frame));
        logged += 1;
        // 30s heartbeat: the stage counters make the funnel visible
        if now.duration_since(last_heartbeat) > Duration::from_secs(30) {
            (shared.log)(format!(
                "[*] tapmirror[{iface}]: stats seen={seen} parsed={parsed} pass={pass} dup={dup} logged={logged}"
            ));
            last_heartbeat = now;
        }
    }
}

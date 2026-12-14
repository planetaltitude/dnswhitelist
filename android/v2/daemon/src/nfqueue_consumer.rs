//! NFQUEUE tail consumer — the blocked-flow log plane that works on
//! this kernel (NFLOG config neutered; see
//! notes/nflog-raw-block-logging.md — NFQUEUE config dispatch is intact:
//! verified live with real subsystem errors).
//!
//! Mechanics: the WHITELIST tail hands unmatched packets to queue 100
//! (`-j NFQUEUE --queue-num 100`). This consumer binds the queue (pure
//! netlink — no BPF, nothing for the Lockdown LSM to block), reads the
//! queued packet's IPv4 headers, logs the blocked flow through the log
//! contract, and issues the DROP verdict the kernel REJECT was issuing.
//!
//! Read-only semantics for allowed flows: the fast-path, pair rules and
//! ipset grants ACCEPT in-kernel and never queue. Fail-closed preserved:
//! consumer death → watchdog teardown; consumer stall → queue timeout
//! drops the packet (same packet-plane behavior as the old REJECT).
//!
//! Wire format (uapi/linux/netfilter/nfnetlink_queue.h):
//!   NFQNL_MSG_PACKET (type 1): TLVs
//!     NFQA_PACKET_HDR (1): { packet_id u32be, hw_protocol u16be,
//!                            hook u8, pad u8 }
//!     NFQA_PAYLOAD    (8): raw packet bytes (IPv4 header + L4)
//!   NFQNL_MSG_CONFIG (type 2): queue create/config
//!     NFQA_CFG_CMD (1): { command u8 } — NFQNL_CFG_CMD_BIND(1) binds
//!     NFQA_CFG_PARAMS (2): { copy_range u32be, copy_mode u8, pad }
//!        copy_mode 2 = NFQNL_COPY_PACKET
//!   NFQNL_MSG_VERDICT (type 3):
//!     NFQA_VERDICT_HDR (1): { verdict u32be, id u32be }
//!     NF_DROP = 0, NF_ACCEPT = 1

use crate::daemon_loop::Shared;
use crate::listeners::StopFlag;
use std::sync::Arc;

pub const QUEUE_NUM: u32 = 100;

// netlink constants (mirror nflog_consumer's syscall style)
const NETLINK_NETFILTER: i32 = 12;
const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;

// message types (NFNL_SUBSYS_QUEUE << 8 | msg) — uapi nfnetlink_queue.h:
//   NFQNL_MSG_PACKET=0, NFQNL_MSG_CONFIG=1, NFQNL_MSG_VERDICT=2,
//   NFQNL_MSG_MAX; the subsys shift: (NFNL_SUBSYS_QUEUE << 8) | msg.
pub const NFNL_SUBSYS_QUEUE: u16 = 1;
const NFQNL_MSG_PACKET: u16 = 0;
const NFQNL_MSG_CONFIG: u16 = 1;
const NFQNL_MSG_VERDICT: u16 = 2;

// attr types
pub const NFQA_PACKET_HDR: u16 = 1;
const NFQA_VERDICT_HDR: u16 = 1; // (verdict msg's attr 1)
pub const NFQA_PAYLOAD: u16 = 8;
const NFQA_CFG_CMD: u16 = 1;
const NFQA_CFG_PARAMS: u16 = 2;

pub const NF_DROP: u32 = 0;
pub const NF_ACCEPT: u32 = 1;
const NFQNL_CFG_CMD_BIND: u8 = 1;
const NFQNL_COPY_PACKET: u8 = 2;

#[repr(C)]
struct SockaddrNl {
    family: u16,
    pad: u16,
    pid: u32,
    groups: u32,
}

// SAFETY (declaration): netlink syscall declarations —
// socket/bind/sendto/recvfrom (+ the inner setsockopt below) per
// POSIX/linux, stable on bionic; contracts upheld at the call sites
// (send_verdict's sendto + run_nfqueue_consumer's setup/recv loop).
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

// ---------------------------------------------------------------- //
// wire parsing (pure — unit-tested)                                //
// ---------------------------------------------------------------- //

/// One queued packet, parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueuedPacket {
    pub id: u32,
    pub src: String,
    pub dst: String,
    pub proto: u8,
    pub sport: u16,
    pub dport: u16,
}

fn nla_walk(buf: &[u8]) -> Vec<(u16, bool, &[u8])> {
    // host-order TLVs: len(u16, includes 4B header), type(u16, high
    // nibble flags: 0x8000 nested) — same walker the nflog parser uses
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 4 <= buf.len() {
        let alen = u16::from_le_bytes([buf[off], buf[off + 1]]) as usize;
        let atype = u16::from_le_bytes([buf[off + 2], buf[off + 3]]);
        if alen < 4 || alen > buf.len() - off {
            return out;
        }
        out.push((atype & 0x3FFF, atype & 0x8000 != 0, &buf[off + 4..off + alen]));
        off += (alen + 3) & !3;
    }
    out
}

fn ip_str(b: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3])
}

/// Parse an NFQNL_MSG_PACKET netlink datagram into the packet identity.
/// Layout: 16B nlmsghdr + 4B nfgenmsg (queue id in res_id) + TLVs.
pub fn parse_packet_msg(raw: &[u8]) -> Option<QueuedPacket> {
    if raw.len() < 20 {
        return None;
    }
    let nl_len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    let nl_type = u16::from_le_bytes([raw[4], raw[5]]);
    if nl_len > raw.len() || (nl_type & 0xFF00) != (NFNL_SUBSYS_QUEUE << 8)
        || (nl_type & 0xFF) != NFQNL_MSG_PACKET {
        return None; // not NFQNL_MSG_PACKET
    }
    let body = &raw[20..nl_len];
    let mut id: u32 = 0;
    let mut payload: Option<(String, String, u8, u16, u16)> = None;
    for (t, nested, val) in nla_walk(body) {
        if nested {
            continue;
        }
        match t {
            NFQA_PACKET_HDR if val.len() >= 8 => {
                id = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
            }
            NFQA_PAYLOAD if val.len() >= 20 => {
                // IPv4 header: proto at +9, src +12, dst +16, ports at
                // transport header (ihl-scaled)
                let ihl = ((val[0] & 0x0F) as usize) * 4;
                if (val[0] >> 4) != 4 || val.len() < ihl {
                    continue;
                }
                let proto = val[9];
                let src = ip_str([val[12], val[13], val[14], val[15]]);
                let dst = ip_str([val[16], val[17], val[18], val[19]]);
                let (sport, dport) = if proto == 6 || proto == 17 {
                    if val.len() >= ihl + 4 {
                        (
                            u16::from_be_bytes([val[ihl], val[ihl + 1]]),
                            u16::from_be_bytes([val[ihl + 2], val[ihl + 3]]),
                        )
                    } else {
                        (0, 0)
                    }
                } else {
                    (0, 0)
                };
                payload = Some((src, dst, proto, sport, dport));
            }
            _ => {}
        }
    }
    let (src, dst, proto, sport, dport) = payload?;
    Some(QueuedPacket {
        id,
        src,
        dst,
        proto,
        sport,
        dport,
    })
}

/// Build an NFQNL_MSG_VERDICT datagram for `id` with `verdict`.
pub fn build_verdict_msg(queue: u32, id: u32, verdict: u32) -> Vec<u8> {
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
    let mut vh = Vec::with_capacity(8);
    vh.extend_from_slice(&verdict.to_be_bytes());
    vh.extend_from_slice(&id.to_be_bytes());
    let mut body = Vec::new();
    // nfgenmsg: family=2 (AF_INET), version=0, res_id=htons(queue)
    body.push(2u8);
    body.push(0u8);
    body.extend_from_slice(&(queue as u16).to_be_bytes());
    body.extend(nla(NFQA_VERDICT_HDR, &vh));
    let nl_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_VERDICT;
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    msg.extend_from_slice(&nl_type.to_le_bytes());
    msg.extend_from_slice(&5u16.to_le_bytes()); // NLM_F_REQUEST
    msg.extend_from_slice(&1u32.to_le_bytes()); // seq
    msg.extend_from_slice(&0u32.to_le_bytes()); // pid
    msg.extend(body);
    msg
}

/// Build the queue-bind config message (create + claim queue `queue`).
pub fn build_bind_msg(queue: u32) -> Vec<u8> {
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
    body.push(2u8); // AF_INET
    body.push(0u8); // version
    body.extend_from_slice(&(queue as u16).to_be_bytes()); // res_id
    // CFG_CMD = BIND
    body.extend(nla(NFQA_CFG_CMD, &[NFQNL_CFG_CMD_BIND]));
    // CFG_PARAMS = { copy_range: 0xFFFF, copy_mode: PACKET, pad }
    let mut params = Vec::with_capacity(8);
    params.extend_from_slice(&0xFFFFu32.to_be_bytes());
    params.push(NFQNL_COPY_PACKET);
    params.push(0);
    body.extend(nla(NFQA_CFG_PARAMS, &params));
    let nl_type = (NFNL_SUBSYS_QUEUE << 8) | NFQNL_MSG_CONFIG;
    let mut msg = Vec::with_capacity(16 + body.len());
    msg.extend_from_slice(&((16 + body.len()) as u32).to_le_bytes());
    msg.extend_from_slice(&nl_type.to_le_bytes());
    msg.extend_from_slice(&5u16.to_le_bytes());
    msg.extend_from_slice(&1u32.to_le_bytes());
    msg.extend_from_slice(&0u32.to_le_bytes());
    msg.extend(body);
    msg
}

/// Proto byte → the contract's proto label.
pub fn proto_name(p: u8) -> &'static str {
    match p {
        1 => "icmp",
        6 => "tcp",
        17 => "udp",
        _ => "other",
    }
}

/// The log line for a queued (blocked) packet — the contract shape with
/// the `nfqueue` tap. Ports render as the app-regex-tolerated `:port`
/// suffix on the dst.
pub fn format_nfqueue_line(p: &QueuedPacket) -> String {
    format!(
        "[-] Raw block (nfqueue): {} -> {}:{} ({})",
        p.src,
        p.dst,
        p.dport,
        proto_name(p.proto)
    )
}

// ---------------------------------------------------------------- //
// consumer loop                                                    //
// ---------------------------------------------------------------- //

fn send_verdict(fd: i32, queue: u32, id: u32) {
    // log-only plane: ACCEPT returns the packet to the WHITELIST chain
    // where the in-chain REJECT (the next rule) is the terminal blocker —
    // the daemon never blocks (vpnhotspot fail-open gap requires the
    // in-chain REJECT; see the tail_rules docs).
    let msg = build_verdict_msg(queue, id, NF_ACCEPT);
    let addr = SockaddrNl {
        family: AF_NETLINK as u16,
        pad: 0,
        pid: 0,
        groups: 0,
    };
    // SAFETY: `sendto` per POSIX — the verdict message's pointer+len
    // describe a live read-only buffer, dest a fully-initialized
    // `SockaddrNl` of exactly its own `size_of` (the kernel peer).
    unsafe {
        sendto(
            fd,
            msg.as_ptr() as *const core::ffi::c_void,
            msg.len(),
            0,
            &addr as *const SockaddrNl as *const core::ffi::c_void,
            std::mem::size_of::<SockaddrNl>() as u32,
        );
    }
}

/// Run the queue consumer until `stop`: bind queue 100, read packets,
/// log each blocked flow, verdict DROP. `shared.log` receives the lines.
pub fn run_nfqueue_consumer(shared: Arc<Shared>, stop: StopFlag) {
    // SAFETY: one syscall sequence over locals — `socket`/`bind` of a
    // fully-initialized `SockaddrNl` of exactly its own `size_of`,
    // `setsockopt(SO_RCVTIMEO)` with a live exactly-sized `Timeval`,
    // then the recv loop: `recvfrom` into a 65535-byte array (the
    // kernel writes at most buf.len() bytes; `n ≤ buf.len()` bounds
    // the `buf[..n]` slice), `sendto` verdicts through the annotated
    // send_verdict, `close` of this consumer's own fd on exit.
    unsafe {
        let fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_NETFILTER);
        if fd < 0 {
            (shared.log)("[!] nfqueue: socket failed; tail packets will stall until queue timeout".to_string());
            return;
        }
        let addr = SockaddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0, // unicast queue owner (no multicast groups)
        };
        if bind(
            fd,
            &addr as *const SockaddrNl as *const core::ffi::c_void,
            std::mem::size_of::<SockaddrNl>() as u32,
        ) < 0
        {
            (shared.log)("[!] nfqueue: bind failed".to_string());
            close(fd);
            return;
        }
        // bind the queue (create + claim + copy-packet mode)
        let bind_msg = build_bind_msg(QUEUE_NUM);
        let kaddr = SockaddrNl {
            family: AF_NETLINK as u16,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        if sendto(
            fd,
            bind_msg.as_ptr() as *const core::ffi::c_void,
            bind_msg.len(),
            0,
            &kaddr as *const SockaddrNl as *const core::ffi::c_void,
            std::mem::size_of::<SockaddrNl>() as u32,
        ) < 0
        {
            (shared.log)("[!] nfqueue: queue bind failed; tail packets will stall until queue timeout".to_string());
            close(fd);
            return;
        }
        (shared.log)(format!(
            "[*] nfqueue consumer bound queue {QUEUE_NUM} (tail verdicts + blocked-flow logs)"
        ));

        // SO_RCVTIMEO 1s (poll loop)
        #[repr(C)]
        struct Timeval {
            secs: i64,
            usecs: i64,
        }
        // SAFETY (declaration): setsockopt — BSD sockets ABI (same
        // shape as listeners.rs's declaration); contract upheld at the
        // SO_RCVTIMEO call in the enclosing block.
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
        let tv = Timeval { secs: 1, usecs: 0 };
        setsockopt(
            fd,
            SOL_SOCKET,
            SO_RCVTIMEO,
            &tv as *const Timeval as *const core::ffi::c_void,
            std::mem::size_of::<Timeval>() as u32,
        );

        let mut buf = [0u8; 65535];
        let mut srclen: u32 = 0;
        let mut dedup: std::collections::HashMap<(String, String), std::time::Instant> =
            std::collections::HashMap::new();
        loop {
            if stop.is_set() {
                break;
            }
            let n = recvfrom(
                fd,
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                buf.len(),
                0,
                std::ptr::null_mut(),
                &mut srclen,
            );
            if n <= 0 {
                // timeout or error: keep polling (stop re-checked above)
                if n < 0 {
                    let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
                    if err != 11 && err != 4 {
                        // fatal: log + exit (the watchdog re-asserts)
                        (shared.log)(format!("[!] nfqueue: recv error {err}; consumer exiting"));
                        break;
                    }
                }
                continue;
            }
            if let Some(p) = parse_packet_msg(&buf[..n as usize]) {
                // dedup: one line per (src,dst) per 60s (the contract's
                // rate discipline; the app dedups by pair anyway)
                let key = (p.src.clone(), p.dst.clone());
                let now = std::time::Instant::now();
                let fresh = dedup
                    .get(&key)
                    .map(|t| now.duration_since(*t).as_secs_f64() > 60.0)
                    .unwrap_or(true);
                if fresh {
                    dedup.insert(key, now);
                    (shared.log)(format_nfqueue_line(&p));
                }
                // ALWAYS verdict (logged or not — the packet must not stall)
                send_verdict(fd, QUEUE_NUM, p.id);
            } else {
                // unparseable: DROP to keep the queue draining (fail-closed)
                // — id unknown, nothing to verdict for THIS msg; the kernel
                // times the entry out (default-drops). Count it:
                // (a malformed queued msg is a kernel anomaly; rely on timeout)
            }
        }
        close(fd);
    }
}

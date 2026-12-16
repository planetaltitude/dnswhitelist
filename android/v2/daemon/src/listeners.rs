//! UDP/TCP listeners — Rust port of serve_udp/serve_tcp/_make_udp_listener/
//! _serve_tcp_client. The UDP listener learns each packet's ORIGINAL
//! destination (IP_RECVORIGDSTADDR) so replies can be sourced correctly
//! under REDIRECT, and replies FROM the listener (never a rebound socket —
//! the wedging behavior is documented in the python source). The listener
//! socket carries NO fwmark (no SO_MARK anywhere in the reply path —
//! a socket-wide mark would misroute every reply across tether
//! networks); the per-reply ROUTING
//! anchor is the SO_BINDTODEVICE on the reply clone (the client's tether
//! interface), and the per-network fwmark discovered at bring-up is log
//! visibility only (netId in the log line, tied to logcat's network{N}).

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const IP_RECVORIGDSTADDR: i32 = 20; // linux/in.h IP_ORIGDSTADDR
pub const IP_PKTINFO: i32 = 8; // linux/in.h
pub const IP_TRANSPARENT: i32 = 19; // linux/in.h
pub const SOL_IP: i32 = 0;
pub const SOL_SOCKET: i32 = 1;
const RECV_BUF: usize = 4096;
const CMSG_BUF: usize = 512;

/// Extract the original destination from recvmsg ancillary data
/// (IP_RECVORIGDSTADDR cmsg: sockaddr_in). Parity: _orig_dst_from_msg.
/// Returns None on any malformed cmsg (never panics).
pub fn orig_dst_from_msg(ancdata: &[u8]) -> Option<(Ipv4Addr, u16)> {
    // walk cmsghdrs: size_t len, int level, int type, then data (aligned 4)
    let mut off = 0usize;
    while off + 12 <= ancdata.len() {
        let cmsg_len = usize::try_from(i64::from_le_bytes(
            ancdata[off..off + 8].try_into().ok()?,
        ))
        .ok()?;
        let level = i32::from_le_bytes(ancdata[off + 8..off + 12].try_into().ok()?);
        if cmsg_len < 12 || off + cmsg_len > ancdata.len() {
            return None;
        }
        let cmsg_type = i32::from_le_bytes(ancdata[off + 12..off + 16].try_into().ok()?);
        if level == SOL_IP && cmsg_type == IP_RECVORIGDSTADDR {
            // cmsg_data at off+16: sockaddr_in { family: u16 (host), port: u16 BE, addr: 4B }
            if off + 16 + 8 > ancdata.len() {
                return None;
            }
            let family = u16::from_le_bytes([ancdata[off + 16], ancdata[off + 17]]);
            if family != 2 {
                return None; // AF_INET only
            }
            let port = u16::from_be_bytes([ancdata[off + 18], ancdata[off + 19]]);
            let ip = Ipv4Addr::new(
                ancdata[off + 20],
                ancdata[off + 21],
                ancdata[off + 22],
                ancdata[off + 23],
            );
            return Some((ip, port));
        }
        off += (cmsg_len + 3) & !3;
    }
    None
}

/// Listener statistics shared with the run loop / status reporting.
#[derive(Default)]
pub struct ListenerStats {
    pub udp_queries: std::sync::atomic::AtomicU64,
    pub tcp_queries: std::sync::atomic::AtomicU64,
    pub reply_errors: std::sync::atomic::AtomicU64,
}

pub struct UdpServer {
    pub sock: UdpSocket,
    pub stats: Arc<ListenerStats>,
}

impl UdpServer {
    /// Create+bind the UDP listener with IP_RECVORIGDSTADDR (best-effort)
    /// and NO socket mark (the reply anchor is the per-clone
    /// SO_BINDTODEVICE — a socket-wide mark would policy-route every
    /// reply through one network's table). Parity: _make_udp_listener.
    ///
    /// NO SO_REUSEADDR (Stage 5 thrash incident): with it, a second
    /// daemon silently CO-binds the same UDP port (both "listen", clients
    /// get split answers) instead of failing loudly. The supervisor's
    /// port-clear guard + this bind failure are the correct pairing.
    pub fn bind(port: u16) -> std::io::Result<UdpServer> {
        let sock = UdpSocket::bind(("0.0.0.0", port))?;
        sock.set_nonblocking(false)?;
        let _ = sock.set_broadcast(false);
        // IP_RECVORIGDSTADDR best-effort (failure => recvfrom fallback)
        set_ip_recvorigdstaddr(&sock);
        Ok(UdpServer {
            sock,
            stats: Arc::new(ListenerStats::default()),
        })
    }

    /// One receive: returns (data, client_addr, orig_dst). Uses recvmsg
    /// with ancillary buffer when the sockopt took, else recvfrom.
    pub fn recv(&self) -> std::io::Result<(Vec<u8>, SocketAddr, Option<(Ipv4Addr, u16)>)> {
        recvmsg_udp(&self.sock)
    }
}

// set_reuseaddr removed (Stage 5): see UdpServer::bind — a second
// daemon must FAIL to bind, not silently co-own the port.

// ── the per-network iface map (the reply anchor's lookup key) ──
//
// The tether network's routes live ONLY in its own netd policy table
// (`ip rule`: fwmark <netId><<16>/<mask> lookup <table>) — the main
// table's default is the VPN tunnel. The resolver's replies to tether
// clients must therefore be ROUTED out the client's tether interface,
// or they die in the tunnel (client-visible: a DNS retry storm, `name
// not resolved`, no data flows). The mark was previously the routing
// anchor — a fixed netId-2 guess (REPLY_FWMARK 0x20000), correct only
// when the tether's network happened to be netId 2, which is exactly
// why tethering worked "sometimes" (the rc4 walk's eth-vs-usb split:
// eth was netId 2 that boot, the USB tether was netId 106).
//
// The CURRENT anchor is per-reply SO_BINDTODEVICE: the worker's reply
// socket is a per-query clone (no shared state, no race) bound to the
// client's tether interface — the route follows that iface's own
// routes regardless of which netId the tether drew this boot. The
// discovered per-network fwmark is kept in the iface map for LOG
// visibility only (netId = mark >> 16 ties our line to logcat's
// network{N}); no socket in the reply path carries a mark.

/// The reply-mark map's hard cap. The map's natural size = the
/// configured tether iface count (≤ the five candidates); the cap
/// exists so a pathological config can never grow it unbounded.
pub const REPLY_MARK_MAP_CAP: usize = 8;

/// The routing-table names carrying a route for `iface`, from
/// `ip route show table all` output. Pure.
pub fn tables_for_iface(routes_output: &str, iface: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in routes_output.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if let Some(di) = f.iter().position(|w| *w == "dev") {
            if f.get(di + 1).copied() == Some(iface) {
                if let Some(ti) = f.iter().position(|w| *w == "table") {
                    if let Some(t) = f.get(ti + 1) {
                        out.push(t.to_string());
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// The first fwmark policy rule (from `ip rule show` output) whose
/// lookup table is one of `tables` → (the rule's mark VALUE with the
/// mask stripped, the matched table, the full rule line). No socket
/// carries the mark any more (the reply anchor is SO_BINDTODEVICE) —
/// the value feeds the iface map's LOG line only (netId = mark >> 16);
/// the table + the rule line are the log's provenance (a wrong mark
/// traces to its rule at a glance). Pure.
pub fn fwmark_for_tables(rules_output: &str, tables: &[String]) -> Option<(u32, String, String)> {
    for line in rules_output.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        let lookup = f
            .iter()
            .position(|w| *w == "lookup")
            .and_then(|i| f.get(i + 1))
            .map(|s| s.to_string());
        let mark = f
            .iter()
            .position(|w| *w == "fwmark")
            .and_then(|i| f.get(i + 1))
            .map(|s| s.to_string());
        if let (Some(l), Some(m)) = (lookup, mark) {
            if tables.iter().any(|t| *t == l) {
                let value = m.split('/').next()?.trim_start_matches("0x");
                let mark = u32::from_str_radix(value, 16).ok()?;
                return Some((mark, l, line.trim().to_string()));
            }
        }
    }
    None
}

/// Best-effort live discovery for one interface: runs `ip route show
/// table all` + `ip rule show` (root; the daemon already shells out to
/// ip/date) and maps iface → tables → (fwmark, matched table, matched
/// rule line — the log's provenance). None = the caller records an
/// UNMARKED entry (the reply then follows the main table) and logs
/// loudly.
pub fn discover_iface_fwmark(iface: &str) -> Option<(u32, String, String)> {
    use std::process::Command;
    let routes = Command::new("ip")
        .args(["route", "show", "table", "all"])
        .output()
        .ok()?;
    let rules = Command::new("ip").args(["rule", "show"]).output().ok()?;
    let tables = tables_for_iface(&String::from_utf8_lossy(&routes.stdout), iface);
    if tables.is_empty() {
        return None;
    }
    fwmark_for_tables(&String::from_utf8_lossy(&rules.stdout), &tables)
}

/// The reply interface for one client address: the match over the
/// discovered (subnet, prefix-len, fwmark, iface) map. The map is kept
/// DISJOINT by [insert_iface_map], so at most one entry can match;
/// None = the client is outside every tracked tether subnet. Pure.
pub fn iface_for_client(
    marks: &[(std::net::Ipv4Addr, u8, u32, String)],
    client: std::net::Ipv4Addr,
) -> Option<String> {
    let c = u32::from(client);
    for (net, len, _mark, iface) in marks {
        let n = u32::from(*net);
        let l = (*len).min(32);
        let mask = if l == 0 { 0 } else { u32::MAX << (32 - l) };
        if (n & mask) == (c & mask) {
            return Some(iface.clone());
        }
    }
    None
}

/// SO_BINDTODEVICE (SOL_SOCKET, 25): pins the socket's egress to one
/// interface — the reply's route then follows THAT interface's own
/// routes (its connected route reaches the client), bypassing netd's
/// fwmark policy tables entirely. This replaces marking the replies
/// with the network's dispatch key: that key is netd's own dispatch
/// value, and sending it from a non-netd process fails with EPERM
/// (the rc5 field finding). Root-only option — the daemon is root.
pub const SO_BINDTODEVICE: i32 = 25;

pub fn set_so_bindtodevice<S: std::os::fd::AsRawFd>(sock: &S, iface: &str) -> bool {
    let c_name = match std::ffi::CString::new(iface) {
        Ok(c) => c,
        Err(_) => return false,
    };
    // SAFETY: `libc_setsockopt` pass-through (see its note) — fd is a
    // live socket, optval points at the NUL-terminated interface name
    // (SO_BINDTODEVICE's contract: the kernel copies up to IFNAMSIZ),
    // optlen = name length + the NUL.
    let rc = unsafe {
        libc_setsockopt(
            sock.as_raw_fd(),
            SOL_SOCKET,
            SO_BINDTODEVICE,
            c_name.as_ptr() as *const core::ffi::c_void,
            (iface.len() + 1) as u32,
        )
    };
    rc == 0
}

/// True when `ip` falls inside any tracked tether subnet. The
/// REDIRECTed DNS queries' pre-NAT destination must be one of OUR
/// tether addresses — anything else reaching the resolver is a
/// mislabeled/foreign packet (a raw-socket attacker, a policy-table
/// escape) and gets dropped at the application layer with a warning.
/// Pure.
pub fn addr_in_tracked_subnets(
    marks: &[(std::net::Ipv4Addr, u8, u32, String)],
    ip: std::net::Ipv4Addr,
) -> bool {
    let c = u32::from(ip);
    marks.iter().any(|(net, len, _, _)| {
        let n = u32::from(*net);
        let l = (*len).min(32);
        let mask = if l == 0 { 0 } else { u32::MAX << (32 - l) };
        (n & mask) == (c & mask)
    })
}

/// Insert into the iface map under the tracking policy: BOUNDED
/// (`cap`) and DISJOINT (two tracked subnets may never overlap — an
/// overlapping pair would make the client's network ambiguous). On an
/// overlap the entry is dropped (the already-tracked, earlier-configured
/// subnet wins; the routing was ambiguous anyway); on the cap the entry
/// is dropped. Returns false when dropped. Pure.
pub fn insert_iface_map(
    map: &mut Vec<(std::net::Ipv4Addr, u8, u32, String)>,
    entry: (std::net::Ipv4Addr, u8, u32, String),
    cap: usize,
) -> bool {
    let (net, len, fwmark, iface) = entry;
    let l = len.min(32);
    let overlaps = map.iter().any(|(e_net, e_len, _, _)| {
        let el = (*e_len).min(32);
        // the overlap test: the two prefixes share any bits — compare
        // both addresses under the SMALLER prefix's mask (a /16 and a
        // /24 of the same /16 overlap even though neither contains the
        // other's masked form)
        let min = l.min(el);
        let m2 = if min == 0 { 0 } else { u32::MAX << (32 - min) };
        (u32::from(*e_net) & m2) == (u32::from(net) & m2)
    });
    if overlaps || map.len() >= cap {
        return false;
    }
    map.push((net, l, fwmark, iface));
    true
}

fn set_ip_recvorigdstaddr(sock: &UdpSocket) {
    use std::os::fd::AsRawFd;
    let one: i32 = 1;
    // SAFETY: `libc_setsockopt` pass-through (see its note) — fd is a
    // live UDP socket, optval points at a live `i32` and optlen is
    // exactly its size; the IP_RECVORIGDSTADDR option is a plain int
    // on bionic/glibc. The call touches no Rust memory beyond the
    // referenced local.
    unsafe {
        libc_setsockopt(
            sock.as_raw_fd(),
            SOL_IP,
            IP_RECVORIGDSTADDR,
            &one as *const i32 as *const core::ffi::c_void,
            4,
        );
    }
}

// SAFETY (declaration): the extern declaration itself is unchecked —
// the ABI contract (BSD sockets setsockopt: int fd, int level, int
// optname, const void* optval, socklen_t optlen) is stable across
// bionic/linux, and the call sites keep every pointer live + sized.
unsafe extern "C" {
    fn setsockopt(
        fd: i32,
        level: i32,
        optname: i32,
        optval: *const core::ffi::c_void,
        optlen: u32,
    ) -> i32;
}

// Thin pass-through shim (keeps the call sites' unsafe blocks the only
// unsafe in this file's logic path).
//
// SAFETY: pure pass-through to the `setsockopt` declaration above —
// the callers' contracts (live fd, live + exactly-sized optval)
// apply unchanged.
unsafe fn libc_setsockopt(
    fd: i32,
    level: i32,
    optname: i32,
    optval: *const core::ffi::c_void,
    optlen: u32,
) -> i32 {
    // SAFETY: pass-through — the callers' contracts (live fd, live +
    // exactly-sized optval) apply unchanged.
    unsafe { setsockopt(fd, level, optname, optval, optlen) }
}

// SAFETY (declaration): recvmsg — ssize_t recvmsg(int, struct msghdr*,
// int). The kernel ABI is stable on bionic/linux; the struct layout
// contract is upheld at the single call site below.
unsafe extern "C" {
    fn recvmsg(fd: i32, msg: *mut Msghdr, flags: i32) -> isize;
    fn sendmsg(fd: i32, msg: *const Msghdr, flags: i32) -> isize;
    fn if_nametoindex(name: *const i8) -> u32;
    fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
    fn bind(fd: i32, addr: *const core::ffi::c_void, len: u32) -> i32;
    fn close(fd: i32) -> i32;
}

#[repr(C)]
struct IoVec {
    iov_base: *mut core::ffi::c_void,
    iov_len: usize,
}

#[repr(C)]
struct Msghdr {
    msg_name: *mut core::ffi::c_void,
    msg_namelen: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut core::ffi::c_void,
    msg_controllen: usize,
    msg_flags: i32,
}

#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16, // big endian on the wire
    addr: [u8; 4],
    zero: [u8; 8],
}

pub fn recvmsg_udp(sock: &UdpSocket) -> std::io::Result<(Vec<u8>, SocketAddr, Option<(Ipv4Addr, u16)>)> {
    use std::os::fd::AsRawFd;
    let mut buf = vec![0u8; RECV_BUF];
    let mut addr = SockaddrIn {
        family: 0,
        port: 0,
        addr: [0; 4],
        zero: [0; 8],
    };
    let mut control = vec![0u8; CMSG_BUF];
    let mut iov = IoVec {
        iov_base: buf.as_mut_ptr() as *mut _,
        iov_len: buf.len(),
    };
    let mut msg = Msghdr {
        msg_name: &mut addr as *mut SockaddrIn as *mut _,
        msg_namelen: std::mem::size_of::<SockaddrIn>() as u32,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut _,
        msg_controllen: control.len(),
        msg_flags: 0,
    };
    // SAFETY: `recvmsg` per POSIX with one initialized iovec — the
    // kernel writes AT MOST `iov_len` bytes into `buf` and AT MOST
    // `msg_namelen` bytes into `addr`, so on return `n ≤ buf.len()`
    // and the `truncate` below is in-bounds. The `#[repr(C)]` layouts
    // match the aarch64-linux ABI (msghdr's msg_iovlen/msg_controllen
    // are size_t; SockaddrIn mirrors sockaddr_in incl. the 8-byte
    // zero pad). `control` is 1-aligned and stays so: the kernel
    // memcpy's cmsgs in and we byte-parse them afterwards
    // (`orig_dst_from_msg` takes a plain slice — no cmsghdr
    // reinterpret), so no alignment requirement is violated.
    let n = unsafe { recvmsg(sock.as_raw_fd(), &mut msg, 0) };
    if n < 0 {
        return Err(std::io::Error::last_os_error());
    }
    buf.truncate(n as usize);
    let src = SocketAddr::from((std::net::Ipv4Addr::from(addr.addr), u16::from_be(addr.port)));
    let used = control.len().min(msg.msg_controllen);
    let orig_dst = orig_dst_from_msg(&control[..used]);
    Ok((buf, src, orig_dst))
}

// ── the :53-sourced reply socket ──
//
// The resolver's replies must egress with src = (the client's intended
// server-addr, port 53) — the tuple the client's DNS stack validates.
// The listener replies sport :5353, and the project's field observation
// (the python daemon's docstring, carried from 1.2.8) says the kernel
// does NOT reverse-NAT listener-sourced replies for REDIRECT'd queries:
// the clients drop them as martians ("DNS answered, page dead" — the
// rc8 walk's exact symptom).
//
// The fix without the python's wedging rebound-socket: ONE persistent
// socket bound to port 53 (IP_TRANSPARENT when something else holds the
// port — netd's proxy — since we are root), IP_PKTINFO-enabled, and
// SEND-ONLY (never read). Per reply: ONE sendmsg whose pktinfo cmsg
// carries ipi_spec_dst (the source address = the client's intended
// server-addr, i.e. the REDIRECT's target addr = the tether iface's
// address) and ipi_ifindex (the client's tether interface — the
// per-datagram equivalent of SO_BINDTODEVICE, with no per-reply
// setsockopt and no shared-socket race). One syscall per reply, zero
// per-query socket allocation.

/// Create the :53-sourced reply socket. Send-only; never read.
///
/// The transparent path needs IP_TRANSPARENT set BEFORE the bind, and
/// std's `UdpSocket::bind` is atomic (socket+bind in one) — so when
/// port 53 is taken (netd's proxy / dnsmasq), the fallback uses the
/// raw syscall path: socket() → setsockopt(IP_TRANSPARENT) → bind() →
/// UdpSocket::from_raw_fd. Root daemon; the sockopt is denied to
/// non-root, which surfaces as the bind error the caller logs.
pub fn reply_socket() -> std::io::Result<UdpSocket> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let bind53 = || {
        UdpSocket::bind(std::net::SocketAddr::from((Ipv4Addr::UNSPECIFIED, 53)))
    };
    let sock = match bind53() {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
            // SAFETY: the raw UDPv4 socket lifecycle — socket() with the
            // AF_INET/DGRAM args, setsockopt(IP_TRANSPARENT) with a live
            // i32 optval (the same shim contract as the recv-side
            // shims), bind() with one fully-initialized SockaddrIn of
            // exactly its size, then from_raw_fd TAKES OWNERSHIP of the
            // succeeded fd (the error paths close it explicitly below).
            let fd = unsafe { socket(2 /* AF_INET */, 2 /* SOCK_DGRAM */, 0) };
            if fd < 0 {
                return Err(std::io::Error::last_os_error());
            }
            let one: i32 = 1;
            let rc = unsafe {
                libc_setsockopt(
                    fd,
                    SOL_IP,
                    IP_TRANSPARENT,
                    &one as *const i32 as *const core::ffi::c_void,
                    4,
                )
            };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { close(fd) };
                return Err(err);
            }
            let sa = SockaddrIn {
                family: 2, // AF_INET
                port: 53u16.to_be(),
                addr: [0, 0, 0, 0],
                zero: [0; 8],
            };
            let rc = unsafe { bind(fd, &sa as *const SockaddrIn as *const core::ffi::c_void, std::mem::size_of::<SockaddrIn>() as u32) };
            if rc != 0 {
                let err = std::io::Error::last_os_error();
                unsafe { close(fd) };
                return Err(err);
            }
            unsafe { UdpSocket::from_raw_fd(fd) }
        }
        Err(e) => return Err(e),
    };
    // IP_PKTINFO on the socket: the send-path pktinfo cmsg is honored
    // per-datagram; enabling the option keeps the socket's ancillary
    // behavior uniform (and this socket's recv side is never used).
    {
        let one: i32 = 1;
        // SAFETY: as above — live fd, live i32 optval, optlen 4.
        unsafe {
            libc_setsockopt(
                sock.as_raw_fd(),
                SOL_IP,
                IP_PKTINFO,
                &one as *const i32 as *const core::ffi::c_void,
                4,
            );
        }
    }
    Ok(sock)
}

/// The interface index of `name` (IFNAMSIZ-bounded; None when the name
/// is too long or the interface does not exist).
pub fn ifindex_of(name: &str) -> Option<u32> {
    let mut buf = [0u8; 16]; // IFNAMSIZ incl. NUL
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() >= 16 {
        return None;
    }
    buf[..bytes.len()].copy_from_slice(bytes); // the zeroed tail = NUL
    let idx = unsafe { if_nametoindex(buf.as_ptr() as *const i8) };
    if idx == 0 {
        None
    } else {
        Some(idx)
    }
}

/// Send one reply with its source pinned per-datagram:
/// src = (`src_ip`, port 53), out the interface `ifindex`.
/// SAFETY: `sendmsg` per POSIX with one initialized iovec and one
/// fully-initialized 28-byte control buffer (cmsghdr{28, SOL_IP,
/// IP_PKTINFO} + in_pktinfo{ifindex, spec_dst, addr}); `msg_name`
/// points at a live SockaddrIn and `msg_namelen` its size. sendmsg
/// reads (never writes) the msghdr/iov/control, so the *const pointers
/// are sound; the Msghdr/IoVec repr(C) layouts match the aarch64 ABI.
pub fn send_reply_pktinfo(
    sock: &UdpSocket,
    buf: &[u8],
    dst: SocketAddr,
    ifindex: u32,
    src_ip: Ipv4Addr,
) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    if buf.len() > u16::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "reply too long",
        ));
    }
    // control: cmsghdr (len=28, level=SOL_IP, type=IP_PKTINFO)
    //          + in_pktinfo { ifindex, spec_dst=src_ip, addr=src_ip }
    let mut control = [0u8; 32];
    control[0..8].copy_from_slice(&28u64.to_le_bytes());
    control[8..12].copy_from_slice(&SOL_IP.to_ne_bytes());
    control[12..16].copy_from_slice(&IP_PKTINFO.to_ne_bytes());
    control[16..20].copy_from_slice(&ifindex.to_ne_bytes());
    control[20..24].copy_from_slice(&src_ip.octets());
    control[24..28].copy_from_slice(&src_ip.octets());

    let mut sa = SockaddrIn {
        family: 2, // AF_INET
        port: dst.port().to_be(),
        addr: match dst.ip() {
            std::net::IpAddr::V4(a) => a.octets(),
            std::net::IpAddr::V6(_) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "v6 reply to the pktinfo path",
                ))
            }
        },
        zero: [0; 8],
    };
    let mut iov = IoVec {
        iov_base: buf.as_ptr() as *mut core::ffi::c_void,
        iov_len: buf.len(),
    };
    let msg = Msghdr {
        msg_name: &mut sa as *mut SockaddrIn as *mut core::ffi::c_void,
        msg_namelen: std::mem::size_of::<SockaddrIn>() as u32,
        msg_iov: &mut iov,
        msg_iovlen: 1,
        msg_control: control.as_mut_ptr() as *mut core::ffi::c_void,
        msg_controllen: 28,
        msg_flags: 0,
    };
    let n = unsafe { sendmsg(sock.as_raw_fd(), &msg, 0) };
    if n < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// TCP accept loop state. Thread-per-connection; the CONCURRENCY cap is
/// the accept loop's CAS counter (shared.tcp_clients, wired from the
/// config's MAX_TCP_CLIENTS — the same pattern as the UDP workers), NOT
/// a semaphore here: an earlier doc claimed a bounded semaphore that
/// never existed. The rate limiter lives in Shared (config-wired) —
/// these fields never carried one that was read.
pub struct TcpServer {
    pub listener: TcpListener,
    pub stats: Arc<ListenerStats>,
}

impl TcpServer {
    pub fn bind(port: u16) -> std::io::Result<TcpServer> {
        let listener = TcpListener::bind(("0.0.0.0", port))?;
        Ok(TcpServer {
            listener,
            stats: Arc::new(ListenerStats::default()),
        })
    }

    /// Read one length-prefixed query, run the handler, write the reply.
    /// Parity: _serve_tcp_client (2-byte BE length prefix, chunked reads).
    pub fn serve_client(
        stream: &mut TcpStream,
        handler: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>,
    ) {
        let _ = stream.set_read_timeout(Some(crate::upstream::UPSTREAM_TIMEOUT));
        let mut len_buf = [0u8; 2];
        if read_exact_or_drop(stream, &mut len_buf) {
            return;
        }
        let length = u16::from_be_bytes(len_buf) as usize;
        let mut query = vec![0u8; length];
        if read_exact_or_drop(stream, &mut query) {
            return;
        }
        if let Some(response) = handler(&query) {
            let mut out = Vec::with_capacity(2 + response.len());
            out.extend_from_slice(&(response.len() as u16).to_be_bytes());
            out.extend_from_slice(&response);
            let _ = stream.write_all(&out);
        }
    }
}

fn read_exact_or_drop(stream: &mut TcpStream, buf: &mut [u8]) -> bool {
    use std::io::Read;
    let mut got = 0usize;
    while got < buf.len() {
        match stream.read(&mut buf[got..]) {
            Ok(0) => return true, // disconnected
            Ok(n) => got += n,
            Err(_) => return true,
        }
    }
    false
}

/// Stop flag shared across listener threads (parity: Daemon._stop).
#[derive(Clone)]
pub struct StopFlag(pub Arc<AtomicBool>);
impl StopFlag {
    pub fn new() -> Self {
        StopFlag(Arc::new(AtomicBool::new(false)))
    }
    pub fn is_set(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
    pub fn set(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod reply_mark_tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn tables_for_iface_extracts_only_that_iface() {
        let routes = "\
10.198.228.0/24 dev eth0 proto kernel scope link table 1106 \
10.75.139.0/24 dev ncm0 proto kernel scope link table 1107 \
default dev tun0 table 1051";
        let t = tables_for_iface(routes, "eth0");
        assert_eq!(t, vec!["1106"]);
        assert!(tables_for_iface(routes, "wlan1").is_empty());
    }

    #[test]
    fn fwmark_for_tables_maps_table_to_mark_value() {
        let rules = "\
0:	from all lookup local
10100:	from all fwmark 0x6a0000/0xffff0000 lookup 1106
10500:	from all fwmark 0x20000/0xffff0000 lookup 1021
13000:	from all lookup main";
        let tables = vec!["1106".to_string()];
        let (mark, table, rule) = fwmark_for_tables(rules, &tables).expect("the matched rule");
        assert_eq!(mark, 0x6a0000);
        assert_eq!(table, "1106");
        assert!(rule.contains("fwmark 0x6a0000/0xffff0000") && rule.contains("lookup 1106"), "{rule}");
        // a table with no fwmark rule → None
        assert_eq!(fwmark_for_tables(rules, &["9999".to_string()]), None);
    }

    #[test]
    fn iface_for_client_matches_disjoint_subnets() {
        let marks = vec![
            (Ipv4Addr::new(10, 198, 228, 89), 24, 0x6a0000, "eth0".to_string()),
            (Ipv4Addr::new(10, 75, 139, 8), 24, 0x7b0000, "ncm0".to_string()),
        ];
        assert_eq!(iface_for_client(&marks, Ipv4Addr::new(10, 198, 228, 186)), Some("eth0".to_string()));
        assert_eq!(iface_for_client(&marks, Ipv4Addr::new(10, 75, 139, 4)), Some("ncm0".to_string()));
        assert_eq!(iface_for_client(&marks, Ipv4Addr::new(192, 168, 1, 1)), None);
    }

    #[test]
    fn addr_in_tracked_subnets_membership() {
        let m = vec![
            (Ipv4Addr::new(10, 198, 228, 89), 24, 0x6a0000, "eth0".to_string()),
            (Ipv4Addr::new(10, 75, 139, 8), 24, 0x7b0000, "ncm0".to_string()),
        ];
        assert!(addr_in_tracked_subnets(&m, Ipv4Addr::new(10, 198, 228, 186)));
        assert!(addr_in_tracked_subnets(&m, Ipv4Addr::new(10, 75, 139, 4)));
        // the outside: foreign, mislabeled
        assert!(!addr_in_tracked_subnets(&m, Ipv4Addr::new(192, 168, 1, 1)));
        assert!(!addr_in_tracked_subnets(&m, Ipv4Addr::new(10, 198, 229, 1)));
        // the /0 edge: everything is inside
        let z = vec![(Ipv4Addr::new(0, 0, 0, 0), 0, 0, "any".to_string())];
        assert!(addr_in_tracked_subnets(&z, Ipv4Addr::new(1, 2, 3, 4)));
        // the /32 edge: only the exact address
        let h = vec![(Ipv4Addr::new(10, 0, 0, 1), 32, 0, "host".to_string())];
        assert!(addr_in_tracked_subnets(&h, Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!addr_in_tracked_subnets(&h, Ipv4Addr::new(10, 0, 0, 2)));
    }

    #[test]
    fn insert_iface_map_rejects_overlaps_and_caps() {
        let mut m: Vec<(Ipv4Addr, u8, u32, String)> = Vec::new();
        assert!(insert_iface_map(&mut m, (Ipv4Addr::new(10, 198, 228, 89), 24, 0x6a0000, "eth0".into()), 8));
        // an overlapping subnet (contains or contained) is rejected
        assert!(!insert_iface_map(&mut m, (Ipv4Addr::new(10, 198, 228, 0), 16, 0x1, "x".into()), 8));
        assert!(!insert_iface_map(&mut m, (Ipv4Addr::new(10, 198, 228, 186), 32, 0x2, "y".into()), 8));
        // a disjoint subnet is accepted
        assert!(insert_iface_map(&mut m, (Ipv4Addr::new(10, 75, 139, 8), 24, 0x7b0000, "ncm0".into()), 8));
        assert_eq!(m.len(), 2);
        // the cap bounds the map
        for i in 0..16u32 {
            if !insert_iface_map(&mut m, (Ipv4Addr::new(192, 168, i as u8, 1), 24, i, "z".into()), 8) {
                break;
            }
        }
        assert!(m.len() <= REPLY_MARK_MAP_CAP);
    }
}

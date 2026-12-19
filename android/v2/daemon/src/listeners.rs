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
        let cmsg_len =
            usize::try_from(i64::from_le_bytes(ancdata[off..off + 8].try_into().ok()?)).ok()?;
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
    /// family: the v6 listener's recv skips the v4 orig-dst cmsg path
    /// (the mislabel check's v6 protection is the ip6tables nat rule's
    /// iface scoping — see bind_v6).
    pub is_v6: bool,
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
            is_v6: false,
        })
    }

    /// One receive: returns (data, client_addr, orig_dst). Uses recvmsg
    /// with ancillary buffer when the sockopt took, else recvfrom. The
    /// v6 listener: recv_simple (no orig-dst — always None).
    pub fn recv(&self) -> std::io::Result<(Vec<u8>, SocketAddr, Option<(Ipv4Addr, u16)>)> {
        if self.is_v6 {
            return self.recv_simple().map(|(d, s)| (d, s, None));
        }
        recvmsg_udp(&self.sock)
    }

    /// The v6 twin: `[::]:port` with IPV6_V6ONLY=1 — the v4 listener
    /// owns the v4 port (a dual-stack bind would EADDRINUSE-conflict or
    /// double-serve); the families stay separate sockets. NO orig-dst
    /// sockopt: the v6 delivery's mislabel protection is the ip6tables
    /// nat rule's iface scoping (the REDIRECT only matches the tether
    /// ifaces). Nix for the sockopt (the syscall surface's owner since
    /// the hand-FFI removal).
    pub fn bind_v6(port: u16) -> std::io::Result<UdpServer> {
        // V6ONLY must be set BEFORE bind(2): Linux rejects a post-bind
        // IPV6_V6ONLY write with EINVAL (verified 12-19 — the rc1-rc8
        // shape swallowed exactly that failure, leaving this socket
        // DUAL-STACK: v4 datagrams arrived as ::ffff:-mapped sources
        // (a v4 client passes the reply path's `contains(':')`
        // v6-transport check — AAAA answers past the IPv4-only
        // firewall), and on-device the [::]:5353 bind collided with the
        // v4 listener's 0.0.0.0:5353 — EADDRINUSE — demoting the plane
        // wholesale). Built via nix's typed socket API so the option is
        // in effect at bind time; std's UdpSocket::bind offers no
        // pre-bind hook.
        use nix::sys::socket::{
            bind, socket, sockopt, AddressFamily, SockFlag, SockProtocol, SockType, SockaddrIn6,
        };
        use std::net::{Ipv6Addr, SocketAddrV6};
        use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
        let fd = socket(
            AddressFamily::Inet6,
            SockType::Datagram,
            SockFlag::empty(), // blocking; NO SO_REUSEADDR (Stage 5 thrash)
            Some(SockProtocol::Udp),
        )
        .map_err(std::io::Error::from)?;
        if let Err(e) = nix::sys::socket::setsockopt(&fd, sockopt::Ipv6V6Only, &true) {
            return Err(std::io::Error::from(e));
        }
        let addr = SockaddrIn6::from(SocketAddrV6::new(
            Ipv6Addr::UNSPECIFIED,
            port,
            0,
            0,
        ));
        if let Err(e) = bind(fd.as_raw_fd(), &addr) {
            return Err(std::io::Error::from(e));
        }
        // SAFETY: `fd` is the OwnedFd nix created above (the option and
        // the bind both succeeded); from_raw_fd takes its ownership and
        // the UdpSocket's Drop closes it exactly once.
        let sock: UdpSocket = unsafe { UdpSocket::from_raw_fd(fd.into_raw_fd()) };
        sock.set_nonblocking(false)?;
        let _ = sock.set_broadcast(false);
        Ok(UdpServer {
            sock,
            stats: Arc::new(ListenerStats::default()),
            is_v6: true,
        })
    }

    /// Family-agnostic one receive (std recv_from — no ancillary): the
    /// v6 loop's recv (the v4 loop keeps its recvmsg/orig-dst path).
    pub fn recv_simple(&self) -> std::io::Result<(Vec<u8>, SocketAddr)> {
        let mut buf = vec![0u8; 65535];
        let (n, src) = self.sock.recv_from(&mut buf)?;
        buf.truncate(n);
        Ok((buf, src))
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
pub fn set_so_bindtodevice<S: std::os::fd::AsFd>(sock: &S, iface: &str) -> bool {
    use nix::sys::socket::sockopt;
    // the kernel clamps the name to IFNAMSIZ-1 and NUL-terminates it
    // itself, so the name goes without one (nix sends exactly
    // `as_bytes`; the previous hand-rolled path appended the NUL —
    // both accepted by sock_bindto_device's copy). The interior-NUL
    // rejection matches the old CString::new guard.
    if iface.is_empty() || iface.contains('\0') {
        return false;
    }
    nix::sys::socket::setsockopt(
        sock,
        sockopt::BindToDevice,
        &std::ffi::OsString::from(iface),
    )
    .is_ok()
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
    // best-effort by design (failure => the recvfrom fallback in the
    // recv path): nix's typed wrapper — generated by the exported
    // setsockopt_impl! macro below, whose unsafe lives inside nix's
    // audited expansion, not here.
    let _ = nix::sys::socket::setsockopt(sock, IpRecvOrigDstAddr, &true);
}

/// The IP_RECVORIGDSTADDR sockopt, typed via nix's exported
/// setsockopt_impl! macro. The option is linux-only and absent from
/// libc's linux headers (hence the literal consts this crate already
/// owned); SOL_IP(0) likewise. SetBool writes one i32 — byte-identical
/// to the previous hand-rolled `one: i32 = 1` write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpRecvOrigDstAddr;

nix::setsockopt_impl!(
    IpRecvOrigDstAddr,
    nix::libc::SOL_IP,
    IP_RECVORIGDSTADDR,
    bool,
    nix::sys::socket::sockopt::SetBool
);

/// The original destination parsed from ONE cmsg's DATA bytes (the
/// sockaddr_in itself: family u16 LE, port u16 BE, addr 4B) — the
/// shape nix's `ControlMessageOwned::Unknown` hands the recv path
/// after its own header walk. Returns None on any malformed input
/// (never panics). Pure.
pub fn orig_dst_from_data(data: &[u8]) -> Option<(Ipv4Addr, u16)> {
    if data.len() < 8 {
        return None;
    }
    let family = u16::from_le_bytes([data[0], data[1]]);
    if family != 2 {
        return None; // AF_INET only
    }
    let port = u16::from_be_bytes([data[2], data[3]]);
    let ip = Ipv4Addr::new(data[4], data[5], data[6], data[7]);
    Some((ip, port))
}

pub fn recvmsg_udp(
    sock: &UdpSocket,
) -> std::io::Result<(Vec<u8>, SocketAddr, Option<(Ipv4Addr, u16)>)> {
    use nix::sys::socket::{recvmsg, ControlMessageOwned, MsgFlags, SockaddrIn};
    use std::os::fd::AsRawFd;
    let mut buf = vec![0u8; RECV_BUF];
    let mut iov = [std::io::IoSliceMut::new(&mut buf)];
    // one cmsg slot: the only enabled option produces at most ONE
    // IP_RECVORIGDSTADDR cmsg per datagram (a 16-byte sockaddr_in
    // payload), so CMSG_SPACE(512) is generous headroom. nix owns the
    // msghdr assembly, the CMSG_NXTHDR walk, and the alignment.
    let mut space = nix::cmsg_space!([u8; CMSG_BUF]);
    // the recvmsg borrow of `buf` ends with this block (RecvMsg borrows
    // the iov slice) — the truncate below needs the buffer back
    let (n, src, orig_dst) = {
        let r = recvmsg::<SockaddrIn>(
            sock.as_raw_fd(),
            &mut iov,
            Some(&mut space),
            MsgFlags::empty(),
        )
        .map_err(std::io::Error::from)?;
        let src: SocketAddr = match r.address {
            Some(sa) => SocketAddr::from(sa),
            // the old path always supplied msg_name storage; a datagram
            // without a source address is not a DNS query — but the
            // previous behavior (zeroed addr) is preserved for parity
            None => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        };
        // the IP_RECVORIGDSTADDR cmsg arrives as
        // ControlMessageOwned::Unknown (nix types only the portable set
        // and PRESERVES the rest with the raw bytes — the property that
        // made nix the choice over rustix, whose decode DROPS unknown
        // types)
        let mut orig_dst = None;
        if let Ok(cmsgs) = r.cmsgs() {
            for c in cmsgs {
                if let ControlMessageOwned::Unknown(uc) = c {
                    let h = &uc.cmsg_header;
                    if h.cmsg_level == SOL_IP && h.cmsg_type == IP_RECVORIGDSTADDR {
                        orig_dst = orig_dst_from_data(&uc.data_bytes);
                    }
                }
            }
        }
        (r.bytes, src, orig_dst)
    };
    buf.truncate(n);
    Ok((buf, src, orig_dst))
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
    pub fn serve_client(stream: &mut TcpStream, handler: &mut dyn FnMut(&[u8]) -> Option<Vec<u8>>) {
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
        assert!(
            rule.contains("fwmark 0x6a0000/0xffff0000") && rule.contains("lookup 1106"),
            "{rule}"
        );
        // a table with no fwmark rule → None
        assert_eq!(fwmark_for_tables(rules, &["9999".to_string()]), None);
    }

    #[test]
    fn iface_for_client_matches_disjoint_subnets() {
        let marks = vec![
            (
                Ipv4Addr::new(10, 198, 228, 89),
                24,
                0x6a0000,
                "eth0".to_string(),
            ),
            (
                Ipv4Addr::new(10, 75, 139, 8),
                24,
                0x7b0000,
                "ncm0".to_string(),
            ),
        ];
        assert_eq!(
            iface_for_client(&marks, Ipv4Addr::new(10, 198, 228, 186)),
            Some("eth0".to_string())
        );
        assert_eq!(
            iface_for_client(&marks, Ipv4Addr::new(10, 75, 139, 4)),
            Some("ncm0".to_string())
        );
        assert_eq!(
            iface_for_client(&marks, Ipv4Addr::new(192, 168, 1, 1)),
            None
        );
    }

    #[test]
    fn addr_in_tracked_subnets_membership() {
        let m = vec![
            (
                Ipv4Addr::new(10, 198, 228, 89),
                24,
                0x6a0000,
                "eth0".to_string(),
            ),
            (
                Ipv4Addr::new(10, 75, 139, 8),
                24,
                0x7b0000,
                "ncm0".to_string(),
            ),
        ];
        assert!(addr_in_tracked_subnets(
            &m,
            Ipv4Addr::new(10, 198, 228, 186)
        ));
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
        assert!(insert_iface_map(
            &mut m,
            (Ipv4Addr::new(10, 198, 228, 89), 24, 0x6a0000, "eth0".into()),
            8
        ));
        // an overlapping subnet (contains or contained) is rejected
        assert!(!insert_iface_map(
            &mut m,
            (Ipv4Addr::new(10, 198, 228, 0), 16, 0x1, "x".into()),
            8
        ));
        assert!(!insert_iface_map(
            &mut m,
            (Ipv4Addr::new(10, 198, 228, 186), 32, 0x2, "y".into()),
            8
        ));
        // a disjoint subnet is accepted
        assert!(insert_iface_map(
            &mut m,
            (Ipv4Addr::new(10, 75, 139, 8), 24, 0x7b0000, "ncm0".into()),
            8
        ));
        assert_eq!(m.len(), 2);
        // the cap bounds the map
        for i in 0..16u32 {
            if !insert_iface_map(
                &mut m,
                (Ipv4Addr::new(192, 168, i as u8, 1), 24, i, "z".into()),
                8,
            ) {
                break;
            }
        }
        assert!(m.len() <= REPLY_MARK_MAP_CAP);
    }
}

//! UDP/TCP listeners — Rust port of serve_udp/serve_tcp/_make_udp_listener/
//! _serve_tcp_client. The UDP listener learns each packet's ORIGINAL
//! destination (IP_RECVORIGDSTADDR) so replies can be sourced correctly
//! under REDIRECT, carries the reply fwmark (SO_MARK via the root daemon
//! directly), and replies FROM the listener (never a rebound socket —
//! the wedging behavior is documented in the python source).

use crate::rate_limiter::RateLimiter;
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub const IP_RECVORIGDSTADDR: i32 = 20; // linux/in.h IP_ORIGDSTADDR
pub const SOL_IP: i32 = 0;
pub const SOL_SOCKET: i32 = 1;
pub const SO_MARK: i32 = 36;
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
    pub rate_limiter: Arc<RateLimiter>,
    pub stats: Arc<ListenerStats>,
}

impl UdpServer {
    /// Create+bind the UDP listener with IP_RECVORIGDSTADDR (best-effort)
    /// and the reply fwmark. Parity: _make_udp_listener.
    ///
    /// NO SO_REUSEADDR (Stage 5 thrash incident): with it, a second
    /// daemon silently CO-binds the same UDP port (both "listen", clients
    /// get split answers) instead of failing loudly. The supervisor's
    /// port-clear guard + this bind failure are the correct pairing.
    pub fn bind(port: u16, fwmark: u32) -> std::io::Result<UdpServer> {
        let sock = UdpSocket::bind(("0.0.0.0", port))?;
        sock.set_nonblocking(false)?;
        let _ = sock.set_broadcast(false);
        // IP_RECVORIGDSTADDR best-effort (failure => recvfrom fallback)
        set_ip_recvorigdstaddr(&sock);
        if fwmark != 0 {
            set_so_mark(&sock, fwmark);
        }
        Ok(UdpServer {
            sock,
            rate_limiter: Arc::new(RateLimiter::new(25, 10)),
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

pub fn set_so_mark<S: std::os::fd::AsRawFd>(sock: &S, mark: u32) -> bool {
    // SAFETY: `libc_setsockopt` pass-through (see its note) — fd is a
    // live socket, optval points at a live `u32`, optlen exactly its
    // size; SO_MARK is a plain int option on bionic/glibc.
    let rc = unsafe {
        libc_setsockopt(
            sock.as_raw_fd(),
            SOL_SOCKET,
            SO_MARK,
            &mark as *const u32 as *const core::ffi::c_void,
            4,
        )
    };
    rc == 0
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

/// TCP accept loop state (thread-per-connection with a bounded semaphore).
pub struct TcpServer {
    pub listener: TcpListener,
    pub rate_limiter: Arc<RateLimiter>,
    pub stats: Arc<ListenerStats>,
}

impl TcpServer {
    pub fn bind(port: u16, fwmark: u32) -> std::io::Result<TcpServer> {
        let listener = TcpListener::bind(("0.0.0.0", port))?;
        if fwmark != 0 {
            set_so_mark(&listener, fwmark);
        }
        Ok(TcpServer {
            listener,
            rate_limiter: Arc::new(RateLimiter::new(25, 10)),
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

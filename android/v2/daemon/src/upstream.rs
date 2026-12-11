//! Upstream DNS query — Rust port of the python `query_upstream`: a
//! CONNECTED UDP socket (kernel drops packets from any other source),
//! bounded retries, and every response verified to echo the query ID and
//! question before it is trusted (spoofed/mismatched replies are ignored,
//! the retry loop keeps waiting).

use crate::dns_wire::response_matches_query;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

pub const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(5);
pub const UPSTREAM_RETRIES: u32 = 2;
pub const RECV_BUF: usize = 4096;

/// Send `query` to `upstream:53` and return the first verified response,
/// or None after retries are exhausted. Timeout/retry semantics match the
/// python implementation (each send+recv attempt gets the full timeout).
pub fn query_upstream(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let query_id = u16::from_be_bytes([query[0], query[1]]);
    let sock = UdpSocket::bind("0.0.0.0:0").ok()?;
    sock.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok()?;
    sock.connect(upstream).ok()?;
    // SO_NO_CHECK (checksumless UDP — legal IPv4): the reply path's NAT
    // rewrite + the r8152's missing ip-generic offload corrupt checksums
    // on the tether side; the upstream side (tun0 + masquerade) has the
    // same latent hazard. Integrity is the DNS layer's job anyway
    // (response_matches_query).
    crate::listeners::set_so_no_check(&sock);
    for _ in 0..UPSTREAM_RETRIES {
        if sock.send(query).is_err() {
            continue;
        }
        let mut buf = vec![0u8; RECV_BUF];
        match sock.recv(&mut buf) {
            Ok(n) => {
                let data = &buf[..n];
                if response_matches_query(data, query_id, query) {
                    return Some(data.to_vec());
                }
                // spoofed or mismatched reply; keep waiting
            }
            Err(_) => continue, // timeout: retry
        }
    }
    None
}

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
pub const TCP_TIMEOUT: Duration = Duration::from_secs(5);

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

/// One DNS-over-TCP exchange (RFC 7766): 2-byte length-prefixed frame
/// out, one length-prefixed response back, same ID+question echo
/// verification as the UDP path (a spoofed TCP reply is not possible
/// in practice — the stream is established — but the echo check is
/// cheap and keeps one discipline everywhere).
pub fn query_upstream_tcp(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    use std::io::{Read, Write};
    if query.len() < 12 || query.len() > u16::MAX as usize {
        return None;
    }
    let mut stream = std::net::TcpStream::connect_timeout(&upstream, TCP_TIMEOUT).ok()?;
    stream.set_read_timeout(Some(TCP_TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(TCP_TIMEOUT)).ok()?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    stream.write_all(&framed).ok()?;
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).ok()?;
    let len = u16::from_be_bytes(len_buf) as usize;
    if len == 0 {
        return None;
    }
    let mut resp = vec![0u8; len];
    stream.read_exact(&mut resp).ok()?;
    let query_id = u16::from_be_bytes([query[0], query[1]]);
    if response_matches_query(&resp, query_id, query) {
        Some(resp)
    } else {
        None
    }
}

/// THE CHAIN-FETCH TRANSPORT: UDP first; a TC-truncated reply is
/// retried over TCP (RFC 7766 — a DNSSEC validator MUST handle TC).
/// This is what makes the root walk work: the root DNSKEY RRset
/// (KSK-2017 + KSK-2024 + the ZSK + the DNSKEY RRSIG) exceeds the
/// 1232-byte EDNS payload the chain queries declare — without the TCP
/// fallback every root walk received a truncated key list and the
/// anchor check failed ("root anchor mismatch" against a set that was
/// simply incomplete).
pub fn query_chain(upstream: SocketAddr, query: &[u8]) -> Option<Vec<u8>> {
    let resp = query_upstream(upstream, query)?;
    if resp.len() >= 2 && resp[2] & 0x02 != 0 {
        // TC: the UDP path cannot serve this RRset — take TCP
        return query_upstream_tcp(upstream, query);
    }
    Some(resp)
}

/// THE DNSSEC DO-BIT RELAY — request, never require. When the CLIENT's
/// query already carries an EDNS0 OPT RR, its DO flag is set before the
/// query is forwarded, so a DNSSEC-signing upstream returns the
/// signature material alongside the answers. The daemon never VALIDATES
/// here (the pair-path validator is dnssec.rs): DNSSEC here is advisory
/// hardening groundwork — the whitelist gate remains the IP-plane, and
/// a response without DNSSEC data is served exactly as before (no
/// requirement, no behavioral change on the answer path; RRSIG/OPT
/// records are skipped by the A/AAAA extractors).
///
/// `force_opt` (the dnssec_validation posture): queries WITHOUT an OPT
/// get a minimal EDNS0 OPT appended (payload 1232, DO set) — the
/// validator needs the signature material on EVERY answer, not just
/// EDNS-aware clients'. Upstream replies may then exceed the classic
/// 512-byte ceiling: the TC-bit path (client retries over TCP, which
/// the REDIRECT covers) is the designed handling. Malformed input is
/// returned unchanged — never panics, never blocks the resolve path.
pub fn ensure_edns_do(query: &[u8], force_opt: bool) -> std::borrow::Cow<'_, [u8]> {
    if query.len() < 12 {
        return std::borrow::Cow::Borrowed(query);
    }
    let qdcount = u16::from_be_bytes([query[4], query[5]]) as usize;
    let rr_total = u16::from_be_bytes([query[6], query[7]]) as usize
        + u16::from_be_bytes([query[8], query[9]]) as usize
        + u16::from_be_bytes([query[10], query[11]]) as usize;
    // walk the question section
    let mut offset = 12usize;
    for _ in 0..qdcount {
        match skip_name(query, offset) {
            Some(next) => offset = next,
            None => return std::borrow::Cow::Borrowed(query),
        }
        offset += 4; // qtype + qclass
        if offset > query.len() {
            return std::borrow::Cow::Borrowed(query);
        }
    }
    // walk answer/authority/additional, find the FIRST OPT RR (EDNS0:
    // at most one OPT per message; first-match is sufficient)
    let mut opt_flags_byte: Option<usize> = None;
    for _ in 0..rr_total {
        let after_name = match skip_name(query, offset) {
            Some(next) => next,
            None => return std::borrow::Cow::Borrowed(query),
        };
        if after_name + 10 > query.len() {
            return std::borrow::Cow::Borrowed(query);
        }
        let rr_type = u16::from_be_bytes([query[after_name], query[after_name + 1]]);
        let rdlength = u16::from_be_bytes([query[after_name + 8], query[after_name + 9]]) as usize;
        if rr_type == 41 && opt_flags_byte.is_none() {
            // RR wire: NAME TYPE CLASS TTL RDLEN — the TTL's flags half
            // spans after_name+6..+8; DO is the high bit of byte +6.
            opt_flags_byte = Some(after_name + 6);
        }
        offset = after_name + 10 + rdlength;
        if offset > query.len() {
            return std::borrow::Cow::Borrowed(query);
        }
    }
    match opt_flags_byte {
        Some(at) if query[at] & 0x80 == 0 => {
            let mut patched = query.to_vec();
            patched[at] |= 0x80; // DO (DNSSEC OK) flag
            std::borrow::Cow::Owned(patched)
        }
        Some(_) => std::borrow::Cow::Borrowed(query), // DO already set
        // No OPT: appending one raises the response ceiling past the
        // classic 512-byte limit for a client that never declared a
        // larger buffer — done ONLY under the dnssec_validation
        // posture (force_opt), where the validator needs signatures
        // on every answer and the TC→TCP retry is the designed path.
        None if force_opt && offset == query.len() => {
            let mut patched = query.to_vec();
            patched[11] = patched[11].wrapping_add(1); // ARCOUNT += 1
            patched.extend_from_slice(&[0x00]); // root owner
            patched.extend_from_slice(&41u16.to_be_bytes()); // OPT
            patched.extend_from_slice(&1232u16.to_be_bytes()); // payload
            patched.extend_from_slice(&0x0000_8000u32.to_be_bytes()); // DO
            patched.extend_from_slice(&0u16.to_be_bytes()); // rdlen
            std::borrow::Cow::Owned(patched)
        }
        _ => std::borrow::Cow::Borrowed(query),
    }
}

/// Skip a wire-format name (labels or compression pointers) with the
/// standard jump guard; returns the offset PAST the name. Local to this
/// module — dns_wire's walkers are private and return parsed names we
/// don't need here.
fn skip_name(data: &[u8], start: usize) -> Option<usize> {
    let mut offset = start;
    let mut jumps = 0usize;
    loop {
        if offset >= data.len() {
            return None;
        }
        let len = data[offset] as usize;
        if len & 0xC0 == 0xC0 {
            if offset + 2 > data.len() {
                return None;
            }
            let ptr = ((len & 0x3F) << 8) | data[offset + 1] as usize;
            if ptr >= offset || jumps > 32 {
                return None; // forward/self pointer or loop
            }
            offset = ptr;
            jumps += 1;
        } else if len == 0 {
            return Some(offset + 1);
        } else {
            offset += 1 + len;
        }
    }
}

/// ONE upstream exchange for MULTIPLE chain queries: all are sent
/// back-to-back on ONE socket (the replies all arrive there), each
/// re-ID'd — build_query's fixed id would make the replies
/// indistinguishable — and matched by ID with query_upstream's echo
/// verification. TC responses fall back to the per-query TCP path.
/// The unanswered (timeout) stay None: the walk degrades to the soft
/// leg, never stalls.
pub fn query_chain_batch(upstream: SocketAddr, queries: &[&[u8]]) -> Vec<Option<Vec<u8>>> {
    let sock = match UdpSocket::bind("0.0.0.0:0") {
        Ok(s) => s,
        Err(_) => return vec![None; queries.len()],
    };
    sock.set_read_timeout(Some(UPSTREAM_TIMEOUT)).ok();
    if sock.connect(upstream).is_err() {
        return vec![None; queries.len()];
    }
    // re-ID + send all
    let mut ids: Vec<u16> = Vec::with_capacity(queries.len());
    for (i, q) in queries.iter().enumerate() {
        let mut qq = q.to_vec();
        let id = 0x7300u16 + i as u16;
        if qq.len() < 12 {
            ids.push(0);
            continue;
        }
        qq[0..2].copy_from_slice(&id.to_be_bytes());
        ids.push(id);
        if sock.send(&qq).is_err() {
            ids[i] = 0; // the send failed: this slot stays None
        }
    }
    let mut out: Vec<Option<Vec<u8>>> = vec![None; queries.len()];
    let mut pending: Vec<(usize, u16)> = ids
        .iter()
        .enumerate()
        .filter(|(_, id)| **id != 0)
        .map(|(i, id)| (i, *id))
        .collect();
    for _ in 0..(UPSTREAM_RETRIES as usize * queries.len().max(1)) {
        if pending.is_empty() {
            break;
        }
        let mut buf = vec![0u8; RECV_BUF];
        match sock.recv(&mut buf) {
            Ok(n) => {
                if n < 12 {
                    continue;
                }
                let data = &buf[..n];
                let rid = u16::from_be_bytes([data[0], data[1]]);
                if let Some(pos) = pending.iter().position(|&(_, id)| id == rid) {
                    let idx = pending[pos].0;
                    if response_matches_query(data, rid, queries[idx]) {
                        if data[2] & 0x02 != 0 {
                            // TC: the UDP path cannot serve this RRset — TCP
                            let mut qq = queries[idx].to_vec();
                            qq[0..2].copy_from_slice(&rid.to_be_bytes());
                            out[idx] = query_upstream_tcp(upstream, &qq);
                        } else {
                            out[idx] = Some(data.to_vec());
                        }
                        pending.remove(pos);
                    }
                    // mismatched reply: keep waiting
                }
            }
            Err(_) => break, // the timeout: whatever didn't arrive stays None
        }
    }
    out
}

/// The daemon's ChainFetch: the REAL upstream. fetch = one verified
/// exchange; fetch_batch = the 2-in-1 exchange above (the DS and the
/// DNSKEY for a zone travel together — one round-trip instead of two).
pub struct ChainUpstream {
    pub upstream: SocketAddr,
}
impl crate::dnssec::ChainFetch for ChainUpstream {
    fn fetch(&mut self, q: &[u8]) -> Option<Vec<u8>> {
        query_chain(self.upstream, q)
    }
    fn fetch_batch(&mut self, qs: &[&[u8]]) -> Vec<Option<Vec<u8>>> {
        query_chain_batch(self.upstream, qs)
    }
}

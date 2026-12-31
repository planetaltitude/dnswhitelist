//! Tests for the upstream query path — the verify/retry logic is tested
//! against a local UDP socket pair (no network dependency).

use dns_whitelist_daemon::dns_wire::*;
use dns_whitelist_daemon::upstream::*;
use std::net::UdpSocket;
use std::thread;

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn query(qname: &str, qid: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&qid.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn response(qname: &str, qid: u16, ip: [u8; 4]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&qid.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip);
    out
}

/// Serve `replies` in order (popped per received query), then close.
fn serve_once(replies: Vec<Option<Vec<u8>>>) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        for reply in replies {
            let (_, src) = sock.recv_from(&mut buf).unwrap();
            if let Some(r) = reply {
                sock.send_to(&r, src).unwrap();
            }
            // None: send nothing (simulates packet loss / timeout)
        }
    });
    (addr, handle)
}

#[test]
fn test_returns_verified_response() {
    let q = query("example.com", 0x1234);
    let r = response("example.com", 0x1234, [1, 2, 3, 4]);
    let (addr, h) = serve_once(vec![Some(r.clone())]);
    let got = query_upstream(addr, &q);
    h.join().unwrap();
    assert_eq!(got, Some(r));
}

#[test]
fn test_mismatched_reply_ignored_next_accepted() {
    // first reply has the wrong query id (spoofed): ignored, second accepted
    let q = query("example.com", 0x1234);
    let spoofed = response("example.com", 0xDEAD, [9, 9, 9, 9]);
    let good = response("example.com", 0x1234, [1, 2, 3, 4]);
    let (addr, h) = serve_once(vec![Some(spoofed), Some(good.clone())]);
    let got = query_upstream(addr, &q);
    h.join().unwrap();
    assert_eq!(got, Some(good));
}

#[test]
fn test_retries_exhausted_returns_none() {
    let q = query("example.com", 0x1234);
    let (addr, h) = serve_once(vec![None, None]);
    let got = query_upstream(addr, &q);
    h.join().unwrap();
    assert_eq!(got, None);
}

#[test]
fn test_short_query_rejected_locally() {
    let (_, _) = serve_once(vec![]);
    // query shorter than a header: no network access should occur
    assert_eq!(
        query_upstream("127.0.0.1:9".parse().unwrap(), &b"ab".to_vec()),
        None
    );
}

// ---------------- THE DNSSEC DO-BIT RELAY ----------------

/// A base query plus a well-formed EDNS0 OPT RR (arcount patched).
fn query_with_opt(do_set: bool) -> Vec<u8> {
    let mut q = query("test.example", 0x1234);
    q[11] += 1; // ARCOUNT 0 → 1
    q.extend_from_slice(&[0x00]); // root owner name
    q.extend_from_slice(&41u16.to_be_bytes()); // OPT
    q.extend_from_slice(&1232u16.to_be_bytes()); // UDP payload size (class)
    let flags: u32 = if do_set { 0x0000_8000 } else { 0 };
    q.extend_from_slice(&flags.to_be_bytes()); // TTL = ext-rcode|version|flags
    q.extend_from_slice(&0u16.to_be_bytes()); // rdlen
    q
}

fn opt_flags_byte_offset() -> usize {
    let base = 12 + encode_name("test.example").len() + 4; // header + question
    base + 1 + 6 // OPT name + TYPE(2)+CLASS(2) → flags hi-byte sits at +6
}

#[test]
fn do_bit_set_on_existing_opt() {
    let q = query_with_opt(false);
    let patched = ensure_edns_do(&q, false);
    let at = opt_flags_byte_offset();
    assert_eq!(q[at], 0x00, "precondition: DO clear");
    assert_eq!(patched[at], 0x80, "DO must be set");
    // everything else byte-identical
    let mut expected = q.clone();
    expected[at] = 0x80;
    assert_eq!(patched.as_ref(), &expected[..]);
}

#[test]
fn do_bit_already_set_is_untouched() {
    let q = query_with_opt(true);
    assert!(matches!(ensure_edns_do(&q, false), std::borrow::Cow::Borrowed(_)));
}

#[test]
fn query_without_opt_is_untouched() {
    // appending an OPT would raise the upstream's response ceiling past
    // the 512-byte classic limit for a client that never declared a
    // larger buffer — the relay must NOT do that.
    let q = query("test.example", 0x1234);
    assert!(matches!(ensure_edns_do(&q, false), std::borrow::Cow::Borrowed(_)));
}

#[test]
fn malformed_queries_are_untouched() {
    // truncated header
    assert!(matches!(
        ensure_edns_do(&[0u8; 6], false),
        std::borrow::Cow::Borrowed(_)
    ));
    // QDCOUNT points past the buffer
    let mut q = query("test.example", 0x1234);
    q[5] = 9;
    assert!(matches!(ensure_edns_do(&q, false), std::borrow::Cow::Borrowed(_)));
    // ARCOUNT names an RR whose rdlength runs past the buffer
    let mut q = query_with_opt(false);
    *q.last_mut().unwrap() = 0xff;
    assert!(matches!(ensure_edns_do(&q, false), std::borrow::Cow::Borrowed(_)));
}

#[test]
fn dangling_section_counts_fail_closed() {
    // ARCOUNT declares 2 RRs but only the OPT is present: the walker
    // cannot complete the declared walk → unchanged (never guesses).
    let mut q = query_with_opt(false);
    q[11] += 1; // ARCOUNT now lies (2 declared, 1 present)
    assert!(matches!(ensure_edns_do(&q, false), std::borrow::Cow::Borrowed(_)));
}

#[test]
fn patched_query_still_echoes_for_reply_matching() {
    let q = ensure_edns_do(&query_with_opt(false), false).into_owned();
    let resp = response("test.example", 0x1234, [1, 2, 3, 4]);
    assert!(
        response_matches_query(&resp, 0x1234, &q),
        "the DO patch must not break the ID+question echo check"
    );
}

// ---------------- the force-OPT posture (dnssec_validation) ----------------

#[test]
fn force_opt_appends_an_edns0_opt_with_do() {
    let q = query("test.example", 0x1234); // no OPT
    let patched = ensure_edns_do(&q, true);
    let owned = match patched {
        std::borrow::Cow::Owned(v) => v,
        std::borrow::Cow::Borrowed(_) => panic!("force_opt must produce a new message"),
    };
    assert_eq!(owned.len(), q.len() + 11, "exactly one 11-byte OPT RR appended");
    assert_eq!(owned[11], q[11] + 1, "ARCOUNT incremented");
    let opt_at = q.len(); // the appended RR starts at the old end
    assert_eq!(owned[opt_at], 0x00, "OPT owner = root");
    assert_eq!((owned[opt_at + 1], owned[opt_at + 2]), (0, 41), "OPT type");
    assert_eq!(owned[opt_at + 7] & 0x80, 0x80, "DO flag set");
    // the question is untouched: the echo check still matches
    let resp = response("test.example", 0x1234, [1, 2, 3, 4]);
    assert!(response_matches_query(&resp, 0x1234, &owned));
}

#[test]
fn force_opt_on_existing_opt_only_sets_do() {
    let q = query_with_opt(false);
    let patched = ensure_edns_do(&q, true);
    let at = opt_flags_byte_offset();
    assert_eq!(patched[at], 0x80, "DO set on the existing OPT");
    assert_eq!(patched.len(), q.len(), "no RR appended");
}

#[test]
fn force_opt_with_trailing_garbage_is_unchanged() {
    // a walk that does not end at the message end (trailing bytes) must
    // not blindly append the OPT at its computed offset
    let mut q = query("test.example", 0x1234);
    q.extend_from_slice(&[0xDE, 0xAD]); // trailing junk after the question
    assert!(matches!(ensure_edns_do(&q, true), std::borrow::Cow::Borrowed(_)));
}

// ---------------- THE CHAIN TRANSPORT: TC → TCP (RFC 7766) ----------------
// The root DNSKEY RRset (KSK-2017 + KSK-2024 + ZSK + RRSIG) exceeds the
// 1232-byte EDNS payload the chain queries declare — a TC'd UDP reply
// MUST be retried over TCP. This is the on-device mullvad.net outage fix.

#[test]
fn tc_truncated_udp_recovers_over_tcp() {
    use std::net::{TcpListener, UdpSocket};
    use std::io::{Read, Write};

    let full = response("test.example", 0x1234, [9, 8, 7, 6]);
    // the UDP "resolver": replies with a TC-set TRUNCATED body
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_addr = udp.local_addr().unwrap();
    let mut truncated = full.clone();
    truncated[2] |= 0x02; // TC
    truncated.truncate(12 + 18); // header + the COMPLETE question, zero answers
    truncated[6] = 0; // ancount = 0 (nothing fits)
    truncated[7] = 0;
    let udp_handle = thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let (_, src) = udp.recv_from(&mut buf).unwrap();
        let _ = udp.send_to(&truncated, src);
    });
    // the TCP "resolver" on the SAME port serves the full answer
    let full_for_tcp = full.clone();
    let tcp = TcpListener::bind(udp_addr).unwrap();
    let tcp_handle = thread::spawn(move || {
        let (mut s, _) = tcp.accept().unwrap();
        let mut len_buf = [0u8; 2];
        s.read_exact(&mut len_buf).unwrap();
        let len = ((len_buf[0] as usize) << 8) | len_buf[1] as usize;
        let mut q = vec![0u8; len];
        s.read_exact(&mut q).unwrap();
        let mut framed = Vec::with_capacity(full_for_tcp.len() + 2);
        framed.extend_from_slice(&(full_for_tcp.len() as u16).to_be_bytes());
        framed.extend_from_slice(&full_for_tcp);
        s.write_all(&framed).unwrap();
    });

    let q = query("test.example", 0x1234);
    let got = query_chain(udp_addr, &q).expect("query_chain must recover over TCP");
    assert_eq!(got, full, "the TCP fallback must return the COMPLETE reply");
    udp_handle.join().unwrap();
    tcp_handle.join().unwrap();
}

#[test]
fn non_tc_udp_reply_is_not_escalated() {
    // a clean UDP reply must pass through untouched (no TCP round trip):
    // serve the full response over UDP only — no TCP listener exists, so
    // an unnecessary escalation would return None and fail the test.
    let (addr, handle) = serve_once(vec![Some(response("test.example", 0x1234, [1, 2, 3, 4]))]);
    let q = query("test.example", 0x1234);
    assert!(query_chain(addr, &q).is_some());
    handle.join().unwrap();
}

#[test]
fn tcp_fallback_failure_is_none() {
    // TC'd UDP reply + NOTHING listening on TCP → None (the caller's
    // soft leg handles it; the validator logs and learns)
    let (addr, handle) = serve_once(vec![Some({
        let mut t = response("test.example", 0x1234, [1, 2, 3, 4]);
        t[2] |= 0x02;
        t
    })]);
    let q = query("test.example", 0x1234);
    assert_eq!(query_chain(addr, &q), None);
    handle.join().unwrap();
}

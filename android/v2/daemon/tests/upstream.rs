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

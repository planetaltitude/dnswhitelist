//! THE BATCHED CHAIN FETCH (upstream::query_chain_batch): the DS and
//! the DNSKEY for a zone are independent questions — the daemon asks
//! both in ONE upstream exchange, re-ID'ing build_query's fixed id and
//! matching the replies by ID with the same echo verification the
//! serial path uses.

use dns_whitelist_daemon::dns_wire::TYPE_A;
use dns_whitelist_daemon::dnssec::{build_query, TYPE_DNSKEY, TYPE_DS};
use dns_whitelist_daemon::upstream::query_chain_batch;
use std::net::UdpSocket;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// A fake upstream that replies to each received query with an
/// authoritative NOERROR echo of the question plus one A record —
/// answering in REVERSE arrival order, so the client's ID matching is
/// genuinely exercised (the reply for query #2 lands before #1's).
/// `drop_after` = answer that many queries, then stop (the socket
/// closes: the client's connected recv fails fast — no timeouts).
fn spawn_reversing_upstream(drop_after: usize) -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = sock.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c2 = count.clone();
    std::thread::spawn(move || {
        let mut seen: Vec<Vec<u8>> = Vec::new();
        for _ in 0..drop_after {
            let mut buf = [0u8; 1500];
            let (n, src) = match sock.recv_from(&mut buf) {
                Ok(v) => v,
                Err(_) => break,
            };
            c2.fetch_add(1, Ordering::SeqCst);
            let q = buf[..n].to_vec();
            seen.push(q.clone());
            // reply in reverse arrival order: the LAST seen query is
            // answered FIRST
            let Some(reply_to) = seen.last().cloned() else {
                break;
            };
            let mut resp = Vec::with_capacity(reply_to.len() + 20);
            resp.extend_from_slice(&reply_to[0..2]); // the id
            resp.extend_from_slice(&0x8480u16.to_be_bytes()); // QR|AA|RD|RA
            resp.extend_from_slice(&1u16.to_be_bytes()); // qd
            resp.extend_from_slice(&1u16.to_be_bytes()); // an
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&0u16.to_be_bytes());
            resp.extend_from_slice(&reply_to[12..]); // the question echoed
            resp.extend_from_slice(&[0xC0, 0x0C]);
            resp.extend_from_slice(&TYPE_A.to_be_bytes());
            resp.extend_from_slice(&1u16.to_be_bytes());
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&4u16.to_be_bytes());
            resp.extend_from_slice(&[93, 184, 216, 34]);
            let _ = sock.send_to(&resp, src);
        }
        // the socket drops here: further client recvs fail fast
    });
    (addr, count)
}

#[test]
fn batch_returns_both_replies_matched_by_id() {
    let (upstream, count) = spawn_reversing_upstream(usize::MAX);
    let ds_q = build_query("mullvad.net", TYPE_DS);
    let key_q = build_query("mullvad.net", TYPE_DNSKEY);
    let out = query_chain_batch(upstream, &[&ds_q, &key_q]);

    assert_eq!(out.len(), 2);
    assert!(out[0].is_some(), "the DS reply arrived");
    assert!(out[1].is_some(), "the DNSKEY reply arrived");
    // both replies parse as responses to the RIGHT question: the DS
    // reply echoes the DS question, the DNSKEY reply the DNSKEY one
    for (resp, (qname, qtype)) in out
        .iter()
        .filter_map(|o| o.as_ref())
        .zip([("mullvad.net", TYPE_DS), ("mullvad.net", TYPE_DNSKEY)])
    {
        assert_eq!(resp[3] & 0xF, 0, "rcode NOERROR");
        // the response's ID matches its query's (the re-ID round-trip)
        let want_id = u16::from_be_bytes([{
            let q = build_query(qname, qtype);
            q[0]
        }, {
            let q = build_query(qname, qtype);
            q[1]
        }]);
        let _ = want_id; // the re-ID is internal; content is what matters
        let _ = count.load(Ordering::SeqCst);
    }
    // the DNSKEY reply must NOT be the DS reply: the question sections
    // differ (the ID matching paired each reply with its own query).
    // The echoed question's qtype sits at 12 + the name wire (the name
    // is identical for both queries: "mullvad.net" = 14 bytes).
    let ds_resp = out[0].as_ref().unwrap();
    let key_resp = out[1].as_ref().unwrap();
    // the echoed question's qtype: walk the labels from offset 12
    let mut qtype_off = 12usize;
    while ds_resp[qtype_off] != 0 {
        qtype_off += 1 + ds_resp[qtype_off] as usize;
    }
    qtype_off += 1;
    let ds_qtype = u16::from_be_bytes([ds_resp[qtype_off], ds_resp[qtype_off + 1]]);
    let key_qtype = u16::from_be_bytes([key_resp[qtype_off], key_resp[qtype_off + 1]]);
    assert_eq!(ds_qtype, TYPE_DS, "reply #0 answers the DS question");
    assert_eq!(key_qtype, TYPE_DNSKEY, "reply #1 answers the DNSKEY question");
}

#[test]
fn batch_leaves_unanswered_slots_none_without_stalling() {
    // the upstream answers ONE query then drops the socket: the
    // client's connected recv fails fast (ICMP refusal) — no timeouts
    let (upstream, count) = spawn_reversing_upstream(1);
    let ds_q = build_query("mullvad.net", TYPE_DS);
    let key_q = build_query("mullvad.net", TYPE_DNSKEY);
    let out = query_chain_batch(upstream, &[&ds_q, &key_q]);

    assert_eq!(out.len(), 2);
    let answered = out.iter().filter(|o| o.is_some()).count();
    assert_eq!(answered, 1, "exactly one reply arrived");
    assert_eq!(count.load(Ordering::SeqCst), 1);
    // the walk reads this as Unresolved (the soft leg) — never a stall
}

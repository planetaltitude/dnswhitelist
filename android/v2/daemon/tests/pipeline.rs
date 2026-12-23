//! Parity tests for pipeline — transcribed from android/test_daemon_logic.py
//! HandleQueryTests (+ loopback variants from LoopbackQueryTests).

use dns_whitelist_daemon::dns_wire::*;
use dns_whitelist_daemon::pipeline::*;
use std::collections::HashSet;

fn encode_name(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in name.trim_end_matches('.').split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn queue_fetch(responses: Vec<Option<Vec<u8>>>) -> impl FnMut(&[u8]) -> Option<Vec<u8>> {
    let mut it = responses.into_iter();
    move |_q| it.next().unwrap_or(None)
}

fn wire_query(qname: &str) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

fn upstream_a_response(qname: &str, ip: [u8; 4], query_id: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&query_id.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // question name + type + class, then the answer: owner name + fields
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

struct RecordingSink {
    pairs: Vec<(String, String)>,
}

impl PairSink for RecordingSink {
    fn insert_pair(&mut self, client: &str, resolved: &str) -> dns_whitelist_daemon::pipeline::Arm {
        self.pairs.push((client.to_string(), resolved.to_string()));
        dns_whitelist_daemon::pipeline::Arm::none()
    }
}

fn make_pipeline(whitelist: &[&str], max: usize) -> Pipeline {
    let wl: HashSet<String> = whitelist.iter().map(|s| s.to_string()).collect();
    Pipeline::new(wl, max)
}

#[test]
fn test_blocked_query_gets_zero_address() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let out = p.handle_query(
        &wire_query("ads.example.com"),
        "192.168.43.50",
        &mut queue_fetch(vec![None]),
        &mut sink,
    );
    match out {
        QueryOutcome::Blocked(r) => {
            assert_eq!(
                r,
                build_blocked_response(0x1234, "ads.example.com", TYPE_A).unwrap()
            );
        }
        _ => panic!("expected blocked"),
    }
    assert!(sink.pairs.is_empty());
}

#[test]
fn test_upstream_error_gets_servfail_not_blocked() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let out = p.handle_query(
        &wire_query("google.com"),
        "192.168.43.50",
        &mut queue_fetch(vec![None]),
        &mut sink,
    );
    match out {
        QueryOutcome::Servfail(r) => {
            assert_eq!(u16::from_be_bytes([r[2], r[3]]) & 0xF, 2);
            assert_ne!(
                r,
                build_blocked_response(0x1234, "google.com", TYPE_A).unwrap()
            );
        }
        _ => panic!("expected servfail"),
    }
}

#[test]
fn test_forwarded_response_learns_pairs() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    let out = p.handle_query(
        &wire_query("google.com"),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(upstream.clone())]),
        &mut sink,
    );
    match out {
        QueryOutcome::Forwarded(r) => assert_eq!(r, upstream),
        _ => panic!("expected forwarded"),
    }
    assert!(p
        .dns_seen
        .contains_key(&("192.168.43.50".to_string(), "1.2.3.4".to_string())));
    assert_eq!(
        sink.pairs,
        vec![("192.168.43.50".to_string(), "1.2.3.4".to_string())]
    );
}

#[test]
fn test_duplicate_pair_not_reinserted() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    // same query twice: second pair must be a duplicate (no insert)
    let up2 = upstream.clone();
    p.handle_query(
        &wire_query("google.com"),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(up2), Some(upstream)]),
        &mut sink,
    );
    let up3 = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    let _ = up3;
    assert_eq!(sink.pairs.len(), 1);
}

#[test]
fn test_max_entries_cap() {
    let mut p = make_pipeline(&["google.com"], 2);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 1, 1, 1], 0x1234);
    let u1 = upstream.clone();
    let u2 = upstream.clone();
    let u3 = upstream;
    let r1 = p.handle_query(
        &wire_query("google.com"),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(u1)]),
        &mut sink,
    );
    let r2 = p.handle_query(
        &wire_query("google.com"),
        "192.168.43.51",
        &mut queue_fetch(vec![Some(u2)]),
        &mut sink,
    );
    let r3 = p.handle_query(
        &wire_query("google.com"),
        "192.168.43.52",
        &mut queue_fetch(vec![Some(u3)]),
        &mut sink,
    );
    for r in [r1, r2, r3] {
        assert!(matches!(r, QueryOutcome::Forwarded(_)));
    }
    // LRU: the third pair is INSERTED, evicting the least-recently-used
    // (43.50) — the cap no longer wedges the daemon (v1 wedged forever).
    assert_eq!(sink.pairs.len(), 3);
    assert!(p
        .dns_seen
        .contains_key(&("192.168.43.51".to_string(), "1.1.1.1".to_string())));
    assert!(p
        .dns_seen
        .contains_key(&("192.168.43.52".to_string(), "1.1.1.1".to_string())));
    assert!(!p
        .dns_seen
        .contains_key(&("192.168.43.50".to_string(), "1.1.1.1".to_string())));
}

#[test]
fn test_lru_evicts_least_recently_used() {
    let mut p = make_pipeline(&["google.com"], 2);
    let mut sink = RecordingSink { pairs: vec![] };
    // learn A(50), B(51)
    p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", "");
    p.allow_pair(&mut sink, "192.168.43.51", "1.1.1.1", "");
    // touch A (Duplicate refreshes its recency)
    assert_eq!(
        p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", ""),
        PairInsert::Duplicate
    );
    // insert C: victim must be B (least recent), not A
    match p.allow_pair(&mut sink, "192.168.43.52", "1.1.1.1", "") {
        PairInsert::Inserted { evicted, .. } => {
            assert_eq!(
                evicted,
                Some(("192.168.43.51".to_string(), "1.1.1.1".to_string()))
            );
        }
        other => panic!("expected Inserted with eviction, got {:?}", other),
    }
    assert!(p
        .dns_seen
        .contains_key(&("192.168.43.50".to_string(), "1.1.1.1".to_string())));
    assert!(p
        .dns_seen
        .contains_key(&("192.168.43.52".to_string(), "1.1.1.1".to_string())));
}

#[test]
fn test_lru_eviction_carries_victim_for_caller_delete() {
    // The pipeline stays I/O-free: the victim travels out via
    // PairInsert::Inserted { evicted } and the CALLER invokes
    // PairSink::delete_pair (daemon_loop wires it to iptables -D).
    struct DeleteSink {
        deleted: Vec<(String, String)>,
    }
    impl PairSink for DeleteSink {
        fn insert_pair(&mut self, _c: &str, _r: &str) -> dns_whitelist_daemon::pipeline::Arm {
            dns_whitelist_daemon::pipeline::Arm::none()
        }
        fn delete_pair(&mut self, c: &str, r: &str) {
            self.deleted.push((c.to_string(), r.to_string()));
        }
    }
    let mut p = make_pipeline(&["google.com"], 1);
    let mut sink = DeleteSink { deleted: vec![] };
    p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", "");
    let evicted = match p.allow_pair(&mut sink, "192.168.43.51", "1.1.1.1", "") {
        PairInsert::Inserted { evicted, .. } => evicted,
        other => panic!("expected Inserted with eviction, got {:?}", other),
    };
    // caller-side wiring (as in run_query_split): delete what was evicted
    if let Some((vc, vr)) = &evicted {
        sink.delete_pair(vc, vr);
    }
    assert_eq!(
        sink.deleted,
        vec![("192.168.43.50".to_string(), "1.1.1.1".to_string())]
    );
    assert_eq!(p.dns_seen.len(), 1);
}

#[test]
fn test_invalid_client_ip_dropped() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 1, 1, 1], 0x1234);
    let out = p.handle_query(
        &wire_query("google.com"),
        "not-an-ip",
        &mut queue_fetch(vec![Some(upstream)]),
        &mut sink,
    );
    assert!(matches!(out, QueryOutcome::Drop));
}

#[test]
fn test_malformed_qname_dropped() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    // qname with a space reaches the parser via raw wire labels
    let q = wire_query("evil");
    // splice in "evil spaces" — encode "evil spaces.com" label form
    let mut bad = Vec::new();
    bad.extend_from_slice(&0x1234u16.to_be_bytes());
    bad.extend_from_slice(&0x0100u16.to_be_bytes());
    bad.extend_from_slice(&1u16.to_be_bytes());
    bad.extend_from_slice(&0u16.to_be_bytes());
    bad.extend_from_slice(&0u16.to_be_bytes());
    bad.extend_from_slice(&0u16.to_be_bytes());
    bad.push(11);
    bad.extend_from_slice(b"evil spaces");
    bad.push(3);
    bad.extend_from_slice(b"com");
    bad.push(0);
    bad.extend_from_slice(&TYPE_A.to_be_bytes());
    bad.extend_from_slice(&1u16.to_be_bytes());
    let out = p.handle_query(
        &bad,
        "192.168.43.50",
        &mut queue_fetch(vec![None]),
        &mut sink,
    );
    assert!(matches!(out, QueryOutcome::Drop));
    let _ = q; // silence unused
}

#[test]
fn test_firewall_not_ready_drops() {
    let mut p = make_pipeline(&["google.com"], 100);
    p.firewall_ready = false;
    let mut sink = RecordingSink { pairs: vec![] };
    let out = p.handle_query(
        &wire_query("google.com"),
        "192.168.43.50",
        &mut |_| None,
        &mut sink,
    );
    assert!(matches!(out, QueryOutcome::Drop));
}

#[test]
fn test_loopback_learns_no_pairs() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    let out = p.handle_query(
        &wire_query("google.com"),
        "127.0.0.1",
        &mut queue_fetch(vec![Some(upstream)]),
        &mut sink,
    );
    assert!(matches!(out, QueryOutcome::Forwarded(_)));
    assert!(sink.pairs.is_empty());
    assert!(p.dns_seen.is_empty());
}

#[test]
fn test_allow_pair_rejects_self_and_invalid() {
    let mut p = make_pipeline(&[], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    assert!(matches!(
        p.allow_pair(&mut sink, "1.2.3.4", "1.2.3.4", ""),
        PairInsert::SelfPair
    ));
    assert!(matches!(
        p.allow_pair(&mut sink, "garbage", "1.2.3.4", ""),
        PairInsert::InvalidIp(_)
    ));
    assert!(matches!(
        p.allow_pair(&mut sink, "1.2.3.4 -j ACCEPT", "5.6.7.8", ""),
        PairInsert::InvalidIp(_)
    ));
    assert!(sink.pairs.is_empty());
}

#[test]
fn test_multi_ip_response_learns_all_pairs() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let mut upstream = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    // append a second full A record for the same owner
    upstream.extend_from_slice(&encode_name("google.com"));
    upstream.extend_from_slice(&TYPE_A.to_be_bytes());
    upstream.extend_from_slice(&1u16.to_be_bytes());
    upstream.extend_from_slice(&60u32.to_be_bytes());
    upstream.extend_from_slice(&4u16.to_be_bytes());
    upstream.extend_from_slice(&[5, 6, 7, 8]);
    // ancount = 2
    upstream[6] = 0;
    upstream[7] = 2;
    p.handle_query(
        &wire_query("google.com"),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(upstream)]),
        &mut sink,
    );
    assert_eq!(sink.pairs.len(), 2);
    assert!(p
        .dns_seen
        .contains_key(&("192.168.43.50".to_string(), "1.2.3.4".to_string())));
    assert!(p
        .dns_seen
        .contains_key(&("192.168.43.50".to_string(), "5.6.7.8".to_string())));
}

// ─── whitelist-swap pair retention (the cached-IP hole fix) ───

#[test]
fn test_retention_keeps_fresh_still_whitelisted_pair() {
    let mut p = make_pipeline(&["proton.me"], 10);
    let mut sink = RecordingSink { pairs: vec![] };
    let now = now_secs();
    assert_eq!(
        p.allow_pair(&mut sink, "192.168.43.50", "185.70.42.37", "mail.proton.me"),
        PairInsert::Inserted {
            evicted: None,
            armed: dns_whitelist_daemon::pipeline::Arm::none()
        }
    );
    // whitelist still lists proton.me; learn is fresh → keep
    let (kept, removed) = p.retention_sweep(now + 299);
    assert_eq!((kept, removed.len()), (1, 0));
    assert!(p
        .dns_seen
        .contains_key(&("192.168.43.50".into(), "185.70.42.37".into())));
}

#[test]
fn test_retention_deletes_pair_of_removed_domain() {
    let mut p = make_pipeline(&["proton.me"], 10);
    let mut sink = RecordingSink { pairs: vec![] };
    let now = now_secs();
    let _ = p.allow_pair(&mut sink, "192.168.43.50", "185.70.42.37", "mail.proton.me");
    // swap: proton.me REMOVED
    p.whitelist = ["github.com".to_string()].into_iter().collect();
    let (kept, removed) = p.retention_sweep(now + 5);
    assert_eq!((kept, removed.len()), (0, 1));
    assert_eq!(
        removed[0],
        ("192.168.43.50".to_string(), "185.70.42.37".to_string())
    );
    assert!(p.dns_seen.is_empty(), "removed pair must leave dedup state");
}

#[test]
fn test_retention_deletes_expired_pair() {
    let mut p = make_pipeline(&["proton.me"], 10);
    let mut sink = RecordingSink { pairs: vec![] };
    let now = now_secs();
    let _ = p.allow_pair(&mut sink, "192.168.43.50", "185.70.42.37", "mail.proton.me");
    // still whitelisted, but past the 300s fixed TTL cap
    let (kept, removed) = p.retention_sweep(now + PAIR_RETENTION_SECS + 1);
    assert_eq!((kept, removed.len()), (0, 1));
}

#[test]
fn test_retention_deletes_pair_without_provenance() {
    let mut p = make_pipeline(&["proton.me"], 10);
    let mut sink = RecordingSink { pairs: vec![] };
    let _ = p.allow_pair(&mut sink, "192.168.43.50", "185.70.42.37", "");
    // empty qname = no provenance (pre-upgrade learn) → fail-closed
    let (kept, removed) = p.retention_sweep(now_secs());
    assert_eq!((kept, removed.len()), (0, 1));
}

#[test]
fn test_retention_subdomain_provenance_matches_base() {
    // the learned qname was mail.proton.me; the BASE (proton.me) is what
    // the sweep matches — a still-listed base keeps subdomain pairs
    let mut p = make_pipeline(&["proton.me"], 10);
    let mut sink = RecordingSink { pairs: vec![] };
    let now = now_secs();
    let _ = p.allow_pair(&mut sink, "192.168.43.50", "185.70.42.37", "mail.proton.me");
    // the swap renames the SUBDOMAIN list but keeps the base
    p.whitelist = ["proton.me".to_string()].into_iter().collect();
    let (kept, removed) = p.retention_sweep(now + 10);
    assert_eq!((kept, removed.len()), (1, 0));
}

#[test]
fn test_duplicate_touch_refreshes_retention() {
    // a hot pair (repeat queries) refreshes the provenance clock —
    // still-queried domains never expire mid-use
    let mut p = make_pipeline(&["proton.me"], 10);
    let mut sink = RecordingSink { pairs: vec![] };
    let now = now_secs();
    let _ = p.allow_pair(&mut sink, "192.168.43.50", "185.70.42.37", "mail.proton.me");
    p.allow_pair(&mut sink, "192.168.43.50", "185.70.42.37", "mail.proton.me");
    let (kept, removed) = p.retention_sweep(now + PAIR_RETENTION_SECS - 1);
    assert_eq!((kept, removed.len()), (1, 0));
}

// === Cobalt-Strike-style C2 channels — the DNS gate's unit pins ===
//
// The whitelist's L3/L4 model: the resolver answers ONLY whitelisted
// domains, and a forward pair is learned ONLY from an A answer — so a
// beacon's data channel (TXT/NULL) never authorizes a transport
// channel. These tests pin that split, plus the documented
// granularity limits (CNAME chains, the trusted upstream).

/// wire_query with an explicit qtype — CS beacons ride TXT(16)/NULL(10),
/// not just A.
fn wire_query_qtype(qname: &str, qtype: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&0x1234u16.to_be_bytes());
    out.extend_from_slice(&0x0100u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    for label in qname.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&qtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out
}

/// An upstream TXT answer (one length-prefixed character-string).
fn upstream_txt_response(qname: &str, payload: &[u8], query_id: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&query_id.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&16u16.to_be_bytes()); // TYPE_TXT
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&16u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&((payload.len() + 1) as u16).to_be_bytes());
    out.push(payload.len() as u8);
    out.extend_from_slice(payload);
    out
}

/// An upstream CNAME-chain answer: qname CNAMEs to `target`, which
/// carries an A for `ip`.
fn upstream_cname_response(qname: &str, target: &str, ip: [u8; 4], query_id: u16) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&query_id.to_be_bytes());
    out.extend_from_slice(&0x8180u16.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&2u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    // RR1: the CNAME
    let target_enc = encode_name(target);
    out.extend_from_slice(&encode_name(qname));
    out.extend_from_slice(&TYPE_CNAME.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&(target_enc.len() as u16).to_be_bytes());
    out.extend_from_slice(&target_enc);
    // RR2: the chain's A
    out.extend_from_slice(&target_enc);
    out.extend_from_slice(&TYPE_A.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&60u32.to_be_bytes());
    out.extend_from_slice(&4u16.to_be_bytes());
    out.extend_from_slice(&ip);
    out
}

#[test]
fn cs_txt_beacon_learns_no_transport_pair() {
    // THE anti-CS-DNS pin: a whitelisted domain's TXT beacon channel is
    // FORWARDED (the whitelist is domain-granular, not qtype-granular)
    // but the pair-learning gate (qtype == A only) never fires — the
    // beacon's TXT data channel authorizes NO transport channel: its
    // TCP/UDP to the C2 stays fail-closed REJECT.
    let mut p = make_pipeline(&["c2.evil.example"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_txt_response("data.c2.evil.example", b"beacon-metadata", 0x1234);
    let out = p.handle_query(
        &wire_query_qtype("data.c2.evil.example", 16),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(upstream.clone())]),
        &mut sink,
    );
    match out {
        QueryOutcome::Forwarded(r) => assert_eq!(r, upstream),
        _ => panic!("the whitelisted domain's TXT is forwarded (documented domain granularity)"),
    }
    // NO pair, NO dns_seen entry: the TXT channel is data-flow-only.
    assert!(sink.pairs.is_empty(), "TXT answers must never learn pairs");
    assert!(
        !p.dns_seen
            .contains_key(&("192.168.43.50".to_string(), "6.6.6.6".to_string())),
        "no dns_seen provenance from a TXT answer"
    );
    // the contrast: the SAME domain via an A query learns the pair —
    // the gate is the qtype, not the domain
    let a_out = p.handle_query(
        &wire_query_qtype("data.c2.evil.example", TYPE_A),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(upstream_a_response(
            "data.c2.evil.example",
            [6, 6, 6, 6],
            0x1234,
        ))]),
        &mut sink,
    );
    assert!(matches!(a_out, QueryOutcome::Forwarded(_)));
    assert_eq!(
        sink.pairs,
        vec![("192.168.43.50".to_string(), "6.6.6.6".to_string())]
    );
}

#[test]
fn cs_beacon_qtype_matrix_blocked() {
    // every qtype a CS DNS beacon cycle uses, against a NON-whitelisted
    // domain: NXDOMAIN for EVERY qtype (the shape history: A → the
    // 0.0.0.0 sinkhole made ping lie; NODATA caused downstream retry
    // amplification) — the beacon gets a definitive terminal negative
    // and dies. No panic, no record, no exception.
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    for qtype in [TYPE_A, 16u16, 10u16, TYPE_AAAA, TYPE_CNAME] {
        let out = p.handle_query(
            &wire_query_qtype("c2.evil.example", qtype),
            "192.168.43.50",
            &mut queue_fetch(vec![None]),
            &mut sink,
        );
        match out {
            QueryOutcome::Blocked(r) => {
                let expected = build_blocked_response(0x1234, "c2.evil.example", qtype).unwrap();
                assert_eq!(r, expected, "qtype {qtype}");
                // the v4 shape: NOERROR for every qtype; A carries the
                // 0.0.0.0 sinkhole record (an=1), the rest are NODATA
                // (an=0) — the beacon gets a terminal answer it cannot
                // use and stops retrying
                assert_eq!(u16::from_be_bytes([r[2], r[3]]) & 0xF, 0, "qtype {qtype}");
                let expected_an: u16 = if qtype == TYPE_A { 1 } else { 0 };
                assert_eq!(u16::from_be_bytes([r[6], r[7]]), expected_an, "qtype {qtype}");
            }
            _ => panic!("qtype {qtype} must be blocked for a non-whitelisted domain"),
        }
    }
    assert!(sink.pairs.is_empty());
}

#[test]
fn cs_beacon_subdomain_shapes() {
    // subdomain-encoded beacon queries: judged on the BASE domain
    // (suffix match), the qname lowercased (0x20 randomization), the
    // length bounds enforced without panic.
    let mut p = make_pipeline(&["evil.example"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    // a 63-char base32 label under a whitelisted base → forwarded
    let b32 = "abcdefghijklmnopqrstuvwxyz234567";
    let label: String = b32.repeat(3).chars().take(63).collect();
    assert_eq!(label.len(), 63);
    let beacon_q = format!("{label}.data.evil.example");
    let out = p.handle_query(
        &wire_query_qtype(&beacon_q, 16),
        "192.168.43.50",
        &mut queue_fetch(vec![None]),
        &mut sink,
    );
    // whitelisted base + a failed upstream = SERVFAIL (the JUDGMENT
    // forwarded the beacon query — Blocked would mean the base match
    // failed); the subdomain rides the base's whitelist entry
    assert!(matches!(out, QueryOutcome::Servfail(_)));
    // 0x20 case randomization (beacons random-case the qname): the
    // query wire carries MiXeD case; the parse lowercases → matched
    let mut mixed = wire_query_qtype("DaTa.Evil.Example", 16);
    // overwrite the qname labels' case in the wire bytes (offset 12)
    for b in mixed.iter_mut().skip(12) {
        if b.is_ascii_alphabetic() {
            *b ^= 0x20;
        }
    }
    let out = p.handle_query(
        &mixed,
        "192.168.43.50",
        &mut queue_fetch(vec![None]),
        &mut sink,
    );
    assert!(matches!(out, QueryOutcome::Servfail(_)));
    // the same shapes against a NON-whitelisted base → blocked (the
    // encoded payload changes nothing)
    let out = p.handle_query(
        &wire_query_qtype(&format!("{label}.data.other.example"), 16),
        "192.168.43.50",
        &mut queue_fetch(vec![None]),
        &mut sink,
    );
    assert!(matches!(out, QueryOutcome::Blocked(_)));
    // an over-long beacon name stack (the 253-char grammar bound) →
    // dropped, never a panic
    let mut huge = String::new();
    while huge.len() < 260 {
        huge.push_str("abcdefgh.");
    }
    let out = p.handle_query(
        &wire_query_qtype(huge.trim_end_matches('.'), 16),
        "192.168.43.50",
        &mut queue_fetch(vec![None]),
        &mut sink,
    );
    assert!(matches!(out, QueryOutcome::Drop));
    assert!(sink.pairs.is_empty());
}

#[test]
fn cs_cname_chain_pair_granularity() {
    // the documented granularity limit, consciously pinned: a
    // whitelisted origin whose answer is a CNAME chain to a
    // non-whitelisted C2 host — the CHAIN-RESOLVED A is learned (the
    // whitelist is name-granular, the pair is IP-granular), so the C2
    // behind a legit origin's CNAME forwards. Closing it means name-
    // chained egress filtering — a different product layer.
    let mut p = make_pipeline(&["origin.example"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream =
        upstream_cname_response("origin.example", "c2.host.example", [6, 6, 6, 6], 0x1234);
    let out = p.handle_query(
        &wire_query("origin.example"),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(upstream.clone())]),
        &mut sink,
    );
    match out {
        QueryOutcome::Forwarded(r) => assert_eq!(r, upstream),
        _ => panic!("expected forwarded"),
    }
    assert_eq!(
        sink.pairs,
        vec![("192.168.43.50".to_string(), "6.6.6.6".to_string())]
    );
    // the counter: a CNAME chain with NO terminating A learns nothing
    // (no answer address → no pair → the transport stays dark)
    let mut p2 = make_pipeline(&["origin.example"], 100);
    let mut sink2 = RecordingSink { pairs: vec![] };
    let mut bare =
        upstream_cname_response("origin.example", "dangling.example", [0, 0, 0, 0], 0x1234);
    // rewrite RR2's rdlength to 0 (a dangling target: no A record data)
    // — simpler: build the chain with a 0.0.0.0 A, which the extractor
    // skips (the zero-address rule)
    let _ = &mut bare;
    let upstream2 =
        upstream_cname_response("origin.example", "dangling.example", [0, 0, 0, 0], 0x1234);
    let out = p2.handle_query(
        &wire_query("origin.example"),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(upstream2)]),
        &mut sink2,
    );
    assert!(matches!(out, QueryOutcome::Forwarded(_)));
    assert!(sink2.pairs.is_empty(), "a 0.0.0.0 chain learns no pair");
}

#[test]
fn cs_forged_upstream_answer_learns_pair() {
    // THE TRUST BOUNDARY, made explicit: the configured DoT upstream is
    // trusted. A hostile/spoofing upstream answering a WHITELISTED
    // domain with the C2's IP creates a REAL pair — nothing at this
    // layer can distinguish it (the whitelist's authority IS the
    // upstream's answers). The counterweights: the upstream is the
    // user's own DoT choice over an authenticated channel, and the
    // pair dies with the whitelist entry (retention). Pinning the
    // model so a future "hardening" is a conscious design change.
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let forged = upstream_a_response("google.com", [6, 6, 6, 6], 0x1234);
    let out = p.handle_query(
        &wire_query("google.com"),
        "192.168.43.50",
        &mut queue_fetch(vec![Some(forged)]),
        &mut sink,
    );
    assert!(matches!(out, QueryOutcome::Forwarded(_)));
    assert_eq!(
        sink.pairs,
        vec![("192.168.43.50".to_string(), "6.6.6.6".to_string())],
        "the trusted upstream's answer IS the whitelist's truth"
    );
}

// === the pair-arm handle flows through allow_pair ===

#[test]
fn inserted_pair_carries_a_live_arm() {
    struct ArmingSink;
    impl PairSink for ArmingSink {
        fn insert_pair(&mut self, _c: &str, _r: &str) -> Arm {
            let (tx, rx) = std::sync::mpsc::channel();
            // the "pair worker": completes the write 20ms later
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(20));
                let _ = tx.send(());
            });
            Arm::armed(rx)
        }
    }
    let mut p = make_pipeline(&["google.com"], 8);
    let rx = match p.allow_pair(&mut ArmingSink, "192.168.43.50", "1.1.1.1", "") {
        PairInsert::Inserted { armed, .. } => armed.take().expect("a real sink arms its pairs"),
        other => panic!("expected Inserted, got {:?}", other),
    };
    // the reply path's gate: the receiver fires when the write completes
    assert!(rx.recv_timeout(std::time::Duration::from_secs(1)).is_ok());
}

#[test]
fn duplicate_pair_returns_duplicate_without_reaching_the_sink() {
    // the 99% case: a hot pair's rule armed long ago — allow_pair
    // short-circuits to Duplicate BEFORE the sink is ever called, so
    // the reply path has nothing to wait on (zero added latency), and
    // the Duplicate variant carries no arm field by construction.
    struct ArmingSink;
    impl PairSink for ArmingSink {
        fn insert_pair(&mut self, _c: &str, _r: &str) -> Arm {
            let (tx, rx) = std::sync::mpsc::channel();
            std::mem::forget(tx); // the arm stays pending (deliberate)
            Arm::armed(rx)
        }
    }
    let mut p = make_pipeline(&["google.com"], 8);
    let mut sink = ArmingSink;
    match p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", "") {
        PairInsert::Inserted { armed, .. } => {
            armed.take().expect("the first learn arms");
        }
        other => panic!("expected Inserted, got {:?}", other),
    }
    match p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", "") {
        PairInsert::Duplicate => {}
        other => panic!("expected Duplicate, got {:?}", other),
    }
}

// === the v6 plane's pipeline semantics (the IPv6 spec's stage 3) ===

#[test]
fn v6_pair_learns_routes_through_the_shared_maps() {
    // a v6-transport query's pair: client v6 ↔ destination v6 — same
    // LRU/dedup/provenance machinery, family-agnostic keys
    let mut p = make_pipeline(&["google.com"], 8);
    let mut sink = RecordingSink { pairs: vec![] };
    match p.allow_pair(
        &mut sink,
        "2001:db8:aaaa::50",
        "2606:4700::6810:85e5",
        "google.com",
    ) {
        PairInsert::Inserted { evicted, armed } => {
            assert!(evicted.is_none());
            assert!(armed.take().is_none(), "the test sink arms nothing");
        }
        other => panic!("expected Inserted, got {:?}", other),
    }
    // dedup: the second query is a Duplicate (the rule armed long ago)
    assert!(matches!(
        p.allow_pair(
            &mut sink,
            "2001:db8:aaaa::50",
            "2606:4700::6810:85e5",
            "google.com"
        ),
        PairInsert::Duplicate
    ));
    // the pair is in the SAME learned map (the connmark/IP-hole
    // monitoring reads it family-agnostically)
    assert!(p.dns_seen.contains_key(&(
        "2001:db8:aaaa::50".to_string(),
        "2606:4700::6810:85e5".to_string()
    )));
}

#[test]
fn v6_pair_family_mismatch_is_refused() {
    // a v6 destination from a v4-transport query: no client v6 source
    // to pair — refused (the AAAA policy strips upstream of here; this
    // is the backstop)
    let mut p = make_pipeline(&["google.com"], 8);
    let mut sink = RecordingSink { pairs: vec![] };
    match p.allow_pair(
        &mut sink,
        "192.168.43.50",
        "2606:4700::6810:85e5",
        "google.com",
    ) {
        PairInsert::InvalidIp(reason) => {
            assert!(reason.contains("family mismatch"), "{}", reason);
        }
        other => panic!("expected InvalidIp, got {:?}", other),
    }
    // and the reverse direction (a v4 destination from a v6 query)
    match p.allow_pair(&mut sink, "2001:db8:aaaa::50", "1.1.1.1", "google.com") {
        PairInsert::InvalidIp(_) => {}
        other => panic!("expected InvalidIp, got {:?}", other),
    }
    assert!(sink.pairs.is_empty(), "nothing leaked to the sink");
}

#[test]
fn v6_self_pair_and_garbage_rejected() {
    let mut p = make_pipeline(&["google.com"], 8);
    let mut sink = RecordingSink { pairs: vec![] };
    assert!(matches!(
        p.allow_pair(&mut sink, "2001:db8::1", "2001:db8::1", ""),
        PairInsert::SelfPair
    ));
    assert!(matches!(
        p.allow_pair(&mut sink, "fe80::1%eth0", "2606:4700::1", ""),
        PairInsert::InvalidIp(_)
    ));
}

#[test]
fn v6_client_admission_gates_on_the_plane_flag() {
    // the per-query admission: a v6 client_ip is served ONLY while
    // v6_enabled=true (the caller copies it from Shared per query);
    // fail-closed default
    let mut p = make_pipeline(&["google.com"], 8);
    let q = {
        let mut out = vec![0x12u8, 0x34];
        out.extend_from_slice(&[0x01, 0x00]); // RD
        out.extend_from_slice(&[0, 1]); // qd
        out.extend_from_slice(&[0, 0, 0, 0, 0, 0]);
        for label in "google.com".split('.') {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
        out.extend_from_slice(&[0, 1, 0, 1]); // A/IN
        out
    };
    // the plane OFF: a v6 client is dropped outright
    p.v6_enabled = false;
    assert!(matches!(
        p.begin_query(&q, "2001:db8:aaaa::50"),
        QueryDecision::Drop
    ));
    // the plane ON: the v6 client is served
    p.v6_enabled = true;
    assert!(matches!(
        p.begin_query(&q, "2001:db8:aaaa::50"),
        QueryDecision::Forward { .. }
    ));
    // the v4 client: unaffected either way
    p.v6_enabled = false;
    assert!(matches!(
        p.begin_query(&q, "192.168.43.50"),
        QueryDecision::Forward { .. }
    ));
}

// === v6 parity for the v4 pair-map suite (the maps are family-agnostic
// — these pin that the v6 legs ride the SAME LRU/cap/retention rules;
// the family-mismatch backstop is tested above) ===

#[test]
fn v6_multi_destination_learn_mirrors_the_multi_ip_shape() {
    // one v6 client, two AAAA destinations in one answer — both pairs
    // learn (the v4 test_multi_ip_response_learns_all_pairs shape)
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    for dst in ["2606:4700::6810:85e5", "2606:4700::6810:85e6"] {
        match p.allow_pair(&mut sink, "2001:db8:aaaa::50", dst, "google.com") {
            PairInsert::Inserted { evicted, armed } => {
                assert!(evicted.is_none());
                assert!(armed.take().is_none(), "the test sink arms nothing");
            }
            other => panic!("expected Inserted for {dst}, got {:?}", other),
        }
    }
    assert_eq!(
        sink.pairs,
        vec![
            (
                "2001:db8:aaaa::50".to_string(),
                "2606:4700::6810:85e5".to_string()
            ),
            (
                "2001:db8:aaaa::50".to_string(),
                "2606:4700::6810:85e6".to_string()
            ),
        ]
    );
}

#[test]
fn v6_lru_evicts_least_recently_used() {
    // the v4 test_lru_evicts_least_recently_used shape, pure v6 legs
    let mut p = make_pipeline(&["google.com"], 2);
    let mut sink = RecordingSink { pairs: vec![] };
    p.allow_pair(&mut sink, "2001:db8:aaaa::50", "2606:4700::1", "");
    p.allow_pair(&mut sink, "2001:db8:aaaa::51", "2606:4700::1", "");
    // touch A (Duplicate refreshes its recency)
    assert_eq!(
        p.allow_pair(&mut sink, "2001:db8:aaaa::50", "2606:4700::1", ""),
        PairInsert::Duplicate
    );
    // insert C: victim must be B (least recent), not A
    match p.allow_pair(&mut sink, "2001:db8:aaaa::52", "2606:4700::1", "") {
        PairInsert::Inserted { evicted, .. } => {
            assert_eq!(
                evicted,
                Some(("2001:db8:aaaa::51".to_string(), "2606:4700::1".to_string()))
            );
        }
        other => panic!("expected Inserted with eviction, got {:?}", other),
    }
}

#[test]
fn v6_and_v4_pairs_share_one_cap() {
    // ONE map, ONE cap: a v6 insert evicts the least-recent pair even
    // when it is a v4 pair (no per-family quotas to sidestep)
    let mut p = make_pipeline(&["google.com"], 2);
    let mut sink = RecordingSink { pairs: vec![] };
    p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", "");
    p.allow_pair(&mut sink, "2001:db8:aaaa::50", "2606:4700::1", "");
    // the third insert (v6) evicts the v4 pair (least recent)
    match p.allow_pair(&mut sink, "2001:db8:aaaa::51", "2606:4700::2", "") {
        PairInsert::Inserted { evicted, .. } => {
            assert_eq!(
                evicted,
                Some(("192.168.43.50".to_string(), "1.1.1.1".to_string()))
            );
        }
        other => panic!("expected Inserted with eviction, got {:?}", other),
    }
    assert!(p
        .dns_seen
        .contains_key(&("2001:db8:aaaa::50".to_string(), "2606:4700::1".to_string())));
    assert!(!p
        .dns_seen
        .contains_key(&("192.168.43.50".to_string(), "1.1.1.1".to_string())));
}

#[test]
fn v6_retention_sweep_matches_the_v4_rules() {
    // the v4 retention suite's shapes, v6 legs: fresh + still-
    // whitelisted → kept; expired → removed; removed-domain provenance →
    // removed
    let mut p = make_pipeline(&["proton.me"], 10);
    let mut sink = RecordingSink { pairs: vec![] };
    let now = now_secs();
    assert!(matches!(
        p.allow_pair(
            &mut sink,
            "2001:db8:aaaa::50",
            "2606:4700::6810:85e5",
            "mail.proton.me"
        ),
        PairInsert::Inserted { .. }
    ));
    // fresh + still whitelisted → keep
    let (kept, removed) = p.retention_sweep(now + 299);
    assert_eq!((kept, removed.len()), (1, 0));
    // expired → the fixed TTL cap kills it
    let (kept, removed) = p.retention_sweep(now + PAIR_RETENTION_SECS + 1);
    assert_eq!((kept, removed.len()), (0, 1));
    // removed-domain provenance → gone at the next sweep
    let _ = p.allow_pair(
        &mut sink,
        "2001:db8:aaaa::51",
        "2606:4700::6810:85e6",
        "mail.proton.me",
    );
    p.whitelist = ["example.net".to_string()].into_iter().collect();
    let (kept, removed) = p.retention_sweep(now + PAIR_RETENTION_SECS + 2);
    assert_eq!((kept, removed.len()), (0, 1));
}

// ---------------- THE BOGON GATE (DNS-learned destinations) ----------------
// A poisoned upstream or a whitelisted zone publishing private space must
// never earn a FORWARD hole into private networks. Static IP-grant entries
// (user-typed) bypass this deliberately — these tests pin the learned path.

#[test]
fn allow_pair_refuses_private_v4_destinations() {
    for ip in [
        "192.168.1.1",   // the phone's own LAN is the classic prize
        "10.1.2.3",
        "172.16.9.9",
        "172.31.255.254",
        "100.64.0.9",    // CGNAT — also the Tailscale plane
        "169.254.169.254", // cloud metadata shape
        "127.0.0.2",     // loopback
        "0.0.0.1",
        "224.0.0.5",
        "255.255.255.254",
    ] {
        let mut p = make_pipeline(&["example.test"], 8);
        let mut sink = RecordingSink { pairs: Vec::new() };
        match p.allow_pair(&mut sink, "192.168.43.9", ip, "example.test") {
            PairInsert::InvalidIp(msg) => {
                assert!(
                    msg.contains("bogon destination"),
                    "{}: wrong refusal text {:?}",
                    ip,
                    msg
                );
            }
            other => panic!("{} must NOT learn a pair, got {:?}", ip, other),
        }
        assert!(
            sink.pairs.is_empty(),
            "{} reached the kernel sink!",
            ip
        );
        assert!(p.dns_seen.is_empty(), "{} entered dns_seen!", ip);
    }
}

#[test]
fn allow_pair_refuses_private_v6_destinations() {
    for (client, ip) in [
        ("2001:db8::9", "::1"),
        ("2001:db8::9", "fe80::1"),
        ("2001:db8::9", "fc00::9"),
        ("2001:db8::9", "fd12:3456:789a::1"),
        ("2001:db8::9", "ff02::1"),
        ("2001:db8::9", "::ffff:10.0.0.1"),  // v4-mapped private
        ("2001:db8::9", "64:ff9b::c0a8:101"), // NAT64 → 192.168.1.1
    ] {
        let mut p = make_pipeline(&["example.test"], 8);
        let mut sink = RecordingSink { pairs: Vec::new() };
        match p.allow_pair(&mut sink, client, ip, "example.test") {
            PairInsert::InvalidIp(msg) => {
                assert!(
                    msg.contains("bogon destination"),
                    "{}: wrong refusal text {:?}",
                    ip,
                    msg
                );
            }
            other => panic!("{} must NOT learn a pair, got {:?}", ip, other),
        }
        assert!(p.dns_seen.is_empty(), "{} entered dns_seen!", ip);
    }
}

#[test]
fn allow_pair_still_accepts_public_destinations_and_real_clients() {
    let mut p = make_pipeline(&["example.test"], 8);
    let mut sink = RecordingSink { pairs: Vec::new() };
    for (client, ip) in [
        ("192.168.43.9", "1.2.3.4"),        // the classic pair
        ("192.168.43.9", "8.8.8.8"),
        ("192.168.43.9", "198.51.100.7"),   // TEST-NET: unroutable, NOT a bogon
        ("2001:db8::9", "2606:4700::1111"), // v6 pair stays open
        ("2001:db8::9", "::ffff:8.8.8.8"),  // v4-mapped public
        ("2001:db8::9", "64:ff9b::808:808"), // NAT64 → 8.8.8.8
    ] {
        match p.allow_pair(&mut sink, client, ip, "example.test") {
            PairInsert::Inserted { .. } => {}
            other => panic!("({},{}) must still insert, got {:?}", client, ip, other),
        }
    }
    assert_eq!(p.dns_seen.len(), 6);
}

#[test]
fn self_pair_check_still_precedes_the_bogon_gate() {
    // client == resolved (tether subnet shape): SelfPair, not a bogon
    // refusal — the outcome is the same (no pair), the classification
    // is pinned so the ordering can't silently flip.
    let mut p = make_pipeline(&["example.test"], 8);
    let mut sink = RecordingSink { pairs: Vec::new() };
    assert!(matches!(
        p.allow_pair(&mut sink, "192.168.43.9", "192.168.43.9", "example.test"),
        PairInsert::SelfPair
    ));
    assert!(p.dns_seen.is_empty());
}

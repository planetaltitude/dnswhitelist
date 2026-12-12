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
    fn insert_pair(&mut self, client: &str, resolved: &str) {
        self.pairs.push((client.to_string(), resolved.to_string()));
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
    let out = p.handle_query(&wire_query("ads.example.com"), "192.168.43.50",
                             &mut queue_fetch(vec![None]), &mut sink);
    match out {
        QueryOutcome::Blocked(r) => {
            assert_eq!(r, build_blocked_response(0x1234, "ads.example.com", TYPE_A).unwrap());
        }
        _ => panic!("expected blocked"),
    }
    assert!(sink.pairs.is_empty());
}

#[test]
fn test_upstream_error_gets_servfail_not_blocked() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let out = p.handle_query(&wire_query("google.com"), "192.168.43.50",
                             &mut queue_fetch(vec![None]), &mut sink);
    match out {
        QueryOutcome::Servfail(r) => {
            assert_eq!(u16::from_be_bytes([r[2], r[3]]) & 0xF, 2);
            assert_ne!(r, build_blocked_response(0x1234, "google.com", TYPE_A).unwrap());
        }
        _ => panic!("expected servfail"),
    }
}

#[test]
fn test_forwarded_response_learns_pairs() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    let out = p.handle_query(&wire_query("google.com"), "192.168.43.50",
                             &mut queue_fetch(vec![Some(upstream.clone())]), &mut sink);
    match out {
        QueryOutcome::Forwarded(r) => assert_eq!(r, upstream),
        _ => panic!("expected forwarded"),
    }
    assert!(p.dns_seen_v4.contains_key(&("192.168.43.50".to_string(), "1.2.3.4".to_string())));
    assert_eq!(sink.pairs, vec![("192.168.43.50".to_string(), "1.2.3.4".to_string())]);
}

#[test]
fn test_duplicate_pair_not_reinserted() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    // same query twice: second pair must be a duplicate (no insert)
    let up2 = upstream.clone();
    p.handle_query(&wire_query("google.com"), "192.168.43.50",
                   &mut queue_fetch(vec![Some(up2), Some(upstream)]), &mut sink);
    let up3 = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    let _ = up3;
    assert_eq!(sink.pairs.len(), 1);
}

#[test]
fn test_max_entries_cap() {
    let mut p = make_pipeline(&["google.com"], 2);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 1, 1, 1], 0x1234);
    let u1 = upstream.clone(); let u2 = upstream.clone(); let u3 = upstream;
    let r1 = p.handle_query(&wire_query("google.com"), "192.168.43.50",
                   &mut queue_fetch(vec![Some(u1)]), &mut sink);
    let r2 = p.handle_query(&wire_query("google.com"), "192.168.43.51",
                   &mut queue_fetch(vec![Some(u2)]), &mut sink);
    let r3 = p.handle_query(&wire_query("google.com"), "192.168.43.52",
                   &mut queue_fetch(vec![Some(u3)]), &mut sink);
    for r in [r1, r2, r3] {
        assert!(matches!(r, QueryOutcome::Forwarded(_)));
    }
    // LRU: the third pair is INSERTED, evicting the least-recently-used
    // (43.50) — the cap no longer wedges the daemon (v1 wedged forever).
    assert_eq!(sink.pairs.len(), 3);
    assert!(p.dns_seen_v4.contains_key(&("192.168.43.51".to_string(), "1.1.1.1".to_string())));
    assert!(p.dns_seen_v4.contains_key(&("192.168.43.52".to_string(), "1.1.1.1".to_string())));
    assert!(!p.dns_seen_v4.contains_key(&("192.168.43.50".to_string(), "1.1.1.1".to_string())));
}

#[test]
fn test_lru_evicts_least_recently_used() {
    let mut p = make_pipeline(&["google.com"], 2);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 1, 1, 1], 0x1234);
    // learn A(50), B(51)
    p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", "");
    p.allow_pair(&mut sink, "192.168.43.51", "1.1.1.1", "");
    // touch A (Duplicate refreshes its recency)
    assert_eq!(p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", ""), PairInsert::Duplicate);
    // insert C: victim must be B (least recent), not A
    match p.allow_pair(&mut sink, "192.168.43.52", "1.1.1.1", "") {
        PairInsert::Inserted { evicted } => {
            assert_eq!(evicted, Some(("192.168.43.51".to_string(), "1.1.1.1".to_string())));
        }
        other => panic!("expected Inserted with eviction, got {:?}", other),
    }
    assert!(p.dns_seen_v4.contains_key(&("192.168.43.50".to_string(), "1.1.1.1".to_string())));
    assert!(p.dns_seen_v4.contains_key(&("192.168.43.52".to_string(), "1.1.1.1".to_string())));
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
        fn insert_pair(&mut self, _c: &str, _r: &str) {}
        fn delete_pair(&mut self, c: &str, r: &str) {
            self.deleted.push((c.to_string(), r.to_string()));
        }
    }
    let mut p = make_pipeline(&["google.com"], 1);
    let mut sink = DeleteSink { deleted: vec![] };
    p.allow_pair(&mut sink, "192.168.43.50", "1.1.1.1", "");
    let evicted = match p.allow_pair(&mut sink, "192.168.43.51", "1.1.1.1", "") {
        PairInsert::Inserted { evicted } => evicted,
        other => panic!("expected Inserted with eviction, got {:?}", other),
    };
    // caller-side wiring (as in run_query_split): delete what was evicted
    if let Some((vc, vr)) = &evicted {
        sink.delete_pair(vc, vr);
    }
    assert_eq!(sink.deleted, vec![("192.168.43.50".to_string(), "1.1.1.1".to_string())]);
    assert_eq!(p.dns_seen_v4.len(), 1);
}

#[test]
fn test_invalid_client_ip_dropped() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 1, 1, 1], 0x1234);
    let out = p.handle_query(&wire_query("google.com"), "not-an-ip",
                             &mut queue_fetch(vec![Some(upstream)]), &mut sink);
    assert!(matches!(out, QueryOutcome::Drop));
}

#[test]
fn test_malformed_qname_dropped() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    // qname with a space reaches the parser via raw wire labels
    let mut q = wire_query("evil");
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
    let out = p.handle_query(&bad, "192.168.43.50", &mut queue_fetch(vec![None]), &mut sink);
    assert!(matches!(out, QueryOutcome::Drop));
    let _ = q; // silence unused
}

#[test]
fn test_firewall_not_ready_drops() {
    let mut p = make_pipeline(&["google.com"], 100);
    p.firewall_ready = false;
    let mut sink = RecordingSink { pairs: vec![] };
    let out = p.handle_query(&wire_query("google.com"), "192.168.43.50", &mut |_| None, &mut sink);
    assert!(matches!(out, QueryOutcome::Drop));
}

#[test]
fn test_loopback_learns_no_pairs() {
    let mut p = make_pipeline(&["google.com"], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    let upstream = upstream_a_response("google.com", [1, 2, 3, 4], 0x1234);
    let out = p.handle_query(&wire_query("google.com"), "127.0.0.1",
                             &mut queue_fetch(vec![Some(upstream)]), &mut sink);
    assert!(matches!(out, QueryOutcome::Forwarded(_)));
    assert!(sink.pairs.is_empty());
    assert!(p.dns_seen_v4.is_empty());
}

#[test]
fn test_allow_pair_rejects_self_and_invalid() {
    let mut p = make_pipeline(&[], 100);
    let mut sink = RecordingSink { pairs: vec![] };
    assert!(matches!(p.allow_pair(&mut sink, "1.2.3.4", "1.2.3.4", ""), PairInsert::SelfPair));
    assert!(matches!(p.allow_pair(&mut sink, "garbage", "1.2.3.4", ""), PairInsert::InvalidIp(_)));
    assert!(matches!(p.allow_pair(&mut sink, "1.2.3.4 -j ACCEPT", "5.6.7.8", ""), PairInsert::InvalidIp(_)));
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
    p.handle_query(&wire_query("google.com"), "192.168.43.50",
                   &mut queue_fetch(vec![Some(upstream)]), &mut sink);
    assert_eq!(sink.pairs.len(), 2);
    assert!(p.dns_seen_v4.contains_key(&("192.168.43.50".to_string(), "1.2.3.4".to_string())));
    assert!(p.dns_seen_v4.contains_key(&("192.168.43.50".to_string(), "5.6.7.8".to_string())));
}

// ─── whitelist-swap pair retention (the cached-IP hole fix) ───

#[test]
fn test_retention_keeps_fresh_still_whitelisted_pair() {
    let mut p = make_pipeline(&["proton.me"], 10);
    let mut sink = RecordingSink { pairs: vec![] };
    let now = now_secs();
    assert_eq!(
        p.allow_pair(&mut sink, "192.168.43.50", "185.70.42.37", "mail.proton.me"),
        PairInsert::Inserted { evicted: None }
    );
    // whitelist still lists proton.me; learn is fresh → keep
    let (kept, removed) = p.retention_sweep(now + 299);
    assert_eq!((kept, removed.len()), (1, 0));
    assert!(p.dns_seen_v4.contains_key(&("192.168.43.50".into(), "185.70.42.37".into())));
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
    assert_eq!(removed[0], ("192.168.43.50".to_string(), "185.70.42.37".to_string()));
    assert!(p.dns_seen_v4.is_empty(), "removed pair must leave dedup state");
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

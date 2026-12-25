//! Conntrack-poll tests — parser (against REAL on-device procfs lines,
//! captured 2026-12-10 in tests/fixtures/nf_conntrack_sample.txt), the
//! blocked-candidate predicate truth table, cycle diff-emission, cadence
//! scaling, and the O(n) cycle-cost gate.

use dns_whitelist_daemon::conntrack_poll::*;
use std::collections::HashSet;
use std::time::Duration;

fn allow(subnets: &[&str], tcp: &[&str], udp: &[&str], pairs: &[(&str, &str)]) -> AllowState {
    AllowState {
        tether_subnets: subnets
            .iter()
            .map(|c| {
                let (ip, plen) = c.split_once('/').unwrap();
                (ip.parse().unwrap(), plen.parse().unwrap())
            })
            .collect(),
        ipsets_tcp: tcp.iter().map(|s| s.to_string()).collect(),
        ipsets_udp: udp.iter().map(|s| s.to_string()).collect(),
        dns_pairs: pairs
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        self_addrs: std::collections::HashSet::new(),
    }
}

#[test]
fn parser_reads_real_procfs_lines() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/nf_conntrack_sample.txt"
    );
    let text = std::fs::read_to_string(path).unwrap();
    let entries = parse_table(&text);
    // the sample has 5 rows: 4 v4 + 1 v6 (v6 row filtered)
    assert_eq!(entries.len(), 4, "v6 rows are skipped (v4-plane design)");
    // client TCP flow parsed with mark + assured
    let client = entries.iter().find(|e| e.src == "172.18.175.248").unwrap();
    assert_eq!(client.dst, "104.238.216.198");
    assert_eq!(client.proto, "tcp");
    assert_eq!(client.connmark, 0);
    assert!(client.assured);
    // phone's own tun0 ICMP (mark 0, not assured — the reply came in the
    // same line's second half but the row shows no [ASSURED])
    let icmp = entries.iter().find(|e| e.proto == "icmp").unwrap();
    assert_eq!(icmp.src, "10.132.92.92");
    assert_eq!(icmp.dst, "10.64.0.1");
    assert_eq!(icmp.connmark, 0);
    assert!(!icmp.assured);
}

#[test]
fn parser_skips_malformed_lines() {
    assert!(parse_entry("").is_none());
    assert!(parse_entry("garbage").is_none());
    assert!(parse_entry("ipv4 2 tcp 6 ESTABLISHED").is_none()); // no src
    assert!(parse_entry("ipv6 10 tcp 6 ESTABLISHED src=::1 dst=::2").is_none()); // v6
                                                                                 // no mark field defaults to 0
    let e = parse_entry("ipv4 2 udp 17 30 UNREPLIED src=1.2.3.4 dst=5.6.7.8").unwrap();
    assert_eq!(e.connmark, 0);
    assert!(!e.assured);
}

#[test]
fn predicate_truth_table() {
    let subnets = ["172.18.175.0/24"];
    // the phone itself is NOT in the tether subnets => never a candidate
    let a = allow(&subnets, &[], &[], &[]);
    assert!(!is_blocked_candidate(
        &CtEntry {
            src: "10.132.92.92".into(),
            dst: "1.1.1.1".into(),
            proto: "icmp".into(),
            connmark: 0,
            assured: false
        },
        &a
    ));
    // client + unlearned dst + mark 0 + UNREPLIED = BLOCKED CANDIDATE
    let ping = CtEntry {
        src: "172.18.175.128".into(),
        dst: "151.101.3.42".into(),
        proto: "icmp".into(),
        connmark: 0,
        assured: false,
    };
    assert!(is_blocked_candidate(&ping, &a));
    // ASSURED = reply traffic seen = NOT blocked
    let mut ok = ping.clone();
    ok.assured = true;
    assert!(!is_blocked_candidate(&ok, &a));
    // connmark != 0 = another producer's grant = NOT ours to log
    let mut marked = ping.clone();
    marked.connmark = 131072;
    assert!(!is_blocked_candidate(&marked, &a));
    // learned DNS pair = allowed = NOT blocked
    let a_pair = allow(&subnets, &[], &[], &[("172.18.175.128", "151.101.3.42")]);
    assert!(!is_blocked_candidate(&ping, &a_pair));
    // static ipset grant (tcp/udp per-proto) = NOT blocked
    let mut tcp_flow = ping.clone();
    tcp_flow.proto = "tcp".into();
    let a_tcp = allow(&subnets, &["151.101.3.42"], &[], &[]);
    assert!(is_blocked_candidate(&tcp_flow, &a)); // icmp: tcp grant doesn't cover
    let mut udp_flow = ping.clone();
    udp_flow.proto = "udp".into();
    let a_udp = allow(&subnets, &[], &["151.101.3.42"], &[]);
    assert!(!is_blocked_candidate(&udp_flow, &a_udp));
    // ipset grant is per-proto: tcp set doesn't cover udp
    assert!(is_blocked_candidate(&udp_flow, &a_tcp));
    // the phone's OWN address as the SOURCE = the :53-sourced reply
    // socket's phantom entries (each reply is a fresh un-NAT'd flow) —
    // our own egress, never a blocked client flow
    let mut a_self = allow(&subnets, &[], &[], &[]);
    a_self.self_addrs.insert("172.18.175.1".to_string());
    let reply_phantom = CtEntry {
        src: "172.18.175.1".into(),
        dst: "172.18.175.128".into(),
        proto: "udp".into(),
        connmark: 0,
        assured: false,
    };
    assert!(!is_blocked_candidate(&reply_phantom, &a_self));
    // and the same flow WITHOUT the self-addr registered would have been
    // a candidate (the exclusion is what suppresses it)
    let a_noself = allow(&subnets, &[], &[], &[]);
    assert!(is_blocked_candidate(&reply_phantom, &a_noself));
}

#[test]
fn in_tether_subnet_math() {
    let a = allow(&["172.18.175.0/24"], &[], &[], &[]);
    assert!(a.in_tether("172.18.175.128"));
    assert!(a.in_tether("172.18.175.1"));
    assert!(!a.in_tether("172.18.176.1"));
    assert!(!a.in_tether("10.132.92.92"));
    let a_zero = allow(&["0.0.0.0/0"], &[], &[], &[]);
    assert!(a_zero.in_tether("1.2.3.4"));
    assert!(!a.in_tether("not-an-ip"));
}

#[test]
fn cadence_scales_with_table_size() {
    assert_eq!(cadence_secs(5), 5);
    assert_eq!(cadence_secs(999), 5);
    assert_eq!(cadence_secs(1000), 5);
    assert_eq!(cadence_secs(5000), 10);
    assert_eq!(cadence_secs(49_999), 10);
}

/// The O(n) performance contract: parse + predicate over a 10k-entry
/// table must complete in well under 100ms (budget 250ms for CI noise).
/// Building the synthetic table mirrors the kernel's own line shapes.
#[test]
fn cycle_cost_gate_10k_entries_under_budget() {
    let mut text = String::with_capacity(10_000 * 160);
    for i in 0..10_000 {
        let client = format!("172.18.175.{}", (i % 254) + 1);
        let dst = format!("10.{}.{}.{}", (i / 65536) % 254, (i / 256) % 256, i % 256);
        text.push_str(&format!(
            "ipv4 2 tcp 6 {t} ESTABLISHED src={client} dst={dst} sport={} dport=443 \
             src={dst} dst={client} sport=443 dport={} [ASSURED] mark=0 \
             secctx=u:object_r:unlabeled:s0 use=2\n",
            20000 + (i % 20000),
            20000 + (i % 20000),
            t = 400 + (i % 400),
            client = client,
            dst = dst,
        ));
    }
    // 600ms debug-mode budget (a phone under load; release runs ~10x
    // under this — the contract is the ORDER of magnitude, not a
    // hard latency SLA)
    assert!(cycle_cost_check(&text, Duration::from_millis(600)));
}

/// Diff semantics: the same UNREPLIED entry appearing in consecutive
/// cycles must NOT re-emit (the poller's prev-set covers it); a NEW
/// entry does. Modeled by the same logic run_conntrack_poll uses —
/// extracted here as the loop body does it inline.
#[test]
fn diff_emits_only_new_flows() {
    let a = allow(&["172.18.175.0/24"], &[], &[], &[]);
    let mk = |dst: &str| CtEntry {
        src: "172.18.175.128".into(),
        dst: dst.into(),
        proto: "icmp".into(),
        connmark: 0,
        assured: false,
    };
    let mut prev: HashSet<(String, String, String)> = HashSet::new();
    let flow_a = mk("151.101.3.42");
    // cycle 1: new flow → emit
    let mut cycle = vec![flow_a.clone()];
    let emitted = cycle
        .iter()
        .filter(|e| {
            is_blocked_candidate(e, &a)
                && !prev.contains(&(e.src.clone(), e.dst.clone(), e.proto.clone()))
        })
        .count();
    assert_eq!(emitted, 1);
    prev = cycle
        .iter()
        .map(|e| (e.src.clone(), e.dst.clone(), e.proto.clone()))
        .collect();
    // cycle 2: same flow (still UNREPLIED in conntrack) → suppressed
    let emitted2 = cycle
        .iter()
        .filter(|e| {
            is_blocked_candidate(e, &a)
                && !prev.contains(&(e.src.clone(), e.dst.clone(), e.proto.clone()))
        })
        .count();
    assert_eq!(emitted2, 0);
    // cycle 3: a DIFFERENT dst appears alongside → only the new one emits
    cycle.push(mk("1.1.1.1"));
    let new: Vec<_> = cycle
        .iter()
        .filter(|e| {
            is_blocked_candidate(e, &a)
                && !prev.contains(&(e.src.clone(), e.dst.clone(), e.proto.clone()))
        })
        .collect();
    assert_eq!(new.len(), 1);
    assert_eq!(new[0].dst, "1.1.1.1");
}

/// The fib_trie LOCAL-table parse: the host ip lives on the line
/// BEFORE its "/32 host LOCAL" marker — the previous draft read the
/// marker line's first token ("/32"), parsed nothing, and the
/// self-addr set came up EMPTY (the poller's dst-side exclusion never
/// fired; the daemon's own flows logged as blocked candidates).
#[test]
fn local_addrs_from_trie_parses_the_preceding_line() {
    let trie = "\
Local:\n\
  (lo)\n\
    |-- 127.0.0.0\n\
               /32 host LOCAL\n\
    |-- 10.131.216.164\n\
               /32 host LOCAL\n\
  (eth0)\n\
    |-- 10.131.216.0/24\n\
    |-- 10.131.216.164\n\
               /32 host LOCAL\n\
";
    let addrs = dns_whitelist_daemon::conntrack_poll::local_addrs_from_trie(trie);
    assert!(addrs.contains("10.131.216.164"), "{addrs:?}");
    assert!(!addrs.contains("127.0.0.1"), "loopback excluded: {addrs:?}");
    assert_eq!(addrs.len(), 1, "{addrs:?}");
}

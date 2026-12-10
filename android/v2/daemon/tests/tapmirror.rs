//! Tapmirror (TEE-mirror consumer) tests — frame parsing (eth0-framed
//! and lo-headerless shapes, from the 2026-12-10 probe captures), the
//! contract line, and the candidate-filter integration.

use dns_whitelist_daemon::conntrack_poll::{is_blocked_candidate, AllowState, CtEntry};
use dns_whitelist_daemon::tapmirror::*;

/// Build an ethernet-framed IPv4 packet (the eth0 clone shape from the
/// live probe: 14B eth header + IPv4 + optional L4).
fn eth_frame(src: [u8; 4], dst: [u8; 4], proto: u8, sport: u16, dport: u16) -> Vec<u8> {
    let mut f = Vec::new();
    f.extend_from_slice(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff]); // dst mac
    f.extend_from_slice(&[0x4c, 0xea, 0x41, 0x6d, 0x1a, 0xbc]); // src mac
    f.extend_from_slice(&0x0800u16.to_be_bytes()); // ethertype IPv4
    let mut ip = Vec::new();
    ip.push(0x45); // v4, ihl 5
    ip.push(0);
    ip.extend_from_slice(&(20u16 + 4).to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0, 0]);
    ip.push(64);
    ip.push(proto);
    ip.extend_from_slice(&[0, 0]);
    ip.extend_from_slice(&src);
    ip.extend_from_slice(&dst);
    ip.extend_from_slice(&sport.to_be_bytes());
    ip.extend_from_slice(&dport.to_be_bytes());
    f.extend(ip);
    f
}

#[test]
fn parse_eth0_clone_frames() {
    // the probe's headline capture: the blocked arxiv SYN
    let f = parse_frame(&eth_frame(
        [172, 18, 175, 128],
        [151, 101, 3, 42],
        6,
        54321,
        443,
    ))
    .unwrap();
    assert_eq!(f.src, "172.18.175.128");
    assert_eq!(f.dst, "151.101.3.42");
    assert_eq!(f.proto, 6);
    assert_eq!(f.sport, 54321);
    assert_eq!(f.dport, 443);
}

#[test]
fn parse_headerless_lo_shape() {
    // the same packet without the 14B ethernet header (the lo shape —
    // supported in case the mirror ever surfaces there)
    let eth = eth_frame([172, 18, 175, 128], [151, 101, 3, 42], 6, 54321, 443);
    let headerless = eth[14..].to_vec();
    let f = parse_frame(&headerless).unwrap();
    assert_eq!(f.src, "172.18.175.128");
    assert_eq!(f.dst, "151.101.3.42");
    assert_eq!(f.dport, 443);
}

#[test]
fn parse_skips_non_ipv4() {
    // arp-ish junk (non-IPv4 first nibble) => None
    let junk = vec![0u8; 40];
    assert!(parse_frame(&junk).is_none());
    assert!(parse_frame(&[]).is_none());
    // ethertype != IPv4 (0x0806 arp): the 14B offset try fails, and the
    // 0-offset fallback sees 0xff (not v4) => None
    let mut arp = vec![0xff; 40];
    arp[12] = 0x08;
    arp[13] = 0x06;
    assert!(parse_frame(&arp).is_none());
}

#[test]
fn icmp_frames_have_no_ports() {
    let f = parse_frame(&eth_frame(
        [172, 18, 175, 128],
        [151, 101, 3, 42],
        1,
        0,
        0,
    ))
    .unwrap();
    assert_eq!(f.proto, 1);
    assert_eq!(f.sport, 0);
    assert_eq!(f.dport, 0);
}

#[test]
fn contract_line_shape() {
    let f = MirrorFrame {
        src: "172.18.175.128".into(),
        dst: "151.101.3.42".into(),
        proto: 6,
        sport: 54321,
        dport: 443,
    };
    assert_eq!(
        format_tee_line(&f),
        "[-] Raw block (tee): 172.18.175.128 -> 151.101.3.42:443 (tcp)"
    );
    let mut icmp = f.clone();
    icmp.proto = 1;
    icmp.dport = 0;
    assert_eq!(
        format_tee_line(&icmp),
        "[-] Raw block (tee): 172.18.175.128 -> 151.101.3.42:0 (icmp)"
    );
}

#[test]
fn candidate_filter_uses_shared_predicate() {
    // the tapmirror candidate logic: tether src + no ipset grant + no
    // learned pair (mirror frames carry no connmark — judged by the
    // pair/ipset/subnet checks only)
    let allow = AllowState {
        tether_subnets: vec![(
            std::net::Ipv4Addr::new(172, 18, 175, 0),
            24,
        )],
        ipsets_tcp: std::collections::HashSet::new(),
        ipsets_udp: std::collections::HashSet::new(),
        dns_pairs: [("172.18.175.128".to_string(), "40.89.244.232".to_string())]
            .into_iter()
            .collect(),
        self_addrs: std::collections::HashSet::new(),
    };
    // blocked (unlearned dst): candidate
    let blocked = CtEntry {
        src: "172.18.175.128".into(),
        dst: "151.101.3.42".into(),
        proto: "tcp".into(),
        connmark: 0,
        assured: false,
    };
    assert!(is_blocked_candidate(&blocked, &allow));
    // learned pair (duckduckgo): NOT a candidate
    let learned = CtEntry {
        src: "172.18.175.128".into(),
        dst: "40.89.244.232".into(),
        proto: "tcp".into(),
        connmark: 0,
        assured: false,
    };
    assert!(!is_blocked_candidate(&learned, &allow));
}

// ---- tap-death lifecycle (rebind/escalate decisions) ----

#[test]
fn transient_errors_retry() {
    // EAGAIN(11)/EINTR(4): not deaths
    assert_eq!(tap_death_action(11, 0), TapAction::Retry);
    assert_eq!(tap_death_action(4, 0), TapAction::Retry);
}

#[test]
fn fatal_errors_rebind_three_times_then_escalate() {
    // ENODEV(19) = iface gone; EBADF(9) = dead socket — both fatal
    assert_eq!(tap_death_action(19, 0), TapAction::Rebind { attempt: 1 });
    assert_eq!(tap_death_action(19, 1), TapAction::Rebind { attempt: 2 });
    assert_eq!(tap_death_action(19, 2), TapAction::Rebind { attempt: 3 });
    assert_eq!(tap_death_action(9, 3), TapAction::Escalate);
    // belt: beyond 3 stays escalated
    assert_eq!(tap_death_action(19, 7), TapAction::Escalate);
}

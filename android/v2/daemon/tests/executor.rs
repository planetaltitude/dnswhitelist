//! FORWARD jump-position tests — Stage 5 live finding: vpnhotspot
//! re-inserts its jump at position 1, leaving WHITELIST displaced with
//! 0 packets while vpnhotspot_fwd ACCEPTs everything.

use dns_whitelist_daemon::iptables::forward_jump_owner;

#[test]
fn owned_when_first_rule_is_our_jump() {
    let rules = ["-A FORWARD -j WHITELIST", "-A FORWARD -j vpnhotspot_fwd"];
    assert!(forward_jump_owner(&rules, "WHITELIST"));
}

#[test]
fn displaced_when_vpnhotspot_leads() {
    // the live Stage 5 state exactly
    let rules = [
        "-A FORWARD -j vpnhotspot_fwd",
        "-A FORWARD -i eth0 -j DROP",
        "-A FORWARD -j WHITELIST",
        "-A FORWARD -j WHITELIST",
        "-A FORWARD -j WHITELIST",
    ];
    assert!(!forward_jump_owner(&rules, "WHITELIST"));
}

#[test]
fn empty_chain_counts_as_owned() {
    // nothing to displace; setup's -I 1 handles the empty case
    assert!(forward_jump_owner(&[], "WHITELIST"));
}

#[test]
fn unrelated_first_rule_is_displacement() {
    let rules = ["-A FORWARD -i wlan1 -j DROP", "-A FORWARD -j WHITELIST"];
    assert!(!forward_jump_owner(&rules, "WHITELIST"));
}

#[test]
fn non_suffix_chain_match_ignored() {
    // a chain merely CONTAINING the name in an option is not our jump
    let rules = ["-A FORWARD -j WHITELIST_EXTRA", "-A FORWARD -j WHITELIST"];
    assert!(!forward_jump_owner(&rules, "WHITELIST"));
}

#[test]
fn nat_jump_ownership_uses_same_decision_as_forward() {
    // reassert_prerouting_position checks OUR JUMP at nat PREROUTING 1
    // (not just the inline :53 rules) — a foreign DNAT BELOW our jump is
    // inert (REDIRECT terminates nat traversal from our chain). The pure
    // decision is forward_jump_owner applied to the nat snapshot.
    use dns_whitelist_daemon::iptables::chain_names;
    let (_, nat_chain, _) = chain_names();
    assert_eq!(nat_chain, "WHITELIST_NAT");

    // owned: our jump is first (marker tolerated), foreign DNAT below
    let owned = [
        "-A PREROUTING -m comment --comment dnswhitelist -j WHITELIST_NAT",
        "-A PREROUTING -i wlan1 -p udp --dport 53 -j DNAT --to-destination 127.0.0.1:38220",
    ];
    assert!(forward_jump_owner(&owned, "WHITELIST_NAT"));

    // displaced: foreign DNAT leads — the path must be re-asserted
    let displaced = [
        "-A PREROUTING -i wlan1 -p udp --dport 53 -j DNAT --to-destination 127.0.0.1:38220",
        "-A PREROUTING -j WHITELIST_NAT",
    ];
    assert!(!forward_jump_owner(&displaced, "WHITELIST_NAT"));
}

#[test]
fn guard_output_jump_reclaims_over_foreign_jump() {
    // the reply-path's AFWall-independence (the design note's promised
    // row, Rust side): AFWall's OUTPUT jump seating ABOVE our
    // DNSWL_OUTPUT jump would hand the resolver's replies DOWN to
    // AFWall's default-deny — the re-assert must read that layout as
    // displacement and reclaim position 1, so the sport-5353 ACCEPTs
    // judge before AFWall's jump is ever reached.
    use dns_whitelist_daemon::iptables::GUARD_OUTPUT_CHAIN;
    let displaced = ["-A OUTPUT -j AFWALL", "-A OUTPUT -j DNSWL_OUTPUT"];
    assert!(!forward_jump_owner(&displaced, GUARD_OUTPUT_CHAIN));

    // owned: our jump first, the foreign jump below — the coexistence
    // layout the re-assert converges to
    let owned = ["-A OUTPUT -j DNSWL_OUTPUT", "-A OUTPUT -j AFWALL"];
    assert!(forward_jump_owner(&owned, GUARD_OUTPUT_CHAIN));
}

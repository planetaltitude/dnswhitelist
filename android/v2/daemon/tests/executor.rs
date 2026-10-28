//! FORWARD jump-position tests — Stage 5 live finding: vpnhotspot
//! re-inserts its jump at position 1, leaving WHITELIST displaced with
//! 0 packets while vpnhotspot_fwd ACCEPTs everything.

use dns_whitelist_daemon::executor::forward_jump_owner;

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

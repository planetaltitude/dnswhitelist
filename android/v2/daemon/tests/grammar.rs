//! Parity tests for grammar — transcribed from android/test_daemon_security.py
//! (QnameSafetyTests, ValidIPv4Tests, WhitelistMatchTests in
//! test_daemon_logic.py) and the load/normalize paths.

use dns_whitelist_daemon::grammar::*;
use std::collections::HashSet;

fn set(items: &[&str]) -> HashSet<String> {
    items.iter().map(|s| s.to_string()).collect()
}

// --- QnameSafetyTests ---

#[test]
fn test_valid_hostnames() {
    for name in [
        "example.com",
        "a-b.c.d",
        "www3.google.com",
        &format!("{}.com", "x".repeat(63)),
        "xn--80ak6aa92e.com",
        "_service._tcp.example.com",
    ] {
        assert!(qname_is_safe(name), "{}", name);
    }
}

#[test]
fn test_log_injection_payloads_rejected() {
    for name in [
        "1.2.3.4 ↔ 5.6.7.8",
        "x: 9.9.9.9 ↔ 8.8.8.8",
        "a b",
        "evil/../../x",
        "a\tb",
        "a\nb",
        "a↔b",
        "host:1.2.3.4:evil",
        "sp ace.example.com",
    ] {
        assert!(!qname_is_safe(name), "{}", name);
    }
}

#[test]
fn test_structural_rejections() {
    for name in [
        "",
        "..",
        ".example.com",
        &format!("a..b.com"),
        &format!("{}.com", "x".repeat(64)),
    ] {
        assert!(!qname_is_safe(name), "{}", name);
    }
    assert!(!qname_is_safe("-bad.example.com"));
    assert!(!qname_is_safe("bad-.example.com"));
}

#[test]
fn test_length_bound() {
    // 253 total chars across valid (<=63) labels is fine
    // 253 total chars across valid (<=63) labels: ".".join(["x"*63]*3)
    // + "." + "x"*(253-63*3-3-1)
    let name_py = format!(
        "{}.{}.{}.{}",
        "x".repeat(63),
        "x".repeat(63),
        "x".repeat(63),
        "x".repeat(253 - 63 * 3 - 3 - 1)
    );
    assert_eq!(name_py.chars().count(), 252);
    assert!(qname_is_safe(&name_py));
    assert!(!qname_is_safe(&"x".repeat(254)));
    assert!(!qname_is_safe(&format!("{}.com", "x".repeat(64))));
}

// --- ValidIPv4Tests ---

#[test]
fn test_accepts_dotted_quad() {
    assert!(valid_ipv4("192.168.43.50"));
    assert!(valid_ipv4("0.0.0.0"));
}

#[test]
fn test_rejects_injection_and_garbage() {
    for bad in [
        "1.2.3.4 -j ACCEPT",
        "999.1.1.1",
        "1.2.3",
        "abc",
        "1.2.3.4.5",
        "",
        "0x7f.0.0.1",
        "1.2.3.4/24",
    ] {
        assert!(!valid_ipv4(bad), "{}", bad);
    }
}

// --- valid_ipv4_or_cidr normalization (IpSetTests / helper tests) ---

#[test]
fn test_cidr_normalization() {
    assert_eq!(
        valid_ipv4_or_cidr("192.0.2.10"),
        Some("192.0.2.10/32".to_string())
    );
    assert_eq!(
        valid_ipv4_or_cidr("198.51.100.0/24"),
        Some("198.51.100.0/24".to_string())
    );
    // host bits masked (strict=False)
    assert_eq!(
        valid_ipv4_or_cidr("198.51.100.77/24"),
        Some("198.51.100.0/24".to_string())
    );
    assert_eq!(valid_ipv4_or_cidr("garbage"), None);
    assert_eq!(valid_ipv4_or_cidr("1.2.3.4/33"), None);
    assert_eq!(valid_ipv4_or_cidr("1.2.3.4 -j ACCEPT"), None);
}

// --- WhitelistMatchTests ---

#[test]
fn test_domain_matching() {
    let domains = set(&["google.com", "example.org"]);
    assert!(domain_in_whitelist("google.com", &domains));
    assert!(domain_in_whitelist("maps.google.com", &domains));
    assert!(domain_in_whitelist("Google.COM", &domains));
    assert!(!domain_in_whitelist("notgoogle.com", &domains));
    assert!(!domain_in_whitelist("google.com.evil.net", &domains));
    assert!(!domain_in_whitelist("example.com", &domains));
}

// --- load_whitelist_lines / load_ip_list_lines (WhitelistReloadTests +
//     helper CliTests normalize/reject paths) ---

#[test]
fn test_load_whitelist_lines_validates() {
    let text = "google.com\n# comment\nEVIL line with spaces\nsub.site.org\n";
    let (domains, rejected) = load_whitelist_lines(text);
    assert!(domains.contains("google.com"));
    assert!(domains.contains("sub.site.org"));
    assert_eq!(rejected.len(), 1); // "evil line with spaces"
}

#[test]
fn test_load_ip_list_lines_validates() {
    let text = "192.0.2.10\n# comment\n198.51.100.0/24\ngarbage line\n";
    let (nets, rejected) = load_ip_list_lines(text);
    assert!(nets.contains("192.0.2.10/32"));
    assert!(nets.contains("198.51.100.0/24"));
    assert_eq!(rejected.len(), 1);
}

// --- sanitize_log_message (LogFormatTests) ---

#[test]
fn test_sanitize_collapses_newlines() {
    let out = sanitize_log_message("evil\nINJECTED LINE\nmore", 512);
    assert!(!out.contains('\n'));
    assert_eq!(out, "evil INJECTED LINE more");
}

#[test]
fn test_sanitize_bounds_length() {
    let out = sanitize_log_message(&"x".repeat(10000), 512);
    assert!(out.chars().count() <= 512);
    assert!(out.ends_with("..."));
}

// --- canonical list (signing content shape) ---

#[test]
fn test_canonical_domain_list_sorted_unique() {
    // exact-duplicate dedup (the set already dedups; case-folding happens
    // at load time — canonical_domain_list preserves stored form)
    let d = set(&["B.com", "a.com"]);
    let out = canonical_domain_list(&d);
    assert_eq!(out, "a.com\nB.com\n");
}

// --- gateway derivation (TETHER_SUBNETS contract) ---

#[test]
fn test_gateway_from_subnet() {
    assert_eq!(gateway_from_subnet("10.231.221.198/24"), "10.231.221.198");
    assert_eq!(gateway_from_subnet("10.0.0.1"), "10.0.0.1");
}

// === the v6 grammar (the IPv6 spec's stage 2) ===

#[test]
fn valid_ipv6_accepts_canonical_forms() {
    assert!(valid_ipv6("::1"));
    assert!(valid_ipv6("2001:db8::1"));
    assert!(valid_ipv6("fe80::1"));
    // both languages keep the RFC5952 v4-mapped dotted form
    assert!(valid_ipv6("::ffff:1.2.3.4"));
    assert!(valid_ipv6("::"));
}

#[test]
fn valid_ipv6_rejects_non_canonical_and_foreign_shapes() {
    // uppercase: the canonical form is lowercase — roundtrip fails
    assert!(!valid_ipv6("2001:DB8::1"));
    // leading zeros: canonical drops them
    assert!(!valid_ipv6("2001:0db8::1"));
    // scoped addresses: python's IPv6Address rejects them too
    assert!(!valid_ipv6("fe80::1%eth0"));
    // bare v4 is not a v6 address
    assert!(!valid_ipv6("1.2.3.4"));
    assert!(!valid_ipv6(""));
    assert!(!valid_ipv6("2001:db8:::1"));
}

#[test]
fn valid_ipv6_or_cidr_masks_host_bits() {
    assert_eq!(
        valid_ipv6_or_cidr("2001:db8::1/64"),
        Some("2001:db8::/64".to_string())
    );
    // already-canonical network passes through
    assert_eq!(
        valid_ipv6_or_cidr("2001:db8::/64"),
        Some("2001:db8::/64".to_string())
    );
    // hosts get /128 (the /32-for-hosts v4 convention)
    assert_eq!(valid_ipv6_or_cidr("::1"), Some("::1/128".to_string()));
    assert_eq!(valid_ipv6_or_cidr("::1/128"), Some("::1/128".to_string()));
    // the /0 network
    assert_eq!(
        valid_ipv6_or_cidr("2001:db8::1/0"),
        Some("::/0".to_string())
    );
}

#[test]
fn valid_ipv6_or_cidr_rejects_garbage() {
    assert!(valid_ipv6_or_cidr("2001:db8::1/129").is_none());
    assert!(valid_ipv6_or_cidr("2001:DB8::1/64").is_none());
    assert!(valid_ipv6_or_cidr("1.2.3.4/64").is_none());
    assert!(valid_ipv6_or_cidr("").is_none());
    assert!(valid_ipv6_or_cidr("2001:db8::1/-1").is_none());
}

// ---------------- THE BOGON GATE classifier ----------------

#[test]
fn bogon_v4_destinations_are_refused() {
    for ip in [
        "0.0.0.0",
        "0.1.2.3",
        "10.0.0.5",
        "172.16.0.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.1.1",
        "100.64.0.1",     // CGNAT edge
        "100.127.255.254", // CGNAT far edge
        "127.0.0.1",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        assert!(bogon_destination_reason(ip).is_some(), "{} must be a bogon", ip);
    }
    // public faces of each range's edges + documentation space (harmless)
    for ip in [
        "172.15.255.255",
        "172.32.0.0",
        "100.63.255.255",
        "100.128.0.0",
        "192.169.0.1",
        "169.255.0.1",
        "1.1.1.1",
        "8.8.8.8",
        "198.51.100.7",
        "203.0.113.9",
    ] {
        assert!(
            bogon_destination_reason(ip).is_none(),
            "{} must NOT be a bogon",
            ip
        );
    }
}

#[test]
fn bogon_v6_destinations_are_refused() {
    for ip in [
        "::",
        "::1",
        "fe80::1",
        "fe70::1", // unassigned fe00::/8 remainder
        "fec0::1", // deprecated site-local (RFC 3879) — dead space
        "fc00::1",
        "fd12:3456:789a::1",
        "ff02::1",
        "ff05::2:2",
        "::ffff:10.0.0.1",    // v4-mapped private — judged by the EMBEDDED v4
        "::ffff:192.168.0.1",
        "::ffff:127.0.0.1",
        "64:ff9b::c0a8:101",  // NAT64 → 192.168.1.1
        "64:ff9b::a00:1",     // NAT64 → 10.0.0.1
    ] {
        assert!(bogon_destination_reason(ip).is_some(), "{} must be a bogon", ip);
    }
    for ip in [
        "2606:4700::1111",
        "2001:db8::1",
        "::ffff:8.8.8.8",     // v4-mapped public
        "64:ff9b::808:808",   // NAT64 → 8.8.8.8
    ] {
        assert!(
            bogon_destination_reason(ip).is_none(),
            "{} must NOT be a bogon",
            ip
        );
    }
}

#[test]
fn bogon_gate_fails_closed_on_unparseable_input() {
    // these should never reach the classifier (valid_ipv4/valid_ipv6 run
    // first in allow_pair) — if they ever do, the classifier must refuse
    assert_eq!(bogon_destination_reason("999.1.1.1"), Some("unparseable address"));
    assert_eq!(bogon_destination_reason("192.168.1.256"), Some("unparseable address"));
    assert_eq!(bogon_destination_reason("gg::hh"), Some("unparseable address"));
    assert_eq!(bogon_destination_reason(""), Some("unparseable address"));
}

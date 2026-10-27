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
    let last = 253 - 63 * 3 - 3 - 1;
    let name = format!("{}.{}.{}.{}.{}", "x".repeat(63), "x".repeat(63), "x".repeat(63), "x".repeat(last), "com");
    // rebuild to match python: ".".join(["x"*63]*3) + "." + "x"*(253-63*3-3-1)
    let name_py = format!("{}.{}.{}.{}", "x".repeat(63), "x".repeat(63), "x".repeat(63), "x".repeat(253 - 63 * 3 - 3 - 1));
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
    assert_eq!(valid_ipv4_or_cidr("192.0.2.10"), Some("192.0.2.10/32".to_string()));
    assert_eq!(valid_ipv4_or_cidr("198.51.100.0/24"), Some("198.51.100.0/24".to_string()));
    // host bits masked (strict=False)
    assert_eq!(valid_ipv4_or_cidr("198.51.100.77/24"), Some("198.51.100.0/24".to_string()));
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

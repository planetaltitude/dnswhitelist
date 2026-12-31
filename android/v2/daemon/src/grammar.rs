//! Input-grammar helpers — Rust port of the python daemon's trust-boundary
//! validators (dns_whitelist_daemon_android.py:165-300 + whitelist.py).
//! Parity tests in tests/grammar.rs transcribe the python suites.

/// Single-line, size-bounded log message (parity: sanitize_log_message).
pub fn sanitize_log_message(msg: &str, max_length: usize) -> String {
    let mut text: String = msg.split_whitespace().collect::<Vec<_>>().join(" ");
    if text.chars().count() > max_length {
        let cut: String = text.chars().take(max_length - 3).collect();
        text = format!("{}...", cut);
    }
    text
}

/// Suffix match: exact or subdomain of a whitelisted base
/// (case-insensitive). Parity: domain_in_whitelist.
pub fn domain_in_whitelist(domain: &str, whitelist: &std::collections::HashSet<String>) -> bool {
    whitelist_base_of(domain, whitelist).is_some()
}

/// The whitelist BASE that covers `domain` (the matched entry itself,
/// not the queried name): provenance for the pair-retention sweep —
/// a pair survives a whitelist swap only if its BASE is still listed
/// (a subdomain rename must not keep a dead base's pairs alive).
pub fn whitelist_base_of<'a>(
    domain: &str,
    whitelist: &'a std::collections::HashSet<String>,
) -> Option<&'a String> {
    let d = domain.to_lowercase();
    whitelist
        .iter()
        .find(|base| d == **base || d.ends_with(&format!(".{}", base)))
}

/// Hostname grammar (RFC 1123): letters, digits, hyphen, dot; underscore
/// kept for DNS-SD. Anything else must never reach logs (log poisoning)
/// or the firewall (argv injection).
fn qname_char_allowed(c: char) -> bool {
    c.is_ascii_lowercase() || c.is_ascii_digit() || c == '.' || c == '-' || c == '_'
}

/// True if qname contains only hostname characters and sane lengths.
pub fn qname_is_safe(qname: &str) -> bool {
    if qname.is_empty() || qname.chars().count() > 253 {
        return false;
    }
    if !qname.chars().all(qname_char_allowed) {
        return false;
    }
    if qname.contains("..") || qname.starts_with('.') {
        return false;
    }
    for label in qname.split('.') {
        if label.chars().count() > 63 {
            return false;
        }
        if label.starts_with('-') || label.ends_with('-') {
            return false;
        }
    }
    true
}

/// Strict canonical v6 check for anything entering an ip6tables command.
/// Parity: valid_ipv6 — `str(IPv6Address(v)) == v` semantics: the parsed
/// canonical form must equal the input (rejects uppercase "2001:DB8::1",
/// leading zeros "2001:0db8::1", scoped "fe80::1%eth0", and bare v4).
/// Both languages keep the RFC5952 v4-mapped dotted form
/// ("::ffff:1.2.3.4" roundtrips ✓).
pub fn valid_ipv6(value: &str) -> bool {
    match value.parse::<std::net::Ipv6Addr>() {
        Ok(a) => a.to_string() == value,
        Err(_) => false,
    }
}

/// Single v6 IP or CIDR; normalizes to the exact string ip6tables
/// expects. Parity: valid_ipv6_or_cidr — `str(ip_network(v,
/// strict=False))`. Returns the canonical network string ("::1/128"
/// for hosts, host bits masked for prefixes).
pub fn valid_ipv6_or_cidr(value: &str) -> Option<String> {
    let (addr_part, prefix_part) = match value.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (value, None),
    };
    if !valid_ipv6(addr_part) {
        return None;
    }
    let prefix = match prefix_part {
        None => 128,
        Some(p) => {
            // python ip_network accepts only int prefixes 0..128
            match p.parse::<u8>() {
                Ok(n) if n <= 128 => n,
                _ => return None,
            }
        }
    };
    let addr: std::net::Ipv6Addr = addr_part.parse().unwrap();
    let bits = u128::from_be_bytes(addr.octets());
    let mask = if prefix == 0 {
        0u128
    } else {
        u128::MAX << (128 - prefix as u32)
    };
    let net = std::net::Ipv6Addr::from((bits & mask).to_be_bytes());
    Some(format!(
        "{}{}",
        net,
        if prefix_part.is_none() {
            "/128".to_string()
        } else {
            format!("/{}", prefix)
        }
    ))
}

/// Strict dotted-quad check for anything entering an iptables command.
/// Parity: valid_ipv4 — `str(IPv4Address(v)) == v` semantics: the parsed
/// canonical form must equal the input (rejects "0x7f.0.0.1",
/// "1.2.3.4/24", octal forms, and leading zeros like "01.2.3.4").
pub fn valid_ipv4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    parts.iter().all(|p| {
        // decimal only, 1-3 chars, no leading zeros unless "0"
        if p.is_empty() || p.len() > 3 || !p.chars().all(|c| c.is_ascii_digit()) {
            return false;
        }
        if p.len() > 1 && p.starts_with('0') {
            return false;
        }
        p.parse::<u16>().map(|n| n <= 255).unwrap_or(false)
    })
}

/// THE BOGON GATE for DNS-LEARNED pair destinations ONLY: a DNS answer
/// must never earn a FORWARD hole into private space. A poisoned or
/// hostile upstream (the whitelist's trust anchor — see
/// upstream::query_upstream) — or even a whitelisted zone that
/// legitimately publishes private addresses — would otherwise route
/// tether clients at the phone's upstream LAN, the phone's own
/// services, or co-located private infrastructure. Static IP-grant
/// entries stay deliberately UNFILTERED: the user typed them, which is
/// consent DNS can never imply. Fail-closed: an address that fails to
/// parse here is treated as a bogon. v4-mapped (::ffff:) and NAT64
/// (64:ff9b::) forms are judged by their EMBEDDED v4 — that is the
/// plane the pair's rules would land on.
pub fn bogon_destination_reason(ip: &str) -> Option<&'static str> {
    if ip.contains(':') {
        let Ok(a) = ip.parse::<std::net::Ipv6Addr>() else {
            return Some("unparseable address");
        };
        bogon_v6_reason(&a.octets())
    } else {
        let Ok(a) = ip.parse::<std::net::Ipv4Addr>() else {
            return Some("unparseable address");
        };
        bogon_v4_reason(a.octets())
    }
}

fn bogon_v4_reason(o: [u8; 4]) -> Option<&'static str> {
    match o {
        [0, ..] => Some("this-network 0.0.0.0/8"),
        [10, ..] => Some("RFC1918 private 10/8"),
        [127, ..] => Some("loopback 127/8"),
        [100, n, ..] if (64..=127).contains(&n) => Some("shared/CGNAT 100.64/10"),
        [169, 254, ..] => Some("link-local 169.254/16"),
        [172, n, ..] if (16..=31).contains(&n) => Some("RFC1918 private 172.16/12"),
        [192, 168, ..] => Some("RFC1918 private 192.168/16"),
        [224..=239, ..] => Some("multicast 224/4"),
        [240..=255, ..] => Some("reserved 240/4"),
        _ => None,
    }
}

fn bogon_v6_reason(o: &[u8; 16]) -> Option<&'static str> {
    if *o == [0u8; 16] {
        return Some("unspecified ::");
    }
    if o[..15] == [0u8; 15] && o[15] == 1 {
        return Some("loopback ::1");
    }
    if o[..10] == [0u8; 10] && o[10] == 0xff && o[11] == 0xff {
        // ::ffff:a.b.c.d — judge the embedded v4
        return bogon_v4_reason([o[12], o[13], o[14], o[15]]);
    }
    if o[0] == 0
        && o[1] == 0x64
        && o[2] == 0xff
        && o[3] == 0x9b
        && o[4..12] == [0u8; 8]
    {
        // 64:ff9b::/96 NAT64 — judge the embedded v4
        return bogon_v4_reason([o[12], o[13], o[14], o[15]]);
    }
    if o[0] == 0xff {
        return Some("multicast ff00::/8");
    }
    if o[0] == 0xfe {
        // fe00::/8 covers link-local (fe80::/10), deprecated site-local
        // (fec0::/10) and the unassigned remainder — all dead/unroutable
        return Some("link/site-local fe00::/8");
    }
    if (o[0] & 0xfe) == 0xfc {
        return Some("ULA fc00::/7");
    }
    None
}

/// Single IP or CIDR; normalizes to the exact string iptables expects.
/// Parity: valid_ipv4_or_cidr — `str(ip_network(v, strict=False))`.
/// Returns the canonical network string ("a.b.c.d/32" for hosts).
pub fn valid_ipv4_or_cidr(value: &str) -> Option<String> {
    let (addr_part, prefix_part) = match value.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (value, None),
    };
    if !valid_ipv4(addr_part) {
        return None;
    }
    let prefix = match prefix_part {
        None => 32,
        Some(p) => {
            // python ip_network accepts only int prefixes 0..32
            match p.parse::<u8>() {
                Ok(n) if n <= 32 => n as u32,
                _ => return None,
            }
        }
    };
    // canonical host form: python str() prints the network address with
    // /prefix; for strict=False the host bits are masked off.
    let octets: Vec<u8> = addr_part
        .split('.')
        .map(|o| o.parse::<u8>().unwrap())
        .collect();
    let addr = u32::from_be_bytes([octets[0], octets[1], octets[2], octets[3]]);
    let mask = if prefix == 0 {
        0u32
    } else {
        u32::MAX << (32 - prefix)
    };
    let net = addr & mask;
    let b = net.to_be_bytes();
    Some(format!(
        "{}.{}.{}.{}{}",
        b[0],
        b[1],
        b[2],
        b[3],
        if prefix_part.is_none() {
            "/32".to_string()
        } else {
            format!("/{}", prefix)
        }
    ))
}

/// Load a per-proto IP whitelist file (linux organization). Every entry
/// validated as IP/CIDR; invalid entries are skipped and reported.
/// Returns the set of normalized networks.
pub fn load_ip_list_lines(text: &str) -> (std::collections::HashSet<String>, Vec<String>) {
    let mut nets = std::collections::HashSet::new();
    let mut rejected = Vec::new();
    for line in text.lines() {
        let entry = line.trim();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        match valid_ipv4_or_cidr(entry) {
            Some(n) => {
                nets.insert(n);
            }
            None => rejected.push(sanitize_log_message(entry, 128)),
        }
    }
    (nets, rejected)
}

/// Load whitelist domains: validated with qname_is_safe, lowercased,
/// trailing dot stripped; invalid entries skipped and reported.
pub fn load_whitelist_lines(text: &str) -> (std::collections::HashSet<String>, Vec<String>) {
    let mut domains = std::collections::HashSet::new();
    let mut rejected = Vec::new();
    for line in text.lines() {
        let entry = line.trim().to_lowercase();
        if entry.is_empty() || entry.starts_with('#') {
            continue;
        }
        let entry = entry.trim_end_matches('.').to_string();
        if qname_is_safe(&entry) {
            domains.insert(entry);
        } else {
            rejected.push(sanitize_log_message(&entry, 128));
        }
    }
    (domains, rejected)
}

/// Canonicalize a domain list for signing/handoff (FLOWS.md contract):
/// sorted case-insensitive, unique, LF endings, no trailing blank line.
pub fn canonical_domain_list(domains: &std::collections::HashSet<String>) -> String {
    let mut sorted: Vec<&String> = domains.iter().collect();
    sorted.sort_by_key(|d| d.to_lowercase());
    sorted
        .iter()
        .map(|d| d.as_str())
        .collect::<Vec<_>>()
        .join("\n")
        + if sorted.is_empty() { "" } else { "\n" }
}

/// Gateway from a TETHER_SUBNETS entry ("10.231.221.198/24" — interface
/// address form; network-address form yields the wrong gateway).
pub fn gateway_from_subnet(subnet: &str) -> String {
    subnet.split('/').next().unwrap_or("").to_string()
}

/// Parse the daemon_enabled flag body: "on"/"off" (trimmed,
/// case-insensitive). Anything else = None (the caller treats garbage
/// as disabled — fail-closed: a malformed flag file must never leave
/// the firewall running).
pub fn parse_enabled_flag(body: &str) -> Option<bool> {
    match body.trim().to_ascii_lowercase().as_str() {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

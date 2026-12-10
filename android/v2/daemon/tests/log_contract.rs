//! Log-contract test — ties the daemon's raw-block line format to the
//! app's parsers via ONE shared fixture file
//! (`tests/fixtures/raw_block_lines.txt`).
//!
//! Regression being guarded: ab209ae (Nov 2026) changed the emitted line
//! from `[-] Raw block: src -> dst` to `[-] Raw block (<tap>): src ->
//! dst` without touching the app's LogParser regex — the IPs page then
//! parsed ZERO lines (silently) while the Logs page kept showing them.
//! With this test, a format change fails HERE and forces the fixture +
//! app parser to move together.
//!
//! std-only (no regex crate): the app-parseable shape is validated
//! structurally — `[-] <tag>(<tap>)?: <ipv4> -> <ipv4>` — mirroring what
//! LogParser accepts (minus its optional :port tolerance).

use dns_whitelist_daemon::nflog::parse_nfulnl_packet;
use dns_whitelist_daemon::nflog_consumer::format_block_line;
use std::collections::HashSet;

fn fixture_lines() -> Vec<String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/raw_block_lines.txt"
    );
    let text = std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("contract fixture unreadable ({}): {}", path, e));
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(String::from)
        .collect()
}

/// The app parses `<ipv4>(:port)?` endpoints — assert each fixture line
/// carries exactly that shape, so a fixture edit can't rot into a shape
/// the app's LogParser rejects (the other half of the contract).
fn assert_app_parseable_shape(line: &str) {
    let body = line
        .trim_start_matches(|c| c != '[')
        .strip_prefix("[-] ")
        .or_else(|| line.trim_start_matches(|c| c != '[').strip_prefix("[.] "))
        .unwrap_or_else(|| panic!("fixture line lacks '[-]'/'[.]' prefix: {}", line));
    let (tagged, rest) = body
        .split_once(':')
        .unwrap_or_else(|| panic!("fixture line lacks ':' separator: {}", line));
    // tagged = "Raw block (raw53)" | "Raw block (?)" | "Flow (conntrack)" ...
    assert!(
        tagged.starts_with("Raw block")
            || tagged.starts_with("Tail reject")
            || tagged.starts_with("Flow"),
        "fixture line has unexpected tag: {}",
        line
    );
    if tagged.contains('(') {
        assert!(
            tagged.ends_with(')'),
            "fixture line tap parens unbalanced: {}",
            line
        );
    }
    let (src, dst) = rest
        .split_once("->")
        .unwrap_or_else(|| panic!("fixture line lacks ' -> ': {}", line));
    for (which, tok) in [("src", src.trim()), ("dst", dst.trim())] {
        let ip = tok.split(':').next().unwrap(); // strip optional :port
        let octets: Vec<_> = ip.split('.').collect();
        assert!(
            octets.len() == 4
                && octets.iter().all(|o| !o.is_empty()
                    && o.len() <= 3
                    && o.bytes().all(|b| b.is_ascii_digit())
                    && o.parse::<u8>().is_ok()),
            "fixture line {} endpoint not dotted-quad {}: {}",
            which,
            ip,
            line
        );
    }
}

#[test]
fn contract_fixture_is_wellformed() {
    let lines = fixture_lines();
    assert!(
        lines.len() >= 2,
        "contract fixture must carry >= 2 shapes (legacy + current)"
    );
    for l in &lines {
        assert_app_parseable_shape(l);
    }
    // every shape distinct — a copy-paste dupe would hide a format drift
    let uniq: HashSet<_> = lines.iter().collect();
    assert_eq!(uniq.len(), lines.len(), "duplicate fixture lines");
}

#[test]
fn emitted_line_is_in_the_contract() {
    // What the daemon ACTUALLY formats must be EXACTLY a fixture line —
    // a new shape fails here before it ships and silently breaks the app.
    let line = format_block_line(None, "10.144.21.188", "8.8.8.8");
    assert!(
        fixture_lines().contains(&line),
        "daemon emits a line absent from the log contract: {:?}",
        line
    );
}

#[test]
fn emitted_line_with_prefix_is_in_the_contract() {
    // dst per tap mirrors the fixture (raw53/in/dot853 probe the same
    // resolver family; tail documents the 185.199.x github incident)
    for (prefix, dst) in [
        ("raw53", "8.8.8.8"),
        ("in", "10.64.0.1"),
        ("dot853", "8.8.8.8"),
        ("tail", "185.199.108.153"),
    ] {
        let line = format_block_line(Some(prefix), "10.144.21.188", dst);
        assert!(
            fixture_lines().contains(&line),
            "daemon emits a line absent from the log contract: {:?}",
            line
        );
    }
}

#[test]
fn emitted_line_conntrack_is_in_the_contract() {
    // the conntrack-poll plane emits through the same contract with the
    // tap name 'conntrack' (conntrack_poll::run_conntrack_poll formats
    // it directly) — the fixture pins the exact shape.
    let line = "[-] Raw block (conntrack): 172.18.175.128 -> 151.101.3.42".to_string();
    assert!(
        fixture_lines().contains(&line),
        "conntrack tap line absent from the log contract: {:?}",
        line
    );
    assert_app_parseable_shape(&line);
}

#[test]
fn frame_to_line_end_to_end() {
    // full pipeline: synthetic kernel frame → parse → format → contract.
    // Frame builder mirrors tests/nflog.rs (device-captured shape:
    // host-endian netlink, nested TLVs, IPs in nested TLV1, no L4 payload).
    fn nla(t: u16, val: &[u8], nested: bool) -> Vec<u8> {
        let atype = t | if nested { 0x8000 } else { 0 };
        let mut b = Vec::new();
        b.extend_from_slice(&((4 + val.len()) as u16).to_le_bytes());
        b.extend_from_slice(&atype.to_le_bytes());
        b.extend_from_slice(val);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }
    fn inet_aton(ip: &str) -> Vec<u8> {
        ip.split('.').map(|p| p.parse::<u8>().unwrap()).collect()
    }
    fn frame(src: &str, dst: &str) -> Vec<u8> {
        let inner = {
            let mut b = nla(1, &inet_aton(src), false);
            b.extend(&nla(2, &inet_aton(dst), false));
            b
        };
        let ident = nla(1, &nla(1, &inner, true), true);
        let mut nl = Vec::new();
        nl.extend_from_slice(&0u32.to_le_bytes()); // len placeholder
        nl.extend_from_slice(&0x0100u16.to_le_bytes());
        nl.extend_from_slice(&5u16.to_le_bytes());
        nl.extend_from_slice(&1u32.to_le_bytes());
        nl.extend_from_slice(&0u32.to_le_bytes());
        nl.push(2); // nfgenmsg family = AF_INET
        nl.push(0);
        nl.extend_from_slice(&0u16.to_le_bytes()); // res_id=0 (this device)
        nl.extend_from_slice(&ident);
        let len = (nl.len() as u32).to_le_bytes();
        nl[0] = len[0];
        nl[1] = len[1];
        nl[2] = len[2];
        nl[3] = len[3];
        nl
    }

    let raw = frame("10.144.21.188", "8.8.8.8");
    let parsed = parse_nfulnl_packet(&raw).expect("frame must parse");
    let line = format_block_line(parsed.prefix.as_deref(), &parsed.src, &parsed.dst);
    assert_eq!(line, "[-] Raw block (?): 10.144.21.188 -> 8.8.8.8");
    assert!(
        fixture_lines().contains(&line),
        "frame→line output drifted from the contract: {:?}",
        line
    );
}

//! Parity tests for nflog — transcribed from android/test_daemon_logic.py
//! NflogParserTests + NflogHardeningTests. The frame builder mirrors the
//! REAL device kernel format (captured 2026-10-26): host-endian netlink,
//! 3-level nested TLVs, IPs in nested TLV1, no L4 payload attribute.

use dns_whitelist_daemon::nflog::parse_nfulnl_packet;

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

/// Build a frame exactly like the device kernel emits.
fn frame(src: &str, dst: &str) -> Vec<u8> {
    // 3-level nesting as the kernel emits: outer TLV1|N -> TLV1|N ->
    // plain {1: src, 2: dst}
    let inner = {
        let mut b = nla(1, &inet_aton(src), false);
        b.extend(&nla(2, &inet_aton(dst), false));
        b
    };
    let ident = nla(1, &nla(1, &inner, true), true);
    let meta_inner = {
        let mut b = nla(1, &[1], false);
        b.extend(&nla(4, &0x48u16.to_be_bytes(), true));
        b
    };
    let meta = nla(2, &meta_inner, true);
    let mut body = ident.clone();
    body.extend(&meta);
    body.extend(&nla(12, &[0, 0, 0, 0], false));
    body.extend(&nla(3, &[0x00, 0x01, 0x88, 0x00], false));
    body.extend(&nla(7, &[0x00, 0x00, 0x00, 0x1e], false));
    let mut nl = Vec::new();
    // =IHHII at offset 0: len placeholder, type 0x0100, flags 5, seq 1, pid 0
    nl.extend_from_slice(&0u32.to_le_bytes());
    nl.extend_from_slice(&0x0100u16.to_le_bytes());
    nl.extend_from_slice(&5u16.to_le_bytes());
    nl.extend_from_slice(&1u32.to_le_bytes());
    nl.extend_from_slice(&0u32.to_le_bytes());
    // nfgenmsg: family=2 (AF_INET), version=0, res_id=0 (2 bytes)
    nl.push(2);
    nl.push(0);
    nl.extend_from_slice(&0u16.to_le_bytes());
    nl.extend_from_slice(&body);
    // patch nl_len
    let len = (nl.len() as u32).to_le_bytes();
    nl[0] = len[0];
    nl[1] = len[1];
    nl[2] = len[2];
    nl[3] = len[3];
    nl
}

// --- NflogParserTests ---

#[test]
fn test_parses_ips() {
    let raw = frame("10.144.21.188", "8.8.8.8");
    let parsed = parse_nfulnl_packet(&raw).unwrap();
    assert_eq!(parsed.src, "10.144.21.188");
    assert_eq!(parsed.dst, "8.8.8.8");
}

#[test]
fn test_frame_with_zero_res_id() {
    // On-device frames carry res_id=0 regardless of NFLOG group: the group
    // cannot be gated at parse time — group-bound rules are the only filter.
    let raw = frame("10.144.21.188", "8.8.8.8");
    assert!(parse_nfulnl_packet(&raw).is_some());
}

#[test]
fn test_rejects_non_ipv4_family() {
    let mut raw = frame("10.144.21.188", "8.8.8.8");
    raw[16] = 10; // nfgenmsg family = AF_NETLINK, not AF_INET
    assert!(parse_nfulnl_packet(&raw).is_none());
}

#[test]
fn test_truncated_header() {
    for n in 0..20 {
        assert!(parse_nfulnl_packet(&vec![0u8; n]).is_none());
    }
}

#[test]
fn test_garbage_no_crash() {
    for junk in [vec![], vec![0u8], vec![0xffu8; 32]] {
        assert!(parse_nfulnl_packet(&junk).is_none());
    }
}

// --- NflogHardeningTests ---

#[test]
fn test_nl_len_lies_short() {
    let mut raw = frame("10.0.0.1", "2.3.4.5");
    let short = 8u32.to_le_bytes();
    raw[0] = short[0];
    raw[1] = short[1];
    raw[2] = short[2];
    raw[3] = short[3];
    assert!(parse_nfulnl_packet(&raw).is_none());
}

#[test]
fn test_nl_len_lies_long() {
    let mut raw = frame("10.0.0.1", "2.3.4.5");
    let long = 100000u32.to_le_bytes();
    raw[0] = long[0];
    raw[1] = long[1];
    raw[2] = long[2];
    raw[3] = long[3];
    assert!(parse_nfulnl_packet(&raw).is_none());
}

#[test]
fn test_tlv_len_overflow() {
    let mut raw = frame("10.0.0.1", "2.3.4.5");
    // inner TLV claims huge len — must not panic; walk must terminate
    raw[20] = 60000u16.to_le_bytes()[0];
    raw[21] = 60000u16.to_le_bytes()[1];
    raw[22] = 0x8001u16.to_le_bytes()[0];
    raw[23] = 0x8001u16.to_le_bytes()[1];
    let _ = parse_nfulnl_packet(&raw);
}

#[test]
fn test_fuzz_never_panics() {
    // python: 3000 deterministic random frames must never raise
    let mut state: u64 = 42;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (state >> 33) as u8
    };
    for _ in 0..3000 {
        let n = (next() as usize) % 301;
        let raw: Vec<u8> = (0..n).map(|_| next()).collect();
        let _ = parse_nfulnl_packet(&raw); // must not panic
    }
}

#[test]
fn test_parses_prefix_tlv() {
    // real frames from the prefixed rules carry NFULA_PREFIX (TLV 10):
    // NUL-terminated "raw53"/"tail" text at the top level
    let mut raw = frame("10.98.195.49", "185.199.108.215");
    let prefix = b"tail\0";
    let tlv = nla(10, prefix, false);
    // splice the TLV INSIDE the netlink length (the parser reads
    // raw[20..nl_len]) — patch nl_len to cover it
    raw.extend_from_slice(&tlv);
    let new_len = (raw.len() as u32).to_le_bytes();
    raw[0] = new_len[0];
    raw[1] = new_len[1];
    raw[2] = new_len[2];
    raw[3] = new_len[3];
    let parsed = parse_nfulnl_packet(&raw).unwrap();
    assert_eq!(parsed.prefix.as_deref(), Some("tail"));
}

#[test]
fn test_prefix_absent_is_none() {
    let parsed = parse_nfulnl_packet(&frame("10.0.0.1", "10.0.0.2")).unwrap();
    assert_eq!(parsed.prefix, None);
}

//! Regression vectors for the fuzzer's findings (fuzz/ — run with
//! `cargo +nightly fuzz run <target>`; see fuzz/README.md). Each test
//! asserts the parsers REJECT the hostile input — the pre-fix behavior
//! was a panic, i.e. a daemon crash on bytes a tether client or a
//! corrupted handoff file can produce.

use dns_whitelist_daemon::nflog_consumer::parse_ct_event;
use dns_whitelist_daemon::signed_files;

/// the fuzz_nflog_frames crash (crash-b429b33d…): a CTNETLINK-shaped
/// frame whose nlmsghdr length is 1 — the old `raw[20..nl_len]` body
/// slice was a REVERSED range (panic: "slice index starts at 20 but
/// ends at 1"). The guard now requires nl_len >= 20.
#[test]
fn ct_event_short_nl_len_rejected() {
    let raw: &[u8] = &[
        0x01, 0x00, 0x00, 0x00, // nl_len = 1 (bogus: must cover 16+4)
        0x10, 0x01, // nlmsg_type = 0x0110 → subsys 1 (CTNETLINK)
        0x00, 0xda, // flags
        0xda, 0xda, 0xda, 0xda, // seq
        0xda, 0xda, 0xda, 0xda, // pid
        0xda, 0xda, 0xda, 0xda, 0xda, // nfgenmsg + start of attrs
    ];
    assert_eq!(raw.len(), 21);
    assert!(parse_ct_event(raw).is_none());
}

/// the fuzz_signed_files crash (crash-da39a3ee… = the EMPTY input):
/// the pubkey scanners' `0..=max` loops indexed `raw[0]`/`raw[i..i+65]`
/// on blobs shorter than a 65-byte uncompressed point. Short blobs
/// can't contain a point — the parsers now return None.
#[test]
fn short_pubkey_blobs_rejected() {
    let empty: &[u8] = &[];
    // b64_decode("") = Some(vec![]) — an empty payload is VALID base64;
    // the downstream scanners reject the empty blob instead
    assert_eq!(signed_files::b64_decode("").as_deref(), Some(&[][..]));
    assert!(signed_files::parse_pubkey_v2(empty).is_none());
    assert!(signed_files::parse_pubkey_file(empty).is_none());
    assert!(signed_files::parse_pubkey(empty).is_none());
    // 64 bytes: one byte short of the point length — the old loop's
    // `raw[i..i + 65]` sliced one past the end
    let almost: Vec<u8> = vec![0x04; 64];
    assert!(signed_files::parse_pubkey(&almost).is_none());
    assert!(signed_files::parse_pubkey_file(&almost).is_none());
}

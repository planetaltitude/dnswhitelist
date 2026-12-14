#![no_main]

// Fuzz the signed-file parsing primitives — the bytes an attacker
// controls on the handoff path (a compromised app process writes
// handoff files; the daemon parses/verifies them). The crypto
// verification itself needs pinned keys, but the PARSERS must reject
// malformed bytes without panicking: b64_decode, parse_pubkey_v2,
// parse_pubkey_file, parse_pubkey. All safe Rust — see the unsafe
// policy in lib.rs.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // lossy-UTF8 view: the on-disk files are text-framed
    let text = String::from_utf8_lossy(data);
    let _ = dns_whitelist_daemon::signed_files::b64_decode(&text);
    let _ = dns_whitelist_daemon::signed_files::parse_pubkey_v2(data);
    let _ = dns_whitelist_daemon::signed_files::parse_pubkey_file(data);
    let _ = dns_whitelist_daemon::signed_files::parse_pubkey(data);
});

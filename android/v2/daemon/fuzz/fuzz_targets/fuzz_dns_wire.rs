#![no_main]

// Fuzz the DNS wire-format parsers with arbitrary bytes — the attack
// surface is every datagram the daemon reads: tether-client queries
// (parse_query) and upstream responses (extract_valid_ips_from_wire,
// strip_aaaa_answers, response_matches_query). All safe Rust — a
// finding here is a panic/OOM/hang in a reject path, not memory
// unsafety (see the unsafe policy in lib.rs).

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // queries: name decompression edge cases, RR boundary walks
    let _ = dns_whitelist_daemon::dns_wire::parse_query(data);
    // upstream responses: label/pointer loops, truncated RRs
    let _ = dns_whitelist_daemon::dns_wire::extract_valid_ips_from_wire(data);
    let stripped = dns_whitelist_daemon::dns_wire::strip_aaaa_answers(data);
    // the stripped bytes feed back into the response parser
    let _ = dns_whitelist_daemon::dns_wire::extract_valid_ips_from_wire(&stripped);
    // a response can never legitimately BE its own query, but the
    // parser must say so without panicking
    let _ = dns_whitelist_daemon::dns_wire::response_matches_query(data, 0, data);
});

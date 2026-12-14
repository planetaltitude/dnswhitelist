#![no_main]

// Fuzz the netlink frame readers with arbitrary bytes — the NFLOG
// TLV walk (parse_nfulnl_packet: nested-attribute recursion with the
// IP-identity extraction) and the ctnetlink event reader
// (parse_ct_event). The inputs are kernel-produced frames in
// production, but the readers must reject malformed/truncated/hostile
// bytes without panicking. All safe Rust — see the unsafe policy in
// lib.rs.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = dns_whitelist_daemon::nflog::parse_nfulnl_packet(data);
    let _ = dns_whitelist_daemon::nflog_consumer::parse_ct_event(data);
});

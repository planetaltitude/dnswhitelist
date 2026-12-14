#![no_main]

// Fuzz the AF_PACKET mirror-frame parser (tapmirror::parse_frame) —
// the bytes on the wire come from the tether segment (client-controlled
// ethernet/IP headers). Must reject short/malformed/non-IPv4 frames
// without panicking. All safe Rust — see the unsafe policy in lib.rs.

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let frame = dns_whitelist_daemon::tapmirror::parse_frame(data);
    // the contract formatter must accept everything the parser emits
    if let Some(f) = frame {
        let _ = dns_whitelist_daemon::tapmirror::format_tee_line(&f);
    }
});

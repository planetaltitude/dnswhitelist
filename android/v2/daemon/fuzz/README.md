# Fuzz harness

libFuzzer targets over the daemon's untrusted-input parsers — all safe
Rust code (see the unsafe policy in `../src/lib.rs`); a finding is a
panic/OOM/hang in a reject path, i.e. a daemon crash on hostile bytes,
not memory unsafety.

| target | surface |
|---|---|
| `fuzz_dns_wire` | DNS wire: client queries (`parse_query`) + upstream responses (`extract_valid_ips_from_wire`, `strip_aaaa_answers`, `response_matches_query`) |
| `fuzz_nflog_frames` | kernel frame readers: the NFLOG TLV walk (`parse_nfulnl_packet`) + the ctnetlink event reader (`parse_ct_event`) |
| `fuzz_tapmirror` | the AF_PACKET mirror-frame parser (`parse_frame` — tether-client-controlled bytes) |
| `fuzz_signed_files` | the handoff-file parsers (`b64_decode`, `parse_pubkey_v2`, `parse_pubkey_file`, `parse_pubkey`) |

Run (needs nightly — the crate's rust-toolchain.toml pins 1.98.1, so
set the toolchain explicitly):

```bash
cd android/v2/daemon
RUSTUP_TOOLCHAIN=nightly cargo fuzz run fuzz_dns_wire  -- -rss_limit_mb=1024 -timeout=10 -max_total_time=90
```

`--sanitizer address` (the default here) + the fixed buffers are the
point: a parser that reads past a reject returns None, one that
doesn't crashes with a reproducing input in `fuzz/artifacts/` — every
crash becomes a vector in `../tests/fuzz_regressions.rs` (the two
original findings: a reversed `raw[20..nl_len]` slice on a bogus
nlmsghdr length, and the pubkey scanners indexing past short blobs).

The pinned toolchain does NOT fuzz (no -Zsanitizer on stable); fuzzing
runs on nightly and never ships — the shipped binary is always the
pinned-toolchain reproducible build.

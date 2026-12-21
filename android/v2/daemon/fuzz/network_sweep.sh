#!/bin/sh
# The network fuzzer sweep: the three network-surface targets, 30 min
# each, sequential (the file-parser target fuzz_signed_files is NOT in
# this sweep — run it separately). Needs nightly (the pinned 1.98.1
# toolchain does not fuzz — see README.md); cargo-fuzz must be on PATH
# (it lives in ~/.cargo/bin). Full output goes to the terminal —
# redirect to a file for long runs; crash artifacts land in
# fuzz/artifacts/<target>/ and become vectors in
# ../tests/fuzz_regressions.rs.
RUSTUP_TOOLCHAIN=nightly ~/.cargo/bin/cargo fuzz run fuzz_dns_wire     -- -rss_limit_mb=1024 -timeout=10 -max_total_time=1800
RUSTUP_TOOLCHAIN=nightly ~/.cargo/bin/cargo fuzz run fuzz_nflog_frames -- -rss_limit_mb=1024 -timeout=10 -max_total_time=1800
RUSTUP_TOOLCHAIN=nightly ~/.cargo/bin/cargo fuzz run fuzz_tapmirror    -- -- -rss_limit_mb=1024 -timeout=10 -max_total_time=1800

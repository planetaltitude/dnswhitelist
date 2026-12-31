#!/usr/bin/env bash
# daemon-repro-check.sh — the LOCAL twin of .github/workflows/daemon-repro.yml:
# rebuild the Rust daemon from source with the deterministic flags
# (build-daemon.sh) and compare against the COMMITTED jniLibs binary.
#
# Byte-identity requires the desktop NDK path (rustc pinned by
# rust-toolchain.toml + the same NDK version CI uses — see the
# workflow's ndk-version input). Termux on-device builds are functional
# but NOT reproducible-bytes (different std) — run this on a desktop.
#
# Usage: scripts/daemon-repro-check.sh   (exit 0 = byte-identical)
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DAEMON_DIR="$REPO_ROOT/android/v2/daemon"
COMMITTED="$REPO_ROOT/android/v2/app/app/src/main/jniLibs/arm64-v8a/libdnsdaemon.so"

[ -f "$COMMITTED" ] || { echo "[!] committed binary missing: $COMMITTED" >&2; exit 1; }
command -v cargo >/dev/null 2>&1 || { echo "[!] cargo missing (desktop path only)" >&2; exit 1; }

echo "[*] Rebuilding the daemon from source (deterministic flags)..."
( cd "$DAEMON_DIR" && ./build-daemon.sh )

FRESH="$DAEMON_DIR/target/aarch64-linux-android/release/dns_whitelist_daemon"
[ -f "$FRESH" ] || { echo "[!] build produced no binary" >&2; exit 1; }

CSHA="$(sha256sum "$COMMITTED" | cut -d' ' -f1)"
FSHA="$(sha256sum "$FRESH" | cut -d' ' -f1)"
echo "committed: $CSHA"
echo "rebuilt:   $FSHA"
if [ "$CSHA" != "$FSHA" ]; then
    echo "[!] MISMATCH — the committed jniLibs binary is not this source's build."
    echo "    Rebuild on a desktop (build-daemon.sh), refresh jniLibs, commit."
    echo "    (A Termux-built committed binary cannot match — different std.)"
    exit 1
fi
echo "[+] OK: committed binary == rebuilt-from-source"

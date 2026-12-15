#!/usr/bin/env bash
#
# Cross-compile the Rust daemon for the phone (aarch64-linux-android,
# bionic). Platform-aware; invoked automatically by the app build
# (android/v2/app copy-daemon.gradle → preBuild), but runnable by hand:
#
#   ./build-daemon.sh
#
# - Termux/on-device: termux's rust ships the aarch64-linux-android std
#   and links bionic natively via the termux toolchain — plain cargo
#   build, no NDK needed (TOOLCHAIN_INSTALLED.md).
# - Linux/desktop (incl. the F-Droid buildserver): NDK cross-compile.
#   The linker is the NDK's minSdk-level clang wrapper
#   (aarch64-linux-android24-clang — minSdk 24) plus llvm-ar. Needs
#   `rustup target add aarch64-linux-android`.
#
# NDK discovery order: $NDK_DIR, $ANDROID_NDK_HOME, $ANDROID_HOME/ndk/*,
# $HOME/android-sdk/ndk/* (highest version wins).
#
# On success: target/aarch64-linux-android/release/dns_whitelist_daemon
# exists (copy-daemon.gradle renames it into jniLibs as libdnsdaemon.so;
# a fresh build always wins over the committed binary).
# On a missing toolchain: exit 1 with setup instructions — the gradle
# build then falls back to the committed jniLibs binary (ADVISORY: that
# prebuilt is deprecated; releases should come from a fresh build).
set -euo pipefail
cd "$(dirname "$0")"

BIN=target/aarch64-linux-android/release/dns_whitelist_daemon
TARGET=aarch64-linux-android

# A stale target binary must not masquerade as a fresh build — remove it
# up front; existence after the build == THIS build produced it (the
# release freshness check relies on the same freshness guarantee).
rm -f "$BIN"

termux_host=false
if [ -n "${TERMUX_VERSION:-}" ] \
    || [ "${PREFIX:-}" = "/data/data/com.termux/files/usr" ] \
    || [ "$(uname -o 2>/dev/null || true)" = "Android" ]; then
    termux_host=true
fi

if ! $termux_host; then
    # --- Linux/desktop: NDK cross-compile ---
    # rustup installs to ~/.cargo/bin, which is on PATH in login shells
    # but frequently NOT in the env gradle/IDE-spawned processes inherit
    # — probe the well-known locations before giving up
    if ! command -v cargo >/dev/null 2>&1; then
        for dir in "${CARGO_HOME:-$HOME/.cargo}/bin"; do
            [ -x "$dir/cargo" ] && export PATH="$dir:$PATH" && break
        done
    fi
    command -v cargo >/dev/null 2>&1 || {
        echo "build-daemon: cargo missing — install rustup (rustup.rs) then: rustup target add $TARGET" >&2
        exit 1
    }
    NDK="${NDK_DIR:-${ANDROID_NDK_HOME:-}}"
    if [ -z "$NDK" ]; then
        for base in "${ANDROID_HOME:-}" "$HOME/android-sdk"; do
            [ -n "$base" ] || continue
            d="$(ls -d "$base"/ndk/* 2>/dev/null | sort -V | tail -1)"
            if [ -n "$d" ] && [ -d "$d" ]; then NDK="$d"; break; fi
        done
    fi
    if [ -z "$NDK" ] || [ ! -d "$NDK" ]; then
        echo "build-daemon: Android NDK not found (tried \$NDK_DIR, \$ANDROID_NDK_HOME, \$ANDROID_HOME/ndk/*, ~/android-sdk/ndk/*) — install the NDK or set NDK_DIR" >&2
        exit 1
    fi
    case "$(uname -s)" in
        Linux)  PREBUILT=linux-x86_64 ;;
        Darwin) PREBUILT=darwin-x86_64 ;;
        *) echo "build-daemon: unsupported host $(uname -s)" >&2; exit 1 ;;
    esac
    LINKER="$NDK/toolchains/llvm/prebuilt/$PREBUILT/bin/${TARGET}24-clang"
    AR="$NDK/toolchains/llvm/prebuilt/$PREBUILT/bin/llvm-ar"
    [ -x "$LINKER" ] || { echo "build-daemon: NDK linker missing: $LINKER" >&2; exit 1; }
    if command -v rustup >/dev/null 2>&1; then
        rustup target add "$TARGET" >/dev/null
    fi
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$LINKER"
    export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$AR"
    echo "build-daemon: NDK cross-compile ($NDK)"
else
    echo "build-daemon: termux on-device build (native bionic toolchain)"
fi

# --- reproducible output (byte-identical across checkout paths/machines) ---
# rustc bakes absolute paths into panic locations and metadata: the
# workspace dir, the cargo registry sources (absolute under CARGO_HOME)
# and OUT_DIR (under ./target). Remap all three to fixed placeholders;
# same rustc + same Cargo.lock + same NDK -> byte-identical binary.
# (Termux native builds use a different std/toolchain — reproducibility
# is a property of the desktop NDK distribution path.) Incremental
# compilation artifacts are nondeterministic — off in release, forced
# off here regardless. Cargo.lock pins dependency versions.
#
# -z max-page-size=16384: 16KB-page devices (Android 15+; every recent
# Pixel) require ELF LOAD segments aligned to the 16K page — the NDK
# linker's 4K default makes the installer WARN ("not 16kb aligned") and
# future Android blocks the install. Explicit here because the default
# did not apply through rustc's android-target link line.
export CARGO_INCREMENTAL=0
export RUSTFLAGS="\
 --remap-path-prefix $PWD=/daemon \
 --remap-path-prefix ${CARGO_HOME:-$HOME/.cargo}/registry/src=/.cargo-registry \
 -C link-arg=-Wl,-z,max-page-size=16384"

cargo build --release --target "$TARGET"
[ -f "$BIN" ] || { echo "build-daemon: cargo reported success but $BIN is missing" >&2; exit 1; }
echo "build-daemon: OK ($BIN)"

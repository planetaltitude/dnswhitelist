#!/data/data/com.termux/files/usr/bin/bash
# build_apk.sh — build the v2 APK: Rust daemon (android target) then the
# Kotlin app via the gradle wrapper. Sources env.sh (written by
# setup_toolchain.sh) for JAVA_HOME/ANDROID_HOME/gradle.
#
# Usage:
#   build_apk.sh           build only
#   build_apk.sh -i        build + install as root (pm install -r)
#   build_apk.sh -i -r     build + install + force-stop & relaunch the app
set -euo pipefail

V2_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DIR="$V2_DIR/app"
DAEMON_DIR="$V2_DIR/daemon"
PKG=dev.dnswhitelist.app

INSTALL=0
RELAUNCH=0
while getopts "ir" opt; do
    case "$opt" in
        i) INSTALL=1 ;;
        r) INSTALL=1; RELAUNCH=1 ;;
        *) echo "usage: $0 [-i|-r]"; exit 1 ;;
    esac
done

# shellcheck source=env.sh
[ -f "$V2_DIR/env.sh" ] || { echo "[!] $V2_DIR/env.sh missing — run setup_toolchain.sh first"; exit 1; }
. "$V2_DIR/env.sh"

echo "[*] Building Rust daemon (aarch64-linux-android)..."
( cd "$DAEMON_DIR" && cargo build --release --target aarch64-linux-android )

SO="$DAEMON_DIR/target/aarch64-linux-android/release/dns_whitelist_daemon"
[ -f "$SO" ] || { echo "[!] daemon binary missing: $SO"; exit 1; }

echo "[*] Building APK (./gradlew assembleDebug)..."
# THE GRADLE LOCK (parity with release.sh): two builds racing the same
# app project collide in the packaging's incremental state
# (IncrementalSplitterRunnable FAILED — observed 2026-12-23 when a
# stopped build was resumed alongside a fresh one). Serialize on the
# same lockfile release.sh uses.
( exec 9>"${TMPDIR:-/tmp}/dnswhitelist-gradle.lock"; flock 9; cd "$APP_DIR" && ./gradlew --stop >/dev/null 2>&1; ./gradlew --no-daemon assembleDebug )

APK="$APP_DIR/app/build/outputs/apk/debug/app-debug.apk"
[ -f "$APK" ] || { echo "[!] APK missing: $APK"; exit 1; }
echo "[+] built: $APK"

# verify the packaged .so matches the fresh build (copyDaemon runs at
# preBuild, but an up-to-date-check miss once shipped a stale binary)
PACKAGED="$(unzip -p "$APK" lib/arm64-v8a/libdnsdaemon.so | md5sum | cut -d' ' -f1)"
FRESH="$(md5sum "$SO" | cut -d' ' -f1)"
if [ "$PACKAGED" != "$FRESH" ]; then
    echo "[!] packaged libdnsdaemon.so ($PACKAGED) != fresh build ($FRESH)"
    echo "    forcing a jniLibs refresh and rebuilding"
    cp "$SO" "$APP_DIR/app/src/main/jniLibs/arm64-v8a/libdnsdaemon.so"
    ( cd "$APP_DIR" && ./gradlew assembleDebug )
    PACKAGED="$(unzip -p "$APK" lib/arm64-v8a/libdnsdaemon.so | md5sum | cut -d' ' -f1)"
    [ "$PACKAGED" = "$FRESH" ] || { echo "[!] still stale after rebuild"; exit 1; }
fi
echo "[+] packaged daemon binary verified fresh"

if [ "$INSTALL" = 1 ]; then
    echo "[*] Installing..."
    if ! su -c "pm install -r '$APK'"; then
        echo "[!] install failed: root (su) unavailable or Magisk grant denied."
        echo "    The APK is built and verified: $APK"
        echo "    Install manually once root is granted: bash android/v2/build_apk.sh -i"
        exit 1
    fi
    echo "[+] installed"
    if [ "$RELAUNCH" = 1 ]; then
        # force-stop so the new app process (and its daemon) actually starts;
        # am start alone can just foreground the existing task
        su -c "am force-stop $PKG"
        sleep 2
        su -c "am start -n $PKG/.MainActivity"
        echo "[+] relaunched"
    fi
fi

#!/usr/bin/env bash
#
# Sign a release APK with the hardware security key (YubiKey OpenPGP
# applet via OpenSC/PKCS11 — the same machinery linuxpass's
# android/sign.sh uses, the same "SIG certificate").
#
# Usage: ./sign.sh [app]      app: main (default) | redteam
#
# Run from this directory (android/v2/): ./sign.sh
# Expect the key's touch prompt — and, after it, apksigner's
# "Keystore password for signer #1:" prompt: that is the OpenPGP card
# PIN, typed interactively (the script must run in a real TTY).
# (gpg --card-status → "Signature key" fingerprint present; the keyring
# stub is bound to card serial 0006 26332685).
#
# main    : Input  app/app/build/outputs/apk/release/app-release-unsigned.apk
#           Output app-release-signed.apk
# redteam : Input  ../redteam/app/build/outputs/apk/release/app-release-unsigned.apk
#           Output ../redteam/app-release-signed.apk
# Both are verified with --print-certs on success.
#
set -euo pipefail
cd "$(dirname "$0")"

APP="${1:-main}"
case "$APP" in
  main)
    UNSIGNED=app/app/build/outputs/apk/release/app-release-unsigned.apk
    OUT=app-release-signed.apk
    LOCAL_PROPS=app/local.properties
    BUILD_HINT="bash scripts/release.sh build <version>"
    ;;
  redteam)
    UNSIGNED=../redteam/app/build/outputs/apk/release/app-release-unsigned.apk
    OUT=../redteam/app-release-signed.apk
    LOCAL_PROPS=../redteam/local.properties
    BUILD_HINT="bash scripts/release.sh build <version> redteam"
    ;;
  *) echo "[!] unknown app '$APP' (main|redteam)" >&2; exit 1 ;;
esac
[ -f "$UNSIGNED" ] || { echo "[!] $UNSIGNED missing — build the release first:" >&2
                         echo "    $BUILD_HINT" >&2; exit 1; }

# Newest build-tools — PINNED to 35.0.0 (bump in lockstep with the other
# repos' sign scripts; an unpinned "newest installed" can silently change
# apksigner behavior between machines).
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ] && [ -f "$LOCAL_PROPS" ]; then
    SDK=$(grep '^sdk.dir' "$LOCAL_PROPS" | cut -d= -f2- | sed 's/\\:/:/g')
fi
[ -n "$SDK" ] || { echo "[!] SDK dir unknown — set ANDROID_HOME" >&2; exit 1; }
BT="$SDK/build-tools/35.0.0"
APKSIGNER="$BT/apksigner"
[ -x "$APKSIGNER" ] || { echo "[!] apksigner not found at $APKSIGNER" >&2; exit 1; }

echo "[*] Signing the $APP APK with $APKSIGNER (PKCS11 / YubiKey)."
echo "[*] This is YubiKey touch #1 of 3 in a release: sign.sh (the release APK), then repo's index + entry.jar."
echo "[*] Expect the touch — the key blinks while signing..."
# scdaemon (gpg-agent's card daemon) holds the reader exclusively and
# makes every PKCS11 op fail with CKR_DEVICE_ERROR /
# CKR_TOKEN_NOT_RECOGNIZED. Kill it for the duration — gpg respawns it
# on the next card access (gpg --card-status etc.). linuxpass's sign.sh
# works without this only because scdaemon happened to be idle there.
if pgrep -x scdaemon >/dev/null; then
    echo "[*] killing scdaemon (holds the reader exclusively)..."
    gpgconf --kill scdaemon
    sleep 1
fi
# OPENSC_DRIVER=openpgp: force the openpgp card driver — slot 1 of the
# YubiKey (slot 0 is the PIV applet). Same as linuxpass android/sign.sh.
# Transition mode (SIGN_LINEAGE=<path/to/lineage.bin>): v3-only with
# --rotation-min-sdk-version 28 using the new card alone (fdroidserver
# rejects APKs where v2 and v3 carry different certificates; v3 covers
# Android 9+ which is the minimum API for key rotation). Unset (1.2.10+
# steady state) = normal single-card opensc.cfg signing.
if [ -n "${SIGN_LINEAGE:-}" ]; then
    [ -f "$SIGN_LINEAGE" ] || { echo "[!] SIGN_LINEAGE missing: $SIGN_LINEAGE" >&2; exit 1; }
    echo "[*] Lineage transition mode (v3-only): $SIGN_LINEAGE"
    OPENSC_DRIVER=openpgp "$APKSIGNER" \
      -J-add-exports=jdk.crypto.cryptoki/sun.security.pkcs11=ALL-UNNAMED \
      sign --v1-signing-enabled false --v2-signing-enabled false --v3-signing-enabled true \
      --lineage "$SIGN_LINEAGE" --rotation-min-sdk-version 28 \
      --ks NONE --ks-type PKCS11 \
      --ks-key-alias "SIG certificate" \
      --provider-class sun.security.pkcs11.SunPKCS11 --provider-arg opensc.cfg \
      --out "$OUT" \
      "$UNSIGNED"
else
    OPENSC_DRIVER=openpgp "$APKSIGNER" \
      -J-add-exports=jdk.crypto.cryptoki/sun.security.pkcs11=ALL-UNNAMED \
      sign --ks NONE --ks-type PKCS11 \
      --ks-key-alias "SIG certificate" \
      --provider-class sun.security.pkcs11.SunPKCS11 \
      --provider-arg opensc.cfg \
      --out "$OUT" \
      "$UNSIGNED"
fi

"$APKSIGNER" verify --print-certs "$OUT"
echo "[+] signed: $OUT"

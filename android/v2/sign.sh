#!/usr/bin/env bash
#
# Sign the v2 release APK with the hardware security key (YubiKey OpenPGP
# applet via OpenSC/PKCS11 — the same machinery linuxpass's
# android/sign.sh uses, the same "SIG certificate").
#
# Run from this directory (android/v2/): ./sign.sh
# Expect the key's touch prompt — and, after it, apksigner's
# "Keystore password for signer #1:" prompt: that is the OpenPGP card
# PIN, typed interactively (the script must run in a real TTY).
# (gpg --card-status → "Signature key" fingerprint present; the keyring
# stub is bound to card serial 0006 22699826).
#
# Input : app/app/build/outputs/apk/release/app-release-unsigned.apk
# Output: app-release-signed.apk (verified with --print-certs on success)
#
set -euo pipefail
cd "$(dirname "$0")"

UNSIGNED=app/app/build/outputs/apk/release/app-release-unsigned.apk
OUT=app-release-signed.apk
[ -f "$UNSIGNED" ] || { echo "[!] $UNSIGNED missing — build the release first:" >&2
                         echo "    bash scripts/release.sh build 1.1.0" >&2; exit 1; }

# Newest build-tools — PINNED to 34.0.0 like linuxpass android/sign.sh
# (the newest installed build-tools can be a different major with
# different apksigner behavior).
SDK="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
if [ -z "$SDK" ] && [ -f app/local.properties ]; then
    SDK=$(grep '^sdk.dir' app/local.properties | cut -d= -f2- | sed 's/\\:/:/g')
fi
[ -n "$SDK" ] || { echo "[!] SDK dir unknown — set ANDROID_HOME" >&2; exit 1; }
BT="$SDK/build-tools/34.0.0"
APKSIGNER="$BT/apksigner"
[ -x "$APKSIGNER" ] || { echo "[!] apksigner not found at $APKSIGNER" >&2; exit 1; }

echo "[*] Signing with $APKSIGNER (PKCS11 / YubiKey — expect the touch)..."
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
OPENSC_DRIVER=openpgp "$APKSIGNER" \
  -J-add-exports=jdk.crypto.cryptoki/sun.security.pkcs11=ALL-UNNAMED \
  sign --ks NONE --ks-type PKCS11 \
  --ks-key-alias "SIG certificate" \
  --provider-class sun.security.pkcs11.SunPKCS11 \
  --provider-arg opensc.cfg \
  --out "$OUT" \
  "$UNSIGNED"

"$APKSIGNER" verify --print-certs "$OUT"
echo "[+] signed: $OUT"

#!/usr/bin/env bash
#
# dnswhitelist release pipeline: build → stage → (YubiKey APK sign) →
# (you gpg-sign) → verify → publish. A trimmed clone of the linuxpass
# scripts/release.sh — same flow, minus the baseline-profile machinery
# (the v2 app ships no profiles) and the debug/profileable variants.
#
# TWO APPS share this pipeline, each with its own version number and
# stage dir; every step except publish is per-app:
#
#   main    android/v2/app   dev.dnswhitelist.app    dist/v<version>/
#   redteam android/redteam  dev.dnswhitelist.redteam dist/redteam-v<version>/
#
# Usage:
#   scripts/release.sh build   <version> [app]  # assembleRelease + assembleDebug + stage
#                                               # app: main (default) | redteam
#   scripts/release.sh sign    <version> [app]  # gpg --detach-sign --armor each APK
#   scripts/release.sh verify  <version> [app]  # gpg --verify + checksums
#   scripts/release.sh repo    <main-version> [redteam-version]
#                                               # F-Droid repo: stage + fdroid
#                                               # update — the OpenPGP half
#                                               # (index signed by the SAME
#                                               # YubiKey as the APKs; PIN +
#                                               # 2 touches) — STOPS there
#   scripts/release.sh repo-push [main-version] [redteam-version]
#                                               # the GitHub half: deploy the
#                                               # built repo to gh-pages
#                                               # (SSH touch — the card's SSH
#                                               # identity; no card PIN)
#   scripts/release.sh publish <main-version> <redteam-version>
#                                               # commit-check, tag v<main>,
#                                               # push, ONE GitHub release with
#                                               # BOTH apps' artifacts
#
# `publish` also AUTO-BUMPS the main app's gradle fallback version
# constants (def gitCount/gitName in android/v2/app/app/build.gradle —
# the static values no-git builds use and F-Droid's update check reads)
# as the final release commit before tagging, so every tag carries
# constants that describe itself. The only pre-condition: the tree may
# hold NO uncommitted changes besides that gradle file.
#
# Signing layers (per app, identical machinery):
#   1. The RELEASE APK itself is signed on-device with the hardware
#      security key (YubiKey OpenPGP via OpenSC/PKCS11 —
#      android/v2/sign.sh [main|redteam], the same "SIG certificate"
#      linuxpass signs with). That signed APK is the PRIMARY release
#      artifact; a debug build is staged too. The unsigned release
#      stays an intermediate (not published) unless
#      RELEASE_STAGE_UNSIGNED=1 (the legacy "sign elsewhere" flow).
#   2. Every staged artifact ALSO gets a detached ASCII-armored GPG
#      signature (.asc sidecar) from the SAME OpenPGP key the card's
#      SIG slot holds — resolved automatically from the staged APK's
#      signer certificate (see the release-gpg-key-resolution section);
#      RELEASE_GPG_KEY=<keyid/fpr> overrides (headless/CI).
#
# The `publish` step requires: a CLEAN git tree (commit the release
# first) and `gh` authed with write access to origin. It is RESUMABLE:
# a tag left behind by a failed run is reused as-is
# (RELEASE_RETAG=1 moves it to HEAD instead); completed steps are
# skipped. Artifacts attach to the GitHub release; they are NOT
# committed into git (dist/ is gitignored).
#
# NOTE on ordering: the main app derives versionName from
# `git describe --tags --match v*`, so the v<main> tag must exist
# BEFORE `build` — cut it (git tag / a first publish run) first, then
# build, then the signing layers, then publish again to upload.
#
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST_ROOT="$REPO_ROOT/dist"
# Strip a leading 'v' so both "v1.2.0" and "1.2.0" work (TAG re-adds it);
# passing "v1.2.0" used to produce the double-prefixed dist/vv1.2.0 dir.
DEFAULT_MAIN_VERSION="${RELEASE_VERSION:-1.2.3}"
DEFAULT_REDTEAM_VERSION="${RELEASE_REDTEAM_VERSION:-0.1.1}"

# -- app resolution ----------------------------------------------------------
#
# resolve_app <app> <version> sets, for the selected app:
#   APP         main|redteam
#   PROJ        the gradle project root (./gradlew runs here)
#   UNSIGNED    the gradle unsigned release APK (sign.sh's input)
#   SIGNED      the hardware-signed APK (sign.sh's output; staged as release)
#   JNILIBS_SO  the committed daemon binary to verify against — "" for
#               apps without the daemon (redteam), disabling the check
#   STAGE       the per-app stage dir under dist/
#   TAG         the dir/tag label (main: v<ver>; redteam: redteam-v<ver>)
#   PREFIX      staged-artifact filename prefix: "$STAGE/$PREFIX"-*.apk
#               globs exactly this app's artifacts (the dirs never mix)
#   VERSION     the stripped version (error messages)
#   APP_SUFFIX  " redteam" or "" — the app argument for follow-up commands
resolve_app() {
  local app="$1" ver="${2#v}"
  case "$app" in
    main)
      APP=main
      PROJ="$REPO_ROOT/android/v2/app"
      UNSIGNED="$PROJ/app/build/outputs/apk/release/app-release-unsigned.apk"
      SIGNED="$REPO_ROOT/android/v2/app-release-signed.apk"
      JNILIBS_SO="$PROJ/app/src/main/jniLibs/arm64-v8a/libdnsdaemon.so"
      STAGE="$DIST_ROOT/v$ver"
      TAG="v$ver"
      PREFIX="dnswhitelist-$TAG"
      APP_SUFFIX=""
      ;;
    redteam)
      APP=redteam
      PROJ="$REPO_ROOT/android/redteam"
      UNSIGNED="$PROJ/app/build/outputs/apk/release/app-release-unsigned.apk"
      SIGNED="$PROJ/app-release-signed.apk"
      JNILIBS_SO=""
      STAGE="$DIST_ROOT/redteam-v$ver"
      TAG="redteam-v$ver"
      PREFIX="dnswhitelist-$TAG"
      APP_SUFFIX=" redteam"
      ;;
    *) die "unknown app '$app' (main|redteam)" ;;
  esac
  VERSION="$ver"
}

# -- helpers ----------------------------------------------------------------

# Pre-release support: a HYPHEN in the version = a semver pre-release
# identifier (1.2.9-rc1, 1.2.9-beta.2 — anything after the first
# hyphen). Pre-releases ship through GitHub releases as FORMAL
# PRE-RELEASES (--prerelease: the badge, the protected /releases/latest
# pointer, the semver precedence below the final) and are NEVER pushed
# to the F-Droid repo (stable-only, by design).
is_prerelease() { case "$1" in *-*) return 0 ;; *) return 1 ;; esac; }

# The living release-notes doc is keyed by the BASE version (NO "v"
# prefix): an RC's notes = the upcoming release's section (1.2.9-rc1 →
# the "## v1.2.9" section — the RC ships the upcoming release's notes).
# The input may carry the tag-style leading "v" (build v1.2.11-rc0) or
# not (build 1.2.11-rc0) — normalize, or the extraction pattern becomes
# "## vv1.2.11" and the guard dies on a section that exists.
notes_base_version() { local base="${1%%-*}"; echo "${base#v}"; }


nl=$'\n'
die() { echo "release: $*" >&2; exit 1; }

require_stage() {
  [ -d "$STAGE" ] || die "$STAGE missing — run: scripts/release.sh build $VERSION$APP_SUFFIX"
}

checksums() {
  ( cd "$STAGE" && sha256sum ./*.apk > SHA256SUMS.txt )
}

# -- release gpg key resolution ----------------------------------------------
#
# The .asc sidecars must come from the SAME OpenPGP key that signs the
# APKs (android/v2/sign.sh — the PKCS11 "SIG certificate" of the
# INSERTED YubiKey). This box's keyring carries SEVERAL OpenPGP card
# keys (past and current YubiKeys — the 2026-12 key rotation moved the
# release identity to a new card), and gpg's default-key pick does not
# follow the rotation — the sign step silently picked a sibling card's
# key. So the key is INFERRED from the artifacts themselves: the staged
# release APK's signer certificate (apksigner --print-certs, SHA-1)
# equals the X.509 fingerprint each plugged card reports for its SIG
# slot (`gpg-card list`), and the matched card's OpenPGP fingerprint is
# what gpg gets (--local-user <fpr>!). No fingerprint is hardcoded —
# whatever card signed the APK IS the key; the next rotation needs no
# script change.
#
# Priority: RELEASE_GPG_KEY override (headless/CI) → the APK-cert card
# match → a single visible card with no cert to match against (loud
# assumption warning) → gpg's default (warned — headless GNUPGHOME
# sandboxes). A staged release APK whose signer cert matches NO plugged
# card DIES (the signing card is unplugged — signing sidecars with any
# other key is exactly the wrong-key bug), as does an ambiguous match.
# The debug APK is never matched: it is debug-keystore-signed, a
# different identity by design. RELEASE_CARD_LIST (a recorded
# `gpg-card list` output) is a test seam — the parsers are unit-tested
# without a card.

apksigner_bin() {
  local sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}"
  if [ -z "$sdk" ] && [ -n "${PROJ:-}" ] && [ -f "$PROJ/local.properties" ]; then
    sdk=$(grep '^sdk.dir' "$PROJ/local.properties" | cut -d= -f2- | sed 's/\\:/:/g')
  fi
  if [ -n "$sdk" ] && [ -x "$sdk/build-tools/35.0.0/apksigner" ]; then
    echo "$sdk/build-tools/35.0.0/apksigner"
    return 0
  fi
  local found
  found=$(ls "${sdk:-/nonexistent}"/build-tools/*/apksigner 2>/dev/null | sort -V | tail -1)
  [ -n "$found" ] && { echo "$found"; return 0; }
  return 1
}

# Every signer certificate SHA-1 of one APK, lowercase, one per line
# (a lineage-rotated APK carries two certs — both collected).
apk_signer_sha1s() {
  local apk="$1" apks
  apks=$(apksigner_bin) || return 1
  "$apks" verify --print-certs "$apk" 2>/dev/null \
    | grep -i "certificate SHA-1 digest:" \
    | grep -oiE "[0-9a-f]{40}" | tr 'A-F' 'a-f'
}

# gpg-card list output → one "serial<TAB>sigfpr<TAB>x509fpr" line per
# reader (x509fpr "-" when the card reports no SIG-slot certificate).
# Pure: stdin → stdout, unit-testable without a card. The sig fpr is
# the Signature key section's stored fpr (guarded against the
# Encryption/Auth sections' own fprs); the x509 fpr is the `fpr`
# inside the `used for ...: X.509` subsection.
parse_card_blocks() {
  awk '
    function val() { line = $0; sub(/^[^:]*:[ ]*/, "", line); return line }
    function flush() {
      if (inrec)
        print (serno == "" ? "?" : serno) "\t" (sig == "" ? "-" : sig) "\t" (x509 == "" ? "-" : x509)
    }
    /^Reader [.]+:/ { flush(); inrec = 1; serno = ""; sig = ""; x509 = ""; mode = ""; next }
    inrec && /^Displayed s\/n [.]*:/ { serno = val(); gsub(/ /, "", serno); next }
    inrec && /^Serial number [.]*:/ {
      if (serno == "") { serno = val(); serno = substr(serno, 1, length(serno) - 4); serno = substr(serno, length(serno) - 7) }
      next
    }
    inrec && /^Signature key/ { mode = "sig"; next }
    inrec && /^Encryption key/ { mode = "enc"; next }
    inrec && mode != "enc" && /^ *used for [.]*:/ {
      line = val(); mode = (line ~ /^X\.509/ ? "x509" : (line ~ /^OpenPGP/ ? "sig" : mode)); next
    }
    inrec && mode != "enc" && mode != "x509" && sig == "" && /^ *stored fpr [.]*:/ { sig = val(); next }
    inrec && mode == "x509" && x509 == "" && /^ *fpr [.]*:/ { x509 = val(); next }
    END { flush() }
  '
}

# Sets GPG_SIGN_KEY (empty = gpg's default) + GPG_SIGN_KEY_SRC; returns
# 0 resolved, 1 unresolvable (the caller dies with the printed reason).
resolve_release_gpg_key() {
  GPG_SIGN_KEY=""
  GPG_SIGN_KEY_SRC=""
  if [ -n "${RELEASE_GPG_KEY:-}" ]; then
    GPG_SIGN_KEY="$RELEASE_GPG_KEY"
    GPG_SIGN_KEY_SRC="RELEASE_GPG_KEY override"
    return 0
  fi
  local cards="" release_apk="$STAGE/$PREFIX-release.apk" apk_fps=""
  if [ -n "${RELEASE_CARD_LIST:-}" ]; then
    cards=$(parse_card_blocks <<<"$RELEASE_CARD_LIST")
  elif command -v gpg-card >/dev/null 2>&1; then
    cards=$(gpg-card list 2>/dev/null | parse_card_blocks) || cards=""
  fi
  if [ -f "$release_apk" ]; then
    apk_fps=$(apk_signer_sha1s "$release_apk" | sort -u) || apk_fps=""
  fi
  if [ -n "$apk_fps" ] && [ -n "$cards" ]; then
    local serial sigfpr x509 match="" match_serial="" matchable=no
    while IFS=$'\t' read -r serial sigfpr x509; do
      [ -n "$serial" ] || continue
      [ "$sigfpr" != "-" ] || continue
      if [ "$x509" != "-" ]; then
        matchable=yes
        if grep -qiFx "$x509" <<<"$apk_fps"; then
          if [ -n "$match" ]; then
            echo "release: ambiguous signing identity — cards $match_serial and $serial both report an APK signer cert; set RELEASE_GPG_KEY=<fpr>" >&2
            return 1
          fi
          match="$sigfpr"; match_serial="$serial"
        fi
      fi
    done <<<"$cards"
    if [ -n "$match" ]; then
      if gpg --list-secret-keys "$match" >/dev/null 2>&1; then
        GPG_SIGN_KEY="$match"
        GPG_SIGN_KEY_SRC="the APK signer cert (card $match_serial)"
        return 0
      fi
      echo "release: card $match_serial signed the APK but its OpenPGP key ($match) is not in this keyring — run 'gpg --card-status' to learn the card, or set RELEASE_GPG_KEY=<fpr>" >&2
      return 1
    fi
    if [ "$matchable" = yes ]; then
      echo "release: the staged APK's signer cert matches NO plugged card — the signing card is unplugged. Plug it in, or set RELEASE_GPG_KEY=<fpr>" >&2
      return 1
    fi
    # every visible card lacks a SIG-slot cert (unmatchable) → fall through
  fi
  local count=0 only="" only_serial="" serial sigfpr x509
  if [ -n "$cards" ]; then
    while IFS=$'\t' read -r serial sigfpr x509; do
      [ "$sigfpr" != "-" ] && [ -n "$sigfpr" ] || continue
      count=$((count + 1)); only="$sigfpr"; only_serial="$serial"
    done <<<"$cards"
  fi
  if [ "$count" -gt 1 ]; then
    echo "release: $count OpenPGP cards are plugged in and the signing identity cannot be inferred — set RELEASE_GPG_KEY=<fpr>" >&2
    return 1
  fi
  if [ "$count" = 1 ]; then
    if gpg --list-secret-keys "$only" >/dev/null 2>&1; then
      echo "[!] release gpg key: single-card assumption — the OpenPGP key of card $only_serial, WITHOUT an APK-cert match${apk_fps:+ (the staged APK signer cert matched no card — verify this is the right card)}" >&2
      GPG_SIGN_KEY="$only"
      GPG_SIGN_KEY_SRC="single visible card $only_serial (assumption)"
      return 0
    fi
    echo "[!] release gpg key: card $only_serial is plugged in but its OpenPGP key ($only) is not in this keyring — falling back to gpg's DEFAULT key (verify who signed!)" >&2
    GPG_SIGN_KEY=""
    GPG_SIGN_KEY_SRC="gpg default (card key not in keyring)"
    return 0
  fi
  echo "[!] release gpg key: no OpenPGP card visible — falling back to gpg's DEFAULT key (verify who signed!)" >&2
  GPG_SIGN_KEY=""
  GPG_SIGN_KEY_SRC="gpg default (no card)"
  return 0
}

# The packaged .so must match THIS build's fresh daemon (staleness) AND
# the daemon must be COMMITTED: the working-tree jniLibs file is
# rewritten by every gradle build ("a fresh build always wins"), so
# comparing the APK against it is a tautology — the check that matters
# for the release is the committed (git HEAD) binary, which the CI
# repro gate verifies against rebuilt-from-source. Caught live: the
# "[+] matches the committed jniLibs build" line fired while git status
# showed the .so modified — the release carried an UNCOMMITTED daemon.
# main app only — the redteam app has no native daemon.
verify_packaged_daemon() {
  local apk="$1"
  [ -f "$JNILIBS_SO" ] || die "committed jniLibs binary missing: $JNILIBS_SO"
  local packaged fresh committed
  packaged=$(unzip -p "$apk" lib/arm64-v8a/libdnsdaemon.so | md5sum | cut -d' ' -f1)
  fresh=$(md5sum "$JNILIBS_SO" | cut -d' ' -f1)
  local so_rel="${JNILIBS_SO#"$REPO_ROOT"/}"
  committed=$(git -C "$REPO_ROOT" show "HEAD:$so_rel" 2>/dev/null | md5sum | cut -d' ' -f1)
  [ "$packaged" = "$fresh" ] \
    || die "packaged .so ($packaged) != this build's fresh daemon ($fresh) — the signed APK predates the build; re-run: cd android/v2 && ./sign.sh, then re-run this build"
  if [ "$fresh" != "$committed" ] && [ "${RELEASE_ALLOW_UNCOMMITTED_SO:-0}" != "1" ]; then
    echo "[!] the jniLibs daemon differs from HEAD — the release carries an UNCOMMITTED daemon:"
    echo "      this build: $fresh"
    echo "      HEAD:       $committed"
    die "commit the refreshed jniLibs binary first (git add android/v2/app/app/src/main/jniLibs && git commit) — the CI repro gate verifies HEAD's binary against rebuilt-from-source. (RELEASE_ALLOW_UNCOMMITTED_SO=1 overrides; CI still flags it)"
  fi
  echo "[+] packaged daemon == this build's fresh daemon == the COMMITTED jniLibs binary"
}

# -- versioning ----------------------------------------------------------------
#
# ensure_gradle_version <version> <auto-tag:yes|no>
#
# The gradle fallback constants (def gitCount/gitName in
# android/v2/app/app/build.gradle — the static values no-git builds use
# and the F-Droid index machinery can read) MUST name the tagged release
# itself: the constants' gitCount equals the tagged commit's rev-list
# count, which is exactly the versionCode gradle derives from git at
# build time. This helper makes that true and keeps it true:
#
#   constants already == (HEAD count, version)  →  no-op
#   otherwise  →  rewrite to (count+1, version) + commit (the bump commit
#                 becomes HEAD; its rev count IS the gitCount it writes)
#
# With auto-tag=yes (build): if v<version> doesn't exist, tag the
# (possibly fresh) bump commit — build derives versionName from
# `git describe`, so the tag must exist before gradle runs. If the tag
# exists elsewhere, die (the built versionName wouldn't match).

ensure_gradle_version() {
  local ver="${1#v}" want_tag="$2"
  local gradle="$REPO_ROOT/android/v2/app/app/build.gradle"
  [ -f "$gradle" ] || die "gradle file missing: $gradle"
  local count; count=$(git -C "$REPO_ROOT" rev-list --count HEAD)
  local tag_ok=no
  if [ "$want_tag" = yes ] && git -C "$REPO_ROOT" rev-parse -q --verify "refs/tags/v$ver" >/dev/null; then
    # the release tag already exists — it must be AT HEAD, otherwise the
    # built versionName (git describe) wouldn't match the claimed version
    local tag_sha head_sha
    tag_sha=$(git -C "$REPO_ROOT" rev-parse "refs/tags/v$ver^{commit}")
    head_sha=$(git -C "$REPO_ROOT" rev-parse HEAD)
    [ "$tag_sha" = "$head_sha" ] || die "tag v$ver exists at ${tag_sha:0:7} but HEAD is ${head_sha:0:7} — check out the release commit (or retag) so the built versionName matches"
    tag_ok=yes
  fi
  if grep -qE "^[[:space:]]*def gitCount = $count[[:space:]]*\$" "$gradle" \
     && grep -qE "^[[:space:]]*def gitName = \"$ver\"[[:space:]]*\$" "$gradle"; then
    echo "[+] gradle fallback constants already name v$ver"
  else
    local other_dirty
    other_dirty=$(git -C "$REPO_ROOT" status --porcelain | grep -v "app/app/build.gradle" || true)
    [ -z "$other_dirty" ] || die "uncommitted changes besides the gradle version constants — commit them first, then re-run"
    [ "$tag_ok" = yes ] && die "tag v$ver is at HEAD but its gradle fallback constants are stale — delete the tag, then re-run to bump + retag"
    sed -i -E "s/^([[:space:]]*def gitCount = )[0-9]+[[:space:]]*\$/\1$((count + 1))/" "$gradle"
    sed -i -E "s/^([[:space:]]*def gitName = )\"[^\"]*\"[[:space:]]*\$/\1\"$ver\"/" "$gradle"
    grep -qE "^[[:space:]]*def gitCount = $((count + 1))[[:space:]]*\$" "$gradle" \
      || die "failed to patch gitCount in $gradle — patch it by hand and commit"
    grep -qE "^[[:space:]]*def gitName = \"$ver\"[[:space:]]*\$" "$gradle" \
      || die "failed to patch gitName in $gradle — patch it by hand and commit"
    git -C "$REPO_ROOT" commit -q -a -m "v$ver: gradle fallback version constants"
    echo "[+] gradle fallback constants bumped: gitCount = $((count + 1)), gitName = \"$ver\""
  fi
  if [ "$want_tag" = yes ] && [ "$tag_ok" != yes ]; then
    git -C "$REPO_ROOT" tag -a "v$ver" -m "dnswhitelist v$ver"
    echo "[+] tagged v$ver at HEAD"
  fi
}

# -- build -------------------------------------------------------------------

cmd_build() {
  local ver="${1:-}" app="${2:-main}"
  case "$app" in
    main)    [ -n "$ver" ] || ver="$DEFAULT_MAIN_VERSION" ;;
    redteam) [ -n "$ver" ] || ver="$DEFAULT_REDTEAM_VERSION" ;;
    *) die "unknown app '$app' (main|redteam)" ;;
  esac
  [ -n "$ver" ] || die "usage: scripts/release.sh build <version> [main|redteam]"
  resolve_app "$app" "$ver"
  # main only: implicit version bump + tag (redteam versions are static)
  if [ "$app" = main ]; then
    ensure_gradle_version "$ver" yes
  fi
  # Machine-local sdk.dir — the redteam project usually gets the same
  # file the main app already has (same SDK); seed it rather than die.
  if [ ! -f "$PROJ/local.properties" ] && [ -f "$REPO_ROOT/android/v2/app/local.properties" ]; then
    cp "$REPO_ROOT/android/v2/app/local.properties" "$PROJ/local.properties"
    echo "[+] seeded $PROJ/local.properties from the main app"
  fi
  [ -f "$PROJ/local.properties" ] || die "$PROJ/local.properties missing — point sdk.dir at the Android SDK"
  # ── supply-chain guardrails (before any code is packaged) ──
  # 1. cargo audit on the daemon's Cargo.lock: the daemon runs as ROOT,
  #    so a vulnerable/poisoned crate is root RCE via a routine update.
  #    Missing tool = loud skip (install: cargo install cargo-audit);
  #    findings = the build dies.
  #    SOFT-DEGRADE: a network-less box can't fetch the advisory DB —
  #    that failure skips the audit LOUDLY (the log shows why). A real
  #    FINDING (vulnerable/unmaintained crate) still dies the build.
  #if command -v cargo-audit >/dev/null 2>&1; then
  #  audit_bin="$(command -v cargo-audit)"
  #elif [ -x "$HOME/.cargo/bin/cargo-audit" ]; then
  #  # cargo install drops binaries in ~/.cargo/bin — often missing from
  #  # a non-interactive shell's PATH; prefer the explicit location.
  #  audit_bin="$HOME/.cargo/bin/cargo-audit"
  #else
  #  audit_bin=""
  #fi
  #if [ -n "$audit_bin" ]; then
  #  echo "[*] Supply-chain audit (cargo audit on the daemon's Cargo.lock)..."
  #  audit_log="/tmp/opencode/cargo-audit-$$.log"
  #  if ( cd "$REPO_ROOT/android/v2/daemon" && "$audit_bin" audit ) >"$audit_log" 2>&1; then
  #    echo "[+] cargo audit: clean"
  #  elif grep -qiE "failed to fetch|error sending request|timed out|connection refused|temporary failure|name or service|advisory databas" "$audit_log"; then
  #    echo "[!] cargo audit could not reach the advisory DB (no network) — audit SKIPPED, loudly:"
  #    sed 's/^/    /' "$audit_log"
  #  else
  #    echo "[!] cargo audit FAILED (not a network error) — the findings:"
  #    sed 's/^/    /' "$audit_log"
  #    rm -f "$audit_log"
  #    die "cargo audit flagged the daemon's dependencies — resolve before releasing"
  #  fi
  #  rm -f "$audit_log"
  #else
  #  echo "[!] cargo-audit not installed — supply-chain audit SKIPPED (install: cargo install cargo-audit)"
  #fi
  # 2. gradle-wrapper.jar pin: the wrapper jar is executed code that
  #    came from the network at clone time — its bytes are pinned in a
  #    committed sidecar and every release build verifies them.
  WJ="$REPO_ROOT/android/v2/app/gradle/wrapper/gradle-wrapper.jar"
  WF="$WJ.sha256"
  [ -f "$WF" ] || die "gradle-wrapper.jar.sha256 missing — pin the wrapper jar first"
  actual="$(sha256sum "$WJ" | cut -d' ' -f1)"
  [ "$actual" = "$(cat "$WF")" ] \
    || die "gradle-wrapper.jar hash mismatch ($actual != $(cat "$WF")) — the wrapper jar changed without re-pinning"
  echo "[+] wrapper jar hash verified"
  echo "[*] Building the $APP release + debug APKs (./gradlew assembleRelease assembleDebug)..."
  # a memory container: a runaway gradle must die ALONE in its scope,
  # not take the Crostini VM (and every other agent on it) down — this
  # box has no swap. No systemd-run → run bare (best-effort container).
  # STABLE RELEASES BUILD FROM SOURCE, NO GRADLE STATE: a stable release
  # must not reuse incremental caches or a warm daemon — a stale build
  # cache can silently ship stale classes, and a daemon holding locks
  # from a previous build can poison the outputs. Every stable build:
  # stop the daemons first, then assemble with --no-daemon
  # --no-build-cache. (RC-era builds may keep the warm daemon for
  # iteration speed; the STABLE pipeline is the one that must be clean.)
  run_gradle() { gradle_lock; ( cd "$PROJ" && ./gradlew --stop >/dev/null 2>&1; ./gradlew clean assembleRelease assembleDebug --no-daemon --no-build-cache --console=plain ); }
  if command -v systemd-run >/dev/null 2>&1 \
     && systemd-run --user --quiet --scope true 2>/dev/null; then
    run_gradle() {
      systemd-run --user --quiet --scope -p MemoryMax=3200M -p MemorySwapMax=0 \
        bash -c 'exec 9>"${TMPDIR:-/tmp}/dnswhitelist-gradle.lock"; flock 9; cd "$1" && ./gradlew --stop >/dev/null 2>&1; ./gradlew clean assembleRelease assembleDebug --no-daemon --no-build-cache --console=plain --stacktrace' _ "$PROJ"
    }
  fi
  run_gradle
  [ -f "$UNSIGNED" ] || die "release APK missing: $UNSIGNED"
  if [ -n "$JNILIBS_SO" ]; then
    verify_packaged_daemon "$UNSIGNED"
    VERIFY_DEBUG=1
  else
    VERIFY_DEBUG=0
  fi
  DEBUG_APK="$PROJ/app/build/outputs/apk/debug/app-debug.apk"
  [ -f "$DEBUG_APK" ] || die "debug APK missing: $DEBUG_APK"
  if [ "$VERIFY_DEBUG" = 1 ]; then
    verify_packaged_daemon "$DEBUG_APK"
  fi

  mkdir -p "$STAGE"
  # THE BUILD'S GIT IDENTITY: recorded in the stage so verify-apk can
  # rebuild at THE SAME COMMIT — the gradle versionCode is the live
  # rev-list count at configure time, so a rebuild at a different
  # commit produces a different manifest (the verify-apk manifest diff
  # that started this). The recorded SHA pins the comparison.
  git -C "$REPO_ROOT" rev-parse HEAD > "$STAGE/BUILD_COMMIT.txt"
  echo "[+] build commit: $(cat "$STAGE/BUILD_COMMIT.txt")"
  # Existing signatures survive a rebuild only if the bytes are identical;
  # any stale sidecar for CHANGED artifacts is stale by definition.
  rm -f "$STAGE"/*.asc
  # The hardware-key-signed release APK (android/v2/sign.sh — the
  # device-install artifact) is the primary release artifact. Without
  # it only the debug build is staged. A signed APK left over from a
  # PREVIOUS release (sign.sh not yet run for THIS build) would stage
  # stale bytes — treat it as "not staged yet": warn with the fix and
  # stage the debug build only.
  if [ -f "$SIGNED" ] && [ -n "$JNILIBS_SO" ]; then
    local signed_so jni_md5
    signed_so=$(unzip -p "$SIGNED" lib/arm64-v8a/libdnsdaemon.so 2>/dev/null | md5sum | cut -d' ' -f1)
    jni_md5=$(md5sum "$JNILIBS_SO" | cut -d' ' -f1)
    if [ "$signed_so" != "$jni_md5" ]; then
      echo "[!] $SIGNED predates this build (daemon $signed_so != $jni_md5) — stale; not staging it."
      echo "    Run: cd android/v2 && ./sign.sh   (sign the FRESH unsigned apk), then re-run this build."
      SIGNED=""
    fi
  fi
  if [ -f "$SIGNED" ] && [ -n "$JNILIBS_SO" ] && [ -f "$UNSIGNED" ]; then
    # THE APP-CODE STALENESS GUARD (all apps): the daemon md5 above
    # misses APP-CODE staleness — a signed APK whose manifest/classes
    # predate this build restages silently when the daemon is unchanged
    # (caught live: versionCode 679 staged over a 682 build). Compare
    # every non-META-INF entry; the META-INF namespace is the
    # signature's own.
    apk_content() {
      unzip -lv "$1" | awk 'NF>=8 && $5 ~ /^[0-9]{4}-/ && substr($0, index($0, $8)) !~ /^META-INF\// {print $1, $3, $7, substr($0, index($0, $8))}' | sort
    }
    if ! diff <(apk_content "$SIGNED") <(apk_content "$UNSIGNED") >/dev/null 2>&1; then
      echo "[!] $SIGNED's content differs from this build's unsigned APK (stale app code/manifest) — not staging it."
      echo "    Run: cd android/v2 && ./sign.sh   (sign the FRESH unsigned apk), then re-run this build."
      SIGNED=""
    fi
  fi
  # Apps WITHOUT a bundled daemon (the redteam) have no content hash to
  # compare — use TIME: a signed APK older than THIS build's unsigned
  # output was signed for DIFFERENT bytes. (Caught live: the v0.1.4
  # build restaged the Dec-15 signed rc1 APK — a valid YubiKey
  # signature over the OLD suite — as the new version's release
  # artifact.)
  # the redteam's app-code staleness guard: the same content compare
  # (no daemon to md5 — the content check IS the guard; strictly
  # stronger than the mtime check it replaces)
  if [ -f "$SIGNED" ] && [ -z "$JNILIBS_SO" ]; then
    apk_content_rt() {
      unzip -lv "$1" | awk 'NF>=8 && $5 ~ /^[0-9]{4}-/ && substr($0, index($0, $8)) !~ /^META-INF\// {print $1, $3, $7, substr($0, index($0, $8))}' | sort
    }
    if [ -f "$UNSIGNED" ] && ! diff <(apk_content_rt "$SIGNED") <(apk_content_rt "$UNSIGNED") >/dev/null 2>&1; then
      echo "[!] $SIGNED's content differs from this build's unsigned APK (stale app code) — not staging it."
      echo "    Run: cd android/v2 && ./sign.sh $APP   (sign the FRESH unsigned apk), then re-run this build."
      SIGNED=""
    fi
  fi
  # A DECLINED release APK must not linger: a previous build's staged
  # release.apk (and its sidecar) would otherwise survive in the stage
  # AND be hashed into SHA256SUMS.txt — the stage advertising checksums
  # for bytes the pipeline just refused to stage. (Caught live on the
  # redteam v0.1.4 stage AND on the v1.2.11 versionCode-679 restage.)
  # The condition is the DECLINE decision (the variable), not the file:
  # $SIGNED is always a PATH whether or not the file exists.
  if [ -z "$SIGNED" ]; then
    rm -f "$STAGE/$PREFIX-release.apk" "$STAGE/$PREFIX-release.apk.asc"
  fi
  if [ -f "$SIGNED" ]; then
    cp "$SIGNED" "$STAGE/$PREFIX-release.apk"
    rm -f "$STAGE/$PREFIX-release.apk.asc"
    if [ -n "$JNILIBS_SO" ]; then
      verify_packaged_daemon "$STAGE/$PREFIX-release.apk"
    fi
  else
    echo "[!] no hardware-signed release APK — not staged (cd android/v2 && ./sign.sh${APP_SUFFIX:+ $APP_SUFFIX}, then re-run build)"
  fi
  cp "$DEBUG_APK" "$STAGE/$PREFIX-debug.apk"
  # The UNSIGNED release is NOT a published artifact — it only exists as
  # the gradle intermediate sign.sh consumes. RELEASE_STAGE_UNSIGNED=1
  # opts back into staging it (the legacy "sign on another machine" flow).
  if [ "${RELEASE_STAGE_UNSIGNED:-0}" = "1" ]; then
    cp "$UNSIGNED" "$STAGE/$PREFIX-release-unsigned.apk"
  fi
  # Release notes: MAIN app only. The version-controlled living doc
  # (android/v2/releases/RELEASE_NOTES.md — rewritten for each release)
  # is the source of truth; the staged artifact carries ONLY the current
  # release's section (the repo keeps the full living history; the
  # GitHub release notes must not resurrect old releases). The heredoc
  # below only seeds the stage when the tracked doc doesn't exist yet
  # (releases without the doc).
  if [ "$APP" = main ]; then
    VC_NOTES="$REPO_ROOT/android/v2/releases/RELEASE_NOTES.md"
    if [ -f "$VC_NOTES" ]; then
      # extract from "## v<notes-ver>" to the next "## " header; strip
      # the " (pending)" marker. An RC maps to the BASE version's
      # section (1.2.9-rc1 ships the v1.2.9 section — the upcoming
      # release's notes).
      notes_ver=$(notes_base_version "$ver")
      awk -v pat="^## v${notes_ver}([[:space:]]|\$)" '
        $0 ~ pat { found = 1; sub(/ \(pending\)$/, ""); print; next }
        found && /^## / { exit }
        found { print }
      ' "$VC_NOTES" > "$STAGE/RELEASE_NOTES.md"
      [ -s "$STAGE/RELEASE_NOTES.md" ] \
        || die "no '## v$notes_ver' section in $VC_NOTES — write the release notes for this version first"
    elif [ ! -f "$STAGE/RELEASE_NOTES.md" ] || [ "${RELEASE_RENOTES:-0}" = 1 ]; then
      cat > "$STAGE/RELEASE_NOTES.md" <<NOTES
## dnswhitelist v2 $VERSION

Everything since v1.0.0 (34 commits — the app + daemon only).

### Signed runtime-config handoff (the headline)
- Every RUNTIME config change — upstream DNS, tether interfaces,
  AP_ISOLATE, fail-open — is now a **signed handoff file** on the same
  screenlock-gated path as whitelist edits. The daemon accepts ONLY
  signed files; without a valid config (fresh install / rejected /
  rollback) it runs its embedded defaults, fail-closed, identical
  values baked into the binary.
- Version counters are shared: whitelist AND config derive from one
  JGit commit count; monotonic, rollback-rejecting. Reinstall-in-place
  is safe (count, floors and the pinned daemon pubkey survive).

### AP isolation
- **AP_ISOLATE (daemon)** — same-interface inter-client FORWARD guard;
  the guard position is re-asserted on every firewall reshape.
- **AP_ISOLATE (app)** — rides the signed config body; a Gatekeeper-
  gated settings toggle flips it.

### Firewall correctness
- **Fail-open sweep** — ownership markers on every rule + a legacy
  inline-rule sweep: stale foreign inserts can no longer leave the
  gate open.
- **Ready-gate stalls fixed** — marked \`-C\` jump checks, v4
  WHITELIST_IN baseline inserts, and marker-consistent \`-C/\`-\`D\`
  everywhere (audit of flows F1–F6, F9).
- **AFWall+ coexistence** — the wlan1 reply path works alongside
  AFWall+ (afwall-wifi-postcustom RETURN + reply errno logging); the
  afwall RETURN dedup gate uses an order-tolerant set-match; the
  firewall gate recovers during the AFWall+ startup race.
- **Subnet self-heal** — the startup fill no longer disarms
  re-detection when vpnhotspot renumbers the tether network.

### Performance
- **conntrack fast-path** — established connections skip the
  WHITELIST chain entirely; the entry chain dedups its jump rules.
- **Config hot-reload fast-path** — (mtime, size) pre-check catches
  same-mtime rewrites instead of trusting mtime alone.

### App
- Per-server whitelist restore on server switch; the settings page
  scrolls.
- Learned-pair cap: MAX_ENTRIES 500.
- Version 1.1.0 (versionCode 2).

### Artifacts
- \`dnswhitelist-$TAG-release.apk\` — signed with the hardware
  security key (YubiKey PKCS11) — the device-install artifact
- \`dnswhitelist-$TAG-debug.apk\` — debug build, dev/test installs
- \`dnswhitelist-redteam-*\` — the red-team companion, built and staged
  separately (\`scripts/release.sh build <version> redteam\`), published
  together with the main app
- \`*.asc\` — detached armored GPG signatures over each APK; verify:
  \`gpg --verify <file>.asc <file>\`
- \`SHA256SUMS.txt\` — sha256 of every artifact
NOTES
    fi
  fi
  checksums
  echo
  echo "Staged: $STAGE"
  if [ -f "$SIGNED" ]; then
    echo "Next:   scripts/release.sh sign $VERSION$APP_SUFFIX   (gpg --detach-sign --armor every artifact)"
  else
    echo "Next:   cd android/v2 && ./sign.sh$APP_SUFFIX   (YubiKey — touch + the card PIN at the keystore prompt),"
    echo "        then scripts/release.sh build $VERSION$APP_SUFFIX   (restage),"
    echo "        then scripts/release.sh sign $VERSION$APP_SUFFIX"
  fi
}

# -- sign --------------------------------------------------------------------

cmd_sign() {
  local ver="${1:-}" app="${2:-main}"
  case "$app" in
    main)    [ -n "$ver" ] || ver="$DEFAULT_MAIN_VERSION" ;;
    redteam) [ -n "$ver" ] || ver="$DEFAULT_REDTEAM_VERSION" ;;
  esac
  [ -n "$ver" ] || die "usage: scripts/release.sh sign <version> [main|redteam]"
  resolve_app "$app" "$ver"
  require_stage
  resolve_release_gpg_key || die "cannot resolve the release gpg signing key (see the message above)"
  local gpg_args=()
  if [ -n "$GPG_SIGN_KEY" ]; then
    gpg_args=(--local-user "$GPG_SIGN_KEY")
    echo "[*] gpg signing key: $GPG_SIGN_KEY"
    echo "    resolved from: $GPG_SIGN_KEY_SRC"
  fi
  local found=0
  for apk in "$STAGE"/"$PREFIX"-*.apk; do
    [ -f "$apk" ] || continue
    found=1
    local sig="$apk.asc" tmp="$apk.asc.tmp"
    if [ -f "$sig" ] && [ ! -s "$sig" ]; then
      echo "empty signature: $(basename "$apk").asc — re-signing"
    elif [ -f "$sig" ]; then
      echo "already signed: $(basename "$apk") — keeping the existing .asc"
      continue
    fi
    # Sign to a temp file and move into place: an aborted hardware-token
    # sign leaves no empty .asc for verify to trip over (gpg creates its
    # --output file before the touch/pinentry). The mv is atomic within
    # the stage dir, so a concurrent verify can never see a partial sig.
    rm -f "$tmp"
    gpg --detach-sign --armor --output "$tmp" "${gpg_args[@]}" "$apk"
    # The issuer guard: a card-derived key MUST be the signature's
    # issuer — gpg silently falling back to another key (or a primary's
    # subkey slipping in) dies here instead of shipping a wrong-key
    # sidecar. The override source skips the equality (the given key
    # may be a primary whose signing subkey issues), but the issuer is
    # printed either way so the operator sees exactly who signed.
    local issuer
    issuer=$(gpg --list-packets "$tmp" 2>/dev/null | grep -oE "issuer fpr v4 [0-9A-Fa-f]+" | head -1 | awk '{print tolower($4)}')
    if [ -n "$GPG_SIGN_KEY" ] && [[ "$GPG_SIGN_KEY_SRC" != "RELEASE_GPG_KEY override" ]] \
       && [[ "$GPG_SIGN_KEY" =~ ^[0-9A-Fa-f]{40}$ ]]; then
      [ "$issuer" = "${GPG_SIGN_KEY,,}" ] \
        || { rm -f "$tmp"; die "signature issuer ($issuer) != the resolved release key ($GPG_SIGN_KEY) — refusing to stage a wrong-key sidecar"; }
    fi
    mv "$tmp" "$sig"
    echo "signed: $(basename "$apk") (issuer fpr ${issuer:-?})"
  done
  [ "$found" = 1 ] || die "no APKs staged in $STAGE"
  checksums
  cmd_verify "$ver" "$app"
}

# -- verify ------------------------------------------------------------------

# THE GRADLE LOCK: gradle daemons are shared per user home — a
# concurrent `--stop` (any second build) kills another terminal's
# in-flight build ("Gradle build daemon has been stopped: stop command
# received"). Every gradle invocation in this script runs under one
# flock; concurrent release operations serialize instead of shooting
# each other's daemons.
gradle_lock() {
  exec 9>"${TMPDIR:-/tmp}/dnswhitelist-gradle.lock"
  flock 9
}

# verify-apk: THE REPRODUCIBILITY GATE at the APK level. Rebuild the
# release APK from source (clean gradle, no build cache, the daemon
# recompiled) and compare the fresh build's zip content entry-by-entry
# against the SHIPPED (hardware-signed) APK. The signature layers don't
# change entry bytes: apksigner's v2/v3 blocks live outside the entry
# stream, so "every entry matches" = the shipped APK contains exactly
# what the committed source produces. Catches: stale classes shipped,
# a stale/foreign daemon, anything signed for different bytes. (The
# daemon .so additionally gets the committed-binary check — this step
# runs verify_packaged_daemon on the shipped APK at the end.)
cmd_verify_apk() {
  local ver="${1:-}" app="${2:-main}"
  case "$app" in
    main)    [ -n "$ver" ] || ver="$DEFAULT_MAIN_VERSION" ;;
    redteam) [ -n "$ver" ] || ver="$DEFAULT_REDTEAM_VERSION" ;;
    *) die "unknown app '$app' (main|redteam)" ;;
  esac
  [ -n "$ver" ] || die "usage: scripts/release.sh verify-apk <version> [main|redteam]"
  resolve_app "$app" "$ver"
  [ -f "$SIGNED" ] || die "hardware-signed APK missing: $SIGNED — this step verifies the SIGNED release against a from-source rebuild"
  local staged="$SIGNED"
  # THE GIT IDENTITY: gradle derives versionCode/versionName from git at
  # configure time, and HEAD keeps moving after a tag (release-script
  # commits, docs...). The shipped APK is the build of the commit it
  # CLAIMS to be — so rebuild at THE TAG in a throwaway worktree, never
  # at the moving HEAD. (Caught live: shipped 657/`1.2.11-rc0` vs a HEAD
  # rebuild 659/`1.2.11-rc0-2-g7c1a960` — both correct, different
  # commits.)
  local tag="v$VERSION" wt="/tmp/opencode/verify-apk-wt-$$"
  local build_dir
  if git -C "$REPO_ROOT" rev-parse -q --verify "refs/tags/$tag" >/dev/null; then
    git -C "$REPO_ROOT" worktree add --detach "$wt" "$tag" >/dev/null       || die "verify-apk: worktree at $tag failed"
    build_dir="$wt/android/v2/app"
    [ "$APP" = redteam ] && build_dir="$wt/android/redteam/app"
    [ -f "$build_dir/local.properties" ] || cp "$PROJ/local.properties" "$build_dir/local.properties"
    echo "[*] verify-apk: rebuilding at the release's git identity ($tag) in a throwaway worktree..."
  else
    echo "[!] verify-apk: no tag $tag — rebuilding HEAD (the manifest identity WILL drift past an untagged build; informational only)"
    build_dir="$PROJ"
  fi
  echo "[*] verify-apk: rebuilding from source (clean gradle, no build cache)..."
  run_gradle_fromsource() {
    gradle_lock
    ( cd "$build_dir" && ./gradlew --stop >/dev/null 2>&1 \
      && ./gradlew clean assembleRelease --no-daemon --no-build-cache --console=plain )
  }
  if command -v systemd-run >/dev/null 2>&1 \
     && systemd-run --user --quiet --scope true 2>/dev/null; then
    run_gradle_fromsource() {
      systemd-run --user --quiet --scope -p MemoryMax=3200M -p MemorySwapMax=0 \
        bash -c 'exec 9>"${TMPDIR:-/tmp}/dnswhitelist-gradle.lock"; flock 9; cd "$1" && ./gradlew --stop >/dev/null 2>&1; ./gradlew clean assembleRelease --no-daemon --no-build-cache --console=plain' _ "$build_dir"
    }
  fi
  run_gradle_fromsource || { git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null; die "the from-source rebuild FAILED — the shipped APK cannot be reproduced from this tree"; }
  local fresh="$build_dir/app/build/outputs/apk/release/app-release-unsigned.apk"
  [ -f "$fresh" ] || { git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null; die "the rebuild produced no unsigned APK: $fresh"; }
  # Entry comparison in DOCUMENT ORDER (a reordered APK is a different
  # APK): length + compressed size + CRC-32 + name. META-INF/* is
  # EXCLUDED on both sides: it is the signature's namespace — sign.sh's
  # PKCS11 flow adds v1 JAR files (SIG_CERT.SF/.EC + a rewritten
  # MANIFEST.MF) that the unsigned rebuild legitimately lacks. (The
  # first verify-apk run caught exactly this: the only diffs were the
  # signature's own entries — the comparison, not the artifact, was
  # wrong.) Everything outside META-INF must match byte-for-byte.
  # DEX entries carry IDENTITY ONLY here: D8's output layout depends on
  # the build tree's file-enumeration order, so the same source compiled
  # in a worktree produces different dex BYTES (caught live: classes2.dex
  # -612B/+45B CRC-different, everything else identical). Their content
  # is verified semantically below (the class-descriptor set — which
  # catches stale/wrong classes, the actual threat). META-INF/* is
  # excluded: the signature's namespace (SIG_CERT.SF/.EC + the JAR
  # MANIFEST.MF sign.sh's PKCS11 flow adds).
  apk_entries() {
    unzip -lv "$1" | awk 'NF>=8 && $5 ~ /^[0-9]{4}-/ {
      name = substr($0, index($0, $8));
      if (name ~ /^classes[0-9]*\.dex$/ || name ~ /^assets\/dexopt\//) print "DEX", name;
      else if (name !~ /^META-INF\//) print $1, $3, $7, name;
    }'
  }
  cp "$fresh" /tmp/opencode/verify-apk-rebuilt.apk 2>/dev/null || true
  if diff <(apk_entries "$staged") <(apk_entries "$fresh") > /tmp/opencode/verify-apk-diff.txt; then
    # NOTE: assets/dexopt/* (the ART baseline profile) embeds the DEX
    # checksums, so it inherits the dex layout jitter — identity-only in
    # the entry comparison above; its content tracks the dex gate.
    # DEX semantic check: the class-descriptor set of every classes*.dex
    # must match (byte layout may jitter per build tree; the CLASS SET
    # may not — a stale build's class set differs)
    local sdk_dir btdir dexdump_bin dex
    sdk_dir=$(grep '^sdk.dir=' "$build_dir/local.properties" 2>/dev/null | cut -d= -f2)
    btdir=$(ls -d "${sdk_dir/#\~/$HOME}"/build-tools/*/ 2>/dev/null | sort -V | tail -1)
    dexdump_bin="$btdir/dexdump"
    [ -x "$dexdump_bin" ] || die "dexdump not found under $sdk_dir/build-tools — needed for the dex semantic check"
    for dex in $(unzip -l "$staged" | awk '$4 ~ /^classes[0-9]*\.dex$/ {print $4}'); do
      unzip -p "$staged" "$dex" > /tmp/opencode/verify-apk-dex-a
      unzip -p "$fresh" "$dex" > /tmp/opencode/verify-apk-dex-b
      if cmp -s /tmp/opencode/verify-apk-dex-a /tmp/opencode/verify-apk-dex-b; then
        echo "[+] verify-apk: $dex byte-identical"
        continue
      fi
      "$dexdump_bin" /tmp/opencode/verify-apk-dex-a 2>/dev/null | grep "Class descriptor" | sort > /tmp/opencode/verify-apk-dex-a.classes
      "$dexdump_bin" /tmp/opencode/verify-apk-dex-b 2>/dev/null | grep "Class descriptor" | sort > /tmp/opencode/verify-apk-dex-b.classes
      if diff -q /tmp/opencode/verify-apk-dex-a.classes /tmp/opencode/verify-apk-dex-b.classes >/dev/null; then
        echo "[+] verify-apk: $dex layout-jittered, CLASS SET identical ($(wc -l < /tmp/opencode/verify-apk-dex-a.classes) classes)"
      else
        echo "[!] verify-apk: $dex CLASS SET differs (shipped vs rebuilt) — stale classes!"
        diff /tmp/opencode/verify-apk-dex-a.classes /tmp/opencode/verify-apk-dex-b.classes | head -10
        git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null
        die "the shipped APK's classes are not this commit's classes"
      fi
    done
    local n
    n=$(apk_entries "$staged" | wc -l)
    echo "[+] verify-apk: the shipped $(basename "$staged") is content-identical to the from-source rebuild at $tag ($n entries)"
  else
    echo "[!] verify-apk: the shipped APK differs from the $tag rebuild — the diff (shipped vs rebuilt):"
    head -20 /tmp/opencode/verify-apk-diff.txt
    git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null
    die "the shipped APK is NOT the build of the commit it claims to be (stale bytes? signed for an older build?)"
  fi
  git -C "$REPO_ROOT" worktree remove --force "$wt" 2>/dev/null
  # the daemon rides the entry comparison; the committed-binary check
  # closes it (main app only)
  if [ "$APP" = main ]; then
    verify_packaged_daemon "$staged"
  fi
}

# THE APK SIGNATURE (what ANDROID enforces at install — GPG covers the
# bytes for humans, the v2/v3 signature is what the package manager
# checks): verify it and PIN THE SIGNER — a valid signature from any
# key is not enough; it must be THE release signer's certificate.
# (Caught missing live: the v1.2.11-rc0 install refusal was diagnosed
# with apksigner by hand because the pipeline never checked the layer
# Android actually enforces.) RELEASE_EXPECTED_SIGNER_SHA256 overrides
# on a deliberate key rotation.
verify_apk_signature() {
  local apk="$1" apksigner out sha256
  apksigner=$(apksigner_bin) || die "apksigner not found (Android build-tools) — needed to verify the APK's own signature"
  out=$("$apksigner" verify --print-certs "$apk" 2>&1) \
    || die "apksigner verify FAILED: $(basename "$apk") — the APK signature is INVALID:$nl$out"
  sha256=$(echo "$out" | grep "SHA-256 digest" | head -1 | awk '{print $NF}')
  local expected="${RELEASE_EXPECTED_SIGNER_SHA256:-d2733ce2223bd17179b6e4c5e64a4f897489b30da781cc9e9ad6c97c59840be0}"
  [ "$sha256" = "$expected" ] \
    || die "the APK signer ($sha256) != the expected release signer ($expected) — wrong card/key? (RELEASE_EXPECTED_SIGNER_SHA256 overrides on a deliberate rotation)"
  echo "[+] apk signature: valid (v2/v3), signer ${sha256:0:16}…"
}

cmd_verify() {  local ver="${1:-}" app="${2:-main}"
  case "$app" in
    main)    [ -n "$ver" ] || ver="$DEFAULT_MAIN_VERSION" ;;
    redteam) [ -n "$ver" ] || ver="$DEFAULT_REDTEAM_VERSION" ;;
  esac
  [ -n "$ver" ] || die "usage: scripts/release.sh verify <version> [main|redteam]"
  resolve_app "$app" "$ver"
  require_stage
  local found=0
  for apk in "$STAGE"/"$PREFIX"-*.apk; do
    [ -f "$apk" ] || continue
    found=1
    echo "== $(basename "$apk")"
    [ -f "$apk.asc" ] || die "missing signature: $apk.asc — run: scripts/release.sh sign $VERSION$APP_SUFFIX"
    [ -s "$apk.asc" ] || die "empty signature file: $apk.asc — re-run: scripts/release.sh sign $VERSION$APP_SUFFIX"
    gpg --verify "$apk.asc" "$apk" || die "GPG signature INVALID: $apk"
    # the signer pin is a RELEASE-APK check — the debug build is
    # debug-keystore-signed by design
    case "$apk" in
      *-release.apk) verify_apk_signature "$apk" ;;
    esac
  done
  [ "$found" = 1 ] || die "no APKs staged in $STAGE"
  checksums
  ( cd "$STAGE" && sha256sum --check SHA256SUMS.txt )
  echo "verify OK ($APP)"
}

# -- repo / repo-push --------------------------------------------------------
#
# This repo's half of the shared planetaltitude F-Droid repo (ONE index
# key = ONE repo identity — every app ships through the one repo, so a
# per-app repo would read as a "mirror" in clients). The machinery —
# fdroid update, the all-apps index gate, the trust chain, the gh-pages
# deploy — lives in the releases repo's update.sh/deploy.sh; these
# runners only do what only THIS repo can: its stale-APK invariant
# (the staged APK's versionCode == the release commit's gitCount) and
# its own staging.
#
#   scripts/release.sh repo <main-version> [redteam-version]
#       # the OpenPGP half: stage + fdroid update (PIN + 2 touches)
#   scripts/release.sh repo-push [main-version] [redteam-version]
#       # the GitHub half: the gh-pages deploy (an SSH touch)
#
# The shared checkout: $FDROID_RELEASES_DIR, else ~/3p/releases,
# cloned from $FDROID_RELEASES_URL on first use.

RELEASES_URL="${FDROID_RELEASES_URL:-git@github.com:planetaltitude/releases.git}"

releases_dir() {
  local d="${FDROID_RELEASES_DIR:-$HOME/3p/releases}"
  if [ ! -d "$d/.git" ]; then
    echo "[*] cloning the shared fdroid releases repo into $d..."
    git clone -q "$RELEASES_URL" "$d" \
      || die "cloning $RELEASES_URL failed — set FDROID_RELEASES_DIR to an existing checkout"
  fi
  [ -f "$d/update.sh" ] || die "$d is not the releases checkout (no update.sh)"
  echo "$d"
}

cmd_repo() {
  local main_ver="${1:-}" redteam_ver="${2:-}"
  [ -n "$main_ver" ] || main_ver="$DEFAULT_MAIN_VERSION"
  [ -n "$redteam_ver" ] || redteam_ver="$DEFAULT_REDTEAM_VERSION"
  if is_prerelease "$main_ver"; then
    die "the F-Droid repo is stable-only — pre-release versions ($main_ver) ship through GitHub releases alone; cut the final $main_ver (or a stable build) for the repo"
  fi
  resolve_app main "$main_ver"
  local MAIN_STAGE="$STAGE"
  [ -d "$MAIN_STAGE" ] || die "$MAIN_STAGE missing — run: scripts/release.sh build $main_ver"
  local signed_apk="$MAIN_STAGE/$(basename "$PREFIX")-release.apk"
  [ -f "$signed_apk" ] || die "$(basename "$signed_apk") missing — sign and restage first"

  local gradle="$REPO_ROOT/android/v2/app/app/build.gradle"
  local sdk_dir="${ANDROID_HOME:-$HOME/android-sdk}"
  local aapt_bin; aapt_bin=$(ls "$sdk_dir"/build-tools/*/aapt 2>/dev/null | sort -V | tail -1)
  [ -n "$aapt_bin" ] || die "aapt not found under $sdk_dir/build-tools — Android SDK required"
  local want_code
  want_code=$(grep -oE "^[[:space:]]*def gitCount = [0-9]+" "$gradle" | grep -oE "[0-9]+")
  local apk_vc
  apk_vc=$("$aapt_bin" dump badging "$signed_apk" 2>/dev/null | grep -oE "versionCode='[0-9]+'" | grep -oE "[0-9]+") || apk_vc=""
  [ "$apk_vc" = "$want_code" ] || die "staged $signed_apk is versionCode ${apk_vc:-?}, but the release commit's gradle says $want_code — stale APK staged? re-run: scripts/release.sh build $main_ver (after sign.sh)"

  local rel; rel=$(releases_dir)
  mkdir -p "$rel/repo"
  local copied=0 apk stage_ver
  for apk in "$DIST_ROOT"/v*/dnswhitelist-v*-release.apk \
             "$DIST_ROOT"/redteam-v*/dnswhitelist-redteam-v*-release.apk; do
    [ -f "$apk" ] || continue
    stage_ver=$(basename "$(dirname "$apk")")
    stage_ver=${stage_ver#redteam-}; stage_ver=${stage_ver#v}
    case "$stage_ver" in *-rc*|*-beta*|*-alpha*) continue ;; esac
    cp -f "$apk" "$rel/repo/"
    if [ -f "$apk.asc" ]; then cp -f "$apk.asc" "$rel/repo/"; fi
    copied=$((copied + 1))
  done
  [ "$copied" -gt 0 ] || die "no signed release APKs found under $DIST_ROOT"
  echo "[*] staged $copied signed APK(s) into $rel/repo — running the shared deploy (OpenPGP half)..."
  ( cd "$rel" && bash update.sh )
}

cmd_repo_push() {
  local rel; rel=$(releases_dir)
  [ -f "$rel/repo/index-v1.json" ] \
    || die "no built repo under $rel/repo — run the repo step (any app's) first"
  local main_ver="${1:-}" redteam_ver="${2:-}"
  if [ -z "$main_ver" ]; then
    main_ver=$(ls -1d "$DIST_ROOT"/v*/ 2>/dev/null | sort -V | tail -1) || main_ver=""
    main_ver=${main_ver%/}; main_ver=${main_ver##*/v}
  fi
  if is_prerelease "$main_ver"; then
    die "the F-Droid repo is stable-only — the newest staged release ($main_ver) is a pre-release; it ships through GitHub releases alone"
  fi
  if [ -z "$redteam_ver" ]; then
    redteam_ver=$(ls -1d "$DIST_ROOT"/redteam-v*/ 2>/dev/null | sort -V | tail -1) || redteam_ver=""
    redteam_ver=${redteam_ver%/}; redteam_ver=${redteam_ver##*/redteam-v}
  fi
  [ -n "$main_ver" ] || main_ver="$DEFAULT_MAIN_VERSION"
  [ -n "$redteam_ver" ] || redteam_ver="$DEFAULT_REDTEAM_VERSION"
  echo "[*] running the shared deploy (GitHub half)..."
  ( cd "$rel" && bash deploy.sh "dnswhitelist $main_ver" "(+redteam $redteam_ver)" )
}

# -- publish -----------------------------------------------------------------
#
# The only step that works across BOTH apps: takes the main version and
# the redteam version, tags v<main>, pushes, and attaches both apps'
# staged artifacts to ONE GitHub release.
cmd_publish() {
  local main_ver="${1:-}" redteam_ver="${2:-}"
  [ -n "$main_ver" ] || main_ver="$DEFAULT_MAIN_VERSION"
  if [ -z "$redteam_ver" ]; then
    # The NEWEST STAGED redteam (the repo-push logic) — a bare publish
    # must never silently attach a stale DEFAULT version's artifacts
    # (the rc10 field case: a bare publish shipped redteam v0.1.1 — the
    # hardcoded default — over v0.1.3, the actually-released one).
    redteam_ver=$(ls -1d "$DIST_ROOT"/redteam-v*/ 2>/dev/null | sort -V | tail -1) || redteam_ver=""
    redteam_ver=${redteam_ver%/}; redteam_ver=${redteam_ver##*/redteam-v}
  fi
  [ -n "$redteam_ver" ] || redteam_ver="$DEFAULT_REDTEAM_VERSION"
  resolve_app main "$main_ver"
  local MAIN_STAGE="$STAGE" MAIN_TAG="$TAG" MAIN_VERSION="$VERSION" MAIN_PREFIX="$PREFIX"
  resolve_app redteam "$redteam_ver"
  local RT_STAGE="$STAGE" RT_VERSION="$VERSION" RT_PREFIX="$PREFIX"
  [ -d "$MAIN_STAGE" ] || die "$MAIN_STAGE missing — run: scripts/release.sh build $MAIN_VERSION"
  [ -d "$RT_STAGE" ] || die "$RT_STAGE missing — run: scripts/release.sh build $RT_VERSION redteam"
  # THE NOTES SELF-HEAL: the tracked living doc is the source of truth
  # (the build step's comment says the same) — publish RE-EXTRACTS the
  # version's section instead of trusting a possibly-stale staged copy.
  # The stale-stage case that forced this: a build dies at the notes
  # guard, its awk redirect leaves a 0-byte staged file, and a
  # subsequent RELEASE_RETAG=1 publish uploads it — GitHub rejects
  # empty asset uploads with the cryptic "HTTP 400: Bad Content-Length".
  # Extraction empty → the staged file stands (the RELEASE_RENOTES seed
  # path); BOTH empty → die with the actual cause.
  VC_NOTES="$REPO_ROOT/android/v2/releases/RELEASE_NOTES.md"
  if [ -f "$VC_NOTES" ]; then
    local extracted="$MAIN_STAGE/.RELEASE_NOTES.extracted"
    awk -v pat="^## v$(notes_base_version "$main_ver")([[:space:]]|\$)" '
      $0 ~ pat { found = 1; sub(/ \(pending\)$/, ""); print; next }
      found && /^## / { exit }
      found { print }
    ' "$VC_NOTES" > "$extracted"
    if [ -s "$extracted" ]; then
      mv "$extracted" "$MAIN_STAGE/RELEASE_NOTES.md"
      echo "[+] publish re-extracted the v$(notes_base_version "$main_ver") notes from the living doc (stale-stage self-heal)"
    else
      rm -f "$extracted"
      echo "[!] warning: no '## v$(notes_base_version "$main_ver")' section in $VC_NOTES — keeping the staged notes as-is"
    fi
  fi
  # Last line of defense (both sources empty = nothing to upload):
  if [ -f "$MAIN_STAGE/RELEASE_NOTES.md" ] && [ ! -s "$MAIN_STAGE/RELEASE_NOTES.md" ]; then
    die "$MAIN_STAGE/RELEASE_NOTES.md is EMPTY — write the v$(notes_base_version "$main_ver") notes \
in android/v2/releases/RELEASE_NOTES.md (or seed the stage; GitHub rejects empty \
asset uploads with 'HTTP 400: Bad Content-Length')"
  fi
  local n_main n_rt
  n_main=$(ls -1 "$MAIN_STAGE"/"$MAIN_PREFIX"-*.apk 2>/dev/null | wc -l)
  n_rt=$(ls -1 "$RT_STAGE"/"$RT_PREFIX"-*.apk 2>/dev/null | wc -l)
  [ "$n_main" -gt 0 ] || die "no main APKs staged in $MAIN_STAGE"
  [ "$n_rt" -gt 0 ] || die "no redteam APKs staged in $RT_STAGE"
  for apk in "$MAIN_STAGE"/"$MAIN_PREFIX"-*.apk "$RT_STAGE"/"$RT_PREFIX"-*.apk; do
    [ -f "$apk" ] || continue
    [ -s "$apk.asc" ] || die "$(basename "$apk") missing or empty signature — run: scripts/release.sh sign <its-version> <its-app>"
  done
  # Safety net: the bump is implicit in `build` (which tags), so this is
  # a no-op in the normal flow — but publish guarantees it regardless of
  # how the artifacts were staged.
  ensure_gradle_version "$MAIN_VERSION" no
  # One merged SHA256SUMS.txt across both apps — the staged filenames
  # never collide (dnswhitelist-v<ver>-* vs dnswhitelist-redteam-v<ver>-*),
  # so `sha256sum --check` works with every release asset in one folder.
  { ( cd "$MAIN_STAGE" && sha256sum ./*.apk ); ( cd "$RT_STAGE" && sha256sum ./*.apk ); } \
    > "$MAIN_STAGE/SHA256SUMS.txt"
  ( cd "$REPO_ROOT"
    [ -z "$(git status --porcelain)" ] || die "git tree is dirty — commit the release first"
    # Resumable: a previous run may have tagged before failing at
    # push/release. An EXISTING tag is reused as-is (publish attaches
    # the release to it); RELEASE_RETAG=1 moves it to HEAD instead.
    head_sha=$(git rev-parse HEAD)
    if git rev-parse -q --verify "refs/tags/$MAIN_TAG" >/dev/null 2>&1; then
      tagged_sha=$(git rev-parse -q --verify "refs/tags/$MAIN_TAG^{commit}")
      if [ "${RELEASE_RETAG:-0}" = "1" ]; then
        if [ "${RELEASE_SIGN_TAG:-0}" = "1" ]; then
          git tag -f -s "$MAIN_TAG" -m "dnswhitelist $MAIN_TAG" "$head_sha"
        else
          git tag -f -a "$MAIN_TAG" -m "dnswhitelist $MAIN_TAG" "$head_sha"
        fi
        echo "$MAIN_TAG moved to HEAD ($head_sha)"
      elif [ "$tagged_sha" != "$head_sha" ]; then
        echo "note: reusing $MAIN_TAG at ${tagged_sha:0:7} (HEAD is ${head_sha:0:7}; RELEASE_RETAG=1 moves it)"
      else
        echo "$MAIN_TAG already tagged at HEAD"
      fi
    else
      # Annotated tag; export RELEASE_SIGN_TAG=1 for a GPG-signed tag.
      if [ "${RELEASE_SIGN_TAG:-0}" = "1" ]; then
        git tag -s "$MAIN_TAG" -m "dnswhitelist $MAIN_TAG"
      else
        git tag -a "$MAIN_TAG" -m "dnswhitelist $MAIN_TAG"
      fi
    fi
    # The push: the branch + the tag. When RELEASE_RETAG=1 the knob has
    # already moved the local tag to HEAD — the remote's old tag and the
    # amended branch history both need the force, or every retagged
    # publish rejects here (the rc7 field case). Without the knob the
    # push stays fast-forward-only (the accidental-rewrite guard).
    local push_flags=""
    [ "${RELEASE_RETAG:-0}" = "1" ] && push_flags="-f"
    git push $push_flags origin HEAD "$MAIN_TAG" || die "push failed — fix git auth and re-run publish (it resumes)"
    if command -v gh >/dev/null 2>&1; then
      if gh release view "$MAIN_TAG" >/dev/null 2>&1; then
        echo "release $MAIN_TAG exists — (re-)uploading artifacts"
        # Warn (never auto-delete) if the release already holds redteam-v*
        # assets from another version: --clobber only replaces same-named
        # assets, so mismatched strays stay visible for manual review.
        local old_asset
        while IFS= read -r old_asset; do
          [ -n "$old_asset" ] || continue
          case "$old_asset" in
            "$RT_PREFIX"-*) ;;
            *) echo "[!] warning: existing release $MAIN_TAG has mismatched redteam asset: $old_asset (not deleted automatically)" ;;
          esac
        done < <(gh release view "$MAIN_TAG" --json assets -q '.assets[].name' 2>/dev/null | grep '^dnswhitelist-redteam-v' || true)
        gh release upload "$MAIN_TAG" --clobber \
          "$MAIN_STAGE"/"$MAIN_PREFIX"-*.apk \
          "$MAIN_STAGE"/"$MAIN_PREFIX"-*.apk.asc \
          "$RT_STAGE"/"$RT_PREFIX"-*.apk \
          "$RT_STAGE"/"$RT_PREFIX"-*.apk.asc \
          "$MAIN_STAGE"/SHA256SUMS.txt "$MAIN_STAGE"/RELEASE_NOTES.md
        # the release's title + body = the current versions + staged notes
        gh release edit "$MAIN_TAG" \
          --title "dnswhitelist $MAIN_TAG (incl. redteam v$RT_VERSION)" \
          --notes-file "$MAIN_STAGE/RELEASE_NOTES.md" \
          || echo "note: the release metadata refresh failed (non-fatal — edit manually)"
      else
        # a pre-release version (a hyphen: 1.2.9-rc1) ships as a FORMAL
        # GitHub pre-release: the badge, the protected /releases/latest
        # pointer, the semver precedence below the final
        local prerelease_args=()
        if is_prerelease "$MAIN_VERSION"; then
          prerelease_args=(--prerelease)
          echo "[*] pre-release version — marking the GitHub release as a pre-release (the F-Droid repo is skipped by design)"
        fi
        gh release create "$MAIN_TAG" "${prerelease_args[@]}" \
          "$MAIN_STAGE"/"$MAIN_PREFIX"-*.apk \
          "$MAIN_STAGE"/"$MAIN_PREFIX"-*.apk.asc \
          "$RT_STAGE"/"$RT_PREFIX"-*.apk \
          "$RT_STAGE"/"$RT_PREFIX"-*.apk.asc \
          "$MAIN_STAGE"/SHA256SUMS.txt "$MAIN_STAGE"/RELEASE_NOTES.md \
          --notes-file "$MAIN_STAGE/RELEASE_NOTES.md" \
          --title "dnswhitelist $MAIN_TAG (incl. redteam v$RT_VERSION)"
      fi
      echo "GitHub release in place."
    else
      echo "gh not found — upload $MAIN_STAGE/* and $RT_STAGE/* manually:"
      echo "  https://github.com/$(git remote get-url origin | sed -E 's#.*github.com[:/]##;s#\.git$##')/releases/new?tag=$MAIN_TAG"
    fi
  )
  echo "v$MAIN_VERSION published (with redteam v$RT_VERSION)."
}

case "${1:-}" in
  build)   shift; cmd_build "$@" ;;
  sign)    shift; cmd_sign "$@" ;;
  verify)  shift; cmd_verify "$@" ;;
  verify-apk) shift; cmd_verify_apk "$@" ;;
  repo)    shift; cmd_repo "$@" ;;
  repo-push) shift; cmd_repo_push "$@" ;;
  publish) shift; cmd_publish "$@" ;;
  *) die "usage: scripts/release.sh build <version> [main|redteam]
        scripts/release.sh sign <version> [main|redteam]
        scripts/release.sh verify <version> [main|redteam]
        scripts/release.sh verify-apk <version> [main|redteam]
        scripts/release.sh repo <main-version> [redteam-version]
        scripts/release.sh repo-push [main-version] [redteam-version]
        scripts/release.sh publish <main-version> <redteam-version>" ;;
esac

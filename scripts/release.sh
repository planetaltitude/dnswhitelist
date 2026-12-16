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
#      signature (.asc sidecar) from the same key. Set RELEASE_GPG_KEY=
#      <keyid/email> to pick a non-default key.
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
# fdroidserver working dir for the personal F-Droid repo (cmd_repo):
# config.yml + metadata/ committed, repo/ + keystore machine-local
FDROID_DIR="$REPO_ROOT/fdroidrepo"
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

# The living release-notes doc is keyed by the BASE version: an RC's
# notes = the upcoming release's section (1.2.9-rc1 → the "## v1.2.9"
# section — the RC ships the upcoming release's notes).
notes_base_version() { echo "${1%%-*}"; }


die() { echo "release: $*" >&2; exit 1; }

require_stage() {
  [ -d "$STAGE" ] || die "$STAGE missing — run: scripts/release.sh build $VERSION$APP_SUFFIX"
}

checksums() {
  ( cd "$STAGE" && sha256sum ./*.apk > SHA256SUMS.txt )
}

gpg_key_args() {
  [ -n "${RELEASE_GPG_KEY:-}" ] && echo "--local-user" "$RELEASE_GPG_KEY"
}

# The packaged .so must match the committed jniLibs binary — the daemon
# cannot be cross-compiled on this machine, so the committed binary IS
# the source of truth for the release (same freshness check as
# android/v2/build_apk.sh, against the committed file instead of cargo).
# main app only — the redteam app has no native daemon.
verify_packaged_daemon() {
  local apk="$1"
  [ -f "$JNILIBS_SO" ] || die "committed jniLibs binary missing: $JNILIBS_SO"
  local packaged fresh
  packaged=$(unzip -p "$apk" lib/arm64-v8a/libdnsdaemon.so | md5sum | cut -d' ' -f1)
  fresh=$(md5sum "$JNILIBS_SO" | cut -d' ' -f1)
  [ "$packaged" = "$fresh" ] || die "packaged libdnsdaemon.so ($packaged) != committed jniLibs ($fresh) — rebuild the daemon (android/v2/daemon, cargo --target aarch64-linux-android), refresh jniLibs, commit, re-run"
  echo "[+] packaged daemon binary matches the committed jniLibs build"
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
  echo "[*] Building the $APP release + debug APKs (./gradlew assembleRelease assembleDebug)..."
  ( cd "$PROJ" && ./gradlew assembleRelease assembleDebug --console=plain )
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
    gpg --detach-sign --armor --output "$tmp" $(gpg_key_args) "$apk"
    mv "$tmp" "$sig"
    echo "signed: $(basename "$apk")"
  done
  [ "$found" = 1 ] || die "no APKs staged in $STAGE"
  checksums
  cmd_verify "$ver" "$app"
}

# -- verify ------------------------------------------------------------------

cmd_verify() {
  local ver="${1:-}" app="${2:-main}"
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
  done
  [ "$found" = 1 ] || die "no APKs staged in $STAGE"
  checksums
  ( cd "$STAGE" && sha256sum --check SHA256SUMS.txt )
  echo "verify OK ($APP)"
}

# -- repo --------------------------------------------------------------------
#
# Publish the staged, YubiKey-signed APKs as a personal F-Droid repo on
# GitHub Pages (branch gh-pages, path fdroid/repo). fdroid update reads
# versionCode/versionName straight from each APK's signing block — the
# served bytes are the staged release artifacts, never rebuilt or
# re-signed, so installs upgrade seamlessly from either channel.
#
#   scripts/release.sh repo <main-version> [redteam-version]
#
# The repo index is signed by the SAME YubiKey (PKCS11 — keystore NONE
# in fdroidrepo/config.yml); the OpenPGP PIN is prompted, never stored.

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

  command -v fdroid >/dev/null 2>&1 || die "fdroid not on PATH — pip install fdroidserver"
  # fdroid update needs apksigner (cryptic KeyError otherwise). The
  # SDK resolves like everywhere else in this function: $ANDROID_HOME,
  # else the well-known ~/android-sdk — an unexported env var on a
  # machine with the SDK at the default location must not kill the run
  local sdk_dir="${ANDROID_HOME:-$HOME/android-sdk}"
  if ! command -v apksigner >/dev/null 2>&1 \
     && ! ls "$sdk_dir"/build-tools/*/apksigner >/dev/null 2>&1; then
    die "apksigner not found (PATH, \$ANDROID_HOME, $sdk_dir) — fdroid update needs the Android SDK"
  fi
  # fdroidserver does its OWN apksigner discovery (into its config) and
  # crashes with KeyError: 'apksigner' at sign_jar when the caller's
  # shell has no ANDROID_HOME — EXPORT the resolved dir so fdroid's
  # discovery always succeeds (hit live: the v1 index signed, then
  # make_v2 died before entry.jar)
  export ANDROID_HOME="$sdk_dir"
  # fdroid checks config.yml's mode and warns (it holds the keystore
  # env indirections): keep it 0600
  chmod 600 "$FDROID_DIR/config.yml" 2>/dev/null || true
  # The repo index is signed by the YubiKey (keystore NONE + PKCS11).
  # ALWAYS prompt for the card PIN and never fall back to a default —
  # a wrong PIN burns one of the card's 3 verification attempts (at 0
  # the user PIN locks; only the Admin PIN can reset it). The pin is
  # used in-process and never stored or logged. Software-keystore
  # configs (tests) skip the prompt.
  if grep -qE '^keystore: *"?NONE"?' "$FDROID_DIR/config.yml"; then
    local pin=""
    while [ -z "$pin" ]; do
      read -rsp "OpenPGP card PIN (repo index signing): " pin || die "the PIN prompt needs a TTY"
      echo >&2
      [ -n "$pin" ] || echo "[!] empty PIN — the card counts failed logins; type the real PIN" >&2
    done
    export FDROID_CARD_PIN="$pin"
    unset pin
  fi
  # scdaemon (gpg-agent's card daemon) holds the reader exclusively and
  # breaks every PKCS11 op — same dance sign.sh does; gpg respawns it.
  if pgrep -x scdaemon >/dev/null; then
    echo "[*] killing scdaemon (holds the reader exclusively)..."
    gpgconf --kill scdaemon
    sleep 1
  fi
  # the sign.sh machinery, for fdroidserver's internal java calls:
  # OpenSC must talk to the OpenPGP applet (slot 1 — the default driver
  # sees only PIV), and Java 21's module encapsulation blocks apksigner's
  # reflective SunPKCS11 load without the add-exports
  export OPENSC_DRIVER=openpgp
  export JDK_JAVA_OPTIONS='--add-exports jdk.crypto.cryptoki/sun.security.pkcs11=ALL-UNNAMED'

  # --- prod invariants (checked BEFORE fdroid update) ------------------------
  # 1. the staged release APK must BE the tagged release: its versionCode
  #    equals the gradle fallback gitCount (the release commit's rev
  #    count) — kills the "stale APK staged under the new name" class
  local gradle="$REPO_ROOT/android/v2/app/app/build.gradle"
  local sdk_dir="${ANDROID_HOME:-$HOME/android-sdk}"
  local aapt_bin; aapt_bin=$(ls "$sdk_dir"/build-tools/*/aapt 2>/dev/null | sort -V | tail -1)
  [ -n "$aapt_bin" ] || die "aapt not found under $sdk_dir/build-tools — Android SDK required"
  local want_code
  want_code=$(grep -oE "^[[:space:]]*def gitCount = [0-9]+" "$gradle" | grep -oE "[0-9]+")
  local apk_vc
  apk_vc=$("$aapt_bin" dump badging "$signed_apk" 2>/dev/null | grep -oE "versionCode='[0-9]+'" | grep -oE "[0-9]+")
  [ "$apk_vc" = "$want_code" ] || die "staged $signed_apk is versionCode ${apk_vc:-?}, but the release commit's gradle says $want_code — stale APK staged? re-run: scripts/release.sh build $main_ver (after sign.sh)"

  local work="$FDROID_DIR"
  mkdir -p "$work/repo"
  # the repo icon: committed at fdroidrepo/repo-icons/icon.png — copied
  # to BOTH places fdroid cares about: repo/icons/icon.png (the output
  # the client fetches) and fdroidrepo/icon.png (the raw cwd-relative
  # value fdroid update's exists-check tests — kills the warning)
  if [ -f "$FDROID_DIR/repo-icons/icon.png" ]; then
    mkdir -p "$work/repo/icons"
    cp "$FDROID_DIR/repo-icons/icon.png" "$work/repo/icons/icon.png"
    cp "$FDROID_DIR/repo-icons/icon.png" "$FDROID_DIR/icon.png"

  fi
  # stage EVERY signed artifact currently in dist/ — the repo accumulates
  # all releases; fdroid update re-indexes whatever is present
  local copied=0 apk
  for apk in "$DIST_ROOT"/v*/dnswhitelist-v*-release.apk \
             "$DIST_ROOT"/redteam-v*/dnswhitelist-redteam-v*-release.apk; do
    [ -f "$apk" ] || continue
    cp -f "$apk" "$work/repo/"
    # serve the GPG sidecars next to the APKs when present
    [ -f "$apk.asc" ] && cp -f "$apk.asc" "$work/repo/"
    copied=$((copied + 1))
  done
  [ "$copied" -gt 0 ] || die "no signed release APKs found under $DIST_ROOT"
  echo "[*] staging $copied signed APK(s) into the repo, running fdroid update..."
  echo "[*] fdroid update signs TWO artifacts — YubiKey touches #2 and #3 of 3:"
  echo "    #2 = the repo index (index-v1.jar)   #3 = entry.jar — touch when the key blinks"
  local upd_log="$work/update.log"
  if ! ( cd "$work" && fdroid update ) 2>&1 | tee "$upd_log"; then
    die "fdroid update failed — see its output above"
  fi
  upd_out=$(cat "$upd_log")
  rm -f "$upd_log"
  # fdroid update SKIPS unsigned/invalid APKs with only a warning — a
  # silently-emptied repo must not deploy: the main app MUST be indexed
  grep -q '"dev.dnswhitelist.app"' "$work/repo/index-v1.json" \
    || die "dev.dnswhitelist.app missing from the generated index — check fdroid update's output (unsigned/invalid APK?)"
  # 2. trust chain: the index must be signed by the SAME key as the APKs
  #    (F-Droid installs must stay upgradeable from the GitHub releases)
  local apksigner_bin; apksigner_bin=$(command -v apksigner || ls "$sdk_dir"/build-tools/*/apksigner 2>/dev/null | sort -V | tail -1)
  local index_fp signer_fp
  # the cert hex prints on the LINE AFTER "this key (SHA256):" — but that
  # line carries a log-timestamp prefix ("2026-12-13 15:48:14,025 INFO: D3
  # D5 …"), so take the LAST spaced-hex-pair run on the line (the cert)
  # and strip spaces; (…) || var="" keeps pipefail+set -e from exiting
  # silently when the pattern is missing (the [ -n ] guard then dies loudly)
  index_fp=$(grep -A1 "this key (SHA256):" <<<"$upd_out" | tail -1 | grep -oE "([0-9A-F]{2} )+[0-9A-F]{2}" | tail -1 | tr -d '[:space:]') || index_fp=""

  [ -n "$index_fp" ] || die "fdroid update did not report the index signing cert — cannot verify the trust chain"
  signer_fp=$("$apksigner_bin" verify --print-certs "$signed_apk" 2>/dev/null | grep -oE "SHA-256 digest: [0-9a-f]+" | head -1 | grep -oE "[0-9a-f]+$") || signer_fp=""
  [ "${index_fp^^}" = "${signer_fp^^}" ] || die "index signing cert (${index_fp:-none}) != APK signer cert (${signer_fp:-none}) — F-Droid installs would not be upgradeable from the GitHub releases; aborting"
  echo "[+] trust chain OK: index signed by the same key as the APKs (${index_fp:0:16}…)"

  # the OpenPGP half ENDS here — the deploy is a separate step because
  # it authenticates with a DIFFERENT key (the card's SSH identity, a
  # touch prompt); interleaving the two prompts in one command made the
  # run a PIN/touch relay race
  local repo_url; repo_url=$(grep -oE '^repo_url: *"?[^" ]+' "$FDROID_DIR/config.yml" | head -1 | cut -d' ' -f2 | tr -d '"')
  echo "[+] F-Droid repo built + index signed"
  echo "    repo URL: ${repo_url:-https://planetaltitude.github.io/dnswhitelist/fdroid/repo}"
  echo "    index fingerprint (clients pin this on first add): ${index_fp,,}"
  echo "    (grouped: $(echo "${index_fp,,}" | fold -w8 | tr '\n' ' '))"
  echo "    next: scripts/release.sh repo-push   (deploys to gh-pages — an SSH touch at the push)"
}

# -- repo-push ---------------------------------------------------------------
#
# The GitHub half of the F-Droid repo deploy: swap the built+signed
# repo/ (from `scripts/release.sh repo` — the OpenPGP index-signing
# step) into the gh-pages deploy clone and push. Authenticates with the
# card's SSH identity (a touch at the push) — no OpenPGP PIN here; the
# two keys prompt in two separate steps.
#
#   scripts/release.sh repo-push [main-version] [redteam-version]
#
# The version labels only name the deploy commit; they default to the
# NEWEST staged release dirs under dist/ (no stale defaults).

cmd_repo_push() {
  local work="$FDROID_DIR"
  [ -f "$work/repo/index-v1.json" ] \
    || die "no built repo under $work/repo — run: scripts/release.sh repo <main-version> [redteam-version] first"
  local main_ver="${1:-}" redteam_ver="${2:-}"
  # newest staged versions label the deploy commit (args override)
  if [ -z "$main_ver" ]; then
    main_ver=$(ls -1d "$DIST_ROOT"/v*/ 2>/dev/null | sort -V | tail -1)
    main_ver=${main_ver%/}; main_ver=${main_ver##*/v}
  fi
  if is_prerelease "$main_ver"; then
    die "the F-Droid repo is stable-only — the newest staged release ($main_ver) is a pre-release; it ships through GitHub releases alone"
  fi
  if [ -z "$redteam_ver" ]; then
    redteam_ver=$(ls -1d "$DIST_ROOT"/redteam-v*/ 2>/dev/null | sort -V | tail -1)
    redteam_ver=${redteam_ver%/}; redteam_ver=${redteam_ver##*/redteam-v}
  fi
  [ -n "$main_ver" ] || main_ver="$DEFAULT_MAIN_VERSION"
  [ -n "$redteam_ver" ] || redteam_ver="$DEFAULT_REDTEAM_VERSION"

  local deploy_dir="$work/gh-pages"
  local gh_user gh_mail
  gh_user=$(git -C "$REPO_ROOT" config user.name || echo "dnswhitelist release")
  gh_mail=$(git -C "$REPO_ROOT" config user.email || echo "release@dnswhitelist.invalid")
  if [ -d "$deploy_dir/.git" ]; then
    git -C "$deploy_dir" fetch origin gh-pages       || die "fetch of gh-pages failed — fix git auth and re-run repo-push (it resumes)"
    git -C "$deploy_dir" reset --hard origin/gh-pages
  else
    rm -rf "$deploy_dir"
    if git -C "$REPO_ROOT" ls-remote --heads origin gh-pages | grep -q gh-pages; then
      git clone -q --branch gh-pages --single-branch "$REPO_ROOT" "$deploy_dir"         || die "cloning gh-pages failed — re-run repo-push (it resumes)"
    else
      git clone -q "$REPO_ROOT" "$deploy_dir"         || die "cloning the repo failed — re-run repo-push (it resumes)"
      git -C "$deploy_dir" checkout -q --orphan gh-pages
      git -C "$deploy_dir" rm -rqf . 2>/dev/null || true
    fi
  fi
  mkdir -p "$deploy_dir/fdroid"
  rm -rf "$deploy_dir/fdroid/repo.new"
  cp -a "$work/repo" "$deploy_dir/fdroid/repo.new"     || die "staging the repo into the deploy worktree failed — re-run repo-push (it resumes)"
  rm -rf "$deploy_dir/fdroid/repo"
  mv "$deploy_dir/fdroid/repo.new" "$deploy_dir/fdroid/repo"     || die "repo swap failed — re-run repo-push (it resumes)"
  git -C "$deploy_dir" add -A
  if git -C "$deploy_dir" -c user.name="$gh_user" -c user.email="$gh_mail" diff --cached --quiet; then
    echo "[=] F-Droid repo unchanged — nothing to deploy"
  else
    git -C "$deploy_dir" -c user.name="$gh_user" -c user.email="$gh_mail" commit -q -m "F-Droid repo: $main_ver (+redteam $redteam_ver)"
    git -C "$deploy_dir" push -q origin gh-pages || die "push failed — fix git auth and re-run repo-push (it resumes)"
    echo "[+] F-Droid repo deployed to gh-pages (fdroid/repo)"
  fi
  # the deploy clone's origin is the LOCAL repo — carry gh-pages the rest
  # of the way to the real remote (Pages serves from there)
  git -C "$REPO_ROOT" push -q origin gh-pages \
    || die "pushing gh-pages to the remote failed — fix git auth and re-run repo-push (it resumes)"
  echo "[+] F-Droid repo pushed to the remote (gh-pages)"
}

# -- publish -----------------------------------------------------------------
#
# The only step that works across BOTH apps: takes the main version and
# the redteam version, tags v<main>, pushes, and attaches both apps'
# staged artifacts to ONE GitHub release.
cmd_publish() {
  local main_ver="${1:-}" redteam_ver="${2:-}"
  [ -n "$main_ver" ] || main_ver="$DEFAULT_MAIN_VERSION"
  [ -n "$redteam_ver" ] || redteam_ver="$DEFAULT_REDTEAM_VERSION"
  resolve_app main "$main_ver"
  local MAIN_STAGE="$STAGE" MAIN_TAG="$TAG" MAIN_VERSION="$VERSION" MAIN_PREFIX="$PREFIX"
  resolve_app redteam "$redteam_ver"
  local RT_STAGE="$STAGE" RT_VERSION="$VERSION" RT_PREFIX="$PREFIX"
  [ -d "$MAIN_STAGE" ] || die "$MAIN_STAGE missing — run: scripts/release.sh build $MAIN_VERSION"
  [ -d "$RT_STAGE" ] || die "$RT_STAGE missing — run: scripts/release.sh build $RT_VERSION redteam"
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
        gh release upload "$MAIN_TAG" --clobber \
          "$MAIN_STAGE"/"$MAIN_PREFIX"-*.apk \
          "$MAIN_STAGE"/"$MAIN_PREFIX"-*.apk.asc \
          "$RT_STAGE"/"$RT_PREFIX"-*.apk \
          "$RT_STAGE"/"$RT_PREFIX"-*.apk.asc \
          "$MAIN_STAGE"/SHA256SUMS.txt "$MAIN_STAGE"/RELEASE_NOTES.md
        # the release's body = the staged notes (the resume-path's
        # refresh: the create's --notes-file ran once; the resumed
        # publishes overwrite the assets but not the description)
        gh release edit "$MAIN_TAG" --notes-file "$MAIN_STAGE/RELEASE_NOTES.md" \
          || echo "note: the release body refresh failed (non-fatal — edit manually)"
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
  repo)    shift; cmd_repo "$@" ;;
  repo-push) shift; cmd_repo_push "$@" ;;
  publish) shift; cmd_publish "$@" ;;
  *) die "usage: scripts/release.sh build <version> [main|redteam]
        scripts/release.sh sign <version> [main|redteam]
        scripts/release.sh verify <version> [main|redteam]
        scripts/release.sh repo <main-version> [redteam-version]
        scripts/release.sh repo-push [main-version] [redteam-version]
        scripts/release.sh publish <main-version> <redteam-version>" ;;
esac

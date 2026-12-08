#!/usr/bin/env bash
#
# dnswhitelist release pipeline: build → stage → (YubiKey APK sign) →
# (you gpg-sign) → verify → publish. A trimmed clone of the linuxpass
# scripts/release.sh — same flow, minus the baseline-profile machinery
# (the v2 app ships no profiles) and the debug/profileable variants.
#
# Usage:
#   scripts/release.sh build   [version]   # assembleRelease + stage dist/v<version>/
#   scripts/release.sh sign    [version]   # gpg --detach-sign --armor each APK
#   scripts/release.sh verify  [version]   # gpg --verify + checksums
#   scripts/release.sh publish [version]   # commit-check, tag, push, GH release
#
# The red-team companion (android/redteam) rides every release: build
# stages its debug APK as dnswhitelist-redteam-<tag>-debug.apk (the
# v1.2.0 precedent — then staged by hand, where the sign/verify/publish
# globs missed it). Debug-signed BY DESIGN (a test client, not a
# release artifact): no YubiKey layer, no daemon .so to verify.
#
# Signing layers:
#   1. The RELEASE APK itself is signed on-device with the hardware
#      security key (YubiKey OpenPGP via OpenSC/PKCS11 — android/v2/sign.sh,
#      the same "SIG certificate" linuxpass signs with). That signed APK
#      is the PRIMARY release artifact; a debug build is staged too.
#      The unsigned release stays an intermediate (not published) unless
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
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
V2_DIR="$REPO_ROOT/android/v2"
APP_DIR="$V2_DIR/app"
UNSIGNED="$APP_DIR/app/build/outputs/apk/release/app-release-unsigned.apk"
JNILIBS_SO="$APP_DIR/app/src/main/jniLibs/arm64-v8a/libdnsdaemon.so"
DIST_ROOT="$REPO_ROOT/dist"
# Strip a leading 'v' so both "v1.2.0" and "1.2.0" work (TAG re-adds it);
# passing "v1.2.0" used to produce the double-prefixed dist/vv1.2.0 dir.
VERSION="${2:-${RELEASE_VERSION:-1.1.0}}"
VERSION="${VERSION#v}"
TAG="v$VERSION"
STAGE="$DIST_ROOT/$TAG"

# -- helpers ----------------------------------------------------------------

die() { echo "release: $*" >&2; exit 1; }

require_stage() {
  [ -d "$STAGE" ] || die "$STAGE missing — run: scripts/release.sh build $VERSION"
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
verify_packaged_daemon() {
  local apk="$1"
  [ -f "$JNILIBS_SO" ] || die "committed jniLibs binary missing: $JNILIBS_SO"
  local packaged fresh
  packaged=$(unzip -p "$apk" lib/arm64-v8a/libdnsdaemon.so | md5sum | cut -d' ' -f1)
  fresh=$(md5sum "$JNILIBS_SO" | cut -d' ' -f1)
  [ "$packaged" = "$fresh" ] || die "packaged libdnsdaemon.so ($packaged) != committed jniLibs ($fresh) — rebuild the daemon (android/v2/daemon, cargo --target aarch64-linux-android), refresh jniLibs, commit, re-run"
  echo "[+] packaged daemon binary matches the committed jniLibs build"
}

# -- build -------------------------------------------------------------------

cmd_build() {
  [ -f "$APP_DIR/local.properties" ] || die "$APP_DIR/local.properties missing — point sdk.dir at the Android SDK"
  echo "[*] Building the release + debug APKs (./gradlew assembleRelease assembleDebug)..."
  ( cd "$APP_DIR" && ./gradlew assembleRelease assembleDebug --console=plain )
  [ -f "$UNSIGNED" ] || die "release APK missing: $UNSIGNED"
  verify_packaged_daemon "$UNSIGNED"
  DEBUG_APK="$APP_DIR/app/build/outputs/apk/debug/app-debug.apk"
  [ -f "$DEBUG_APK" ] || die "debug APK missing: $DEBUG_APK"
  verify_packaged_daemon "$DEBUG_APK"

  mkdir -p "$STAGE"
  # Existing signatures survive a rebuild only if the bytes are identical;
  # any stale sidecar for CHANGED artifacts is stale by definition.
  rm -f "$STAGE"/*.asc
  # The hardware-key-signed release APK (android/v2/sign.sh — the
  # device-install artifact) is the primary release artifact. Without
  # it only the debug build is staged.
  if [ -f "$V2_DIR/app-release-signed.apk" ]; then
    cp "$V2_DIR/app-release-signed.apk" "$STAGE/dnswhitelist-$TAG-release.apk"
    rm -f "$STAGE/dnswhitelist-$TAG-release.apk.asc"
    verify_packaged_daemon "$STAGE/dnswhitelist-$TAG-release.apk"
  else
    echo "[!] no hardware-signed release APK — not staged (cd android/v2 && ./sign.sh, then re-run build)"
  fi
  cp "$DEBUG_APK" "$STAGE/dnswhitelist-$TAG-debug.apk"
  # The red-team companion rides every release (the v1.2.0 precedent —
  # then staged by hand, where the sign/verify/publish globs missed it).
  # Staged under the SAME tag so the pipeline treats it like any other
  # artifact (GPG .asc, SHA256SUMS, GH upload). Debug-signed BY DESIGN:
  # no YubiKey layer, no daemon .so to verify, no notes of its own.
  REDTEAM_DIR="$REPO_ROOT/android/redteam"
  if [ -d "$REDTEAM_DIR" ]; then
    [ -f "$REDTEAM_DIR/local.properties" ] || cp "$APP_DIR/local.properties" "$REDTEAM_DIR/local.properties"
    echo "[*] Building the red-team companion (./gradlew assembleDebug)..."
    ( cd "$REDTEAM_DIR" && ./gradlew assembleDebug --console=plain )
    REDTEAM_APK="$REDTEAM_DIR/app/build/outputs/apk/debug/app-debug.apk"
    [ -f "$REDTEAM_APK" ] || die "redteam debug APK missing: $REDTEAM_APK"
    cp "$REDTEAM_APK" "$STAGE/dnswhitelist-redteam-$TAG-debug.apk"
  fi
  # The UNSIGNED release is NOT a published artifact — it only exists as
  # the gradle intermediate sign.sh consumes. RELEASE_STAGE_UNSIGNED=1
  # opts back into staging it (the legacy "sign on another machine" flow).
  if [ "${RELEASE_STAGE_UNSIGNED:-0}" = "1" ]; then
    cp "$UNSIGNED" "$STAGE/dnswhitelist-$TAG-release-unsigned.apk"
  fi
  # Release notes: the version-controlled living doc
  # (android/v2/releases/RELEASE_NOTES.md — rewritten for each release)
  # is the source of truth; the heredoc below only seeds the stage when
  # the tracked doc doesn't exist yet (releases without the doc).
  VC_NOTES="$V2_DIR/releases/RELEASE_NOTES.md"
  if [ -f "$VC_NOTES" ]; then
    cp "$VC_NOTES" "$STAGE/RELEASE_NOTES.md"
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
  WHITELIST_IN baseline inserts, and marker-consistent \`-C/\`-D\`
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
- \`dnswhitelist-redteam-$TAG-debug.apk\` — the red-team companion,
  debug-signed by design (a test client, not a release artifact)
- \`*.asc\` — detached armored GPG signatures over each APK; verify:
  \`gpg --verify <file>.asc <file>\`
- \`SHA256SUMS.txt\` — sha256 of every artifact
NOTES
  fi
  checksums
  echo
  echo "Staged: $STAGE"
  if [ -f "$V2_DIR/app-release-signed.apk" ]; then
    echo "Next:   scripts/release.sh sign $VERSION   (gpg --detach-sign --armor every artifact)"
  else
    echo "Next:   cd android/v2 && ./sign.sh   (YubiKey — touch + the card PIN at the keystore prompt),"
    echo "        then scripts/release.sh build $VERSION   (restage),"
    echo "        then scripts/release.sh sign $VERSION"
  fi
}

# -- sign --------------------------------------------------------------------

cmd_sign() {
  require_stage
  local found=0
  for apk in "$STAGE"/dnswhitelist*-"$TAG"-*.apk; do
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
  cmd_verify
}

# -- verify ------------------------------------------------------------------

cmd_verify() {
  require_stage
  local found=0
  for apk in "$STAGE"/dnswhitelist*-"$TAG"-*.apk; do
    [ -f "$apk" ] || continue
    found=1
    echo "== $(basename "$apk")"
    [ -f "$apk.asc" ] || die "missing signature: $apk.asc — run: scripts/release.sh sign $VERSION"
    [ -s "$apk.asc" ] || die "empty signature file: $apk.asc — re-run: scripts/release.sh sign $VERSION"
    gpg --verify "$apk.asc" "$apk" || die "GPG signature INVALID: $apk"
  done
  [ "$found" = 1 ] || die "no APKs staged in $STAGE"
  checksums
  ( cd "$STAGE" && sha256sum --check SHA256SUMS.txt )
  echo "verify OK"
}

# -- publish -----------------------------------------------------------------

cmd_publish() {
  require_stage
  for apk in "$STAGE"/dnswhitelist*-"$TAG"-*.apk; do
    [ -f "$apk" ] || continue
    [ -s "$apk.asc" ] || die "$(basename "$apk") missing or empty signature — run: scripts/release.sh sign $VERSION"
  done
  ( cd "$REPO_ROOT"
    [ -z "$(git status --porcelain)" ] || die "git tree is dirty — commit the release first"
    # Resumable: a previous run may have tagged before failing at
    # push/release. An EXISTING tag is reused as-is (publish attaches
    # the release to it); RELEASE_RETAG=1 moves it to HEAD instead.
    head_sha=$(git rev-parse HEAD)
    if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
      tagged_sha=$(git rev-parse -q --verify "refs/tags/$TAG^{commit}")
      if [ "${RELEASE_RETAG:-0}" = "1" ]; then
        if [ "${RELEASE_SIGN_TAG:-0}" = "1" ]; then
          git tag -f -s "$TAG" -m "dnswhitelist $TAG" "$head_sha"
        else
          git tag -f -a "$TAG" -m "dnswhitelist $TAG" "$head_sha"
        fi
        echo "$TAG moved to HEAD ($head_sha)"
      elif [ "$tagged_sha" != "$head_sha" ]; then
        echo "note: reusing $TAG at ${tagged_sha:0:7} (HEAD is ${head_sha:0:7}; RELEASE_RETAG=1 moves it)"
      else
        echo "$TAG already tagged at HEAD"
      fi
    else
      # Annotated tag; export RELEASE_SIGN_TAG=1 for a GPG-signed tag.
      if [ "${RELEASE_SIGN_TAG:-0}" = "1" ]; then
        git tag -s "$TAG" -m "dnswhitelist $TAG"
      else
        git tag -a "$TAG" -m "dnswhitelist $TAG"
      fi
    fi
    git push origin HEAD "$TAG" || die "push failed — fix git auth and re-run publish (it resumes)"
    if command -v gh >/dev/null 2>&1; then
      if gh release view "$TAG" >/dev/null 2>&1; then
        echo "release $TAG exists — (re-)uploading artifacts"
        gh release upload "$TAG" --clobber \
          "$STAGE"/dnswhitelist*-"$TAG"-*.apk \
          "$STAGE"/dnswhitelist*-"$TAG"-*.apk.asc \
          "$STAGE"/SHA256SUMS.txt "$STAGE"/RELEASE_NOTES.md
      else
        gh release create "$TAG" \
          "$STAGE"/dnswhitelist*-"$TAG"-*.apk \
          "$STAGE"/dnswhitelist*-"$TAG"-*.apk.asc \
          "$STAGE"/SHA256SUMS.txt "$STAGE"/RELEASE_NOTES.md \
          --notes-file "$STAGE/RELEASE_NOTES.md" \
          --title "dnswhitelist $TAG"
      fi
      echo "GitHub release in place."
    else
      echo "gh not found — upload $STAGE/* manually:"
      echo "  https://github.com/$(git remote get-url origin | sed -E 's#.*github.com[:/]##;s#\.git$##')/releases/new?tag=$TAG"
    fi
  )
  echo "v$VERSION published."
}

case "${1:-}" in
  build)  cmd_build ;;
  sign)   cmd_sign ;;
  verify) cmd_verify ;;
  publish) cmd_publish ;;
  *) die "usage: scripts/release.sh {build|sign|verify|publish} [version]" ;;
esac

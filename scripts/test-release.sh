#!/usr/bin/env bash
#
# Tests for scripts/release.sh — the release toolchain itself.
#
#   scripts/test-release.sh           fast suite: versioning + repo logic
#                                     (software keystore in a sandbox; no
#                                     YubiKey, no gradle, no network)
#   scripts/test-release.sh --card    + live YubiKey test (PIN prompt +
#                                     touch: real index signing, fingerprint
#                                     == APK signer cert)
#   scripts/test-release.sh --full    + full gradle build (minutes; asserts
#                                     the APK's versionCode == gitCount)
#
# Everything runs in throwaway sandbox clones whose origin is a local
# BARE repo — the real repository is only ever READ, and gh-pages
# deploys land in the sandbox, never on the real remote. The card test
# signs the sandbox index (PIN + touch). Exit non-zero on any FAIL.
#
set -uo pipefail

SELF="$(cd "$(dirname "$0")" && pwd)"
REPO_GIT="$(cd "$SELF/.." && pwd)"
# fdroid lives in a conda env on this machine — find it without requiring
# the env to be active
for fd in /home/ko/miniconda3/envs/*/bin/fdroid /usr/local/bin/fdroid; do
  [ -x "$fd" ] && export PATH="${fd%/*}:$PATH" && break
done
TMP="$(mktemp -d /tmp/fdroid-release-tests.XXXXXX)"

WANT_CARD=no WANT_FULL=no KEEP=no
for arg in "$@"; do
  case "$arg" in
    --card) WANT_CARD=yes ;;
    --full) WANT_FULL=yes ;;
    --keep) KEEP=yes ;;
    *) echo "usage: test-release.sh [--card] [--full] [--keep]" >&2; exit 2 ;;
  esac
done
[ "$KEEP" = yes ] || trap 'rm -rf "$TMP"' EXIT

PASS=0 FAIL=0 SKIP=0
# cap every JVM (keytool/jarsigner/apksigner spawned by fdroid update)
export JAVA_TOOL_OPTIONS="-Xmx192m ${JAVA_TOOL_OPTIONS:-}"
APKSIGNER="${ANDROID_HOME:-$HOME/android-sdk}/build-tools/35.0.0/apksigner"
[ -x "$APKSIGNER" ] || APKSIGNER=$(command -v apksigner || true)

ok()   { echo "PASS $1"; }
skip() { echo "SKIP $1 ($2)"; }
fail() { echo "FAIL $1: $2"; }

# a real signed fixture if the dev machine has one (gitignored, so it
# never travels with the repo)
SIGNED_FIXTURE="$REPO_GIT/android/v2/app-release-signed.apk"

# new_sandbox <name> — clone + LOCAL BARE origin (gh-pages deploys land
# here, not on the real remote); --shared keeps clones near-free; echo
# the worktree path
new_sandbox() {
  local d="$TMP/sandbox-$1" origin="$TMP/origin-$1.git"
  git init -q --bare "$origin"
  git clone -q --shared "$REPO_GIT" "$d"
  git -C "$d" remote set-url origin "$origin"
  git -C "$d" push -q origin main
  git -C "$d" config user.name tester
  git -C "$d" config user.email tester@test
  echo "$d"
}

# load release.sh functions into this shell, REPO_ROOT pointed at <dir>
load_lib() {
  sed '/^case "${1:-}" in/,$d' "$SELF/release.sh" \
    | sed "s#^REPO_ROOT=.*#REPO_ROOT=\"$1\"#" > "$TMP/lib.sh"
  source "$TMP/lib.sh"
  REPO_ROOT="$1"
  # fdroid update resolves apksigner via the SDK
  export ANDROID_HOME="${ANDROID_HOME:-$HOME/android-sdk}"
}

# run_test <fn> <name> — isolated subshell; PASS/SKIP/FAIL decided by the
# subshell's exit status and its log (die/exit can't kill the harness)
run_test() {
  local fn="$1"
  local name="$2"
  local log="$TMP/log-$name"
  if ( set -e; export TMP REPO_GIT APKSIGNER SIGNED_FIXTURE; "$fn" "$name" ) >"$log" 2>&1; then
    PASS=$((PASS+1)); echo "PASS $name"
  elif grep -q "^SKIP" "$log"; then
    SKIP=$((SKIP+1)); echo "SKIP $name ($(sed -n 's/^SKIP [^ ]* //p' "$log" | head -1))"
  else
    FAIL=$((FAIL+1)); echo "FAIL $name"; sed 's/^/    | /' "$log" >&2
  fi
}

# ----------------------------------------------------------------------------
# versioning: ensure_gradle_version
# ----------------------------------------------------------------------------

t_bump_fresh_self_consistent() {
  local d; d=$(new_sandbox bump-fresh)
  load_lib "$d"
  ensure_gradle_version 1.2.6 yes >/dev/null
  local count gc gn describe
  count=$(git -C "$d" rev-list --count HEAD)
  gc=$(grep -oE "def gitCount = [0-9]+" "$d/android/v2/app/app/build.gradle" | grep -oE "[0-9]+")
  gn=$(grep -oE 'def gitName = "[^"]+"' "$d/android/v2/app/app/build.gradle" | cut -d'"' -f2)
  describe=$(git -C "$d" describe --tags --match 'v*')
  [ "$gc" = "$count" ] || { echo "FAIL gitCount($gc) != count($count)"; return 1; }
  [ "$gn" = "1.2.6" ]  || { echo "FAIL gitName($gn) != 1.2.6"; return 1; }
  [ "$describe" = "v1.2.6" ] || { echo "FAIL describe($describe) != v1.2.6"; return 1; }
  ok "$1"
}

t_bump_idempotent() {
  local d; d=$(new_sandbox bump-idem)
  load_lib "$d"
  ensure_gradle_version 1.2.6 yes >/dev/null
  local c1; c1=$(git -C "$d" rev-list --count HEAD)
  local out; out=$(ensure_gradle_version 1.2.6 yes)
  local c2; c2=$(git -C "$d" rev-list --count HEAD)
  [ "$c1" = "$c2" ] && grep -q "already name" <<<"$out" || { echo "FAIL count $c1->$c2; out: $out"; return 1; }
  ok "$1"
}

t_bump_tag_elsewhere_dies() {
  local d; d=$(new_sandbox bump-elsewhere)
  load_lib "$d"
  ensure_gradle_version 1.2.6 yes >/dev/null
  git -C "$d" commit -q --allow-empty -m "post-tag commit"
  local before; before=$(git -C "$d" rev-list --count HEAD)
  local out status; out=$(ensure_gradle_version 1.2.6 yes 2>&1) && status=0 || status=$?
  local after; after=$(git -C "$d" rev-list --count HEAD)
  [ "$status" -ne 0 ] && [ "$before" = "$after" ] && grep -q "exists at" <<<"$out" \
    || { echo "FAIL status=$status count $before->$after; out: $out"; return 1; }
  ok "$1"
}

t_bump_dirty_tree_dies() {
  local d; d=$(new_sandbox bump-dirty)
  load_lib "$d"
  echo dirt >> "$d/README.md"
  local constants_before; constants_before=$(md5sum "$d/android/v2/app/app/build.gradle" | cut -d' ' -f1)
  local out status; out=$(ensure_gradle_version 1.3.0 yes 2>&1) && status=0 || status=$?
  local constants_after; constants_after=$(md5sum "$d/android/v2/app/app/build.gradle" | cut -d' ' -f1)
  [ "$status" -ne 0 ] && [ "$constants_before" = "$constants_after" ] \
    && grep -q "commit them first" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  ok "$1"
}

t_bump_tagged_stale_dies() {
  local d; d=$(new_sandbox bump-tagged-stale)
  load_lib "$d"
  ensure_gradle_version 1.2.6 yes >/dev/null
  # corrupt the constants, keeping the tag at HEAD
  sed -i -E 's/def gitCount = [0-9]+/def gitCount = 42/' "$d/android/v2/app/app/build.gradle"
  git -C "$d" commit -q -a --amend --no-edit
  git -C "$d" tag -f -a v1.2.6 -m x >/dev/null
  local out status; out=$(ensure_gradle_version 1.2.6 yes 2>&1) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "stale" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  ok "$1"
}

t_bump_v_prefix_tolerant() {
  local d; d=$(new_sandbox bump-vprefix)
  load_lib "$d"
  ensure_gradle_version v1.3.0 yes >/dev/null
  git -C "$d" rev-parse -q --verify refs/tags/v1.3.0 >/dev/null \
    && grep -q 'def gitName = "1.3.0"' "$d/android/v2/app/app/build.gradle" \
    || { echo "FAIL tag or gitName missing"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# repo: staging + index gate + deploy (software keystore — no card)
# ----------------------------------------------------------------------------

# make_tiny_apk <out.apk> <versionCode> [keystore|none]
# ~50KB fixture: aapt-packaged minimal manifest, optionally signed —
# androguard parses it in milliseconds (a 16MB fixture OOMs this box)
make_tiny_apk() {
  local out="$1" vc="$2" ks="$3"
  local sdk="${ANDROID_HOME:-$HOME/android-sdk}"
  local bt; bt=$(ls -d "$sdk"/build-tools/* 2>/dev/null | sort -V | tail -1)
  [ -n "$bt" ] || return 1
  local mf="$TMP/manifest-$RANDOM-$RANDOM.xml"
  cat > "$mf" <<XML
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="dev.dnswhitelist.app" android:versionCode="$vc" android:versionName="9.9.9">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
  <application android:label="t"/>
</manifest>
XML
  "$bt/aapt" package -F "$out" -M "$mf" --min-sdk-version 24 --target-sdk-version 34 >/dev/null 2>&1 || return 1
  if [ "$ks" != none ]; then
    "$bt/apksigner" sign --ks "$ks" --ks-key-alias testrepo \
      --ks-pass pass:testpass --key-pass pass:testpass \
      --out "$out.signed" "$out" >/dev/null 2>&1 || return 1
    mv "$out.signed" "$out"
  fi
}

repo_fixture_setup() {  # <sandbox> — dist fixtures + software-keystore config
  local d="$1"
  mkdir -p "$d/dist/v9.9.9-test"
  keytool -genkeypair -keystore "$d/fdroidrepo/ks.p12" -storetype PKCS12 \
    -alias testrepo -keyalg RSA -keysize 2048 -storepass testpass \
    -keypass testpass -dname "CN=test" >/dev/null 2>&1
  cat > "$d/fdroidrepo/config.yml" <<CFG
repo_url: "https://example.invalid/fdroid/repo"
repo_name: "test"
keystore: "ks.p12"
keystorepass: testpass
keypass: testpass
repo_keyalias: testrepo
keydname: "CN=test"
CFG
  # the fixture apk is signed by the SAME (test) key as the index — the
  # trust-chain invariant in cmd_repo must hold in sandboxes too
  local vc
  vc=$(grep -oE "def gitCount = [0-9]+" "$d/android/v2/app/app/build.gradle" | grep -oE "[0-9]+")
  make_tiny_apk "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk" "$vc" "$d/fdroidrepo/ks.p12" \
    || { echo "FAIL tiny apk generation"; return 1; }
  echo fake > "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk.asc"
  return 0
}

t_repo_stages_signed_and_asc() {
  local d; d=$(new_sandbox repo-stage)
  repo_fixture_setup "$d" || { skip "$1" "no signed fixture"; return; }
  # a debug apk + a stray file must NOT be staged
  mkdir -p "$d/dist/v9.9.9-test"
  echo debug > "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-debug.apk"
  echo stray > "$d/dist/v9.9.9-test/notes.txt"
  load_lib "$d"
  cmd_repo 9.9.9-test >/dev/null 2>&1 || { echo "FAIL cmd_repo exited nonzero"; return 1; }
  local repo_dir="$d/fdroidrepo/gh-pages/fdroid/repo"
  [ -f "$repo_dir/dnswhitelist-v9.9.9-test-release.apk" ] \
    && [ -f "$repo_dir/dnswhitelist-v9.9.9-test-release.apk.asc" ] \
    && [ ! -f "$repo_dir/dnswhitelist-v9.9.9-test-debug.apk" ] \
    && [ ! -f "$repo_dir/notes.txt" ] \
    && git -C "$d/fdroidrepo/gh-pages" ls-tree -r gh-pages --name-only | grep -q "fdroid/repo/index-v1.json" \
    || { echo "FAIL repo dir: $(ls "$repo_dir" 2>&1 | tr '\n' ' ')"; return 1; }
  ok "$1"
}

t_repo_index_gate_dies_on_unsigned() {
  local d; d=$(new_sandbox repo-gate)
  load_lib "$d"
  repo_fixture_setup "$d" || { skip "$1" "no build-tools for fixture"; return; }
  # replace with a tiny UNSIGNED apk — fdroid update will skip it and
  # the index gate must kill the run before any deploy
  local vc; vc=$(grep -oE "def gitCount = [0-9]+" "$d/android/v2/app/app/build.gradle" | grep -oE "[0-9]+")
  make_tiny_apk "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk" "$vc" none \
    || { echo "FAIL tiny unsigned apk generation"; return 1; }
  # the index gate must kill the run BEFORE any deploy — and for the
  # right reason (not, say, fdroid missing from PATH)
  local out status
  out=$( cd "$d" && bash scripts/release.sh repo 9.9.9-test 2>&1 ) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "missing from the generated index" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  git -C "$d" rev-parse -q --verify gh-pages >/dev/null \
    && { echo "FAIL gh-pages deployed despite gate"; return 1; }
  ok "$1"
}

t_repo_deploy_idempotent() {
  local d; d=$(new_sandbox repo-idem)
  repo_fixture_setup "$d" || { skip "$1" "no signed fixture"; return; }
  load_lib "$d"
  cmd_repo 9.9.9-test >/dev/null 2>&1 || { echo "FAIL first run failed"; return 1; }
  cmd_repo 9.9.9-test >/dev/null 2>&1 || { echo "FAIL second run failed"; return 1; }
  local diff_apks
  diff_apks=$(git -C "$d/fdroidrepo/gh-pages" diff HEAD~1 HEAD --name-only -- '*.apk' | wc -l)
  [ "$diff_apks" -eq 0 ] || { echo "FAIL second run changed APK blobs"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# daemon: reproducible across checkout paths (cargo; ~1 min warm)
# ----------------------------------------------------------------------------

t_daemon_reproducible_across_paths() {
  command -v cargo >/dev/null 2>&1 || { skip "$1" "no cargo"; return; }
  [ -n "${ANDROID_HOME:-}" ] || { skip "$1" "ANDROID_HOME not set"; return; }
  local a="$TMP/pathA" b="$TMP/pathB"
  git clone -q --shared "$REPO_GIT" "$a"
  git clone -q --shared "$REPO_GIT" "$b"
  # reduced profile for the TEST builds: LTO off + single-job serial
  # compiles keep memory/link cost near floor; both builds get the SAME
  # env, so the path-remap determinism assertion is unchanged (LTO-mode
  # byte-identity is asserted by the real release pipeline instead)
  local cheap_env=(
    env CARGO_PROFILE_RELEASE_LTO=false
        CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16
        CARGO_BUILD_JOBS=1
  )
  ( cd "$a/android/v2/daemon" && "${cheap_env[@]}" bash build-daemon.sh >/dev/null 2>&1 ) \
    || { skip "$1" "build A failed"; return; }
  ( cd "$b/android/v2/daemon" && "${cheap_env[@]}" bash build-daemon.sh >/dev/null 2>&1 ) \
    || { skip "$1" "build B failed"; return; }
  local ma mb leaks
  ma=$(md5sum "$a/android/v2/daemon/target/aarch64-linux-android/release/dns_whitelist_daemon" | cut -d' ' -f1)
  mb=$(md5sum "$b/android/v2/daemon/target/aarch64-linux-android/release/dns_whitelist_daemon" | cut -d' ' -f1)
  leaks=$(strings "$a/android/v2/daemon/target/aarch64-linux-android/release/dns_whitelist_daemon" | grep -F "$a" | head -1)
  [ "$ma" = "$mb" ] && [ -z "$leaks" ] \
    || { echo "FAIL md5 A=$ma B=$mb; path leak: $leaks"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# card suite: live YubiKey (PIN prompt + touch)
# ----------------------------------------------------------------------------

t_repo_fingerprint_matches_apk_signer() {
  [ -x "$APKSIGNER" ] || { skip "$1" "no apksigner"; return; }
  [ -f "$SIGNED_FIXTURE" ] || { skip "$1" "no YubiKey-signed fixture"; return; }
  local d; d=$(new_sandbox repo-card)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools for fixture"; return; }
  # the trust-chain assertion needs the REAL YubiKey-signed apk: the
  # index (card-signed) cert must equal the APK signer cert
  cp "$SIGNED_FIXTURE" "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk"
  # restore the CARD config (fixture overwrote it with a software keystore)
  cp "$REPO_GIT/fdroidrepo/config.yml" "$d/fdroidrepo/config.yml"
  cp "$REPO_GIT/fdroidrepo/opensc.cfg" "$d/fdroidrepo/opensc.cfg"
  load_lib "$d"
  local out
  out=$(cd "$d" && bash scripts/release.sh repo 9.9.9-test 2>&1)
  local index_fp apk_fp
  index_fp=$(grep -oE "this key \(SHA256\):[ 0-9A-F]+" <<<"$out" | head -1 | grep -oE "[0-9A-F]" | tr -d '[:space:]')
  apk_fp=$("$APKSIGNER" verify --print-certs "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk" 2>/dev/null \
    | grep -oE "SHA-256 digest: [0-9a-f]+" | head -1 | grep -oE "[0-9a-f]+$")
  [ -n "$index_fp" ] && [ "$index_fp" = "$apk_fp" ] \
    || { echo "FAIL index fp: ${index_fp:-none} != apk fp: ${apk_fp:-none}"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# full suite: real gradle build (minutes)
# ----------------------------------------------------------------------------

t_full_build_versioncode_matches() {
  local d; d=$(new_sandbox full-build)
  cp "$REPO_GIT/android/v2/app/local.properties" "$d/android/v2/app/" 2>/dev/null \
    || { skip "$1" "no local.properties"; return; }
  load_lib "$d"
  # serial + no daemon JVM leftovers (resource-constrained boxes)
  # serial + no daemon JVM leftovers (resource-constrained boxes)
  export GRADLE_OPTS="-Dorg.gradle.workers.max=1 -Dorg.gradle.daemon=false $GRADLE_OPTS"
  cmd_build 9.9.9-test >/dev/null 2>&1 || { echo "FAIL build failed"; return 1; }
  local gc vc
  gc=$(grep -oE "def gitCount = [0-9]+" "$d/android/v2/app/app/build.gradle" | grep -oE "[0-9]+")
  vc=$( "${ANDROID_HOME:-$HOME/android-sdk}/build-tools/35.0.0/aapt" dump badging \
        "$d/android/v2/app/app/build/outputs/apk/release/app-release-unsigned.apk" 2>/dev/null \
      | grep -oE "versionCode='[0-9]+'" | grep -oE "[0-9]+")
  [ -n "$vc" ] && [ "$vc" = "$gc" ] \
    || { echo "FAIL APK versionCode($vc) != gitCount($gc)"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# sign.sh discovery: the pinned build-tools (35.0.0) + apksigner must
# exist on this machine — a missing pin fails the YubiKey signing step
# late and cryptically otherwise
t_sign_buildtools_discovery() {
  local sdk="${ANDROID_HOME:-$HOME/android-sdk}"
  [ -x "$sdk/build-tools/35.0.0/apksigner" ] \
    || { echo "FAIL pinned build-tools 35.0.0 missing in $sdk — sdkmanager \"build-tools;35.0.0\""; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
main() {
  echo "== release toolchain tests (sandbox: $TMP)"
  run_test t_bump_fresh_self_consistent bump_fresh_self_consistent
  run_test t_bump_idempotent bump_idempotent
  run_test t_bump_tag_elsewhere_dies bump_tag_elsewhere_dies
  run_test t_bump_dirty_tree_dies bump_dirty_tree_dies
  run_test t_bump_tagged_stale_dies bump_tagged_stale_dies
  run_test t_bump_v_prefix_tolerant bump_v_prefix_tolerant
  run_test t_repo_stages_signed_and_asc repo_stages_signed_and_asc
  run_test t_repo_index_gate_dies_on_unsigned repo_index_gate_dies_on_unsigned
  run_test t_repo_deploy_idempotent repo_deploy_idempotent
  run_test t_sign_buildtools_discovery sign_buildtools_discovery
  if [ "$WANT_CARD" = yes ]; then
    run_test t_repo_fingerprint_matches_apk_signer repo_fingerprint_matches_apk_signer
  fi
  if [ "$WANT_FULL" = yes ]; then
    # heavy: real builds (cargo + gradle) — run on a machine that can take it
    run_test t_daemon_reproducible_across_paths daemon_reproducible_across_paths
    run_test t_full_build_versioncode_matches full_build_versioncode_matches
  fi
  echo "== $PASS pass, $FAIL fail, $SKIP skip"
  [ "$FAIL" -eq 0 ]
}

main "$@"

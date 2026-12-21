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

WANT_CARD=no WANT_FULL=no WANT_REPO=no KEEP=no CONTAINED=no
for arg in "$@"; do
  case "$arg" in
    --card) WANT_CARD=yes; WANT_REPO=yes ;;
    --full) WANT_FULL=yes; WANT_REPO=yes ;;
    --repo) WANT_REPO=yes ;;
    --keep) KEEP=yes ;;
    --contained) CONTAINED=yes ;;
    *) echo "usage: test-release.sh [--repo] [--card] [--full] [--keep]" >&2; exit 2 ;;
  esac
done

# blast-radius containment: run the whole suite inside a memory-capped
# systemd scope — a runaway test dies alone instead of OOM-killing the
# box (this machine: 6.4GB, no swap)
if [ "$CONTAINED" != yes ] && command -v systemd-run >/dev/null 2>&1 \
   && systemd-run --user --quiet --scope true 2>/dev/null; then
  exec systemd-run --user --quiet --scope -p MemoryMax=1400M -p MemorySwapMax=0 \
    env CONTAINED=1 bash "$0" --contained "$@"
fi
[ "$KEEP" = yes ] || trap 'rm -rf "$TMP"' EXIT

PASS=0 FAIL=0 SKIP=0
# the harness shell needs release.sh's PURE helpers (is_prerelease,
# notes_base_version, …) for the light-tier tests — source the helper
# section (everything up to the first command dispatch) once
helpers="$(sed '/^case "${1:-}" in/,$d' "$SELF/release.sh")"
eval "$helpers"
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
  # HEAD:main — the sandbox clone's checked-out branch follows the
  # REPO's current HEAD (a feature branch): push whatever that is to
  # the origin's main
  git -C "$d" push -q origin HEAD:main
  git -C "$d" config user.name tester
  git -C "$d" config user.email tester@test
  git -C "$d" for-each-ref --format='%(refname:short)' refs/tags/ \
    | while read -r tg; do git -C "$d" tag -d "$tg" >/dev/null; done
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
  local mem_before mem_after
  mem_before=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
  if ( set -e; [ -n "${HARNESS_TRACE:-}" ] && set -x
       export TMP REPO_GIT APKSIGNER SIGNED_FIXTURE; "$fn" "$name" ) >"$log" 2>&1; then
    if grep -q "^SKIP" "$log"; then
      SKIP=$((SKIP+1)); echo "SKIP $name ($(sed -n 's/^SKIP [^ ]* //p' "$log" | head -1))"
      return 0
    fi
    mem_after=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
    PASS=$((PASS+1)); echo "PASS $name (avail ${mem_before}→${mem_after}MB)"
  elif grep -q "^SKIP" "$log"; then
    SKIP=$((SKIP+1)); echo "SKIP $name ($(sed -n 's/^SKIP [^ ]* //p' "$log" | head -1))"
  else
    mem_after=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
    FAIL=$((FAIL+1)); echo "FAIL $name (avail ${mem_before}→${mem_after}MB)"; sed 's/^/    | /' "$log" >&2
  fi
}

# ----------------------------------------------------------------------------
# versioning: ensure_gradle_version
# ----------------------------------------------------------------------------

t_bump_fresh_self_consistent() {
  local d; d=$(new_sandbox bump-fresh)
  load_lib "$d"
  ensure_gradle_version 9.9.9-test yes >/dev/null
  local count gc gn describe
  count=$(git -C "$d" rev-list --count HEAD)
  gc=$(grep -oE "def gitCount = [0-9]+" "$d/android/v2/app/app/build.gradle" | grep -oE "[0-9]+")
  gn=$(grep -oE 'def gitName = "[^"]+"' "$d/android/v2/app/app/build.gradle" | cut -d'"' -f2)
  describe=$(git -C "$d" describe --tags --match 'v*')
  [ "$gc" = "$count" ] || { echo "FAIL gitCount($gc) != count($count)"; return 1; }
  [ "$gn" = "9.9.9-test" ]  || { echo "FAIL gitName($gn) != 9.9.9-test"; return 1; }
  [ "$describe" = "v9.9.9-test" ] || { echo "FAIL describe($describe) != v9.9.9-test"; return 1; }
  ok "$1"
}

t_bump_idempotent() {
  local d; d=$(new_sandbox bump-idem)
  load_lib "$d"
  ensure_gradle_version 9.9.9-test yes >/dev/null
  local c1; c1=$(git -C "$d" rev-list --count HEAD)
  local out; out=$(ensure_gradle_version 9.9.9-test yes)
  local c2; c2=$(git -C "$d" rev-list --count HEAD)
  [ "$c1" = "$c2" ] && grep -q "already name" <<<"$out" || { echo "FAIL count $c1->$c2; out: $out"; return 1; }
  ok "$1"
}

t_bump_tag_elsewhere_dies() {
  local d; d=$(new_sandbox bump-elsewhere)
  load_lib "$d"
  ensure_gradle_version 9.9.9-test yes >/dev/null
  git -C "$d" commit -q --allow-empty -m "post-tag commit"
  local before; before=$(git -C "$d" rev-list --count HEAD)
  local out status; out=$(ensure_gradle_version 9.9.9-test yes 2>&1) && status=0 || status=$?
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
  local out status; out=$(ensure_gradle_version v9.9.9-test yes 2>&1) && status=0 || status=$?
  local constants_after; constants_after=$(md5sum "$d/android/v2/app/app/build.gradle" | cut -d' ' -f1)
  [ "$status" -ne 0 ] && [ "$constants_before" = "$constants_after" ] \
    && grep -q "commit them first" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  ok "$1"
}

t_bump_tagged_stale_dies() {
  local d; d=$(new_sandbox bump-tagged-stale)
  load_lib "$d"
  ensure_gradle_version 9.9.9-test yes >/dev/null
  # corrupt the constants, keeping the tag at HEAD
  sed -i -E 's/def gitCount = [0-9]+/def gitCount = 42/' "$d/android/v2/app/app/build.gradle"
  git -C "$d" commit -q -a --amend --no-edit
  git -C "$d" tag -f -a v9.9.9-test -m x >/dev/null
  local out status; out=$(ensure_gradle_version 9.9.9-test yes 2>&1) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "stale" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  ok "$1"
}

t_bump_v_prefix_tolerant() {
  local d; d=$(new_sandbox bump-vprefix)
  load_lib "$d"
  ensure_gradle_version v9.9.9-test yes >/dev/null
  git -C "$d" rev-parse -q --verify refs/tags/v9.9.9-test >/dev/null \
    && grep -q 'def gitName = "9.9.9-test"' "$d/android/v2/app/app/build.gradle" \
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
  local plat; plat=$(ls -d "$sdk"/platforms/android-* 2>/dev/null | sort -V | tail -1)
  [ -n "$plat" ] || return 1
  local mfdir="$TMP/manifest-$RANDOM-$RANDOM"
  mkdir -p "$mfdir"
  cat > "$mfdir/AndroidManifest.xml" <<XML
<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="dev.dnswhitelist.app" android:versionCode="$vc" android:versionName="9.9.9">
  <uses-sdk android:minSdkVersion="24" android:targetSdkVersion="34"/>
  <application android:label="t"/>
</manifest>
XML
  ( cd "$mfdir" && "$bt/aapt" package -F "$out" -M AndroidManifest.xml \
      -I "$plat/android.jar" --min-sdk-version 24 --target-sdk-version 34 >/dev/null 2>&1 ) || return 1
  if [ "$ks" != none ]; then
    "$bt/apksigner" sign --ks "$ks" --ks-key-alias testrepo \
      --ks-pass pass:testpass --key-pass pass:testpass \
      --out "$out.signed" "$out" >/dev/null 2>&1 || return 1
    mv "$out.signed" "$out"
  fi
}

RELEASES_REAL="${FDROID_RELEASES_REAL:-$HOME/3p/releases}"

repo_fixture_setup() {  # <sandbox> [version] — dist fixtures + fake shared releases checkout
  # The version defaults to the HYPHENATED 9.9.9-test (the sign/publish
  # legs exercise the prerelease paths); the repo-leg tests pass the
  # STABLE 9.9.9 — cmd_repo refuses prereleases (the F-Droid repo is
  # stable-only), so their fixture must not be one.
  local d="$1"
  local ver="${2:-9.9.9-test}"
  if [ ! -f "$RELEASES_REAL/update.sh" ] || [ ! -f "$RELEASES_REAL/deploy.sh" ]; then
    skip "fixture" "no shared releases checkout at $RELEASES_REAL"
    return 1
  fi
  mkdir -p "$d/dist/v$ver"
  local rel="$TMP/releases-fixture"
  rm -rf "$rel" "$rel-origin.git"
  mkdir -p "$rel/metadata"
  cp "$RELEASES_REAL/update.sh" "$RELEASES_REAL/deploy.sh" "$rel/"
  keytool -genkeypair -keystore "$rel/ks.p12" -storetype PKCS12 \
    -alias testrepo -keyalg RSA -keysize 2048 -storepass testpass \
    -keypass testpass -dname "CN=test" >/dev/null 2>&1
  cat > "$rel/config.yml" <<CFG
repo_url: "https://example.invalid/fdroid/repo"
repo_name: "test"
keystore: "ks.p12"
keystorepass: testpass
keypass: testpass
repo_keyalias: testrepo
keydname: "CN=test"
CFG
  echo "License: Test" > "$rel/metadata/dev.dnswhitelist.app.yml"
  git init -q "$rel"
  git -C "$rel" add -A
  git -C "$rel" -c user.name=tester -c user.email=tester@test commit -q -m init
  git init -q --bare "$rel-origin.git"
  git -C "$rel" remote add origin "$rel-origin.git"
  export FDROID_RELEASES_DIR="$rel"
  local vc
  vc=$(grep -oE "def gitCount = [0-9]+" "$d/android/v2/app/app/build.gradle" | grep -oE "[0-9]+")
  make_tiny_apk "$d/dist/v$ver/dnswhitelist-v$ver-release.apk" "$vc" "$rel/ks.p12" \
    || { echo "FAIL tiny apk generation"; return 1; }
  echo fake > "$d/dist/v$ver/dnswhitelist-v$ver-release.apk.asc"
  return 0
}

t_repo_stages_signed_and_asc() {
  local d; d=$(new_sandbox repo-stage)
  repo_fixture_setup "$d" 9.9.9 || { skip "$1" "no signed fixture"; return; }
  # a debug apk + a stray file must NOT be staged
  mkdir -p "$d/dist/v9.9.9"
  echo debug > "$d/dist/v9.9.9/dnswhitelist-v9.9.9-debug.apk"
  echo stray > "$d/dist/v9.9.9/notes.txt"
  load_lib "$d"
  # the split: cmd_repo builds + signs the index but must NOT deploy —
  # gh-pages only moves when repo-push runs
  cmd_repo 9.9.9 >/dev/null 2>&1 || { echo "FAIL cmd_repo exited nonzero"; return 1; }
  [ -d "$FDROID_RELEASES_DIR/gh-pages" ] \
    && { echo "FAIL cmd_repo deployed (the split leaked)"; return 1; }
  cmd_repo_push >/dev/null 2>&1 || { echo "FAIL cmd_repo_push exited nonzero"; return 1; }
  local repo_dir="$FDROID_RELEASES_DIR/gh-pages/fdroid/repo"
  [ -f "$repo_dir/dnswhitelist-v9.9.9-release.apk" ] \
    && [ -f "$repo_dir/dnswhitelist-v9.9.9-release.apk.asc" ] \
    && [ ! -f "$repo_dir/dnswhitelist-v9.9.9-debug.apk" ] \
    && [ ! -f "$repo_dir/notes.txt" ] \
    && git -C "$FDROID_RELEASES_DIR/gh-pages" ls-tree -r gh-pages --name-only | grep -q "fdroid/repo/index-v1.json" \
    || { echo "FAIL repo dir: $(ls "$repo_dir" 2>&1 | tr '\n' ' ')"; return 1; }
  ok "$1"
}

t_repo_index_gate_dies_on_unsigned() {
  local d; d=$(new_sandbox repo-gate)
  load_lib "$d"
  repo_fixture_setup "$d" 9.9.9 || { skip "$1" "no build-tools for fixture"; return; }
  # a SECOND metadata app with no APK — the all-apps index gate must kill the run
  echo "License: Test" > "$FDROID_RELEASES_DIR/metadata/dev.doesnotexist.app.yml"
  local out status
  out=$( cd "$d" && bash scripts/release.sh repo 9.9.9 2>&1 ) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "dev.doesnotexist.app missing from the generated index" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  git -C "$d" rev-parse -q --verify gh-pages >/dev/null \
    && { echo "FAIL gh-pages deployed despite gate"; return 1; }
  # and the gate must hold across the split too: repo-push refuses to
  # deploy a repo the gate never built (the index-v1.json is absent)
  out=$( cd "$d" && bash scripts/release.sh repo-push 2>&1 ) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "no built repo under" <<<"$out" \
    || { echo "FAIL repo-push ran without a built repo: $out"; return 1; }
  ok "$1"
}

t_repo_deploy_idempotent() {
  local d; d=$(new_sandbox repo-idem)
  repo_fixture_setup "$d" 9.9.9 || { skip "$1" "no signed fixture"; return; }
  load_lib "$d"
  cmd_repo 9.9.9 >/dev/null 2>&1 || { echo "FAIL first run failed"; return 1; }
  cmd_repo_push >/dev/null 2>&1 || { echo "FAIL first repo-push failed"; return 1; }
  cmd_repo 9.9.9 >/dev/null 2>&1 || { echo "FAIL second run failed"; return 1; }
  cmd_repo_push >/dev/null 2>&1 || { echo "FAIL second repo-push failed"; return 1; }
  local diff_apks
  diff_apks=$(git -C "$FDROID_RELEASES_DIR/gh-pages" diff HEAD~1 HEAD --name-only -- '*.apk' | wc -l)
  [ "$diff_apks" -eq 0 ] || { echo "FAIL second run changed APK blobs"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# daemon: reproducible across checkout paths (cargo; ~1 min warm)
# ----------------------------------------------------------------------------

t_daemon_reproducible_across_paths() {
  command -v cargo >/dev/null 2>&1 || { skip "$1" "no cargo"; return; }
  [ -n "${ANDROID_HOME:-}" ] || { skip "$1" "ANDROID_HOME not set"; return; }
  # synthetic dependency-free crate in two temp dirs — mirrors
  # build-daemon.sh's remap flags (asserted below so the mirror can't
  # drift) at ~150MB peak instead of multi-GB real-daemon builds; the
  # real daemon's fresh-vs-committed identity is checked at every
  # release build by verify_packaged_daemon
  local a="$TMP/pathA" b="$TMP/pathB" dir
  for dir in "$a" "$b"; do
    mkdir -p "$dir/src"
    cat > "$dir/Cargo.toml" <<CARGO
[package]
name = "repro_probe"
version = "0.1.0"
edition = "2021"
[[bin]]
name = "repro_probe"
path = "src/main.rs"
[profile.release]
strip = true
CARGO
    cat > "$dir/src/main.rs" <<'RUST'
fn main() {
    // panic-location metadata is what embeds absolute build paths
    let here = std::panics::Location::caller();
    std::hint::black_box((here.file(), here.line()));
    println!("repro-probe");
}
RUST
  done
  local ndk; ndk=$(ls -d "${ANDROID_HOME}"/ndk/* 2>/dev/null | sort -V | tail -1)
  [ -n "$ndk" ] || { skip "$1" "no NDK"; return; }
  local pre="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
  export CARGO_INCREMENTAL=0
  export CARGO_BUILD_JOBS=1
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$pre/aarch64-linux-android24-clang"
  export CARGO_TARGET_AARCH64_LINUX_ANDROID_AR="$pre/llvm-ar"
  local RUSTFLAGS_A="--remap-path-prefix $a=/daemon"
  local RUSTFLAGS_B="--remap-path-prefix $b=/daemon"
  ( cd "$a" && RUSTFLAGS="$RUSTFLAGS_A" cargo build --release --target aarch64-linux-android >/dev/null 2>&1 ) \
    || { skip "$1" "build A failed"; return; }
  ( cd "$b" && RUSTFLAGS="$RUSTFLAGS_B" cargo build --release --target aarch64-linux-android >/dev/null 2>&1 ) \
    || { skip "$1" "build B failed"; return; }
  local ma mb leaks
  ma=$(md5sum "$a/target/aarch64-linux-android/release/repro_probe" | cut -d' ' -f1)
  mb=$(md5sum "$b/target/aarch64-linux-android/release/repro_probe" | cut -d' ' -f1)
  leaks=$(strings "$a/target/aarch64-linux-android/release/repro_probe" | grep -F "$a" | head -1 || true)
  [ "$ma" = "$mb" ] && [ -z "$leaks" ] \
    || { echo "FAIL md5 A=$ma B=$mb; path leak: $leaks"; return 1; }
  # the mirror can't drift from the prod remap flags
  grep -q -- '--remap-path-prefix \$PWD=/daemon' "$REPO_GIT/android/v2/daemon/build-daemon.sh" \
    || { echo "FAIL build-daemon.sh remap flags changed — update this mirror"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# daemon: cargo unit tests (the CI 'Rust daemon tests' job — running it
# HERE too means a daemon regression shows up locally, not on the next
# push's CI round-trip)
# ----------------------------------------------------------------------------

t_daemon_cargo_tests() {
  command -v cargo >/dev/null 2>&1 || PATH="$HOME/.cargo/bin:$PATH"
  command -v cargo >/dev/null 2>&1 || { skip "$1" "no cargo"; return; }
  # config.rs's test_load_full_config loads "config.json" relative to
  # the crate root — cargo test sets that cwd itself
  local out status
  out=$(cargo test --manifest-path "$REPO_GIT/android/v2/daemon/Cargo.toml" 2>&1) && status=0 || status=$?
  [ "$status" -eq 0 ] \
    || { echo "FAIL cargo test rc=$status: $(grep -E 'FAILED|panicked at' <<<"$out" | head -3)"; return 1; }
  # an empty "ok" run must not count: assert tests actually ran
  grep -qE "test result: ok\. [1-9]" <<<"$out" \
    || { echo "FAIL no tests ran: $(grep 'test result' <<<"$out" | head -2)"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# card suite: live YubiKey (PIN prompt + touch)
# ----------------------------------------------------------------------------

t_repo_fingerprint_matches_apk_signer() {
  [ -x "$APKSIGNER" ] || { skip "$1" "no apksigner"; return; }
  [ -f "$SIGNED_FIXTURE" ] || { skip "$1" "no YubiKey-signed fixture"; return; }
  local d; d=$(new_sandbox repo-card)
  repo_fixture_setup "$d" 9.9.9 || { skip "$1" "no build-tools for fixture"; return; }
  # the trust-chain assertion needs the REAL YubiKey-signed apk: the
  # index (card-signed) cert must equal the APK signer cert
  cp "$SIGNED_FIXTURE" "$d/dist/v9.9.9/dnswhitelist-v9.9.9-release.apk"
  # restore the CARD config (fixture overwrote it with a software keystore)
  cp "$RELEASES_REAL/config.yml" "$FDROID_RELEASES_DIR/config.yml"
  cp "$RELEASES_REAL/opensc.cfg" "$d/fdroidrepo/opensc.cfg"
  load_lib "$d"
  local out
  out=$(cd "$d" && bash scripts/release.sh repo 9.9.9 2>&1)
  local index_fp apk_fp
  index_fp=$(grep -oE "this key \(SHA256\):[ 0-9A-F]+" <<<"$out" | head -1 | grep -oE "[0-9A-F]" | tr -d '[:space:]')
  apk_fp=$("$APKSIGNER" verify --print-certs "$d/dist/v9.9.9/dnswhitelist-v9.9.9-release.apk" 2>/dev/null \
    | grep -oE "SHA-256 digest: [0-9a-f]+" | head -1 | grep -oE "[0-9a-f]+$")
  [ -n "$index_fp" ] && [ "$index_fp" = "$apk_fp" ] \
    || { echo "FAIL index fp: ${index_fp:-none} != apk fp: ${apk_fp:-none}"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# sign/verify/publish: GPG legs (throwaway key in a temp GNUPGHOME)
# ----------------------------------------------------------------------------

ensure_gpg_key() {  # once per harness run — no passphrase, headless
  export GNUPGHOME="$TMP/gnupg"
  mkdir -m 700 -p "$GNUPGHOME"
  gpg --batch --list-secret-keys --with-colons 2>/dev/null | grep -q '^sec' && return 0
  gpg --batch --pinentry-mode loopback --passphrase '' \
    --quick-generate-key "Test <t@t>" rsa2048 sign never >/dev/null 2>&1
}

t_trust_chain_case_insensitive() {
  # the index prints uppercase hex, apksigner lowercase — the trust-chain
  # comparison must treat them as the same key (regression: it used to
  # die on every run because D3D577956234588B6A68EEBE7370A3E09BEBD267666CFF0B43B33F763637FB2A... != d3d5...)
  local idx="D3D577956234588B6A68EEBE7370A3E09BEBD267666CFF0B43B33F763637FB2A"
  local apk="d3d577956234588b6a68eebe7370a3e09bebd267666cff0b43b33f763637fb2a"
  [ "${idx^^}" = "${apk^^}" ] || { echo "FAIL case normalization broken"; return 1; }
  local other="0000000000000000000000000000000000000000000000000000000000000000"
  [ "${idx^^}" != "${other^^}" ] || { echo "FAIL mismatch not detected"; return 1; }
  ok "$1"
}

t_index_fp_extraction() {
  # the cert line carries a log-timestamp prefix — the extraction must
  # return ONLY the trailing 64-char cert (regression: the timestamp
  # digits + INFO's F were glued onto the front: 2026…14025FD3D577956234588B6A68EEBE7370A3E09BEBD267666CFF0B43B33F763637FB2A…)
  local upd_out="2026-12-13 15:48:14,025 INFO: Using apksigner
2026-12-13 15:48:14,025 INFO: Creating signed index with this key (SHA256):
2026-12-13 15:48:14,025 INFO: D3 D5 77 95 62 34 58 8B 6A 68 EE BE 73 70 A3 E0 9B EB D2 67 66 6C FF 0B 43 B3 3F 76 36 37 FB 2A"
  local fp
  fp=$(grep -A1 "this key (SHA256):" <<<"$upd_out" | tail -1 | grep -oE "([0-9A-F]{2} )+[0-9A-F]{2}" | tail -1 | tr -d '[:space:]') || fp=""
  [ "$fp" = "D3D577956234588B6A68EEBE7370A3E09BEBD267666CFF0B43B33F763637FB2A" ] \
    || { echo "FAIL extracted: $fp"; return 1; }
  # missing pattern → empty (no crash; the caller's guard dies loudly)
  fp=$(grep -A1 "no such line" <<<"nothing" | tail -1 | grep -oE "([0-9A-F]{2} )+[0-9A-F]{2}" | tail -1 | tr -d '[:space:]') || fp=""
  [ -z "$fp" ] || { echo "FAIL missing pattern should give empty"; return 1; }
  ok "$1"
}

t_verify_packaged_daemon_unit() {
  local d; d=$(new_sandbox vpdu)
  load_lib "$d"
  resolve_app main 9.9.9-test   # sets JNILIBS_SO
  local so="$JNILIBS_SO"
  python3 - "$so" "$d/fake-match.apk" <<'PY'
import sys, zipfile
so, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, 'w') as z:
    z.write(so, 'lib/arm64-v8a/libdnsdaemon.so')
PY
  local match_out match_status
  match_out=$(verify_packaged_daemon "$d/fake-match.apk" 2>&1) && match_status=0 || match_status=$?
  [ "$match_status" -eq 0 ] || { echo "FAIL matching case died: $match_out"; return 1; }
  python3 -c "
import zipfile
with zipfile.ZipFile('$d/fake-mismatch.apk', 'w') as z:
    z.writestr('lib/arm64-v8a/libdnsdaemon.so', b'\x00' * 1024)"
  local mm_out mm_status
  mm_out=$(verify_packaged_daemon "$d/fake-mismatch.apk" 2>&1) && mm_status=0 || mm_status=$?
  [ "$mm_status" -ne 0 ] && grep -q "!=" <<<"$mm_out" \
    || { echo "FAIL mismatch case passed: $mm_out"; return 1; }
  ok "$1"
}

# The release gpg key is resolved from the staged APK's signer cert
# (scripts/release.sh); these sandbox tests stage software-keystore
# fixture APKs, so the card-inference path can never match — they pin
# RELEASE_GPG_KEY to the throwaway key (which also exercises the
# override path).
harness_gpg_fpr() {
  gpg --batch --list-secret-keys --with-colons 2>/dev/null | awk -F: '/^sec/{print $5; exit}'
}

t_sign_verify_roundtrip() {
  local d; d=$(new_sandbox sign-verify)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  RELEASE_GPG_KEY=$(harness_gpg_fpr)
  [ -n "$RELEASE_GPG_KEY" ] || { skip "$1" "no gpg key"; return; }
  load_lib "$d"
  rm -f "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk.asc"
  cmd_sign 9.9.9-test >/dev/null 2>&1 || { echo "FAIL cmd_sign"; return 1; }
  [ -s "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk.asc" ] \
    || { echo "FAIL no .asc produced"; return 1; }
  cmd_verify 9.9.9-test >/dev/null 2>&1 || { echo "FAIL verify after sign"; return 1; }
  # tamper one byte — the signature must stop verifying, FOR THE GPG REASON
  # (die uses exit, so run cmd_verify in a command substitution to catch
  # its status instead of letting it kill this subshell)
  printf 'X' | dd of="$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk" \
    bs=1 seek=200 conv=notrunc 2>/dev/null
  local tv_out tv_status
  tv_out=$(cmd_verify 9.9.9-test 2>&1) && tv_status=0 || tv_status=$?
  [ "$tv_status" -ne 0 ] && grep -q "GPG signature INVALID" <<<"$tv_out" \
    || { echo "FAIL tampered apk not caught by gpg (status=$tv_status): $tv_out"; return 1; }
  ok "$1"
}

t_sign_skips_existing_asc() {
  local d; d=$(new_sandbox sign-skip)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  RELEASE_GPG_KEY=$(harness_gpg_fpr)
  [ -n "$RELEASE_GPG_KEY" ] || { skip "$1" "no gpg key"; return; }
  load_lib "$d"
  rm -f "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk.asc"
  cmd_sign 9.9.9-test >/dev/null 2>&1 || { echo "FAIL first sign"; return 1; }
  local asc="$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk.asc"
  local sig_before; sig_before=$(md5sum "$asc" | cut -d' ' -f1)
  local out; out=$(cmd_sign 9.9.9-test 2>&1)
  local sig_after; sig_after=$(md5sum "$asc" | cut -d' ' -f1)
  # the empty-.asc path: truncating forces a re-sign
  : > "$asc"
  cmd_sign 9.9.9-test >/dev/null 2>&1 || { echo "FAIL re-sign of empty asc"; return 1; }
  [ -s "$asc" ] || { echo "FAIL empty asc was not re-signed"; return 1; }
  grep -q "already signed" <<<"$out" && [ "$sig_before" = "$sig_after" ] \
    || { echo "FAIL out: $out"; return 1; }
  ok "$1"
}

t_publish_full_sandbox() {
  local d; d=$(new_sandbox publish-full)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  RELEASE_GPG_KEY=$(harness_gpg_fpr)
  [ -n "$RELEASE_GPG_KEY" ] || { skip "$1" "no gpg key"; return; }
  load_lib "$d"
  # redteam stage (content irrelevant to publish; names must match)
  local vc; vc=$(grep -oE "def gitCount = [0-9]+" "$d/android/v2/app/app/build.gradle" | grep -oE "[0-9]+")
  mkdir -p "$d/dist/redteam-v0.1.1-test"
  make_tiny_apk "$d/dist/redteam-v0.1.1-test/dnswhitelist-redteam-v0.1.1-test-release.apk" "$vc" "$FDROID_RELEASES_DIR/ks.p12" \
    || { echo "FAIL redteam fixture"; return 1; }
  echo fake > "$d/dist/redteam-v0.1.1-test/dnswhitelist-redteam-v0.1.1-test-release.apk.asc"
  # 1. missing main .asc must die
  rm -f "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk.asc"
  local out status
  out=$(cmd_publish 9.9.9-test 0.1.1-test 2>&1) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "missing or empty signature" <<<"$out" \
    || { echo "FAIL publish accepted unsigned staging: $out"; return 1; }
  # 2. with sigs: full run — gh stripped from PATH (no real upload)
  echo fake > "$d/dist/v9.9.9-test/dnswhitelist-v9.9.9-test-release.apk.asc"
  mkdir -p "$TMP/nogh"; printf '#!/bin/sh\nexit 127\n' > "$TMP/nogh/gh"; chmod +x "$TMP/nogh/gh"
  PATH="$TMP/nogh:$PATH" cmd_publish 9.9.9-test 0.1.1-test >/dev/null 2>&1 || { echo "FAIL publish run"; return 1; }
  git -C "$d" rev-parse -q --verify "refs/tags/v9.9.9-test^{commit}" >/dev/null \
    || { echo "FAIL tag not cut"; return 1; }
  grep -q "dnswhitelist-redteam-v0.1.1-test" "$d/dist/v9.9.9-test/SHA256SUMS.txt" \
    || { echo "FAIL SHA256SUMS not merged"; return 1; }
  # 3. resumable: re-run exits 0, tag unchanged
  local tag_before; tag_before=$(git -C "$d" rev-parse "refs/tags/v9.9.9-test^{commit}")
  cmd_publish 9.9.9-test 0.1.1-test >/dev/null 2>&1 || { echo "FAIL re-run"; return 1; }
  [ "$tag_before" = "$(git -C "$d" rev-parse refs/tags/v9.9.9-test^{commit})" ] \
    || { echo "FAIL tag moved on re-run"; return 1; }
  ok "$1"
}

t_repo_versioncode_mismatch_dies() {
  local d; d=$(new_sandbox repo-vc)
  repo_fixture_setup "$d" 9.9.9 || { skip "$1" "no build-tools"; return; }
  load_lib "$d"
  # stage an apk whose versionCode does NOT match the release constants
  sed -i -E 's/def gitCount = [0-9]+/def gitCount = 999999/' "$d/android/v2/app/app/build.gradle"
  git -C "$d" commit -q -a --amend --no-edit
  local out status
  out=$(cmd_repo 9.9.9 2>&1) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "stale APK staged" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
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
# release notes: the staged artifact carries ONLY the current release's
# section (the repo's living doc keeps the full history — the v1.2.7
# GitHub release shipped the whole historical file by mistake). The
# extraction lives in release.sh's build step (awk over the living doc);
# tested here against a fixture doc (no gradle — the sandbox build path
# is covered by --full)
# ----------------------------------------------------------------------------

t_notes_extraction_unit() {
  # the SAME awk extraction release.sh runs, against a fixture doc
  local doc="$1" ver="$2"
  awk -v pat="^## v${ver}([[:space:]]|\$)" '
    $0 ~ pat { found = 1; sub(/ \(pending\)$/, ""); print; next }
    found && /^## / { exit }
    found { print }
  ' "$doc"
}

t_notes_only_current_section() {
  local doc="$TMP/notes-fixture.md"
  printf '## v9.9.9-test (pending)\n\nThe NEW release body.\n\n### Artifacts\n- fixture\n\n## v9.9.8-test\n\nThe OLD body — must NOT travel.\n' > "$doc"
  local out; out=$(t_notes_extraction_unit "$doc" "9.9.9-test")
  grep -q "The NEW release body" <<<"$out" \
    && grep -q "### Artifacts" <<<"$out" \
    && ! grep -q "The OLD body" <<<"$out" \
    && ! grep -q "(pending)" <<<"$out" \
    && ! grep -q "9.9.8" <<<"$out" \
    || { echo "FAIL extraction: $out"; return 1; }
  # a MISSING section extracts empty (the caller dies)
  local empty; empty=$(t_notes_extraction_unit "$doc" "1.0.0")
  [ -z "$empty" ] || { echo "FAIL missing section should extract empty: $empty"; return 1; }
  ok "$1"
}

# the DISPATCH must route repo-push (a dispatch gap shipped it as the
# usage error: the function existed, the tests called it directly
# through load_lib, the case statement never learned the name)
t_repo_push_dispatch_routed() {
  local d; d=$(new_sandbox repo-push-dispatch)
  local rel="$TMP/releases-dispatch"
  if [ ! -f "$RELEASES_REAL/deploy.sh" ]; then
    skip "$1" "no shared releases checkout"; return
  fi
  rm -rf "$rel" "$rel-origin.git"; mkdir -p "$rel/metadata" "$rel/repo-icons"
  cp "$RELEASES_REAL/update.sh" "$RELEASES_REAL/deploy.sh" "$rel/"
  git init -q "$rel"; git -C "$rel" add -A
  git -C "$rel" -c user.name=t -c user.email=t@t commit -q -m init
  git init -q --bare "$rel-origin.git"
  git -C "$rel" remote add origin "$rel-origin.git"
  local out status
  out=$( FDROID_RELEASES_DIR="$rel" bash -c 'cd "$1" && bash scripts/release.sh repo-push' _ "$d" 2>&1 ) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "no built repo under" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  ok "$1"
}

t_publish_retag_moves_tag() {
  local d; d=$(new_sandbox publish-retag)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  load_lib "$d"
  # redteam stage + sigs
  mkdir -p "$d/dist/redteam-v0.1.1-test"
  make_tiny_apk "$d/dist/redteam-v0.1.1-test/dnswhitelist-redteam-v0.1.1-test-release.apk" 5 "$FDROID_RELEASES_DIR/ks.p12" >/dev/null || { echo "FAIL fixture"; return 1; }
  echo fake > "$d/dist/redteam-v0.1.1-test/dnswhitelist-redteam-v0.1.1-test-release.apk.asc"
  # tag an OLDER commit on purpose
  git -C "$d" tag -a v9.9.9-test -m old HEAD~1
  local old_sha; old_sha=$(git -C "$d" rev-parse refs/tags/v9.9.9-test^{commit})
  local out
  out=$(RELEASE_RETAG=1 cmd_publish 9.9.9-test 0.1.1-test 2>&1)
  local new_sha; new_sha=$(git -C "$d" rev-parse refs/tags/v9.9.9-test^{commit})
  local head_sha; head_sha=$(git -C "$d" rev-parse HEAD)
  grep -q "moved to HEAD" <<<"$out" && [ "$new_sha" = "$head_sha" ] && [ "$new_sha" != "$old_sha" ] \
    || { echo "FAIL out: $out"; return 1; }
  ok "$1"
}

t_publish_reuses_tag_without_retag() {
  local d; d=$(new_sandbox publish-reuse)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  load_lib "$d"
  mkdir -p "$d/dist/redteam-v0.1.1-test"
  make_tiny_apk "$d/dist/redteam-v0.1.1-test/dnswhitelist-redteam-v0.1.1-test-release.apk" 5 "$FDROID_RELEASES_DIR/ks.p12" >/dev/null || { echo "FAIL fixture"; return 1; }
  echo fake > "$d/dist/redteam-v0.1.1-test/dnswhitelist-redteam-v0.1.1-test-release.apk.asc"
  git -C "$d" tag -a v9.9.9-test -m old HEAD~1
  local old_sha; old_sha=$(git -C "$d" rev-parse refs/tags/v9.9.9-test^{commit})
  mkdir -p "$TMP/nogh"; printf '#!/bin/sh\nexit 127\n' > "$TMP/nogh/gh"; chmod +x "$TMP/nogh/gh"
  local out
  out=$(PATH="$TMP/nogh:$PATH" cmd_publish 9.9.9-test 0.1.1-test 2>&1)
  local now_sha; now_sha=$(git -C "$d" rev-parse refs/tags/v9.9.9-test^{commit})
  [ "$now_sha" = "$old_sha" ] && grep -q "reusing" <<<"$out" \
    || { echo "FAIL tag moved or no note; out: $out"; return 1; }
  ok "$1"
}

t_repo_accumulates_versions() {
  local d; d=$(new_sandbox repo-accum)
  repo_fixture_setup "$d" 9.9.9 || { skip "$1" "no build-tools"; return; }
  load_lib "$d"
  # an older release alongside the current one — the repo accumulates
  local vc; vc=$(grep -oE "def gitCount = [0-9]+" "$d/android/v2/app/app/build.gradle" | grep -oE "[0-9]+")
  mkdir -p "$d/dist/v9.9.8"
  make_tiny_apk "$d/dist/v9.9.8/dnswhitelist-v9.9.8-release.apk" $((vc - 1)) "$FDROID_RELEASES_DIR/ks.p12" >/dev/null \
    || { echo "FAIL old fixture"; return 1; }
  cmd_repo 9.9.9 >/dev/null 2>&1 || { echo "FAIL cmd_repo"; return 1; }
  cmd_repo_push 9.9.9 0.1.1-test >/dev/null 2>&1 || { echo "FAIL cmd_repo_push"; return 1; }
  local n
  n=$(git -C "$FDROID_RELEASES_DIR/gh-pages" show gh-pages:fdroid/repo/index-v1.json \
      | python3 -c "import json,sys; print(len(json.load(sys.stdin)['packages']['dev.dnswhitelist.app']))")
  [ "$n" -eq 2 ] || { echo "FAIL index has $n versions, want 2"; return 1; }
  git -C "$FDROID_RELEASES_DIR/gh-pages" ls-tree -r gh-pages --name-only | grep -q "v9.9.8-release.apk" \
    || { echo "FAIL old apk not deployed"; return 1; }
  ok "$1"
}

t_sign_verify_redteam_leg() {
  local d; d=$(new_sandbox sign-redteam)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  RELEASE_GPG_KEY=$(harness_gpg_fpr)
  [ -n "$RELEASE_GPG_KEY" ] || { skip "$1" "no gpg key"; return; }
  load_lib "$d"
  mkdir -p "$d/dist/redteam-v0.1.1-test"
  make_tiny_apk "$d/dist/redteam-v0.1.1-test/dnswhitelist-redteam-v0.1.1-test-release.apk" 5 "$FDROID_RELEASES_DIR/ks.p12" >/dev/null \
    || { echo "FAIL fixture"; return 1; }
  cmd_sign 0.1.1-test redteam >/dev/null 2>&1 || { echo "FAIL cmd_sign redteam"; return 1; }
  cmd_verify 0.1.1-test redteam >/dev/null 2>&1 || { echo "FAIL cmd_verify redteam"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
# pre-release (RC) support: the notes mapping, the fdroid refusal, the
# detection, the constants' hyphen round-trip
# ----------------------------------------------------------------------------

t_notes_rc_maps_to_base() {
    # an RC version maps to the BASE version's living-doc section
    [ "$(notes_base_version "1.2.9-rc1")" = "1.2.9" ] || { echo "FAIL base mapping"; return 1; }
    [ "$(notes_base_version "1.2.9")" = "1.2.9" ] || { echo "FAIL stable identity"; return 1; }
    local doc="$TMP/notes-rc.md"
    printf '## v1.2.9 (pending)\n\nThe v1.2.9 body.\n\n## v1.2.8\n\nOld.\n' > "$doc"
    local ver="1.2.9-rc1"
    local notes_ver; notes_ver=$(notes_base_version "$ver")
    local out; out=$(awk -v pat="^## v${notes_ver}([[:space:]]|$)" '
        $0 ~ pat { found = 1; sub(/ \(pending\)$/, ""); print; next }
        found && /^## / { exit }
        found { print }
    ' "$doc")
    grep -q "The v1.2.9 body" <<<"$out" || { echo "FAIL rc did not map to the base section: $out"; return 1; }
    ok "$1"
}

t_prerelease_repo_refused() {
    # the fdroid repo is stable-only: an RC version dies BEFORE any
    # fdroid touch (the refusal is the first statement — no fdroid, no
    # gradle, no device needed)
    local d; d=$(new_sandbox prerelease-refused)
    load_lib "$d"
    local out status
    out=$(cmd_repo 1.2.9-rc1 0.1.3 2>&1) && status=0 || status=$?
    [ "$status" -ne 0 ] && grep -q "stable-only" <<<"$out"         || { echo "FAIL rc repo not refused: $out"; return 1; }
    # repo-push with an RC STAGED: the newest staged version is an RC →
    # refused (the built-repo guard must pass first: a stub repo)
    mkdir -p "$d/dist/v1.2.9-rc1" "$d/fdroidrepo/repo"
    echo '{}' > "$d/fdroidrepo/repo/index-v1.json"
    out=$(cmd_repo_push 2>&1) && status=0 || status=$?
    [ "$status" -ne 0 ] && grep -q "stable-only" <<<"$out"         || { echo "FAIL rc repo-push not refused: $out"; return 1; }
    ok "$1"
}

t_prerelease_detection() {
    is_prerelease "1.2.9-rc1" || { echo "FAIL rc not detected"; return 1; }
    is_prerelease "1.2.9-beta.2" || { echo "FAIL beta not detected"; return 1; }
    is_prerelease "1.2.9" && { echo "FAIL stable detected as prerelease"; return 1; }
    [ "$(notes_base_version "1.2.9-rc1")" = "1.2.9" ] || { echo "FAIL base"; return 1; }
    ok "$1"
}

t_constants_hyphen_roundtrip() {
    # the gradle fallback constants carry the hyphenated versionName
    local d; d=$(new_sandbox constants-rc)
    load_lib "$d"
    ensure_gradle_version "1.2.9-rc1" yes >/dev/null
    local gn; gn=$(grep -oE 'def gitName = "[^"]+"' "$d/android/v2/app/app/build.gradle" | cut -d'"' -f2)
    [ "$gn" = "1.2.9-rc1" ] || { echo "FAIL gitName($gn) != 1.2.9-rc1"; return 1; }
    local describe; describe=$(git -C "$d" describe --tags --match 'v*' --always)
    [ "$describe" = "v1.2.9-rc1" ] || { echo "FAIL describe($describe)"; return 1; }
    ok "$1"
}

# ----------------------------------------------------------------------------
# the release gpg key resolution (the card/APK-cert inference)
# ----------------------------------------------------------------------------

t_parse_card_blocks_multi() {
  # two readers: one WITH the X.509 SIG cert, one without — the parser
  # must return one TSV line per reader, sig fpr from the Signature key
  # section (NOT the Encryption/Auth sections' own fprs), x509 fpr from
  # the `used for ...: X.509` subsection.
  local out line1 line2
  out=$(parse_card_blocks <<'EOF'
Reader ...........: Yubico YubiKey OTP FIDO CCID 00 00
Card type ........: yubikey
Serial number ....: D2760001240100000006263326850000
Displayed s/n ....: 26 332 685
Signature key ....: 328469E5CC68A424F0C7C6983CA35A93C29C4B02
      keyref .....: OPENPGP.1  (sign,cert)
      algorithm ..: nistp384
      stored fpr .: 8B13078537DFF10165DCC3D25B901EC2413110C6
      created ....: 2026-12-18 23:14:00
      used for ...: OpenPGP
        main key .: <this>
        fpr ......: 8B13078537DFF10165DCC3D25B901EC2413110C6
        user id ..: Tombo T. <ki.say899+tombo@passmail.net>
      used for ...: X.509
        fpr ......: 2B5E4168DF1F867CDE83B6861F90D6C3BAD9ED9D
        created ..: 2026-12-19 00:04:13
        user id ..: CN=Planet Altitude Android Signer
Encryption key....: 568C206523327BADA1AF0522EFF5FA048FEEC05C
      keyref .....: OPENPGP.2  (encr)
      stored fpr .: FEDA5057F5B6B6E40C434CA9A52388EE86CD63CC
      used for ...: OpenPGP
        fpr ......: FEDA5057F5B6B6E40C434CA9A52388EE86CD63CC
Reader ...........: Yubico YubiKey OTP FIDO CCID 00 01
Displayed s/n ....: 22 699 826
Signature key ....: 0B45C2FC5F4A8FD3D8F04B4CC8F4AEE13C3FA96E
      stored fpr .: FA5C12E6730724E2B9877F8CC8F4AEE13C3FA96E
      used for ...: OpenPGP
        fpr ......: FA5C12E6730724E2B9877F8CC8F4AEE13C3FA96E
EOF
)
  line1=$(sed -n 1p <<<"$out"); line2=$(sed -n 2p <<<"$out")
  [ "$(sed -n 3p <<<"$out")" = "" ] || { echo "FAIL extra lines: $out"; return 1; }
  [ "$line1" = $'26332685\t8B13078537DFF10165DCC3D25B901EC2413110C6\t2B5E4168DF1F867CDE83B6861F90D6C3BAD9ED9D' ] \
    || { echo "FAIL line1: $line1"; return 1; }
  [ "$line2" = $'22699826\tFA5C12E6730724E2B9877F8CC8F4AEE13C3FA96E\t-' ] \
    || { echo "FAIL line2: $line2"; return 1; }
  ok "$1"
}

t_apk_signer_sha1s() {
  # the extraction equals apksigner's own printed SHA-1 (lowercase)
  local d; d=$(new_sandbox asha1)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  load_lib "$d"
  make_tiny_apk "$d/t.apk" 1 "$FDROID_RELEASES_DIR/ks.p12" >/dev/null \
    || { skip "$1" "no ks fixture"; return; }
  local mine expect apks
  mine=$(apk_signer_sha1s "$d/t.apk")
  apks=$(apksigner_bin) || { skip "$1" "no apksigner"; return; }
  expect=$("$apks" verify --print-certs "$d/t.apk" 2>/dev/null \
    | grep -i "certificate SHA-1 digest:" | grep -oiE "[0-9a-f]{40}" | tr 'A-F' 'a-f')
  [ -n "$mine" ] && [ "$mine" = "$expect" ] \
    || { echo "FAIL mine=[$mine] expect=[$expect]"; return 1; }
  ok "$1"
}

t_resolve_card_match() {
  # the inference end-to-end: a recorded card list (the test seam)
  # whose SIG slot holds the throwaway key and whose X.509 cert equals
  # the fixture APK's signer cert → that key, with the card serial in
  # the source label.
  local d; d=$(new_sandbox resolve-match)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  load_lib "$d"
  resolve_app main 9.9.9-test
  local kf; kf=$(harness_gpg_fpr)
  [ -n "$kf" ] || { skip "$1" "no gpg key"; return; }
  make_tiny_apk "$STAGE/$PREFIX-release.apk" 1 "$FDROID_RELEASES_DIR/ks.p12" >/dev/null \
    || { skip "$1" "no ks fixture"; return; }
  local sha1; sha1=$(apk_signer_sha1s "$STAGE/$PREFIX-release.apk" | head -1)
  [ -n "$sha1" ] || { echo "FAIL no signer sha1"; return 1; }
  unset RELEASE_GPG_KEY
  RELEASE_CARD_LIST="Reader ...........: Test Reader 00 00
Displayed s/n ....: 12 34 56 78
Signature key ....: 00112233445566778899AABBCCDDEEFF00112233
      stored fpr .: $kf
      used for ...: OpenPGP
        fpr ......: $kf
      used for ...: X.509
        fpr ......: ${sha1^^}
Encryption key....: 00112233445566778899AABBCCDDEEFF00112234"
  resolve_release_gpg_key || { echo "FAIL resolve failed"; return 1; }
  [ "$GPG_SIGN_KEY" = "$kf" ] || { echo "FAIL key: $GPG_SIGN_KEY != $kf"; return 1; }
  grep -q "card 12345678" <<<"$GPG_SIGN_KEY_SRC" \
    || { echo "FAIL src: $GPG_SIGN_KEY_SRC"; return 1; }
  ok "$1"
}

t_resolve_ambiguous_dies() {
  # two cards both report the APK's signer cert → un-decidable → die
  local d; d=$(new_sandbox resolve-ambig)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  load_lib "$d"
  resolve_app main 9.9.9-test
  local kf; kf=$(harness_gpg_fpr)
  make_tiny_apk "$STAGE/$PREFIX-release.apk" 1 "$FDROID_RELEASES_DIR/ks.p12" >/dev/null \
    || { skip "$1" "no ks fixture"; return; }
  local sha1; sha1=$(apk_signer_sha1s "$STAGE/$PREFIX-release.apk" | head -1)
  unset RELEASE_GPG_KEY
  RELEASE_CARD_LIST="Reader ...........: Test Reader A
Displayed s/n ....: 12 34 56 78
Signature key ....: 00112233445566778899AABBCCDDEEFF00112233
      stored fpr .: $kf
      used for ...: X.509
        fpr ......: ${sha1^^}
Reader ...........: Test Reader B
Displayed s/n ....: 87 65 43 21
Signature key ....: 00112233445566778899AABBCCDDEEFF00112244
      stored fpr .: FA5C12E6730724E2B9877F8CC8F4AEE13C3FA96E
      used for ...: X.509
        fpr ......: ${sha1^^}"
  local out status; out=$(resolve_release_gpg_key 2>&1) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "ambiguous" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  ok "$1"
}

t_resolve_no_match_dies() {
  # the staged APK's signer cert matches no visible card (the signing
  # card is unplugged) → die, never silently sign with another key
  local d; d=$(new_sandbox resolve-nomatch)
  repo_fixture_setup "$d" || { skip "$1" "no build-tools"; return; }
  ensure_gpg_key || { skip "$1" "gpg keygen failed"; return; }
  load_lib "$d"
  resolve_app main 9.9.9-test
  local kf; kf=$(harness_gpg_fpr)
  make_tiny_apk "$STAGE/$PREFIX-release.apk" 1 "$FDROID_RELEASES_DIR/ks.p12" >/dev/null \
    || { skip "$1" "no ks fixture"; return; }
  unset RELEASE_GPG_KEY
  RELEASE_CARD_LIST="Reader ...........: Wrong Card
Displayed s/n ....: 99 88 77 66
Signature key ....: 00112233445566778899AABBCCDDEEFF00112255
      stored fpr .: FA5C12E6730724E2B9877F8CC8F4AEE13C3FA96E
      used for ...: X.509
        fpr ......: 0000000000000000000000000000000000000000"
  local out status; out=$(resolve_release_gpg_key 2>&1) && status=0 || status=$?
  [ "$status" -ne 0 ] && grep -q "matches NO plugged card" <<<"$out" \
    || { echo "FAIL status=$status; out: $out"; return 1; }
  ok "$1"
}

# ----------------------------------------------------------------------------
main() {
  echo "== release toolchain tests (sandbox: $TMP)"
  local only="${TEST_ONLY:-}"
  # light tier: bash/git/python + cargo — no java, no gpg
  local tests=(
    "t_bump_fresh_self_consistent bump_fresh_self_consistent"
    "t_bump_idempotent bump_idempotent"
    "t_bump_tag_elsewhere_dies bump_tag_elsewhere_dies"
    "t_bump_dirty_tree_dies bump_dirty_tree_dies"
    "t_bump_tagged_stale_dies bump_tagged_stale_dies"
    "t_bump_v_prefix_tolerant bump_v_prefix_tolerant"
    "t_verify_packaged_daemon_unit verify_packaged_daemon_unit"
    "t_sign_buildtools_discovery sign_buildtools_discovery"
    "t_repo_push_dispatch_routed repo_push_dispatch_routed"
    "t_notes_only_current_section notes_only_current_section"
    "t_notes_rc_maps_to_base notes_rc_maps_to_base"
    "t_prerelease_repo_refused prerelease_repo_refused"
    "t_prerelease_detection prerelease_detection"
    "t_constants_hyphen_roundtrip constants_hyphen_roundtrip"
    "t_daemon_reproducible_across_paths daemon_reproducible_across_paths"
    "t_daemon_cargo_tests daemon_cargo_tests"
    "t_trust_chain_case_insensitive trust_chain_case_insensitive"
    "t_index_fp_extraction index_fp_extraction"
    "t_parse_card_blocks_multi parse_card_blocks_multi"
  )
  # gpg+java tier: fdroid update / jarsigner — a few hundred MB of
  # headroom; enable with --repo (or --card, which implies it)
  local repo_tests=(
    "t_repo_stages_signed_and_asc repo_stages_signed_and_asc"
    "t_repo_index_gate_dies_on_unsigned repo_index_gate_dies_on_unsigned"
    "t_repo_deploy_idempotent repo_deploy_idempotent"
    "t_sign_verify_roundtrip sign_verify_roundtrip"
    "t_sign_skips_existing_asc sign_skips_existing_asc"
    "t_publish_full_sandbox publish_full_sandbox"
    "t_repo_versioncode_mismatch_dies repo_versioncode_mismatch_dies"
    "t_publish_retag_moves_tag publish_retag_moves_tag"
    "t_publish_reuses_tag_without_retag publish_reuses_tag_without_retag"
    "t_repo_accumulates_versions repo_accumulates_versions"
    "t_sign_verify_redteam_leg sign_verify_redteam_leg"
    "t_apk_signer_sha1s apk_signer_sha1s"
    "t_resolve_card_match resolve_card_match"
    "t_resolve_ambiguous_dies resolve_ambiguous_dies"
    "t_resolve_no_match_dies resolve_no_match_dies"
  )
  local t
  if [ -n "$only" ]; then
    # targeted run: find the named test wherever it lives (tiers don't apply)
    for t in "${tests[@]}" "${repo_tests[@]}"; do
      [ "${t#* }" = "$only" ] && run_test $t
    done
  else
    for t in "${tests[@]}"; do
      run_test $t
    done
    if [ "$WANT_REPO" = yes ] || [ "$WANT_CARD" = yes ]; then
      for t in "${repo_tests[@]}"; do
        run_test $t
      done
    fi
  fi
  if [ "$WANT_CARD" = yes ]; then
    run_test t_repo_fingerprint_matches_apk_signer repo_fingerprint_matches_apk_signer
  fi
  if [ "$WANT_FULL" = yes ]; then
    # heavy: a real gradle build — needs real memory; skip politely on
    # small boxes (the versionCode invariant is gradle's own rev-list
    # count, already pinned by the versioning tests)
    local avail
    avail=$(awk '/MemAvailable/ {print int($2/1024)}' /proc/meminfo)
    if [ "${avail:-0}" -lt 2500 ]; then
      SKIP=$((SKIP+1)); echo "SKIP full_build_versioncode_matches (needs >=2.5GB free, have ${avail:-?}MB)"
    else
      run_test t_full_build_versioncode_matches full_build_versioncode_matches
    fi
  fi
  echo "== $PASS pass, $FAIL fail, $SKIP skip"
  [ "$FAIL" -eq 0 ]
}

main "$@"

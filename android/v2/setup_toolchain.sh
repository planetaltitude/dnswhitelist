#!/data/data/com.termux/files/usr/bin/bash
# setup_toolchain.sh — on-device (Termux) toolchain installer for the v2
# Android build. Idempotent: every step checks-before-installs, so it is
# safe to re-run; re-runs verify and print what is already in place.
#
# Installs/verifies:
#   pkg: rust (+aarch64-linux-android std), binutils, openjdk-17(+x),
#        aapt2 (aarch64 build of AGP's tool), zip, curl, unzip
#   $HOME/android-sdk: cmdline-tools, platforms;android-34,
#        build-tools;34.0.0, platform-tools
#   $HOME/gradle-tool: Gradle 8.7 distribution
#   $HOME/tmp/libcxx30: libc++_shared.so v30 side-load (aapt2 needs it;
#        the system libc++ is too old — dpkg upgrade fails on-device)
#   android/v2/app/local.properties: sdk.dir pointing at the SDK
#
# Gradle environment is NOT exported by this script — source env.sh
# (written next to it) or use build_apk.sh, which sources it for you.
#
# The openssl config prompt during pkg installs needs a manual 'N' —
# handled by pre-seeding dpkg's answer.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
V2_DIR="$REPO_ROOT/android/v2"
APP_DIR="$V2_DIR/app"
SDK="$HOME/android-sdk"
GRADLE_HOME="$HOME/gradle-tool"
LIBCXX30="$HOME/tmp/libcxx30"
GRADLE_VERSION=8.7

log()  { printf '[*] %s\n' "$*"; }
ok()   { printf '[+] %s\n' "$*"; }
fail() { printf '[!] %s\n' "$*" >&2; exit 1; }

# pkg sometimes trips on the interactive openssl debconf prompt; pre-seed
# the pending configuration non-interactively when dpkg reports one.
pkg_safe() {
    if ! dpkg --audit 2>/dev/null | grep -q .; then
        pkg install -y "$@"
    else
        log "dpkg has pending config; resolving (openssl prompt workaround)"
        echo N | dpkg --configure -a >/dev/null 2>&1 || true
        pkg install -y "$@"
    fi
}

have() { command -v "$1" >/dev/null 2>&1; }

# === 1. pkg packages ===
log "pkg packages..."
MISSING=()
for p in curl unzip zip rust binutils openjdk-17 aapt2; do
    pkg list-installed 2>/dev/null | grep -qE "^$p/ " || MISSING+=("$p")
done
if [ ${#MISSING[@]} -gt 0 ]; then
    log "installing: ${MISSING[*]}"
    pkg_safe "${MISSING[@]}"
fi
# openjdk-17-x is an explicit dep of the jvm layout; pulled automatically
# by openjdk-17 but verify anyway
pkg list-installed 2>/dev/null | grep -qE "^openjdk-17-x/ " || pkg_safe openjdk-17-x
# the android target std is an automatic dep of rust on termux but verify
rustc --print sysroot 2>/dev/null | xargs -I{} test -d {}/lib/rustlib/aarch64-linux-android \
    || pkg_safe rust-std-aarch64-linux-android || true
[ -x "$PREFIX/bin/aarch64-linux-android-clang" ] || fail "aarch64-linux-android-clang missing (binutils/ndk toolchain wrapper)"

ok "pkg packages"
[ -d "$PREFIX/lib/jvm/java-17-openjdk" ] || fail "JAVA_HOME target $PREFIX/lib/jvm/java-17-openjdk missing after openjdk-17 install"

# === 2. Android SDK ===
log "Android SDK ($SDK)..."
if [ -x "$SDK/cmdline-tools/latest/bin/sdkmanager" ]; then
    ok "cmdline-tools present"
else
    log "installing cmdline-tools"
    mkdir -p "$SDK/cmdline-tools"
    TMPZIP="$(mktemp -u).zip"
    curl -fSL -o "$TMPZIP" \
        "https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip"
    unzip -q "$TMPZIP" -d "$SDK/cmdline-tools"
    rm -f "$TMPZIP"
    # the zip extracts as cmdline-tools/cmdline-tools — rename to latest
    [ -d "$SDK/cmdline-tools/cmdline-tools" ] && \
        mv "$SDK/cmdline-tools/cmdline-tools" "$SDK/cmdline-tools/latest"
fi
# licenses + packages (yes | accepts the license prompts)
yes | "$SDK/cmdline-tools/latest/bin/sdkmanager" --licenses >/dev/null 2>&1 || true
"$SDK/cmdline-tools/latest/bin/sdkmanager" \
    "platforms;android-34" "build-tools;34.0.0" "platform-tools" >/dev/null
[ -d "$SDK/platforms/android-34" ] || fail "platforms;android-34 install failed"
[ -d "$SDK/build-tools/34.0.0" ] || fail "build-tools;34.0.0 install failed"
ok "Android SDK"

# === 3. Gradle 8.7 ===
log "Gradle ($GRADLE_HOME)..."
if [ -x "$GRADLE_HOME/bin/gradle" ]; then
    ok "gradle present"
else
    log "installing Gradle $GRADLE_VERSION"
    TMPZIP="$(mktemp -u).zip"
    curl -fSL -o "$TMPZIP" \
        "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip"
    unzip -q "$TMPZIP" -d "$HOME/tmp"
    rm -f "$TMPZIP"
    rm -rf "$GRADLE_HOME"
    mv "$HOME/tmp/gradle-${GRADLE_VERSION}" "$GRADLE_HOME"
fi
"$GRADLE_HOME/bin/gradle" --version 2>/dev/null | grep -q "Gradle $GRADLE_VERSION" \
    || fail "gradle version check failed at $GRADLE_HOME"
ok "Gradle $GRADLE_VERSION"

# === 4. libc++_shared.so v30 side-load (aapt2 runtime dep) ===
log "libc++_shared.so v30 ($LIBCXX30)..."
if [ -f "$LIBCXX30/libc++_shared.so" ]; then
    ok "libc++ side-load present"
else
    log "extracting libc++_shared.so from the aapt2 deb"
    mkdir -p "$LIBCXX30"
    DEB="$(ls -1 /data/data/com.termux/files/usr/var/cache/apt/archives/aapt2_*.deb 2>/dev/null | tail -1 || true)"
    if [ -z "$DEB" ]; then
        log "no cached deb; pulling from the termux repo"
        apt-get download aapt2 >/dev/null 2>&1 || fail "apt-get download aapt2 failed"
        DEB="$(ls -1 aapt2_*.deb | tail -1)"
    fi
    TMPDIR_EXTRACT="$(mktemp -d)"
    dpkg -x "$DEB" "$TMPDIR_EXTRACT"
    SO="$(find "$TMPDIR_EXTRACT" -name 'libc++_shared.so' | head -1)"
    [ -n "$SO" ] || fail "libc++_shared.so not found inside $DEB"
    cp "$SO" "$LIBCXX30/libc++_shared.so"
    rm -rf "$TMPDIR_EXTRACT"
fi
ok "libc++ side-load"

# === 4b. aapt2 override in the USER-LEVEL gradle properties ================
# Machine-local (never committed): AGP's maven aapt2 is x86_64 and cannot
# run on aarch64 — point AGP at the Termux aarch64 aapt2 installed above.
# The repo's gradle.properties deliberately does NOT carry this line, so the
# same checkout builds on both the desktop and the phone.
GRADLE_USER_PROPS="$HOME/.gradle/gradle.properties"
mkdir -p "$HOME/.gradle"
touch "$GRADLE_USER_PROPS"
if grep -qs '^android.aapt2FromMavenOverride=' "$GRADLE_USER_PROPS"; then
    ok "aapt2 override already present in $GRADLE_USER_PROPS"
else
    printf '\n# aarch64 aapt2 for on-device Android builds (android/v2/setup_toolchain.sh)\nandroid.aapt2FromMavenOverride=/data/data/com.termux/files/usr/bin/aapt2\n' >> "$GRADLE_USER_PROPS"
    ok "wrote aapt2 override into $GRADLE_USER_PROPS"
fi

# === 5. local.properties ===
log "local.properties..."
if grep -qs "sdk.dir=$SDK" "$APP_DIR/local.properties"; then
    ok "local.properties already points at $SDK"
else
    printf 'sdk.dir=%s\n' "$SDK" > "$APP_DIR/local.properties"
    ok "wrote $APP_DIR/local.properties"
fi

# === 6. gradle wrapper (gradlew + wrapper jar, committed to git) ===
log "gradle wrapper..."
if [ -f "$APP_DIR/gradlew" ] && [ -f "$APP_DIR/gradle/wrapper/gradle-wrapper.jar" ]; then
    ok "wrapper present"
else
    log "generating wrapper $GRADLE_VERSION (env sourced from env.sh)"
    ( cd "$APP_DIR" && \
      JAVA_HOME="$PREFIX/lib/jvm/java-17-openjdk" \
      ANDROID_HOME="$SDK" \
      GRADLE_OPTS=-Xmx1024m \
      "$GRADLE_HOME/bin/gradle" wrapper --gradle-version "$GRADLE_VERSION" --no-daemon >/dev/null )
fi
[ -f "$APP_DIR/gradle/wrapper/gradle-wrapper.jar" ] || fail "wrapper jar missing after generation"
ok "gradle wrapper"

# === 7. env.sh ===
ENVSH="$V2_DIR/env.sh"
cat > "$ENVSH" <<EOF
# Source me for builds: . android/v2/env.sh
export JAVA_HOME=$PREFIX/lib/jvm/java-17-openjdk
export ANDROID_HOME=$SDK
export GRADLE_OPTS=-Xmx1024m
export PATH=$GRADLE_HOME/bin:\$PATH
EOF
ok "env.sh written"

echo
ok "toolchain ready. Build with: android/v2/build_apk.sh"

# Build toolchain — installed packages (uninstall list)

Everything below is needed to build the APK on-device. When done with the
APK (or if disk is needed), remove in this order:

## pkg (Termux) — `pkg uninstall <name>`
- `rust` (1.99.1) + `binutils` — v2 daemon toolchain. Targets:
  `aarch64-linux-android` (bionic, std included, binary ~340 KB
  stripped+lto) — chosen over `aarch64-unknown-linux-musl` (termux pkg
  ships android-target std natively; no cross deps). Also needed the
  `openssl` config prompt resolved (`echo N | dpkg --configure openssl`)
  during install.
- `openjdk-17` (pulls `openjdk-17-x`, deps: libxtst, libxrender, ... —
  remove with `pkg uninstall openjdk-17 && pkg autoremove`)
- `openjdk-17-x` (explicitly installed, 17.0.21)
- `aapt2` (16.0.0.4-4, aarch64) — AGP's x86_64 aapt2 can't run here;
  wired automatically: `android/v2/env.sh` injects
  `android.aapt2FromMavenOverride` as a system property on every
  on-device build (plus a belt-and-braces copy in the machine-local
  `$HOME/.gradle/gradle.properties`, written by
  `android/v2/setup_toolchain.sh`).
  Needs libc++ 30 (see below).
- `zip` (3.0-7) — packaging the python asset tree

## $HOME dirs — `rm -rf <dir>` (no pkg tracking)
- `~/android-sdk/` — SDK cmdline-tools (`cmdline-tools/latest`), licenses,
  `platform-tools` (adb/fastboot), `platforms/android-34`,
  `build-tools/34.0.0` (~457 MB total)
- `~/gradle-tool/` — Gradle 8.7 distribution (renamed from gradle-8.7)
- `~/spike-cpython/` — Spike A workspace: pruned python tree (`root/`),
  throwaway APK (`apk/`), findings (`FINDINGS.md`)
- `~/spike-rust/` — Rust toolchain smoke tests (hello, stdcheck)
- `~/tmp/libcxx30/` — libc++_shared.so v30 side-load for aapt2 (system
  libc++ upgrade failed: dpkg error; extracted from downloaded deb)
- `~/.gradle/` — Gradle caches/daemon (grows large after builds; safe to
  delete anytime)

## Env needed for builds
Source `android/v2/env.sh` (written by `setup_toolchain.sh`): JAVA_HOME,
ANDROID_HOME, gradle on PATH, capped heap — plus the aapt2 override
injection (see the aapt2 entry above).

## Notes
- Termux python (3.14.8, android-24-arm64_v8a, Clang/bionic) doubles as
  the relocatable CPython source for Spike A — no separate python build.
- Gradle should be run with capped heap: `GRADLE_OPTS=-Xmx1024m`.

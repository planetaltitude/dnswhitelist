# v2 release APKs

Release artifacts, staged by `scripts/release.sh` into `dist/v<version>/`
(gitignored — they live on the GitHub release, not in git). Since v1.1.1
the hardware-signed APK is gitignored too: the YubiKey machine builds,
signs and publishes in one place, so nothing needs to travel through
the repo. The older unsigned APKs below stay committed for history —
that was the legacy "pull and sign on another machine" flow
(`apksigner sign` with the release keystore); do not add new ones.

- Naming: `dnswhitelist-v<version>-release.apk` (hardware-key-signed)
  and `dnswhitelist-v<version>-release-unsigned.apk`, where `<version>`
  is the app `versionName`. The legacy committed APKs are
  `app-release-unsigned-<git-count>.apk` — `<git-count>` was
  `git rev-list --count HEAD` at build time.
- Build: `scripts/release.sh build <version>` runs
  `cd android/v2/app && ./gradlew assembleRelease` and stages the
  unsigned APK + the hardware-signed one when
  `android/v2/app-release-signed.apk` exists. It verifies the packaged
  daemon binary matches the committed `jniLibs/libdnsdaemon.so` before
  staging (the desktop build machine cannot rebuild the Rust daemon).
- Hardware signing (on-device YubiKey via OpenSC/PKCS11 — the linuxpass
  machinery): `cd android/v2 && ./sign.sh` — expects the touch; writes
  `android/v2/app-release-signed.apk`.
- GPG detach-sign the staged artifacts:
  `scripts/release.sh sign <version>` (touch; run in YOUR terminal —
  pinentry needs a TTY).
- Verify: `scripts/release.sh verify <version>`; publish (tag + GitHub
  release): `scripts/release.sh publish <version>`.
- Verify the packaged daemon binary matches the committed build:
  `unzip -p app-release-unsigned.apk lib/arm64-v8a/libdnsdaemon.so | md5sum`
  vs `md5sum android/v2/app/app/src/main/jniLibs/arm64-v8a/libdnsdaemon.so`
- Sign on a software-keystore machine (legacy flow):
  `apksigner sign --ks <keystore> --out dnswhitelist-<count>.apk app-release-unsigned-<count>.apk`
- Install: `pm install -r dnswhitelist-*.apk` (root) or adb sideload.

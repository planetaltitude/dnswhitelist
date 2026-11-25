# v2 release APKs

Unsigned release builds, committed so they can be pulled and signed on
another machine (`apksigner sign` with the release keystore).

- Naming: `app-release-unsigned-<git-count>.apk` where `<git-count>` is
  `git rev-list --count HEAD` at build time (the project's version
  convention — git history IS the version).
- Build: `bash android/v2/build_apk.sh` builds the daemon + debug APK;
  release comes from `cd android/v2/app && gradle assembleRelease` (the
  Rust daemon binary is built first and picked up by copyDaemon).
- Verify the packaged daemon binary matches the fresh build before
  committing:
  `unzip -p app-release-unsigned.apk lib/arm64-v8a/libdnsdaemon.so | md5sum`
  vs `md5sum android/v2/daemon/target/aarch64-linux-android/release/dns_whitelist_daemon`
- Sign on the signing machine:
  `apksigner sign --ks <keystore> --out dnswhitelist-<count>.apk app-release-unsigned-<count>.apk`
- Install: `pm install -r dnswhitelist-<count>.apk` (root) or adb sideload.

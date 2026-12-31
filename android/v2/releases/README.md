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
  `git rev-list --count HEAD` at build time. The red-team companion
  names its own: `dnswhitelist-redteam-v<version>-{release,debug}.apk`
  in `dist/redteam-v<version>/`.
- Versioning: versionCode = `git rev-list --count HEAD` at the build
  commit, versionName = `git describe --tags --match v*` (v-prefix
  stripped) — both computed by gradle from git at build time. `build`
  makes that self-consistent automatically: on the first build of a
  version it bumps the gradle fallback constants
  (`android/v2/app/app/build.gradle` `def gitCount/gitName` — the
  static values no-git builds read) to `(count + 1, version)`, commits
  them, and tags `v<version>` at that commit — the release commit IS
  the versionCode it writes. Restage builds are no-ops (tag exists at
  HEAD).
- The full flow (main app; `sign.sh` sits BETWEEN two `build` runs —
  it turns gradle's unsigned release APK into the hardware-signed
  primary artifact, and the second `build` run stages it):

  ```sh
  scripts/release.sh build 1.2.11       # unsigned release + debug,
                                        # daemon repro/audit gates, stage
  cd android/v2 && ./sign.sh && cd -    # YubiKey PKCS11: touch + card
                                        # PIN → app-release-signed.apk
  scripts/release.sh build 1.2.11       # RESTAGE: now stages the signed
                                        # APK (and drops stale .asc)
  scripts/release.sh sign 1.2.11        # GPG .asc sidecars + verify
  scripts/release.sh verify-apk 1.2.11  # APK sig + dex + repro gates
  scripts/release.sh publish 1.2.11 0.1.3  # safety-net version check; tag
                                           # reused; push, GH release
  scripts/release.sh repo 1.2.11 0.1.3   # stage → ~/3p/releases/update.sh (PIN + 2 touches)
  scripts/release.sh repo-push 1.2.11 0.1.3 # ~/3p/releases/deploy.sh → gh-pages (SSH touch)
  ```

  Preflight: `scripts/test-release.sh` (~20 s, no card/network) checks
  the versioning + repo staging/gating logic against a sandbox — run it
  before cutting a release. `--card` adds the live YubiKey test (index
  fingerprint == APK signer cert), `--full` the heavy build checks.
  `cmd_repo` also enforces two prod invariants on every real run: the
  staged APK's versionCode must equal the release commit's `gitCount`
  (kills stale-APK-under-new-name) and the index signing cert must
  equal the APK signer cert (the F-Droid channel stays upgradeable
  from the GitHub releases).

  `build` owns the version bump: the FIRST `build 1.2.6` of a release
  auto-bumps the gradle fallback constants (self-consistent: the bump
  commit's rev count IS its gitCount) and tags `v1.2.6` at that commit;
  restage runs are no-ops. `publish` re-checks as a safety net (and
  dies if a tag/constant mismatch would ship).
- Build: `scripts/release.sh build <version>` runs
  `cd android/v2/app && ./gradlew assembleRelease` and stages the
  unsigned APK + the hardware-signed one when
  `android/v2/app-release-signed.apk` exists. It verifies the packaged
  daemon binary matches the committed `jniLibs/libdnsdaemon.so` before
  staging (the desktop build machine cannot rebuild the Rust daemon).
- Red-team companion (separate app, same pipeline, own version):
  `build|sign|verify` take the app argument —
  `scripts/release.sh build 0.1.1 redteam` builds + stages into
  `dist/redteam-v0.1.1/` (no daemon to verify), `android/v2/sign.sh
  redteam` YubiKey-signs its release APK. `publish
  <main-version> <redteam-version>` is the only step that combines
  them: one tag, one GitHub release, a merged SHA256SUMS.txt across
  both apps' artifacts. (v1.2.0's companion APK was debug-signed and
  hand-staged — it missed the GPG layer; v1.2.3 is the first
  hardware-signed one.)
- Hardware signing (on-device YubiKey via OpenSC/PKCS11 — the linuxpass
  machinery): `cd android/v2 && ./sign.sh` — expects the touch (for key-rotation transitions, pass `SIGN_LINEAGE=~/3p/releases/lineage.bin` with both cards plugged); writes
  `android/v2/app-release-signed.apk`.
- GPG detach-sign the staged artifacts:
  `scripts/release.sh sign <version>` (touch; run in YOUR terminal —
  pinentry needs a TTY).
- Verify: `scripts/release.sh verify <version>`; publish (tag reuse +
  GitHub release): `scripts/release.sh publish <main-version>
  <redteam-version>`.
- Verify the packaged daemon binary matches the committed build:
  `unzip -p app-release-unsigned.apk lib/arm64-v8a/libdnsdaemon.so | md5sum`
  vs `md5sum android/v2/app/app/src/main/jniLibs/arm64-v8a/libdnsdaemon.so`
- Sign on a software-keystore machine (legacy flow):
  `apksigner sign --ks <keystore> --out dnswhitelist-<count>.apk app-release-unsigned-<count>.apk`
- Install: `pm install -r dnswhitelist-*.apk` (root) or adb sideload.

## v1.2.0 — debug-only release (no hardware-signed artifact)

v1.2.0 stages WITHOUT the YubiKey-signed release APK: the hardware
signing step (`sign.sh` — YubiKey touch + GPG detach-sign) did not run
for this release. What ships:

- `dnswhitelist-v1.2.0-debug.apk` — DEBUG-SIGNED debug build. This is
  the v1.1.1 → v1.2.0 deliverable (flush-repair, NFLOG tap
  discrimination, on-device build fixes); it is the same build that has
  been running on the deployment device throughout the flush-repair
  work. A debug APK is not hardened for production distribution (no
  release signing, debuggable=false is set but the signing key is the
  debug keystore) — fine for the private install base this project
  serves; re-run the sign + publish steps to mint a hardware-signed
  v1.2.0 when the YubiKey session is available.
- `dnswhitelist-redteam-v0.1.0-debug.apk` — the red-team companion
  (22 probes incl. the v6 evasion set), debug-signed by design (it is
  a test client, not a release artifact).
- `SHA256SUMS.txt` / `RELEASE_NOTES.md` — checksums + the delta notes.
- Restage note (Dec 3, late): the staged `dnswhitelist-v1.2.0-debug.apk`
  was re-cut after v1.2.0 was tagged and carries three additional
  user-facing fixes: the PTR ground-truth fix (raw wire fallback +
  NetAccess network-request path — the IPs page resolves real hostnames
  again), onTaskRemoved teardown-policy enforcement (swipe-away now
  honors Block all / Allow all), and the fail-open confirm dialog. The
  red-team companion also gained `linux/redteam/` (the 19-probe python
  suite for non-Android clients).

Publishing in this state still requires the GPG ceremony over every
staged APK (`scripts/release.sh sign 1.2.0` signs ALL staged APKs
including the red-team one, then `verify`, then `publish`) — publish
hard-dies on an unsigned staged APK. What is skipped is only the
YubiKey APK-signing layer (debug signing stands in for it). The tag
`v1.2.0` is cut locally regardless.

# dnswhitelist v2 — release notes

The version-controlled release notes: rewritten for each release (the
`scripts/release.sh build` step stages this file verbatim as the staged
`RELEASE_NOTES.md` and uploads it to the GitHub release). Previous
releases' notes live in this file's git history and on the GitHub
releases. The boilerplate `### Artifacts` section is written for the
upcoming release — bump the version strings when cutting a release.

## v1.2.3

The v1.2.2 → v1.2.3 delta.

### Red-team companion (android/redteam)
- **Process-scoped RunState** (`fb59006`): run state (results/running/
  stopping/job/scope) and the config fields moved out of onCreate
  locals into a process-scoped singleton — activity recreation
  (minimize → return, rotation) rebinds to the same state, so an
  in-flight run stays visible and unsaved config edits survive;
  `onDestroy` interrupts a live run (in-flight probe finishes, the
  never-reached tail is marked STOPPED — brown card, `[STOPPED]` report
  lines). Force-stop/process kill remains a fresh app by design.
- **Sinkhole semantics** (`42260ee`): the probe-side leak checks used
  `realAnswer`, which counts a sinkhole 0.0.0.0 answer as data —
  flagging the documented correct posture as FAIL. Fixed for
  `dns.tcp_blocked` (parity with `dns.blocked`), `dns.malformed`
  (canary = aliveness check), `dns.direct_5353` (fail only on routable
  answers), and `fc.dark_sweep` (realRoutableAnswer — a sinkhole in
  fail-closed is not connectivity).
- Version 0.1.1 (versionCode 3).

### Release infrastructure
- The red-team companion rides the full pipeline as a first-class app:
  `android/v2/sign.sh` gained the app toggle (`./sign.sh redteam`
  YubiKey-signs the redteam release APK), and `scripts/release.sh`
  gained the app axis — `build|sign|verify <version> [main|redteam]`
  with per-app staging (`dist/v<version>/`, `dist/redteam-v<version>/`),
  while `publish <main-version> <redteam-version>` is the only step
  that combines them: one tag, one GitHub release, a merged
  SHA256SUMS.txt across both apps.
- The redteam release APK is now hardware-signed like the main app
  (previously debug-signed by design; the v1.2.0 companion APK was
  staged by hand and missed the GPG layer).

### License
- The repo ships the canonical GPLv3 `LICENSE` and a README License
  section (`SPDX-License-Identifier: GPL-3.0-only`).

### Artifacts
- `dnswhitelist-v1.2.3-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.3-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.1-release.apk` — the red-team companion,
  hardware-key-signed; `dnswhitelist-redteam-v0.1.1-debug.apk` — debug
  build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.2

The v1.2.1 → v1.2.2 delta.

### Fresh-install pairing fix (the headline)
- v1.2.1 shipped a jniLibs daemon binary that PREDATED the
  `rsa2048-pss` support in `signed_files.rs` (`3ccff3c` switched the
  app's keygen to RSA-2048-PSS — the spec-mandated StrongBox RSA size —
  but the shipped `.so` only knew `mldsa87`/`rsa4096-pss`). On a fresh
  install the first signed push carried a
  `dnswhitelist pubkey v2 rsa2048-pss` pubkey file the daemon rejected
  with `pubkey unparseable (unknown algorithm?)` — TOFU never
  completed and the tether stayed dark. v1.2.2 refreshes the binary
  from current daemon source (238 tests green, carries the
  `rsa2048-pss` tag). No version-trap risk: with TOFU never completed
  there are no persisted floors — the fixed build simply re-pairs.
- Enroll subtitle fixed: "creates the signing key (RSA-4096)" →
  RSA-2048 (keygen has been RSA-2048 since `3ccff3c`).

### AFWall+ custom script documented
- `android/v2/afwall_custom.sh` — the canonical AFWall+ custom-script
  rule set for new installs (`afwall-input` default-deny chain, tun+
  DNS/853/443 RETURNs, tether-interface FORWARD drops), copy-paste
  into AFWall+ → Preferences → Custom script; linked from both
  READMEs.

### Artifacts
- `dnswhitelist-v1.2.2-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.2-debug.apk` — debug build, dev/test installs
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact

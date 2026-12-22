# Release candidates (RCs) — the runbook

How a release candidate ships, what it is allowed to touch, and how it
is verified on the device before promotion to a stable release. The
machinery this documents lives in `scripts/release.sh`; the light-tier
harness is `scripts/test-release.sh`.

## What counts as an RC

**Any hyphen in the version is a semver pre-release** — `1.2.9-rc1`,
`1.2.9-rc3`, `1.2.9-beta.2` are all pre-releases (`is_prerelease` in
`scripts/release.sh` matches on the first hyphen, not on the "rc"
label). There is no special rc-only code path: the pipeline's
pre-release behavior applies to every hyphenated version uniformly.

## The invariants

1. **GitHub: a formal pre-release.** `publish` passes `--prerelease` to
   `gh release create` for a hyphenated version — the pre-release
   badge, the protected `/releases/latest` pointer (a pre-release never
   becomes "latest"), and semver precedence below the final
   (`1.2.9-rc3 < 1.2.9`).
2. **F-Droid: never.** The personal F-Droid repo is stable-only. Both
   repo commands (`repo`, `repo-push`) **refuse** a hyphenated main
   version — the refusal is structural, not a convention, so an RC
   cannot reach the repo by accident.
3. **No merge to `main` needed before an RC push.** `publish` tags and
   pushes **HEAD of the current branch** plus the version tag, and the
   steps that touch the stable distribution (the F-Droid repo) are
   refused for RCs anyway. An RC is cut from the feature branch
   directly; `main` is only touched when the stable is promoted.

## Cutting an RC

Prerequisites, from the branch carrying the RC (no merge needed):

- The living release-notes doc
  (`android/v2/releases/RELEASE_NOTES.md`) has a `## v<base>` section —
  an RC ships the **base version's** notes section (`notes_base_version`:
  `1.2.9-rc3` ships the `## v1.2.9` section). Write it before building;
  the build dies if the section is missing.
- A clean tree apart from what the build itself commits (see below).

The flow:

```
scripts/release.sh build   1.2.9-rc3          # bump constants, tag, build, stage
cd android/v2 && ./sign.sh && cd -             # YubiKey-sign the release APK
scripts/release.sh build   1.2.9-rc3          # re-run: stages the signed APK
scripts/release.sh sign    1.2.9-rc3          # GPG .asc sidecars
scripts/release.sh verify  1.2.9-rc3          # verify + checksums
scripts/release.sh build   <rt-ver> redteam   # the redteam app (publish needs both)
scripts/release.sh sign    <rt-ver> redteam
scripts/release.sh publish 1.2.9-rc3 <rt-ver> # tag + push + GitHub pre-release
# STOP HERE. No `repo` / `repo-push` — refused for RCs by design.
```

Notes:

- `build` (main app) auto-commits the gradle fallback version constants
  (`def gitCount` / `def gitName` in `android/v2/app/app/build.gradle`)
  naming the RC, then tags `v1.2.9-rc3` at HEAD. The tag must exist
  before the APK is assembled — the app derives `versionName` from
  `git describe --match v*`.
- The staged release APK is the **hardware-signed** one
  (`android/v2/sign.sh`). `build` detects stale signed bytes (a
  signature from a previous daemon build) and refuses to stage them —
  sign the fresh unsigned APK, then re-run `build`.
- `publish` requires a clean tree, `gh` authed with write access, and
  pushes **the current branch** — for an RC that is the feature branch.
  It is resumable: an existing tag is reused as-is (`RELEASE_RETAG=1`
  moves it to HEAD instead — and the publish's push then carries `-f`
  for both the tag and the branch: a retagged publish's remote tag and
  amended branch history cannot fast-forward, so the knob's purpose is
  exactly that re-point; the remote's old commits are orphaned, not
  divergent work); completed steps are skipped.

## Re-building an RC (the field-findings loop)

The normal loop is: ship rc-N → the device walk (below) → diagnose →
fix on the branch → **ship rc-(N+1)**. The old RC stays published as
its own pre-release; history is preserved and nothing is re-pointed.

An **in-place rebuild** of the same rc identifier is possible but only
worth it when the tag was never pushed. The build's tag guard:

- tag `v1.2.9-rc2` exists **at HEAD** with matching gradle constants →
  the rebuild proceeds (no tag deletion needed);
- tag exists at a **different** commit → build dies (the built
  `versionName` would not match) — check out the tagged commit, or
  delete the tag and re-run;
- tag at HEAD but **stale constants** → build dies — delete the tag,
  then re-run (it bumps + retags).

Deleting a pushed RC tag also means deleting its GitHub release
(`gh release delete v1.2.9-rc2 --yes` and
`git push origin :refs/tags/v1.2.9-rc2`) — at that point, cut rc-(N+1)
instead.

## The device walk (what an RC is for)

Install both APKs on the test device — they coexist (the debug app is
`.debug`-suffixed and debug-signed):

```
adb install -r dist/v1.2.9-rc3/dnswhitelist-v1.2.9-rc3-release.apk
adb install -r dist/v1.2.9-rc3/dnswhitelist-v1.2.9-rc3-debug.apk
```

Then:

1. Walk **every row of `FIREWALL_MATRIX.md`** on the device — it is the
   expected-behavior spec the test suite asserts, and the acceptance
   criteria for the RC.
2. At each matrix state, **Export → logs** and keep the bundle
   (`~/logs_<date>/<rc>/`). Field findings are diagnosed from these
   bundles against the matrix rows.
3. Correlating timestamps: the device logcat is UTC while the daemon
   stamps lines with the supervisor-captured offset (e.g. `-0800`) —
   shift by the offset difference until the TZ-capture fix lands.

An RC that passes the whole walk unchanged is the stable candidate:
merge the feature branch to `main`, then run the **stable** pipeline
(`build 1.2.9` → sign → verify → `publish 1.2.9 <rt-ver>` → `repo
1.2.9 [rt-ver]` → `repo-push`) — the repo steps accept the stable
version.

## Supply chain and the release keys

Three compromise lines get explicit answers:

**1. The F-Droid repo index key** is the root of update trust (pinned
in the client at repo-add; the QR encodes the URL). Compromise or
suspicion → rotate:
1. Generate a new repo signing key
   (`~/3p/releases/config.yml` — the F-Droid serverconfig's
   `keyid`), keep the OLD key's secret available for one final index.
2. Sign the new index, publish BOTH keys: the update XML carries
   `<signatures>` — the old key signs a final index that ADDS the new
   key (the standard rotation), so installed clients accept the new
   key without a re-scan.
3. Announce the fingerprint in the release notes; users verify it
   against the published fingerprint out-of-band.
4. Revoke the old key; remove it from the index on the release after.

**2. The APK signing key** lives on the YubiKey (PIN + touch per
signature — a stolen dev machine cannot sign). Compromise of the CARD
→ generate a new key on a fresh card, sign the release, and publish a
new APK under the SAME package name: Android signature continuity
means users must uninstall/reinstall (manual, announced) — that is the
recovery for a lost signing key and cannot be avoided.

**3. The build pipeline itself** (this is the machine that assembles
the APKs):
- `gradle-wrapper.jar` is pinned (`gradle/wrapper/gradle-wrapper.jar.sha256`,
  verified by every `release.sh build`).
- The daemon's crates are audited (`cargo audit` in every
  `release.sh build`; install cargo-audit — a missing tool is a loud
  skip, not silence).
- The committed daemon binary (`jniLibs/arm64-v8a/libdnsdaemon.so`) is
  reproducible-from-source: rustc pinned (`rust-toolchain.toml`) +
  path-remapped link flags (`daemon/build-daemon.sh`). Verify before a
  release: `scripts/daemon-repro-check.sh` (desktop, same NDK as
  CI — see `.github/workflows/daemon-repro.yml`, which enforces
  committed-binary == rebuilt-from-source on every daemon change).
- Downgrade defense: never re-sign old versions; the F-Droid index
  only ever GROWS (versionCode monotonic), and an old version re-added
  to a release is a publish-step error (`cmd_publish` warns on
  mismatched assets — treat the warning as a stop).

## The harness

`scripts/test-release.sh` exercises the pipeline's mechanics in a
sandbox (it sources `release.sh`'s helpers; the sandbox pushes
`HEAD:main` inside a throwaway remote). Run it on a feature branch
before cutting an RC — it never touches the real `dist/` or `origin`.

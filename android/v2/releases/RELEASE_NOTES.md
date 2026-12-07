# dnswhitelist v2 — release notes

The version-controlled release notes: rewritten for each release (the
`scripts/release.sh build` step stages this file verbatim as the staged
`RELEASE_NOTES.md` and uploads it to the GitHub release). Previous
releases' notes live in this file's git history and on the GitHub
releases. The boilerplate `### Artifacts` section is written for the
upcoming release — bump the version strings when cutting a release.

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

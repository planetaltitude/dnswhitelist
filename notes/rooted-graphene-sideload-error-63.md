# Rooted GrapheneOS sideload fails with `error 63 (kPostInstallMountError)`

Symptom, diagnosis and resolution of the 2026-12-06 stallion incident, so the
next person doesn't lose a day to it.

## Symptom

During the rooted-OTA setup (dnswhitelist `android/README.md` step 2), recovery
sideload of the freshly built patched OTA aborts with:

```
Installing update...
Step 1/2
Step 2/2
Error applying update: 63 (ErrorCode::kPostInstallMountError)
ERROR: recovery: Error in /sideload/package.zip (status 63)

Install from ADB completed with status 1.
Installation aborted.
```

Often preceded by (all normal-looking but fatal in combination):

```
[libfs_mgr] Failed to mount /metadata; formatting: File exists
fs_mgr_do_format: Format /dev/block/by-name/metadata as 'ext4'
Unable to enable ext4 verity ... /system/bin/tune2fs is missing   <- normal on Pixels
Open failed: /metadata/ota: No such file or directory             <- the fatal one
```

## Root cause

Status **63 = `ErrorCode::kPostInstallMountError`** (edify error code, AOSP
recovery/updater). The payload application itself already succeeded ("Step 2/2");
the failure happens in post-install when `update_engine_sideload` needs
`/metadata/ota` for virtual-A/B state and the **metadata partition holds no
mountable filesystem**.

Why that happens: the base-install flash (GrapheneOS web installer /
flash-all) **wipes `userdata` and `metadata`**. A valid `/metadata` filesystem
only comes back when the flashed OS is **booted** (the OS has the tools; the
Pixel recovery ramdisk does not — it ships no `tune2fs`, so recovery's
self-repair format attempt produces something it then cannot mount).

**Rule: boot the freshly flashed base GrapheneOS once (to the home screen)
before starting the rooted flow.** Then reboot to bootloader and continue.

Secondary causes of the same error code (in order of likelihood after this):

- Stale partition state from earlier flashing experiments → clean factory
  reflash (factory image flashes `super_empty.img`), boot once, retry.
- Android 16 installed, sideloading an Android 17 OTA → known AOSP bug; use
  GrapheneOS's special sideload-only Android 16 QPR2 release first
  (discuss.grapheneos.org/d/37947).
- Tensor G5 devices (Pixel 10/10a/10 Pro, e.g. mustang/stallion): if sideload
  still fails after a clean, booted, version-matched base — see
  schnatterer/rooted-graphene#338 (workaround: `avbroot ota extract --all` and
  flash every dynamic partition instead of relying on sideload).

## Ruling out the build itself (what was verified for stallion 2026113001)

The OTA zip was proven byte-identical to the CI artifact and correctly signed,
without downloading the full 1.8 GB (HTTP Range requests against the release
asset + the `.csig` Custota signature container):

- `custota-tool show-csig -r -i <ota>.zip.csig` — pins sha256 digests for every
  zip entry (`metadata`, `metadata.pb`, `payload_metadata.bin` = first 83532
  bytes of `payload.bin`, …) plus `vbmeta_digest`.
- The `.csig` is a PKCS#7/CMS container embedding the signing cert
  (`CN=avbroot`); `custota-tool show-csig -c <cert>` verifies its signature.
- Zip central directory + tiny entries fetched via Range requests; all
  csig-covered digests matched. `otacert` inside the zip == csig signing cert.
- Cross-check on the key owner's machine:
  `openssl x509 -in ota.crt -noout -fingerprint -sha256` must equal the csig
  cert fingerprint.
- `payload.bin` itself was not re-hashed locally (disk constraints) — but
  recovery's `verify_package` + payload verification passed on-device
  ("Update package verification ... result 0"), and the whole-file signature
  covers every byte, so a truncated/corrupt download is impossible once
  verification passed.
- Full local verification (when disk allows):
  `avbroot ota verify --input <ota>.zip --cert-ota ota.crt --public-key-avb avb_pkmd.bin`
  — healthy output ends with `OK!` (WARN lines about unknown trust are normal
  for custom keys).

Build provenance vs the base repo (schnatterer/rooted-graphene): the fork
checks out `schnatterer@main` at build time; the built-from commit is recorded
in the gh-pages commit messages and the asset filename
(`stallion-2026113001-1ba3d19-magisk-v31.1.zip` → script @`1ba3d19`, Magisk
v31.1, avbroot 3.41.0 pinned in the script). `rooted-ota.sh@1ba3d19` is
byte-identical to `main`. Workflow diffs are plumbing only; the only
output-affecting difference is that the fork also builds the `pixincreate`
flavor. Upstream stopped shipping artifacts in 2025-03, so there is nothing to
byte-compare against — the script/pin comparison is the equivalence proof.

## Resolution (2026-12-07, stallion)

Reflash base GrapheneOS 2026113001, then sideload succeeded — no
`/metadata/ota` failure, no error. Error 63 was device state, not the build.

## References

- https://github.com/chenxiaolong/avbroot/issues/640 (identical error + diagnosis)
- https://github.com/schnatterer/rooted-graphene/issues/313 (komodo, same error, fixed by clean factory flash)
- https://github.com/schnatterer/rooted-graphene/issues/338 (mustang/Tensor G5, open; sideload-vs-flashall coverage)
- https://discuss.grapheneos.org/d/37947 (Android 16 → 17 sideload fix release)

# Android Keystore hardware capabilities: StrongBox vs TEE (live-tested)

Date: 2026-12-04
Device: Android 17 (SDK 37), security patch 2026-08-05, Citadel (Titan M) + Trusty TEE

## Why this note exists

The v2 app's signing trust root went through every key-algorithm
candidate over one debugging session: ECDSA P-256 (production legacy) →
ML-DSA-65 (crashed) → ML-DSA-87 (worked on TEE) → RSA-4096-PSS (worked
on TEE after StrongBox rejections). This note records what each secure
hardware instance on this device actually supports, per live tests and
the KeyMint HAL spec — so the next session doesn't re-derive it.

## Topology

Two KeyMint instances run simultaneously (`service list`, `ps -A`):

| Instance | Service | Backend |
|---|---|---|
| `IKeyMintDevice/default` | `keymint-service.rust.trusty` | Trusty TEE, rust KeyMint TA |
| `IKeyMintDevice/strongbox` | `keymint-service.citadel` | Titan M secure chip, C++ (`android.hardware.security.keymint-impl.nos.so`), RPC via `citadeld` |

The device declares `android.hardware.strongbox_keystore version=300`.

The framework routes keygens to StrongBox **only** when
`KeyGenParameterSpec.setIsStrongBoxBacked(true)` is set — omitting the
flag targets the TEE.

## Live-tested capability matrix

| Algorithm | StrongBox (citadel) | TEE (Trusty) | Evidence |
|---|---|---|---|
| ECDSA P-256 | ✅ works | presumed ✅ (spec-mandated) | production history: all P-256-era keys (Oct 28 → Dec 4) were StrongBox-backed |
| EC P-384 | ❌ rejected | ✅ spec-mandated | probe 23:35: keystore2: `Unsupported StrongBox EC key size: 384 bits. Supported: 256` |
| EC P-521 / P-224 | ❌ (same gate as P-384) | ✅ spec-mandated | not probed individually |
| Curve25519 | ❌ per spec ("do not support curve 25519") | ✅ spec-mandated | not tested |
| ML-DSA-65 | ❌ `TRANSACTION_FAILED` | not tested (retired before TEE test) | 19:34 crash, params `ML_DSA_VARIANT(ML_DSA_65)` |
| ML-DSA-87 | ❌ `TRANSACTION_FAILED` | ✅ **works** | 20:33 + 21:32 enrolls; 6 servers pinned `mldsa87`, daemon verified v363 |
| RSA-4096-PSS/SHA-384 | ❌ `UNSUPPORTED_KEY_SIZE` | ✅ **works** | 23:09 rejection; 23:12 one-shot success — 684-char b64 = 512-byte PSS sigs, 6 servers pinned `rsa4096-pss`, daemon verified v379 (118 entries) |
| RSA-3072-PSS | ❌ `UNSUPPORTED_KEY_SIZE` | ✅ spec-mandated | 23:10 rejection |
| RSA-2048-PSS/SHA-384 | ✅ **works** | ✅ spec-mandated | 00:05 one-shot: 6 servers pinned `rsa2048-pss`, daemon verified v391 (118 entries). Took TWO runs — see the auth-token finding below |

## Spec citations (KeyMint HAL `IKeyMintDevice.aidl`, v3 era)

- RSA: *"TRUSTED_ENVIRONMENT IKeyMintDevices must support 2048, 3072
  and 4096-bit keys. **STRONGBOX IKeyMintDevices must support 2048-bit
  keys.**"* (Tag::KEY_SIZE doc adds 1024 for TEE.)
- EC: *"TRUSTED_ENVIRONMENT IKeyMintDevices must support NIST curves
  P-224, P-256, P-384 and P-521. **STRONGBOX IKeyMintDevices must
  support NIST curve P-256.**"* and *"StrongBox implementations must
  support P_256 and no other curves"*; *"STRONGBOX IKeyMintDevices do
  not support curve 25519."*
- AES: StrongBox 128/256 only. HMAC: ≤512 bits. Digests: StrongBox
  must support SHA-2 256.
- **ML-DSA: absent from the v3 AIDL entirely.** Post-quantum support
  arrived with KeyMint v4 (Android 16+), mandatory for TEE
  implementations — which is why the rust TEE has it while the citadel
  HAL (v3-era, C++/BoringSSL) does not.

Every live result matches the spec 1:1 — our calling code was never
wrong; the hardware routing was.

## Static-analysis corroboration

- `impl.nos.so` (citadel): **zero ML-DSA strings** (no dilithium/ML
  symbols; EC/RSA/HMAC only, BoringSSL-based). Carries an
  `IsSupportedEcCurve()` gate.
- `libnosprotos.so` (the citadel protobuf wire schema) carries
  `P_224/P_256/P_384/P_521` enum names — but the wire schema is shared
  and predates the firmware capability; the P-384 probe above proves
  the framework rejects it regardless.
- Trusty rust service: AIDL surface includes `MlDsaVariant`,
  `ML_DSA_65`, `ML_DSA_87`.

## Operational conclusions for this app

1. **`setIsStrongBoxBacked(true)` is now CORRECT for the default algo**
   (RSA-2048 is the one size citadel must support). The original code's
   mistake was enabling it for EVERYTHING: ML-DSA and RSA-4096 keygens
   routed to citadel → guaranteed failure. The rule: route by capability
   — StrongBox only for algorithms its spec set covers (P-256, RSA-2048),
   TEE for everything else (ML-DSA-87, RSA-4096, P-384+). The TEE is
   hardware-backed, non-exportable, and covers every algorithm we need.
2. Current state (as of this note): trust root = **RSA-2048-PSS on
   StrongBox**, all 6 servers re-signed, daemon verified v391. The
   RSA-4096 and ML-DSA-87 keys were destroyed by the one-shot
   replaces; the daemon can still verify `rsa4096-pss`/`mldsa87` pins
   if they ever appear.
3. Keygen under an existing alias **replaces** (destroys) the old key —
   used deliberately by the one-shot flow. Deleting a Keystore key from
   a root shell is impossible (TEE-resident); `pm clear` wipes the
   whitelist repo + version floors — never acceptable.
 4. Per-use auth tokens (`setUserAuthenticationParameters(0, ...)`) are
    valid ~10 s hardware-side: long sign chains must start promptly
    after the biometric prompt. **Proven live**: the StrongBox RSA-2048
    re-enroll (keygen ~1–2 s + ~30 signs at ~200–300 ms each via
    citadel RPC) exceeded the window — the first run completed only
    server_default before `KEY_USER_NOT_AUTHENTICATED` killed the
    chain. The fix that worked: make the retry **keygen-conditional**
    (skip `regenerateOnce` when `existingAlgo() == DEFAULT_ALGO`) —
    each re-armed run then spends the whole token window on signing
    and completes. The flow is idempotent (versions just bump), so
    partial runs are harmless; expect one extra run for StrongBox-
    paced chains.
 5. `KeyStore.getEntry()` on an invalidated key can still succeed
    (entry-present ≠ usable) — `exists()` was true while the key was
    unusable for signing. If validity checking is ever needed, use
    `KeyInfo.isInvalidatedByBiometricEnrollment()` (API 30+) instead of
    entry presence.

## Timeline (2026-12-04 session)

- P-256 era ends; `bb1809b` adds the algo ladder (ML-DSA-65 / RSA-4096 /
  P-256) with runtime probing.
- ML-DSA-65 keygen on StrongBox crashes the app (probe did instance
  creation only — not proof of keygen capability).
- `f9407c6` retires 65, pins on ML-DSA-87 (TEE — works), daemon + app
  updated; `e59d554` fixes the ml-dsa crate version for real crates.io.
- Double-strip parse bug (daemon rejected the app's raw 2592-byte vk) +
  main-thread ANR found live; both fixed in `4efb06d`.
- `7138e0c` fixes the RSA spec (paddings must be declared at keygen) +
  full-SPKI export + drops StrongBox for ML-DSA.
- `3b47084` retires probes/ladder/auto-upgrade: single-touch RSA init.
- The throwaway one-shot build (uncommitted, reverted) moved the pin
  mldsa87 → rsa4096-pss: StrongBox RSA-4096/3072 rejected, TEE
  RSA-4096 worked.
- StrongBox P-384 probe: rejected ("Supported: 256").
- RSA-2048 era: `3ccff3c` adds `rsa2048-pss` (the spec-mandated
  StrongBox size); the throwaway one-shot (uncommitted, reverted)
  moved the pin rsa4096-pss → rsa2048-pss on StrongBox — run 1
  partial (auth-token expiry), run 2 with keygen-conditional retry
  completed all 6 servers (see finding 4 above).

## Commit references

`bb1809b` (algo ladder) · `e59d554` (ml-dsa/rsa deps) · `f9407c6`
(mldsa87-only daemon+app) · `7138e0c` (RSA keygen spec fix + full-SPKI
export + alias bump v2) · `4efb06d` (double-strip parse fix + ANR fix)
· `3b47084` (single-touch RSA init; probes/ladder/auto-upgrade deleted)
· `3ccff3c` (rsa2048-pss default, StrongBox)

## Appendix: how to re-test after OS updates

1. **Probe method** (off-main thread): throwaway
   `KeyPairGenerator.getInstance(<jca>, "AndroidKeyStore")` +
   `generateKeyPair()` per candidate (instance creation alone proves
   nothing); with `setIsStrongBoxBacked(true)` for the StrongBox leg,
   without for TEE. Purge via `deleteEntry(PROBE_ALIAS)`.
2. **Log greps**:
   - `logcat -d | grep keystore2 | grep -E "Error::Km|KeyParameter"` —
     the params in the error line reveal the algorithm/variant attempted
   - `logcat -d --pid=$(pidof dev.dnswhitelist.app) | grep SigningKey`
     — the app's own probe result lines
   - Use `logcat -d -b all` — the main buffer rotates fast during
     keystore churn.
3. **Instance routing check**: the failing service in the log
   (`keymint-service.citadel` vs the trusty service) identifies which
   instance was hit.
4. **Verification of a successful enroll**: 6 ×
   `servers/<id>/pubkey` header (`dnswhitelist pubkey v2 <tag>`) +
   daemon log `pinned pubkey loaded from state dir (<tag>)` + all four
   files verified (`config`/`whitelist`/both cidrs) at fresh versions.

# APK Scope v2 — dnswhitelist Android app

Supersedes the v1 scope (root: 2026-10-26 session, recorded below in the
appendix). Decisions from the 2026-10-27 revision sessions. This document
records choices and rationale; implementation lives in the phase plan
(§6) and user flows (docs/FLOWS.md).

---

## 1. Goal

Replace the run-Termux-forever model with a single installable APK:

- Rust DNS whitelist daemon runs persistently while the app is alive
  (boot-to-boot via app lifecycle), no Termux.
- Kotlin/Compose UI: whitelist domain CRUD, IP whitelisting flow, live
  log viewing — every config change gated by biometric/PIN.
- Least privilege where it counts: the daemon is root (Magisk su) but
  accepts only **signed config files**; the app itself is unprivileged
  and holds no root logic.

## 2. Architecture (decided, v2)

```
┌─ APK (one package, Kotlin/Compose) ──────────────────────────────┐
│  UI (3 pages)                 Supervisor (Foreground Service)    │
│  ├─ Domains (gated CRUD)      ├─ spawns root daemon via libsu    │
│  ├─ IPs (log→PTR→gated add)   ├─ stdout/stderr → daemon.log      │
│  └─ Logs (tail + chips)       └─ SIGTERM→verify teardown→SIGKILL │
│  SecureStore: signing key (Keystore/StrongBox) + JGit repo        │
│  handoff files (filesDir, 0600): whitelist.txt + .sig, ips_*.txt  │
│  + .sig, pubkey                                                   │
└──────────────┬───────────────────────────────────────────────────┘
               │ file IPC: mtime-poll (daemon) / atomic writes (app)
        Rust daemon (root via Magisk su; aarch64 musl static binary)
               │
        kernel: iptables / NFLOG netlink / SO_MARK / upstream DNS
```

### 2.1 What changed from v1 (and why)

- **Broker split (§2.1 v1) superseded**: no INTERNET-free restricted
  domain, no helper. The daemon runs as root directly — the exact
  run-as-root code path tested live for months. Rationale: the user
  wants the app network-free except PTR, which forces the daemon out of
  the app sandbox anyway; and root-daemon + signed files gives a
  hardware-enforced change gate without a helper process.
- **HELPER_MODE (v2 §2.1-2.2 of the python daemon) is Termux-only
  debug tooling**, not part of the APK. The fd-passing asymmetry
  measured on-device (root→app SCM_RIGHTS stripped cross-SELinux-domain;
  app→root works) remains valid knowledge if helper mode is ever needed.
- **Control socket (considered) dropped**: file IPC via mtime-poll is
  the daemon's existing, tested mechanism; signing made it trustworthy.
  One less moving part.

### 2.2 Trust model (the core decision)

- The daemon trusts only signed handoff files: ECDSA P-256 over
  (version, content). Private key in hardware Keystore (StrongBox when
  available), `setUserAuthenticationParameters(0, BIOMETRIC_STRONG |
  DEVICE_CREDENTIAL)` — every sign = one biometric/PIN auth (per-change
  gate enforced by hardware, not UI code).
- `setInvalidatedByBiometricEnrollment(true)`: enrolling a new
  fingerprint kills the key (anti-spoof enrollment defense).
- Daemon pins the pubkey TOFU (first use), logs + the UI displays the
  SHA-256 fingerprint; user screenshots it to a password manager /
  OpenKeychain as the offline record.
- Version counter persisted daemon-side: rollback to older whitelists
  rejected.
- Grammar checks (qname hygiene, CIDR validation) apply AFTER signature
  verification — a signature authenticates the source, not the sanity.
- Accepted tradeoff: the local JGit repo and the canonical export are
  unsigned plaintext (integrity comes from signatures + app sandbox;
  confidentiality of the domain list is not a design goal).
- Unpaired / invalid sig / rollback / key invalidation ⇒ fail closed:
  daemon serves an EMPTY whitelist (no tether connectivity) until
  validly signed content arrives.

### 2.3 Rust daemon (decided)

- Single Rust crate, `aarch64-unknown-linux-musl` static binary
  (~1–2 MB) shipped in `jniLibs`. No bundled Python runtime — Spike A's
  relocation work (§7.1 appendix) is superseded for the APK by this.
- Memory safety: safe Rust; the concurrency-critical parts (watchdog vs
  listener, rate limiter, swap-under-lock) are the reason Rust beat Go.
- Crypto: RustCrypto `p256`/`ecdsa` (pure Rust, musl-clean), verify-only.
  No custom primitives.
- The python daemon (`android/`) stays frozen on its branch as the
  business-logic reference and Termux debug tool; deprecated after Rust
  parity, not removed.

### 2.4 Lifecycle (decided, v2 — supersedes v1 §2.4)

- Daemon starts when the app starts (FGS), teardown when the app
  closes: fail-closed by design. NO Magisk service.d boot persistence
  (supersedes v1 §2.4).
- Supervisor: restart with backoff (3 attempts), stdout/stderr captured
  to `daemon.log`; belt-and-braces parent-death watchdog inside the
  daemon (ppid→1 ⇒ teardown + exit).

## 3. IPC contract (v2: signed files)

## 3a. The sync/encryption layer (added post-rc9)

The Settings → Encryption/Remote surface and the Push actions ride a
self-contained crypto + sync stack (`dev.dnswhitelist.app.crypto`,
`dev.dnswhitelist.app.sync`, `SyncStore`):

| component | owns |
|---|---|
| `SignedExport` | the `DNSWLEXPORT1` container (screenlock-signed, self-describing pubkey) + the OpenPGP encryption to N recipients |
| the off-tunnel DNS lockdown | `BLOCK_OFF_TUNNEL_DNS` (signed config, default ON): the DNSWL_OUTPUT `:53`/`:853` REJECTs for ANY uid (v4+v6) — the probe lockdown. OFF = the client-without-VPN role (shape diff → clean restart) |
| `OpenPgpCardCrypto` | the bcpg framing (SEIPD v1, MDC-fail-closed, the PKESK dispatch card-first) — the card seam is a plain lambda |
| `YubiKeyCard` | the USB-OTG OpenPGP session (YubiKit): DEC-slot enrollment (fingerprint self-check), PSO:DEC decrypt (extended PIN verify — the op order is load-bearing), AUTH-slot OpenSSH line export + INTERNAL AUTHENTICATE SSH userauth, USB permission |
| `SshKeyManager` + `SshSyncTransport` | the dual-source SSH identity (Android Keystore RSA-3072 screenlock-gated, or YubiKey AUTH slot over USB) + the JGit/JSch push transport (TOFU `known_hosts`, stderr-tail diagnostics) |
| `SshWire` + `SshRsaPkcs1` | RFC 4253/5656 OpenSSH line & ECDSA `mpint r \|\| mpint s` sig formatting + DigestInfo framing/stripping |
| `SyncClient` + `SyncStore` | the separate sync repo (filesDir/sync-repo — NOT the whitelist audit repo), the recipients index, the remote state |

Trust notes:
- The export container is SELF-DESCRIBING: the signer's pubkey rides
  the bundle, so any device verifies without a prior pin (the same
  semantics as the backup zip's per-server pubkeys).
- Encrypted exports are opened by ANY ONE enrolled card (one PKESK per
  recipient) — a lost card does not orphan the exports while another
  recipient survives.
- The card ops use the card's OWN PIN/touch as the gate (no app-level
  prompt for decryption); the screenlock signs the exports and gates
  the pushes.
- The sync repo carries only what the user explicitly pushed; the
  whitelist audit repo (JGit, local) is never pushed.

Handoff files in app `filesDir` (mode 0600, `app_data_file`):

| File | Content |
|---|---|
| `whitelist.txt` / `whitelist.sig` | canonical domain list / ECDSA sig over (version, content) |
| `ips_tcp.txt` / `ips_tcp.sig` | per-proto IP whitelist (linux organization) |
| `ips_udp.txt` / `ips_udp.sig` | 〃 |
| `pubkey` | app's Keystore public key (daemon pins TOFU) |
| `.version` files or in-sig version | monotonic counter, daemon persists last-seen |

- App writes atomically (temp + rename) after a gated change; daemon
  mtime-polls, verifies sig → version → grammar, swaps under its entry
  lock (the python daemon's tested reload pattern).
- `daemon.log` — single-line sanitized log contract (README "Logging
  contract" table) is the machine interface; UI tails and filters it.
  Log dir root-owned 0600 (contains client IPs + visited domains).
- Local JGit repo (`filesDir/whitelist-repo/`): unsigned audit history,
  one commit per change, auto-messages `v17: +example.com (ts)`. JGit
  (pure Java) — no git binary in the sandbox (exec restrictions).

## 4. UI pages (v1 §4 unchanged in shape)

1. **Domains** — list/add/remove whitelist entries. Add/remove = one
   biometric auth each; commit + sign + handoff; shows daemon's loaded
   version for cross-check.
2. **IPs** — parsed from `daemon.log`: `[.] Matched` pairs and
   `[-] Raw block` sources. Tap IP → PTR lookup by the app itself
   (INTERNET permission, explicit user action) → sanitized hostname →
   "add to whitelist (tcp/udp/both)" → gated.
3. **Logs** — live tail with prefix filter chips (`Matched` / `Blocked`
   / `Raw block` / `[!]` / `[*]`), scroll-lock, copy.

Permissions: `INTERNET` (PTR only), `ACCESS_NETWORK_STATE` (the PTR
path's usable-network check), `FOREGROUND_SERVICE` +
`FOREGROUND_SERVICE_SPECIAL_USE` (the supervisor),
`POST_NOTIFICATIONS` (the supervision/reopen notifications),
`USE_BIOMETRIC` (Gatekeeper), and `RECEIVE_BOOT_COMPLETED` (the
opt-in START_AT_BOOT toggle — the receiver starts the supervisor with
the last signed config; it honors the signed daemon flag). Single flavor.

## 5. Inbound firewall (unchanged from v1 §5)

Daemon owns tether-INPUT baseline (insert above `afwall-input`),
watchdog-reasserted, fail-closed gate (`_firewall_ready` equivalent).
AFWall owns internet-facing INPUT for the phone itself. See v1 §5 text —
it remains accurate; the Rust port reproduces it.

## 6. Work breakdown (phases)

| Phase | Task | Status |
|---|---|---|
| 0 | Branch `android/v2`, FLOWS.md, this revision | done 2026-10-27 |
| 1 | Rust daemon: pure-logic port + parity tests → I/O (listeners, upstream, NFLOG, file poll + p256 verify + version persistence) → supervision (watchdog, reassert, parent-death) → parity gate (`--check`: byte-identical 192/192 at the 2026-10-27
milestone; re-characterized 2026-12-19 as a structural gate — the
byte deltas are the documented v2 divergences, see TEST_PLAN_v2 Stage 2) | code complete (live harness staged for maintenance window) |
| 2 | Kotlin scaffold + FGS supervisor (libsu, log capture, lifecycle) | |
| 3 | Signing key + Gatekeeper (per-change CryptoObject) + canonical writer + pubkey export + JGit repo | |
| 4 | UI pages (§4) | |
| 5 | ~~python runtime packaging~~ eliminated (Rust is one binary) | n/a |
| 6 | Tests, docs, live checklist (FLOWS.md F0–F6) | |

Build host: on-device Termux (proven: JDK 17 + cmdline-tools + Gradle 8.7
+ aarch64 aapt2; see android/TOOLCHAIN_INSTALLED.md), plus rustup with
musl target. Commits on `android/v2`, incremental, pushed as we go.

## 7. Risks (updated)

| Risk | Status/Mitigation |
|---|---|
| CPython on bionic | Spike A PASSED (appendix §7.1) — now moot for the APK: Rust binary instead |
| W^X exec restrictions | Measured: filesDir exec/dlopen denied silently; nativeLibraryDir works. Rust binary in jniLibs ⇒ non-issue |
| SELinux denial of app-spawned su | libsu standard path (app keeps INTERNET ⇒ normal untrusted_app domain); Spike B live-check in Phase 2 |
| Helper FD-passing | Measured (appendix §7.2); moot in v2 (no helper) |
| AFWall drift | Watchdog reassert + fail-closed visibility (ported) |
| Key invalidation bricks whitelist | F5: explicit re-pair flow, loud frozen banner, daemon serves nothing until re-pair (user-accepted) |
| Unsigned git repo modified maliciously | Handoff files require valid signature; repo edits don't reach the daemon without a gated sign |

## Appendix

### 7.1 Spike A results (2026-10-27, Android 17, targetSdk 28)

Termux's relocatable aarch64 CPython 3.14.8 runs in an app sandbox
(`IMPORTS-OK`, full daemon import set) after relocation
(`PYTHONHOME=<filesDir>/python`, POSIX layout, 28 MB pruned stdlib).
Exec from filesDir denied silently (dontaudit, not targetSdk-scoped);
exec from nativeLibraryDir works (`apk_data_file`); dlopen from filesDir
equally denied ⇒ lib-dynload modules must ship in jniLibs (original
names) + `PYTHONPATH`/`LD_LIBRARY_PATH` to nativeLibraryDir. Spike app
egress EPERM = device VPN/firewall uid policy, not a python limitation.
Full writeup: `~/spike-cpython/FINDINGS.md` (host), TOOLCHAIN_INSTALLED.md.

### 7.2 HELPER_MODE fd-passing measurement (2026-10-27)

app→root SCM_RIGHTS works (markfd live-verified); root→app SCM_RIGHTS
silently stripped cross-SELinux-domain (Termux debug helper runs
`u:r:magisk:s0`). Daemon therefore binds listeners unprivileged and
borrows fds TO the helper for SO_MARK (bind-then-mark). Valid in the
APK's same-domain libsu helper too. Retained knowledge; v2 uses none of
it (no helper).

### 7.3 v1 decisions retained (unchanged)

- Inbound firewall ownership (§5)
- UI page shapes (§4)
- Out of scope v1 (§8): iptables binaries bundled, zero-root redesign,
  phone-wide INPUT, in-process python
- Explicit non-goals v2 add: boot persistence without app, PC↔device
  repo sync, FIDO2 hardware keys, profile UI

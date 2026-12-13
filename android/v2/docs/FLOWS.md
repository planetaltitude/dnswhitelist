# dnswhitelist v2 — user flows

Canonical flows for the v2 architecture: Rust root daemon + Kotlin app
with signed config files. Every flow is testable; the live checklist in
TEST_PLAN v2 references these by ID.

Trust model summary (details in APK_SCOPE v2 §2):

- The daemon is root and trusts ONLY signed handoff files: ECDSA P-256
  over (version, content), key in hardware Keystore (StrongBox if
  present), every signature operation requires a fresh biometric/PIN
  auth. A compromised app process cannot change the whitelist without
  the user's finger/face/PIN — the TEE refuses to sign.
- The local JGit repo is UNSIGNED plaintext history (audit/revert only).
  Git never influences daemon trust.
- Fail-closed everywhere: no valid signed content => no tether
  connectivity. The phone's own apps are never affected.

---

## F0 — Install & enrollment

1. Sideload APK. Magisk superuser prompt → grant to the app (once).
2. App first run → generates the RSA-2048-PSS signing key in hardware
   Keystore (StrongBox when available). Key creation needs no auth;
   every later USE does. When the key is missing on a later start
   (fresh install, or post-re-enrollment — F5), the pages'
   Enroll screen lock button runs the same ceremony behind the
   full-screen progress interstitial (live log: keygen → re-sign).
3. App start spawns the Rust daemon as root (libsu). Daemon starts
   UNPAIRED: empty whitelist, no tether connectivity (fail-closed).
   Logs `[*] unpaired — waiting for signed whitelist`.
4. Pubkey exchange (TOFU): app displays its public key + SHA-256
   fingerprint; user copies/screenshots the key to a password manager
   or OpenKeychain (offline record). Daemon pins the pubkey on first
   use into its root state dir and logs the same fingerprint. User
   eyeballs the match once.
5. Import: user picks `whitelist.txt` (+ optional `ips_tcp.txt`,
   `ips_udp.txt`) from the repo checkout (SAF picker). App canonicalizes
   (sorted case-insensitive, unique, LF, comments stripped), creates the
   local JGit repo, initial commit `v1: import (N domains, M ip entries)`.
6. First change → biometric prompt → sign (v1, content) → handoff files
   written to app filesDir (`whitelist.txt` + `whitelist.sig`, …).
   Daemon polls, verifies (pubkey + version + grammar), loads, logs
   `[+] whitelist v1 loaded (N domains)`.
7. Enrollment complete: "X domains, Y ip entries active. Client
   connectivity now follows the whitelist."

## F1 — Daily use / daemon start

1. Open app → supervisor spawns daemon (or reuses a running one). App
   re-writes handoff files: current content + the LAST VALID SIGNATURE
   (stored alongside content, app-side). Daemon verifies against the
   pinned pubkey — zero biometric prompts (re-presenting an existing
   valid signature, not creating a change).
2. Tether clients resolve; pair learning inserts ACCEPT rules
   automatically. Never gated, never prompted.
3. Normally the user never opens the app.

## F2 — Edit whitelist (per-change gate)

1. Domains page → add/remove domain → BiometricPrompt (fingerprint or
   PIN, per change — no session windows) → app modifies canonical
   content → JGit commit (`v17: +example.com (2026-10-27T14:02)`) →
   sign (version+1) → write handoff files → daemon polls/verifies/
   swaps atomically.
2. UI confirms via daemon log line / status; version mismatch = banner
   (app and daemon out of sync).
3. IP entries: same flow + tcp/udp/both choice.

## F3 — IPs page (investigate & grant)

1. Page lists client↔IP pairs parsed from daemon.log
   (`[.] Matched`, `[-] Raw block`), newest first.
2. Tap IP → app performs PTR lookup itself (INTERNET permission,
   explicit user action only) → shows sanitized hostname or "no PTR".
3. "Add to IP whitelist" → tcp/udp/both → biometric → F2 flow.

## F4 — App close (fail-closed)

1. App close (swipe away) → supervisor SIGTERMs daemon → waits →
   confirms `[+] teardown complete` in log → SIGKILL if wedged.
2. Daemon parent-death watchdog (belt-and-braces): ppid→1 without
   teardown ⇒ teardown + exit.
3. No whitelist rules ⇒ tether clients have NO connectivity (by
   design). Reopening the app restores everything via F1.

## F5 — Biometric re-enrollment (key invalidation)

1. User enrolls a new fingerprint in Android settings → Keystore
   invalidates the signing key (setInvalidatedByBiometricEnrollment).
2. Next app start: signing fails → banner "Security key invalidated —
   whitelist frozen". Daemon keeps serving the last valid signed
   content (still verified-valid) but REJECTS new pushes (bad sig).
3. Re-pair: user-initiated "re-enroll" action + documented root step
   clearing the daemon's pinned pubkey → daemon logs
   `[*] unpaired (re-enroll)` and DROPS TO EMPTY (fail closed — no
   connectivity) until the new key signs fresh content (F0 step 5+).
   The enroll itself runs behind the full-screen progress interstitial
   (live log tail: keygen → re-signed N servers → daemon restart) —
   the ~4-10 s StrongBox keygen window is never a frozen button.

## F6 — Failure paths (each gets a test)

| Failure | Behavior |
|---|---|
| No root granted | App shows explicit error + Magisk hint; daemon not started; nothing half-configured |
| Daemon crash | Supervisor restart with backoff (3 attempts), then error banner; firewall state re-asserted on restart (idempotent -C gating) |
| Firewall drift (AFWall reload) | Watchdog reassert (ported behavior) |
| Bad signature / version rollback | Daemon rejects + logs `[-] rejected ...`; UI banner; last valid state keeps serving |
| Device locked at daemon start | Daemon starts (root spawn needs no auth) with empty state; app writes handoff at first unlock; clients wait |
| Grammar-invalid signed content | Rejected (signature authenticates source, not sanity) + logged |
| Config file hand-edited | Version/sig mismatch → rejected (git repo is the intended edit path; handoff dir is not) |

---

## Canonicalization contract (shared app↔daemon, tested both sides)

- Sorted case-insensitive, unique, LF line endings, no trailing blank
  lines, `#` comments and whitespace stripped on import.
- The signature covers EXACTLY the handoff bytes; canonicalization
  happens before signing. Any byte difference = different signature.

## Explicitly out of scope (v1)

- PC↔device repo sync (network/USB plumbing)
- Boot persistence without the app (daemon requires the app per F1/F4)
- FIDO2 hardware keys (device credential covers the "security key" as PIN)
- Profile switching / multi-profile UI

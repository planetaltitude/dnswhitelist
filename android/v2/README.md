# DNS Whitelist App (v2)

Whitelist-only firewall for Android tethering: a root Rust daemon watches
DNS queries on the tether network, allows connections only to IPs that a
signed domain whitelist resolved to (plus signed IP entries), and blocks
everything else — fail-closed. Configuration is done through a Kotlin/
Compose app; every whitelist change requires biometric/PIN confirmation.

## How it works

- The app (unprivileged) signs the whitelist AND the runtime config with
  an ECDSA P-256 key in hardware Keystore. The daemon (root via Magisk
  su) accepts ONLY signed files — a compromised app process cannot
  silently change the firewall or retarget the upstream resolver.
- Every CONFIG change is screenlock-gated: a config write happens only
  inside a fresh BiometricPrompt session (the same Gatekeeper as
  whitelist changes). When the config is missing/rejected/unpaired, the
  daemon falls back to its embedded defaults (fail-closed, identical
  values baked into the binary).
- Clients' DNS queries are redirected to the daemon (:5353). Whitelisted
  domains resolve through your upstream DNS; their IPs are learned and
  ACCEPT rules inserted per client (pair learning). Everything else is
  REJECTed and logged.
- App closed ⇒ daemon stopped ⇒ tether clients have NO connectivity
  (fail-closed by design). Reopen the app to restore.
- Tether subnets are auto-detected from the live interfaces — vpnhotspot
  may renumber the network between runs; stale firewall shapes are swept
  at startup.

## Requirements

- Rooted device (Magisk). Grant the root prompt on first run.
- FLOSS [vpnhotspot](https://github.com/Mygod/VPNHotspot) for tethering
  (USB `eth0` / Wi-Fi `wlan1`). Interfaces are fixed by the app's config
  (`TETHER_INTERFACES`, extensible in one place); subnets are always
  AUTO-DETECTED from the live interface addresses at daemon start and
  re-detected by the watchdog when vpnhotspot renumbers — never configured
  statically (a drifted static subnet blackholes that interface's DNS).
- Android 10+ with biometric hardware or a screen-lock PIN (the signing
  key lives in hardware Keystore / StrongBox when available).
- An upstream DNS resolver on the LAN the daemon forwards whitelisted
  queries to (`UPSTREAM_DNS`, default `10.64.0.1` — a SIGNED config
  change, i.e. one screenlock confirmation, if your network differs).

## Install

1. Sideload `dnswhitelist-app-v1.0.0-debug.apk` (Settings → allow unknown
   apps → install). This is a DEBUG build signed with the debug keystore.
2. Open the app → grant the Magisk superuser prompt when asked.
3. First run: the app creates the signing key automatically, then starts
   the daemon unpaired — the tether is intentionally DARK until a
   whitelist is imported (fail-closed: no whitelist, no connectivity).
   The unsigned config is never consulted: until the first signed config
   exists, the daemon runs on its embedded defaults (same values).

## First-run setup

1. **Import the whitelist** (Domains page → "import canonical list"):
   paste the contents of your `whitelist.txt` (one domain per line, `#`
   comments allowed; sorting, dedup and lowercasing happen automatically).
   Confirm with your fingerprint/PIN. The daemon picks it up within ~1s
   and logs `[+] whitelist vN loaded (N domains)`.
2. The daemon's pubkey is pinned on first contact (TOFU). The app's
   pubkey fingerprint is visible via the daemon log — record it once.
3. Clients get DHCP/DNS from the tether as usual. Whitelisted domains
   work immediately; everything else is blocked and logged.

## Daily use

- **Open the app** → the daemon spawns (stale daemons are killed first),
  the last whitelist is re-published with zero prompts. Clients connected.
- **Close/swipe the app away** → the daemon tears down and clients lose
  connectivity. This is intended.
- Normally you never need the app open; it only manages changes.

## Editing the whitelist (all biometric-gated)

- **Domains page:** add/remove domains one at a time, or bulk-import a
  new canonical list. Each change: fingerprint → sign → handoff →
  daemon hot-reloads (~1s) → **the daemon restarts to reset learned-IP
  rules** (removing a domain must not leave stale allows).
- **IPs page:** shows blocked client→destination pairs from the live
  log. Tap an IP for a reverse-DNS lookup; "whitelist" grants it for
  tcp/udp/both. Same gate.
- **Logs page:** live tail with filter chips. Blocked-domain lines carry
  an inline "whitelist" button (same biometric gate). Scrolling: follows
  the tail, a "↓ latest" button appears when you scroll up, and your
  position is restored when you return to the page.

## Security model

- The signing key is invalidated by enrolling a NEW fingerprint
  (deliberate): the app freezes (banner) and the daemon keeps serving the
  last valid whitelist while rejecting new pushes until you re-pair.
- Version counters are monotonic; a rollback push (older version, even
  correctly signed by the right key) is rejected and logged. Versions
  derive from the shared JGit commit count (one history for whitelist
  AND config). REINSTALLS ARE SAFE: an update-in-place keeps filesDir
  (count and floors survive together); a true uninstall wipes filesDir
  entirely — the repo, the daemon's `*.version` floors and the pinned
  pubkey die together, so the daemon simply comes up unpaired (embedded
  defaults, dark tether until re-import) with no version trap. The
  rollback-rejection trap requires losing the `.git` history while
  `servers/<id>/*.version` survives (manual repo wipe only): pushes are
  then rejected as "rollback" (fail-closed, logged `[-] ... rollback`)
  until the count passes the floor again. Recovery: keep making gated
  changes past the floor, or delete the stale `servers/<id>/*.version`
  floors from a root shell.
- A signature alone is not enough: content must also pass the daemon's
  strict grammar gate.
- The runtime config is signed like the whitelist: no verified config
  (fresh install / rejected / rollback) → the daemon runs its embedded
  defaults (fail-closed, same values); every config change needs one
  screenlock confirmation.
- Audit history: every change is committed to a local JGit repo
  (unsigned, local-only; the daemon never trusts git).

## Troubleshooting

| Symptom | Check |
|---|---|
| Clients have no connectivity | Is the app running (foreground-service notification)? Whitelist imported? `whitelist not loaded` in the log = unpaired/rejected. |
| Domain doesn't resolve | Is it in the whitelist (Domains page)? Check the Logs page for `[-] Blocked:` — use the inline whitelist button. |
| "Daemon keeps exiting" notification | Open the app to retry; check Logs for the failure. |
| VPN on a client | Unsupported — clients must use plain DNS + HTTP(S). |
| New fingerprint enrolled | Expected freeze (see Security model); re-pair to recover. |
| Tether subnet changed (vpnhotspot) | Automatic — detected at daemon start. |

## Building from source

```sh
# daemon (Rust, cross-compile to aarch64-linux-android)
cd android/v2/daemon && cargo build --release --target aarch64-linux-android
# the app build copies the binary into jniLibs
cd ../app && gradle :app:assembleDebug
# → app/build/outputs/apk/debug/app-debug.apk
```

Tests: `cargo test` (daemon, 149) · `gradle :app:testDebugUnitTest` (app, 28).

## Docs

- `docs/APK_SCOPE_v2.md` — architecture decisions and rationale
- `docs/FLOWS.md` — user flows F0–F6 (install, daily use, failure paths)
- `docs/TEST_PLAN_v2.md` — test plan and live-verification stages

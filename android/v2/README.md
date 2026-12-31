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
- The daemon survives app closes: `keep_alive` is the only close policy
  (the supervisor respawns it; no UI toggles this anymore). Disabling is
  an explicit, screenlock-gated SIGNED `daemon_enabled` flag (Settings →
  the daemon toggle) — off, the daemon self-tears-down and the tether
  goes dark (fail-closed); on, it comes back.
- Tether subnets are auto-detected from the live interfaces — vpnhotspot
  may renumber the network between runs; stale firewall shapes are swept
  at startup.

## Requirements

- Rooted device (Magisk). Grant the root prompt on first run.
- **Sync/encryption (optional)**: the export encryption + Push
  actions take a USB YubiKey (the OpenPGP DEC slot — the recipient
  the exports encrypt to; any one enrolled card opens an encrypted
  export) and a GitHub repo + deploy key (the Settings → Remote page
  shows the SSH public key to enroll). Exports are screenlock-signed
  regardless; the "Encrypt log file" checkbox turns the encryption on
  (Gatekeeper-gated).
- IPv6 is **partially** supported: the tether's whitelist-OFF forwarding
  and the daemon are IPv4 paths. One edge case to know: **a client
  phone running its own VPN while the daemon is OFF must use an IPv4
  VPN** — an endpoint that resolves an AAAA (Mullvad's auto-v6) dies at
  the tether confinement's v6 direct-egress drop, because the tunnel
  carries no v6 route for it (set that client VPN's Mullvad to IPv4
  only instead of auto). The VPN on the SAME phone as the app has no
  such restriction.
- FLOSS [vpnhotspot](https://github.com/Mygod/VPNHotspot) for tethering
  (USB `eth0` / Wi-Fi `wlan1`). Interfaces are fixed by the app's config
  (`TETHER_INTERFACES`); subnets are always
  AUTO-DETECTED from the live interface addresses at daemon start and
  re-detected by the watchdog when vpnhotspot renumbers — never configured
  statically (a drifted static subnet blackholes that interface's DNS).
  USB tethering (`usb0`/`rndis0`) is OFF by default — a Settings toggle
  (signed config change, daemon restarts). Prefer ethernet tethering when you have
  the choice: USB network drivers have a weaker security record, and a
  malicious cable/accessory can present itself as a tether client.
- Android 10+ with biometric hardware or a screen-lock PIN (the signing
  key lives in hardware Keystore / StrongBox when available).
- An upstream DNS resolver on the LAN the daemon forwards whitelisted
  queries to (`UPSTREAM_DNS`, default `10.64.0.1` — a SIGNED config
  change, i.e. one screenlock confirmation, if your network differs).
- AFWall+ is OPTIONAL: per-app OUTPUT policy for the phone's own
  traffic, configured entirely in its UI — no custom script. The app
  manages its own firewall surface directly (the `DNSWL_INPUT` INPUT
  default-deny + the `DNSWL_OUTPUT` uid-0 tunnel exemptions and the
  off-tunnel `:53`/`:853` REJECT lockdown, applied and
  re-asserted by the supervisor above AFWall's chains), with or
  without AFWall+ present. [`afwall_custom.sh`](afwall_custom.sh) is
  optional-legacy: extra daemon-down hardening for installs that want
  it (its per-iface FORWARD drops sit below VPN Hotspot's accept-all
  and only matter while the daemon is off). AFWall+'s own **startup
  script** option is a separate hazard: ticking it may soft-brick a
  GrapheneOS phone at boot (cause unclear, possibly unrelated to
  dnswhitelist — treat it as unticked on GrapheneOS). **Recovery if
  bricked**: boot into safe mode → uninstall AFWall+ → boot back to
  normal mode (root intact) → reinstall → tick/untick the
  startup-script option once, which triggers AFWall+'s own
  startup-script cleanup path.
- **Running this app on the tether CLIENT phone: fixed in 1.2.9-rc8.**
  The 1.2.8-era failure — the client phone's own firewall aimed its
  tether-plane rules at its UPSTREAM iface, whose inline INPUT
  block-drop sits directly below the static chain's
  ESTABLISHED,RELATED RETURN and ate the phone's own inbound DNS
  replies (queries transmit fine, answers are silently dropped — "DNS
  answered, page dead" — and the symptom reads exactly like a
  server-side fault; diagnosed the long way on 2026-12-16: the
  server's walk-instrument showed perfectly-formed replies, raw
  socket `src=<iface>:53`, leaving the phone while the client's
  firewall ate every one of them) — is closed: the role exclusion
  (the default-route iface never enters the tether set) now runs in
  BOTH config modes, explicit subnets included, so the client's
  upstream gets zero tether-plane rules. **On 1.2.8-era builds**:
  restart the phone and leave DNS Whitelist closed on the client side.

## Install

### 1. F-Droid client (auto-updates) — recommended

The app ships through our own F-Droid repo, built from the **same
YubiKey-signed APKs as the GitHub releases** — one signature, so
installs from either channel upgrade seamlessly (no reinstalls):

- Repo URL: `https://planetaltitude.github.io/releases/fdroid/repo`
  (the shared planetaltitude repo; the client pins the fingerprint on first add)
- Fingerprint (rotated at v1.2.9 from `d3d5 7795 … 637f b2a3` via the
  APK v3 lineage): `d273 3ce2 223b d171 79b6 e4c5 e64a 4f89 7489 b30d
  a781 cc9e 9ad6 c97c 5984 0be0`

In the F-Droid app: **Repositories** (top tab, the package icon) →
**+** → scan [fdroid/repo-qr.png](fdroid/repo-qr.png) or paste the URL →
the client shows the repo fingerprint on first add — verify it matches
the one above → pull to refresh on Apps → install **DNS Whitelist**.
(Older clients: Settings → Repositories → +; or open on the phone:
`fdroidrepo://planetaltitude.github.io/dnswhitelist/fdroid/repo`.)
Not in the stock search — the repo must be added once.

### 2. Direct download (manual updates)

1. Grab `dnswhitelist-v<version>-release.apk` from
   [releases/latest](https://github.com/planetaltitude/dnswhitelist/releases/latest)
   — the hardware-key-signed release build. Detached GPG signatures and
   `SHA256SUMS.txt` ship with each release:

   ```sh
   gpg --verify dnswhitelist-v<version>-release.apk.asc
   sha256sum --check SHA256SUMS.txt
   ```

2. Sideload (Settings → allow unknown apps → install, or
   `pm install -r dnswhitelist-v<version>-release.apk` / adb).
3. Updates are manual — check the releases page (or add the F-Droid
   repo above and stop thinking about it).
4. **After an update, the running daemon is still the old binary** — the
   update swaps the APK (and the packed daemon `.so`), but the daemon
   process picks up the new build only when it restarts. Toggling the
   daemon off/on in Settings (or restarting the phone) does it; the app
   also detects the mismatch itself — a running daemon built by a
   different app version is logged and automatically respawned at the
   next enable. Every bring-up line in `daemon.log` names the app
   version and the system uptime, so a stale daemon is visible in the
   log rather than silently testing the wrong build.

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
- **Close/swipe the app away** → nothing changes: the daemon keeps
  serving (`keep_alive` is the only close policy — the app no longer
  gates the daemon's life). To stop enforcement, use the Settings
  daemon toggle (signed flag, biometric-gated).
- **Start at boot** (Settings toggle, ON by default, biometric-gated
  signed `START_AT_BOOT` config key): the daemon spawns at device
  startup with the last signed whitelist/config — enforcement resumes
  after a reboot. Turn it off to leave the tether dark until you open
  the app. The daemon starts after the phone's first unlock (the signed
  files live in credential-encrypted storage), only while the daemon
  toggle is ON (a deliberate disable is never bypassed by a reboot),
  and every boot decision is logged to daemon.log. A pending Magisk su
  prompt at boot delays the spawn — the give-up ladder retries; the
  supervision notification shows the resulting state (running · which
  server, respawning, stopped).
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
| Client shows "!" ("no internet") | Expected while the whitelist is ON — the OS's connectivity-check probe isn't whitelisted, so the firewall blocks it (often a feature, not a fault). Silence: whitelist the client OS's check domain (Android: `connectivitycheck.gstatic.com`); on a dual-network client that also prevents silent route-around. Verify what the tether passes with the DNS redteam app (`android/redteam`). |
| Clients have no connectivity | Is the app running (foreground-service notification)? Whitelist imported? `whitelist not loaded` in the log = unpaired/rejected. |
| Domain doesn't resolve | Is it in the whitelist (Domains page)? Check the Logs page for `[-] Blocked:` — use the inline whitelist button. |
| "Daemon keeps exiting" notification | Open the app to retry; check Logs for the failure. |
| VPN on a client | Whitelist ON: blocked — a client-side VPN's endpoint is not whitelisted, so the fail-closed tail rejects it (expected). Whitelist OFF: forwards unfiltered through the tunnel (the toggle's promise) — but the client's VPN must be an **IPv4** VPN: an endpoint that resolves an AAAA (Mullvad's auto-v6) dies at the confinement's v6 direct-egress drop, since the tunnel carries no v6 route for it — set that client's Mullvad to IPv4 only instead of auto (edge case; the VPN on the same phone as the app has no such restriction). Keep the client VPN off for whitelist-ON use. |
| New fingerprint enrolled | Expected freeze (see Security model); re-pair to recover. |
| Tether subnet changed (vpnhotspot) | Automatic — detected at daemon start. |

## Building from source

### Desktop (build machine — the release pipeline)

```sh
# one-time: point sdk.dir at the Android SDK (android/v2/app/local.properties)
# releases: build → sign (YubiKey) → RESTAGE → gpg → verify → publish
scripts/release.sh build 1.2.6        # FIRST run: bump + tag v1.2.6 + build
cd android/v2 && ./sign.sh && cd -    # YubiKey PKCS11 — expect the touch
scripts/release.sh build 1.2.6        # RESTAGE — now stages the signed APK
scripts/release.sh sign 1.2.6         # gpg --detach-sign every staged APK
scripts/release.sh verify 1.2.6
scripts/release.sh publish 1.2.6 0.1.3  # tag reused; push; GitHub release
```

`sign.sh` sits between the two `build` runs: gradle emits an UNSIGNED
release APK, the YubiKey signs it (`app-release-signed.apk`), and the
restaging `build` picks that up as the primary release artifact. The
versionCode/versionName are gradle-derived from git (rev-list count /
`git describe`); the first `build` of a version auto-bumps the gradle
fallback constants (the static values no-git builds and F-Droid's
index machinery read) and cuts the tag before compiling.

**Release candidates**: any hyphenated version (`1.2.9-rc1` — anything
after the first hyphen is a semver pre-release) ships as a FORMAL
GitHub pre-release (`--prerelease`: the badge, `releases/latest`
unaffected, the semver precedence below the final) and is NEVER pushed
to the F-Droid repo (the repo commands refuse pre-releases — stable
only). Same pipeline otherwise: `build 1.2.9-rc1` → sign → restage →
gpg → verify → `publish 1.2.9-rc1 0.1.3` → **skip the repo steps**.

The build now compiles the daemon from source automatically: `preBuild`
runs `daemon/build-daemon.sh`, which is platform-aware — on a desktop
with cargo + the Android NDK it cross-compiles (`rustup target add
aarch64-linux-android`; the NDK is found via `$NDK_DIR`,
`$ANDROID_NDK_HOME`, `$ANDROID_HOME/ndk/*`, or `~/android-sdk/ndk/*`),
and a fresh binary always wins. A toolchain-less desktop falls back to
the committed `jniLibs/arm64-v8a/libdnsdaemon.so` with a loud advisory —
that prebuilt is DEPRECATED (kept as a tracked fallback; the F-Droid
build recipe runs `build-daemon.sh` so its builds always compile from
source). `scripts/release.sh build` still verifies the packaged `.so`
against the committed binary — a stale build fails the release. Bump the
daemon on a machine that can build it (see below): rebuild, refresh
jniLibs, commit, then release.

Debug builds work the same way: `cd android/v2/app && ./gradlew
assembleDebug` (first run downloads Gradle 8.7 via the wrapper).

### On-device (Termux — can build the daemon)

```sh
cd android/v2/daemon && ./build-daemon.sh   # or: cargo build --release --target aarch64-linux-android
# the app build runs build-daemon.sh itself at preBuild and copies the
# fresh binary into jniLibs — a manual daemon build is only needed for
# iterating on the daemon alone
cd ../app && gradle :app:assembleDebug
# or, for the release: rebuild the daemon first, refresh jniLibs, commit
# (the app build auto-detects the Termux aapt2 — no override to maintain)
```

`build_apk.sh` (Termux) builds daemon + debug APK, verifies the
packaged `.so` is fresh, and can install as root: `bash
android/v2/build_apk.sh -i -r`.

### Full build (both variants, both platforms)

```sh
cd android/v2/app && ./gradlew assembleRelease assembleDebug
# outputs: app/build/outputs/apk/{debug,release}/
```

One-time setup: the Android SDK (`sdk.dir` in `app/local.properties`) +
JDK 17 (desktop) or the termux packages (`setup_toolchain.sh`). The
daemon step is automatic (`preBuild` → `daemon/build-daemon.sh`) — no
manual cargo invocation needed. Requirements per platform:

- **Termux/on-device**: termux `rust` pkg ships the `aarch64-linux-android`
  std and links bionic natively — no NDK. Verified on-device (the
  original build path).
- **Desktop**: cargo (rustup) with `rustup target add
  aarch64-linux-android` + the Android NDK (~2.5 GB unpacked; discovery
  order `$NDK_DIR` → `$ANDROID_NDK_HOME` → `$ANDROID_HOME/ndk/*` →
  `~/android-sdk/ndk/*`). The script also probes `~/.cargo/bin` when
  gradle/IDE-spawned environments lack it on PATH. The cross-compile is
  verified end-to-end (r27c, minSdk-24 clang wrapper → arm64 ELF, fresh
  binary packaged into the APK); a full desktop daemon build also
  needs crates.io access on first build (the registry is cached per
  machine — a machine whose cache predates `Cargo.lock` and blocks
  crates.io egress cannot resolve offline).
- **No toolchain at all**: the committed `jniLibs` binary ships with the
  loud DEPRECATED advisory (toolchain-verification-only builds on an
  offline desktop must not ship — see below).

Freshness: any release goes through `scripts/release.sh build`, which
fails if the packaged `.so` differs from the committed source-of-truth
binary — an advisory-path or feature-reduced build cannot ship silently.
Note the interplay: a desktop fresh build uses the desktop toolchain, so
its binary differs byte-wise from the committed one — do NOT refresh
jniLibs from it unless doing a deliberate daemon bump (rebuild + verify
on-device, commit, release).

Tests: `cargo test` (daemon, 289) · `gradle :app:testDebugUnitTest` (app, 86).

## Docs

- `docs/APK_SCOPE_v2.md` — architecture decisions and rationale
- `docs/FLOWS.md` — user flows F0–F6 (install, daily use, failure paths)
- `docs/TEST_PLAN_v2.md` — test plan and live-verification stages

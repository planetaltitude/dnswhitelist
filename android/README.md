# DNS Whitelist — Android

Whitelist-only tethering firewall for a rooted Android phone: a root Rust
daemon watches DNS queries on the tether network, allows connections only to
IPs that a signed domain whitelist resolved to (plus signed IP entries), and
blocks everything else — fail-closed. A Kotlin/Compose app manages
configuration; every whitelist change requires biometric/PIN confirmation.

Full app documentation (architecture, security model, troubleshooting,
test plan): [`v2/README.md`](v2/README.md) and
[`v2/docs/`](v2/docs/).

New here? The step-by-step daily-use walkthrough (Ethernet tether +
enrolling a security key for encrypted exports) lives in
[`v2/docs/GETTING_STARTED.md`](v2/docs/GETTING_STARTED.md).

This README is the end-to-end device guide: how to build the rooted phone,
what to install on it, and how the pieces are developed.

```
tethered client (wlan1 / eth0)
   │  plaintext :53  (all port-53 traffic is redirected to the daemon)
   ▼
Root Rust daemon :5353
   ├─ not whitelisted → REJECTed (fail-closed, logged)
   └─ whitelisted → resolved via upstream DNS (default 10.64.0.1)
        ├─ IPs learned → per-client ACCEPT rules inserted
        └─ everything else stays blocked at the firewall
```

## Building a rooted Pixel phone

The phone runs **GrapheneOS rooted via Magisk, with the bootloader locked and
AVB verified** — root is patched into official OTAs with
[avbroot](https://github.com/chenxiaolong/avbroot). The builds are produced by
[`planetaltitude/ota`](https://github.com/planetaltitude/ota), a fork of
[schnatterer/rooted-graphene](https://github.com/schnatterer/rooted-graphene)
(which carries the full, canonical guide - below is the short version). The fork
builds patched OTAs nightly via GitHub Actions and serves them from its own
GitHub Pages OTA server, signing with its own key. If you'd like to sign with
your own key, see instructions in [schnatterer/rooted-graphene](https://github.com/schnatterer/rooted-graphene).

> ⚠️ Flashing always carries risk of a soft/hard brick. Follow the steps
> exactly, keep version numbers matched, and don't skip the sideload step.

### 1. Install GrapheneOS

Use the [web installer](https://grapheneos.org/install/web) or the
[manual CLI install](https://grapheneos.org/install/cli) with the factory
image. **Stop before "Locking the bootloader"** — the bootloader gets locked
later, after the rooted OTA is on the device.

- Write down the installed version, e.g. `caiman-install-2025032500.zip`.
- **Boot the freshly installed GrapheneOS once** (to the home screen) before
  continuing to step 2 — this initializes `/metadata`, without which the
  step-2 sideload fails with `error 63` (see Gotchas below).
- Keep **OEM unlocking enabled**. Never disable it afterwards — that is a
  hard-brick risk.
- Version matching is mandatory: the rooted OTA applied in step 2 must be
  the same version as the base install.

### 2. Flash the rooted OTA from your fork

Download the matching rooted OTA from
[`planetaltitude/ota` releases](https://github.com/planetaltitude/ota/releases)
with the **same version** as the base install, and install
[avbroot](https://github.com/chenxiaolong/avbroot) on your PC. Then:

```sh
# Extract the patched partitions from the rooted OTA
avbroot ota extract --input ota.zip.patched --directory extracted --fastboot

export ANDROID_PRODUCT_OUT=extracted
fastboot flashall --skip-reboot

# Set YOUR fork's custom AVB public key (the OTA must be signed by it)
fastboot reboot-bootloader
fastboot erase avb_custom_key
# avb_pkmd.bin from https://github.com/planetaltitude/ota
fastboot flash avb_custom_key avb_pkmd.bin
```

Sideload the OTA itself (not necessary to boot, but ensures future OTA updates will likely work):

1. `fastboot reboot recovery`
2. Android icon with "No command" → hold **power**, press **volume up** once
   to reach the recovery GUI
3. Volume buttons → **Apply update from ADB** → confirm with power. If you see an error re: /metadata, see step 1 (Install Graphene OS).
4. `adb sideload <path to rooted ota.zip>`
5. Reboot once to the Graphene welcome screen. If you see `device is corrupt`, go back to step 1 (Install GrapheneOS) and re-run, do not lock.
6. Reboot to bootloader (`restart` from Graphene, holding down volume key as device boots).

Lock the bootloader (triggers a data wipe):

```sh
fastboot flashing lock
```

Confirm with volume down + power, then reboot.

> If a flash fails: **do not switch slots.** See the
> [upstream troubleshooting](https://github.com/schnatterer/rooted-graphene#initial-installation-of-os)
> before anything else.

### 3. Set up OTA updates

- Disable the **System Updater** app (Settings → Apps → See all apps →
  Show system → System Updater → Disable) or block its network access.
- Install [Custota](https://github.com/chenxiaolong/Custota) and set the OTA
  server URL to the `planetaltitude` server if you used this repo's key:
  `https://planetaltitude.github.io/ota/magisk/` (or **your fork's** server if
  you used your own key).
- The `rootless` flavor (no Magisk) is available as a fallback by pointing
  Custota at `https://planetaltitude.github.io/ota/rootless/` — see upstream
  "Switching between root and rootless".

### 4. Install the Magisk app

The rooted OTA already contains the Magisk **binary** (patched into the boot
image by avbroot) — what the phone is missing is the **manager app**:

1. Download `app-release.apk` from the
   [`topjohnwu/Magisk` releases](https://github.com/topjohnwu/Magisk/releases)
   — **matching the Magisk version the OTA fork builds with** (stated in the
   fork's release notes). A version-mismatched app shows "Additional setup
   required" — don't let it "fix" anything; install the matching version
   instead.
2. Install it: download the APK in the **phone's browser** and open the
   download (approve the unknown-sources prompt for that browser), or
   `adb install Magisk.apk` from the PC.
3. Open it → it should show **Installed: <version>** with no setup prompt —
   the root already lives in the boot image.
4. Verify root: `adb shell su -c id` → uid 0 (or check the app's status
   page). This `su` prompt is what the DNS Whitelist daemon and AFWall+
   will request later.

### Gotchas

- **Boot the freshly flashed base GrapheneOS once (to the home screen) before
  step 2.** The base-install flash wipes `userdata` and `metadata`; recovery
  cannot recreate a mountable `/metadata` (Pixel recovery ramdisks ship no
  `tune2fs`), so sideloading the rooted OTA from an un-booted base fails with
  `error 63 (ErrorCode::kPostInstallMountError)` —
  see `../notes/rooted-graphene-sideload-error-63.md`.
- **Magisk zygisk does not work** on GrapheneOS upstream (and likely never
  will), so Magisk is easily discovered — banking apps and other
  root-detection users may refuse to run. This is accepted for this device.
- Don't disable OEM unlocking (bricking risk). The OTA ships
  [OEMUnlockOnBoot](https://github.com/chenxiaolong/OEMUnlockOnBoot), but
  treat that as a backstop, not a license.
- Don't mix up **factory image** and **OTA** — step 1 flashes the factory
  image, step 2 the OTA.
- Re-rooting after a GrapheneOS update: just take the next OTA from Custota —
  the builds are produced nightly for the latest upstream release.

## Installing on the rooted phone

| Order | App | Role |
|---|---|---|
| 1 | AFWall+ | phone-wide default-deny firewall (the phone's own INPUT) |
| 2 | Mullvad | VPN tunnel; its in-tunnel DNS is the daemon's upstream |
| 3 | VPN Hotspot | tethering over the tunnel (Wi-Fi `wlan1` / USB `eth0`) |
| 4 | DNS Whitelist | the daemon + config app; owns the tether posture |

### AFWall+

1. Install from [F-Droid](https://f-droid.org/packages/dev.ukanth.ufirewall/).
2. Grant the `su` request (AFWall+ runs as root to manage iptables).
3. Configure your default-deny profile (which apps may talk, on which
   interfaces). AFWall owns the phone's own INPUT/FORWARD posture.
4. AFWall+ is OPTIONAL (per-app OUTPUT policy, configured in its UI —
   no custom script): the app applies and re-asserts its own firewall
   surface directly — the `DNSWL_INPUT` INPUT default-deny and the
   `DNSWL_OUTPUT` uid-0 tunnel exemptions + the off-tunnel
   `:53`/`:853` REJECT lockdown, layered above AFWall's chains.
   [`v2/afwall_custom.sh`](v2/afwall_custom.sh) is optional-legacy
   hardening (see its header). Ownership rationale:
   [`v2/docs/APK_SCOPE_v2.md`](v2/docs/APK_SCOPE_v2.md) §5.
5. Startup order is tolerant: the daemon can be started before AFWall+ —
   while the firewall is un-verified it holds "Waiting for firewall to be
   ready" fail-closed, and once AFWall+ has settled its startup flush the
   daemon re-asserts its own rules (within seconds) and picks up the
   firewall. Tether clients stay blocked (fail-closed) throughout; the
   phone's own control plane stays unfiltered only until AFWall+ starts.

### Mullvad

Install the Mullvad VPN app (Play Store or F-Droid) and keep the tunnel up.
Recommended settings: **Double VPN** and **DAITA on**. The daemon forwards
whitelisted DNS queries to the in-tunnel resolver — `10.64.0.1` — which is
the default `UPSTREAM_DNS`; edit the config file the app writes on first
daemon start if your network differs.

### VPN Hotspot

1. Install the FLOSS
   [VPN Hotspot](https://github.com/Mygod/VPNHotspot) app (F-Droid:
   `be.mygod.vpnhotspot`).
2. Grant the `su` request on first tether start via Magisk.
3. Enable tethering — Wi-Fi (`wlan1`) or USB (`eth0`) — while the Mullvad
   tunnel is up. Tethered clients ride the tunnel.
4. Uplink note: the uplink selection is per-session — after any VPN change
   (toggled off/on, reconnect, Double VPN switch) re-check/re-apply it in
   VPN Hotspot before clients can reach the tunnel again (Settings -> Upstream network interface -> tun0 or tun1).
   The uplink MUST be a tun entry (`tun0`/`tun1`) — never the physical
   uplink interface (a wrong selection shows as `∅`/dne — the empty-set
   symbol — in VPN Hotspot's uplink picker): tethering over the physical
   uplink bypasses the tunnel AND the whitelist entirely.
5. Tether subnets themselves are auto-detected from the live interfaces at
   daemon startup, including after vpnhotspot renumbers the network — the
   daemon needs no per-session configuration.

### Trust boundaries and phone-side hygiene

The whitelist is a TETHER-plane control — know what it does NOT cover:

- **Phone-local apps are outside the whitelist plane.** Pair rules are
  FORWARD-only (tether clients); the phone's own apps resolve via the
  in-tunnel resolver and are governed by AFWall+ and GrapheneOS
  permissions, not the whitelist. Deny unvetted apps in AFWall+, and
  run untrusted apps in a secondary GrapheneOS user profile.
- **A malicious app can capture the VPN slot.** Android has one VPN
  slot: a shady "free VPN" install becomes the upstream for the phone
  AND the tether — and the daemon's trusted DNS upstream moves with
  it. This is why app-install hygiene is part of the security model.
  DNSSEC validation (default ON; `DNSSEC_VALIDATION` config knob)
  closes the poisoning chain for signed zones — see
  `v2/docs/TEST_PLAN_v2.md`.
- **Root-plane hygiene is procedural.** Any su grant or Magisk module
  is arbitrary root code: it can flush the `DNSWL_*`/`WHITELIST*`
  chains or kill the daemon. The watchdog re-asserts rules and the
  `firewall_ready` gate keeps queries dark mid-flush
  (`android/redteam/phone-side.sh` t2 measures the window) — but the
  hygiene rule stands: audit `su` grants, install no unvetted modules.

### DNS Whitelist

1. Install the app — either channel carries the SAME YubiKey-signed APK:
   - **F-Droid client (auto-updates)**: **Repositories** tab (the
     package icon) → **+** → scan the QR (`fdroid/repo-qr.png` in the
     repo) or paste
     `https://planetaltitude.github.io/dnswhitelist/fdroid/repo` —
     verify the fingerprint on first add (details in
     [`v2/README.md`](v2/README.md) § Install).
   - **Direct download**: grab
     `dnswhitelist-v<version>-release.apk` from
     [releases/latest](https://github.com/planetaltitude/dnswhitelist/releases/latest)
     and sideload (Settings → allow unknown apps → install) — releases
     also carry detached GPG signatures
     ([`v2/releases/README.md`](v2/releases/README.md)).
2. Open the app → grant the Magisk superuser prompt when asked. AFWall+
   does not need to be running yet: while the firewall is un-verified the
   daemon fails closed and picks up the firewall once AFWall+ starts (see
   the AFWall+ section above).
3. First run: the app creates the signing key automatically, then starts the
   daemon unpaired — **the tether is intentionally DARK until a whitelist is
   imported** (fail-closed: no whitelist, no connectivity).
4. Import the whitelist: Domains page → "import canonical list" → paste the
   contents of your `whitelist.txt` (one domain per line, `#` comments
   allowed; sorting, dedup and lowercasing happen automatically) → confirm
   with fingerprint/PIN. The daemon picks it up within ~1s.
5. Clients get DHCP/DNS from the tether as usual; whitelisted domains work
   immediately, everything else is blocked and logged.

Daily use: See [`v2/README.md`](v2/README.md) for the
editing flows (IP whitelisting, reverse-DNS lookup, log tailing) and the
troubleshooting table.

## Development

### Desktop (build machine — primary)

The release pipeline runs on the desktop; the daemon builds wherever the
APK builds — `daemon/build-daemon.sh` (invoked automatically at
`preBuild`) is platform-aware: native cargo on-device (termux, no NDK),
NDK cross-compile on the desktop (r27c verified; `~/.cargo/bin` probed
when gradle-spawned envs lack it on PATH). A fresh compile always wins;
the committed `jniLibs` binary is an advisory fallback for
toolchain-less machines only, and `scripts/release.sh build` verifies
the packaged `.so` against the committed one. See `android/v2/README.md`
("Building from source") for the full per-platform instructions.

```sh
# build + stage dist/v<version>/ (release + debug APKs, checksums, notes)
scripts/release.sh build 1.2.6        # first run: bump + tag + build

# hardware-sign the release APK (YubiKey PKCS11 — touch + card PIN),
# then RESTAGE so the signed APK becomes the staged release artifact
cd android/v2 && ./sign.sh && cd - && scripts/release.sh build 1.2.6

# GPG sidecars, verify, tag/push/GitHub release
scripts/release.sh sign 1.2.6 && scripts/release.sh verify 1.2.6
scripts/release.sh publish 1.2.6 0.1.3   # publish takes BOTH apps' versions
```

Debug builds work the same way on the desktop:
`cd android/v2/app && ./gradlew assembleDebug`
(see [`v2/README.md`](v2/README.md) § Building from source).

### On-device (Termux — can build the daemon)

Termux is used on-device for building the Rust daemon and for APK builds on
the go. Nothing on the production phone needs Termux.

```sh
# daemon (Rust, cross-compile to aarch64-linux-android)
cd android/v2/daemon && cargo build --release --target aarch64-linux-android
# the app build copies the binary into jniLibs
cd ../app && gradle :app:assembleDebug
# → app/build/outputs/apk/debug/app-debug.apk
```

Tests: `cargo test` (daemon, 289) · `gradle :app:testDebugUnitTest` (app, 86).

### On-device toolchain

Full installed-package list and uninstall order:
[`TOOLCHAIN_INSTALLED.md`](TOOLCHAIN_INSTALLED.md). Summary of what the
on-device build needs:

- **pkg (Termux):** `rust` + `binutils` (bionic `aarch64-linux-android`
  target), `openjdk-17`, `aapt2` (aarch64 — AGP's x86_64 one can't run here;
  wired automatically: `android/v2/env.sh` injects
  `android.aapt2FromMavenOverride` as a system property on every
  on-device build, plus a belt-and-braces copy in the machine-local
  `$HOME/.gradle/gradle.properties`), needs the libc++ 30 side-load
  from `~/tmp/libcxx30/`, `zip`.
- **$HOME dirs:** `~/android-sdk/` (cmdline-tools, platform-tools,
  android-34, build-tools 34.0.0), `~/gradle-tool/` (Gradle 8.7).
- **Env for builds:** source `android/v2/env.sh` (written by
  `setup_toolchain.sh`; sources are machine-scoped — it also injects the
  aapt2 override). Manual equivalent:
  ```sh
  export JAVA_HOME=/data/data/com.termux/files/usr/lib/jvm/java-17-openjdk
  export ANDROID_HOME=$HOME/android-sdk
  export PATH=$HOME/gradle-tool/bin:$PATH
  export GRADLE_OPTS=-Xmx1024m   # capped heap on-device
  ```


## Red-team client app

[`redteam/`](redteam/README.md) is a standalone app that runs
on a tethered CLIENT and actively verifies the firewall's posture — DNS
whitelist gate, hardcoded-resolver interception, FORWARD pair rules and
port policy, IPv6, INPUT/AP isolation, and a guided fail-closed sweep
(disable the daemon in the app — the signed toggle — everything must go
dark; `keep_alive` means closing the app no longer stops it). Each probe
reports PASS/FAIL with expected vs observed; **Copy report** produces the
log.

# DNS Whitelist — Android

Whitelist-only tethering firewall for a rooted Android phone: a root Rust
daemon watches DNS queries on the tether network, allows connections only to
IPs that a signed domain whitelist resolved to (plus signed IP entries), and
blocks everything else — fail-closed. A Kotlin/Compose app manages
configuration; every whitelist change requires biometric/PIN confirmation.

Full app documentation (architecture, security model, troubleshooting,
test plan): [`v2/README.md`](v2/README.md) and
[`v2/docs/`](v2/docs/).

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
[avbroot](https://github.com/chenxiaolong/avbroot) rather than obtained by
unlocking away verification. The builds are produced by
[`planetaltitude/ota`](https://github.com/planetaltitude/ota), a fork of
[schnatterer/rooted-graphene](https://github.com/schnatterer/rooted-graphene)
(which carries the full, canonical guide — read it before flashing). The fork
builds patched OTAs nightly via GitHub Actions and serves them from its own
GitHub Pages OTA server; because it's your own fork, **you own the signing
keys** (`avb_pkmd.bin` is yours, not upstream's).

> ⚠️ Flashing always carries risk of a soft/hard brick. Follow the steps
> exactly, keep version numbers matched, and don't skip the sideload step.

### 1. Install GrapheneOS

Use the [web installer](https://grapheneos.org/install/web) or the
[manual CLI install](https://grapheneos.org/install/cli) with the factory
image. **Stop before "Locking the bootloader"** — the bootloader gets locked
later, after the rooted OTA is on the device.

- Write down the installed version, e.g. `caiman-install-2025032500.zip`.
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

Sideload the OTA itself (avoids `Device is corrupt. It can't be trusted`):

1. `fastboot reboot recovery`
2. Android icon with "No command" → hold **power**, press **volume up** once
   to reach the recovery GUI
3. Volume buttons → **Apply update from ADB** → confirm with power
4. `adb sideload <path to rooted ota.zip>`
5. Reboot to bootloader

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
  server URL to **your fork's** server:
  `https://planetaltitude.github.io/ota/magisk/`
- The `rootless` flavor (no Magisk) is available as a fallback by pointing
  Custota at `https://planetaltitude.github.io/ota/rootless/` — see upstream
  "Switching between root and rootless".

Verify root: open the Magisk app and check it shows a working install; the
`su` prompt is what the daemon and AFWall+ will request later.

### Gotchas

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

Install in this order — it matches the runtime startup order, where each
layer inherits the posture of the previous one:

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
4. The daemon inserts its tether-INPUT baseline at `INPUT 1`, above AFWall's
   chains, so ordering is deterministic regardless of AFWall drift — no
   AFWall-side script edits are needed. See
   [`v2/docs/APK_SCOPE_v2.md`](v2/docs/APK_SCOPE_v2.md) §5 for ownership
   rationale.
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
2. Grant the `su` request on first tether start.
3. Enable tethering — Wi-Fi (`wlan1`) or USB (`eth0`) — while the Mullvad
   tunnel is up. Tethered clients ride the tunnel.
4. Uplink note: the uplink selection is per-session — after any VPN change
   (toggled off/on, reconnect, Double VPN switch) re-check/re-apply it in
   VPN Hotspot before clients can reach the tunnel again.
5. Tether subnets themselves are auto-detected from the live interfaces at
   daemon startup, including after vpnhotspot renumbers the network — the
   daemon needs no per-session configuration.

### DNS Whitelist

1. Sideload `dnswhitelist-app-v1.0.0-debug.apk` (Settings → allow unknown
   apps → install). This is a DEBUG build signed with the debug keystore.
2. Open the app → grant the Magisk superuser prompt when asked. AFWall+
   does not need to be running yet: while the firewall is un-verified the
   daemon fails closed and picks up the firewall once AFWall+ starts (see
   the AFWall+ section below).
3. First run: the app creates the signing key automatically, then starts the
   daemon unpaired — **the tether is intentionally DARK until a whitelist is
   imported** (fail-closed: no whitelist, no connectivity).
4. Import the whitelist: Domains page → "import canonical list" → paste the
   contents of your `whitelist.txt` (one domain per line, `#` comments
   allowed; sorting, dedup and lowercasing happen automatically) → confirm
   with fingerprint/PIN. The daemon picks it up within ~1s.
5. Clients get DHCP/DNS from the tether as usual; whitelisted domains work
   immediately, everything else is blocked and logged.

Daily use: opening the app spawns the daemon (stale instances killed first);
closing/swiping it away tears the daemon down and clients lose connectivity —
that is intended, not a bug. See [`v2/README.md`](v2/README.md) for the
editing flows (IP whitelisting, reverse-DNS lookup, log tailing) and the
troubleshooting table.

## Development

Termux is used **on-device for development only** — building the APK and
daemon on the phone itself. Nothing on the production phone needs Termux.

### Building from source (on-device, Termux)

```sh
# daemon (Rust, cross-compile to aarch64-linux-android)
cd android/v2/daemon && cargo build --release --target aarch64-linux-android
# the app build copies the binary into jniLibs
cd ../app && gradle :app:assembleDebug
# → app/build/outputs/apk/debug/app-debug.apk
```

Tests: `cargo test` (daemon, 149) · `gradle :app:testDebugUnitTest` (app, 28).

### On-device toolchain

Full installed-package list and uninstall order:
[`TOOLCHAIN_INSTALLED.md`](TOOLCHAIN_INSTALLED.md). Summary of what the
on-device build needs:

- **pkg (Termux):** `rust` + `binutils` (bionic `aarch64-linux-android`
  target), `openjdk-17`, `aapt2` (aarch64 — AGP's x86_64 one can't run here;
  wired via `android.aapt2FromMavenOverride`, needs the libc++ 30 side-load
  from `~/tmp/libcxx30/`), `zip`.
- **$HOME dirs:** `~/android-sdk/` (cmdline-tools, platform-tools,
  android-34, build-tools 34.0.0), `~/gradle-tool/` (Gradle 8.7).
- **Env for builds:**
  ```sh
  export JAVA_HOME=/data/data/com.termux/files/usr/lib/jvm/java-17-openjdk
  export ANDROID_HOME=$HOME/android-sdk
  export PATH=$HOME/gradle-tool/bin:$PATH
  export GRADLE_OPTS=-Xmx1024m   # capped heap on-device
  ```

## Red-team client app

[`redteam/`](redteam/README.md) is a standalone, debug-signed app that runs
on a tethered CLIENT and actively verifies the firewall's posture — DNS
whitelist gate, hardcoded-resolver interception, FORWARD pair rules and
port policy, IPv6, INPUT/AP isolation, and a guided fail-closed sweep
(close the phone app, everything must go dark). Each probe reports
PASS/FAIL with expected vs observed; **Copy report** produces the log.

### Legacy v1 (Termux daemon)

The original implementation ran the Python daemon
(`dns_whitelist_daemon_android.py`) directly in Termux with a root `su`
session — no APK, every install step manual. Kept below for reference; see
[`v2/README.md`](v2/README.md) for what replaced it.

---

Android port of `dns_whitelist_daemon_hardened`. Runs on-device alongside
AFWall and Mullvad (vpnhotspot tethering): tethered clients are filtered by a
local DNS resolver plus iptables whitelist rules; the phone's own traffic is
untouched (control plane).

```
tethered client (wlan1 / eth0)
   │  plaintext :53  (nat REDIRECT catches hardcoded-DNS clients too)
   │  ── queries NOT addressed to the tether gateway die here in the raw
   │     table (pre-conntrack, logged as [-] Raw block) ──
   ▼
Local resolver :5353 (stdlib only — no scapy, no tcpdump)
   ├─ not whitelisted → answered locally with A 0.0.0.0 (never enters tunnel)
   └─ whitelisted → forwarded to Mullvad in-tunnel DNS (10.64.0.1)
        ├─ AAAA answers stripped (IPv6 leak prevention)
        ├─ A records → iptables ACCEPT rules: client ↔ resolved IP
        └─ response relayed to client
```

Client setup: tether clients need no configuration — DHCP hands them the
tether gateway and all `:53` traffic is REDIRECTed. **`:5353` is not
directly reachable**: the delivery ACCEPT is scoped by conntrack state
(`--ctstate DNAT`, i.e. packets that went through our REDIRECT), so a
direct tether query to `:5353` matches nothing and is dropped + logged as
a raw block. This also makes the delivery path immune to vpnhotspot
re-subnetting (no subnet terms in the rule).

### How it differs from the Linux daemon

- **No scapy** — scapy packet capture doesn't work on Android. The daemon is
  instead a local DNS resolver: tethered port 53 is NAT-redirected to it, so
  it sees every query and the client's IP directly.
- **Local filtering** — only whitelisted domains are resolved. Everything
  else is answered `A 0.0.0.0` locally and never traverses the VPN tunnel.
  The upstream Adguard resolver is no longer required; queries that are
  forwarded go to Mullvad's in-tunnel resolver (`10.64.0.1`).
- **Encrypted-DNS bypass prevention** — DoT (`:853`) is rejected from
  tethered subnets. DoH is inherently blocked: non-whitelisted destinations
  are unreachable (blanket REJECT), and a DoH endpoint's IP can only be
  learned through a whitelisted DNS answer.
- **IPv6** — AAAA answers are stripped from forwarded responses so tethered
  clients can't leak past the IPv4-only firewall.
- **AFWall coexistence** — AFWall must start FIRST (it establishes the
  default-deny posture everything else inherits). With its script kept to
  DROPs-only in FORWARD, a re-insertion on restart cannot bypass filtering;
  our watchdog re-asserts the WHITELIST jump at FORWARD position 1 within
  10 s. Worst case after any restart is a brief *drop* (fail-closed), never
  a bypass.
- **vpnhotspot coexistence** — vpnhotspot inserts its own port-53 DNAT
  (→ its internal forwarder on `127.0.0.1:38220`) and re-inserts it when it
  (re)starts. The watchdog detects displacement via `iptables -t nat -S
  PREROUTING` and re-inserts our REDIRECT at position 1. During a race
  window (≤10 s) queries arrive via loopback: they are answered (filtering
  continues at the connection level) but logged `Matched <domain>: loopback
  (no pair)` and learn no pairs — fail-closed, self-healing. Per-client
  pair rules are preserved once our REDIRECT wins the race again.
- **Reply egress under root/VPN routing** — Android's `ip rule` uid-range
  rules send uid-0 OUTPUT into the VPN tunnel (`tun0`); tether-LAN
  destinations sent there fail with kernel EPERM (observed: `sendto` →
  "Operation not permitted", DNS answered but clients got nothing).
  Client-facing reply sockets therefore set `SO_MARK 0x20000`
  (`REPLY_FWMARK`, config-overridable) which bypasses the uid-range rules
  and routes via the tether interface. Upstream queries stay unmarked so
  they keep riding the tunnel to the in-tunnel resolver. Best-effort:
  without root the mark cannot be set (logged once) and replies fail
  closed at the NAT boundary anyway.
- **AFWall coexistence** — AFWall's per-uid OUTPUT chains
  (`afwall-wifi-lan`, `afwall-tether`) REJECT uid-0 LAN egress (no RETURN
  rule for root), which also EPERMs daemon replies. When
  `AFWALL_RETURN_CHAINS` lists them (enabled in `config.json`), the
  daemon inserts `-m owner --uid-owner 0 -j RETURN` at position 1 of each
  chain via the standard `-C`-gated add (idempotent) and the watchdog
  re-asserts them after every AFWall reload; teardown deletes them.
- **Fail-closed startup** — listeners refuse to serve until the FORWARD
  jump and REDIRECTs verify present (`-C` checks); the firewall is set up
  *before* any DNS is answered, and mid-run rule loss re-gates the
  listeners via the watchdog.
- **Pair rules** — per whitelisted pair, per-proto multiport port lists
  (linux organization: tcp and udp lists may diverge): tcp
  `22,80,123,443,1025:65535` (22/SSH included for tether-client SSH to
  whitelisted hosts), udp `123,443,1025:65535` (no SSH over udp; QUIC/HTTP3
  covered by 443); both directions plus ICMP; inserted into `WHITELIST`,
  deduplicated, capped at `MAX_ENTRIES`.
- **Per-proto IP whitelists** — independent `IP_WHITELIST_TCP_FILE` /
  `IP_WHITELIST_UDP_FILE` (optional; mirrors the linux daemon's
  `udp|tcp/whitelist_cidrs` organization: an entry in the tcp file never
  creates udp rules). One IP-or-CIDR per line, validated with
  `ipaddress.ip_network`, `MAX_ENTRIES`-counted; manage with
  `whitelist.py add-ip [-p udp|tcp] / remove-ip / list-ips / count-ips`.
  Entries become permanent pair-shaped rules (same per-proto port lists),
  hot-swapped on file change (−old/+new under the entry lock).

### Files

| File | Purpose |
|---|---|
| `dns_whitelist_daemon_android.py` | The daemon (resolver + firewall + watchdog) |
| `dns_parser_utils.py` | Stdlib DNS wire-format parser / response builders |
| `whitelist.py` | Whitelist management CLI (see below) |
| `config.json` | Daemon settings (`dns_whitelist_daemon_android` section) |
| `TEST_PLAN.md` | What is covered by tests and how to run them |

### Setup

1. Rooted device, Termux. vpnhotspot tethering on `wlan1`/`eth0`, Mullvad up.
2. Install the iptables binary. It lives in the `termux-root` repo (not
   main), so add that repo first if `pkg install iptables` can't find it:
   ```
   pkg install iptables || {
       echo "deb https://packages.termux.dev/apt/termux-root root stable" \
           > $PREFIX/etc/apt/sources.list.d/root.list
       apt update && pkg install iptables
   }
   ```
   Verify: `iptables --version`. Without root the binary prints
   `can't initialize iptables table 'filter': Permission denied` — that is
   the expected rootless failure mode; the daemon logs it and keeps running
   (DNS filtering still works, firewall enforcement does not).
3. AFWall: keep your custom script but **remove** the two
   `-I FORWARD 1 -i <iface> -o tun+ -j ACCEPT` lines (watchdog manages
   ordering; leaving them lets tethered traffic bypass the whitelist).
4. Edit `config.json`:
   - `TETHER_INTERFACES` / `TETHER_SUBNETS` — subnets **must be the tether
     interface ADDRESSES with prefix (`ip/24`), not the network address**
     (e.g. `10.231.221.198/24`): the raw-table gateway filter derives the
     gateway IP by stripping the prefix. vpnhotspot re-subnets every tether
     session — update after each re-tether, or resolution silently fails
     (the old subnet's ACCEPTs/DROPs stop matching).
   - `UPSTREAM_DNS` — Mullvad's in-tunnel resolver (`10.64.0.1`).
   - `IP_WHITELIST_TCP_FILE` / `IP_WHITELIST_UDP_FILE` — optional per-proto
     IP/CIDR whitelists (linux `whitelist_cidrs` organization). Absent keys
     = feature off. Files hot-reload like the domain whitelist.
   - `RATE_LIMIT_QPS` / `RATE_LIMIT_BURST` — per-client token bucket
     (50/s refill, burst 64). The burst exists for ChromeOS-style
     parallel-resolver bursts; burst-dropping them is the failure chain
     that broke Chromebook resolution (see threat-model row).
5. Dry run: `python dns_whitelist_daemon_android.py --check`
6. Run as root — **verify it actually holds root**:
   ```
   sudo sh reset_and_start_daemon.sh
   ```
   The script kills stale instances, purges duplicate rules, starts the
   daemon, then verifies the daemon's uid is 0 and that the watchdog does
   not grow rule counts. A daemon started without root logs a stream of
   `iptables failed: ... Permission denied` / `xtables lock` errors and its
   watchdog duplicates rules every cycle (each failed -C check reads as
   "rule missing"); the script's `[FAIL]` line makes this obvious.
   iptables falls back to `su -c` automatically when a direct call is
   denied. `RESOURCE_LIMITS: true` in config enables RLIMIT_NOFILE
   hardening; RLIMIT_AS is intentionally not set — it caused MemoryError on
   Android's Python during integration testing.

### Managing the whitelist

The whitelist file (`WHITELIST_FILE` in `config.json`, one domain per line,
`#` comments allowed) is the single source of truth. The daemon hot-reloads
it on mtime change — edits take effect on the next query, no restart.

```
python whitelist.py add example.com more.example.org
python whitelist.py remove example.com
python whitelist.py list
python whitelist.py count
```

Writes are atomic (temp file + `os.replace`), so an edit can never be
observed half-applied by the daemon's reload. **Input hardening**: the
whitelist is a trust boundary (it gates firewall rule insertion), so
entries are validated at both ends — `whitelist.py add` rejects
non-RFC-1123 hostnames at write time, and the daemon re-validates every
entry on load (malformed lines are skipped + logged, never trusted).
A future admin app only needs
write access to that one file (or to invoke `whitelist.py`) — e.g. via
Termux:Widget / `termux-job-scheduler` as an interim "button".

### Logging contract

All lines are single-line, sanitized, timestamped, written to `LOG_FILE` and
stdout. Machine-parseable prefixes (consumed by `extract_ip_whitelist.py` and
the Mongo ingest pipeline):

| Event | Format |
|---|---|
| Query allowed (per resolved IP) | `[.] Matched <domain>: <client_ip> ↔ <resolved_ip>` |
| Rule pair inserted | `[+] Rules inserted: <client_ip> ↔ <resolved_ip>` |
| Query blocked (policy) | `[-] Blocked: <domain> from <client_ip>` |
| Upstream failure (never a block) | `[!] Upstream DNS error: <domain> from <client_ip>` — client gets SERVFAIL, not 0.0.0.0 |
| iptables failure | `[!] iptables failed: <rc> <args>` |

Blocked queries are answered `A 0.0.0.0` (consistent with the parser's
sentinel convention) and logged only as `[-] Blocked:` — resolver failures
are logged `[!]` and answered SERVFAIL, so logs never conflate the two.

### Security model

The resolver is deliberately tiny (stdlib only, no cache, no recursion), but
it is network-facing from tethered clients, so it hardens the realistic
attacks:

| Threat | Mitigation |
|---|---|
| **Log poisoning → firewall bypass** — DNS labels may contain arbitrary bytes; a crafted qname could make a `Matched` log line embed attacker-chosen IPs, which `extract_ip_whitelist.py` would harvest into permanent firewall allows | `qname_is_safe()`: RFC-1123 hostname grammar only (letters/digits/`-_.`, label ≤63, name ≤253); malformed qnames are rejected and logged `[!] Rejected malformed qname`, never matched or blocked |
| **Upstream response spoofing** — unconnected UDP sockets accept forged replies from any source (e.g. on-phone malware spoofing `10.64.0.1`) | Upstream socket is `connect()`ed (kernel filters to the one peer) and every response must echo the query ID and question section verbatim (`response_matches_query`); mismatches are ignored |
| **Unauthorized resolver use / DNS reflection** — anything that can reach the resolver (other LAN hosts, phone's own apps) could use or reflect off it | Resolver is REDIRECT-only: tether `:53` traffic is rewritten to the listener in nat PREROUTING; the delivery ACCEPT is scoped by `--ctstate DNAT` (packets that went through our REDIRECT), so **direct `:5353` queries match nothing** — dropped and logged as raw blocks; the tether-INPUT baseline DROPs everything else on tether ifaces |
| **Open tether INPUT** — AFWall's `afwall-input` RETURNs tether interfaces unfiltered, so tether clients could reach any phone service | Tether-INPUT baseline owned by the daemon: protocol-agnostic `DROP` on each tether iface (v4 + v6), each DROP preceded by a rate-limited NFLOG — phone-directed traffic (pings, port scans, service probes) never reaches FORWARD and is logged as `[-] Raw block:`; DHCP hole stacked above; no conntrack (replies egress via OUTPUT); watchdog re-asserts after drift with `[!] Inbound baseline missing` / `[*] restored` logging; fail-closed — listeners serve nothing unless the baseline is confirmed present |
| **DoS: rule spam** — cycling subdomains of whitelisted CDNs inserts 6 iptables rules per pair (MAX_ENTRIES cap bounds it) | `MAX_ENTRIES` cap + `(client, ip)` dedup (inherited from hardened) |
| **DoS: query flood** — per-query upstream socket work | Per-client token bucket (`RATE_LIMIT_QPS` 50/s refill, `RATE_LIMIT_BURST` 64); excess dropped as `[-] Rate limited:`; stale buckets pruned by the watchdog. Burst must accommodate ChromeOS-style parallel-resolver bursts — burst-dropping them makes the client mark the resolver bad, fail over to its hardcoded resolvers, and hit the raw-table drop: total resolution failure (observed live: Chromebook timed out while an Android client on the same tether worked) |
| **DoS: TCP connection flood** — thread-per-connection | `MAX_TCP_CLIENTS` semaphore cap; excess connections closed immediately |
| **iptables argv injection** — resolved IPs flow into iptables commands | `valid_ipv4()` strict dotted-quad check on every IP entering `allow_pair` |
| **DoT bypass** — clients with hardcoded DoT resolvers | `:853` REJECTed from tether subnets, each REJECT preceded by a rate-limited NFLOG so the attempt is logged as `[-] Raw block:` (the chain tail's NFLOG is below the REJECT and would never see it); DoH unreachable by construction (no non-learned IPs pass FORWARD). `:853` is also **excluded from whitelisted-pair ports by construction** — `ALLOWED_PORTS` never includes it (regression-guarded by test) |
| **Hardcoded-DNS resolvers / parallel-resolver reply conflicts** — ChromeOS-style clients race several resolvers in parallel (gateway + 8.8.8.8/8.8.4.4, observed via conntrack); every leg was REDIRECT-transformed into conntrack, and the entries' reply tuples collided → consistent client timeouts | Non-gateway `:53` queries (udp+tcp) are dropped in the **raw table** — which precedes conntrack in the kernel pipeline — so the dropped packet never creates a conntrack entry; one conntrack namespace per query. Dropped queries logged as `[-] Raw block: <client> -> <resolver-ip>` (rate-limited). Non-gateway DNS is a subset of IP blocking |
| **IPv6 leak** | AAAA answers stripped from all relayed responses; **all** tether-originated IPv6 REJECTed via ip6tables (DNS/DoT egress on udp/tcp 53+853, forwarded udp/tcp/icmp/ipv6-icmp/sctp) |

Residual/inherited risks (accepted, same as hardened):
- Any tethered client may query any whitelisted domain and thereby unlock
  client↔IP pairs for itself; whitelist breadth = per-client reach.
- The upstream resolver is the root of trust; a compromised tunnel/upstream
  could steer clients to attacker IPs which we would then allow.
- No response cache: every whitelisted query hits the tunnel. Cache is a
  deferred feature (adds poisoning surface; only add if upstream load matters).

**Why not Pi-hole?** Pi-hole sinkholes adlists but has no client↔IP firewall
learning — you would still need this daemon for the iptables half, while
adding its FTL/web/PHP surface (not Termux-supported anyway). Its good ideas
(rate limiting, strict qname hygiene, response validation) are already
implemented here.

### Startup order (all fail-closed)

```
1. AFWall       — default-deny baseline (FORWARD DROPs, input NEW DROP)
2. Mullvad      — tunnel up (if down: whitelisted queries SERVFAIL, no leak)
3. vpnhotspot   — tethering + its DNAT (inherits AFWall posture)
4. Our daemon   — last: asserts rules, then gates listeners on firewall
                  readiness before answering any query
```

| Failure | Result |
|---|---|
| Daemon dead | AFWall FORWARD DROPs hold → tether traffic blocked (fail-closed) |
| Daemon running without root | startup script prints `[FAIL]`; `-C` checks fail → listeners stay gated, watchdog retries |
| Mullvad down | whitelisted queries → SERVFAIL (never 0.0.0.0, never a leak) |
| vpnhotspot restart race | loopback queries answered, no pairs learned (≤10 s) |
| Mid-run rule loss | watchdog re-asserts + re-gates listeners |
| Tether replies EPERM (`sendto` "Operation not permitted", log shows queries but clients get nothing) | missing `SO_MARK 0x20000` (uid-0 egress forced into tun0) — set `REPLY_FWMARK`; or AFWall rejecting uid-0 LAN egress — add chains to `AFWALL_RETURN_CHAINS` |

### On-device smoke checklist

- [ ] `sudo python dns_whitelist_daemon_android.py` starts, logs whitelist count
- [ ] From a tethered client: `nslookup google.com` returns real IPs;
      `nslookup ads.example.com` returns `0.0.0.0`
- [ ] `iptables -L WHITELIST -n` populated with pair rules;
      `iptables -t nat -L PREROUTING -n` shows the REDIRECTs
- [ ] Restart AFWall → within 10 s the `-I FORWARD 1 -j WHITELIST` jump is
      re-asserted (`iptables -L FORWARD -n --line-numbers`)
- [ ] Tethered client cannot resolve via DoT (`:853` rejected); plain
      non-whitelisted browsing blocked
- [ ] `whitelist.py add/remove` while daemon runs → next query reflects it
- [ ] `iptables -S INPUT` shows the ctstate-DNAT delivery ACCEPTs (`-i <tether-iface> -m conntrack --ctstate DNAT -p udp/tcp --dport 5353 -j ACCEPT`) and **no** plain (non-DNAT) `:5353` ACCEPTs; tether-INPUT baseline DROPs present
- [ ] `iptables -t raw -S PREROUTING` shows the non-gateway DNS drops (`! -d <gateway> --dport 53 ... NFLOG` + `... DROP`, udp+tcp, both tether ifaces)
- [ ] Non-gateway canary: from a tether client, `dig @8.8.8.8 github.com` times out and produces `[-] Raw block: <client> -> 8.8.8.8`; gateway-directed lookup resolves normally
- [ ] Direct-path canary: from a tether client, `nc -zvu <tether-ip> 5353` is dropped and produces `[-] Raw block: <client> -> <tether-ip>`
- [ ] Tether-INPUT baseline: `iptables -S INPUT` shows one `-i <tether-iface> -j DROP` per tether interface with the `-p udp --sport 68 --dport 67 -j ACCEPT` DHCP hole above it (watchdog re-asserts; `[!] Inbound baseline missing` logged only on drift)
- [ ] `ip6tables -S INPUT` shows `-i <tether-iface> -j DROP` per tether interface (v6 fully dead on tether INPUT)
- [ ] Tether client gets a DHCP lease (hole works) and resolves whitelisted domains; non-whitelisted blocked
- [ ] Tether client cannot reach phone services on other ports (`nc <phone-ip> 8080` from tether client times out)
- [ ] Phone's own apps unaffected (their traffic never traverses the tether-INPUT rules)
- [ ] Tether client ping to the phone times out (ICMP inbound dropped — accepted tradeoff)
- [ ] Raw-block logging end-to-end: from a tether client run `nc -z 8.8.8.8 853` (DoT) and `nc -zw1 1.1.1.1 443`; daemon log shows `[-] Raw block: <client>:<sport> -> 8.8.8.8:<dport> proto=tcp` (rate-limited 5/min, deduped per (src,dst,sport,dport) per 60s — a port scan across ports produces one line per port)
- [ ] INPUT-side blocks logged: from a tether client `ping <phone-ip>` and scan a few phone ports (`nc -z <phone-ip> 22 80 8080`); log shows `[-] Raw block: <client> -> <phone-ip> proto=icmp/tcp` with ports for tcp — phone-directed drops are visible too
- [ ] FORWARD jump sanity: `iptables -S FORWARD | grep WHITELIST` non-empty while the daemon runs; if a stray purge/reload leaves it absent, startup logs `[!] FORWARD jump missing after setup`
- [ ] Reload AFWall: watchdog re-asserts the baseline within `WATCHDOG_INTERVAL`; log shows at most one `[!] Inbound baseline missing` + one `[*] Inbound baseline restored`
- [ ] `sudo iptables -t nat -S PREROUTING` — the FIRST `--dport 53` rule for
      each tether iface is our `REDIRECT --to-ports 5353` (not vpnhotspot's
      DNAT); after a vpnhotspot restart it returns to first within 10 s
- [ ] From a tethered client, a whitelisted site loads (reply path: daemon
      answers FROM the client-facing address; log shows `[+] Rules inserted`
      and pair rules carry the real client IP, not 127.0.0.1)

### Integration test results (2026-10-25, un-rooted Termux)

Exercised the real resolver end-to-end against the live Mullvad tunnel
(`10.64.0.1` reachable through `tun0`). iptables enforcement was root-denied
(`Permission denied` from netfilter) — the daemon logged and continued as
designed, so the *resolver/filter* path is fully verified; firewall
enforcement needs the rooted retest above.

Verified:

- UDP query for whitelisted `example.com` → real A records relayed from
  Mullvad (`172.66.147.243`, `104.20.23.154`), pairs learned, log shows
  `[.] Matched ...` and `[+] Rules inserted` (iptables calls failed with the
  rootless denial but did not crash the daemon)
- Blocked domain → exactly one answer, `A 0.0.0.0` on the wire, logged
  `[-] Blocked:`; never forwarded to the tunnel
- TCP path: length-prefixed framing, correct ID echo, full answer set
- Hot-reload: `whitelist.py add httpbin.org` while running → subsequent
  query resolved (previously blocked), mtime reload logged
- Watchdog: retried iptables rules every ~11 s during the run
- SIGTERM: `[*] Signal 15 received; shutting down` → teardown → `Stopped`,
  clean exit, port 5353 released
- Rootless `FileNotFoundError`/`Permission denied` from iptables: logged,
  resolver unaffected

Bugs found and fixed by this test pass (with regression tests added):

1. `RLIMIT_AS` hardening caused `MemoryError` on Android's Python → limits
   now opt-in via `RESOURCE_LIMITS` config flag (NOFILE only).
2. Missing/denied `iptables` binary crashed the daemon at startup → now
   logs and continues so DNS filtering still works; watchdog keeps retrying.

Second integration pass after the security hardening (2026-10-25):

- Whitelisted query through Mullvad: real IPs relayed, pairs learned ✓
- Blocked domain: `A 0.0.0.0` ✓
- Raw-wire log-poisoning qnames (labels containing `:`, spaces, `↔` bytes):
  dropped, logged `[!] Rejected malformed qname`, absent from `Matched` lines ✓
- Punycode (`xn--`) hostnames: pass validation, forwarded correctly ✓
- Rate limiter: no false positives under normal query pacing (the token
  bucket refills during upstream RTT); burst-gating proven by unit tests ✓
- Watchdog + INPUT scoping rules generated; SIGTERM teardown clean ✓

Third pass — side-channel live probes (2026-10-25, seconds-long, same sandbox):

- AAAA query for whitelisted domain through real Mullvad (dual-stack
  answers): 0 answers relayed — AAAA stripping confirmed live ✓
- `A` query: 2 A records relayed, no AAAA ✓
- MX/TXT/HTTPS (qtype 65) for whitelisted domains: relayed cleanly, no
  pair learning ✓
- AAAA query for blocked domain: single `A 0.0.0.0` answer regardless of
  requested qtype ✓
- Garbage resilience: 25 malformed/oversized UDP payloads + 4 malformed
  TCP connections — daemon survived; subsequent garbage was correctly
  rate-limited (`[-] Rate limited:`) and a legit query after the burst
  window was answered normally ✓
- IPv6: all tether-originated v6 (DNS/DoT egress, forwarded udp/tcp/
  icmp/ipv6-icmp/sctp) now REJECTed via ip6tables — added after side-
  channel audit found v6 could bypass the IPv4-only whitelist ✓

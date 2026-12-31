# DNS Whitelist

[![tests](https://github.com/planetaltitude/dnswhitelist/actions/workflows/tests.yml/badge.svg)](https://github.com/planetaltitude/dnswhitelist/actions/workflows/tests.yml)

`dnswhitelist` implements a simple, but powerful, next-generation firewall (NGFW) that
only allows connections to IP addresses returned in DNS responses from a whitelist, in contrast to the
default-open or static blocking policies found in most other routers. Ensures that 
that your Nest cam only talks to Nest servers, for example, or that your laptop email client only
talks to email servers. This provides defense-in-depth against arbitrary endpoint compromises.

The Android app is more
secure and easier to use than most travel routers (signed configs using biometric auth,
Secure Boot, regular patch updates from mainline Graphene or AOSP sources, distributed
supply chain, out-of-band management channel via cellphone screen). It supports tethering
via ethernet and Wifi to cell, Ethernet and Wifi upstream links.

The Linux Python app implements similar behavior and can be set up as a remote Wireguard
endpoint though the Android app is recommended (lower-dependency) and is the primary
development thread. The Android app + rooted build has been running in prod since early November,
sharing early to friends and family as hacks become mainstream again, with corresponding 
opportunities.
```
android/   # the v2 Android tether firewall (Rust daemon + Kotlin app) — ACTIVE
  redteam/ # client-side red-team verifier app (probes the firewall from a tethered client)
linux/     # the original Linux NGFW stack (sniff → iptables, log pipeline)
  redteam/ # Python twin of the Android red-team suite (stdlib-only, CI-able)
```

## android/ — Android tether firewall

A rooted Android phone runs a root Rust daemon that watches DNS queries on
the tether network, allows connections only to IPs that a **signed** domain
whitelist resolved to (plus signed IP entries), and blocks everything else —
fail-closed. DNS-learned destinations are bogon-gated (a poisoned answer can
never open private/LAN space) and DNSSEC-validated by default (current
release: v1.2.11). A Kotlin/Compose app manages configuration; every whitelist
change requires biometric/PIN confirmation.

- `android/README.md` — the end-to-end device guide (rooted phone, install,
  development)
- `android/v2/README.md` — app architecture, security model, troubleshooting
- `android/v2/docs/` — APK scope, flows, test plan, the firewall
  behavior matrix (`FIREWALL_MATRIX.md`), the release-candidate runbook
  (`RELEASE_CANDIDATES.md`), and the daily-use walkthrough
  (`GETTING_STARTED.md`: Ethernet tether, whitelisting, encrypted
  exports to a YubiKey + git remote)
- Releases: `scripts/release.sh` (build → YubiKey sign → GPG → publish → F-Droid repo; pre-releases = any hyphenated version, GitHub pre-release only, never the F-Droid repo — see the runbook)

### Getting started

**You need:** a rooted phone (Magisk), [VPN Hotspot](https://github.com/Mygod/VPNHotspot)
and a VPN client (Mullvad, Tailscale or similar); [AFWall+](https://github.com/ukanth/afwall)
is optional (per-app OUTPUT policy). A full step-by-step daily-use
walkthrough — Ethernet tethering, whitelisting, encrypted exports to a
YubiKey + git remote — is in
[`android/v2/docs/GETTING_STARTED.md`](android/v2/docs/GETTING_STARTED.md).

**Install** — F-Droid client: Repositories → ➕ → scan:

<p align="center">
  <img src="fdroid/repo-qr.png" alt="Add the dnswhitelist F-Droid repo" width="220">
</p>

[https://planetaltitude.github.io/releases/fdroid/repo](https://planetaltitude.github.io/releases/fdroid/repo)
(the shared planetaltitude repo — one index key = one repo identity, so
every app ships through the one repo; the client pins the fingerprint on
first add — verify it matches):

```
Fingerprint: d273 3ce2 223b d171 79b6 e4c5 e64a 4f89 7489 b30d
             a781 cc9e 9ad6 c97c 5984 0be0
```
(rotated at v1.2.9 from `d3d5 7795 … 637f b2a3` via APK v3 lineage —
existing installs upgrade in place; F-Droid clients re-pin the new
fingerprint)

or direct: [releases/latest](https://github.com/planetaltitude/dnswhitelist/releases/latest).

> **This Github repo is the only authoritative source for DNS Whitelist — copies on
> other servers may be dangerous.**

Install + first-run walkthrough (whitelist import, AFWall+ coexistence,
daily use): [`android/README.md`](android/README.md).

### Red-team verifier (`android/redteam/`)

A standalone, no-root Android app that runs **on a tethered client** (not
the gateway phone) and actively probes the firewall from the
least-privileged vantage point: 122 probes across DNS (whitelist-gate
lookalikes, hardcoded resolvers, DoH/DoT/DoQ, qtype/flag variance, watcher
evasion), forwarding/port policy, IPv6 leakage, ICMP, and a fuzz suite
(malformed packets, TCP floods — a daemon crash is a FAIL-able DoS), plus
a fail-closed sweep after the daemon is shut down. Every probe asserts
expected-vs-observed and reports PASS/FAIL/SKIP with a copyable report.
Full probe catalog and failure-interpretation table:
`android/redteam/README.md`. Latest released companion: v0.1.3
(`dist/redteam-v0.1.3/`); three further probes exist in the sources
for the next release.

## linux/ — Linux NGFW stack

`client -> local network interface (tether or VPN) -> stubby -> remote
Adguard DNS server`

### Firewall
- **Log Extraction** – `extract_whitelist.py` parses DNS query logs to build the list of allowed domains. `extract_ip_whitelist.py` does the same for IP addresses using reverse DNS and the DNS whitelist.
- **Domain & IP Whitelisting** – `dns_whitelist_daemon_hardened.py` ingests the IP whitelist. It monitors DNS traffic and inserts `iptables` rules for addresses successfully resolved. It can also be configured to do its own filtering using the whitelist, but by default assumes successful DNS resolution means that the query passed the upstream DNS filter.
- **Tethering Helpers** – `tether4.sh` sets up a Wi‑Fi hotspot and routes tethered traffic through the firewall.
- **Encrypted DNS Setup** – `stubby_install.sh` installs and configures the `stubby` DNS‑over‑TLS resolver, which intercepts DNS queries from the client and (re)encrypts them to forward to the remote server (Adguard by default).

### Usage
1. Set up an Adguard DNS server with your desired DNS filter list.
2. Review and edit `linux/config.json` to match your network environment. Each script reads its settings from the section that shares its filename.
3. Start the tethering (`tether4`) (optional).
4. Run `linux/dns_whitelist_daemon_hardened.py`, which starts the firewall.

### Log Shipping and Analysis
- **Log Puller** – `log_pull_daemon.py` runs on a management server and periodically uses `rsync` to pull logs from each client device. Logs are stored under a customizable `log_dir` (default `~/log/whitelist`) with one subdirectory per device. Install it as a service with `install_log_pull_service.sh`.
- **Daily Summary** – `log_server_summary_daemon.py` runs once per day to summarize malicious traffic for each device using the ChatGPT API. Install it with `install_log_server_summary_service.sh`. Summaries are written alongside the source logs.
- **MongoDB Ingest** – `log_mongodb_ingest.py` parses each device's log files and inserts entries into a MongoDB collection with fields for device, timestamp, and log line. Use any standard MongoDB viewer to browse and search the aggregated logs.

### Red-team suite (`linux/redteam/`)

Python twin of the Android red-team app: the shared probe IDs at parity
(parity has since drifted: Linux 147 total, Android 122) plus
Linux-specific extras, runnable from any tethered client
with Python 3.7+, stdlib only, no root needed. Notable additions over the
app: `--json` machine-readable output (feeds `log_mongodb_ingest.py`),
root-gated `--allow-raw` probes that test the daemon's own SO_MARK
exemption channel, and `--guided` for the fail-closed dark sweep. Exit
code is CI-able (0 = pass/skip, 1 = any FAIL). Usage and probe tables:
`linux/redteam/README.md`; tests via `python3 linux/redteam/test_redteam.py`.

## Release tooling (`scripts/`)

`scripts/release.sh` builds (first run of a version also bumps the gradle
fallback version constants + tags), signs (YubiKey OpenPGP via PKCS11),
GPG-signs, verifies and publishes the Android release — see
`android/v2/releases/README.md`.

## License

This project is licensed under the GNU General Public License v3.0
(`SPDX-License-Identifier: GPL-3.0-only`) — see [LICENSE](LICENSE).

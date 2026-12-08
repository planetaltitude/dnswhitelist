# DNS Whitelist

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
linux/     # the original Linux NGFW stack (sniff → iptables, log pipeline)
```

## android/ — Android tether firewall

A rooted Android phone runs a root Rust daemon that watches DNS queries on
the tether network, allows connections only to IPs that a **signed** domain
whitelist resolved to (plus signed IP entries), and blocks everything else —
fail-closed. A Kotlin/Compose app manages configuration; every whitelist
change requires biometric/PIN confirmation.

- `android/README.md` — the end-to-end device guide (rooted phone, install,
  development)
- `android/v2/README.md` — app architecture, security model, troubleshooting
- `android/v2/docs/` — APK scope, flows, test plan
- Releases: `scripts/release.sh` (build → YubiKey sign → GPG → publish)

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

## Release tooling (`scripts/`)

`scripts/release.sh` builds, signs (YubiKey OpenPGP via PKCS11), GPG-signs,
verifies and publishes the Android release — see `android/v2/releases/README.md`.

## License

This project is licensed under the GNU General Public License v3.0
(`SPDX-License-Identifier: GPL-3.0-only`) — see [LICENSE](LICENSE).

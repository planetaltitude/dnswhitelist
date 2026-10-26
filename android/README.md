# DNS Whitelist — Android (Termux, rooted)

Android port of `dns_whitelist_daemon_hardened`. Runs on-device alongside
AFWall and Mullvad (vpnhotspot tethering): tethered clients are filtered by a
local DNS resolver plus iptables whitelist rules; the phone's own traffic is
untouched (control plane).

```
tethered client (wlan1 / eth0)
   │  plaintext :53  (nat REDIRECT catches hardcoded-DNS clients too)
   ▼
Local resolver :5353 (stdlib only — no scapy, no tcpdump)
   ├─ not whitelisted → answered locally with A 0.0.0.0 (never enters tunnel)
   └─ whitelisted → forwarded to Mullvad in-tunnel DNS (10.64.0.1)
        ├─ AAAA answers stripped (IPv6 leak prevention)
        ├─ A records → iptables ACCEPT rules: client ↔ resolved IP
        └─ response relayed to client
```

## How it differs from the Linux daemon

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
- **AFWall coexistence** — AFWall re-inserts blanket tether-ACCEPT rules at
  the top of FORWARD on every restart. A watchdog thread (10 s) re-asserts
  the `WHITELIST` jump and nat redirects so filtering survives AFWall
  restarts. Rules are torn down on SIGTERM/SIGINT.
- **Same rule behavior** as hardened: per pair, TCP+UDP multiport
  `80,123,443,1025:65535` both directions plus ICMP, inserted into
  `WHITELIST`, deduplicated, capped at `MAX_ENTRIES`.

## Files

| File | Purpose |
|---|---|
| `dns_whitelist_daemon_android.py` | The daemon (resolver + firewall + watchdog) |
| `dns_parser_utils.py` | Stdlib DNS wire-format parser / response builders |
| `whitelist.py` | Whitelist management CLI (see below) |
| `config.json` | Daemon settings (`dns_whitelist_daemon_android` section) |
| `TEST_PLAN.md` | What is covered by tests and how to run them |

## Setup

1. Rooted device, Termux. vpnhotspot tethering on `wlan1`/`eth0`, Mullvad up.
2. Install the iptables binary (not in Termux main repo; it lives in the
   root repo):
   ```
   echo "deb https://packages.termux.dev/apt/termux-root root stable" \
       > $PREFIX/etc/apt/sources.list.d/root.list
   apt update && apt install iptables
   ```
   Verify: `iptables --version`. Without root the binary prints
   `can't initialize iptables table 'filter': Permission denied` — that is
   the expected rootless failure mode; the daemon logs it and keeps running
   (DNS filtering still works, firewall enforcement does not).
3. AFWall: keep your custom script but **remove** the two
   `-I FORWARD 1 -i <iface> -o tun+ -j ACCEPT` lines (watchdog manages
   ordering; leaving them lets tethered traffic bypass the whitelist).
4. Edit `config.json`:
   - `TETHER_INTERFACES` / `TETHER_SUBNETS` — TODO: verify actual subnets
     assigned by vpnhotspot on next connect (defaults are the common
     `192.168.43.0/24` wifi / `192.168.42.0/24` ethernet).
   - `UPSTREAM_DNS` — Mullvad's in-tunnel resolver (`10.64.0.1`).
5. Dry run: `python dns_whitelist_daemon_android.py --check`
6. Run as root:
   ```
   sudo python dns_whitelist_daemon_android.py
   ```
   (or `tsu`); iptables falls back to `su -c` automatically when a direct
   call is denied. `RESOURCE_LIMITS: true` in config enables RLIMIT_NOFILE
   hardening; RLIMIT_AS is intentionally not set — it caused MemoryError on
   Android's Python during integration testing.

## Managing the whitelist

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
observed half-applied by the daemon's reload. A future admin app only needs
write access to that one file (or to invoke `whitelist.py`) — e.g. via
Termux:Widget / `termux-job-scheduler` as an interim "button".

## Logging contract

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

## On-device smoke checklist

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

## Integration test results (2026-10-25, un-rooted Termux)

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

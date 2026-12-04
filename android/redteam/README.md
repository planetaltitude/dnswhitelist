# DNS Red Team — client-side firewall verifier

A standalone, debug-signed Android app that runs **on a tethered CLIENT**
(phone, laptop-tether, anything) and actively red-teams the DNS-whitelist
firewall from the least-privileged position: the client side. No root, one
permission (`INTERNET`).

## What it verifies (and why a client can verify it)

The firewall's promises are all observable from a tethered client:

| Group | What the client probes | Expected posture |
|---|---|---|
| **DNS** | whitelisted / non-whitelisted domains via the gateway; queries aimed at a hardcoded resolver IP; direct `:5353` access; TCP DNS; garbage payloads | whitelisted resolves, everything else gets NO real answer; all `:53` traffic is transparently intercepted (redirect); the raw daemon port serves nobody |
| **Forward** | TCP :443 to an IP *learned from the whitelist answer*; TCP/UDP to known-blocked IPs; DoT `:853` to a whitelisted IP | learned pairs connect; blocked IPs time out; the port policy holds even on whitelisted IPs |
| **Evasion** | IPv6 (AAAA + v6 connect); v6 DNS/DoT to a hardcoded v6 resolver; v6 aimed at the gateway (INPUT); gateway port probes (INPUT baseline); peer-client probes (AP isolation / inter-client guard); SNI residual (documented, accepted) | v6 dead in every direction (egress REJECTs kill hardcoded-v6 resolvers fast; gateway v6 DROPped), phone-directed traffic dropped, other clients unreachable |
| **Fail-closed** | guided sweep run AFTER closing the phone app | DNS + whitelisted IP + blocked IP all go dark — the tether must be completely dead, v6 included |

Every probe asserts **expected vs observed** and reports `PASS` / `FAIL` /
`SKIP` (preconditions missing) / the documented `sni_residual` (an accepted
residual risk, not a failure).

### v6 probes and the fast-fail vs slow-fail distinction

The daemon's v6 posture is REJECT (`icmp6-port-unreachable`) for client
egress DNS/DoT and all forwarded v6, DROP for client→gateway v6 INPUT. The
probes distinguish the two via the failure mode: `PortUnreachableException`
/ connection-refused = REJECT (fast, correct); timeout = DROP (blocked, but
ICMPv6 feedback is being swallowed somewhere in the path — reported as an
informational note, not a failure, since a timeout can also mean the
client's own network eats ICMPv6).

### Do NOT run the suite on the phone itself

The probes are meaningful **only from a tethered client**. Running the app
on the phone (the gateway) exercises the phone's own OUTPUT path — which
is not the threat plane and can be confounded by the phone's own VPN
(observed: Mullvad with a `::/0` tunnel routes the phone's v6 probes
around the tether-plane rules entirely, making correct REJECTs look like
bypasses). The tether plane is FORWARD/INPUT; a client is the only honest
vantage point.

## Running it

1. Connect the device to the tether (Wi-Fi `wlan1` or USB `eth0`).
2. Build + install:
   ```sh
   cd android/redteam && ./gradlew assembleDebug
   adb install -r app/build/outputs/apk/debug/app-debug.apk
   ```
3. Configure the targets (persisted):
   - **Gateway IP** — auto-detected from the DHCP lease; editable for USB
     tethering or manual setups
   - **Whitelisted domain** — must be in the daemon's whitelist
     (default `github.com` — adjust to your whitelist)
   - **Blocked domain / Blocked IP / Hardcoded resolver** — anything NOT
     whitelisted (defaults: `redteam.blocked.invalid`, `1.1.1.1`, `8.8.8.8`)
   - **Peer client IP** (optional) — another tether client for the
     inter-client isolation probe
4. **Run suite** → per-probe PASS/FAIL cards → **Copy report** for the log.

The `dns.whitelisted` probe runs first and **learns** the client-IP pair
(the firewall's own pair-learning) — later probes reuse that IP. Run the
whole suite with the daemon UP first, then close the phone app and run
again for the `fc.dark_sweep`.

## Interpreting failures

| Failure | Meaning |
|---|---|
| `dns.blocked` FAIL | the whitelist gate is open — domain resolved that shouldn't |
| `dns.hardcoded_resolver_blocked` FAIL | hardcoded-DNS clients can bypass the whitelist |
| `fw.tcp_blocked_ip` FAIL | FORWARD drops missing — everything routes |
| `fw.whitelisted_ip_port853` FAIL | port policy hole (DoT exfiltration path) |
| `ev.ipv6` FAIL | IPv6 leak — the v4-only whitelist is bypassable |
| `ev.input_baseline` FAIL | tether-INPUT baseline missing — phone services exposed |
| `fc.dark_sweep` FAIL | **fail-open** — the firewall is up while the daemon is down |

A FAIL is a real finding; a SKIP just means the precondition (learned IP,
peer IP, prior run) was missing. Copy the report into the release notes /
bug report.

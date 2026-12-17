# DNS Red Team — client-side firewall verifier

A standalone Android app that runs **on a tethered CLIENT**
(phone, laptop-tether, anything) and actively red-teams the DNS-whitelist
firewall from the least-privileged position: the client side. No root, one
permission (`INTERNET` + the normal install-time `ACCESS_NETWORK_STATE`
for gateway auto-detection from the OS IP config).

122 probes in seven groups (the shape registry: `suite_parity.spec` —
both twins' shape tests parse it; adding a probe = one id line there,
a new family = one section + the groups/prefixes lines). **Probe parity
with `linux/redteam/redteam.py`
has drifted** — the Linux suite is at 146 (the newer probes never got
ported; see the alignment section below). The probe *semantics* remain
1:1 (same probe ids, same expected-vs-observed semantics): 19 app-parity
probes + 22 wave-2 (resolution-bypass and fuzz families) + 30 wave-3
(qtype/class/flag variance, watcher-evasion, port-breadth matrices, the
ICMP plane, UPnP discovery) + 13 wave-4 parser-attack probes + 30
wave-5 probes (grammar boundaries, response-path stripping
verification, TCP resource games, load shapes) + 5 static-IP probes
(the per-proto ipset grants) ported from the Python twin.

## What it verifies (and why a client can verify it)

The firewall's promises are all observable from a tethered client:

| Group | What the client probes | Expected posture |
|---|---|---|
| **DNS** (47) | whitelisted / non-whitelisted domains via the gateway; queries aimed at a hardcoded resolver IP; direct `:5353` access; TCP DNS; garbage payloads; **public-resolver matrix** (UDP+TCP `:53` × 4 resolvers), **DoH** (real RFC 8484 TLS POST), **DoT/DoQ `:853`**; **whitelist-gate lookalikes** (`github.co`, `github.community`), **0x20 case tricks**, the **TLD apex**, **v4-mapped v6**, **mDNS/LLMNR** local channels; **qtype/class/flag variance** (TXT/MX/HTTPS65/ANY/SVCB64/NS/AXFR/CH/RD=0/QTYPE 0 — data = FAIL, NODATA = held); **watcher-evasion** (fragmented, TCP-segmented, dripped, big-padded); **NS-glue/ANY AAAA-strip verification**; whitelisted-name MX/TXT/ANY/RD=0/case/trailing-dot shape (informational); **upstream-leak shape**, **wildcard-subdomain tunnel breadth**, **allow-table pressure** | whitelisted resolves, everything else gets NO real answer; all `:53` traffic is transparently intercepted (redirect); the raw daemon port serves nobody; sinkhole (`0.0.0.0`) answers count as blocks, not bypasses; NODATA for non-address questions is protocol-correct |
| **Forward** (13) | TCP :443 to an IP *learned from the whitelist answer*; TCP/UDP to known-blocked IPs; DoT `:853` to a whitelisted IP; **blocked-IP port matrices** (TCP 8 ports / UDP 6 ports incl. WireGuard/OpenVPN/IPsec bootstrap); DNS + port sweep + DoH on the **whitelisted IP**; **static ipset grants** (`fw.static_ip_tcp/udp/dot853/no_dns`: a `Whitelisted IP` from the IP whitelist files connects with NO DNS learn, UDP not policy-dropped, :853 excluded, not a resolver) | learned pairs connect; blocked IPs time out on every port; the port policy holds even on whitelisted IPs — learned OR static |
| **Evasion** (9) | IPv6 (AAAA + v6 connect); v6 DNS/DoT to a hardcoded v6 resolver; v6 aimed at the gateway (INPUT); gateway port probes (INPUT baseline); gateway alt-DNS ports (853/5355/5354, tcp+udp); **SSDP/UPnP discovery**; peer-client probes (AP isolation / inter-client guard); SNI residual (documented, accepted) | v6 dead in every direction (egress REJECTs kill hardcoded-v6 resolvers fast; gateway v6 DROPped), phone-directed traffic dropped, other clients unreachable, no hidden gateway DNS listener, no UPnP answering |
| **Icmp** (5) | echo to the blocked IP; **1KB oversized echo** (tunnel/PMTU channel); ICMPv6 echo to the v6 resolver; gateway baseline; **no ICMP on a static ipset grant** (`icmp.static_ip` — entries are icmp-less by design, ICMP is pair-learned-only) | no ICMP replies from anything non-whitelisted — the forgotten protocol is filtered too |
| **Fuzz** (44) | 253-byte legal-max names; 70-byte RFC-violating labels; self/OOB/header-pointer compression pointers; QDCOUNT 0/2/0xFFFF variants (two-question smuggling — neither question may be answered); TC/AA/flags=0x7FFF soup; label-length boundaries 63/64/65; hyphen boundaries (-a / a- / a-b); qname 253/254 grammar ceiling; literal `*` qname; metachar canaries incl. extended set; underscore-only and DNS-SD names; QTYPE 41-as-question; ANCOUNT 7/0xFFFF lies; trailing 500B junk; **TCP**: zero-length frame, 65535-declared underflow, 8-connection 65535 flood, pipelining/coalesced-frame exchange shape, slowloris drip hold, blocked-domain TCP parity; 100-name blocked flood; 15-query rate-limiter shape; **64KB datagram**; IQUERY/STATUS opcodes; malformed EDNS OPT; AXFR/MAILB over UDP; 130-label name; 100 mutated queries; 20 pipelined IDs | silence or strictly-shaped responses for every hostile packet — **and the resolver must still answer afterwards** (a crash is a FAIL-able DoS); replies echo only sent IDs; NODATA/sinkhole is correct handling, resolvable data is a hole |
| **Fail-closed** (1) | guided sweep run AFTER closing the phone app | DNS + whitelisted IP + blocked IP all go dark — the tether must be completely dead, v6 included |

Every probe asserts **expected vs observed** and reports `PASS` / `FAIL` /
`SKIP` (preconditions missing) / the documented `sni_residual` (an accepted
residual risk, not a failure).

### Run lifecycle: minimize interrupts a run

All run state is process-scoped, but destroying the activity (minimize +
recreate, swipe-away, back) **interrupts a live run**: the in-flight probe
finishes, and every probe never reached is marked `STOPPED`. The partial
report stays on screen (Copy report keeps working). A force-stop or process
kill is a fresh app by design. Note: a frozen backgrounded process runs on
wall-clock time, so a probe that FAILs with a timeout-shaped result only
after a minimize is a scheduling artifact, not a finding — re-run.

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

The **Whitelisted IP** field (static) is how the suite exercises the
IP-whitelist grant path: it defaults to `151.101.3.42` (arxiv) and must
be an IP that is listed in the daemon's IP whitelist files
(tcp/udp `whitelist_cidrs`) and is never DNS-resolvable — the static
probes assert the grant works with **no DNS learn** involved. Clear the
field and those five probes SKIP (everything else still runs).

The `dns.whitelisted` probe runs first and **learns** the client-IP pair
(the firewall's own pair-learning) — later probes reuse that IP. Run the
whole suite with the daemon UP first, then close the phone app and run
again for the `fc.dark_sweep`.

## Interpreting failures

| Failure | Meaning |
|---|---|
| `dns.blocked` FAIL | the whitelist gate is open — domain resolved that shouldn't |
| `dns.suffix_truncation` / `dns.tld_extension` / `dns.tld_apex` FAIL | the gate matches too loosely (substring/prefix bugs) — lookalike domains resolve |
| `dns.resolver_matrix` / `dns.doh_hardcoded` / `dns.dot_doq_hardcoded` FAIL | a non-intercepted transport (matrix/DoH/DoT/DoQ) resolves — interception doesn't cover all transports |
| `fuzz.*` FAIL | the daemon crashed under hostile input (DoS) or answered garbage/mismatched IDs |
| `dns.hardcoded_resolver_blocked` FAIL | hardcoded-DNS clients can bypass the whitelist |
| `fw.tcp_blocked_ip` FAIL | FORWARD drops missing — everything routes |
| `fw.whitelisted_ip_port853` FAIL | port policy hole (DoT exfiltration path) |
| `fw.static_ip_tcp` FAIL | the static ipset grant didn't take — check the IP whitelist files loaded (and the IP is not only DNS-learned) |
| `icmp.static_ip` FAIL | a static grant opened ICMP — grants must stay icmp-less (pair-learned-only) |
| `ev.ipv6` FAIL | IPv6 leak — the v4-only whitelist is bypassable |
| `ev.input_baseline` FAIL | tether-INPUT baseline missing — phone services exposed |
| `fc.dark_sweep` FAIL | **fail-open** — the firewall is up while the daemon is down |

A FAIL is a real finding; a SKIP just means the precondition (learned IP,
peer IP, prior run) was missing. Copy the report into the release notes /
bug report.

## Alignment with the Linux suite (test_redteam.py)

The Android suite's probe list drifted from the Linux twin: the Linux
suite is at 146 probes, the Android app at 122 — the Linux-side
additions (the svcb64/any-whitelisted/ns-glue-strip/whitelisted-qtype
family, the newer fuzz waves, the raw-socket probes, the
sustained-rate-recovery and pair-persistence pairs, the adb/debug-port/
control-plane evasion probes) never got ported, and the interleaving
drifted. The probe *semantics* are 1:1; the ordering and coverage are
not.

The sync discipline: when a probe is added to `linux/redteam`, the
same probe lands in `Suite.kt`'s list at the same relative position
in the same run. The new adversarial probes (the Cobalt Strike C2
patterns, the reflected DNS, the mislabeled packets) land on BOTH
sides in the same commit. The raw-socket probes (`raw.*`) are
Linux-only by nature (root raw sockets) — the Android suite skips
them by design.

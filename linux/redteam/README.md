# Linux red-team scripts — client-side firewall verifier

Python twin of `android/redteam/` (the Android app): the app's 19-probe
suite verbatim **plus 128 linux-extra probes** (147 total) — resolution-
bypass, gate-variance, watcher-evasion, parser-attack, grammar-boundary,
ICMP, UPnP, static-ipset-grant and fuzz/robustness families — runnable
from **any tethered client** with a Python 3.7+ interpreter, no
dependencies (stdlib only).

## When to use this vs the app

Same suite, same vantage-point rules. Use this when the client is a
laptop/desktop (no adb sideload needed) or when you want machine-readable
output (`--json`) for a test log. Run from a **tethered CLIENT** — the
tether plane is FORWARD/INPUT; the phone's own stack is not the threat
plane and its own VPN (observed: Mullvad `::/0`) routes its v6 probes
around the tether rules, making correct REJECTs look like bypasses.

## Usage

```sh
# connect the client to the tether first (Wi-Fi wlan1 or USB eth0)
python3 linux/redteam/redteam.py                       # auto-detects the gateway
python3 linux/redteam/redteam.py --gateway 192.168.43.1 --json
python3 linux/redteam/redteam.py --whitelist-domain github.com \
    --blocked-ip 1.1.1.1 --peer-ip 192.168.43.100
python3 linux/redteam/redteam.py --static-ip 203.0.113.7 \
    --guided   # + the fail-closed sweep; --static-ip exercises the IP-whitelist grant path
```

Defaults mirror the app: gateway auto-detect (real default route from
`/proc/net/route`, subnet-aware fallback), whitelist domain `github.com`
(adjust to YOUR whitelist), blocked domain `redteam.blocked.invalid`,
hardcoded resolver `8.8.8.8`, blocked IP `1.1.1.1`. `--static-ip`
(default `151.101.3.42`, arxiv — an IP listed in the daemon's IP
whitelist files, never DNS-resolved) runs the five static-grant probes
as part of the default suite; pass `--static-ip ""` to skip them.

DNS resolution shape: the Linux deployment serves DNS on the **FORWARD**
plane (client → its OS resolvers → upstream, watched by the daemon), so
the suite probes the client's OS resolvers FIRST and falls back to
gateway `:53` for gateway-served deployments. A dark gateway INPUT is
expected here (fail-closed baseline), not a failure. Probes that expect
a NO-answer sweep every path — OS resolvers, the gateway, the hardcoded
resolver, and the v6 resolver (`2606:4700:4700::1111`): failure must
hold on all of them, v4 and v6 (a live v6 egress answering is the
documented bypass). `--dns-target` pins one resolver for deterministic
runs.

## Probes (app parity + linux extras)

The 19 app-parity probe ids mirror `android/redteam` `Suite.kt` 1:1;
the other 95 ids are this suite's extension, now **ported back into
the Kotlin app at 1:1 parity (119 probes both sides)**. Runtime note:
sweep/matrix probes wait out a full timeout per dark target, so a
locked-down deployment runs slower than an open one — drop
`--timeout-ms` for quick passes.

| Group | What the client probes |
|---|---|
| **DNS** (51) | whitelisted resolves (OS resolvers first, gateway fallback); blocked/hardcoded/direct-`:5353`/TCP/malformed get no real answer; **resolver matrix** (UDP+TCP `:53` × 4 public resolvers), **DoH** (real TLS `POST /dns-query`), **DoT/DoQ `:853`**, **whitelist-gate lookalikes** (`github.co`, `github.community`), **0x20 case tricks**, **TLD apex**, **v4-mapped v6**, **mDNS/LLMNR**; **qtype/class/flag variance** (TXT/MX/HTTPS65/ANY/SVCB64/NS/AXFR/CH/RD=0/QTYPE 0 — data = FAIL, NODATA = held); **watcher-evasion** (fragmented, TCP-segmented, dripped, big-padded); **NS-glue / ANY AAAA-strip verification**; whitelisted-name MX/TXT/ANY/RD=0/case/trailing-dot shapes (informational); **upstream-leak shape**, **wildcard-subdomain tunnel breadth**, **allow-table pressure** |
| **Forward** (15) | learned-pair `:443` connects; blocked IP TCP/UDP blocked; `:853` excluded even on whitelisted IPs; **blocked-IP port matrices** (TCP 8 / UDP 6 incl. VPN bootstrap); DNS + port sweep + DoH on the whitelisted IP; **static ipset grants** (`fw.static_ip_tcp/udp/dot853/no_dns` via `--static-ip`: the IP whitelist files grant access with NO DNS learn, :853 excluded, not a resolver) |
| **Evasion** (12) | AAAA-strip + v6 connect; v6 DNS/DoT; v6 gateway-INPUT; SNI residual (documented); INPUT baseline; gateway alt-DNS ports; **SSDP/UPnP discovery**; AP isolation |
| **Icmp** (5) | echo to blocked IP; oversized 1KB echo; ICMPv6 to the v6 resolver; gateway baseline; **no ICMP on a static ipset grant** (`icmp.static_ip` — entries are icmp-less by design) |
| **Fuzz** (60) | hostile wire shapes with a liveness canary after each: 253-byte names, 70-byte labels, self/OOB/header pointers, QDCOUNT 0/2/0xFFFF (two-question smuggling), TC/AA/flags-soup, label-length 63/64/65 boundaries, hyphen grammar, qname 253/254 ceiling, `*` and metachar qnames, underscore/DNS-SD shapes, QTYPE 41-as-question, ANCOUNT lies, trailing junk, embedded-null truncation; **TCP**: zero-length frame, 65535-underflow hold, concurrent 65535 flood, pipelining/coalesced exchange shape, slowloris drip, blocked-over-TCP parity; blocked flood (100), rate-limiter shape; 64KB datagram, hostile opcodes, malformed EDNS, AXFR/MAILB, 130-label name, mutated queries, pipelined IDs |
| **Raw** (3) | root-gated (`--allow-raw` under sudo, SKIP otherwise): SO_MARK=0x20000 (the daemon's own exemption mark) to a blocked IP; kernel-fragmented datagram to a blocked IP; mark+fragment combined | a reply from a blocked IP through ANY exemption channel = CRITICAL bypass; silence = the exemption is owner-scoped |
| **Fail-closed** (1) | guided sweep (`--guided`): disable the daemon in the app (the signed Settings toggle) → DNS + whitelisted IP + blocked IP + v6 all dark |

DROP-vs-REJECT is distinguished from the failure mode (timeout = DROP,
refused/port-unreachable = REJECT) — informational notes where the
distinction is expected (v6 egress REJECTs, gateway v6 DROPs).

## Output

- Human-readable: one line per probe `[+|!|-] id VERDET observed [note]`,
  a summary, and exit code 0 (all pass/skip) or 1 (any FAIL) — CI-able
- `--json`: the same results as a machine-readable document (for the
  log-ingest pipeline: `linux/log_mongodb_ingest.py`)

## Fail-closed sweep

`--guided` adds the sweep: it needs a known-good baseline (run the suite
once with the daemon UP first), then prompts to DISABLE the daemon in
the app — the signed daemon toggle (Settings → Daemon); closing the app
no longer stops anything, `keep_alive` is the only close policy — and
asserts the tether goes completely dark — DNS, whitelisted IP, blocked
IP, v6 DNS and v6 `:443` all dead. Any traffic = FAIL-OPEN (the
firewall's core promise broken).

## Tests

```sh
python3 linux/redteam/test_redteam.py   # stdlib unittest, no network
```

Covers the wire codec (query encoding, A/AAAA parse, compression
pointers, truncation), the verdict vocabulary (connected/refused/timeout
classes), the v6 filter, the 19-probe parity list, and the crash-to-FAIL
wrapping. The compression-pointer fixture pins the label-length bugs the
Kotlin RawPtrTest caught.

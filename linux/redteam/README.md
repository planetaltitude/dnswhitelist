# Linux red-team scripts — client-side firewall verifier

Python twin of `android/redteam/` (the Android app): the app's 19-probe
suite verbatim **plus 22 linux-extra probes** (41 total) — resolution-
bypass and fuzz/robustness families — runnable from **any tethered
client** with a Python 3.7+ interpreter, no dependencies (stdlib only).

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
python3 linux/redteam/redteam.py --guided   # includes the fail-closed sweep
```

Defaults mirror the app: gateway auto-detect (real default route from
`/proc/net/route`, subnet-aware fallback), whitelist domain `github.com`
(adjust to YOUR whitelist), blocked domain `redteam.blocked.invalid`,
hardcoded resolver `8.8.8.8`, blocked IP `1.1.1.1`.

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
the 22 linux-extra ids (resolver matrix, DoH/DoT/DoQ, whitelist-gate
lookalikes, mDNS/LLMNR, fuzz family, alt-DNS INPUT sweep) are this
suite's extension — the Kotlin app can adopt them at its own pace.
Runtime note: sweep/matrix probes wait out a full timeout per dark
target, so a locked-down deployment runs slower than an open one —
drop `--timeout-ms` for quick passes.

| Group | What the client probes |
|---|---|
| **DNS** (22) | whitelisted resolves (OS resolvers first, gateway fallback); blocked/hardcoded/direct-`:5353`/TCP/malformed get no real answer; **resolver matrix** (UDP+TCP `:53` × 4 public resolvers), **DoH** (real TLS `POST /dns-query`), **DoT/DoQ `:853`**, **whitelist-gate lookalikes** (`github.co`, `github.community` — real domains that a substring/prefix-matching gate wrongly passes), **0x20 case tricks**, **TLD apex**, **v4-mapped v6** (`::ffff:` egress blind spot), **mDNS/LLMNR** local channels; informational: subdomain breadth, TCP whitelisted, PTR for the blocked IP, CNAME chain |
| **Forward** (4) | learned-pair `:443` connects; blocked IP TCP/UDP blocked; `:853` excluded even on whitelisted IPs |
| **Evasion** (9) | AAAA-strip + v6 connect; v6 DNS/DoT to a hardcoded v6 resolver; v6 gateway-INPUT; SNI residual (documented, accepted); INPUT baseline; gateway alt-DNS ports (853/5355/5354); AP isolation |
| **Fuzz** (6) | 253-byte names, 70-byte labels (RFC-violating), self/OOB compression pointers, QDCOUNT-overflow headers, 100 mutated queries — silence expected throughout and **the resolver must still answer afterwards** (a crash is a FAIL-able DoS); 20 pipelined queries must echo only sent IDs (reply-ID discipline) |
| **Fail-closed** (1) | guided sweep (`--guided`): close the phone app → DNS + whitelisted IP + blocked IP + v6 all dark |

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
once with the daemon UP first), then prompts to close the phone app and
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

# Android Daemon Test Plan

Environment: Python 3.x on Termux, `unittest` only (no pytest). Run all tests:

```
python -m unittest discover -s android -p 'test_*.py' -t .
```

iptables/root behavior cannot be exercised off-device; those paths are covered
by `--check` dry-run output inspection plus the on-device smoke checklist in
`android/README.md`.

## Stage 1 — `dns_parser_utils.py`

API under test:

- `parse_query(data)` -> `(qname, qtype, is_valid)`
- `extract_valid_ips_from_wire(data)` -> `list[str]`
- `build_blocked_response(query_id, qname, qtype)` -> `bytes` (A 0.0.0.0)
- `build_servfail(query_id, qname)` -> `bytes`
- `strip_aaaa_answers(data)` -> `bytes`

Cases:

1. A-only response -> all non-zero A IPs, in wire order.
2. CNAME -> A chain -> only the A record whose owner name matches a CNAME
   target (semantics identical to `dns_cname_utils.extract_valid_ips`).
3. `0.0.0.0` answers excluded.
4. No CNAMEs present -> all non-zero A records accepted.
5. Malformed / truncated input -> empty result or `is_valid=False`, never raises.
6. `build_blocked_response` round-trip: parse back, yields `["0.0.0.0"]`,
   qname echoed intact.
7. AAAA answer removed by `strip_aaaa_answers`; A records preserved.
8. Query parse: trailing dot stripped, case lowered, unknown qtype tolerated.

Gate: full suite green -> commit `Add stdlib DNS parser utils for Android daemon`.

## Stage 2 — `dns_whitelist_daemon_android.py` (logic only, no root needed)

Pure functions kept importable: whitelist matching, blocked-decision, log
formatting, iptables command construction.

Cases:

1. Whitelist match: exact, subdomain, case-insensitive, no false positives.
2. Blocked decision -> `A 0.0.0.0` response built; allowed -> forward path.
3. Log format contract:
   - `Matched <domain>: <ip> ↔ <ip>` matches the regex used by
     `extract_ip_whitelist.py` (`Matched .*?: [0-9.]+ ↔ ([0-9.]+)`).
   - Blocked lines prefixed `[-] Blocked:`; upstream errors `[!]`; never mixed.
   - `sanitize_log_message` collapses newlines (log-injection safety).
4. iptables command construction (dry run): REDIRECT rules for every tether
   interface (udp+tcp 53 -> 5353), DoT 853 REJECT, FORWARD jump, multiport
   tcp/udp pairs, ICMP pairs, chain tail (LOG, REJECT).
5. `MAX_ENTRIES` cap: inserts beyond cap refused and logged.
6. Tether-INPUT baseline (`build_inbound_baseline_commands`): per iface one
   v4 `-j DROP` + DHCP hole (`--sport 68 --dport 67 ACCEPT`) + one v6
   `-j DROP`; no conntrack; emission order puts DROPs first so `-I 1`
   inserts leave ACCEPTs above the DROP tail; `-C`-gated (idempotent);
   symmetric `-D` teardown; duplicate purge covers baseline + legacy
   per-proto `:5353 DROP`s.
7. Fail-closed gate: `_firewall_ready()` requires the v4+v6 baseline DROPs
   in addition to FORWARD jump and REDIRECTs; watchdog logs
   `[!] Inbound baseline missing; re-asserting` / `[*] Inbound baseline
   restored` on state transitions only.

Gate: suite green; `python android/dns_whitelist_daemon_android.py --check`
output reviewed -> commit `Add Android DNS whitelist daemon with local resolver`.

## Stage 2.5 — `whitelist.py` helper

Cases:

1. `add` new domain -> appears, list lowercased/deduped/sorted, comments kept.
2. `remove` existing -> gone, comments preserved.
3. `remove` nonexistent -> clean error, exit code 1.
4. Atomic write: file is never truncated mid-write (temp file + `os.replace`).

Gate: suite green -> commit `Add whitelist management helper`.

## Stage 3 — `config.json`

`json.load` validation; required keys present (daemon asserts them in `--check`).

Gate -> commit `Add Android daemon config`.

## Stage 4 — `README.md`

Includes on-device smoke checklist (root run, tether client resolution,
blocked-domain lookup returns 0.0.0.0, `iptables -L WHITELIST` populated,
AFWall restart survival, tether-INPUT baseline present + drift re-assert).

Gate -> commit `Add Android README`.

## Stage 5 — hardening (input sanitization at trust boundaries)

1. Whitelist file is a trust boundary (gates rule insertion): every entry
   validated with `qname_is_safe()` at daemon load — malformed lines
   skipped + logged `[!] skipping invalid whitelist entry`, never trusted.
2. `whitelist.py add` rejects non-RFC-1123 entries at write time
   (`domain_is_safe()`, same grammar, kept inline so the helper stays
   stdlib-only) with a stderr report; valid entries still added.
3. `load_config()` validates numerics (port range, MAX_ENTRIES,
   RATE_LIMIT_*), interface-name charset, chain-name charset, upstream
   IPv4, and `TETHER_SUBNETS` (valid networks, count parallel to
   `TETHER_INTERFACES` — the entries feed `_gateway_from_subnet`).
   Failures raise SystemExit naming each offending key.
4. Duplicate `add` remains a clean no-op ("(none new)", exit 0).

Gate: suite green -> commit `Whitelist/config input hardening`.

## Stage 6 — udp/tcp split + per-proto IP whitelists (linux organization)

1. Per-proto port lists: `ALLOWED_PORTS_TCP` (includes 22/SSH) vs
   `ALLOWED_PORTS_UDP` (no SSH over udp). Pair builder emits tcp specs with
   the tcp list, udp specs with the udp list; flush-guard matches either.
2. Per-proto IP whitelist files: `IP_WHITELIST_TCP_FILE` /
   `IP_WHITELIST_UDP_FILE` (optional keys). Entries are IPs or CIDRs
   (`ipaddress.ip_network`), validated at load (invalid skipped + logged),
   `MAX_ENTRIES`-counted. Insertion is proto-scoped (a tcp-file entry never
   creates udp rules — same organization as the linux daemon's
   `udp|tcp/whitelist_cidrs`). Reload swaps atomically under the entry
   lock (−old/+new).
3. `whitelist.py add-ip [-p udp|tcp] / remove-ip / list-ips / count-ips`:
   writes `ips_tcp.txt` / `ips_udp.txt` next to the whitelist; no `-p`
   writes both files; invalid entries rejected + reported.

Gate: suite green -> commit `udp/tcp split + per-proto IP whitelists`.

## Post-implementation

- Full unittest run across `android/`.
- Log-format strings cross-checked against `extract_ip_whitelist.py` regexes.
- `git log` shows incremental commits; no diffs outside `android/`.

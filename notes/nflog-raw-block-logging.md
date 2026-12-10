# NFLOG raw-block logging: missing tap prefixes + the missing static-IP line

2026-12-10 — first on-device session of the red-team static-IP probes
(feature/ipset-grants daemon) surfaced two related observability gaps.

## Problem statement

Raw-block log lines are the ONLY visibility into connection-level blocks
(Android has no xt_LOG/journald): WHITELIST-tail rejects, raw-table
non-gateway DNS drops, DoT :853 probes, INPUT-baseline drops. Two
symptoms on the v2 (Rust) deployment:

1. **Taps are indistinguishable.** Every line arrives as
   `[-] Raw block (?): <src> -> <dst>` — the NFLOG `--nflog-prefix`
   (raw53 / dot853 / tail / in) never parses, so the `Tail reject` tag is
   unreachable by construction (`format_block_line` maps an unparsed
   prefix to `?` → "Raw block"). The whole tap-discrimination feature
   (added in ab209ae after the wlan1-vs-eth0 github incident) is dead on
   this device.
2. **Zero log lines for a blocked static-IP pair.** During the red-team
   run, `client -> 151.101.3.42` produced NO line at all — despite
   `fw.static_ip_tcp` FAILING (the flow WAS being blocked somewhere) and
   the dedup contract guaranteeing ≥1 line per (src,dst) pair per 60s.
   Without these lines, "what is the firewall blocking and from which
   plane" is unanswerable — which makes whitelisting startup debugging
   guesswork.

## Data (2026-12-10 session)

- Daemon: Rust v2 built from `feature/ipset-grants` (ipset wiring landed
  this session — before it, `build_ipset_commands` had ZERO non-test
  callers: the signed ipset files loaded/verified and the networks were
  dropped on the floor; static IP whitelisting was a no-op in v2).
- Consumer alive: `[*] NFLOG consumer listening on group 1` (no EPERM).
- Visible lines: only `[-] Raw block (?): src -> dst`. Never
  `(raw53)/(dot853)/(in)`, never `Tail reject (tail)`.
- `fw.static_ip_tcp` FAILED as expected (IP not in the allowlist then) —
  the SYNs were blocked; each NEW flow should hit the WHITELIST tail
  (conntrack fastpath: no; pair rules: no; subnet rules: no; ipset
  rules: none existed pre-fix; subnet :853 REJECTs: no, dport 443) →
  tail NFLOG tap → one line per (src,dst) per 60s minimum.
- Routing/gateway ruled out: `dns.whitelisted` passes (probes gateway :53
  directly, immediately before the static probes); learned-pair flows
  work (FORWARD plane transits our chain); client route confirmed via
  the phone (`ip route get 151.101.3.42` → `via <phone-gw> dev eth0`).
- Limits: Rust taps run `-m limit 30/min burst 30` (5/min survives only
  as LEGACY_NFLOG_RATE_LIMITS for old-generation rule cleanup). Python
  daemon: 5/min burst 5 on all taps.
- Dedup: `(src,dst)`-keyed, PROTO-BLIND, 60s window, 256 cap — both
  daemons. dot853-blocked and icmp-blocked packets to the same pair share
  one slot (the ping hides behind the dot853 line even when logging
  works).
- Parser (nflog.rs `parse_nfulnl_packet`): reads NFULA_PREFIX (type 10)
  at TOP LEVEL and nested-with-payload — both placements miss on this
  kernel. `--nflog-size 512` snaplen on every NFLOG rule.
- Format contract: `format_block_line` output is pinned by
  `tests/log_contract.rs` + `tests/fixtures/raw_block_lines.txt` + the
  app's `LogParser` (IpsPage). The Nov-2026 regression shipped a format
  change without the app regex and silently emptied the IPs tab.

## Hypotheses (ranked)

- **H1 — snaplen truncation eats the prefix TLV.** The kernel packs the
  packet payload first (up to `--nflog-size` 512B); if the prefix TLV
  rides behind the payload in the same copy budget, 512B of payload +
  overhead can push NFULA_PREFIX out of the message. Would affect every
  packet uniformly — matches "(?) on every line".
- **H2 — the live rules are prefix-less.** The NFLOG rules currently in
  the kernel were installed by an older daemon generation without
  `--nflog-prefix` and were never replaced (legacy inline shapes;
  dedup_existing cleanup incomplete). Rules exist and fire (that's why
  lines exist) but carry no prefix → (?). Check is trivial on-device.
- **H3 — TLV layout variant the parser misses.** A kernel that places
  the prefix neither top-level nor nested-with-payload (third placement,
  or a nested container the walker doesn't descend).
- **H4 — tail-tap rate-limit starvation (explains only the static-IP
  pair, not (?) general).** A ChromeOS-class client emits a steady stream
  of blocked egress (QUIC probes, telemetry); the 30/min tail budget is
  contended, packets pass the NFLOG rule unlogged and get REJECTed by the
  next rule: blocked-and-silent.
- **H5 — packets never reach the tail at all** (foreign FORWARD drop
  above our `-j WHITELIST` jump). Least likely — learned pairs transit
  the same jump — but only the counter test excludes it.

Note H1/H2/H3 are about WHICH tap; H4/H5 are about the missing pair line.
The observed "zero lines for the pair" needs an H-level answer for the
tap question first: with (?) on every line we cannot even tell whether
the ping's tail event was emitted.

## Next steps (on-device, in order)

1. **Counter test (decides H4 vs H5):**
   `su -c "iptables -vL WHITELIST -n -x" | tail -6` — note the NFLOG
   rule's pkts; ping 151.101.3.42 from the client; re-run.
   Counter moves → kernel emitted NFLOG events → consumer/log-side
   (H1-H4). Counter frozen → packets never reach the rule (H5) →
   `iptables -vL FORWARD -n -x | head` shows which rule's counter moves
   instead.
2. **Check the live rules for prefixes (decides H2 in one command):**
   `su -c "iptables -S | grep nflog"` (filter + raw tables) — every NFLOG
   rule must carry `--nflog-prefix (raw53|dot853|tail|in)`. Prefix-less
   rules live → H2: find which generation installed them, extend the
   cleanup sweep.
3. **Grep all rotated daemon logs for the pair** (rules out rotation/
   dedup confusion): `grep -h '151.101.3.42' daemon*.log` — if a line
   exists in an older segment, the "zero" was a live-tail illusion.
4. **Raw netlink dump of one NFLOG message** (small debug binary or a
   temporary eprintln in run_consumer printing the raw datagram hex) →
   locate the prefix TLV by eye: type/offset/nesting → decides H1 vs H3.
   If H1: raise NFLOG_SNAPLEN or verify kernel copy_mode behavior; if
   H3: extend the parser walk.
5. **After the tap fix:** make the dedup key `(src, dst, proto)` on both
   daemons (proto is parsed in Python and derivable in Rust — the IP
   header's proto byte is in the payload the parser already walks) so a
   blocked ping and a blocked TCP connect to the same pair each get a
   line. Then re-run the static probes with 151.101.3.42 actually IN the
   allowlist: the full grant path (signed files → load → Shared.ipsets →
   setup stream + watchdog cycle) should light up `fw.static_ip_tcp`.
6. **Contract discipline:** any change to `format_block_line`/prefix
   handling MUST update `tests/log_contract.rs` +
   `tests/fixtures/raw_block_lines.txt` + the app's `LogParser` in the
   SAME change (Nov-2026 lesson).

## Status

- feature/ipset-grants: ipset wiring + flush re-assert landed and green.
- This note: diagnosis only; no logging changes made yet.

## Update 2026-12-10 (later session): H1/H2/H3 dead, H6 confirmed live

Passive on-device capture (nfcap scripts, group-1 subscriber alongside
the daemon, prefixed rules live) + `/proc/net/netlink` forensics:

- **H2 dead**: all 5 live group-1 NFLOG rules carry prefixes (`in`×2,
  `dot853`×2, `tail`×1) — verified via `iptables -S` during the session.
- **H1/H3 dead**: 20+ captured real frames (148–164B) have **no TLV 10
  anywhere** (full-depth TLV walk). Nothing truncates a 8–12B attribute
  out of a 148B frame; there is no "third placement".
- **Captured frame shape**: TLV1 nested (identity), TLV2 nested
  (reverse identity), TLV12 (NFULA_SEQ — instance has NFULNL_CFG_F_SEQ
  set), TLV3 (timestamp), TLV7/8 (ifidx/hwaddr), NO TLV9 (payload).
  Sources: the phone's own tun0 (Mullvad) + client pairs.
- **`/proc/net/netfilter/nfnetlink_log`**: TWO group-1 instances (rows
  ending group=1): peer=783 (netd) and peer=2441740361 (hashed portid,
  groups=0 socket). copy_mode=2 both. netd configures group-1 NFLOG for
  tether accounting (tetherctrl_* chains exist).
- **Delivery mechanism (the H6 mechanism, confirmed by the peer
  column)**: nfnetlink_log delivers packet frames UNICAST to
  `inst->peer_portid` — the socket that last sent a
  NFULNL_CFG_CMD for the group. Binding with the group bit alone does
  NOT become the peer. The Rust daemon never sent a config → it
  received frames only via netlink-group edge behavior, while netd's
  config (F_SEQ, prefix-less rules elsewhere in netd's setup) owned
  the instance. The python daemon's production-era success and the
  frame shapes above are consistent: the instance config is SHARED
  per-group state, last configurator wins.

### Fix shipped (this branch)

- `bind_nflog` now sends **NFULNL_CFG_CMD_MODE** (copy packets,
  range 0xFFFF) right after bind — the daemon claims the instance
  peer on every start. Caveat: a later foreign config (netd restart,
  AFWall toggle) re-steals delivery; the harness canary catches the
  degraded (?) shape.
- `build_mode_config(group, mode, range)` extracted as a pure function
  + 2 byte-layout tests (pinned against nfdump18.py's validated bytes).
- `run_consumer` gains `DNSWHITELIST_NFLOG_DEBUG` env instrumentation:
  unparsed + prefix-less frames hex-dump to stderr (→ daemon.log) —
  the note's step-4 tool, shipped in the binary.
- `harness_live.sh` NFLOG canary: asserts every group-1 rule carries a
  prefix + documents the end-to-end client probe check.
- cargo test: 245 passed / 0 failed (incl. the 2 new config-layout
  tests). Daemon binary rebuilt + md5-verified in the APK.

### Still open (needs a live client session)

1. Re-run with the daemon re-installed: expect `(tail)`/`(in)`/`(raw53)`
   tap names in Raw-block lines; the (?) canary must stay silent.
2. Static-IP pair counter test (note step 1) — H4 close-out.
3. Proto-keyed dedup (note step 5) with unknown-proto fallback.

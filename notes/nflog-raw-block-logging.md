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

## CLOSED 2026-12-10 (final session): the config path is neutered kernel-side

The earlier-session "H6" fix shipped in `bind_nflog` (NFULNL_CFG_CMD_MODE)
is **rejected by this kernel** — and no permission change can help.

### Why (proven on-device, repro scripts inline below)

1. **Every nfnetlink_log config message returns EINVAL — unconditionally.**
   Bare attr-less messages, all attr shapes (CMD BIND/UNBIND/MODE, 5B and
   6B mode structs), all res_id encodings (BE/LE/0/257), all flag combos,
   fresh unused groups (9), and even bogus message types (2, 99): all -22.
   A bare valid message cannot fail attribute-policy validation — the
   config client is neutered at the kernel level (vendor hardening:
   a working config would let any app hijack the instance peer).
2. **It is NOT permissions.** The daemon runs with all 32 capabilities
   (incl. CAP_NET_ADMIN) in the init netns; zero avc denials for netlink
   in the kernel log; `CONFIG_NFNETLINK_LOG=y` + `XT_TARGET_NFLOG=y`.
   The rejection precedes every check a permission could satisfy.
3. **Calibration**: the nfnetlink core itself dispatches fine on this
   kernel — a 16-subsystem scan shows subsys 1 (NFQUEUE) returning real
   subsystem errors (ENOENT for missing queue 999, ERANGE for a bad
   config) while subsys 12 (LOG) EINVALs everything. The core is healthy;
   only the LOG config client is neutered. (Conntrack subsys 2 is also
   EINVAL — netlink CT events are unavailable for the same reason.)
4. **Consequence — delivery is unicast-to-peer and unclaimable**: NFLOG
   packet frames go to `inst->peer_portid` (netd, portid 783, the last
   legitimate configurator). The daemon's own taps (tail/in/raw53/dot853)
   fire (counters increment: 58→60→72→90 during watch windows) but the
   frames are delivered to netd — the daemon can never receive them.
5. **The (?) lines are not our taps at all**: every frame captured on
   group 1 is type `0x0100` (subsys 1 = NFQUEUE — Mullvad's queue), not
   `0x0C00` (NFLOG). Its NFQA_CT nested conntrack TLVs (CTA_IP_V4_SRC=1,
   CTA_IP_V4_DST=2) coincide with nfulnl's IP-attribute numbering, so the
   daemon's parser extracts src/dst and logs them as `Raw block (?)` —
   VPN noise, not firewall logging.
6. **H7 (replaces H1-H6 as the final answer): this GKI kernel never emits
   NFULA_PREFIX and never accepts config.** Micro-test proof: a fresh
   `-o lo -j NFLOG --nflog-prefix testtap --nflog-group 1` rule, one
   packet fired, captured frame has no TLV 10. Nothing on the userspace
   side can change either behavior.

### Repro scripts (inline, run as su with Termux python on PATH)

Config-rejection trial (any message shape → errno -22):

```python
# subsys_scan.py — calibrate the core vs subsystem dispatch
import socket, struct
s = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 12)
s.bind((0, 1)); s.settimeout(1)
for sub in range(0, 16):
    msg = struct.pack('<IHHII', 20, (sub<<8)|0, 5, 1, 0) + bytes([2,0]) + struct.pack('!H',0)
    msg = bytearray(msg); struct.pack_into('<I', msg, 0, len(msg))
    s.sendto(bytes(msg), (0, 0))
    try:
        resp = s.recv(4096)
        print(f'subsys {sub}: err={struct.unpack_from("<i", resp, 16)[0]}')
    except socket.timeout:
        print(f'subsys {sub}: silent')
# observed: subsys 1 → -2 (ENOENT, real dispatch), 3/4 → -524,
# everything else incl. 12 → -22 (EINVAL) regardless of message content.
```

Prefix micro-test (proves the kernel strips NFULA_PREFIX even from a
freshly-added prefixed rule):

```sh
iptables -I OUTPUT 1 -o lo -p udp --dport 53530 \
  -j NFLOG --nflog-prefix testtap --nflog-group 1 --nflog-size 512
# fire a UDP packet at 127.0.0.1:53530, capture group 1, walk TLVs:
# the frame carries identity TLVs but NO TLV 10 — the kernel never
# wrote the prefix. Remove the rule afterwards.
```

### Options for blocked-flow IP logging (the actual need)

| Option | IP data? | Verdict |
|---|---|---|
| **A′ conntrack procfs poll** (chosen) | full src/dst/proto/ports + mark | `/proc/net/nf_conntrack` readable as root; REJECTed flows persist as UNREPLIED ~30s → pollable. No netlink, no kernel deps. |
| B counter-poll | none (rates only) | rejected |
| C status quo | Mullvad-noise (?) pairs only | current fallback; DNS-layer `Blocked:` logs carry the app UI |
| eBPF kfree_skb tracepoint | complete incl. pre-conntrack drops | future v3: BTF present + root-loadable, but heavy tooling (bcc/bpftool) + SELinux surface |
| per-tap NFLOG groups | moot | delivery is unicast-to-peer regardless of group; kernel won't let us claim the peer |
| netlink conntrack events | moot | subsys 2 config/GET EINVALs like subsys 12 (same neutering) |

## Status (final)

- **CLOSED**: kernel strips both NFLOG config handling and NFULA_PREFIX
  emission. NFLOG-based blocked-flow logging is impossible on this
  kernel; no permission/namespace/userspace workaround exists.
- `build_mode_config` + the peer-claim in `bind_nflog` stay shipped:
  correct on stock kernels, harmless here (EINVAL swallowed, bind still
  succeeds — degraded to the pre-H6 posture by design).
- **Replacement**: conntrack procfs polling (A′) — implementation on
  `fix/nflog-tap-prefix`, see `conntrack_poll.rs` + the contract-triple
  updates. 1 s cadence with adaptive backoff (O(n) pre-analysis in the
  module docs).
- Follow-up candidates: filter subsys-1 (NFQUEUE) frames out of the
  NFLOG consumer (the (?) noise); AFWall+ FORWARD-DROP accumulation +
  restore-stream uid-0 RETURN pile (separate hygiene ticket).

## CLOSED (final nail): conntrack procfs can NOT see rejected flows

The A′ poller shipped and works (proved: `(conntrack)` lines for
confirmed-flow candidates at 1 s cadence) — but live testing of the
grant flow exposed a kernel-mechanics wall:

- **A REJECTed first packet's conntrack entry is never confirmed.**
  Conntrack hooks PREROUTING; the WHITELIST-tail REJECT fires in
  FORWARD — *before* the confirm hook (POSTROUTING). An unconfirmed
  entry is destroyed on drop and **never appears in
  `/proc/net/nf_conntrack`**. Live proof: browser load of
  `https://151.101.3.42` (literal IPv4, direct connection) drove the
  tail counter +36 (SYN retransmit burst) while /proc/net/nf_conntrack
  showed ZERO rows for the pair across a 60 s 1 Hz watch — including
  no icmp type=3 rows (the kernel does not track its own REJECT errors
  either).
- What the poller DOES see: confirmed flows that lack pair rules —
  LRU-evicted pairs in their dying window, udp flows on grants-gone,
  post-confirmation blocks. A narrow slice, not the reject moment.
- Both procfs routes (blocked-flow rows, icmp-error rows) are dead;
  netlink ct events are dead (same EINVAL); xt_LOG is not built in;
  netd exposes nothing.

### The remaining option set (ranked)

1. **eBPF drop-reason tracepoint** (`kfree_skb` with drop reason, GKI
   6.1 has BTF + root-loadable): complete per-packet visibility of
   every drop including the reject path. Needs libbpf/bpftool-style
   tooling cross-compiled + an SELinux check. The only FULL answer.
2. **NFQUEUE-inline redesign**: the daemon verdicts every tether
   packet (queue per interface, verdict = allow-table lookup) — the
   watcher becomes the firewall; per-packet logs for free. An
   architecture change (latency risk on the phone: userspace in every
   forwarded packet path — measure before committing).
3. **Grant flow without blocked-flow logs** (recommended NOW): the
   IPs page already parses `Matched` lines — a DNS-learned pair
   (`Matched arxiv.org: client ↔ 151.101.3.42`) can be **pinned as a
   static grant** (click-to-pin) with zero new observability. The
   blocked-flow logging gap remains documented and is not needed for
   the static-grant UX when the domain was ever whitelisted.
4. Counter-delta logging (rate-only; no IPs) as a last resort.

## FINAL DESIGN (2026-12-10, same day): the log-only NFQUEUE tail

eBPF is DEAD ON THIS KERNEL — two hard walls, both probed live:
1. **Lockdown LSM at `[confidentiality]`** (maximum): every BPF load
   that touches kernel memory gets EACCES ("Lockdown: use of bpf to
   read kernel RAM is restricted" in dmesg — proven with a stepped
   helper probe: exit-only/ktime/ringbuf = EACCES). Relaxing needs
   `lockdown=none` on the kernel cmdline — hash-locked in vendor_boot
   (Pixel, locked bootloader, GrapheneOS): a wipe-grade unlock.
2. Even lockdown-free BPF (tc/cgroup_skb — Android's own tether progs
   run fine) is a PACKET-POINT observer: it can't see the netfilter
   REJECT verdict (packets die inside netfilter before any device-
   level hook). Useless for blocked-flow logging regardless.

And a fail-open TRAP the design review caught: the original
"log-only queue + pass-through" idea (accept-verdict → return to
FORWARD → post-jump DROPs block) is INSECURE here — `vpnhotspot_acl`
holds **unconditional per-client ACCEPTs** (`-s/-d <client> -j
ACCEPT`) that terminate FORWARD for every unlearned packet: the
post-jump DROPs never run → fail-open. **The tail must terminal-
verdict in-chain.**

### Shipped: the in-chain log-only queue

WHITELIST tail order: `[NFLOG tap] → [NFQUEUE 100] → [REJECT
icmp-port-unreachable]`:

- the consumer (nfqueue_consumer.rs, pure netlink — no BPF, no
  lockdown interaction; NFQUEUE config dispatch verified intact on
  this kernel) reads each queued packet's IPv4 identity, logs
  `[-] Raw block (nfqueue): src -> dst:port (proto)` (full 5-tuple —
  the pin-a-pair source), and verdicts **NF_ACCEPT**
- the ACCEPT continues WITHIN the chain to the in-chain REJECT —
  the kernel does the blocking; the daemon never blocks (read-only
  semantics preserved)
- allowed traffic never queues (fast-path/pairs/ipsets ACCEPT above);
  rejected flows are the only queue entrants
- fail-closed: consumer stall → queue timeout drops (no
  --queue-bypass); consumer death → watchdog teardown
- behavior change: unlearned flows now get a queue roundtrip before
  the REJECT (ms-scale) and the client-visible verdict is unchanged
  (icmp-port-unreachable) — plus a one-line switch to
  consumer-NF_DROP if the latency ever matters

## CORRECTED (same day, later): wrong subsystem ids — the true root causes

A re-read of the device's own `nfnetlink.h` invalidated every
"kernel-blocked" conclusion above: the session's nfnetlink subsystem
ids were wrong throughout.

```
NFNL_SUBSYS_CTNETLINK = 1   (I used 2)
NFNL_SUBSYS_QUEUE     = 3   (I used 1)
NFNL_SUBSYS_ULOG      = 4   (I used 12!)
```

With the correct ids everything re-frames — and most of it reconciles:

1. **The (?) lines are CONNTRACK EVENTS** (subsys-1 frames —
   `CTA_IP_V4_SRC=1`/`CTA_IP_V4_DST=2` numbering), not NFLOG packets
   and not NFQUEUE noise. The daemon has received a live conntrack
   event stream since forever; both the python and Rust daemons parse
   it as raw blocks. There never was an NFLOG packet path on this
   kernel: `CONFIG_NF_LOG_IPV4 is not set` (and NF_LOG_SYSLOG) — the
   AF_INET logging backend does not exist, so NFLOG-target packets
   have nowhere to go. The October "NFLOG captures" were the same
   conntrack events misread (the dump filtered on a nonsense type).
2. **NFLOG config fails with a TRUE cause now**: bare/BIND → -19
   ENODEV (`nf_log_bind_pf` — no IPv4 logger to bind), MODE attrs →
   -34 ERANGE (same root). The handler was never neutered — the
   backend is compiled out. Kernel-fixable only (`NF_LOG_IPV4=y`).
3. **NFQUEUE**: config via the correct (3<<8)|2 gets REAL errnos —
   bare/BIND → -19, params → -34 — for every queue number and
   shape; the queue table stays empty while the rule counter climbs.
   Queue creation is blocked from our context (like nflog: a missing
   per-netns registration/backend — the queues that exist were made
   by vendor-permitted processes).
4. **eBPF**: Lockdown [confidentiality] stands (EACCES on any
   kernel-memory-reading program; cmdline hash-locked in vendor_boot).

### What this means for the design

- **The daemon already has the best available plane**: the conntrack
  event stream (live, event-driven, full tuples). Upgrade path: parse
  it AS conntrack events (proper CTA_* walking) instead of pretending
  it's NFLOG — same socket, better semantics, and the state column
  (UNREPLIED etc.) may even let us distinguish blocked-candidate
  flows from confirmed ones.
- The REJECT-moment visibility for first packets remains impossible
  (unconfirmed conns emit no events, all packet-verdict planes are
  kernel-blocked). **Pin-a-pair from DNS Matched lines stays the
  grant flow.**
- The shipped NFQUEUE tail + consumer: kept (correct on stock
  kernels; inert here — the queue can't be created, packets continue
  to the in-chain REJECT). The conntrack poller stays (works).

### The daemon's real planes on this kernel (final)

1. conntrack EVENTS (live, arriving, to be parsed properly)
2. DNS-layer daemon decisions (Blocked: / Matched: lines)
3. conntrack procfs poller (confirmed-flow slice; shipped)
4. iptables counter deltas (rates)

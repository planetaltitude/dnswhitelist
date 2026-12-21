# The simplified firewall design (the rc8 plan) — and expected behavior

The design note for the rc8 simplification: what the firewall becomes,
why each piece is the way it is, the expected behavior in every state,
and the limits that are documented rather than fixed. The design is
IMPLEMENTED on this branch (the daemon's carried restore carries the
static shape; the supervisor's iptables surface is one narrow fail-safe
write — see the ownership section); the behavior
matrix (`FIREWALL_MATRIX.md`) section B describes the same shape, and
the previously published rc shipped the state-shaped predecessor.

## The summary

The firewall collapses to:

1. **Two static rulesets** (INPUT and OUTPUT) that never change with
   the toggle, the daemon's lifecycle, or anything else. Both DNS
   ports (ours and netd's) are RETURNed in INPUT at all times; both
   are harmless in the state where they're "wrong".
2. **The reply anchoring**: the resolver's replies to tether clients
   are device-bound (`SO_BINDTODEVICE`) to the client's interface per
   reply, and ACCEPTed in our own `DNSWL_OUTPUT` chain — above AFWall's
   jump. The replies traverse only chains we own.
3. **The FORWARD plane unchanged**: the daemon carries the whitelist
   machinery and the confinement exactly as rc7 did; the fail-closed
   backstop covers the restart windows.
4. **The supervisor's routine iptables surface deleted**: the 30-second
   guard pass, the state-shaped INPUT, and the disable-time apply are
   all removed. What REMAINS is one narrow fail-safe write: at the
   daemon-down moments (the death-hook, the give-up ladder, ACTION_STOP)
   the supervisor rewrites the three guard chains with the daemon-down
   confinement form — the tightening the respawn gap needs (below) —
   plus the disable-residue sweep (a marker pass over the filter shared
   chains at ACTION_DISABLE only: an unclean daemon death on the disable
   transition must leave no marked inline rule behind; the crash paths
   persist the fail-closed judging deliberately). The disable paths
   apply no guard write (the leave-behind is already correct).

The net code change is expected to be negative: the pass, the shape
logic, and the disable-wait/apply flow all go away.

## Why: the history in one paragraph

v1.2.8 worked with multiple tether interfaces because its single fixed
reply mark (`0x20000` = "netId 2") happened to address the tether's
policy table — a hardcoded netId guess, not a scheme. rc4–rc7's walks
exposed what that guess was standing on: the tether network's netId
moved (eth drew netId 2 in one boot and the USB tether drew netId 106 in
another), netd's mark scheme itself changed shape (low-bits, 17-bit
mask, iif-lo-constrained rules), and our per-reply marking built on that
scheme sent replies into policy tables whose routes the kernel then
rejected for a non-netd sender (EPERM on every reply). Separately, the
supervisor's guard pass raced the daemon's bring-up (the rc3-era's
whole-table wipes, the rc7-era's FORWARD-jump shoving), and the replies
that survived all that still died inside AFWall's lan-REJECT whenever
AFWall's rebuild cycle had wiped our inserted uid-0 RETURN. Every
failure shares one root: the reply path crossed layers we don't own and
couldn't observe.

The rc8 design removes the dependency structurally: the replies are
ACCEPTed in our own chain (above AFWall), routed by the client's own
interface (below netd's policy tables), and marked only for logging.
No layer we don't own sits between the resolver and the client.

## The static INPUT ruleset

```
INPUT
 └─ -j DNSWL_INPUT
      ├─ -i lo → RETURN
      ├─ --ctstate ESTABLISHED,RELATED → RETURN
      ├─ DHCP 67↔68, 546↔547 → RETURN
      ├─ udp :5353 → RETURN      ◀ the daemon's resolver (the whitelist DNS)
      ├─ tcp :5353 → RETURN
      ├─ --ctorigdstport 53 → RETURN ◀ netd's proxy (the no-whitelist
      │        DNS) — the CONNTRACK ORIGINAL port: netd DNATs the
      │        client's :53 to an ephemeral proxy port before INPUT, so
      │        a post-NAT port match can never work; the pre-NAT :53
      │        always does. Survives the REDIRECT too (the ORIGINAL
      │        port still reads 53 post-REDIRECT — same verdict).
      └─ -j DROP                 ◀ the lockdown — both modes, always;
                                   PLAIN drop: NEW *and* INVALID die
                                   here (a NEW-only tail lets
                                   conntrack-INVALID spoofs fall past
                                   the chain end to INPUT's policy
                                   ACCEPT)
```

Both DNS RETURNs are present in every state. Each is harmless in the
state where it's "wrong":

- **ON + :53** → our REDIRECT intercepts the client's :53 to :5353 in
  PREROUTING before INPUT sees it. The ctorig rule then matches the
  REDIRECT'd packet too — the conntrack ORIGINAL port survives the
  REDIRECT — and returns the same verdict the :5353 RETURN one line
  above already gave. Harmless either way.
- **OFF + :5353** → returns toward a listener that no longer exists —
  the iptables level ACCEPTs (the fall-through toward INPUT's policy),
  the socket layer kills it (the ICMP unreachable). Harmless.

This is what makes the ruleset **state-independent**: no shape flip, no
flag-driven parameter, no apply at state transitions. The daemon's
teardown (fail_open) removes its own delivery rules but leaves the
static baseline standing — the OFF posture is the static ruleset plus
whatever the daemon's teardown left (nothing of ours; the fail_open
sweep spares the guard).

Expected behavior:

| state | the tether client's DNS | the tether client → the phone (other ports) | non-tether → the phone |
|---|---|---|---|
| ON | our resolver: the whitelist-only answers | terminal DROP (the lockdown — NEW and INVALID) | DROP |
| OFF | netd's proxy: every domain resolves (the no-whitelist DNS) | terminal DROP (the lockdown — NEW and INVALID) | DROP |

The deliberate-OFF keeps the clients' DNS *unfiltered* (netd's proxy =
the phone's upstream resolvers) — the no-whitelist semantics. The crash
with intent-ON keeps the strict shape: the clients' DNS dies *visibly*
(our :5353 is dead; netd's :53 is closed) — fail-closed, never a silent
fail-open.

## The static OUTPUT ruleset

```
OUTPUT
 └─ -j DNSWL_OUTPUT
      ├─ -o lo → RETURN                 ◀ netd's local proxy/IPC
      ├─ -o tun+ uid0 udp :53 → ACCEPT  ◀ the daemon's upstream DNS
      ├─ -o tun+ uid0 tcp :53 → ACCEPT
      ├─ -o tun+ uid0 tcp :853 → ACCEPT ◀ the daemon's upstream DoT
      ├─ uid0 udp sport 5353 → ACCEPT   ◀ the resolver's replies to tether
      ├─ ctstate EST,REL tcp sport 5353 → ACCEPT
      │        ▼ clients — ANY interface, above AFWall's jump
      ├─ -o tun+ → RETURN               ◀ everything else tunnel-bound
      │        ▼ falls DOWN to netd/AFWall/OS policy
      ├─ udp :53 → REJECT               ◀ the off-tunnel lockdown —
      ├─ tcp :53 → REJECT                 ANY uid (netd/NetworkStack's
      ├─ tcp :853 → REJECT                PROTECTED_FROM_VPN probes
      └─ udp :853 → REJECT               included), v4 AND v6
```

The `uid-owner 0` scoping is the narrowness guarantee on BOTH sides:
the tunnel exemptions serve only the daemon (the previous all-UID
ACCEPTs let any app bypass fw_OUTPUT/bw_OUTPUT/AFWall for :53/:853/:443
— tcp/443 is gone entirely; the daemon never used it), and the
sport-5353 reply accepts serve only the resolver (a non-root
mDNS-style sport-5353 sender cannot ride them). The TCP reply accept
keys on conntrack rather than the owner match because xt_owner
evaluates FALSE for TCP server-side SYN-ACK (TCP_NEW_SYN_RECV) and
TIME_WAIT segments (`sk_socket == NULL` in `owner_mt()`) — a uid-0
TCP rule would blackhole every TCP DNS reply under AFWall; conntrack
matches the kernel-generated segments while an app's outbound NEW TCP
from sport 5353 stays governed. The accept still matches **before**
the reverse-NAT (the de-NAT runs at nat-POSTROUTING after the
filter), so it holds regardless of the reverse-NAT's fate, above
AFWall's jump — **AFWall's rebuild cycles are structurally irrelevant
to the DNS replies at the filter**.

The off-tunnel `:53`/`:853` REJECTs are the connectivity-probe
lockdown: Android's probes are `PROTECTED_FROM_VPN` — they bypass
VpnService even under Always-on + "Block connections without VPN"
(observed live: probe DNS hit the tether server with Mullvad ON and
blocking) — so the REJECT is the only layer that actually stops them.
Killed at DNS resolution, the probes' follow-up HTTP `generate_204`
has no IP to reach. Both families carry the same shape. The
always-on limit is deliberate fail-closed: with `tun0` down the phone
cannot resolve DNS off-tunnel (captive-portal sign-in, a Mullvad
API-IP rotation during the down window) — see the documented limits.
The tunnel exemptions already served the daemon's upstream; the uid
scoping tightens them to the daemon alone.

## The reply path's anatomy (per query)

```
the query arrives ──▶ the worker (the per-query thread):
  ├─ the mislabel check: the pre-NAT destination ∈ the tracked subnets?
  │    └─ else: DROP + the bounded warning (the source, the pre-NAT
  │       destination, the reason — the 60s-dedup emission)
  ├─ the whitelist judgment ──▶ the pair/hole learned or matched
  └─ the reply socket = the per-query clone of the listener:
       ├─ SO_BINDTODEVICE = the client's tether interface
       │    (the route follows that interface's own routes — netd's
       │     policy tables and the main table's default are both
       │     bypassed)
       └─ send_to ──▶ OUTPUT: DNSWL_OUTPUT: sport-5353 ACCEPT ✓
                        ──▶ POSTROUTING ──▶ eth0 ✓ the client receives ✓
```

The fwmark discovery stays as **tracking and logging only** (the
`reply anchor: <iface> <addr>/<len> fwmark 0x… (netId N, table T, via …)`
lines at every bring-up): the per-network fwmarks are diagnostic
visibility into netd's policy tables, not a routing dependency. The
routing dependency is the device binding, which needs no netd-scheme
knowledge.

## The FORWARD plane (unchanged)

The daemon carries the whitelist machinery and the confinement exactly
as rc7: the jump at FORWARD 1, the fastpath, the pairs/holes, the
fail-closed tail, the confinement jumps per tether candidate, the
AP-isolate guards, the fail-closed restart backstop. The simplification
touches nothing in FORWARD.

The removal-immediacy on whitelist changes is unchanged: the atomic
restart + the connmark-generation bump force every established flow to
re-judge — the removed destination's connections die on their next
packet in either direction, while still-whitelisted flows re-accept and
re-mark seamlessly. Covered by the existing connmark-generation tests.

## The state machine (the simplified lifecycle)

```
[BOOT] ──▶ the supervisor: the handoff lock + the spawn
             (no iptables at spawn — the daemon's restore is the
              first writer; the static rulesets are part of its
              stream)
   ▼
[RUNNING] ──▶ the churn-restarts: the daemon's own fail-closed
   │           backstop + the full re-restore (the shapes static —
   │           nothing to flip, nothing to race)
   ├──▶ the crash: the rules persist + the flag=on → the fail-closed
   │     held + the death-hook's ONE apply: the confinement TIGHTENED
   │     (the daemon's leave-behind was the RUNNING form; with
   │     AP-isolate off, the persisting whitelist P2P RETURNs would
   │     hand client↔client back to FORWARD into a loose confinement —
   │     a fail-open respawn-gap window. The tightening removes the
   │     P2P RETURNs → the terminal DROP. The single-writer peace is
   │     kept: the daemon is DOWN — no interleaving is possible)
   ├──▶ the toggle-off: the flag=off → the daemon's fail_open teardown
   │     ──▶ [OFF] (the static rules = the whole posture; the
   │          confinement spared by the teardown ✓)
   ▼
[OFF] ──▶ the toggle-on: the spawn ──▶ [RUNNING]
   └─▶ AFWall's churn: irrelevant to the replies (the DNSWL_OUTPUT
        ACCEPTs above it) and to the DNS (the static INPUT) — the
        only AFWall-governed traffic is the phone's own non-DNS
        outbound, per its per-app policy
```

The supervisor's remaining iptables surface: **one narrow fail-safe
write**. The pre-spawn apply is gone (the daemon's restore carries
everything), the pass is gone (nothing to re-assert that the daemon's
own watchdog doesn't), the disable-time apply is gone (the static
shapes need no landing — the daemon's leave-behind IS the OFF
posture). What remains is the daemon-down fail-safe apply: at the
death-hook, the give-up ladder's end, and ACTION_STOP, the supervisor
rewrites the three guard chains with the daemon-down confinement form
(the tight fail-safe when the flag is ON) and re-seats the jumps for
the respawn gap. The disable paths apply no guard write — but the
disable transition DOES carry the residue sweep (the marker pass over
the filter shared chains, run once the daemon is confirmed down: an
unclean kill must leave no daemon-owned inline rule behind — the
both-ends note in `FIREWALL_MATRIX.md` section F). The daemon stays the
single writer WHILE RUNNING — the fail-safe write and the sweep happen
only while it is DOWN, so the two writers can never interleave (the
xtables-lock contention stays dead). The supervisor owns: the spawn,
the stop, the handoff lock, the toggle gates, that one write, and the
disable sweep.

## The DNS routing paths (both modes)

**ON — the client's DNS through our resolver:**

```
client ─:53─▶ PREROUTING: our REDIRECT :53→:5353 ──▶ INPUT:
  DNSWL_INPUT: :5353 RETURN ──▶ WHITELIST_IN: the DNAT-delivery ACCEPT
  ──▶ the resolver ──▶ the whitelist check ──▶ the upstream DoT:
  DNSWL_OUTPUT: -o tun+ :853 ACCEPT ──▶ tun0 ──▶ the VPN ──▶ the DNS server
  ──▶ the answer ──▶ the pair/hole learned ──▶ the reply:
  OUTPUT: DNSWL_OUTPUT: sport 5353 ACCEPT ✓ ──▶ SO_BINDTODEVICE=eth0
  ──▶ eth0 ✓ the client (the open question: whether the kernel
  reverse-NATs the sport to :53 — the client's validation pair — is
  adjudicated by the paired query/reply log lines and the conntrack
  reply-counters; the python daemon's field observation says it does
  not, and the rc8 walk's [UNREPLIED] cycling agreed)
```

The non-whitelisted query: REFUSED by the resolver — the fail-closed
DNS (the answer is a reply, just "not allowed").

**OFF — the client's DNS through netd's proxy:**

```
client ─:53─▶ PREROUTING: netd's DNAT :53→127.0.0.1:<proxy-port>
  ──▶ INPUT: DNSWL_INPUT: --ctorigdstport 53 RETURN ✓ (the pre-NAT
  port — the post-NAT port is netd's ephemeral and can never match)
  ──▶ the LOCAL delivery ──▶ netd's DNS proxy ──▶ the phone's upstream
  resolvers ──▶ the answers (UNFILTERED — any domain) ──▶ the client ✓
```

**The phone's own DNS and the daemon's upstream (mode-independent):**

```
the phone's apps ──▶ netd's DNS ──▶ the phone's resolvers ──▶ the VPN's
  path: tun0 (the phone's own traffic — unchanged)
our resolver's upstream ──▶ DNSWL_OUTPUT: -o tun+ :853 ACCEPT ✓ ──▶
  tun0 ──▶ the VPN ──▶ the configured DNS server ✓
```

## The ownership map

```
┌─────────────┬──────────────────────────────────────────────────────────┐
│ the daemon  │ EVERYTHING iptables: the whitelist machinery, the        │
│ (root)      │ confinement, the static INPUT/OUTPUT rulesets, the       │
│             │ reply anchoring — the single writer, always              │
├─────────────┼──────────────────────────────────────────────────────────┤
│ the         │ the process lifecycle: the spawn/stop/the handoff lock + │
│ supervisor  │ ONE narrow fail-safe write: at the daemon-down moments   │
│             │ (the death-hook, the give-up, ACTION_STOP) the guard     │
│             │ chains are rewritten with the daemon-down confinement    │
│             │ (the tight fail-safe) — never while the daemon runs      │
├─────────────┼──────────────────────────────────────────────────────────┤
│ AFWall+     │ the phone's own per-app OUTPUT — the replies and the     │
│ (optional)  │ DNS never reach its chains (the rc8 structural fix)      │
├─────────────┼──────────────────────────────────────────────────────────┤
│ VPN         │ the tether→VPN masquerade + the routing — any daemon     │
│ Hotspot     │ state                                                     │
└─────────────┴──────────────────────────────────────────────────────────┘
```

## The documented limits

These are pinned in the test suite as known, deliberate behavior — not
engineering gaps:

1. **CDN-fronting**: a C2 fronting through a whitelisted domain's own
   IP on a hole-covered port is ACCEPTed — the L7 host identity is
   invisible at the L3/L4 layer. The granularity is per resolved
   address; the test pins the accepted behavior and a different IP
   staying dark. Closing it means an SNI-filtering proxy — a different
   product layer.
2. **Same-L2 spoofing**: a tether-adjacent attacker spoofing an
   internal client's address is indistinguishable at our layer. The
   per-src rate limiter then bounds the victim's own bucket — the known
   trade, with the isolation holding for the other clients. The
   kernel's conntrack cap is the final backstop.
3. **The client's own radios**: a tethered phone with its own mobile
   data can route its traffic over its own cellular — it never touches
   the tether, so no tether-side firewall sees it. The counter is on
   the client (mobile data off), not on us. This is also why the
   connectivity-check domain must be whitelisted: an unvalidated tether
   network loses route selection to the client's validated radios
   (bitten twice in the walks).
4. **The dead-listener fall-through**: an OFF-mode `:5353` RETURN hands
   the packet back to INPUT toward a listener that no longer exists —
   the kernel replies ICMP-unreachable and the packet is lost. The
   iptables-level model shows "accepted"; the reality is the fail-closed
   dead port. Not assertable at the packet-evaluator's layer.
5. **The concurrency caps**: the UDP workers cap at 64 concurrent
   upstream-bound workers (a hardwired const); the TCP clients cap at
   the config's `MAX_TCP_CLIENTS` (default 32, grammar-validated
   1..4096) — the accept loop drops at cap, fail-closed, with the
   60s-dedup warning. Both are the spoofed-source / slow-client-herd
   guards: the per-src rate limiter bounds ONE client; the caps bound
   the herd.
6. **The off-tunnel DNS lockdown is always-on**: the static
   DNSWL_OUTPUT REJECTs kill off-tunnel :53/:853 in EVERY daemon
   state (that is the point — netd's PROTECTED_FROM_VPN probes never
   honor the VPN toggles). With `tun0` down the phone itself cannot
   resolve DNS off-tunnel: captive-portal sign-in needs the portal
   workaround (or a temporary teardown), and a Mullvad API-IP
   rotation during the down window needs manual network work
   (Mullvad's built-in relay IPs keep normal reconnects working).
   Pinned as deliberate fail-closed, not a gap.

## The test coverage

- **The lifecycle chains** (SimIpt): the enable→disable→enable,
  disable→enable, the crash-with-intent-ON, and the restart-churn
  sequences — the full posture at every stage, the shapes byte-stable
  across the restarts.
- **The red-team rows** (SimIpt): the CS HTTP(S) C2 fail-closed (both
  families), the CDN-fronting's documented limit, the mislabeled
  destination fail-closed, the stale-generation re-judge, the client-DoT
  :853 rejected, the OFF-mode netd-:53 flows with the lockdown kept, the
  crash's strict-INPUT fail-closed.
- **The rate-limiter bounds** (Rust): the 1/min beacon never trips the
  limiter, the reflected-DNS spoofed-flood capped at burst+qps×window
  with the isolation and the recovery, the sustained flood capped at the
  qps.
- **The iface-map guards** (Rust): the bounded/disjoint map policy, the
  renumbering guard (the old subnet misses, the new hits).
- **The war stability** (Rust, fake-iptables): the re-assert cycles
  byte-stable, the displacements recovered in one cycle.
- **The new rows for the rc8 shape**: the reply-path's AFWall-independence
  (the sport-5353 ACCEPTs above the afwall jump — the AFWall-rebuild
  scenario cannot affect the replies), and the OFF-mode's ctorigdstport
  match (the netd-DNAT'd query flows).

## The migration notes (what is deleted, and what that loses)

- **The 30-second guard pass**: deleted. It re-asserted the guard
  against AFWall churn and raced the daemon's bring-up (the rc7 field
  race). The daemon's own watchdog re-asserts its machinery; the static
  rulesets need no re-assertion; the AFWall dependence is structurally
  gone for the replies and the DNS.
- **The state-shaped INPUT / the disable-time apply**: deleted. The
  static rulesets make the shape flips unnecessary; the disable lands
  the daemon-down state via the daemon's own teardown alone.
- **The ApplySummary plumbing for the pass**: reduced to the daemon's
  own apply logging.
- **What is NOT deleted**: the fail-closed restart backstop, the
  connmark generations, the pair-retention hot-swap, the handoff lock,
  the mislabel drops, the rate limiting — the daemon's enforcement core
  is untouched.

## The version note

The plan targets the rc8 cut: rc5 and rc6 are published pre-releases
whose tags are provenance (never re-pointed), rc7 was device-pushed with
the reply-marking defect, and rc8 is the first build with the static
rulesets and the device-bound replies. The cut follows the runbook:
retire the local rc7 tag, `build 1.2.9-rc8`, sign, verify, the redteam
pair, `publish 1.2.9-rc8 0.1.4-rc`.

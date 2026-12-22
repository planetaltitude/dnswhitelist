# The expected firewall matrix (v1.2.9)

The behavioral spec for the app-managed firewall: what each packet
class does in every lifecycle state. The simulator tests
(`android/v2/app/.../firewall/DnswlFirewallTest.kt` — the posture
evaluator) assert the rows marked ⚙; the on-device ladder walks the
same matrix with real traffic. When behavior and this file disagree,
one of them is a bug — fix both.

## The layers (who owns what)

| layer | owns | survives |
|---|---|---|
| AFWall+ (optional) | per-app OUTPUT policy for the phone's traffic (its UI, no custom script) | its own apply cycle |
| **VPN Hotspot** | **the tether→VPN masquerade and routing** (`-s <subnet> -o tun0 MASQUERADE` + its FORWARD accepts) — the whitelist stack assumes its service is ARMED; without it no tether client reaches the internet through the tunnel, in any daemon state | its own service lifecycle |
| the supervisor (app, root) | the process lifecycle: the spawn/stop/the handoff lock — plus **ONE narrow fail-safe write**: at the daemon-down moments (the death-hook, the give-up ladder, ACTION_STOP) the guard chains are rewritten with the daemon-down confinement form (the tight fail-safe when the flag is ON — the respawn-gap window would otherwise be fail-open for client↔client when AP-isolate is off). The disable path applies NO guard write (the daemon's leave-behind is already the OFF posture) but DOES run the **disable-residue sweep**: an unclean daemon death on the disable transition would otherwise leave the daemon's marked inline rules live — the per-tether-iface INPUT block-drop among them, which eats the phone's own inbound DNS replies (the both-ends interaction, section F). Never a write while the daemon runs — the daemon is the single writer while up | the process lifecycle + the fail-safe write + the disable-residue sweep |
| the daemon (root) | EVERYTHING iptables: the whitelist machinery (the jump at FORWARD 1, pairs, cidrs, the P2P gate, the fail-closed tail, AP-isolate, tee, connmark generations, IP-hole monitoring), the confinement, **and the static INPUT/OUTPUT rulesets** (`DNSWL_INPUT` with both DNS RETURNs, `DNSWL_OUTPUT` with the uid-0 tunnel exemptions, the sport-5353 LAN-reply ACCEPTs, and the off-tunnel :53/:853 REJECT lockdown) + the reply anchoring (`SO_BINDTODEVICE` per reply) — the single writer, always | its own lifecycle (signed config = ground truth) |

## A. The tethered clients (FORWARD)

| daemon | destination | verdict | enforced by |
|---|---|---|---|
| ON (intended) | DNS → the daemon (:5353) | answered | the daemon's listener (INPUT RETURN) |
| ON | the VPN tunnel, whitelisted (pair/cidr) | forwards | the whitelist jump → pairs → `WHITELIST_OK` ACCEPT |
| ON | the VPN tunnel, not whitelisted | REJECT | the fail-closed tail |
| ON | hardcoded-IP DoT (:853) from a tether subnet | REJECT (NFLOG `dot853`) — rejected **above** the tail, in-chain | the whitelist chain's `dot_rules` |
| ON | any query while the firewall is unverified (a mid-run AFWall flush until the watchdog re-asserts) | DROPPED (fail-closed — never served unguarded) | the per-query `firewall_ready` gate (`begin_query`) |
| ON | direct egress (rmnet0/wlan0 — bypassing the VPN) | DROP | `DNSWL_FWD_CONFINE` |
| ON | another tethered client (P2P) | AP-isolate OFF → **flows** (plain passthrough — the whitelist's early-RETURNs + the confinement's tether↔tether RETURNs compose it; no whitelist policy for local addresses); AP-isolate ON → REJECT | the P2P early-RETURNs (AP-isolate-gated) + the FORWARD-2 AP-isolate guard + the confinement's tether↔tether RETURN — one posture, three rules, one toggle |
| OFF (deliberate toggle) | the VPN tunnel | forwards **unfiltered** (the toggle's promise; Mullvad's egress policy governs at the exit) | the confinement's tun RETURN; no whitelist judging |
| OFF | direct egress | DROP | the confinement (identical on/off — the invariant) |
| OFF | another tethered client | AP-isolate OFF → **flows** (strictly the toggle); AP-isolate ON → DROP | the confinement's contents follow the signed flag + the AP-isolate pref |
| OFF | DNS | dead (no :5353 listener) | — |

**The crash window** (intended-ON, daemon dead): the persisting
whitelist rules keep judging — whitelisted destinations still forward,
the tail still rejects the rest → fail-closed, visibly broken → the
alert. The confinement holds throughout; the monitor's death-hook
lands the one fail-safe apply (the confinement tightened for the
respawn gap — the guard pass is deleted, nothing re-asserts: the
persisted surface plus the tightening hold it exact).

## B. The phone's INPUT (the `DNSWL_INPUT` baseline — static, never state-shaped)

| packet | verdict — every daemon state, both toggle positions |
|---|---|
| lo / ESTABLISHED,RELATED / DHCP | RETURN |
| tether's DNS to OUR resolver — udp/tcp :5353 | RETURN → our resolver: the whitelist-only answers (the daemon running); the daemon off: the RETURN hands the packet toward the dead listener — the iptables level ACCEPTs (the fall-through), the socket layer kills it (the ICMP unreachable — fail-closed, harmless) |
| tether's DNS to NETD's proxy — udp/tcp :53 | RETURN (the match is the CONNTRACK ORIGINAL port — `--ctorigdstport 53` — because netd DNATs the client's :53 to an ephemeral proxy port before INPUT; a post-NAT port match can never work) → netd's proxy: the no-whitelist DNS (the daemon off — the deliberate-disable restore); the daemon on: our REDIRECT intercepts the :53 to :5353 in PREROUTING first, and this rule matches the REDIRECT'd packet too (the ORIGINAL port survives the REDIRECT) — the same verdict the :5353 RETURN already gave |
| the phone's other NEW/INVALID input (the tether or non-tether) | DROP (the terminal rule is a PLAIN DROP — conntrack-INVALID spoofed packets die here too, they cannot fall past the chain end to INPUT's policy ACCEPT) |

The static shape: **both DNS RETURNs present in every state**. The
`:5353` serves the daemon's resolver when it runs; the `:53` serves
netd's proxy when it doesn't (the deliberate-OFF's no-whitelist DNS).
Each is harmless in the state where it's "wrong": the ON + `:53` sees
our REDIRECT intercept the query to `:5353` in PREROUTING first (the
ctorig rule then matches the REDIRECT'd packet on the ORIGINAL port —
the same RETURN verdict the `:5353` rule already gave); the OFF +
`:5353` RETURNs toward the dead listener — the
iptables level ACCEPTs (the fall-through), the socket layer kills it
(fail-closed, harmless). The shape keys on **nothing**: no flag-driven
flip, no state transition, no apply at disable-time — the rules are the
same forever, and the lockdown (the terminal DROP — NEW *and* INVALID)
is maintained in every state.

**The spec-first note**: the static shape is IMPLEMENTED on this branch
(the daemon's carried restore carries it; the supervisor's iptables
surface is zero). The previously published rc shipped the state-shaped
predecessor (the flagOn-driven `:5353`/`:53` flip). The design and the
migration are in `FIREWALL_DESIGN.md`.

**The crash semantics (NOT a trade — fail-closed held)**: with the
static shape, a crash with intent-ON leaves every kernel rule
persisting — including the daemon's PREROUTING REDIRECT. The clients'
`:53` stays intercepted to the dead `:5353`: the DNS dies visibly,
fail-closed, exactly like the rc7 predecessor. The static `:53` row is
present but unreachable end-to-end while the REDIRECT stands (the
REDIRECT rewrites the port before INPUT; only the conntrack ORIGINAL
port still reads `:53`). No netd fall-open.

## C. The phone's OUTPUT (`DNSWL_OUTPUT` — the lockdown + the uid-0 exemptions)

The static shape (v4 AND v6, family-identical): loopback RETURN, the
uid-0 tunnel exemptions, the uid-0/conntrack reply ACCEPTs, the tun+
RETURN, and the off-tunnel DNS/DoT REJECTs. `guard_mirror.spec`
[output] is the fixture; both builders assert against it.

| packet | verdict |
|---|---|
| `-o lo` (netd's local proxy/IPC) | RETURN — untouched |
| tunnel-bound `:53`/`:853`, **uid 0** (the daemon's upstream) | ACCEPT at our layer (above AFWall's jump) |
| resolver replies — udp sport `:5353`, **uid 0** | ACCEPT at our layer (above AFWall's jump) — matched before the reverse-NAT (nat-POSTROUTING runs after filter), so the accept holds regardless of the reverse-NAT's fate; AFWall's rebuild cycles cannot blackhole the replies |
| resolver replies — tcp sport `:5353`, `ESTABLISHED,RELATED` | ACCEPT at our layer — conntrack, NOT `-m owner`: xt_owner evaluates FALSE for TCP server-side SYN-ACK (`TCP_NEW_SYN_RECV`) and TIME_WAIT segments (`sk_socket == NULL` in `owner_mt()`), so a uid-0 TCP rule would blackhole every TCP DNS reply under AFWall; conntrack matches the kernel-generated segments while an app's outbound NEW TCP from sport 5353 stays governed |
| tunnel-bound, other ports / non-root tunnel-bound | RETURN → AFWall's per-app policy (present) / the OS default (absent) — **no all-UID bypass**: the previous blanket `-o tun+ :53/:853/:443` ACCEPTs let ANY app skip fw_OUTPUT/bw_OUTPUT/AFWall (tcp/443 = all HTTPS); they are gone |
| **off-tunnel `:53`/`:853` (ANY uid — incl. netd/NetworkStack)** | **REJECT** — gated by the signed `BLOCK_OFF_TUNNEL_DNS` toggle (Daemon subsection, default ON). Android's probes are `PROTECTED_FROM_VPN`: they bypass VpnService even under Always-on + "Block connections without VPN" (observed live: probe DNS hit the tether server with Mullvad ON and blocking). The REJECT kills them at DNS resolution — the follow-up HTTP probes have no IP to reach — and closes every other off-tunnel DNS/DoT/DoQ leak, v4 and v6. OFF = the client-without-VPN role: the phone's own DNS rides its upstream through the server's whitelist resolver (firewall-shape diff → the daemon clean-restarts) |
| off-tunnel non-DNS (Mullvad's WireGuard handshake, DHCP renewal) | falls through → the OS policy (the VPN's own egress and DHCP are exempt from it) — untouched at our layer |

The off-tunnel lockdown is ALWAYS-ON/static: with `tun0` down, the
phone itself cannot resolve DNS off-tunnel — captive-portal sign-in
and a Mullvad API-IP rotation during the down window need manual or
network-level workarounds. Deliberate fail-closed (see
FIREWALL_DESIGN.md's documented limits). The per-tether-iface v6
OUTPUT REJECTs (section G) remain as belt-and-braces beneath this
chain — same verdict, never reached for :53/:853.

## D. P2P (client ↔ client — the whitelist's early-RETURNs + the confinement's tether↔tether RETURNs)

| AP-isolate | NEW client↔client | ESTABLISHED client↔client |
|---|---|---|
| OFF | **flows** — the whitelist's early-RETURN (installed when `!ap_isolate`) hands it out before the pairs/tail, the confinement's tether↔tether RETURN passes it on | the gen-gated fastpath ACCEPT → the same passthrough |
| ON | **REJECT** — no early-RETURNs, the fail-closed tail | the gen-gated fastpath only shelters conns marked with the CURRENT generation — and with AP-isolate ON no P2P NEW can establish, so no gen-current P2P conn exists; a pre-toggle conn carries a stale gen, misses the fastpath, and re-judges → the tail REJECT |

*The IP whitelist (pairs/cidrs/static grants) is internet-destinations-only — it is never consulted for local tether addresses. AP-isolate ON is absolute; AP-isolate OFF is plain passthrough. The one exception: an intended-ON daemon that DIES — the supervisor tightens the confinement on the death detection, so client↔client drops (as with all other traffic) until the daemon returns.*

## E. USB

| USB toggle | usb0/rndis0/ncm0 |
|---|---|
| ON (configured) | identical to eth0/wlan1: the confinement jumps, the daemon's coverage |
| OFF (not configured) | **TOTAL lockdown** (decided 12-15): the confinement jump exists for every candidate iface regardless of the toggle, and an unconfigured iface's DROP sits FIRST in the chain — before the tunnel RETURN — so nothing flows: no DNS (the REDIRECTs are config-scoped anyway), no tunnel-bound traffic, no P2P, no direct egress, in both conntrack states (the terminal DROP is unconditional — pre-existing flows die with new ones). The INPUT baseline drops its new packets too |
| toggle OFF→ON | pure signed config: the iface set joins the daemon's coverage; no AFWall chore |

## F. The lifecycle invariants (cutting across every row)

- The toggle serialization: one enable/disable transition at a time
  (`toggleBusy` + the 15s failsafe); the signed files stay the
  daemon's only ground truth.
- The single-writer split, taken to its rc8 conclusion: the daemon
  carries EVERYTHING iptables — the whitelist machinery, the
  confinement, and the static INPUT/OUTPUT rulesets — in its own
  restore, always. While the daemon RUNS the supervisor touches
  iptables never: its routine surface (the 30s pass, the state-shaped
  INPUT, the disable-time apply) is deleted, and the supervisor's
  restore was
  the real `iptables-restore --noflush` that the pre-rc4 "restore"
  verb never was (the shell-joined pseudo-command is why the rc3 walk
  found no DNSWL chains at all). The supervisor's ONE remaining write
  is the daemon-down fail-safe (the death-hook, the give-up ladder,
  ACTION_STOP — the confinement tightened for the respawn gap; see the
  layers table and section B).
- The handoff lock (fcntl, both sides): the app's signed write batches
  and the daemon's bootstrap reads serialize on
  `servers/<id>/.handoff.lock` — a config+sig pair spans two renames,
  and a read between them used to fail-close to embedded defaults.
- **The reply anchoring**: the resolver's replies are
  `SO_BINDTODEVICE`'d to the client's tether interface per reply —
  the route follows that interface's own routes, never the main
  table's default — and ACCEPTed in our own `DNSWL_OUTPUT` chain
  (the sport-5353 exemptions — matched **before** the reverse-NAT,
  which runs at nat-POSTROUTING after the filter, so the accept holds
  regardless of the reverse-NAT's fate), so AFWall's rebuild cycles
  are structurally irrelevant to the replies **at the filter**. The
  open rc8-walk question: the entries cycled `[UNREPLIED]` — whether
  the kernel reverse-NATs the listener-sourced sport to `:53` (the
  client's validation pair) is the client-side-of-the-wire question
  the paired `query:`/`reply:` log lines and the conntrack
  reply-counters adjudicate; the python daemon's field observation
  (1.2.8: "the kernel cannot reverse-NAT listener-sourced replies —
  tethered clients drop the martian packet") is the cautionary
  precedent, and a `:53`-sourced variant was tried and REVERTED (its
  `:53` bind broke VPN Hotspot's tether setup with EADDRINUSE). The
  per-network fwmarks stay tracked and logged (`reply anchor: <iface>
  <addr>/<len> fwmark 0x… (netId N, table T, via …)` at every
  bring-up) as the verification points — netd's mark scheme moved
  under the fixed netId-2 guess once already (the rc4 walk's
  "tethering works sometimes").
- **The walk checklist**: the client's connectivity-check domain must
  be whitelisted, or a dual-network client silently routes around the
  tether (its OS marks the tether unvalidated and prefers its own
  radios) — bitten twice (rc2, rc6-era). Check the client's network
  status before blaming the stack.
- The client phone running this app's firewall: the both-ends
  interaction. The constraint was "must not run at all"; the rc8-walk's
  trace narrowed it to its real mechanism — the daemon's inline
  per-tether-iface INPUT rules (`-i <iface> -j DROP`, the
  `build_inbound_baseline_commands` block-drop) sit directly below the
  static chain's ESTABLISHED,RELATED RETURN, so a phone whose UPSTREAM
  iface got tether-classified ate its own inbound DNS replies (server
  sent, client's conntrack even showed the flow established — conntrack
  attaches pre-INPUT — while the socket never saw the reply). The fix:
  the role exclusion (the default-route iface never enters the tether
  set) runs in BOTH config modes — the explicit-config early-return
  used to bypass it — so a client-mode phone with an explicit signed
  config no longer tether-classifies its upstream. The bring-up log
  now carries the determination per iface (`iface verdict:` lines) and
  the consolidated `final tether config:` line (with the teardown
  companion), which is what makes a recurrence walk-diagnosable.
  Server-side walks: rule out the client's app state before touching
  the server's rules.
- The disable-residue sweep: the daemon's own fail_open teardown is the
  normal disable path, but an unclean daemon death on the disable
  transition (the give-up KILL, a wedged teardown) leaves its marked
  inline rules behind — the upstream block-drop among them, with the
  both-ends failure above as the symptom. The supervisor's
  ACTION_DISABLE now runs the marker sweep (filter shared chains, both
  families, guard jumps spared) once the daemon is confirmed down —
  and ONLY there: the crash/death-hook paths deliberately PERSIST the
  fail-closed whitelist judging for the respawn gap. The crash-vs-off
  distinction is the sweep's whole point: sweeping at the death-hook
  would be a fail-open write.
- The disable completes via the daemon's own fail_open teardown plus
  the bounded exit-wait; the INPUT shape is STATIC (the ctorig `:53`
  RETURN is part of the always-on ruleset), so no apply is needed at
  disable — the posture is the static ruleset's, by construction. The
  crash semantics are fail-closed (section B: the persisting REDIRECT
  keeps the clients on the dead `:5353` — no netd fall-open).
- The 30s guard pass: DELETED in the rc8 plan — with the static
  rulesets and the single-writer daemon, there is nothing for it to
  re-assert that the daemon's own watchdog doesn't, and its absence
  closes the rc7 pass-vs-bring-up race class. Every apply the daemon
  performs logs its outcome.
- The stale-iface sweep: config-shape changes leave no orphaned
  per-iface rules behind.
- The 16KB-aligned daemon .so (the installer requirement).
- The fail-safe: an intended-ON daemon death = fail-closed + visible;
  a deliberate OFF = tunnel-only tethering. Neither state leaks the
  tether past the tunnel.

## G. The IPv6 plane (every daemon state, both toggle positions)

v6 is not supported for tethered clients — the entire plane is
fail-closed by construction (`build_ipv6_block_commands`), in BOTH
toggle states. This section was missing from the matrix until the
rc8 audit found it (the blocks always existed in code; the spec
didn't document them).

| packet | verdict | enforced by |
|---|---|---|
| tether client's forwarded v6 (udp/tcp/icmp/ipv6-icmp/sctp) | **REJECT** — top of v6 FORWARD, per tether iface | `build_ipv6_block_commands` (`-I FORWARD 1 -i <iface> -p <proto> -j REJECT`); the v6 confinement jumps sit below — inert for tether v6, the REJECT is the plane |
| tether-facing v6 DNS/DoT egress (:53 udp/tcp, :853 udp/tcp) | **REJECT** — kills hardcoded-v6 resolvers fast (no v6 escape from the whitelist) | the same builder (`-I OUTPUT 1 -o <iface> ...`) |
| DHCPv6 546↔547 | RETURN | the static `DNSWL_INPUT` baseline (both families carry the same shapes — fixture-locked) |
| tether client's v6 DNS queries to the resolver | n/a — the resolver's listener is v4; the client's v6 :53 dies at the REDIRECT's absence + the OUTPUT REJECTs above | — |

Design intent: a v6-enabled tether client must never find a path the
whitelist doesn't judge. Killing v6 outright (REJECT, not DROP — fast
failure, no hang) keeps every client on the v4 whitelist plane. The
client-side consequence is the documented IPv4-VPN edge case
(troubleshooting: a client VPN whose endpoint resolves AAAA dies at
this plane when the daemon is OFF, since the tunnel carries no v6
route — set that client's VPN to IPv4 only).

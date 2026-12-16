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
| the supervisor (app, root) | the DAEMON-DOWN guard posture: `DNSWL_INPUT` (the phone-wide INPUT baseline — state-shaped by the signed toggle: the strict `:5353` shape when ON, the netd-`:53` restore shape when OFF), `DNSWL_OUTPUT` (the tunnel exemptions), `DNSWL_FWD_CONFINE` (the tether confinement) — applied pre-spawn, on the death-hook, at the disable-time, and at teardown; the 30s pass re-asserts it only while the daemon is down, gated off the toggle and the 15s post-spawn settle window | daemon off, app close, AFWall churn |
| the daemon (root) | the whitelist FORWARD machinery: the jump at FORWARD 1, pairs, cidrs, the P2P gate, the fail-closed tail, AP-isolate, tee, connmark generations, IP-hole monitoring — **and, while it runs, the guard chains themselves**: its `--noflush` restore carries `DNSWL_*` + their jumps (single writer — the rc3 field failure was the two processes restoring over the same table) | its own lifecycle (signed config = ground truth) |

## A. The tethered clients (FORWARD)

| daemon | destination | verdict | enforced by |
|---|---|---|---|
| ON (intended) | DNS → the daemon (:5353) | answered | the daemon's listener (INPUT RETURN) |
| ON | the VPN tunnel, whitelisted (pair/cidr) | forwards | the whitelist jump → pairs → `WHITELIST_OK` ACCEPT |
| ON | the VPN tunnel, not whitelisted | REJECT | the fail-closed tail |
| ON | direct egress (rmnet0/wlan0 — bypassing the VPN) | DROP | `DNSWL_FWD_CONFINE` |
| ON | another tethered client (P2P) | ACCEPT **only if** AP-isolate OFF **and** an explicit static-IP holepunch; otherwise REJECT | the `DNSWL_P2P` gate at the top of the whitelist chain |
| OFF (deliberate toggle) | the VPN tunnel | forwards **unfiltered** (the toggle's promise; Mullvad's egress policy governs at the exit) | the confinement's tun RETURN; no whitelist judging |
| OFF | direct egress | DROP | the confinement (identical on/off — the invariant) |
| OFF | another tethered client | AP-isolate OFF → **flows** (strictly the toggle); AP-isolate ON → DROP | the confinement's contents follow the signed flag + the AP-isolate pref |
| OFF | DNS | dead (no :5353 listener) | — |

**The crash window** (intended-ON, daemon dead): the persisting
whitelist rules keep judging — whitelisted destinations still forward,
the tail still rejects the rest → fail-closed, visibly broken → the
alert. The confinement holds throughout; the supervisor's guard pass
and the monitor's death-hook keep the surface exact.

## B. The phone's INPUT (the `DNSWL_INPUT` baseline — state-shaped by the SIGNED toggle)

| packet | ON (flag=on — the daemon carries it) | OFF (flag=off — the deliberate disable) |
|---|---|---|
| lo / ESTABLISHED,RELATED / DHCP | RETURN | RETURN |
| the tether's DNS | udp/tcp **:5353 RETURN → our resolver** (the whitelist-only answers) | udp/tcp **:53 RETURN → netd's proxy** (the unfiltered DNS) |
| the phone's other NEW input | DROP | DROP |

The shape keys on the SIGNED toggle state (`flagOn`), NOT the process
liveness: a crash with intent-ON keeps the strict shape — the DNS dies
*visibly and fail-closed* (netd's `:53` stays closed), never a silent
fail-open to unfiltered DNS. The disable lands the restore shape at
disable-time (the bounded exit-wait + the apply). The lockdown is
maintained in BOTH modes: no tether-iface RETURNs — the clients reach
the phone for DNS/DHCP only; the tether↔tether posture stays the
confinement's business (the AP-isolate toggle), untouched.

## C. The phone's OUTPUT (`DNSWL_OUTPUT` — the tunnel exemptions)

| packet | verdict |
|---|---|
| tunnel-bound 53/853/443 (any uid, incl. the daemon) | ACCEPT at our layer (above AFWall's jump) |
| tunnel-bound, other ports | falls through → AFWall's per-app policy (present) / the OS default (absent) |
| non-tunnel (any uid incl. the daemon) | AFWall's per-app policy (present) / the OS default (absent) — **no uid-0 exemption** |
| the supervisor's own rules | marked (`comment dnswhitelist`), position 1, re-asserted every pass |

## D. P2P (client ↔ client, the `DNSWL_P2P` gate)

| AP-isolate | NEW client↔client | ESTABLISHED client↔client |
|---|---|---|
| OFF | **flows** — the whitelist's early-RETURN hands it out, the confinement's tether↔tether RETURN passes it on (the whitelist never judges local addresses) | the fastpath RETURN → the same passthrough |
| ON | **REJECT** — no early-RETURNs, the fail-closed tail (the FORWARD-2 guard backs the fastpath RETURN) | REJECT |

*The IP whitelist (pairs/cidrs/static grants) is internet-destinations-only — it is never consulted for local tether addresses. AP-isolate ON is absolute; AP-isolate OFF is plain passthrough. The one exception: an intended-ON daemon that DIES — the supervisor tightens the confinement on the death detection, so client↔client drops (as with all other traffic) until the daemon returns.*

## E. USB

| USB toggle | usb0/rndis0 |
|---|---|
| ON (configured) | identical to eth0/wlan1: the confinement jumps, the daemon's coverage |
| OFF (not configured) | **TOTAL lockdown** (decided 12-15): the confinement jump exists for every candidate iface regardless of the toggle, and an unconfigured iface's DROP sits FIRST in the chain — before the tunnel RETURN — so nothing flows: no DNS (the REDIRECTs are config-scoped anyway), no tunnel-bound traffic, no P2P, no direct egress, in both conntrack states (the terminal DROP is unconditional — pre-existing flows die with new ones). The INPUT baseline drops its new packets too |
| toggle OFF→ON | pure signed config: the iface set joins the daemon's coverage; no AFWall chore |

## F. The lifecycle invariants (cutting across every row)

- The toggle serialization: one enable/disable transition at a time
  (`toggleBusy` + the 15s failsafe); the signed files stay the
  daemon's only ground truth.
- The single-writer split: the daemon carries the guard chains in its
  own restore while it runs; the supervisor touches iptables only in
  the daemon-down moments. The supervisor's restore is a real
  `iptables-restore --noflush` (the pre-rc4 "restore" verb never ran a
  real restore — the shell-joined pseudo-command is why the rc3 walk
  found no DNSWL chains at all).
- The handoff lock (fcntl, both sides): the app's signed write batches
  and the daemon's bootstrap reads serialize on
  `servers/<id>/.handoff.lock` — a config+sig pair spans two renames,
  and a read between them used to fail-close to embedded defaults.
- **The reply anchoring**: the resolver's replies are
  `SO_BINDTODEVICE`'d to the client's tether interface per reply —
  the route follows that interface's own routes, never the main
  table's default. The per-network fwmarks stay tracked and logged
  (`reply anchor: <iface> <addr>/<len> fwmark 0x… (netId N, table T,
  via …)` at every bring-up) as the verification points — netd's mark
  scheme moved under the fixed netId-2 guess once already (the rc4
  walk's "tethering works sometimes").
- **The walk checklist**: the client's connectivity-check domain must
  be whitelisted, or a dual-network client silently routes around the
  tether (its OS marks the tether unvalidated and prefers its own
  radios) — bitten twice (rc2, rc6-era). Check the client's network
  status before blaming the stack.
- The disable lands the daemon-down posture at disable-time (the
  bounded exit-wait + the apply): the INPUT restore-shape (netd's
  `:53` flows) arrives at disable, not 30+ seconds later.
- The guard pass (30s, root-gated, daemon-down-only, gated off the
  toggle and the 15s post-spawn settle window) + the monitor's
  death-hook: the surface re-asserted within one cycle of any churn;
  every apply logs its ApplySummary (a transition-only log hid the
  entire rc3 failure spiral).
- The stale-iface sweep: config-shape changes leave no orphaned
  per-iface rules behind.
- The 16KB-aligned daemon .so (the installer requirement).
- The fail-safe: an intended-ON daemon death = fail-closed + visible;
  a deliberate OFF = tunnel-only tethering. Neither state leaks the
  tether past the tunnel.

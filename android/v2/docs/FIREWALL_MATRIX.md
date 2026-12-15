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
| the supervisor (app, root) | `DNSWL_INPUT` (the phone-wide INPUT default-deny), `DNSWL_OUTPUT` (the tunnel exemptions), `DNSWL_FWD_CONFINE` (the tether confinement) | daemon on/off, app close, AFWall churn |
| the daemon | the whitelist FORWARD machinery: the jump at FORWARD 1, pairs, cidrs, the P2P gate, the fail-closed tail, AP-isolate, tee, connmark generations, IP-hole monitoring | its own lifecycle (signed config = ground truth) |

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

## B. The phone's INPUT (the `DNSWL_INPUT` baseline — always on)

| packet | verdict |
|---|---|
| lo / ESTABLISHED,RELATED | RETURN |
| DHCP (67↔68, 546↔547) from anywhere | RETURN |
| tether → the daemon's resolver ports (5353, daemon ON) | RETURN |
| tether → the phone, other ports (NEW) | DROP |
| non-tether → the phone (NEW: ssh, scans…) | DROP |
| the phone's own established sessions | RETURN |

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
| OFF (not configured) | INPUT new → DROP (the baseline); FORWARD → **destination-governed by the whitelist** (the jump matches every source — a usb0 client CAN use whitelisted destinations; the coverage gap is DNS/bootstrap, since the REDIRECTs are config-scoped the daemon never learns its queries). The confinement jumps exist for the CANDIDATE ifaces regardless, so tunnel-bound usb0 traffic still confines to the tunnel; the daemon never serves usb0's DNS, so nothing bootstraps |
| toggle OFF→ON | pure signed config: the iface set joins the daemon's coverage; no AFWall chore |

## F. The lifecycle invariants (cutting across every row)

- The toggle serialization: one enable/disable transition at a time
  (`toggleBusy` + the 15s failsafe); the signed files stay the
  daemon's only ground truth.
- The guard pass (30s, root-gated) + the monitor's death-hook: the
  surface re-asserted within one cycle of any churn.
- The stale-iface sweep: config-shape changes leave no orphaned
  per-iface rules behind.
- The 16KB-aligned daemon .so (the installer requirement).
- The fail-safe: an intended-ON daemon death = fail-closed + visible;
  a deliberate OFF = tunnel-only tethering. Neither state leaks the
  tether past the tunnel.

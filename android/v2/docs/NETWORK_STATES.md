# The network diagrams, per toggle state

Generated from the rc8 fail-closed audit (spec ↔ code cross-check):
every block shown here is verified against the enforcing code, with
the code location annotated. The behavioral spec is
`FIREWALL_MATRIX.md`; this file is the packet-path view of the same
truth. When behavior and these diagrams disagree, one of them is a
bug — fix both.

The toggles:

| toggle | where | values |
|---|---|---|
| the daemon flag (signed) | Settings, biometric-gated | ON / OFF (+ the daemon-dead fail-safe states) |
| AP isolation | Settings, signed config | OFF (default) / ON |
| USB tethering | Settings, signed config | OFF (default) / ON |

---

## State 1 — whitelist ON, AP-isolate OFF, USB off (default serving)

```
tether client (wlan1)
  │
  ├─ DNS :53 ─▶ nat PREROUTING: REDIRECT :53→:5353 (per tether iface)
  │    └─▶ INPUT: DNSWL_INPUT :5353 RETURN (static)
  │         └─ inline: ctstate DNAT :5353 ACCEPT ─▶ resolver
  │              ├─ whitelist judge ─ non-whitelisted: REFUSED (fail-closed DNS)
  │              ├─ whitelisted: upstream DoT :853 ─▶ DNSWL_OUTPUT -o tun+ ACCEPT
  │              │    ─▶ tun0 ─▶ VPN ─▶ answer ─▶ pair learned
  │              │    └─ [pair-arm gate: reply holds ≤250ms until the allow rule arms]
  │              └─ reply: SO_BINDTODEVICE=wlan1, sport 5353
  │                   ─▶ OUTPUT: DNSWL_OUTPUT sport-5353 ACCEPT (above AFWall) ✓
  │
  └─ IP packet ─▶ FORWARD (v4):
       1  -j WHITELIST (daemon)
          ├─ connmark fastpath (gen-gated ESTABLISHED) → ACCEPT
          ├─ WHITELIST-2+: learned pairs → WHITELIST_OK → ACCEPT
          ├─ static-IP grants (ipset, tcp/udp) → ACCEPT
          ├─ P2P early-RETURNs (AP-isolate OFF) → client↔client flows
          ├─ subnet :53 → CONNMARK_OK;  DoT :853 → NFLOG+REJECT
          └─ tail: TEE mirror + REJECT (icmp-port-unreachable)
       2  (no AP-isolate guard — toggle OFF)
       3  -j DNSWL_FWD_CONFINE (-i wlan1):
            ├─ -o tun+      → RETURN ─▶ VPN Hotspot masquerade ─▶ tun0 ✓
            ├─ -o wlan1     → RETURN (tether↔tether, same toggle) ✓
            └─ DROP         (direct egress wlan0/rmnet0 ✗ — never leaks)
```

Enforced by: `daemon_loop.rs` bring-up stream (`iptables.rs` builders:
`connmark_fastpath_rule`, `ipset_rule_specs`, `client_to_client_returns`,
`subnet_dns_rules`, `dot_rules`, `tail_rules`), `DnswlFirewall.kt`
(`confinementRules`, `outputRules`), the pair-arm gate
(`wait_for_pair_arms`, `PAIR_ARM_WAIT_MS`).

## State 2 — AP-isolate ON (delta from state 1)

```
FORWARD (v4):
  1  -j WHITELIST:
       (the P2P early-RETURNs are ABSENT — client↔client falls to the tail)
       └─ tail REJECT ← client↔client dies here
  2  -i wlan1 -o wlan1 REJECT (icmp-port-unreachable)   ← the AP-isolate guard
  3  DNSWL_FWD_CONFINE: (no tether↔tether RETURN — same toggle)
       ├─ -o tun+ → RETURN ✓   └─ DROP (incl. client↔client remnants)
```

Isolation is absolute: no NEW client↔client path exists in any chain;
the gen-gated fastpath shelters no P2P conn (none can establish).
Enforced by: `build_ap_isolate_commands` (FORWARD 2), the
`!ap_isolate` gates in `client_to_client_returns` and
`confinementRules`.

## State 3 — whitelist OFF (deliberate toggle)

```
client DNS :53 ─▶ netd DNAT ─▶ INPUT: DNSWL_INPUT --ctorigdstport 53 RETURN
     ─▶ netd's proxy ─▶ the phone's resolvers (UNFILTERED answers) ✓
client IP ─▶ FORWARD (v4): no whitelist machinery (fail_open swept;
     the supervisor's disable-residue sweep backstops an unclean death)
     DNSWL_FWD_CONFINE (-i wlan1; loose iff AP-isolate OFF):
        ├─ -o tun+  → RETURN ─▶ tun0 ✓ (unfiltered — the VPN's egress
        │             policy governs at the exit)
        ├─ -o wlan1 → RETURN (P2P) — only when AP-isolate OFF
        └─ DROP (direct egress ✗ — the OFF invariant)
phone INPUT: static lockdown; :5353 RETURN → dead listener (fail-closed
     fall-through — the socket layer answers ICMP-unreachable)
```

The OFF promise: tunnel-only tethering. Enforced by the static
rulesets (which never change) + the confinement's state-driven
contents (`flagOn=false` keeps the loose form when isolate is OFF).

## State 4 — daemon dead with intent-ON (crash / respawn gap)

```
clean restart lane (config/subnet change):
  FORWARD 1: -s <subnet> DROP   ← the restart window, armed at teardown,
                                  removed by the next bring-up's LAST op
                                  (re-SYNs judged by the fresh rules)
crash lane (no teardown ran):
  every kernel rule persists (fail_closed posture: the WHITELIST chain
  = block-all REJECT tail, the FORWARD jump stays) + the death-hook
  fail-safe TIGHTENS the confinement (P2P drops even if isolate OFF)
both lanes:
  INPUT static unchanged; the persisting REDIRECT keeps :53 → dead
  :5353 → DNS dies VISIBLY — fail-closed, never a silent fail-open
```

Enforced by: `RestartLane` (`teardown_firewall_lane`),
`build_restart_window_drops` / `build_restart_window_removal`, the
supervisor's death-hook fail-safe apply, the disable-residue sweep
(`DnswlFirewall.sweepDisableResidue` — disable path ONLY).

## State 5 — the IPv6 plane (every state, both toggle positions)

```
tether client v6 packet ─▶ FORWARD (v6):
     -i <tether> -p <udp|tcp|icmp|ipv6-icmp|sctp> REJECT   ← top of v6 FORWARD
     (the v6 confinement jumps sit below — inert; the REJECT is the plane)
tether-facing v6 DNS/DoT egress ─▶ OUTPUT (v6): -o <tether> :53/:853 REJECT
     (hardcoded-v6 resolvers die fast — no v6 escape from the whitelist)
DHCPv6 546↔547: the static INPUT's RETURNs — the ONLY v6 pass
```

Enforced by: `build_ipv6_block_commands`. See `FIREWALL_MATRIX.md`
section G (added by the rc8 audit — the blocks always existed; the
spec hadn't documented them).

## State 6 — USB tethering (delta, composes with states 1-5)

```
USB toggle ON:  usb0/rndis0/ncm0 join the configured set:
                  the REDIRECTs, the confinement's RETURNs, the INPUT
                  baseline scoping, the daemon's coverage — identical
                  to wlan1/eth0
USB toggle OFF: row E — a plugged-but-unconfigured candidate keeps its
                  confinement jump with the DROP FIRST in its chain
                  (before the tunnel RETURN): total lockdown, both
                  conntrack states, in EVERY daemon state
```

Enforced by: `confinementJumps()` (the constant candidate set) +
`confinementRules`' unconfigured-first DROPs; the sections list is
fixture-locked (`guard_mirror.spec [candidates]`).

## The fail-safe cross-table

| state | tether egress | tether↔tether | tether DNS | phone INPUT |
|---|---|---|---|---|
| ON, isolate OFF | tunnel-only, whitelist-judged | flows | the whitelist resolver | locked (static) |
| ON, isolate ON | tunnel-only, whitelist-judged | REJECT | the whitelist resolver | locked (static) |
| OFF, isolate OFF | tunnel-only, unfiltered | flows | netd's proxy (unfiltered) | locked (static) |
| OFF, isolate ON | tunnel-only, unfiltered | DROP | netd's proxy | locked (static) |
| dead, intent-ON | DROP (fail-closed, visible) | DROP | dead (persisting REDIRECT) | locked (static) |

The invariant that cuts across every row: **neither state leaks the
tether past the tunnel**, and the phone's INPUT stays locked down in
every state (the static baseline keys on nothing).

## The topology note: the route table decides the roles, never the name

The diagrams say "wlan1 (the AP)" and "rmnet0/wlan0 (the uplink)" —
those numbers are the test device's fact, not the code's assumption.
The code decides upstream-vs-tether from the routing table
(`detect_upstream_iface` = the default route's device) and excludes
that iface from the tether set in BOTH config modes — explicit
subnets included (`c766964`; the unit tests pin it as
`topology_*` in `tests/config.rs`, and `tests/iptables.rs` asserts
the emitted tether-plane commands never name the uplink).

Consequences worth pinning:

- The canonical two-wlan topology (wlan0 = the station, wlan1 = the
  AP) works because wlan0 is the default route, not because of its
  name — the inverted numbering (wlan1 upstream, wlan0 AP) resolves
  the same way.
- A wired variant (a USB-ethernet dongle as eth0 upstream, an eth1
  tether) reverses eth0's config classification by construction: the
  route check removes eth0 from the tether set despite its config
  membership, and **eth1 must be added** to the signed config's
  `TETHER_INTERFACES` — and, for the row-E lockdown, to the candidate
  set (`guard_mirror.spec [candidates]`, both sides) — otherwise an
  eth1 tether client has no confinement (a fail-open hole in the OFF
  posture).
- Devices whose AP iface is named outside the candidate set (`ap0`,
  `swlan0`) need the name added to the config; the live harness
  (`harness_live.sh`) fails loudly with that guidance.

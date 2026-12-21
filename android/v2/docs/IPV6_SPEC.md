# The IPv6 spec — the capability ladder and the v6 whitelist plane

The spec for tether-client IPv6 support. Written against the
implementation as it lands: each section cites the enforcing code,
and the stage statuses below track what exists today. The invariant
that governs every design decision: **a v6-enabled client must never
find a path the whitelist doesn't judge — any missing leg falls back
to today's fail-closed REJECT plane, never to a silent gap.**

## The ladder (the only gate is reality — no config toggle)

```
v6 ENABLED (per tether iface)  ⟺  the tunnel/upstream side has a GLOBAL v6
                               AND that tether iface has a GLOBAL v6
v6 DISABLED (otherwise)        ⟺  today's plane, byte-identical:
                                   AAAA stripped from answers,
                                   v6 FORWARD REJECT (all protos),
                                   v6 DNS/DoT egress REJECT
```

- The gate is a function of what the routing tables advertise —
  re-evaluated at every bring-up and by the watchdog; a tunnel losing
  its v6 route mid-run snaps the plane back to REJECT (fail-closed,
  logged).
- Per-iface: a v6-capable wlan1 beside a v6-less usb0 enables the
  plane for wlan1 only.
- Enforcing code: `config.rs::v6_plane_verdict` (pure),
  `iface_has_global_v6` (the per-iface leg),
  `v6_default_route_ifaces`/`parse_default_v6_route_ifaces` (the
  tunnel leg), `log_v6_plane` (the bring-up verdict lines).
- **Open item for the forward stage**: the tunnel-leg detection is
  route-table-based (a default v6 route on a non-tether iface). A
  phone whose UPSTREAM carries v6 while its VPN tunnel does not would
  satisfy this check but blackhole tether v6 inside the tunnel — the
  forward stage must tighten the detection to the VPN's own iface (or
  verify the tunnel's v6 route) before arming the plane.

## Stage statuses

| stage | scope | status |
|---|---|---|
| 1 | detection + the bring-up verdict lines (logging only; the REJECT plane governs) | **landed** (`log_v6_plane`, the parser/verdict tests) |
| 2 | the grammar (`valid_ipv6`, `valid_ipv6_or_cidr`) + AAAA wire extraction | spec'd, not started |
| 3 | the conditional FORWARD plane: the v6 WHITELIST chain (the mirrored shapes), the per-iface demotion of `build_ipv6_block_commands`, the watchdog snap-back, pipeline v6 pair learning | spec'd, not started |
| 4 | the v6 DNS transport: the resolver's v6 bind + the delivery probe + the per-iface AAAA policy | spec'd, not started |
| 5 | docs (this file's forward sections become as-built; matrix §G; NETWORK_STATES state 5; README) | partial (this skeleton) |
| 6 | the redteam V1 probes (v6 whitelisted forwards / v6 non-whitelisted REJECTs) | device-walk items |

## The DNS plane (stages 2+4)

- **AAAA answers**: `strip_aaaa_answers` runs today on every answer
  (the IPv4-only firewall). Under an ENABLED iface, the AAAA records
  are kept and their addresses feed the v6 pair learn; under a
  DISABLED iface, stripping continues. The policy is per-iface: the
  reply-anchor `iface_map` already knows each client's tether iface,
  so a v6-less usb0's clients get stripped AAAAs while wlan1 serves
  v6.
- **Per-client v6 pairs require v6-transport queries**: the resolver
  learns the CLIENT's v6 source from the query itself. A
  v4-transport query carries no v6 source, so its AAAAs stay stripped
  even on an enabled iface (fail-closed honesty — no client v6 source,
  no pair to write).
- **Delivery** (the client's v6 `:53` → the resolver), in preference
  order: (a) ip6tables nat REDIRECT (NAT66 — kernel-dependent,
  feature-probed at bring-up like `xt_comment`, outcome logged),
  (b) DNAT to the resolver's v6 listener address, (c) binding the
  resolver on the gateway's v6 :53 — rejected as primary (the
  EADDRINUSE-with-netd precedent killed the :53-bind experiment once).
- The static INPUT baseline already carries the v6 shapes (the :5353
  RETURNs, the ctorig :53, DHCPv6 546/547) — both families share the
  fixture-locked rule list; nothing new needed there.

## The FORWARD plane (stage 3)

The v6 WHITELIST chain mirrors v4 semantics 1:1:

- gen-gated connmark fastpath (CONNMARK is family-agnostic — the
  generation scheme carries),
- v6 pairs → `WHITELIST_OK` (the pair-learn's `valid_ipv4` checks
  become family-routed; v6 validation via the new grammar),
- the P2P early-RETURNs (the same AP-isolate toggle),
- the DoT v6 :853 in-chain REJECT (NFLOG, the v6 cousin of
  `dot_rules`),
- the terminal REJECT tail.

The blanket v6 FORWARD REJECT demotes into this structure per-iface;
on capability loss it snaps back (watchdog re-detection).

## What never changes (any stage)

- direct v6 egress → the confinement terminal DROP (the invariant),
- non-whitelisted v6 → the tail,
- the phone's INPUT lockdown (the static baseline keys on nothing),
- DHCPv6 546/547 — the only always-pass.

## The client-side edge case (documented behavior, not a bug)

A tether client's VPN whose endpoint resolves AAAA (Mullvad auto-v6)
dies at this plane when it is DISABLED — the tunnel carries no v6
route. The README's troubleshooting row: set that client's VPN to
IPv4-only. Under an ENABLED plane the v6 VPN subject to the whitelist
(forwards only if its endpoint is whitelisted).

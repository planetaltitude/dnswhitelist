# The mirror-lock fixture: the single source of truth for the STATIC
# guard rulesets shared by the daemon (Rust) and the app (Kotlin).
#
#   - [input]  must equal daemon's `guard_input_rules()` AND the app's
#              `DnswlFirewall.inputRules()`.
#   - [output] must equal daemon's `guard_output_rules()` AND the
#              app's `DnswlFirewall.outputRules()`.
#
# One rule per line, whitespace-tokenized; `#` starts a comment. If
# either side's builder drifts from this file, THAT side's suite
# fails. Edit this file ONLY when both sides are meant to change
# together — never to silence one side.
#
# [candidates] locks the confinement-jump iface set the same way (the
# daemon's TETHER_CANDIDATES and the app's
# DeviceStore.CANDIDATE_TETHER_INTERFACES).

[input]
-i lo -j RETURN
-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
-p udp --sport 67 --dport 68 -j RETURN
-p udp --sport 68 --dport 67 -j RETURN
-p udp --sport 546 --dport 547 -j RETURN
-p udp --sport 547 --dport 546 -j RETURN
-p udp --dport 5353 -j RETURN
-p tcp --dport 5353 -j RETURN
-m conntrack --ctorigdstport 53 -j RETURN
-j DROP

[output]
# The static OUTPUT shape (v4 AND v6 — both families restore the same
# stream):
#   lo            RETURN — netd's local proxy/IPC untouched
#   tunnel egress — uid-0 ONLY (the daemon): the previous all-UID
#                   ACCEPTs let any app bypass fw_OUTPUT/bw_OUTPUT/
#                   AFWall for :53/:853/:443 over tun+ — tcp/443 is
#                   gone entirely (the daemon never uses it)
#   :5353 replies — uid-0 (UDP) / ESTABLISHED,RELATED (TCP). The split
#                   is deliberate: xt_owner evaluates FALSE for TCP
#                   server-side SYN-ACK (TCP_NEW_SYN_RECV) and
#                   TIME_WAIT packets (sk_socket == NULL in
#                   owner_mt()), so a uid-0 TCP rule would blackhole
#                   every TCP DNS reply under AFWall — conntrack
#                   matches kernel-generated segments; outbound NEW
#                   TCP from an app's sport-5353 socket stays governed
#   non-tunnel    -o tun+ RETURN hands everything else DOWN to
#                   netd/AFWall/OS policy (no bypass)
#   off-tunnel    :53/:853 REJECT (v4+v6, ANY uid incl. netd/
#                   NetworkStack) — kills the PROTECTED_FROM_VPN
#                   connectivity-probe DNS and every other off-tunnel
#                   DNS/DoT/DoQ leak BEFORE it hits the wire (Mullvad
#                   "block connections without VPN" does not stop
#                   netd's own protected probes). Always-on/static:
#                   captive-portal sign-in and a Mullvad API-IP
#                   rotation while tun0 is down need manual/network
#                   workarounds — deliberate fail-closed (the
#                   documented limit, FIREWALL_DESIGN.md)
-o lo -j RETURN
-o tun+ -m owner --uid-owner 0 -p udp --dport 53 -j ACCEPT
-o tun+ -m owner --uid-owner 0 -p tcp --dport 53 -j ACCEPT
-o tun+ -m owner --uid-owner 0 -p tcp --dport 853 -j ACCEPT
-m owner --uid-owner 0 -p udp --sport 5353 -j ACCEPT
-m conntrack --ctstate ESTABLISHED,RELATED -p tcp --sport 5353 -j ACCEPT
-o tun+ -j RETURN
-p udp --dport 53 -j REJECT
-p tcp --dport 53 -j REJECT
-p tcp --dport 853 -j REJECT
-p udp --dport 853 -j REJECT

[candidates]
# The confinement-jump iface set: EVERY tether-capable candidate,
# toggle-independent (row E — an unconfigured-but-plugged iface is
# LOCKED DOWN, never unruled). Must equal the daemon's
# `TETHER_CANDIDATES` AND the app's
# `DeviceStore.CANDIDATE_TETHER_INTERFACES`.
wlan1
eth0
usb0
rndis0
ncm0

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
-o tun+ -p udp --dport 53 -j ACCEPT
-o tun+ -p tcp --dport 53 -j ACCEPT
-o tun+ -p tcp --dport 853 -j ACCEPT
-o tun+ -p tcp --dport 443 -j ACCEPT
-p udp --sport 5353 -j ACCEPT
-p tcp --sport 5353 -j ACCEPT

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

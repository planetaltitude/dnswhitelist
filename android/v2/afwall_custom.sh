# AFWall+ custom script (Preferences -> "Custom script") — OPTIONAL as
# of the app-managed-firewall release: the supervisor now applies the
# INPUT default-deny and the tunnel exemptions itself (DNSWL_INPUT /
# DNSWL_OUTPUT), so a stock AFWall+ (default-deny + per-app OUTPUT
# policy) needs no custom script. Keep this file for users who want the
# daemon-down FORWARD drops (see the dead-rule note at the bottom) or
# as the legacy-setup reference; the app's own rules coexist with these.
#
# Rule order matters:
# - The three `-I afwall 2 ...` inserts stack deliberately: tun+ DNS (53)
#   ends up above tcp/853 and tcp/443, all above AFWall's own afwall rules.
# - `eth0`/`wlan1` are the tether interfaces (VPN Hotspot); keep them in
#   sync with TETHER_INTERFACES in the app's config if those ever change.
#   The optional USB tether ifaces (usb0/rndis0 — Settings toggle, OFF by
#   default) appear below ONLY as commented-out lines: uncomment them when
#   the app's "USB tethering" toggle is on.
# - The daemon inserts its own tether-INPUT baseline at INPUT 1, above the
#   afwall-input jump, so ordering there is deterministic regardless of
#   AFWall drift (see v2/docs/APK_SCOPE_v2.md section 5).

$IPTABLES -I INPUT 1 -j afwall-input
$IPTABLES -A afwall-input -i lo -j RETURN
$IPTABLES -A afwall-input -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
$IPTABLES -A afwall-input -p udp --sport 67 --dport 68 -j RETURN
$IPTABLES -A afwall-input -p udp --sport 68 --dport 67 -j RETURN
$IPTABLES -A afwall-input -p udp --sport 546 --dport 547 -j RETURN
$IPTABLES -A afwall-input -p udp --sport 547 --dport 546 -j RETURN
$IPTABLES -A afwall-input -i eth0 -j RETURN
$IPTABLES -A afwall-input -i wlan1 -j RETURN
# USB tethering (Settings toggle, default OFF) — uncomment BOTH lines when
# the toggle is on; the daemon then covers usb0/rndis0 at INPUT 1 and these
# RETURNs are belt-and-braces for daemon-down moments. Keep them commented
# while the toggle is off: a RETURN here would wave rogue USB-gadget traffic
# past the NEW drop below.
# $IPTABLES -A afwall-input -i usb0 -j RETURN
# $IPTABLES -A afwall-input -i rndis0 -j RETURN
$IPTABLES -A afwall-input -m conntrack --ctstate NEW -j DROP
$IPTABLES -I afwall 1 -o tun+ -p udp --dport 53 -j RETURN
$IPTABLES -I afwall 2 -o tun+ -p tcp --dport 53 -j RETURN
$IPTABLES -I afwall 2 -o tun+ -p tcp --dport 853 -j RETURN
$IPTABLES -I afwall 2 -o tun+ -p tcp --dport 443 -j RETURN
$IPTABLES -I FORWARD 2 -i wlan1 -j DROP
$IPTABLES -I FORWARD 2 -i eth0 -j DROP
# USB tethering (Settings toggle, default OFF) — uncomment when the toggle
# is on: keeps USB clients off the LAN/mobile uplink by default; VPN
# Hotspot's own accepts (inserted at FORWARD 1) ride above.
# $IPTABLES -I FORWARD 2 -i usb0 -j DROP
# $IPTABLES -I FORWARD 2 -i rndis0 -j DROP
$IPTABLES -A afwall-input -j DROP

# AFWall+ custom script (Preferences -> "Custom script") for the
# dnswhitelist v2 setup. Paste the verbatim rules below into the AFWall+
# custom-script box on every new install; keep this file as the canonical
# copy so edits are diffable here.
#
# Rule order matters:
# - The three `-I afwall 2 ...` inserts stack deliberately: tun+ DNS (53)
#   ends up above tcp/853 and tcp/443, all above AFWall's own afwall rules.
# - `eth0`/`wlan1` are the tether interfaces (VPN Hotspot); keep them in
#   sync with TETHER_INTERFACES in the app's config if those ever change.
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
$IPTABLES -A afwall-input -m conntrack --ctstate NEW -j DROP
$IPTABLES -I afwall 1 -o tun+ -p udp --dport 53 -j RETURN
$IPTABLES -I afwall 2 -o tun+ -p tcp --dport 53 -j RETURN
$IPTABLES -I afwall 2 -o tun+ -p tcp --dport 853 -j RETURN
$IPTABLES -I afwall 2 -o tun+ -p tcp --dport 443 -j RETURN
$IPTABLES -I FORWARD 2 -i wlan1 -j DROP
$IPTABLES -I FORWARD 2 -i eth0 -j DROP
$IPTABLES -A afwall-input -j DROP

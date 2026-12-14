#!/bin/sh
# Tether DNS diagnosis — one run, one verdict per hypothesis.
# Root required (su). Run while the hotspot/tether is UP and a client is
# available, ideally right after a failing DNS query from that client.
#
# Verdicts map to the two deterministic drop points:
#   drop point 1 — raw-table stale gateway (config/subnet problem)
#   drop point 2 — tether-INPUT baseline drops a displaced foreign DNAT
#                  (vpnhotspot position war; policy: fail-closed)
#
# Note: interfaces are FIXED names wlan1/eth0 (plus usb0/rndis0 when the
# app's USB-tethering toggle is on); this script surfaces the
# REAL interface names on the device in case the hotspot is elsewhere.
set -x
LOGS=$(ls -d /data/data/dev.dnswhitelist.app/files/devices/*/logs 2>/dev/null | head -1)
CFG=/data/data/dev.dnswhitelist.app/files/daemon_config.json

echo "=== 1. live daemon config: TETHER_INTERFACES covers the hotspot iface? ==="
cat "$CFG" 2>/dev/null | tr -d '\0' | head -5

echo "=== 2. which interface actually holds the hotspot subnet? ==="
ip -4 addr show 2>/dev/null | tr -d '\0' | grep -E "^[0-9]+: |inet " | head -12

echo "=== 3. daemon log: detection lines ==="
grep -aE "detected .* subnet|has no IPv4|has multiple addresses|tether: |explicit TETHER_SUBNETS|restarting" \
    "$LOGS/daemon.log" 2>/dev/null | tail -8

echo "=== 4. nat PREROUTING: FIRST :53 rule per iface — ours (REDIRECT) or vpnhotspot (DNAT 38220)? ==="
iptables -w 5 -t nat -S PREROUTING 2>/dev/null | tr -d '\0' | grep -n "dport 53\|WHITELIST_NAT" | head -8

echo "=== 5. last drop decisions in the daemon log (drop-point discriminator) ==="
grep -a "Raw block" "$LOGS/daemon.log" 2>/dev/null | tail -6
# stale gateway  => drop point 1 (config/subnet)
# 127.0.0.1:38220 or silence with client queries failing => drop point 2

echo "=== 6. tether-INPUT baseline present per iface? ==="
iptables -w 5 -S INPUT 2>/dev/null | tr -d '\0' | grep -E "wlan1|eth0|usb0|rndis0|WHITELIST_IN" | head -8

echo "=== 7. FORWARD jump: ours at position 1? ==="
iptables -w 5 -S FORWARD 2>/dev/null | tr -d '\0' | head -6

echo "=== 8. watchdog recovery evidence (displacement events) ==="
grep -acE "Re-asserting" "$LOGS/daemon.log" 2>/dev/null
grep -aE "Re-asserting" "$LOGS/daemon.log" 2>/dev/null | tail -4

echo "=== 9. from a tether CLIENT (run on the client, not here): ==="
echo "    nslookup <whitelisted-domain>   -> expect real IPs + '[.] Matched' in the log"
echo "    dig @8.8.8.8 example.com        -> expect timeout + '[-] Raw block' in the log"

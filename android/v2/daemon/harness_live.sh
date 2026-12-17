#!/bin/sh
# Live on-device parity harness for the Rust daemon.
# REQUIRES: no python daemon running (stop it first), tether client ready.
# Usage: su -c "sh harness_live.sh <client-ready-yes>"
set -x
PY=/data/data/com.termux/files/usr/bin/python
D=/data/data/com.termux/files/home/dnswhitelist/android/v2/daemon
BIN=$D/target/aarch64-linux-android/release/dns_whitelist_daemon
STATE=/data/local/tmp/dnswhitelist-harness-state
HANDOFF=/data/data/com.termux/files/home/tmp/harness-handoff

# 0. confirm the python daemon is NOT running
pgrep -f dns_whitelist_daemon_android && { echo "STOP the python daemon first"; exit 1; }

# 1. build a harness config (v2 section; group-1 NFLOG; harness dirs)
mkdir -p "$STATE" "$HANDOFF"
cat > "$D/harness_config.json" <<CFG
{
  "dns_whitelist_daemon": {
    "TETHER_INTERFACES": ["wlan1", "eth0", "usb0", "rndis0"],
    "TETHER_SUBNETS": [],
    "PROXY_LISTEN_PORT": 5353,
    "UPSTREAM_DNS": "10.64.0.1",
    "MAX_ENTRIES": 500,
    "WHITELIST_CHAIN": "WHITELIST",
    "MAIN_CHAIN": "FORWARD",
    "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan", "afwall-tether", "afwall-wifi-postcustom"],
    "AP_ISOLATE": true,
    "HANDOFF_DIR": "$HANDOFF",
    "STATE_DIR": "$STATE"
  }
}
CFG

# 2. create an UNSIGNED (unpaired) handoff → daemon must serve EMPTY
echo "" > "$HANDOFF/whitelist"
rm -f "$HANDOFF/whitelist.sig"

# 3. run the daemon; capture log
rm -f /data/local/tmp/harness.log
setsid nohup su -c "$BIN $D/harness_config.json" >/data/local/tmp/harness.log 2>&1 < /dev/null &
sleep 4
grep -E "listening|whitelist|unpaired|FORWARD" /data/local/tmp/harness.log | tr -d '\0' | head -6

echo "--- topology assertions (the route table decides the roles, never the name) ---"
UP_IFACE=$(ip route show default 2>/dev/null | head -1 | awk '{print $5}')
echo "upstream iface (default route): ${UP_IFACE:-NONE}"
for t in wlan1 eth0 usb0 rndis0 ncm0; do
  if [ "$UP_IFACE" = "$t" ]; then
    echo "[!] $UP_IFACE is BOTH the default route AND a tether candidate — the role"
    echo "    exclusion drops it from the tether set (the client-side role; c766964)."
  fi
done
ip link show wlan1 >/dev/null 2>&1 || \
  echo "[!] no wlan1 on this device — if the AP is named differently (ap0/swlan0), add the name to the signed config's TETHER_INTERFACES (it is outside the candidate set: no confinement, no REDIRECT)"
ip -6 addr show 2>/dev/null | grep inet6 | grep -v fe80 >/dev/null 2>&1 && \
  echo "v6: a global v6 address exists on some iface (see the per-iface verdicts below)" || \
  echo "v6: no global v6 anywhere — the v6 plane stays disabled (the fail-closed REJECT posture)"
grep -E "upstream iface|iface verdict|v6 plane|final tether config|iface families" /data/local/tmp/harness.log | tr -d '\0' || true

echo "--- now resolve from the tether client (should FAIL: unpaired/empty) ---"
echo "--- then: harness stage 2 signs a whitelist (needs the app; for now use)
--- kill the daemon and check teardown:"
su -c "pkill -f dns_whitelist_daemon$ "
sleep 3
grep -E "Tearing|Stopped" /data/local/tmp/harness.log | tr -d '\0'
echo "--- firewall residue check:"
iptables -w 5 -S WHITELIST 2>/dev/null | head -2 || echo "(chain gone: clean teardown)"

# --- NFLOG tap canary: prefixed rules MUST produce prefixed log lines ---
# The (2026-12-10) (?) regression shipped because the daemon never claimed
# the group-1 instance peer (no NFULNL_CFG_CMD) and a foreign config
# (netd's tether accounting) delivered prefix-less frames. Generate one
# blocked flow against a live daemon and require a non-(?) tap name.
echo "--- NFLOG canary (needs a signed whitelist + live tether client):"
# 1. the rules must carry prefixes (cheap, local):
BAD_RULES=$(iptables -w 5 -S 2>/dev/null | grep "nflog-group 1" | grep -cv "nflog-prefix")
[ "$BAD_RULES" = "0" ] && echo "[OK] every group-1 NFLOG rule carries a prefix" \
                       || echo "[FAIL] $BAD_RULES group-1 NFLOG rule(s) lack --nflog-prefix"
# 2. the frames must too (end-to-end): from the CLIENT, hit a blocked IP,
#    then require a non-(?) Raw-block line newer than the run start.
#    (manual step — needs client cooperation; grep after the probe:
#    tail daemon.log | grep -E "Raw block \((raw53|dot853|tail|in)\)"

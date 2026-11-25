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
    "TETHER_INTERFACES": ["wlan1", "eth0"],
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

echo "--- now resolve from the tether client (should FAIL: unpaired/empty) ---"
echo "--- then: harness stage 2 signs a whitelist (needs the app; for now use)
--- kill the daemon and check teardown:"
su -c "pkill -f dns_whitelist_daemon$ "
sleep 3
grep -E "Tearing|Stopped" /data/local/tmp/harness.log | tr -d '\0'
echo "--- firewall residue check:"
iptables -w 5 -S WHITELIST 2>/dev/null | head -2 || echo "(chain gone: clean teardown)"

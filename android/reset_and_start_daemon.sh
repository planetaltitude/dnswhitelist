#!/system/bin/sh
# reset_and_start_daemon.sh — one-shot root setup for the Android DNS
# whitelist daemon: kill stale instances, purge duplicate rules, start the
# daemon as root.
#
# Run from Termux AS ROOT (script refuses to run unprivileged):
#   su -c "sh ~/dnswhitelist/android/reset_and_start_daemon.sh"
#
# Root check: the daemon MUST run as root (non-root runs cause -C checks to
# fail, watchdog re-adds, and rule duplication; SO_MARK is also unavailable
# so tether replies EPERM).

BASE=/data/data/com.termux/files/home/dnswhitelist/android

# --- root check: hard fail with instructions (no self-elevation) ---
if [ "$(id -u)" != "0" ]; then
  echo "[!] Not root. Run it as:" >&2
  echo "    su -c \"sh $BASE/reset_and_start_daemon.sh\"" >&2
  exit 1
fi

IPTV=iptables
IPTV6=ip6tables

echo "[*] Killing stale daemon instances..."
pkill -f dns_whitelist_daemon_android.py 2>/dev/null
sleep 3

# Re-kill via kill (pkill may not match root processes from a non-root shell).
# Also kill any stale NFLOG test consumers (nflog_live.py etc.) — they bind
# NFLOG group 1 and would silently steal every raw-block event from the
# daemon's own consumer.
for p in $(ls /proc | grep -E '^[0-9]+$'); do
  cmd=$(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
  case "$cmd" in
    *usr/bin/python*dns_whitelist_daemon*) kill -9 $p 2>/dev/null ;;
    *python*nflog*) kill -9 $p 2>/dev/null ;;
  esac
done
sleep 2

echo "[*] Purging duplicate managed rules (bounded loops)..."
for i in $(seq 1 60); do
  $IPTV -D FORWARD -j WHITELIST 2>/dev/null
  $IPTV -t nat -D PREROUTING -i wlan1 -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null
  $IPTV -t nat -D PREROUTING -i wlan1 -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null
  $IPTV -t nat -D PREROUTING -i eth0  -p udp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null
  $IPTV -t nat -D PREROUTING -i eth0  -p tcp --dport 53 -j REDIRECT --to-ports 5353 2>/dev/null
  $IPTV -D INPUT -i wlan1 -j DROP 2>/dev/null
  $IPTV -D INPUT -i eth0  -j DROP 2>/dev/null
  $IPTV -D INPUT -i wlan1 -m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-group 1 2>/dev/null
  $IPTV -D INPUT -i eth0  -m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-group 1 2>/dev/null
  $IPTV -D INPUT -i wlan1 -p udp --sport 68 --dport 67 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -p udp --sport 68 --dport 67 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i wlan1 -p udp --dport 5353 -j DROP 2>/dev/null
  $IPTV -D INPUT -i wlan1 -p tcp --dport 5353 -j DROP 2>/dev/null
  $IPTV -D INPUT -i eth0  -p udp --dport 5353 -j DROP 2>/dev/null
  $IPTV -D INPUT -i eth0  -p tcp --dport 5353 -j DROP 2>/dev/null
  $IPTV -D INPUT -i wlan1 -s 192.168.43.0/24 -p udp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i wlan1 -s 192.168.43.0/24 -p tcp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i wlan1 -s 192.168.42.0/24 -p udp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i wlan1 -s 192.168.42.0/24 -p tcp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -s 192.168.43.0/24 -p udp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -s 192.168.43.0/24 -p tcp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -s 192.168.42.0/24 -p udp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -s 192.168.42.0/24 -p tcp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i wlan1 -s 10.30.241.0/24 -p udp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i wlan1 -s 10.30.241.0/24 -p tcp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i wlan1 -s 10.204.85.0/24 -p udp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i wlan1 -s 10.204.85.0/24 -p tcp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -s 10.30.241.0/24 -p udp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -s 10.30.241.0/24 -p tcp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -s 10.204.85.0/24 -p udp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV -D INPUT -i eth0  -s 10.204.85.0/24 -p tcp --dport 5353 -j ACCEPT 2>/dev/null
  $IPTV6 -D INPUT -i wlan1 -j DROP 2>/dev/null
  $IPTV6 -D INPUT -i eth0  -j DROP 2>/dev/null
  $IPTV6 -D INPUT -i wlan1 -m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-group 1 2>/dev/null
  $IPTV6 -D INPUT -i eth0  -m limit --limit 5/min --limit-burst 5 -j NFLOG --nflog-group 1 2>/dev/null
  $IPTV -D OUTPUT -o wlan1 -p udp --dport 53   -j REJECT 2>/dev/null
  $IPTV -D OUTPUT -o wlan1 -p tcp --dport 53   -j REJECT 2>/dev/null
  $IPTV -D OUTPUT -o wlan1 -p tcp --dport 853  -j REJECT 2>/dev/null
  $IPTV -D OUTPUT -o wlan1 -p udp --dport 853  -j REJECT 2>/dev/null
  $IPTV -D OUTPUT -o eth0  -p udp --dport 53   -j REJECT 2>/dev/null
  $IPTV -D OUTPUT -o eth0  -p tcp --dport 53   -j REJECT 2>/dev/null
  $IPTV -D OUTPUT -o eth0  -p tcp --dport 853  -j REJECT 2>/dev/null
  $IPTV -D OUTPUT -o eth0  -p udp --dport 853  -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i wlan1 -p udp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i wlan1 -p tcp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i wlan1 -p icmp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i wlan1 -p ipv6-icmp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i wlan1 -p sctp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i eth0  -p udp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i eth0  -p tcp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i eth0  -p icmp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i eth0  -p ipv6-icmp -j REJECT 2>/dev/null
  $IPTV -D FORWARD -i eth0  -p sctp -j REJECT 2>/dev/null
done
$IPTV -F WHITELIST 2>/dev/null

echo "[*] Purge complete. Rule counts (expect 0 managed copies; daemon re-adds):"
echo "    FORWARD jumps:   $($IPTV -S FORWARD | grep -c WHITELIST)"
echo "    nat REDIRECTs:   $($IPTV -t nat -S PREROUTING | grep -c REDIRECT)"
echo "    INPUT drops:     $($IPTV -S INPUT | grep -c 'INPUT -i .*-j DROP')"
echo "    INPUT NFLOGs:    $($IPTV -S INPUT | grep -c NFLOG)"

echo "[*] Starting daemon as root..."
cd $BASE
setsid python dns_whitelist_daemon_android.py > /data/data/com.termux/files/home/.cache/daemon_stdout.log 2>&1 < /dev/null &
DAEMON_PID=$!
sleep 8

echo "[*] Verifying..."
case "$(cat /proc/$DAEMON_PID/status 2>/dev/null | grep '^Uid' | awk '{print $2}')" in
  0) echo "[OK] daemon pid $DAEMON_PID running as root" ;;
  *) echo "[FAIL] daemon NOT running as root (uid: $(cat /proc/$DAEMON_PID/status 2>/dev/null | grep '^Uid' | awk '{print $2}'))"
     echo "       kill it: kill $DAEMON_PID" ;;
esac

echo "    NFLOG consumers: $(ss 2>/dev/null | grep -c 12:0 || true)  (daemon owns group 1)"
sleep 7
echo "    FORWARD jumps:   $($IPTV -S FORWARD | grep -c WHITELIST)  (expect 1)"
echo "    nat REDIRECTs:   $($IPTV -t nat -S PREROUTING | grep -c REDIRECT)  (expect 4)"
echo "    INPUT drops:     $($IPTV -S INPUT | grep -c 'INPUT -i .* -j DROP')  (expect 2)"
echo "    INPUT NFLOGs:    $($IPTV -S INPUT | grep -c NFLOG)  (expect 2)"
echo "    853 NFLOGs:      $($IPTV -S WHITELIST | grep -c 'dport 853.*NFLOG')  (expect 4)"
echo "    WHITELIST rules: $($IPTV -S WHITELIST | wc -l)"

echo "[*] Watchdog check in 2 cycles (~20s) — jumps must stay at 1:"
sleep 20
echo "    FORWARD jumps:   $($IPTV -S FORWARD | grep -c WHITELIST)  (expect 1)"

echo "[*] Done. Logs: $BASE/dns_whitelist_daemon_android.log"
echo "    stdout: /data/data/com.termux/files/home/.cache/daemon_stdout.log"

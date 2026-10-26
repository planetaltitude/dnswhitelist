#!/system/bin/sh
# reset_and_start_daemon.sh — one-shot root setup for the Android DNS
# whitelist daemon: kill stale instances, purge duplicate rules, start the
# daemon as root.
#
# Run from Termux with superuser available:
#   sh ~/dnswhitelist/android/reset_and_start_daemon.sh
#
# Root check: the daemon MUST run as root (non-root runs cause -C checks to
# fail, watchdog re-adds, and rule duplication).

BASE=/data/data/com.termux/files/home/dnswhitelist/android
IPTV=iptables

echo "[*] Killing stale daemon instances..."
pkill -f dns_whitelist_daemon_android.py 2>/dev/null
sleep 3

# Re-kill via kill (pkill may not match root processes from a non-root shell)
for p in $(ls /proc | grep -E '^[0-9]+$'); do
  cmd=$(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
  case "$cmd" in
    *usr/bin/python*dns_whitelist_daemon*) kill $p 2>/dev/null ;;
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

sleep 7
echo "    FORWARD jumps:   $($IPTV -S FORWARD | grep -c WHITELIST)  (expect 1)"
echo "    nat REDIRECTs:   $($IPTV -t nat -S PREROUTING | grep -c REDIRECT)  (expect 4)"
echo "    WHITELIST rules: $($IPTV -S WHITELIST | wc -l)"

echo "[*] Watchdog check in 2 cycles (~20s) — jumps must stay at 1:"
sleep 20
echo "    FORWARD jumps:   $($IPTV -S FORWARD | grep -c WHITELIST)  (expect 1)"

echo "[*] Done. Logs: $BASE/dns_whitelist_daemon_android.log"
echo "    stdout: /data/data/com.termux/files/home/.cache/daemon_stdout.log"

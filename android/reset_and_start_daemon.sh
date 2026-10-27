#!/system/bin/sh
# reset_and_start_daemon.sh — start the Android DNS whitelist daemon as
# root, cleanly: stop stale instances (graceful TERM first so their
# teardown runs), start the daemon, wait for firewall readiness.
#
# Run from Termux AS ROOT (script refuses to run unprivileged):
#   su -c "sh ~/dnswhitelist/android/reset_and_start_daemon.sh"
#
# No purge loop: a healthy daemon's teardown removes all its rules, and a
# crashed run's residue is handled by the daemon's own startup
# duplicate-detection. Happy-path startup is seconds.

BASE=/data/data/com.termux/files/home/dnswhitelist/android
PYTHON=/data/data/com.termux/files/usr/bin/python
IPTV=iptables
IPTV6=ip6tables

# --- root check: hard fail with instructions (no self-elevation) ---
if [ "$(id -u)" != "0" ]; then
  echo "[!] Not root. Run it as:" >&2
  echo "    su -c \"sh $BASE/reset_and_start_daemon.sh\"" >&2
  exit 1
fi

echo "[*] Stopping stale daemon instances (graceful TERM first)..."
STALE=""
for p in $(ls /proc | grep -E '^[0-9]+$'); do
  cmd=$(cat /proc/$p/cmdline 2>/dev/null | tr '\0' ' ')
  case "$cmd" in
    # match ANY python invocation of the daemon (absolute or relative path)
    *python*dns_whitelist_daemon_android*) STALE="$STALE $p" ;;
    *dns_whitelist_daemon_android.py*) STALE="$STALE $p" ;;
    *python*nflog*) STALE="$STALE $p" ;;
  esac
done
for p in $STALE; do kill $p 2>/dev/null; done
# wait up to 5s for graceful exit (teardown runs on TERM)
i=0
while [ $i -lt 10 ]; do
  ALIVE=""
  for p in $STALE; do
    [ -d /proc/$p ] && ALIVE="$ALIVE $p"
  done
  [ -z "$ALIVE" ] && break
  sleep 0.5
  i=$((i + 1))
done
# force-kill anything left (kill -9 skips teardown; daemon's startup
# duplicate-detection handles the residue)
for p in $ALIVE; do kill -9 $p 2>/dev/null; done
sleep 1

# verify :5353 is actually free before starting (EADDRINUSE = pointless run)
if ss -tlnu 2>/dev/null | grep -q ':5353'; then
  echo "[FAIL] port 5353 still held by another process after the sweep:" >&2
  ss -tlnup 2>/dev/null | grep ':5353' >&2
  exit 1
fi

echo "[*] Starting daemon as root..."
cd $BASE
setsid $PYTHON dns_whitelist_daemon_android.py > /data/data/com.termux/files/home/.cache/daemon_stdout.log 2>&1 < /dev/null &
DAEMON_PID=$!

# --- readiness poll: jump must appear within 180s (startup includes -S
# snapshots and -C-gated adds; typically < 5s) ---
echo "[*] Waiting for firewall readiness (pid $DAEMON_PID)..."
READY=""
i=0
while [ $i -lt 180 ]; do
  [ ! -d /proc/$DAEMON_PID ] && break  # daemon died before ready
  N=$($IPTV -w 10 -S FORWARD 2>/dev/null | grep -c WHITELIST)
  if [ "$N" -ge 1 ]; then READY=1; break; fi
  sleep 1
  i=$((i + 1))
done

if [ -z "$READY" ]; then
  echo "[FAIL] FORWARD jump never appeared (daemon died or rules failed)."
  echo "       stdout: /data/data/com.termux/files/home/.cache/daemon_stdout.log"
  cat /data/data/com.termux/files/home/.cache/daemon_stdout.log 2>/dev/null | tail -5
  exit 1
fi
echo "[OK] daemon pid $DAEMON_PID ready (uid $(grep '^Uid' /proc/$DAEMON_PID/status | awk '{print $2}'))"

echo "    FORWARD jumps:   $($IPTV -w 10 -S FORWARD | grep -c WHITELIST)  (expect 1)"
echo "    nat REDIRECTs:   $($IPTV -w 10 -t nat -S PREROUTING | grep -c REDIRECT)  (expect 4)"
echo "    INPUT drops:     $($IPTV -w 10 -S INPUT | grep -c 'INPUT -i .* -j DROP')  (expect 2)"
echo "    INPUT NFLOGs:    $($IPTV -w 10 -S INPUT | grep -c NFLOG)  (expect 2)"
echo "    853 NFLOGs:      $($IPTV -w 10 -S WHITELIST | grep -c 'dport 853.*NFLOG')  (expect 4)"
echo "    WHITELIST rules: $($IPTV -w 10 -S WHITELIST | wc -l)"

echo "[*] Watchdog check in 2 cycles (~20s) — jumps must stay at 1:"
sleep 20
echo "    FORWARD jumps:   $($IPTV -w 10 -S FORWARD | grep -c WHITELIST)  (expect 1)"

echo "[*] Done. Logs: $BASE/dns_whitelist_daemon_android.log"
echo "    stdout: /data/data/com.termux/files/home/.cache/daemon_stdout.log"

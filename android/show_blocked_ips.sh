#!/system/bin/sh
# show_blocked_ips.sh — time-ordered journal of blocked traffic from the
# Android DNS whitelist daemon log. Read-only: parses the log, never
# touches iptables.
#
# Usage:
#   sh ~/dnswhitelist/android/show_blocked_ips.sh [logfile] [options]
#
# Options:
#   -n N        max rows (default 0 = all)
#   --since HH:MM   only lines logged after HH:MM today
#   --follow    live tail of block lines (like tail -f)
#
# Journal lines (both block mechanisms, interleaved chronologically):
#   [-] Raw block: <src>[:sport] -> <dst>[:dport] proto=<p> [prefix]
#   [-] Blocked: <domain> from <client_ip>

LIMIT=0
SINCE=""
FOLLOW=""
LOG="${BLOCKED_LOG:-/data/data/com.termux/files/home/dnswhitelist/android/dns_whitelist_daemon_android.log}"

while [ $# -gt 0 ]; do
  case "$1" in
    -n) LIMIT="$2"; shift 2 ;;
    --since) SINCE="$2"; shift 2 ;;
    --follow) FOLLOW=1; shift ;;
    -*) echo "unknown option: $1" >&2; exit 1 ;;
    *) LOG="$1"; shift ;;
  esac
done

if [ ! -f "$LOG" ]; then
  echo "[!] log not found: $LOG" >&2
  exit 1
fi

# NUL strip: Android tooling occasionally emits NUL-terminated values into
# captured output; guard the stream before parsing (repo AGENTS.md rule).
if [ -n "$FOLLOW" ]; then
  tail -f "$LOG" | tr -d '\0' | grep --line-buffered -e "Raw block" -e "Blocked:"
  exit 0
fi

log=$(tr -d '\0' < "$LOG" | grep -e "Raw block" -e "Blocked:")

if [ -n "$SINCE" ]; then
  # lines look like: "Oct 26 14:55:20 msg..." — keep those whose HH:MM >= SINCE
  log=$(printf '%s\n' "$log" | awk -v s="$SINCE" '
    match($0, /^[A-Z][a-z][a-z] +[0-9]+ ([0-9][0-9]):([0-9][0-9])/, m) {
      cur = m[1] ":" m[2]
      if (cur >= s) print
    }')
fi

if [ -z "$log" ]; then
  echo "[i] no block lines found (daemon running? restart:"
  echo "    su -c 'sh $(dirname "$LOG")/reset_and_start_daemon.sh')"
  exit 0
fi

# -n 0 (default) prints the whole journal; -n N prints the last N lines
if [ "$LIMIT" -gt 0 ] 2>/dev/null; then
  printf '%s\n' "$log" | tail -n "$LIMIT"
else
  printf '%s\n' "$log"
fi

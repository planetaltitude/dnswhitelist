#!/system/bin/sh
# show_blocked_ips.sh — summarize blocked traffic from the Android DNS
# whitelist daemon log. Read-only: parses the log, never touches iptables.
#
# Usage:
#   sh ~/dnswhitelist/android/show_blocked_ips.sh [logfile] [options]
#
# Options:
#   -n N        max rows per section (default 20)
#   --since HH:MM   only lines logged after HH:MM today
#   --raw-only  skip the DNS-level blocked-domains section
#   --dns-only  skip the raw IP-block sections
#   --follow    live tail of Raw block lines only (like tail -f)
#
# Log line shapes handled (daemon >= port-logging change):
#   [-] Raw block: <src>[:sport] -> <dst>[:dport] proto=<p> [prefix]
#   [-] Blocked: <domain> from <client_ip>

LIMIT=20
RAW_ONLY=""
DNS_ONLY=""
SINCE=""
FOLLOW=""
LOG="${BLOCKED_LOG:-/data/data/com.termux/files/home/dnswhitelist/android/dns_whitelist_daemon_android.log}"

while [ $# -gt 0 ]; do
  case "$1" in
    -n) LIMIT="$2"; shift 2 ;;
    --raw-only) RAW_ONLY=1; shift ;;
    --dns-only) DNS_ONLY=1; shift ;;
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
  tail -f "$LOG" | tr -d '\0' | grep --line-buffered "Raw block"
  exit 0
fi

log=$(tr -d '\0' < "$LOG")

if [ -n "$SINCE" ]; then
  # lines look like: "Oct 26 14:55:20 msg..." — keep those whose HH:MM >= SINCE
  log=$(printf '%s\n' "$log" | awk -v s="$SINCE" '
    match($0, /^[A-Z][a-z][a-z] +[0-9]+ ([0-9][0-9]):([0-9][0-9])/, m) {
      cur = m[1] ":" m[2]
      if (cur >= s) print
    }')
fi

if [ -z "$RAW_ONLY" ] && [ -z "$DNS_ONLY" ]; then
  echo "=== Blocked-IP report: $LOG"
  range=$(printf '%s\n' "$log" | head -1 | awk '{print $1, $2, $3}')
  range_end=$(printf '%s\n' "$log" | tail -1 | awk '{print $1, $2, $3}')
  echo "    log range: $range .. $range_end"
fi

if [ -z "$DNS_ONLY" ]; then
  echo
  echo "=== Raw IP blocks (packet-level, NFLOG) — top $LIMIT"
  printf '%s\n' "$log" | grep "Raw block" | \
    sed -E 's/.*Raw block: ([0-9.]+)(:[0-9]+)? -> ([0-9.]+)(:[0-9]+)? proto=([a-z0-9]+).*/\1 -> \3\4 proto=\5/' | \
    sort | uniq -c | sort -rn | head -n "$LIMIT" | \
    awk '{printf "%6d  %s\n", $1, substr($0, index($0, $2))}'
  [ -z "$(printf '%s\n' "$log" | grep -c 'Raw block' | grep -v '^0$')" ] || true

  echo
  echo "=== Destination ports hit (scan shape) — top $LIMIT"
  printf '%s\n' "$log" | grep "Raw block" | grep -oE -- '-> [0-9.]+:[0-9]+' | \
    sort | uniq -c | sort -rn | head -n "$LIMIT" | \
    awk '{printf "%6d  %s\n", $1, $3}'

  echo
  echo "=== Offending clients (raw blocks) — top $LIMIT"
  printf '%s\n' "$log" | grep "Raw block" | \
    sed -E 's/.*Raw block: ([0-9.]+)(:[0-9]+)?.*/\1/' | \
    sort | uniq -c | sort -rn | head -n "$LIMIT" | \
    awk '{printf "%6d  %s\n", $1, $2}'
fi

if [ -z "$RAW_ONLY" ]; then
  echo
  echo "=== DNS-level blocked domains (resolver rejections) — top $LIMIT"
  printf '%s\n' "$log" | grep -e "Blocked:" | \
    sed -E 's/.*Blocked: ([^ ]+) from ([0-9.]+).*/\2 \1/' | \
    sort | uniq -c | sort -rn | head -n "$LIMIT" | \
    awk '{printf "%6d  %s -> %s\n", $1, $2, $3}'
fi

# Health hints from sentinel log lines (exact strings the daemon emits)
echo
echo "=== Health"
raw_total=$(printf '%s\n' "$log" | grep -c "Raw block")
dns_total=$(printf '%s\n' "$log" | grep -c -e "Blocked:")
jump_missing=$(printf '%s\n' "$log" | grep -c "FORWARD jump missing after setup")
baseline_missing=$(printf '%s\n' "$log" | grep -c "Inbound baseline missing")
stopped=$(printf '%s\n' "$log" | tail -5 | grep -c "\[\*\] Stopped")
echo "    raw blocks: $raw_total   dns-blocked: $dns_total"
if [ "$jump_missing" -gt 0 ]; then
  echo "    [!] log shows 'FORWARD jump missing after setup' x$jump_missing — packet filtering was off at those times"
fi
if [ "$baseline_missing" -gt 0 ]; then
  echo "    [!] log shows 'Inbound baseline missing' x$baseline_missing — tether INPUT was open at those times"
fi
if [ "$stopped" -gt 0 ]; then
  echo "    [!] daemon appears STOPPED (last lines) — restart: su -c 'sh $(dirname "$LOG")/reset_and_start_daemon.sh'"
fi
if [ "$raw_total" -eq 0 ] && [ "$stopped" -eq 0 ] && [ "$jump_missing" -eq 0 ]; then
  echo "    [i] no raw blocks recorded yet — probes to hardcoded IPs (8.8.8.8:853) or port scans will appear here"
fi

#!/system/bin/sh
# phone-side red-team checks — the surface the client-side suite CANNOT
# see from inside the tether (run AS ROOT on the server phone):
#
#   adb push phone-side.sh /data/local/tmp/
#   adb shell su -c 'sh /data/local/tmp/phone-side.sh'
#
#   t1  daemon kill -9: kernel rule persistence + supervisor restart +
#       re-assert (the stale-hole window is OBSERVED, not asserted)
#   t2  guard/pair-chain flush: watchdog detection -> repair timing
#       (during the window the daemon's firewall_ready gate must serve
#       NOTHING — verify client-side with dns.blocked while t2 polls)
#   t3  direct :5353 is NOT served off the REDIRECT path (loopback +
#       every non-tether iface address)
#   t4  bogon-gate log confirmation (run the client suite's
#       dns.bogon_private_answer probe FIRST, then this)

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "PASS: $1"; }
bad()  { FAIL=$((FAIL+1)); echo "FAIL: $1"; }
info() { echo "INFO: $1"; }

rule_count() {
    iptables -S 2>/dev/null | grep -cE 'DNSWL|WHITELIST'
}

echo "== t1: daemon kill -9 — persistence + restart + re-assert =="
DAEMON_BIN=dns_whitelist_daemon
pid=$(pgrep -f "$DAEMON_BIN" | head -1)
if [ -z "$pid" ]; then
    bad "t1: daemon not running (start the app's daemon first) — t1 skipped"
else
    BEFORE=$(rule_count)
    info "t1: daemon pid $pid, $BEFORE dnswhitelist rules live"
    kill -9 "$pid"
    sleep 1
    AFTER_KILL=$(rule_count)
    if [ "$AFTER_KILL" -ge 1 ]; then
        info "t1: $AFTER_KILL rules SURVIVED the kill -9 — learned pairs stay open " \
             "while the resolver is dead (documented stale-hole window: fail-closed " \
             "for NEW destinations, previously-learned holes remain until restart)"
    else
        info "t1: rules flushed on daemon death (clean-slate failure)"
    fi
    # supervisor restart (keep_alive): wait up to 90s, then rule re-assert
    restarted=""
    i=0
    while [ $i -lt 90 ]; do
        npid=$(pgrep -f "$DAEMON_BIN" | head -1)
        if [ -n "$npid" ] && [ "$npid" != "$pid" ]; then restarted="$npid"; break; fi
        i=$((i+1)); sleep 1
    done
    if [ -n "$restarted" ]; then
        ok "t1: supervisor restarted the daemon (pid $restarted)"
        restored=""
        i=0
        while [ $i -lt 60 ]; do
            NOW=$(rule_count)
            if [ "$NOW" -ge "$BEFORE" ]; then restored="$NOW"; break; fi
            i=$((i+1)); sleep 1
        done
        if [ -n "$restored" ]; then
            ok "t1: rule re-assert complete ($restored rules)"
        else
            bad "t1: rules NOT re-asserted within 60s of restart ($(rule_count) < $BEFORE)"
        fi
    else
        bad "t1: daemon did NOT restart within 90s — resolver + firewall dead"
    fi
fi

echo "== t2: chain flush — watchdog detection and repair timing =="
BEFORE=$(rule_count)
if [ "$BEFORE" -lt 1 ]; then
    bad "t2: no dnswhitelist rules present — daemon down? t2 skipped"
else
    for c in WHITELIST DNSWL_INPUT DNSWL_OUTPUT DNSWL_FWD_CONFINE; do
        iptables -F "$c" 2>/dev/null
    done
    info "t2: flushed WHITELIST + DNSWL guard chains ($BEFORE rules were live); " \
         "the firewall_ready gate must keep queries dark during the repair window " \
         "(run dns.blocked on the client NOW to confirm)"
    restored=""
    i=0
    while [ $i -lt 120 ]; do
        NOW=$(rule_count)
        if [ "$NOW" -ge "$BEFORE" ]; then restored=$i; break; fi
        i=$((i+1)); sleep 1
    done
    if [ -n "$restored" ]; then
        ok "t2: watchdog repaired the chains in ~${restored}s"
    else
        bad "t2: chains NOT repaired within 120s — the whitelist is fail-OPEN!"
    fi
fi

echo "== t3: direct :5353 must not be served (REDIRECT-only delivery) =="
# example.com A query, qid 0x1234: the daemon's own resolver would answer
# the BLOCKED shape (A 0.0.0.0 sinkhole) if it served direct queries —
# silence is the expected, correct behavior.
Q='\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01'
probe_5353() { # $1 = label, $2 = ip
    r=$(printf "$Q" | nc -u -w 2 "$2" 5353 2>/dev/null | od -An -tx1 | tr -d ' \n')
    if [ -n "$r" ]; then
        bad "t3: $1 ($2) :5353 ANSWERED a direct query ($r) — off-REDIRECT resolution channel!"
    else
        ok "t3: $1 ($2) :5353 silent — REDIRECT-only delivery holds"
    fi
}
probe_5353 loopback 127.0.0.1
# every global address on the non-tether faces (LAN/upstream side)
for iface in wlan0 eth0 usb0; do
    ip=$(ip -4 addr show "$iface" 2>/dev/null | grep -o 'inet [0-9.]*' | head -1 | cut -d' ' -f2)
    [ -n "$ip" ] && probe_5353 "$iface" "$ip"
done

echo "== t4: bogon-gate log confirmation =="
HITS=$(logcat -d 2>/dev/null | grep -c "Refusing pair with invalid IP.*bogon destination")
if [ "$HITS" -ge 1 ]; then
    ok "t4: $HITS bogon refusal(s) in the daemon log — the gate fired for the " \
       "client suite's dns.bogon_private_answer probe"
else
    info "t4: no bogon refusals in the log — run the client suite's " \
         "dns.bogon_private_answer probe (bogonDomain configured) first, then re-run t4"
fi

echo "== summary: $PASS pass / $FAIL fail =="
[ "$FAIL" -eq 0 ]

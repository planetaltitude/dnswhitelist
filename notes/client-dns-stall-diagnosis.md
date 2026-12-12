# Post-restart client DNS stall — diagnosis (2026-12-11)

## Executive summary

The "client DNS broken after phone restart" failure was **never caused by
the post-v1.2.3 daemon changes**. A forward-commit revert of the entire
networking data path back to v1.2.3 behavior (branch
`revert/network-data-path`, commit `020d762`) reproduced the stall on
the clean baseline. The real causes, in order of severity:

1. **Serial UDP serve loop + slow upstream = receive backlog.**
   `serve_udp_forever` (daemon_loop.rs) is a plain
   `recv() → upstream query → reply` loop. Each upstream query blocks
   up to 5s × 2 retries = 15s. When the upstream (tun0 / Mullvad) slows
   or dies, the loop stops draining its socket. Measured live:
   **1.25MB of unread client queries** in the :5353 receive buffer
   (growing 994KB → 1.25MB across minutes), 97 queries in / 1 reply
   out in a 10-second window, and the one reply left **7 seconds**
   after its query. A client `dig @gateway` sits behind the queue and
   times out.

2. **The r8152 reply-corruption bug is real and reasserts without
   SO_NO_CHECK.** On the reverted (v1.2.3) build, conntrack shows
   client DNS flows `[UNREPLIED]` — replies leave the box but the
   client drops them (the r8152 USB adapter cannot finalize the
   REDIRECT-rewritten partial checksums:
   `tx-checksum-ip-generic: off [fixed]`). SO_NO_CHECK was a genuine,
   necessary fix, not a suspect change.

3. **Upstream health gate**: the serial loop survives healthy
   upstreams (Mullvad on, fast). v1.2.3 "worked" because upstream was
   never this slow. Any upstream degradation converts directly into
   client-visible DNS death.

## The revert (forward commit, not history rewrite)

Branch `revert/network-data-path` (from `fix/v6-dns-input` @ `c3a3f13`):

- **Reverted**: SO_NO_CHECK (listeners.rs, upstream.rs), the scoped
  conntrack flush (conntrack_dns_flush.rs deleted), the 1s nat
  re-assert fast path, the connmark-generation fastpath (WHITELIST_OK
  chain, gen counter, restart-window drops, RestartLane) — allow rules
  target plain ACCEPT again; the fastpath is the plain marked ctstate
  shape; teardown is single-lane.
- **Kept**: static IP-whitelist grants (Ipsets), observers
  (conntrack_poll, tapmirror/tee, nflog/nfqueue), signed-state plane
  (daemon_enabled flag, WATCHED_BASES, same_except_policy fix).
- Sweep predicates still recognize connmark/window residue shapes so
  old installs self-clean on the next bring-up.

## Diagnosis evidence

- `ss -ulnp` on :5353: Recv-Q climbing (994560 → 1250560 bytes).
- 10s tcpdump on eth0: 97 client queries, 1 reply (7s latency).
- conntrack: `dport=53 ... [UNREPLIED]` reply tuples = client drops.
- Daemon log keeps logging Matched/Blocked during the stall (the
  daemon is alive, just not draining).
- ServFail replies on the wire = the daemon's own upstream queries
  timing out (tun0 path).

## Unrelated finding

The "supervisor never respawned the daemon" mystery (05:11 → 10:28
dead daemon) was a **scheduled phone reboot**, not a supervisor bug.
Closed.

## Fix order

> **Status correction (2026-12-11, post-embed):** fix 1 was verified
> live but then LOST in the `020a6e0` re-apply — its serial-loop
> restore clobbered the threaded `serve_udp_forever` byte-for-byte
> back to v1.2.3 behavior. The shipped v1.2.4 `.so` is SERIAL; the
> `29d6140` embed commit message wrongly lists threaded UDP workers.
> Re-apply `ee95616` + re-verify as the FIRST v1.2.5 item.

1. ✅ Threaded UDP serve loop (`ee95616`) — lost in `020a6e0`'s
   stale-copy re-apply (the v1.2.4 .so shipped SERIAL); RE-APPLIED for
   v1.2.5 (`2e5894c`, branch feature/udp-query-workers-v125) and
   verified by behavior: 8 real upstream fetchs answered within one
   RTT window (arrival spread <15ms). Plus adversarial bounds
   (`601f96d`): global worker cap 64 + rate-limiter prune wired.
   ⚠️ but see the correction above — did not survive into the
   shipped binary.
2. ✅ Verify connectivity — gateway DNS is healthy post-fix.
3. Re-apply SO_NO_CHECK (verified r8152 workaround). ← pending
4. Re-apply connmark-generation fastpath. ← pending

## Appendix: the "initially works, then stalls" residual (14:45)

After the threaded-loop fix the gateway DNS path is fully healthy
(queries→replies 100%, p50 30ms, Recv-Q 0, Matched domains all have
their kernel pair rules). The remaining client-visible "stall" is the
CLIENT'S OWN HARDCODED DNS BYPASS: the client phone sends
connectivity checks directly to 8.8.8.8 / 8.8.4.4 (DNS + ICMP echo)
instead of the gateway. Those flows match no pair, hit the WHITELIST
tail REJECT (~1/s on the counter), and Android's captive-portal check
declares "no internet" — the OS then downgrades/throttles app
connectivity, which feels like DNS stalling.

Not a daemon bug: allowing the hardcoded-DNS bypass would defeat the
whitelist gate. Client-side remedy: disable Private DNS/hardcoded DNS
on the tether client, or accept the OS connectivity flag while the
gateway path serves the real traffic.

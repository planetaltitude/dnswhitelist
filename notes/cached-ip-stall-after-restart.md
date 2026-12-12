# Cached-IP stall after whitelist-change restarts (the .37 hole)

## The error mode

A whitelist change (domain add/remove via import, toggle disable→
re-enable that reloads state) triggers a clean-restart lane: the
bring-up's atomic restore stream `-F`s the WHITELIST chain, killing
ALL learned pair rules. Clients with valid cached DNS answers keep
hitting the old IPs — no pair rule exists in the new generation, so
every SYN dies at the tail REJECT. The client will not re-ask DNS
(TTL still valid), so the daemon cannot re-learn: the app crawls
(reject → retry backoff) until TTL expiry forces a fresh query that
re-learns the pair.

Observed live 2026-12-11: toggle disable/re-enable (gen 8) then a
ctfassets whitelist add (v35, gen 9) → mail.proton.me's cached IP
185.70.42.37 had no pair (last learned gen-8 era) → SYNs rejected
clockwork until the client re-resolved. The post-restart IP
(account.proton.me → 185.70.42.36, resolved AFTER the restart) was
ESTABLISHED/[ASSURED] with gen-9 marks — connmark itself working.

## Why connmark doesn't cover it

The gen fastpath re-judges ESTABLISHED conns per-packet. But a NEW
conn to a cached IP has no pair rule to re-judge THROUGH — re-judging
correctly REJECTS it (the whitelist may have changed). The re-learn
path only starts from a fresh DNS answer. Cache validity = the hole.
(The pre-connmark design had the same hole: pairs died in every
restart's -F there too.)

## Mitigations considered

(a) Keep old pairs across restart — fail-open drift (a de-whitelisted
    IP stays allowed until TTL). Rejected.
(b) Accept as fail-closed, transient (TTL-bounded). Current behavior.
(c) Pre-warm at bring-up (CHOSEN DIRECTION): after a whitelist-change
    restart, re-resolve every domain in the NEW whitelist (~127
    queries, ~5s with threaded workers) and pre-insert pairs for the
    answers. Only re-learns what the current whitelist still resolves
    to — no fail-open. Needs (domain→ips) provenance in the pipeline
    + a post-init pre-warm pass in the restart lane.

## Client-side workaround

Bounce client wifi / clear its DNS cache → instant re-ask → pair
re-learned in <1s (verified live).

## Latency audit (2026-12-11, post connmark-re-add)

State: fastpath 94k hits/84MB, zero send-failures, zero rate-limits —
the plumbing is clean. Remaining latency sources, ranked:

1. Pair-insert on the reply critical path: run_query_split holds the
   pipeline lock and runs six `iptables -I` spawns (~15-40ms each,
   up to ~240ms) BEFORE the reply goes out. First query per domain
   pays it. Fix: reply first, insert async (pairs only matter for
   FUTURE packets; no correctness loss). Biggest win, smallest change.
2. Upstream variance: 30ms→7s tun0/Mullvad swings observed — not the
   daemon. The 5s×2 retry constants amplify dead-upstream stalls;
   the threaded loop caps the damage.
3. More threads will NOT help: the accept loop is non-blocking;
   per-query work is short and lock-guarded. Latency is insertion
   I/O and upstream, not concurrency.

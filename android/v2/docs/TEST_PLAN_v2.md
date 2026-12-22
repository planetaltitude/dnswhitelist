# TEST_PLAN v2 — Rust daemon + Kotlin app

The python TEST_PLAN (android/TEST_PLAN.md) remains the business-logic
spec; this plan covers the v2 stack. Rust tests: `cd android/v2/daemon &&
cargo test` (152). App unit tests:
`cd android/v2/app && gradle :app:testDebugUnitTest` (7).

## Stage 1 — pure logic parity (COMPLETE, 2026-10-27/28)

Rust ports transcribed from the python suite, byte-for-byte semantics:

1. dns_wire (26 tests): wire codec, CNAME answer selection, AAAA strip,
   blocked/servfail builders, response matching.
2. grammar (14): qname hygiene, dotted-quad, CIDR normalize, loaders,
   sanitizer, canonical form, gateway derivation.
3. nflog (9): on-device netlink parser + adversarial hardening (lying
   nl_len, TLV overflow, 3000-frame fuzz).
4. rate_limiter (7): token bucket, per-client isolation, prune, burst 64.
5. iptables (15): all builders; 853-exclusion, SSH-tcp-only, AFWall
   RETURN contract, baseline stack order.
6. pipeline (12): handle_query/allow_pair state machine; loopback,
   MAX_ENTRIES, dedup, fail-closed gate.
7. signed_files (9): TOFU pin, wrong-key rejection, rollback (memory +
   persisted), strict grammar gate, unpair, SPKI parse.
8. config (12): fail-fast validation incl. the network-address-form rule.
9. upstream (4), listeners (6), nflog_consumer (4).
10. firewall_gate (5, added with the AFWall+ startup-race fix): run the
    real Supervisor against a fake iptables binary directory that keeps
    rule state — a. a firewall_ready poll alone never recovers after an
    AFWall+ flush (documents the pre-fix "Waiting for firewall to be
    ready" hang), b. a DISPLACED-jump flush (built-in chains only) is
    recovered by one watchdog cycle, c. a FULL flush (dedicated chains
    emptied) needs the bring-up re-run inside wait_for_firewall_ready,
    d. the stop flag exits the gate cleanly, e. the per-query fail-closed
    gate actually reads the shared readiness flag (pre-fix it was stored
    but never read — dead code).
11. wlan-tether work (3 additions): iptables `no_forwarder_or_dnat_
    hole_anywhere` (whitelist-only guard: no builder may emit a
    forwarder hole / loopback destination / foreign-DNAT shape);
    executor `nat_jump_ownership_uses_same_decision_as_forward`
    (reassert_prerouting_position is jump-aware — a foreign DNAT below
    our jump is inert, no false re-assert churn); config
    `test_resolve_keeps_explicit_subnets` updated for the new contract
    (explicit mode emits exactly one warning — self-heal disabled —
    subnets untouched). Related: config.rs multi-address logging
    (`detect_iface_addresses`) and the one-line `[*] tether:` startup
    map are exercised indirectly via the existing detection tests.
12. signed config (4 + 4 additions): signed_files config-base tests —
    verify+persist+rollback floor, tamper (UPSTREAM retarget) rejected,
    wrong-key rejected, strict `config_grammar`; config tests —
    `from_slice` parse/validate, `embedded` defaults equal the app
    defaults, `same_except_policy` (policy-only hot-swap vs shape
    restart). Spawn contract: `daemon <handoff> <state>` — the runtime
    config is the signed handoff file; unpaired/rejected → embedded
    defaults (fail-closed). Config hot-reload: policy-only diffs swap
    the teardown policy, shape diffs clean-restart.

## Stage 2 — --check parity gate (COMPLETE 2026-10-27; re-characterized 2026-12-19)

On 2026-10-27 the gate was byte-identical to the python daemon: 192
iptables commands across setup/pair/teardown over the same
interface/subnet config. RE-RUN 2026-12-19: the streams no longer agree
byte-for-byte, and every delta is one of the DOCUMENTED v2 divergences
(all spec'd in FIREWALL_MATRIX.md, all covered by Rust unit tests):
comment marking on every rule (`--comment dnswhitelist`), the
`WHITELIST_OK` connmark target (replacing bare ACCEPTs), the NFLOG
limit raise (5/min → 30/min) + `--nflog-prefix` tags (the Logs page's
machine interface), the reshaped WHITELIST tail (the
ESTABLISHED,RELATED accept folded into the connmark design; REJECT
gains `--reject-with icmp-port-unreachable`), the P2P REJECT rows at
FORWARD 2, the pair rules seated at `WHITELIST 2` (below the
generation-gated fastpath), and the AFWall RETURN insert reworked
around `-S` ownership capture. The python daemon remains the
behavioral SPEC for the transcribed unit suites (dns_wire, grammar,
nflog, rate_limiter, pipeline, iptables builders); the byte gate is now
a STRUCTURAL check — same sections, same per-shape order, same counts
per family — not a byte-diff.

Also 2026-12-19: the teardown builder indexed `TETHER_SUBNETS[idx]`
unbounded — an autodetect config (empty subnets, the v2-shaped gate
config) panicked in BOTH implementations (IndexError in python). Both
now bounds-check (`get(idx)` / `idx >= len(...) → skip`): the
subnet-less iface gets no non-gateway raw drops (no gateway → no
shape), and the parallel-list production invariant is untouched —
byte-identical output on every parallel-list config (verified against
both pre-fix dumps).

## Stage 3 — app unit tests (COMPLETE, 2026-10-28)

- Canonicalizer: sort/dedup/lowercase/trailing-dot; empty; ip entries;
  comments dropped (4).
- LogParser: newest-first with per-pair dedup, garbage ignored, Matched
  lines excluded (3).

## Stage 4 — supervisor lifecycle (COMPLETE, 2026-10-28, live)

- App start → FGS → daemon spawns as root (libsu), jniLibs exec.
- Daemon killed externally → supervisor detects (2s poll) → restart with
  1s/4s/9s backoff, 3 attempts → failure notification.
- App close → SIGTERM → teardown verified in daemon.log → SIGKILL
  escalation unused so far.
- libsu setDefaultBuilder once-per-process (restart crash fixed).

## Stage 5 — live end-to-end (PENDING: maintenance window)

Requires the python daemon stopped (it currently owns the tether firewall
and :5353). Sequence:

1. `su -c pkill -f dns_whitelist_daemon_android` (python daemon stops,
   tether goes down)
2. Launch the v2 app → daemon starts (root), unpaired → serving EMPTY
3. Domains page: create key (first run) → import canonical list (gated)
   → handoff files written → daemon log shows `[+] whitelist v1 loaded`
4. Tether client: DHCP works, DNS resolves for whitelisted domains,
   blocked for others (verify with the phone as client or the Chromebook)
5. IPs page: raw-block sources appear after a blocked attempt; PTR
   lookup; gated add → daemon reloads within 10s (watchdog cadence)
6. Logs page: live tail shows the same lines
7. Close the app → daemon teardown → tether fully down (fail-closed)
8. Restart python daemon (restore the current setup) or keep v2 running

## Stage 6 — security flows (PENDING)

- BiometricPrompt denies on lock screen / un-enrolled → no write.
- Enroll a NEW fingerprint → signing key invalidated → app shows frozen
  banner; daemon keeps serving last-valid; new pushes rejected (bad sig).
- Enroll screen lock (domains / IPS pages): the full-screen progress
  interstitial with the live log tail covers the keygen + re-sign
  window — no frozen button; the result message lands after the
  post-done reload.
- Re-pair (unpair + new key) → daemon drops to empty until re-import.
- Version rollback: hand-editing a handoff file with a lower version →
  rejected (daemon log `[-] rejected ... rollback`).

## Stage 7 — persistence details (PENDING)

- Reboot with the app not started: no daemon, no rules (no boot
  persistence by design).
- App started after reboot: full F1 flow (republish last signature,
  zero prompts).

## Stage 8 — red-team suite (the client-perspective black-box probes)

The `android/redteam` app probes the firewall FROM a tethered client —
the attack surface an untrusted tether device actually has. Its shape is
pinned by `android/redteam/suite_parity.spec` (the registry fixture).
The hardening-wave additions (feature/bogon-dnssec-redteam):

- `dns.bogon_private_answer` — a whitelisted-zone name answering a
  PRIVATE address must not earn a pair (the daemon-side bogon gate in
  `pipeline.rs::allow_pair` / `grammar::bogon_destination_reason`).
  SKIPs until `bogonDomain` is configured: add a private-address A
  record under the test zone, on a subnet the CLIENT is not on (the
  server's upstream LAN is ideal) so a local hit can't be confused with
  a grant. Confirm the refusal in the phone log (`phone-side.sh` t4).
- `fw.learned_ip_tunnel_ports` — informational: documents the
  `1025:65535` pair-range residual (SSH/OpenVPN/WireGuard ports ride a
  learned IP). The planned fix needs deeper integration (per-purpose
  grants); this probe records the baseline until then.
- `ev.input_top_ports` — expanded gateway INPUT sweep (adb 5555,
  proxies, SMB, DBs, RDP, tunnel ports; the REDIRECT-owned :53/:5353
  are excluded) — regression guard for the fail-closed INPUT tail.

Phone-side harness (the surface the client cannot see):
`android/redteam/phone-side.sh` — run as root on the server phone
(usage in the header): daemon kill -9 persistence/restart semantics,
guard-chain flush → watchdog repair timing, direct `:5353`
off-REDIRECT delivery, and the bogon-gate log confirmation.

### The DNSSEC validator (pair-learn gate, default ON)

`daemon/src/dnssec.rs` — the `DNSSEC_VALIDATION` config knob (default
ON; explicit JSON false = off; hot-swaps, no restart). Policy:

- Answers carrying RRSIGs are cryptographically verified (ECDSA-P256
  alg 13, RSA/SHA-256 alg 8, RSA/SHA-512 alg 10) against a
  DS→DNSKEY chain terminating at the embedded root anchor list
  (KSK-2017 tag 20326 + KSK-2024 tag 38696 — verified against IANA's
  root-anchors.xml on 2026-12-22; a rollover = add two lines). A
  transport subtlety: the root DNSKEY RRset exceeds a 1232B EDNS
  payload, so chain queries retry TC-truncated UDP replies over TCP
  (`upstream::query_chain`) — without it every root walk saw an
  incomplete key set. A wrong anchor degrades visibly, never silently. Bogus ⇒
  the pair is REFUSED (the client still gets the DNS answer — the
  FIREWALL is what DNSSEC modulates).
- A signed zone answering WITHOUT its signatures (the strip attack)
  ⇒ pair refused, once the zone's chain has been validated once.
- Unknown unsigned zones learn as before (negative-cached);
  chain-unreachable is a SOFT leg (outages must not silence the
  tether) — logged loudly.
- **Documented v1 residual**: a fully-hostile upstream that has
  NEVER let a chain through can downgrade unknown zones (a "no DS"
  answer is unauthenticated without NSEC denial proofs — stage 2;
  full RFC-grade validation can stay ring-free: the algorithm crates
  are all pure RustCrypto — p384, ed25519-dalek, sha1 — and the
  `domain` crate's ring-free base is the identified wire-type layer
  for that stage).

Performance: steady-state is a cache hit (zero upstream queries,
zero crypto); a first-seen zone costs 2-4 extra queries + one
signature verify, once per zone TTL. `tests/dnssec.rs` exercises a
synthetic two-level signed chain end-to-end (valid, tampered,
stripped, expired, wildcard-shaped, unsigned, cache behavior).

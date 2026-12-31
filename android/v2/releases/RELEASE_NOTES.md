# dnswhitelist v2 — release notes

The version-controlled release notes: rewritten for each release (the
`scripts/release.sh build` step stages this file verbatim as the staged
`RELEASE_NOTES.md` and uploads it to the GitHub release). Previous
releases' notes live in this file's git history and on the GitHub
releases. The boilerplate `### Artifacts` section is written for the
upcoming release — bump the version strings when cutting a release.

## v1.2.11

The v1.2.10 → v1.2.11 delta. versionCode 786 (monotonic; v1.2.10
shipped 629).

### The bogon gate on DNS-learned pairs (the headline)
- A DNS answer can NEVER open private space: pair destinations that
  are RFC1918, loopback, link-local, CGNAT (`100.64/10`), `0.0.0.0/8`,
  multicast, or reserved are refused — v6 too (`::1`, ULA `fc00::/7`,
  `fe00::/8`, `ff00::/8`, `::`; NAT64 `64:ff9b::/96` and v4-mapped
  `::ffff:` are judged by their EMBEDDED v4). Before this, a poisoned
  upstream — the whitelist's single trust anchor — could route tether
  clients at the phone's LAN, the phone itself, or co-located private
  services. Static IP-grant entries stay deliberately unfiltered
  (user-typed config is consent DNS can never imply). Refusals log
  loudly (`Refusing pair with invalid IP: bogon destination …`).

### DNSSEC validation on the pair-learn path (default ON)
- Answers are cryptographically verified against a DS→DNSKEY chain
  terminating at the embedded IANA root anchors (KSK-2017, tag 20326,
  AND KSK-2024; the root's self-sig is verified against ANY anchor key,
  not just the first). Algorithms: RSA/SHA-256, RSA/SHA-512,
  ECDSA-P256, ECDSA-P384, Ed25519. Invalid signatures ⇒ the pair is
  REFUSED; a known-signed zone answering WITHOUT its signatures (the
  strip attack) ⇒ refused; chain-unreachable is a soft leg (an outage
  must not silence the tether); a flaky upstream that keeps flipping
  degrades the zone to the soft posture.
- **Authenticated denial (NSEC/NSEC3, RFC 4035 §5.3.1.3 + RFC 5155)**:
  the downgrade residual is closed — an unsigned answer in a
  known-signed zone is only accepted when the non-existence /
  unsigned-delegation proof checks out (NSEC3 wildcard two-record
  proofs included). **CNAME chains are validated** end-to-end (the
  unsigned alias was the forgeable link), with the zone-boundary walk
  (RFC 4035 §5.3) and CNAME rdata decompressed at parse time (CDN
  chains), wildcard expansion proofs (RFC 4035 §5.3.2), the
  owner-zone rule for unsigned answers (an ancestor being signed no
  longer condemns its unsigned child zone), and the owner-zone NS
  probe following CNAME answers.
- **Chain-fetch plumbing**: a zone's DS and DNSKEY come back in ONE
  upstream exchange (batched), the upstream is retried until the chain
  resolves (30 s deadline, then NXDOMAIN), the zone cache derives its
  TTLs from the ANSWERS' own TTLs, with clock-skew tolerance and a
  chain-walk fetch budget bound.
- The FIREWALL is what DNSSEC modulates — the client still receives
  the upstream's answer; only the pair-learn gate reacts.
- The DO bit is now forced onto every forwarded A query (an EDNS0 OPT
  is appended for non-EDNS clients); oversized replies ride the
  TC→TCP retry path (the REDIRECT covers TCP) — the TC→TCP transport
  fallback is in the shipped binary.
- Performance: steady-state is a cache hit — zero upstream queries,
  zero crypto; the A-answer cache echoes the ASKING query's ID (the
  stale-ID poisoning surface closed) and repeat queries answer without
  the upstream; a first-seen zone pays 2-4 extra queries + one
  signature verify, once per zone TTL. The conntrack poll cadence
  moves 1 s → 5 s (the measured CPU burn cut fivefold), and the pair
  arm is batched (one restore commit per pair, the 8-pair bursts fit
  the arm-wait; the reply is the "pair armed" cue and the gate holds
  indefinitely).
- `DNSSEC_VALIDATION` config knob (default ON; explicit JSON false =
  off; hot-swaps, no daemon restart).
- Blocked domains answer the **0.0.0.0 sinkhole** for A (the quiet
  resolver; NODATA for the rest of the qtypes) — the Linux parity
  twin's RR TTL matches (60).

### The whitelist-confirm guard (the confused deputy)
- The qname in the Logs page is attacker-influenced text (a
  compromised tether client can flood the log with lookalikes). The
  whitelist action now goes straight to the **Gatekeeper ceremony**
  with the full domain as the subtitle (the intermediate confirm
  dialog with the edit-distance lookalike warning was removed in
  rc development — the user owns their close-match decisions).
- The **qname-safety check** (the crafted-query guard) stays: a qname
  that is not a valid domain name is refused by name ("not a valid
  domain name: …") and never reaches the signed file (one unsafe line
  rejects the WHOLE file). The signature is written only after
  authentication, and the validation runs inside the success path.

### Firewall hardening (fail-closed by construction)
- **Raw + mangle layer confinement**: pair grants are mirrored at the
  unshadowable layers (mangle confinement; the live failure "all ip
  traffic blocked, dns fine" fixed by the pair mirrors ACCEPT), the
  raw-layer blackout closes the iface-flap passthrough at an
  unshadowable hook, and the blackout swaps atomically with the fresh
  rules (zero post-flush exposure). The DNS aliveness gate (mangle
  socket-match) drops `:53` when no listener exists.
- **FORWARD base policy fails closed** (the iface-flap hole closed
  structurally); the AFWall-absent path is fixed (the fail-closed base
  is decoupled from the AFWall-dependent inserts, with a loud
  missing-chains warning); the static-grant confinement admit is
  stream-only (minimal fix); the restart-gap arming is independent of
  the teardown policy (the keep_alive 8 s passthrough); the signed
  ipsets load BEFORE the first bring-up (one deterministic bring-up
  with the grants; a boot ipset-load rejection logs loudly).
- **Self-instrumentation**: a 5-minute stats line (cpu / rss /
  queries / validations / table occupancy).

### Auto-encrypt on first recipient
- "Encrypt log file" defaults ON the moment a recipient is enrolled
  (plaintext exports of the whitelist + logs in Downloads are readable
  by any storage app). An explicit checkbox choice still wins — the
  default applies only while the preference is absent; the checkbox
  reflects the new default immediately after the first enrollment.

### Supply-chain guardrails
- **cargo audit on every release build** — the daemon runs as root, so
  a vulnerable/poisoned crate is root RCE via a routine update; findings
  kill the build (off during the DNSSEC/CNAME work, back on now), a
  missing tool or offline network is a LOUD soft-degrade, and the tool
  is also found in `~/.cargo/bin`.
- **gradle-wrapper.jar is hash-pinned** — the wrapper jar is executed
  code fetched from the network at clone time; every build verifies
  its committed SHA-256.
- **The daemon repro gate** — the committed `libdnsdaemon.so` is
  continuously verified to BE the build of its source: GitHub Actions
  rebuilds the daemon (pinned rustc + pinned NDK + deterministic
  flags) and fails unless byte-identical to the committed binary;
  `scripts/daemon-repro-check.sh` is the local twin (desktop). The
  release flow records its git identity and `verify-apk` rebuilds at
  THE SAME commit, with the app-code staleness guard (the
  versionCode-679 restage) and the dexopt/dex semantic gates; the
  redteam (daemon-less) staleness hole is closed too.
- **The release-keys runbook** (`v2/docs/RELEASE_CANDIDATES.md`): the
  F-Droid repo index-key rotation procedure, the YubiKey
  APK-signing-key loss recovery, and the downgrade defense.

### Crypto upgrades
- p256 0.14 (brings crypto-bigint 0.7.12 — clears RUSTSEC-2026-0387)
  and rsa 0.10 (clears RUSTSEC-2023-0071) — both flagged by the new
  cargo-audit gate, both resolved for real (no suppressions); the
  dependency tree shrank 73 → 68 crates and the build is
  warning-free.

### Red-team suite sources (shipped companion stays v0.1.3)
- Three new probes are in the sources for the next red-team release:
  `dns.bogon_private_answer` — black-box confirmation of the bogon
  gate (SKIPs until a private-address A record exists in the test
  zone, on a subnet the client is not on); `fw.learned_ip_tunnel_ports`
  — informational, documents the `1025:65535` pair-range residual
  (SSH/OpenVPN/WireGuard ride any learned IP; narrowing needs
  per-purpose grants); `ev.input_top_ports` — expanded parallel
  gateway INPUT sweep (adb 5555, proxies, SMB, DBs, RDP, tunnel ports).
- `android/redteam/phone-side.sh` — the surface the client cannot see:
  daemon kill -9 persistence/restart semantics, guard-chain flush →
  watchdog repair timing, direct `:5353` off-REDIRECT delivery, and
  the bogon-gate log confirmation.
- The hostile-shape probes now measure the SECURITY property
  (no resolvable data) rather than silence; the Linux twin's hostile
  probes got the same fix. The shipped companion APK is unchanged —
  `dnswhitelist-redteam-v0.1.3` (hardware-signed, the latest repo
  version).

### Artifacts
- `dnswhitelist-v1.2.11-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.11-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.3-release.apk` — the red-team companion,
  hardware-key-signed (unchanged this release; versionCode 5);
  `dnswhitelist-redteam-v0.1.3-debug.apk` — debug build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

**Verify before installing** (all three layers — see
[`docs/GETTING_STARTED.md`](../docs/GETTING_STARTED.md) § "Verify your
download" for the on-phone flow): the checksum (`SHA256SUMS.txt`), the
GPG signature (`*.asc`, release key fingerprint
`8B13 0785 37DF F101 65DC C3D2 5B90 1EC2 4131 10C6`), and the APK's
own signature — `apksigner verify --print-certs` must show
`Signer #1 certificate SHA-256 digest` =
`d2733ce2223bd17179b6e4c5e64a4f897489b30da781cc9e9ad6c97c59840be0`
(the hardware signer's certificate; the pipeline pins the same value
in `scripts/release.sh verify`). A torn download of a replaced asset
verifies BAD — re-download fresh instead of resuming.

## v1.2.10

The v1.2.9 → v1.2.10 delta. versionCode = the rev-list count at the
tag (monotonic; v1.2.9 shipped 612).

### The off-tunnel DNS lockdown toggle (the headline)
- **"Block off-tunnel phone traffic"** (Daemon subsection,
  Gatekeeper-gated signed `BLOCK_OFF_TUNNEL_DNS`, default ON): REJECTs
  the phone's OWN DNS/DoT (`:53`/`:853`, any uid, v4+v6) over any
  non-VPN iface — netd/NetworkStack's `PROTECTED_FROM_VPN`
  connectivity probes bypass VpnService even under Always-on +
  block-without-VPN, so only an iptables layer stops them. OFF = the
  client-without-VPN role: the phone's own DNS rides its upstream
  (`eth0`/`wlan0`) through the tether server's whitelist resolver.
  Toggling is a firewall-shape diff → the daemon clean-restarts.
  With a VPN on the phone the traffic rides `tun+` (the `tun+ RETURN`
  precedes the REJECTs), so ON is safe there.

### Release-pipeline hygiene
- **Stable releases build from source** — `./gradlew --stop` before
  every stable assemble (kills running daemons) and `--no-daemon
  --no-build-cache` on the assemble: a stale incremental cache could
  silently ship stale classes. RC-era builds keep the warm daemon for
  iteration speed.
- **`publish` defaults to the newest staged redteam** (never the stale
  hardcoded constant) and WARNS on mismatched `redteam-v*` assets from
  earlier publishes on the same tag — never auto-deletes.
- The release GPG key is inferred from the staged APK's signer
  certificate (`--local-user <fpr>` resolved per artifact) — a sibling
  card's key can no longer silently sign the sidecars.

### Artifacts
- `dnswhitelist-v1.2.10-rc0-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.10-rc0-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.3-release.apk` — the red-team companion,
  hardware-key-signed (unchanged this release);
  `dnswhitelist-redteam-v0.1.3-debug.apk` — debug build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.9

The v1.2.8 → v1.2.9 delta. versionCode = the rev-list count at the
tag (monotonic; v1.2.8 shipped 441)..

### Signed + encrypted exports, the YubiKey recipients, and the git sync (the new headline)
- **Every export is screenlock-signed by default** — the Settings →
  Export flows (logs, rulesets) run the Gatekeeper ceremony and wrap
  the payload in a self-describing container (`DNSWLEXPORT1`: the
  signer's algorithm + public key + the signature ride the bundle, so
  ANY device verifies the import without a prior pin). Tampered or
  re-signed-by-anything-else files are refused BY NAME at import. The
  signing/encryption work rides a progress interstitial. Encrypted
  files name themselves `.asc` (logs → `…-logs-<stamp>.txt.asc`,
  backups → `…-backup-<server>.zip.asc`); unencrypted keep `.txt/.zip`.
- **"Encrypt log file"** (Settings → Encryption, Gatekeeper-gated):
  the checkbox stays DISABLED until at least one recipient is enrolled
  (removing the last recipient turns it off automatically). When on,
  the WHOLE signed bundle is OpenPGP-encrypted (AES-256 SEIPD, armed)
  to EVERY enrolled recipient — **multiple YubiKeys supported** (one
  PKESK per card; any one card opens the export). Encrypt-on with zero
  recipients refuses loudly — never a silent plaintext fallback.
- **"Block off-tunnel phone traffic"** (Daemon subsection,
  Gatekeeper-gated signed `BLOCK_OFF_TUNNEL_DNS`, default ON): REJECTs
  the phone's OWN DNS/DoT (`:53`/`:853`, any uid, v4+v6) over any
  non-VPN iface — netd/NetworkStack's `PROTECTED_FROM_VPN`
  connectivity probes bypass VpnService even under Always-on +
  block-without-VPN, so only an iptables layer stops them. OFF = the
  client-without-VPN role: the phone's own DNS rides its upstream
  (`eth0`/`wlan0`) through the tether server's whitelist resolver.
  Toggling is a firewall-shape diff → the daemon clean-restarts.
  With a VPN on the phone the traffic rides `tun+` (the `tun+ RETURN`
  precedes the REJECTs), so ON is safe there.
- **Card identity + scan/import** (Settings → Encryption): the
  enrolled recipients list with per-card remove, added via the USB
  card read (no PIN, no touch — the fingerprint self-check refuses a
  mismatched key) or an armored public-key import (multi-key pastes
  supported); RSA-2048/3072/4096, ECDH nistp256/384/521 and Curve25519
  DEC slots supported (the curve-derived RFC 6637 KDF params + the
  fingerprint self-check; gpg-exported armored keys are the universal
  fallback). Imports of encrypted exports decrypt via the PLUGGED card
  (the card's own PIN + touch — no app-level prompt).
- **Remote + Push** (Settings → Remote): any git SSH remote
  (`git@<host>:<path>` or `ssh://…` — GitHub, GitLab, self-hosted;
  live-validated in the field) + the app's SSH identity (**dual
  source**: Android Keystore RSA-3072 screenlock-gated, or the
  YubiKey's OpenPGP AUTH slot exported as an OpenSSH line — RSA /
  ECDSA nistp256/384/521 / Ed25519 — signing over USB with the card's
  PIN + touch). The UI shows the SSH key's SHA256 FINGERPRINT only
  (the full line rides the copy button), with deploy-key instructions
  and a CLICKABLE deep link built from the remote (GitHub
  settings/keys, GitLab repository settings; self-hosted = no generic
  link). **Push: Rulesets / Logs** commit the signed (+ encrypted)
  exports and push over SSH — a first push to an EMPTY remote
  auto-enrolls it (the scaffold rides the same commit, no separate
  action); the signing/encryption/push work rides the progress
  interstitial, and the per-section STATUS LINES persist across it
  (process-wide holders — the "pushed …" result is still visible when
  the interstitial drops). Every failure surfaces the server's actual
  reason, and a rejected push is never reported as success. The sync
  repo is SEPARATE from the whitelist audit repo (the audit history
  stays private).
- **Start at boot** returns as a Daemon subsection (default on — the
  spawn waits for the first unlock and only while the daemon toggle
  is on).
- **Settings reorder + polish**: section order now Daemon (+ the
  Start-at-boot subsection) → AP isolation → USB → Server → Import →
  Export → Encryption → Remote → Submit; the bug-report dialog's
  actions swapped sides ("Open GitHub issue" left, cancel right) and
  the "No GitHub account?" fallback removed (GitHub issues are the
  supported path).

### The app-managed firewall (the headline)
- **AFWall+ becomes optional** — the supervisor applies and re-asserts
  its own firewall surface directly, layered above AFWall's chains
  when present, standing alone when not:
  - `DNSWL_INPUT` — the phone-wide INPUT default-deny (lo,
    established, DHCP, tether-DNS RETURNs; everything else NEW drops),
    alive in every daemon state;
  - `DNSWL_OUTPUT` — the static lockdown + the uid-0 exemptions
    (above AFWall's jump, v4 AND v6): loopback RETURN; the daemon's
    tunnel-bound upstream (udp/tcp `:53`, tcp `:853`) ACCEPT for
    **uid 0 only** — tcp/443 is gone (an all-UID tun+ :443 ACCEPT let
    every app bypass fw_OUTPUT/bw_OUTPUT/AFWall for all HTTPS); the
    resolver replies' ACCEPT (udp sport-5353 by uid-0, tcp
    sport-5353 by conntrack — xt_owner evaluates FALSE for TCP
    server-side SYN-ACK/TIME_WAIT segments, conntrack matches them
    while an app's outbound NEW TCP from sport 5353 stays governed);
    everything else tunnel-bound RETURNs DOWN to netd/AFWall/OS
    policy; and the **off-tunnel `:53`/`:853` REJECT lockdown** (any
    uid, both families — see the probe bullet below);
  - `DNSWL_FWD_CONFINE` — **the tether confinement: tethered clients
    can only egress via the VPN interface, in both switch states**.
    Daemon ON: the whitelist governs inside the tunnel (pairs,
    fail-closed tail). Daemon OFF: the tunnel flows unfiltered (the
    toggle's promise — the VPN's egress policy governs at the exit)
    while the confinement holds. The fail-safe: an intended-ON daemon
    crash leaves the persisting whitelist rules judging — fail-closed
    and visible.
- **Start at boot (default ON, Gatekeeper-gated, part of the signed
  config)**: `START_AT_BOOT` in the signed runtime config (same
  biometric flow as AP isolation/USB) — at `BOOT_COMPLETED` the app
  spawns the supervisor with the last signed whitelist/config, headless.
  ON by default (the safe posture: enforcement resumes after a reboot
  instead of silently staying off; existing installs get this too —
  turn it off in Settings if you want the old behavior). Two guards:
  the signed `daemon_enabled` flag stays the sole authority on
  enforcement (a deliberate disable is never bypassed by a reboot), and
  the daemon starts only after the phone's first unlock (FBE — the
  signed handoff files are credential-encrypted; earlier is
  impossible). A pending Magisk su prompt at boot → the spawn fails →
  the give-up ladder retries, visible in daemon.log; every boot
  decision (spawn or stand-down) is logged there too. Toggling it is
  NOT a firewall-shape change — the daemon hot-swaps the config without
  a restart.
- **The supervision notification now carries live status**: the
  daemon's running state names the ACTIVE SERVER ("Daemon running ·
  server_default (pid N)") — a multi-server install can see which
  whitelist set is enforced without opening the app. Spawning, respawn
  attempts, the give-up state, and the disabled state all keep their
  existing notifications (the disabled state removes the notification).
- **The off-tunnel DNS lockdown (the connectivity-probe fix)**:
  Android's connectivity probes are `PROTECTED_FROM_VPN` — netd/
  NetworkStack bypass VpnService even under Always-on + "Block
  connections without VPN" (observed live: probe DNS hit the tether
  server with Mullvad ON and blocking). The static `DNSWL_OUTPUT`
  REJECTs kill off-tunnel `:53`/`:853` at DNS resolution — any uid,
  v4 and v6 — so the probes never hit the wire and their follow-up
  HTTP checks have no IP to reach. Always-on by design: with the
  tunnel down the phone cannot resolve DNS off-tunnel (captive-portal
  sign-in and a Mullvad API-IP rotation during the down window need
  manual/network workarounds) — deliberate fail-closed, pinned as a
  documented limit.
- **AFWall+ custom script no longer required** — its INPUT plumbing is
  superseded by `DNSWL_INPUT`, its tunnel RETURNs by `DNSWL_OUTPUT`,
  and its per-iface FORWARD drops were dead rules (below VPN Hotspot's
  accept-all). The script stays optional-legacy for daemon-down
  hardening.
- **The USB tethering toggle returns** (parked in v1.2.8): pure signed
  config — the confinement and the daemon's coverage follow the iface
  set, no AFWall chore. The candidate set gains `ncm0` (the modern NCM
  gadget name — the RC1 device's actual iface, which the usb0/rndis0
  rules never matched). **Unconfigured USB is a total lockdown** (rc4):
  the confinement jump exists for every candidate iface regardless of
  the toggle, and an unconfigured iface's DROP sits first in the chain —
  nothing flows (not even tunnel-bound), in both conntrack states.

### P2P strictly follows the AP-isolate toggle
- **Client-to-client is governed by the AP-isolate toggle alone** —
  the whitelist never judges local addresses (the pairs/cidrs/static
  grants are internet-destinations-only):
  - AP-isolate OFF: client↔client flows plainly — the whitelist
    chain's marked early-RETURNs (per tether-subnet pair, at the chain
    top) hand the packet out before the pairs/cidrs/tail, and the
    confinement's tether↔tether RETURN passes it on;
  - AP-isolate ON: blocked — no early-RETURNs (the fail-closed tail),
    and the FORWARD-2 guard rejects the established fastpath flows.
- An interim design (a `DNSWL_P2P` holepunch-gate chain) was built and
  replaced by this simpler strict form during development.
- The crash exception is structural: an intended-ON daemon that DIES
  leaves its early-RETURNs in the kernel — the supervisor tightens the
  confinement on the death detection, so client↔client drops (as with
  all other traffic) until the daemon returns.

### The toggle's two flavors, distinguished
- **A deliberate OFF** (the Settings toggle) keeps the AP-isolate-
  governed posture: tunnel-only tethering, client↔client per the
  isolation setting.
- **An intended-ON daemon that DIES** (a crash, a system kill) tightens
  the confinement instead — the supervisor detects the death and the
  fail-safe drops client↔client and direct egress until the daemon
  returns. The distinction rides the signed flag: the supervisor knows
  the difference between "the user turned it off" and "it broke".

### The rc2→rc6 field fixes (the device walk's findings)
- **The supervisor's guard restore never actually ran** (rc4 root
  cause): the "restore" verb was joined into a shell pseudo-command
  (`iptables restore <multiline-stream>`) that no iptables binary
  understands — the guard's applies logged success while the DNSWL
  chains never existed on-device. It is now a real
  `iptables-restore --noflush -w 5` fed on stdin by a quoted heredoc
  (the stream inline in the command — no temp files), and `--noflush`
  is the contract: only the three declared chains change; the daemon's
  WHITELIST machinery, AFWall's chains, and netd's survive every apply
  (the rc3 walk's whole-table wipes came from the old shape).
- **Single-writer split**: while the daemon runs, its own bring-up
  restore carries the guard chains (it knows the flag, AP-isolate, and
  the tether set) — the supervisor's routine iptables surface is
  DELETED (the 30s guard pass, the state-shaped INPUT, the
  disable-time apply); what remains is ONE narrow fail-safe write at
  the daemon-down moments (the death-hook, the give-up ladder,
  ACTION_STOP — the confinement tightened for the respawn gap) plus
  the disable-residue sweep. The two processes can no longer restore
  over each other; the daemon's watchdog re-asserts the guard's jump
  layout (INPUT 1 / OUTPUT 1 / the confinement seat below the
  whitelist jump) like it re-asserts its own — **in both families
  now** (a displaced ip6tables guard jump re-seats on the same
  watchdog pass; the v6 off-tunnel DNS REJECTs live in that chain).
- **The tether confinement's terminal rule drops ESTABLISHED too** —
  a `--ctstate NEW`-only tail let pre-existing conntrack entries ride
  through a lockdown (the rc3 report: a USB client fully open on its
  old flows).
- **The rc2-era ANR class is closed out** by the honest guard-pass
  logging: every apply logs its full ApplySummary (restores, jump
  repairs, failures) — a transition-only log had hidden the entire
  rc3 failure spiral.
- **The handoff lock** (fcntl, both sides): the app's signed write
  batches and the daemon's bootstrap reads serialize on
  `servers/<id>/.handoff.lock` — a config+sig pair spans two renames,
  and a read landing between them fail-closed to embedded defaults.
  A held lock fails hard (the bring-up exits and the supervisor's
  ladder retries; the app surfaces a retryable error) — no unlocked
  mode, no indefinite wedge.
- **The daemon.log is app-owned now** — the app pre-creates it before
  the daemon spawns, so root's `>>` redirect appends to *our* file
  instead of creating a root-owned one: every log write on both sides
  is plain file IO (no shell, no quoting surface — the old
  `echo '<line>' >> file` broke on any apostrophe in an error
  message), and rotation is plain renames. The app's sandbox was
  always the security boundary; root ownership only ever blocked the
  app's own writes. One-time migration: a pre-rc4 root-owned
  `daemon.log` is replaced at the next spawn.
- **No shell substitutions in the supervisor's commands**: the spawn
  no longer reports its pid via `echo $!` — the pid is derived with
  the same pgrep + `/proc/<pid>/exe` verification the adoption path
  uses, and every emitted command is fixed tokens plus explicit
  values (the daemon was already pure argv).
- **The replies are device-bound, not fwmark-marked (rc6)**: the
  resolver's replies to tether clients are `SO_BINDTODEVICE`'d to the
  client's interface per reply — the route follows that interface's
  own routes, never the main table's default. The old fixed reply
  fwmark (`0x20000` = "netId 2") only worked on the boots where the
  tether's network happened to *be* netId 2 — netd's policy-table
  scheme moved underneath it (the rc4/rc5 walk's "tethering works
  sometimes"), and the per-network fwmarks are now tracked and logged
  (`reply anchor: <iface> … (netId N, table T, via …)`) as the
  verification points instead.
- **The INPUT baseline is STATIC (the rc8 redesign; the previously
  published rc's state-shaped predecessor is gone)**: both DNS ports
  are RETURNed in INPUT at all times — `:5353` serves the daemon's
  resolver when it runs; `--ctorigdstport 53` serves netd's proxy when
  it doesn't (the deliberate-OFF's no-whitelist DNS). Each is harmless
  in the state where it's "wrong", so the shape keys on NOTHING: no
  flag-driven flip, no apply at disable-time, the same rules forever —
  and the lockdown (the terminal DROP, NEW *and* INVALID) is
  maintained in every state. A crash with intent-ON stays fail-closed:
  the persisting PREROUTING REDIRECT keeps the clients' `:53`
  intercepted to the dead `:5353` — the DNS dies visibly (no netd
  fall-open). The disable path applies no guard write (the daemon's
  leave-behind IS the OFF posture) but runs the **disable-residue
  sweep** (an unclean daemon death on the disable transition must
  leave no daemon-owned inline rule behind — the client-mode killer
  was the per-tether-iface INPUT block-drop eating the phone's own
  inbound DNS replies).
- **The lifecycle + anti-thrash suite**: the enable/disable/crash/
  restart transition chains asserted end-to-end through the simulator,
  the re-assert cycles byte-stable (the re-assert war detector), the
  iface-map's renumbering guard, and the duplicate-confinement-jump
  collapse (two writers once both seated their own set and every
  check stayed green with ten jumps).

### Pre-release (RC) support in the pipeline
- Any hyphenated version (`1.2.9-rc1`) is a semver pre-release: the
  pipeline ships it as a **formal GitHub pre-release** (the badge,
  `releases/latest` unaffected, the semver precedence below the
  final), the notes map to the base version's section, and the F-Droid
  repo **refuses** pre-releases (stable-only). v1.2.9-rc1 was cut
  through this path.

### Housekeeping
- The stale-iface sweep: config-shape changes no longer leave orphaned
  per-iface rules behind (the keep_alive teardown never ran on those).
- The expected-behavior matrix: `android/v2/docs/FIREWALL_MATRIX.md` —
  the spec the simulator tests and the on-device ladder both assert.
- The firewall lifecycle is software-tested: an in-memory iptables
  simulator (SimIpt — moved out of the shipped APK into the test
  sourceset) drives the guard's apply/re-assert/teardown lifecycle,
  the AFWall-displacement war, the crash windows, and the full
  behavior matrix (a packet evaluator — which caught three real bugs
  during development: a packet-escape past AFWall's reject, the
  confinement seat's off-by-one, and a content-only placement check) —
  ~200 app-side tests + the daemon's suite.
- The concurrency-thrash regression suite: an order-faithful,
  family-faithful fake iptables drives the real Supervisor watchdog
  end-to-end, and the tests assert the re-assert cycles are **war-free**
  (the rule state byte-stable across cycles), that displacements
  recover in one cycle, that the confinement seat's decisions are
  pure and covered, that the handoff lock fails hard cross-process
  within its budget (via a `--dev-hold-handoff-lock` CLI test seam),
  and that the guard's apply and the daemon's restore never wipe each
  other's rules in either order.
- The release-notes policy: the repo keeps the full living history;
  the release artifacts carry ONLY the current release's section.
- The versionCode at the v1.2.9-rc1 tag: 464 (monotonic; v1.2.8
  shipped 430).

### Artifacts
- `dnswhitelist-v1.2.9-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.9-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.3-release.apk` — the red-team companion,
  hardware-key-signed (unchanged this release);
  `dnswhitelist-redteam-v0.1.3-debug.apk` — debug build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.8

The v1.2.7 → v1.2.8 delta. versionCode = the rev-list count at the
tag (monotonic; v1.2.7 shipped 427).

### The bug-report path (the headline)
- **Export → logs now builds the FULL diagnostic bundle by default**:
  a header (export timestamp + app version + a public-logs warning),
  `daemon.log`, the app's own logcat (`logcat -d --pid` — non-root),
  and — when root is granted — the **live firewall chain state**
  (`iptables-save`, `ip6tables-save`, FORWARD/WHITELIST `-L -v -n`
  counters). The chain dump is the artifact that diagnoses
  FORWARD-ordering disputes (AFWall's DROPs vs the daemon's whitelist
  jump) and pair-matching failures, which `daemon.log` alone cannot
  answer. Saved as `dnswhitelist-logs-<timestamp>.txt`.
- **New Submit → Bug report button**: a warning dialog (the bundle is
  PUBLIC — visited domains + tether-client IPs; redact first), the
  three-step flow, and a hand-off to a prefilled GitHub issue (title
  `Bug report <date>`; paste instructions in the body — no logs in the
  URL). No GitHub account? The bundle is self-contained — paste it
  anywhere.
- The daemon log now reads DIRECTLY (app-private file) — the old
  `su -c cat` added a root prompt for nothing.

### The toggle crash (found in the field, fixed)
- **Disable→re-enable crashed the app**:
  `ForegroundServiceDidNotStartInTimeException` — `ACTION_DISABLE`
  drops foreground status but keeps the service alive; the re-enable's
  `startForegroundService` delivery then had no `onCreate` (the only
  `startForeground` call site) and Android's 5-second contract killed
  the app. `onStartCommand` now re-promotes on EVERY delivery.

### Toggle serialization + the root-state fix
- **The enable/disable switch gates on a `toggleBusy` flag** (15s
  failsafe): the signed write + service action runs, and the switch
  re-enables only when the daemon CONFIRMS the target state (a running
  pid / a confirmed exit). The two directions can no longer overlap —
  the field incident: the disable's signed write raced a respawn that
  read the flag as absent and spawned anyway.
- **The root-denial path stops the supervisor** (nothing to supervise)
  and the recovery instruction is now "restart the phone" — the
  honest one: libsu's root verdict is process-static (it refreshes
  only at shell construction), so a mere reopen could not see a
  mid-session Magisk grant. **`RootState.request()` now tears the
  shell down unconditionally after reading the verdict** — the next
  invocation reopens a shell and re-execs `su`, so a grant stored in
  the interim applies at the next app open or respawn attempt; no
  process-lifetime verdict can go stale (the "red text persists after
  granting" bug), and no shell is ever opened AS a question.
- One known residual: the daemon's startup flag-read returned
  `Absent` while its own mtime-watch verified the same file seconds
  later — under investigation; the serialization narrows the window.

### The daemon .so is 16KB-page compatible
- The ELF's LOAD segments were 4K-aligned (`0x1000`) — the NDK
  linker's 16K default does not apply through rustc's android-target
  link line — so Android 15+ installers warned `libdnsdaemon.so is
  not 16kb aligned` (recent Pixels are 16KB-page devices).
  `build-daemon.sh` now links with `-z max-page-size=16384`; LOAD
  segments are `0x4000`, `zipalign -P 16` clean. The shipped v1.2.7
  binary carries the old alignment — this fix ships with v1.2.8.

### USB tethering: toggle parked for this release
- The Settings toggle is disabled for v1.2.8 (devices with it enabled
  keep their signed config; the daemon keeps covering usb0/rndis0).
  It returns in v1.2.9 with the app managing its own AFWall+ rule
  surface (no custom-script paste, no manual sync).

### Housekeeping
- The repo's living release-notes doc stays whole; the GitHub release
  artifacts now carry ONLY the current release's section (v1.2.7's
  artifacts accidentally shipped the entire historical file).
- The stray root-level logo duplicate removed (the icon lives in
  `fdroidrepo/repo-icons/`).
- The Settings page: the Submit section (Export → Import → Submit),
  the Setup section folded into Requirements, the setup text matching
  current behavior (fail-open disable, keep-alive close).

### Artifacts
- `dnswhitelist-v1.2.8-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.8-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.3-release.apk` — the red-team companion,
  hardware-key-signed (unchanged this release);
  `dnswhitelist-redteam-v0.1.3-debug.apk` — debug build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.7 (pending)

The v1.2.6 → v1.2.7 delta (30 commits, Dec 13–14). versionCode = the
rev-list count at the tag (monotonic; v1.2.6 shipped 395).

### Daemon hardening: the unsafe audit + the fuzzer (the headline)
- **Two crash bugs found and fixed** — both daemon-crashes on malformed
  input, neither reachable through normal operation but both real:
  - `parse_ct_event` sliced the body as `raw[20..nl_len]` with a guard
    that checked `nl_len > raw.len()` but never `nl_len >= 20` — a
    CT-shaped frame with a 1-byte nlmsghdr length made the slice a
    REVERSED range and panicked the event reader. The guard now
    requires the 20-byte minimum.
  - `parse_pubkey` / `find_sec1_point` scanned `0..=max` for a
    65-byte SEC1 point — on blobs SHORTER than 65 bytes the loop
    indexed past the end (`raw[0]` on the empty input, `raw[i..i+65]`
    one-past-the-end slices). Short blobs now reject cleanly (nothing
    shorter than a point can contain one).
- **The fuzz harness** (`android/v2/daemon/fuzz/`): four cargo-fuzz
  targets over the untrusted-input parsers — DNS wire (client queries +
  upstream responses), the NFLOG/ctnetlink frame readers, the
  AF_PACKET mirror-frame parser, the signed-file/pubkey parsers. All
  safe-Rust surface: a finding is a crash on hostile bytes, not memory
  unsafety. Bounded runs post-fix: 1.6M–18.8M execs per target, clean.
  Fuzzing runs on nightly and never ships — the pinned 1.98.1
  toolchain never fuzzes.
- **The unsafe policy, enforced**: `deny(unsafe_op_in_unsafe_fn)` +
  `clippy::undocumented_unsafe_blocks` at the crate root, and a
  `// SAFETY:` comment on every one of the 28 unsafe sites (all raw
  syscall shims in five files — socket/netlink/signal; all PARSING
  stays safe Rust). The comments are the audit: each states the exact
  C contract the block relies on.
- The embedded `libdnsdaemon.so` refreshed from the fixed source (md5
  `d62f3323…`, the byte-reproducible NDK build); daemon suite 291 +
  the fuzz regression vectors (`tests/fuzz_regressions.rs`) — 26/26
  suites green.

### Explicit root request + loud no-root surfacing
- Root is now requested explicitly on FIRST startup (the supervisor's
  spawn path opens the libsu main shell → the su prompt fires
  deterministically), not lazily mid-spawn.
- The silent failure is fixed: libsu falls back to a NON-ROOT shell
  when su is denied, which used to let the daemon spawn unprivileged
  and fail iptables forever while the notification read "Daemon
  running". The supervisor now checks the grant before spawning —
  refusal logs the reason to daemon.log and posts "No root: grant in
  Magisk, then reopen the app"; the Domains page shows a persistent
  banner until granted.
- Supervisor log lines no longer vanish without root: the daemon.log
  append falls back to a direct (unprivileged) write when the shell
  write fails.

### USB tethering support (opt-in, default off)
- New Settings toggle "USB tethering": adds the client-facing gadget
  interfaces `usb0` (most devices) and `rndis0` (Samsung/Qualcomm) to
  the signed config's `TETHER_INTERFACES`. Default OFF — prefer
  ethernet (or Wi-Fi) tethering; USB network drivers have a weaker
  security record and a malicious cable/accessory can present itself
  as a tether client.
- Flipping the toggle is a signed config change (Gatekeeper prompt),
  same as AP isolation; the daemon's hot-reload clean-restarts on the
  shape diff. Unused names are inert — the daemon's subnet resolution
  drops interfaces without an IPv4 address, so nothing is generated
  until a USB client actually appears (the watchdog self-heals it in
  within ~10 s).
- `afwall_custom.sh` carries the matching usb0/rndis0 rules as
  commented-out lines (uncomment when the toggle is on — the INPUT
  RETURNs must NOT ship enabled while the daemon isn't covering USB,
  or rogue gadget traffic would slip past AFWall's NEW drop).
- App-side only: no daemon code change (the daemon already iterates
  `TETHER_INTERFACES` generically and accepts the names).

### Release machinery: the trust-chain fingerprint fix
- `cmd_repo`'s index-cert extraction (the "silent killer") — the
  fingerprint line carries a log-timestamp prefix, and the old
  extraction glued the timestamp digits onto the cert hex, so the
  trust-chain invariant could never pass and the F-Droid deploy died
  after a full index signing. The extraction now takes the LAST
  spaced-hex run on the line (sandbox-tested in
  `scripts/test-release.sh`; the daemon's cargo tests also ride the
  local test suite with the widened config fixture).

### Toolchain: Gradle 8.7 → 8.13 (both apps)
- Both gradle wrappers move to 8.13 (AGP 8.4.1 unchanged — forward-
  compatible); one shared dist across this repo and offlinepass.

### Docs
- README install flow rewritten (the QR + fingerprint + the
  authoritative-source caveat); the android guide gained the Magisk
  manager step; the fdroid metadata summaries/descriptions for both
  apps.

### Artifacts
- `dnswhitelist-v1.2.7-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.7-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.3-release.apk` — the red-team companion,
  hardware-key-signed (unchanged this release — no redteam source
  change; the already-staged signed APK rides both channels);
  `dnswhitelist-redteam-v0.1.3-debug.apk` — debug build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.6

The v1.2.5 → v1.2.6 delta. versionCode = the rev-list count at the
tag (monotonic; v1.2.5 shipped 371). No daemon behavior change — the
shipped `.so` is rebuilt from the same source (the signature surface
is unchanged; pairing and upgrades are unaffected).

### Enroll interstitial on the pages' Enroll screen lock buttons
- The Settings enroll-and-restore ceremony showed the
  restore/enroll interstitial during the ~4–10 s StrongBox keygen +
  re-sign window — but the standalone Enroll screen lock buttons on
  the domains page (the start destination) and the static-ipset page
  ran the same heavy work inline behind a frozen button with only the
  final message. Both now run the same `ProgressEvents` ceremony:
  full-screen interstitial with the live log tail (keygen → re-signed
  N servers → result) and the post-done store-epoch reload, identical
  to the Settings flow.

### Daemon cross-compile wired into the app build (`build-daemon.sh`)
- `preBuild` now runs the new `daemon/build-daemon.sh`,
  platform-aware: termux builds natively (bionic std, no NDK — the
  existing on-device flow), Linux/desktop cross-compiles via the
  Android NDK (minSdk-24 clang wrapper as the linker; NDK found via
  `$NDK_DIR` → `$ANDROID_NDK_HOME` → `$ANDROID_HOME/ndk/*` →
  `~/android-sdk/ndk/*`; `~/.cargo/bin` is probed when gradle-spawned
  environments lack it on PATH). A fresh compile always wins.
- The committed `jniLibs/.../libdnsdaemon.so` stays in git but is
  DEMOTED to an advisory fallback for toolchain-less machines (loud
  deprecation warning). The script removes the stale target binary
  up front, so a failed build can never masquerade as fresh — the
  fallback ships only the tracked source-of-truth binary. This is
  the F-Droid alignment step: the build recipe runs `build-daemon.sh`,
  so repository builds compile the daemon 100% from source.
- The desktop is now a full-capability bump machine, verified
  end-to-end with NDK r27c: fresh cross-compile → jniLibs refreshed →
  release + debug APKs rebuilt (packaged `.so` md5 == the fresh
  build).

### Warning cleanup (12 → 0)
- `cargo fix`: unneeded `mut`s, unused vars (`_y`, `_cfg`), an unused
  `atomic::Ordering` import.
- The dead `NFQNL_MSG_*` constants are now USED at their call sites
  (the magic literals had carried the constant names in comments);
  the self-questioning "hmm — see below" comment is replaced with the
  confirmed uapi values. `CADENCE_SKIP_THRESHOLD` (50k) deleted —
  leftover of an earlier cadence ladder; the implemented skip gate is
  `CADENCE_WARN_THRESHOLD` (100k), and the conntrack module doc now
  matches the code (1 s under 5000 / 10 s over 5000 / skip+warn over
  100k).
- Daemon test suite grew to 289 (the README said 238) — all green;
  app unit tests 86, green.

### Repo hygiene
- The three APKs committed under `android/v2/` (the signed v1.1.1 apk
  and the app-release-unsigned-173/174 staging snapshots) dropped via
  `git rm` at HEAD — the release pipeline's own invariant says
  artifacts are NOT committed into git; history untouched.
- Full-build instructions (both variants, both platforms) consolidated
  in `android/v2/README.md`.

### F-Droid client distribution via our own repo (same signing key)
- The app ships through an F-Droid-style repo under our control —
  served from GitHub Pages (`fdroid/`, branch `gh-pages`,
  `scripts/release.sh repo`) — built from the SAME YubiKey-signed APKs
  as the GitHub releases. No re-signing, no rebuilds, no reinstall
  friction: an APK sideloaded from GitHub upgrades seamlessly to
  repo-served updates, and F-Droid client users get automatic updates
  after a one-tap repo add (deep link / QR on the docs page — custom
  repos aren't in the stock client's default search; discovery is via
  the README).
- Not submitted to f-droid.org: that repo re-signs every APK with its
  own keys — shipping there would mean a different signing key than
  the GitHub releases, i.e. reinstalls for anyone switching channels.
  The gradle fallback version constants (build auto-bumps them at tag time)
  still name every tagged release for no-git builds and any future
  packaging work.

### Release machinery: implicit version bump + tag at build; YubiKey-signed F-Droid repo
- `scripts/release.sh build` now owns versioning: the FIRST build of a
  version rewrites the static fallback constants in
  `android/v2/app/app/build.gradle` (`def gitCount` / `def gitName` —
  what no-git builds use), commits them, and tags `v<version>` at that
  commit — the release commit's rev-list count IS the gitCount it
  writes (self-consistent; restage builds are no-ops; a tag existing
  elsewhere dies instead of shipping a mismatched versionName).
  `scripts/release.sh publish` re-checks as a safety net.
- New `scripts/release.sh repo <main-version> [redteam-version]`:
  publishes the STAGED, YubiKey-signed APKs as a personal F-Droid repo
  on GitHub Pages (`fdroid/repo` on the gh-pages branch). fdroid update
  reads versionCode/versionName from each APK's signing block — nothing
  is rebuilt or re-signed, and the repo INDEX is signed by the same
  YubiKey (PKCS11, PIN prompted at runtime) — one key, one trust root;
  F-Droid client installs upgrade seamlessly from the GitHub-released
  APKs. (f-droid.org is skipped deliberately: it re-signs with its own
  keys, which would force reinstalls when switching channels.)

### Release tooling hardening (reproducible daemon + test suite)
- **Byte-reproducible daemon builds**: `android/v2/daemon/rust-toolchain.toml`
  pins rustc (1.98.1), and `build-daemon.sh` remaps the three absolute-
  path leaks rustc bakes in (workspace dir, cargo registry sources,
  OUT_DIR) — the same commit now builds to a byte-identical daemon on
  any checkout path/machine with the same NDK (verified three ways:
  two checkout paths + genuine-downloaded vs linked toolchain, all
  `c0d30b61…`). The committed `jniLibs` binary was refreshed to that
  reproducible output — the advisory fallback is now the true build.
- `scripts/test-release.sh` — 20 sandbox tests covering every branch of
  `scripts/release.sh`: versioning bump/tag semantics, repo staging +
  index gating, GPG roundtrip with tamper detection, resumable
  sign/publish, multi-version accumulation, the redteam no-daemon leg.
  Runs memory-contained (~50 s, systemd scope) with opt-in `--card`
  (live YubiKey index signing) and `--full` (gradle) suites.
- `cmd_repo` now enforces two prod invariants on every run: the staged
  APK's versionCode must equal the release commit's `gitCount` (a stale
  APK staged under the new release name dies) and the index signing
  cert must equal the APK signer cert (F-Droid installs stay
  upgradeable from the GitHub releases).
- `sign.sh`: build-tools pinned to 35.0.0 (bump in lockstep across the
  repos' sign scripts).
- Install docs: F-Droid repo (default) + direct download, QR +
  fingerprint in `android/v2/README.md` § Install.

### Artifacts
- `dnswhitelist-v1.2.6-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.6-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.3-release.apk` — the red-team companion,
  hardware-key-signed (unchanged this release);
  `dnswhitelist-redteam-v0.1.3-debug.apk` — debug build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.5

The v1.2.4 → v1.2.5 delta. versionCode = the rev-list count at the
tag (monotonic; v1.2.4 shipped 360).

### Threaded UDP query workers — re-applied and shipped (the headline)
- `2e5894c` restores `ee95616`'s per-query detached workers onto main:
  the accept loop ONLY recv()s + rate-checks (floods are shed BEFORE
  any spawn) and hands (data, src) to a detached worker; replies go
  out via a cloned socket (`try_clone` — UDP send_to needs no state);
  each worker lives one query. One slow upstream (5 s timeout × 2
  retries) can no longer freeze all UDP DNS — the original ~1.25 MB
  receive-backlog mechanism that made v1.2.4's shipped `.so` serial
  (`ee95616` was lost in `020a6e0`'s stale-copy re-apply; the v1.2.4
  corrections below tell that story).
- Verified live by behavior: 8 real upstream fetches answered within
  one RTT window (arrival spread <15 ms). The reply-error counter
  rides the cloned-socket closure via the server's `ListenerStats` Arc.
- The pair-apply worker (`423cc29`) is orthogonal and unchanged.

### Adversarial hardening for the threaded workers (`601f96d`)
- **GLOBAL concurrent-worker cap** (`UDP_WORKER_CAP` 64): the
  per-client rate limiter bounds ONE client, but a tether-adjacent
  attacker with a raw socket can SPOOF source IPs (a new limiter
  bucket per packet = unlimited bursts). CAS increment in the accept
  loop — at cap the query is DROPPED (fail-closed: DNS retransmits;
  loss tolerated) and a warning logs at most once per 60 s with the
  suppressed drop count. The worker decrements on exit. 64 ≈ 250
  clients of burst headroom; the phone CPU dies around a few hundred
  concurrent upstream fetches anyway.
- **RATE-LIMITER PRUNE WIRED**: `RateLimiter::prune()` existed but was
  never called — buckets grew per distinct source IP forever (a
  spoofed flood grew memory unbounded). The watchdog's 10 s tick now
  prunes buckets idle >300 s (udp + tcp limiters).
- Tests: a 10k-spoofed-source flood → prune returns memory to zero
  and keeps ACTIVE buckets (token state preserved); a 500-thread
  storm → exactly CAP held, 500−CAP dropped, counter exact.
  rate_limiter ×9, daemon_loop ×12 — all suites green.
- The embedded `libdnsdaemon.so` carries both (md5 `802e10ce`,
  matching the live daemon on-device).

### App: the config re-sign can no longer resurrect a close policy (`6a3ccf9`)
- SettingsPage's AP-isolate toggle published the STALE
  `teardown_policy` pref (default `fail_closed` on fresh installs; a
  persisted `fail_open` survived there) — re-signing the config with a
  removed close policy through a side door. Hardcoded `keep_alive`
  (the only close policy), the dead `mode` var and the stale "3-way"
  comment dropped. Red-team app: all four build warnings cleared
  (deprecated `allNetworks`/`dhcpInfo` suppressed with the API-31
  rationale — no enumeration replacement; the guided-sweep docs now
  use the daemon toggle, below).

### Guided sweep uses the daemon toggle (behavior docs)
- Closing the app no longer stops the daemon (`keep_alive` is the only
  close policy) — the `--guided` fail-closed sweep now prompts to
  DISABLE the daemon via the app's signed Settings toggle instead of
  closing the app. `redteam.py` prompt strings + the suite READMEs +
  the companion app's own guided prompt (`Suite.kt`) updated (probe
  logic unchanged).

### Artifacts
- `dnswhitelist-v1.2.5-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.5-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.3-release.apk` — the red-team companion,
  hardware-key-signed (versionCode 5 — binaries changed for the
  warning cleanup, probe set unchanged from v0.1.2);
  `dnswhitelist-redteam-v0.1.3-debug.apk` — debug build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.4

The v1.2.3 → v1.2.4 delta (64 commits, Dec 8–11). versionCode 360.

### Daemon data path: the stall family (the headline)
- **TTL-bounded pair retention with hot-swap** (`356f3e0`): a
  whitelist change no longer restarts the daemon — the cached-IP
  stall (the ".37 hole": previously-seen clients dark after an
  edit) is gone. Restart-window drops and the connmark fastpath
  return in the same rebuild (`020a6e0`, `29d6140`).
- **Async pair-apply worker** (`423cc29`): kernel firewall writes
  moved off the DNS-reply critical path (one ordered worker drains
  the bounded pair queue — deletes never dropped, overflow drops the
  OLDEST insert: fail-closed direction).
- **Take-over recovery ~1s** (`ac8dfc5`): the nat re-assert rides the
  1s tick (was a 10 s window); the re-assert does a scoped conntrack
  flush so pinned DNS flows re-route (`e2bb653`).
- **Loud no-iface WARNING** (`8006ea9`): tether DNS is dead until the
  subnet detector sees a link (≤10 s) — without the line the symptom
  was a blank log beside a healthy-looking daemon.
- The embedded `libdnsdaemon.so` carries all of it (md5 `b68de174`,
  matching the live deployment device).
- **Reverted before release** (`020d762`): two experimental data-path
  changes did NOT ship — the threaded UDP query workers (`ee95616`)
  and the SO_NO_CHECK socket option (`c3a3f13`, the r8152
  reply-corruption fix) — the UDP path is back to the v1.2.3 serial
  loop pending the client-DNS diagnosis. The connmark
  fastpath/restart-window drops/selective-flush trio was re-added
  measured (`020a6e0`).
  - **Follow-up (next release): finish the parallel-UDP experiment.**
    The threaded accept loop was verified live once (`56299c5`: 5/5
    replies, 30 ms p50, Recv-Q 0) but lost in the `020a6e0` re-apply —
    the serial loop it left behind is the diagnosis's cause-#1 stall
    (1.25 MB unread backlog when upstream is slow). Re-apply
    `ee95616`'s block, live-verify again, and evaluate SO_NO_CHECK on
    live bad-checksum evidence. NOTE: the v1.2.4 embed commit
    (`29d6140`) message wrongly claims the .so carries threaded
    workers — the binary is serial (its strings match this source).

### Static IP whitelist grants (daemon + app + redteam)
- Signed **ipset handoff files** (`8fc1a34`): per-protocol static
  grants now insert `-I WHITELIST` rules at bring-up and re-assert
  through the watchdog `-C` cycle after flushes.
- App: **IP Blocks tabbed hub** (`7d98ca4`) — "Blocks" (live blocked
  flows, pin-a-pair) and "Whitelist" (static grant manager) tabs;
  entries validated comma-split + strict IP/CIDR at the door
  (`a2a7a59`).
- Red-team companion source gained the **static-IP probe family**
  (`2ee8b94`: fw.static_ip_tcp/udp/dot853/no_dns + icmp.static_ip +
  dark-sweep extension; 119 app / 147 linux counts) — SHIPPED as
  companion v0.1.2 (versionCode 4).

### Backup / restore / import rework
- **Zip backup + verified restore** (`4648331`): full-server-tree
  export, signature-verified per file, one Gatekeeper ceremony for
  the whole rebuild; failures name the server that died.
- **Imports are merges, restore is replace** (`6fbe04d`): picked-file
  (SAF) imports replaced the paste fields (`8cb336c`); imports merge
  into the live lists, restore rebuilds from the SIGNED wire file.
- Restore hardening: manifest export/verify/restore 1:1
  (`6667701`), bare-pubkey scaffold rejected (`ca785ab`), restore
  hops to main before the prompt (`8493087`), interstitial gains a
  progress bar + live log stream (`6385152`), auto-enroll +
  store-epoch re-key fixes the post-restore blank list (`f94c599`).

### Signed daemon enable/disable
- **The toggle** (`3af2d85`): a signed `daemon_enabled` flag — off
  means the daemon self-tears-down (fail_open) on its own watch; the
  supervisor idles (no respawn) but the UI can re-enable in place.
  `keep_alive` is the only close policy now.

### One wire format
- **ONE wire format for the handoff files** (`78a61a1`): the "9 row"
  bug died — every reader/writer speaks the same format, legacy
  raw-text parsing survives only as a migration path.

### Diagnostics + docs
- NFLOG raw-block logging closed out (`594fa01`…`6ddbcfb`): tap
  prefixes live, conntrack-events correction, tap-death self-heal,
  multi-iface taps, trimmed tee tail.
- The random cloudfront lookups attributed (`83b1c03`): Cape Matrix
  telemetry (`/v1/logs`) + GrowthBook feature-flag polls — blocked
  by the gate all along; three-source method (PCAPdroid per-UID,
  APK strings, GitHub org).
- Settings gained Requirements / Setup / Use / How-it-works sections
  (`7f3baf4` and friends): root + VPN Hotspot + AFWall+, the 5-step
  daily flow, and the signed-config ceremony explained.

### Infrastructure
- CI: tests workflow (python matrix, cargo test, redteam gradle
  unit tests) + README badge (`b37fda4`); python-tests pinned to
  3.14 (`379416f`).
- v6 residue purge: v6 snapshots via ip6tables, shape-exact dedup,
  3 regression tests (`26b96be`).
- App: build-warning cleanup (`d0d6826`) — unused vars/params,
  deprecated `Notification.setPriority`, dead Settings state.

### Artifacts
- `dnswhitelist-v1.2.4-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.4-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.2-release.apk` — the red-team companion,
  hardware-key-signed — first binaries carrying the static-IP probe
  family; `dnswhitelist-redteam-v0.1.2-debug.apk` — debug build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.3

The v1.2.2 → v1.2.3 delta.

### Red-team companion (android/redteam)
- **Process-scoped RunState** (`fb59006`): run state (results/running/
  stopping/job/scope) and the config fields moved out of onCreate
  locals into a process-scoped singleton — activity recreation
  (minimize → return, rotation) rebinds to the same state, so an
  in-flight run stays visible and unsaved config edits survive;
  `onDestroy` interrupts a live run (in-flight probe finishes, the
  never-reached tail is marked STOPPED — brown card, `[STOPPED]` report
  lines). Force-stop/process kill remains a fresh app by design.
- **Sinkhole semantics** (`42260ee`): the probe-side leak checks used
  `realAnswer`, which counts a sinkhole 0.0.0.0 answer as data —
  flagging the documented correct posture as FAIL. Fixed for
  `dns.tcp_blocked` (parity with `dns.blocked`), `dns.malformed`
  (canary = aliveness check), `dns.direct_5353` (fail only on routable
  answers), and `fc.dark_sweep` (realRoutableAnswer — a sinkhole in
  fail-closed is not connectivity).
- Version 0.1.1 (versionCode 3).

### Release infrastructure
- The red-team companion rides the full pipeline as a first-class app:
  `android/v2/sign.sh` gained the app toggle (`./sign.sh redteam`
  YubiKey-signs the redteam release APK), and `scripts/release.sh`
  gained the app axis — `build|sign|verify <version> [main|redteam]`
  with per-app staging (`dist/v<version>/`, `dist/redteam-v<version>/`),
  while `publish <main-version> <redteam-version>` is the only step
  that combines them: one tag, one GitHub release, a merged
  SHA256SUMS.txt across both apps.
- The redteam release APK is now hardware-signed like the main app
  (previously debug-signed by design; the v1.2.0 companion APK was
  staged by hand and missed the GPG layer).

### License
- The repo ships the canonical GPLv3 `LICENSE` and a README License
  section (`SPDX-License-Identifier: GPL-3.0-only`).

### Artifacts
- `dnswhitelist-v1.2.3-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.3-debug.apk` — debug build, dev/test installs
- `dnswhitelist-redteam-v0.1.1-release.apk` — the red-team companion,
  hardware-key-signed; `dnswhitelist-redteam-v0.1.1-debug.apk` — debug
  build
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact (both apps merged)

## v1.2.2

The v1.2.1 → v1.2.2 delta.

### Fresh-install pairing fix (the headline)
- v1.2.1 shipped a jniLibs daemon binary that PREDATED the
  `rsa2048-pss` support in `signed_files.rs` (`3ccff3c` switched the
  app's keygen to RSA-2048-PSS — the spec-mandated StrongBox RSA size —
  but the shipped `.so` only knew `mldsa87`/`rsa4096-pss`). On a fresh
  install the first signed push carried a
  `dnswhitelist pubkey v2 rsa2048-pss` pubkey file the daemon rejected
  with `pubkey unparseable (unknown algorithm?)` — TOFU never
  completed and the tether stayed dark. v1.2.2 refreshes the binary
  from current daemon source (238 tests green, carries the
  `rsa2048-pss` tag). No version-trap risk: with TOFU never completed
  there are no persisted floors — the fixed build simply re-pairs.
- Enroll subtitle fixed: "creates the signing key (RSA-4096)" →
  RSA-2048 (keygen has been RSA-2048 since `3ccff3c`).

### AFWall+ custom script documented
- `android/v2/afwall_custom.sh` — the canonical AFWall+ custom-script
  rule set for new installs (`afwall-input` default-deny chain, tun+
  DNS/853/443 RETURNs, tether-interface FORWARD drops), copy-paste
  into AFWall+ → Preferences → Custom script; linked from both
  READMEs.

### Artifacts
- `dnswhitelist-v1.2.2-release.apk` — hardware-key-signed (YubiKey
  PKCS11) — the device-install artifact
- `dnswhitelist-v1.2.2-debug.apk` — debug build, dev/test installs
- `*.asc` — detached armored GPG signatures; verify:
  `gpg --verify <file>.asc <file>`
- `SHA256SUMS.txt` — sha256 of every artifact

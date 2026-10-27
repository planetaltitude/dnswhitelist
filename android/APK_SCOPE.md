# APK Scope — dnswhitelist Android app

Decisions from the 2026-10-26 scoping session. This document records *choices
and rationale*; implementation details live in the work breakdown (§6) and
will be refined by spikes before any UI code.

---

## 1. Goal

Replace the run-Termux-forever model with a single installable APK:

- DNS whitelist daemon runs persistently (boot-to-boot) without Termux
  sessions.
- UI pages for: whitelist domain add/remove, IP whitelisting flow (see §4),
  and live log viewing.
- **Least privilege**: the daemon does not run as root. Only a minimal,
  protocol-restricted helper process holds elevated capabilities.

## 2. Architecture (decided)

```
┌─ APK (one package) ──────────────────────────────────────────────┐
│  Kotlin/Compose UI              Foreground Service (lifecycle)   │
│  ├─ Domains page                ├─ spawns unprivileged daemon:   │
│  ├─ IPs page (PTR → whitelist)  │   filesDir python/daemon.py    │
│  └─ Logs page (live tail)       ├─ talks to root helper (libsu)  │
│                                 └─ restart/backoff supervision   │
│      ▲ file IPC: whitelist.txt (atomic writes), daemon.log (tail) │
└──────┼───────────────────────────────────────────────────────────┘
       │
  Root helper (libsu app_process, uid 0, fixed protocol — §3)
       │
  kernel: iptables / NFLOG netlink / SO_MARK
```

### 2.1 Broker split (least privilege) — the core decision

Full root is **not** required. The daemon's entire privileged surface is
three operations, all needing only `CAP_NET_ADMIN` (SO_MARK:
`CAP_NET_ADMIN`, kernel ≥5.17 `CAP_NET_RAW`):

| Privileged op | Daemon location | Delegation |
|---|---|---|
| iptables/ip6tables mutations | `build_iptables_commands` + `_run()` | Helper runs **prebuilt templates only** — never arbitrary argv. Argv-injection surface shrinks vs. run-as-root. |
| NFLOG netlink socket (`AF_NETLINK`, `NETLINK_NETFILTER`, group 1) | `_nflog_consumer()` | Helper subscribes and relays parsed `(src, dst, proto, prefix)` tuples (or raw datagrams; parsing stays in the unprivileged daemon). |
| `SO_MARK 0x20000` on client-facing reply sockets | `_apply_reply_mark()` | Helper creates the reply UDP socket, sets the mark, **passes the FD** over the helper channel (`ParcelFileDescriptor` side; Python receives via stdlib `socket.send_fds`/`recv_fds`). |

Everything else — DNS resolution, qname hygiene, rate limiting, whitelist
hot-reload, logging, the watchdog — runs **unprivileged** in the Android app
sandbox (`untrusted_app` SELinux domain). A daemon bug or DNS-parser
compromise no longer means kernel firewall compromise.

A `HELPER_MODE` config flag gates the delegation; the existing run-as-root
path stays intact as the Termux fallback/debug mode. No daemon logic is
rewritten — only `_run()`, `_nflog_consumer()`, and `_apply_reply_mark()`
gain a delegate branch.

### 2.2 Helper implementation — Kotlin via libsu (decided)

- **Chosen**: Kotlin helper run as root through libsu's remote-daemon /
  `app_process` pattern. JVM memory safety, same repo/toolchain as the UI,
  no NDK, narrow AIDL-style protocol.
- **Viable alternative** (target hardware is MTE-capable): static C binary,
  built **dynamically against bionic** with the Android memtag ELF note so
  it receives MTE protection on-device. Rejected as primary only because
  JVM safety makes MTE reliance unnecessary; revisiting is cheap.
- Language grants no privileges on Android — capabilities + SELinux domain
  decide. The least-privilege gain comes from the narrow protocol, not the
  language.

### 2.3 Bundled Python runtime

Relocatable aarch64 CPython shipped as an APK asset, extracted to
`filesDir/python/` on first run. No Termux dependency at runtime.
**Risk**: CPython-on-bionic is the biggest unknown — Spike A (§7) before any
other implementation work. **Second risk**: Android 10+ W^X restricts
`exec()` from app-writable dirs; may need an exec-allowed path
(`nativeLibraryDir`-adjacent workaround).

### 2.4 Daemon lifecycle — app-managed (decided)

- App's foreground service spawns/supervises the daemon (restart with
  backoff, captures stdout/stderr → `daemon.log`).
- Boot persistence: Magisk `service.d/dnswhitelist.sh` runs
  `am startservice` on the app after boot; the app then spawns the daemon
  as usual. Daemon dies if the app is force-killed (accepted tradeoff).

### 2.5 Explicitly rejected alternatives

- **In-process Chaquopy**: `SO_MARK` and the NFLOG consumer require
  in-process `CAP_NET_ADMIN`; an app-uid process cannot elevate its own
  socket ops via `su -c` children. Reply path breaks under VPN+uid rules.
- **Full Kotlin daemon rewrite**: re-implements and re-tests a year-class
  of hardening (qname hygiene, rate-limit/watchdog races, NFLOG parsing)
  for no privilege benefit.
- **Magisk module owning the daemon**: weaker lifecycle (app-supervised is
  sufficient) and splits the trust surface across two installers.

## 3. IPC contract (files only)

- `whitelist.txt` — UI writes atomically (temp file + rename, matching
  `whitelist.py`); daemon mtime-reloads on next query (already
  implemented, no daemon change).
- `daemon.log` — single-line sanitized log contract (README "Logging
  contract" table) is the machine interface; UI tails and filters it.
- Helper channel — libsu binder/unix-socket, fixed protocol (§2.1).

## 4. UI pages

1. **Domains** — list/add/remove whitelist entries. Atomic writes to
   `whitelist.txt`.
2. **IPs** — parsed from `daemon.log`: `[.] Matched` client↔resolved pairs
   and `[-] Raw block` source IPs (NFLOG). Tap an IP → **reverse-DNS (PTR)
   lookup** sent by the app itself through the tunnel (`x.x.x.x.in-addr.arpa`
   to `UPSTREAM_DNS`; the phone is control-plane) → show domain → one-tap
   "add to whitelist". This is the IP-whitelisting flow.
3. **Logs** — live tail with prefix filter chips (`Matched` / `Blocked` /
   `Raw block` / `[!]` / `[*]`), scroll-lock, copy.

## 5. Inbound firewall (decided: daemon owns tether INPUT, AFWall owns the rest)

**Ownership (revised after on-device inspection 2026-10-26):** AFWall's
`afwall-input` default-denies internet-facing INPUT (conntrack RETURN,
DHCP 67/68 + DHCPv6 546/547 holes, NEW DROP) but **RETURNs the tether
interfaces unfiltered** — so AFWall cannot be the owner of the tether
posture. The daemon owns the tether-INPUT baseline; the phone's own INPUT
stays as AFWall configures it (observed sound for internet-facing INPUT).

**Baseline built by `build_inbound_baseline_commands`** — per tether
interface (`wlan1`/`eth0`), inserted at `INPUT 1` so our rules evaluate
above the `afwall-input` jump (deterministic regardless of AFWall drift):

```
v4: DROP   all on the iface            (protocol-agnostic, no conntrack)
    ACCEPT udp --sport 68 --dport 67  (DHCP hole for vpnhotspot's dnsmasq)
    ACCEPT tether subnets :5353       (resolver port, build_input_rules)
v6: DROP   all on the iface            (unconditional — AAAA stripped, v6
                                        transit already REJECTed in FORWARD)
```

No conntrack: DNS replies egress via OUTPUT (reply sockets), nothing
legitimate runs on the phone for tether clients to hold established
connections to, and dropping conntrack use avoids table-exhaustion
surface. Tether clients lose ping-to-phone (accepted; add a hole only if
debugging demands it).

- **Watchdog re-asserts** the baseline via the existing `-C`-gated add
  pattern; logs `[!] Inbound baseline missing; re-asserting` on the
  missing→repaired transition and `[*] Inbound baseline restored` when
  re-confirmed (state-change dedup, no per-cycle spam).
- **Fail-closed**: `_firewall_ready()` requires the v4+ v6 baseline DROPs
  in addition to the FORWARD jump and REDIRECTs — the daemon serves no
  queries with tether INPUT open.
- On-device checklist (TEST_PLAN): DHCP lease works from a tether client;
  phone's own apps unaffected; tether client cannot reach phone services
  on other ports; AFWall reload does not strand the baseline.

## 6. Work breakdown (spike-first order)

| # | Task | Notes |
|---|---|---|
| 1 | **Spike A: CPython on bionic** | Extract relocatable aarch64 build, `import socket/struct/json`, resolve a query over the tether path. Gate for everything else. |
| 2 | **Spike B: libsu helper on target ROM** | FD passing + SELinux denials + iptables template invocation as app-spawned root. |
| 3 | Daemon: `HELPER_MODE` | Delegate `_run()`, `_nflog_consumer()`, `_apply_reply_mark()`; protocol unit tests (pure Python). |
| 4 | Daemon: tether-INPUT baseline | `build_inbound_baseline_commands` + watchdog re-assert/drift warning + fail-closed gate + tests. Done (Termux mode). |
| 5 | APK: Compose scaffold + 3 pages | File IPC only (§3, §4). |
| 6 | APK: helper integration | libsu daemon channel, FD passing, template registry. |
| 7 | Boot script + manifest | `service.d` starter; `android:memtagMode="sync"` for defense-in-depth. |
| 8 | Docs | README threat model (broker split, inbound row), TEST_PLAN additions. |

Build host: PC with Android Studio/SDK (JDK 17, standard Gradle). No
Chaquopy.

## 7. Risks

| Risk | Mitigation |
|---|---|
| Relocatable CPython on bionic (highest unknown) | **Spike A PASSED (2026-10-27, Android 17, targetSdk 28)**: Termux's relocatable aarch64 CPython 3.14.8 runs in the app sandbox — full daemon import set + stdlib loads (`IMPORTS-OK`). Findings below (§7.1). |
| W^X `exec()` restrictions (Android 10+) | **Measured**: exec from `filesDir` denied (errno 13, dontaudit'd, NOT targetSdk-scoped on this ROM) — but **exec from `nativeLibraryDir` works**. Ship the interpreter as `jniLibs/libpyexec.so` + `useLegacyPackaging`; `dlopen` from filesDir is equally denied, so lib-dynload modules also ship in `jniLibs` under original names, found via `PYTHONPATH=<nativeLibraryDir>`. Child needs `LD_LIBRARY_PATH=<nativeLibraryDir>` (execve does not search it). Details in `~/spike-cpython/FINDINGS.md`. |
| SELinux denial of app-spawned `su` on the target ROM | Spike B; libsu handles most ROMs. |
| AFWall script drift (inbound baseline lost after edits) | Watchdog verify logging (§5); fail-closed visibility. |
| Helper FD-passing subtlety (reply-socket correctness) | **Partially proven (HELPER_MODE, 2026-10-27)**: app→root SCM_RIGHTS works (markfd live-verified); root→app SCM_RIGHTS is silently stripped cross-SELinux-domains (Termux debug helper runs `u:r:magisk:s0` — the receiver gets no ancillary data). The daemon therefore binds listeners unprivileged and borrows fds TO the helper for SO_MARK (bind-then-mark). In the APK the libsu helper runs in the app's own domain where both directions work; the same bind-then-mark flow stays valid. |

### 7.1 Spike A results (measured, 2026-10-27)

- Relocation: `PYTHONHOME=<filesDir>/python` with POSIX layout
  (`bin/python3.14` + `lib/python3.14/…`); 28 MB pruned stdlib.
- Exec path: interpreter as `jniLibs/arm64-v8a/libpyexec.so`, deps
  `libpython3.14.so` + `libandroid-support.so` (exact DT_NEEDED names,
  hyphen/dot kept) alongside in `jniLibs`; `useLegacyPackaging = true`.
- Env for the child: `PYTHONHOME=<filesDir>/python`,
  `PYTHONPATH=<nativeLibraryDir>` (lib-dynload), `LD_LIBRARY_PATH=<nativeLibraryDir>`.
- filesDir exec AND filesDir dlopen (PROT_EXEC mapping) are both denied
  silently on this ROM — data files only in filesDir, all mapped/executable
  objects in `nativeLibraryDir`.
- Spike app network egress blocked by the device VPN/firewall uid policy
  (EPERM on UDP connect) — the daemon's tunnel path (UPSTREAM_DNS via
  marked sockets) is unaffected; not a python limitation.
- Build toolchain on-device: aarch64 aapt2 via Termux pkg + libc++ 30
  side-load (see `TOOLCHAIN_INSTALLED.md`).

## 8. Out of scope (v1)

- iptables binaries bundled in the APK (use what's on-device; revisit).
- Zero-root VpnService redesign (breaks AFWall/Mullvad coexistence and the
  connection-level enforcement model).
- Phone-wide INPUT policy (tether interfaces only, §5).
- In-process Python / Chaquopy.

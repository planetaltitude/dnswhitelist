package dev.dnswhitelist.app.supervisor

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.os.IBinder
import com.topjohnwu.superuser.Shell
import java.io.File

/**
 * Foreground service supervising the root Rust daemon (FLOWS F1/F4):
 * spawn on start, capture stdout/stderr → daemon.log (root-owned 0600
 * dir), SIGTERM → verify teardown → escalate SIGKILL, restart with
 * backoff (3 attempts).
 *
 * The daemon binary ships as jniLibs libdnsdaemon.so (aarch64 musl/bionic
 * static build) so it lands in nativeLibraryDir — the only exec-allowed
 * location for app-packaged binaries (Spike A W^X finding).
 */
import dev.dnswhitelist.app.firewall.DnswlFirewall
import dev.dnswhitelist.app.firewall.ShellIpt

class DaemonSupervisorService : Service() {

    private var daemonPid: Int? = null
    /** The app version recorded by the PREVIOUS app session (read at
     *  onCreate before the record is overwritten) — the adoption
     *  guard's input: a running daemon built by a different app version
     *  is not adoptable. */
    private var recordedAppVersion: String? = null
    private var restarts = 0
    private var monitorThread: Thread? = null
    @Volatile private var stopping = false

    override fun onCreate() {
        super.onCreate()
        initLibsu()
        startForeground(NOTIF_ID, buildNotification("Starting daemon…"))
        // the version + uptime marker at every app start: the daemon.log
        // persists across builds, so each bring-up names its build and
        // the boot-context (a small uptime = the phone just restarted;
        // decreasing uptimes across the log = reboots between starts)
        val uptimeS = android.os.SystemClock.elapsedRealtime() / 1000
        val pi = packageManager.getPackageInfo(packageName, 0)
        // the last-app-version record: READ the previous session's value
        // BEFORE overwriting it — the adoption guard compares the running
        // daemon's builder against this, so the write must not clobber
        // the pre-update record first. The file lives in filesDir and
        // survives app updates, which is what makes the comparison
        // meaningful across an APK update.
        recordedAppVersion = File(filesDir, "daemon_app_version")
            .takeIf { it.exists() }?.readText()?.trim()
        File(filesDir, "daemon_app_version").writeText(pi.versionName ?: "unknown")
        logToDaemonLog(
            "[*] dnswhitelist app v${pi.versionName} (vc ${pi.longVersionCode}) starting; system uptime since boot: ${uptimeS}s" +
                (if (recordedAppVersion != null && recordedAppVersion != pi.versionName)
                    " (previous app session: v$recordedAppVersion)" else "")
        )
    }

    /** The CONFIGURED tether interface set (the confinement's loose-
     *  form passthrough + the signed config's coverage list): the
     *  base ethernet/wifi tethers plus the USB gadget names when the
     *  toggle is on. Single source: [DeviceStore] — the confinement
     *  JUMPS are the constant candidate set, independent of this. */
    private fun tetherIfaces(): List<String> =
        dev.dnswhitelist.app.store.DeviceStore.configuredTetherInterfaces(this)

    /** One-shot guard apply for the DAEMON-DOWN moments: the death-
     *  hook before a respawn, the give-up ladder's end, the signed-
     *  disable stand-down, and ACTION_STOP. The caller must have
     *  cleared `daemonPid` (the apply must see running=false to shape
     *  the tight/daemon-off posture). */
    private fun applyGuard() {
        val ifaces = tetherIfaces()
        val flagOn = dev.dnswhitelist.app.store.DeviceStore.readDaemonEnabled(this)
        val isolate = getSharedPreferences("settings", 0)
            .getBoolean(dev.dnswhitelist.app.store.DeviceStore.AP_ISOLATE_PREF, true)
        val blockOffTunnelDns = getSharedPreferences("settings", 0)
            .getBoolean(dev.dnswhitelist.app.store.DeviceStore.BLOCK_OFF_TUNNEL_DNS_PREF, true)
        val summary = runCatching {
            DnswlFirewall.apply(
                ShellIpt(), ifaces, flagOn, daemonPid == null, isolate,
                blockOffTunnelDns,
            )
        }.getOrNull()
        val line = when {
            summary == null -> "[!] firewall guard (daemon down): apply threw"
            summary.failures > 0 -> "[!] firewall guard (daemon down): ${summary.describe()}"
            else -> "[*] firewall guard (daemon down): ${summary.describe()}"
        }
        logToDaemonLog(line)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // EVERY startForegroundService delivery must reach startForeground
        // within 5s or Android kills the app (ForegroundServiceDidNotStartIn
        // TimeException — hit live: disable→re-enable kept the service alive
        // WITHOUT foreground status (ACTION_DISABLE's stopForeground, no
        // stopSelf), so the re-enable delivery had no onCreate and the app
        // crashed at the Gatekeeper callback). Idempotent: re-promoting an
        // already-foreground service is a no-op.
        startForeground(NOTIF_ID, buildNotification("Starting daemon…"))
        // THE ACTION DISPATCH RUNS OFF THE MAIN THREAD: the actions'
        // bodies block on root-shell round-trips (the root request, the
        // port-clear wait, the guard's apply, and stopDaemon's kill-and-
        // wait grace) — on the main thread those are the ANR class (the
        // RC2 field ANR: the toggle's ACTION_RESTART blocked the main
        // thread in the guard's apply → the app killed mid-transition →
        // "hit the timeout rather than turning operational"). The
        // single-threaded executor also SERIALIZES the actions (the
        // same discipline as spawnLock, across the dispatch paths).
        actionExecutor.execute {
            try {
                handleAction(intent)
            } catch (e: Exception) {
                logToDaemonLog("[!] action dispatch failed — ${e.message}")
            }
        }
        // keep_alive: STICKY — a system kill revives the supervisor (and
        // thus the daemon): the whitelist keeps being enforced even when
        // the app dies. The deliberate stop (ACTION_STOP, which
        // stopSelf()'d on the executor thread) = NOT_STICKY.
        return if (intent?.action == ACTION_STOP) START_NOT_STICKY else START_STICKY
    }

    /** The action bodies, extracted from onStartCommand — executed on
     *  the action executor's thread, never the main thread. */
    private fun handleAction(intent: Intent?) {
        when (intent?.action) {
            ACTION_STOP -> {
                stopDaemon()
                // the daemon-down posture must outlive the service (the
                // INPUT baseline + the confinement are the safe resting
                // state with nothing running)
                applyGuard()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            ACTION_RESTART -> {
                // Server switch: the daemon MUST die and respawn — the
                // new server's handoff dir is baked into the config at
                // spawn. Adoption is the wrong answer here (it would
                // keep serving the OLD server's whitelist).
                beginToggle()
                stopping = false
                stopDaemon()
                spawnDaemon()
            }
            ACTION_DISABLE -> {
                // The signed daemon_enabled flag = off: the daemon
                // self-tears-down (fail_open) on its own mtime watch;
                // here: the monitor stands down (no respawn) + the
                // foreground UI clears. The daemon's exit completes the
                // disable — and the daemon-down posture is ALREADY in
                // place the moment the daemon dies (its fail_open
                // teardown swept the REDIRECT and the whitelist
                // machinery but SPARED the static INPUT/OUTPUT, the
                // confinement, and their jumps — the leave-behind IS
                // the OFF posture: the ctorig :53 row flows netd's
                // proxy, nothing to land, nothing to wait for. The
                // pre-rc6 gap — the strict shape lingering until the
                // old 30s pass — is structurally impossible now).
                beginToggle()
                stopping = true
                monitorThread?.interrupt()
                stopForeground(STOP_FOREGROUND_REMOVE)
                daemonPid?.let { pid ->
                    val deadline = System.currentTimeMillis() + 20_000
                    while (System.currentTimeMillis() < deadline) {
                        val alive = Shell.cmd("kill -0 $pid 2>/dev/null && echo alive || echo gone")
                            .exec().out.lastOrNull()?.trim() == "alive"
                        if (!alive) break
                        Thread.sleep(250)
                    }
                    Shell.cmd("kill -KILL $pid 2>/dev/null").exec() // failsafe
                }
                daemonPid = null
                // the residue sweep: the daemon's own fail_open teardown
                // is the normal disable path, but an unclean daemon death
                // on this transition (the give-up KILL, a wedged
                // teardown) leaves its marked inline rules behind — the
                // client-mode killer among them is the per-tether-iface
                // INPUT block-drop (it sits directly below the static
                // chain's ESTABLISHED,RELATED RETURN and eats the phone's
                // own inbound DNS replies). The daemon is confirmed DOWN
                // here (the single-writer split: never while it runs),
                // and ONLY on this path — the crash/death-hook paths must
                // PERSIST the fail-closed judging for the respawn gap.
                val residue = runCatching {
                    DnswlFirewall.sweepDisableResidue(ShellIpt())
                }.getOrNull()
                logToDaemonLog(
                    when {
                        residue == null -> "[!] firewall disable: residue sweep threw"
                        residue.clean -> "[*] firewall disable: ${residue.describe()}"
                        else -> "[!] firewall disable: ${residue.describe()}"
                    }
                )
                // THE V6 FAIL-SAFE: the daemon-down posture is v6-dark —
                // the REJECT plane restored for every candidate iface
                // (an enabled plane's demotion + a swept v6 whitelist
                // jump would otherwise leave tether v6 riding the
                // confinement's tun+ RETURN unfiltered — fail-open)
                runCatching {
                    DnswlFirewall.restoreV6RejectPlane(
                        ShellIpt(),
                        getSharedPreferences("settings", 0).getBoolean(
                            dev.dnswhitelist.app.store.DeviceStore.BLOCK_OFF_TUNNEL_DNS_PREF, true),
                    )
                }
                    .onFailure { logToDaemonLog("[!] firewall disable: the v6 REJECT restore threw — ${it.message}") }
                confirmToggle() // the disable is confirmed: the daemon's own
                // fail_open teardown left the confinement and the static
                // INPUT in place — the daemon-down posture is already correct
                // for flag=off (the leave-behind = the loose form matching
                // !apIsolate, and the static INPUT/OUTPUT are untouched by
                // the fail_open sweep). No apply needed.
                // NOT stopSelf: the toggle may re-enable → ACTION_RESTART
            }
            else -> {
                if (!spawnDaemon()) {
                    // root refused: nothing to supervise — stop the
                    // supervisor entirely (the in-app banner carries the
                    // recovery; the process stops being anchored, so a
                    // later close/restart rebuilds everything fresh)
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
        // (the stickiness is decided in onStartCommand — the action
        // bodies run on the action executor's thread)
    }

    /**
     * Swipe-away / task dismissal: the activity's onDestroy gate only
     * fires on a true finish() (isFinishing=true) — a swipe from
     * recents destroys the activity with isFinishing=false and NEVER
     * reached this service, so the daemon kept serving with full rules
     * regardless of the teardown policy (observed: "Block all" did not
     * cut requests on manual close). Honor the policy here:
     * keep_alive keeps enforcing headless (its documented semantics);
     * every other policy tears down exactly like ACTION_STOP.
     */
    override fun onTaskRemoved(rootIntent: Intent?) {
        // keep_alive machinery always: the daemon keeps enforcing
        // headless on swipe; the supervisor stays. The only stop =
        // the Settings daemon toggle (the signed flag).
        super.onTaskRemoved(rootIntent)
    }

    /** Rotate the device log at MAX_LOG_BYTES: daemon.log → daemon-<n>.log,
     *  keep 3 generations. Called on graceful stop (single live file,
     *  bounded history). PLAIN java renames — the files are app-owned
     *  (the spawn pre-creates daemon.log; renames inside our own
     *  directory need no shell and no root). */
    private fun rotateLog() {
        val logFile = dev.dnswhitelist.app.store.DeviceStore.logFile(this)
        if (!logFile.exists() || logFile.length() < MAX_LOG_BYTES) return
        val dir = logFile.parentFile ?: return
        for (i in 2 downTo 1) {
            val from = File(dir, "daemon-$i.log")
            val to = File(dir, "daemon-${i + 1}.log")
            if (from.exists()) {
                to.delete()
                from.renameTo(to)
            }
        }
        logFile.renameTo(File(dir, "daemon-1.log"))
    }



    /** The signed daemon_enabled flag (the last publish's content);
     *  true = enabled (also when the file is absent = pre-flag install).
     *  Garbage = disabled (fail-closed parity with the daemon). */
    private fun daemonEnabledByFlag(): Boolean {
        val f = java.io.File(
            dev.dnswhitelist.app.store.DeviceStore.serverDir(this, activeServerName()),
            "daemon_enabled",
        )
        if (!f.exists()) return true // pre-flag install
        val raw = runCatching { f.readBytes() }.getOrNull() ?: return false
        if (raw.size < 8) return false
        val body = String(raw, 8, raw.size - 8, Charsets.US_ASCII).trim()
        return body.equals("on", ignoreCase = true)
    }

    /** true = the caller may proceed (spawned, adopted, disabled-by-flag,
     *  or already running); false = ROOT REFUSED — the caller (the
     *  start path) stops the supervisor, since there is nothing to
     *  supervise. The monitor's respawn path ignores the return (its
     *  attempt ladder handles the retry/messaging). */
    /** The spawn serialization: the service's spawn paths (the start
     *  dispatch, the monitor's respawn ladder, the toggle actions) run
     *  on different threads and CAN overlap (the sticky revival + the
     *  monitor + a toggle in the same second) — the in-process half of
     *  the startup-race fix; the daemon's flock is the cross-process
     *  half. The lock object guards the spawn decision + the kill/
     *  adopt/respawn sequence as one critical section. */
    private val spawnLock = Any()

    /** The action executor: the single thread every onStartCommand body
     *  runs on — OFF the main thread (the RC2 ANR) and SERIALIZED
     *  (the same discipline as spawnLock, across the dispatch paths). */
    private val actionExecutor = java.util.concurrent.Executors.newSingleThreadExecutor { r ->
        Thread(r, "dnswhitelist-actions").apply { isDaemon = true }
    }

    /** The active server's name for the status notification (the
     *  daemon serves THAT server's signed whitelist — the notification
     *  names it so a multi-server install can see what's enforced). */
    private fun activeServerName(): String =
        dev.dnswhitelist.app.store.DeviceStore.activeServer(this)

    private fun spawnDaemon(): Boolean {
        synchronized(spawnLock) { return spawnDaemonLocked() }
    }

    private fun spawnDaemonLocked(): Boolean {
        if (!daemonEnabledByFlag()) {
            logToDaemonLog("[*] daemon disabled by signed config; not starting")
            updateNotif("Daemon disabled (enable in Settings)")
            // NO apply here: this path precedes the root request (an su
            // prompt for a disabled daemon is hostile), and with no root
            // granted no apply could succeed anyway. Nothing needs one:
            // the kernel-resident rules from the previous session
            // persist — the static INPUT/OUTPUT and the confinement are
            // state-independent or already in their daemon-down form,
            // and no daemon will run to churn them. (The deleted 30s
            // guard pass used to own this posture; persistence owns it
            // now.)
            return true
        }
        if (daemonPid != null) return true
        stopping = false
        // Explicit root request (fires the su prompt on FIRST STARTUP —
        // not lazily mid-spawn). Must precede adopt/kill/spawn: libsu
        // falls back to a NON-ROOT shell when su is denied, and a
        // daemon spawned through that shell fails iptables forever
        // while the notification still reads "Daemon running".
        RootState.request()
        if (RootState.state != RootState.State.GRANTED) {
            logToDaemonLog(
                "[!] root not granted (su denied or no superuser manager) — " +
                    "the firewall cannot run. Grant the prompt in Magisk " +
                    "(or grant DNS Whitelist in the manager app), then restart the phone."
            )
            updateNotif("No root: grant in Magisk, then restart the phone")
            confirmToggle() // the spawn attempt completed (refused) — unblock the toggle
            return false
        }
        if (adoptHealthyDaemon()) return true
        killStaleDaemons()
        val logFile = dev.dnswhitelist.app.store.DeviceStore.logFile(this)
        logFile.parentFile?.mkdirs()
        // PRE-CREATE APP-OWNED: the daemon's `>>` redirect then appends
        // to OUR file instead of creating a root-owned one — after this
        // every log write on both sides is plain file IO (no shell, no
        // quoting surface). A pre-rc4 root-owned leftover is replaced
        // once, here, while no daemon holds its inode open.
        if (logFile.exists() && !logFile.canWrite()) logFile.delete()
        if (!logFile.exists()) logFile.createNewFile()
        val bin = File(applicationInfo.nativeLibraryDir, "libdnsdaemon.so")
        // Spawn contract (signed config): the CLI takes the two dirs only —
        // the runtime config is the SIGNED handoff file (`config` +
        // `config.sig`) inside the active server dir, verified against the
        // TOFU-pinned key. Unpaired/rejected → the daemon's embedded
        // defaults (fail-closed, identical values). There is no
        // daemon_config.json anymore (the unsigned path is gone).
        val handoff = dev.dnswhitelist.app.store.DeviceStore
            .serverDir(this, dev.dnswhitelist.app.store.DeviceStore.activeServer(this))
        val state = handoff
        // port-clear guard (Stage 5 incident: respawn raced the old
        // process's exit → bind failure → silent dead daemon). Warn into
        // daemon.log, wait up to 3s in 500ms steps; proceed anyway after
        // (the daemon's own bind failure is loud and the monitor retries).
        val deadline = System.currentTimeMillis() + 3000
        while (System.currentTimeMillis() < deadline) {
            val held = Shell.cmd("ss -uln | grep -q ':$PORT'", "echo $?",).exec()
                .out.lastOrNull()?.trim()
            if (held == "1") break // grep exit 1 = no match = port free
            if (System.currentTimeMillis() + 500 >= deadline) {
                logToDaemonLog("[!] port $PORT still held; spawning anyway")
                break
            }
            if (System.currentTimeMillis() <= deadline - 3000) {
                logToDaemonLog("[!] port $PORT not clear; waiting")
            }
            try { Thread.sleep(500) } catch (_: InterruptedException) { return false }
        }
        // The spawn emits NO shell substitutions (no `echo $!`): the
        // pid is DERIVED afterwards with the same pgrep +
        // /proc/<pid>/exe verification the adoption path uses — an
        // explicitly identified daemon, not a shell-asserted one. The
        // paths are single-quoted (belt-and-braces; the components are
        // sanitized ids under the framework filesDir).
        val cmd = "setsid '$bin' '$handoff' '$state' >> '${logFile.absolutePath}' 2>&1 &"
        Shell.cmd(cmd).exec()
        var pid: Int? = null
        val pidDeadline = System.currentTimeMillis() + 2000
        while (System.currentTimeMillis() < pidDeadline) {
            Thread.sleep(100)
            pid = verifiedDaemonPids().firstOrNull()
            if (pid != null) break
        }
        daemonPid = pid
        if (pid != null) confirmToggle() // the enable/disable is confirmed: the daemon is running
        if (pid == null) {
            // root already verified above — this is a spawn failure, not
            // a grant problem (say so in the log; the generic notif stays)
            logToDaemonLog("[!] daemon spawn failed (supervisor; root granted, no verified pid within 2s)")
        }
        updateNotif(if (pid != null) DaemonStatusText.running(activeServerName(), pid)
                    else "Daemon failed to start")
        if (pid != null) startMonitor(pid)
        // NO supervisor guard apply here anymore: the daemon's own
        // bring-up restore now carries the DNSWL_* chains (it knows
        // the flag, AP-isolate, and the tether set) — the supervisor
        // racing it with a second restore was the rc3 wipe class.
        // The single-writer split: daemon-running = daemon-owned.
        return true
    }

    /** Append a supervisor line to daemon.log (the Logs page reads
     *  that file; supervisor-side failures must be visible there too,
     *  not just in the notification).
     *
     *  PLAIN FILE IO — no shell: the app PRE-CREATES daemon.log before
     *  the daemon spawns (spawnDaemonLocked), so the daemon's `>>`
     *  redirect appends to an app-owned file instead of creating a
     *  root-owned one; after that every write on both sides is plain
     *  file IO and the old `echo '<line>' >> file` shell write (an
     *  injection surface: a single quote or newline in the line broke
     *  the command) is gone. The app's sandbox is the security
     *  boundary — root ownership of a file inside it added nothing
     *  but blocked our own writes. */
    private fun logToDaemonLog(line: String) {
        // timestamp prefix matching the daemon's format (local wall
        // time + ±HHMM offset) so supervisor lines blend into the tail
        val ts = java.text.SimpleDateFormat("MMM dd HH:mm:ss Z", java.util.Locale.US)
            .format(java.util.Date())
        val f = dev.dnswhitelist.app.store.DeviceStore.logFile(this)
        try {
            if (f.exists() && !f.canWrite()) {
                // a pre-rc4 root-owned leftover: replaceable (we own the
                // directory) — but only while no daemon holds the inode
                // open (deleting it under a running daemon orphans its
                // writes until restart); the next spawn pre-creates
                if (daemonPid == null) f.delete() else return
            }
            f.parentFile?.mkdirs()
            f.appendText("$ts $line\n")
        } catch (e: Exception) {
            // last resort: the logcat buffer — the bug-report export
            // carries it (the export's own daemon.log section notes the
            // gap); never log about failing to log via the log
            android.util.Log.w("DnswlSupervisor", "daemon.log append failed: $e", e)
        }
    }

    /**
     * Adopt an already-running healthy daemon instead of the kill+spawn
     * cycle (the keep_alive thrash fix). When the service is recreated
     * (START_STICKY revival after a system kill, notification tap,
     * re-open), the new instance had daemonPid == null and killed the
     * HEALTHY daemon before respawning — a kill/spawn storm every ~4s
     * while Android kept reviving the sticky service (observed live:
     * 690 kills in one hour, a full iptables teardown+setup per cycle).
     *
     * Inventory is the same pgrep + /proc/<pid>/exe verification the
     * stale sweep uses (shell self-matches can't pass the exe check).
     * Exactly ONE verified daemon → adopt: record its pid, start the
     * liveness monitor, skip kill + respawn. Zero or multiple → no
     * adoption; the caller falls through to the stale sweep.
     *
     * Adoption is only a no-op for the firewall (rules stay in place);
     * the monitor takes over liveness exactly as after a spawn.
     */
    private fun adoptHealthyDaemon(): Boolean {
        // the stale-build guard: a running daemon built by a DIFFERENT
        // app version is not adoptable — force the kill + fresh spawn so
        // the running binary always matches the installed app (the
        // app-update flow, automated). A missing record = a pre-feature
        // daemon: also respawned, the safe default.
        val recorded = recordedAppVersion
        val current = packageManager.getPackageInfo(packageName, 0).versionName ?: "unknown"
        if (recorded != null && recorded != current) {
            logToDaemonLog("[*] running daemon built for app v$recorded ≠ current app v$current — respawning with the current build")
            return false
        }
        val adopt = StaleDaemonPlan.adoptable(verifiedDaemonPids())
        if (adopt == null) return false
        daemonPid = adopt
        startMonitor(adopt)
        confirmToggle() // adopted: the (re)enable is confirmed
        logToDaemonLog("[*] adopted running daemon $adopt (no respawn)")
        updateNotif(DaemonStatusText.running(activeServerName(), adopt))
        return true
    }

    /**
     * Every live, exe-verified daemon pid: pgrep candidates verified
     * against /proc/<pid>/exe (a shell self-match can't pass the exe
     * check). The one daemon-identification primitive — adoption, the
     * stale sweep's input, and the post-spawn pid capture all read it;
     * no shell substitution ever reports a pid.
     */
    private fun verifiedDaemonPids(): List<Int> {
        val marker = "libdnsdaemon.so"
        val pgrep = Shell.cmd("pgrep -f $marker").exec().out
        return StaleDaemonPlan.victims(pgrep, exeFor = { pid ->
            Shell.cmd("readlink /proc/$pid/exe").exec().out.firstOrNull()?.trim() ?: ""
        }, marker = marker, keepAlive = null)
    }

    /**
     * Stateless start (Stage 5): every prior daemon dies before a new
     * one spawns. Enumeration is /proc/<pid>/exe-verified (pgrep -f
     * alone matches the probing shell); TERM first so each victim runs
     * its own bounded rule teardown, KILL stragglers after the grace
     * window; the new daemon's dedup-after-add sweep is the backstop
     * for any residue. Data IPC stays filesystem-only — these signals
     * are lifecycle management, not a channel.
     */
    private fun killStaleDaemons() {
        val marker = "libdnsdaemon.so"
        val pgrep = Shell.cmd("pgrep -f $marker").exec().out
        val known = daemonPid
        val victims = StaleDaemonPlan.victims(pgrep, exeFor = { pid ->
            Shell.cmd("readlink /proc/$pid/exe").exec().out.firstOrNull()?.trim() ?: ""
        }, marker = marker, keepAlive = known)
        if (victims.isEmpty()) {
            logToDaemonLog("[*] no stale daemons")
            return
        }
        for (pid in victims) {
            var killed = false
            for ((signal, waitMs) in StaleDaemonPlan.killSteps(graceMs = 3000)) {
                Shell.cmd("kill -$signal $pid 2>/dev/null").exec()
                val deadline = System.currentTimeMillis() + waitMs
                while (System.currentTimeMillis() < deadline) {
                    val alive = Shell.cmd("kill -0 $pid 2>/dev/null && echo alive || echo gone")
                        .exec().out.lastOrNull()?.trim() == "alive"
                    if (!alive) { killed = true; break }
                    Thread.sleep(250)
                }
                if (killed) break
            }
            if (killed) {
                logToDaemonLog("[*] killed stale daemon $pid")
            } else {
                logToDaemonLog("[!] stale daemon $pid survived SIGKILL")
            }
        }
    }

    /**
     * Liveness monitor (Stage 5 rework): ONE persistent loop watching
     * whichever pid is current. On death: wait 3s, respawn, keep
     * watching — up to 2 consecutive restarts, then surface failure in
     * the notification (F6). The counter resets after a spawn that stays
     * alive ≥30s (long-lived daemon ≠ fast-fail loop). The daemon's
     * self-restart (whitelist change → clean stop) lands here too:
     * stopping is only set on ACTION_STOP, so clean exits restart.
     */
    private fun startMonitor(pid: Int) {
        monitorThread?.interrupt()
        monitorThread = Thread {
            var attempt = 0
            var watchPid = pid
            var spawnTime = System.currentTimeMillis()
            while (!stopping) {
                try {
                    Thread.sleep(2000)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                val alive = Shell.cmd("kill -0 $watchPid 2>/dev/null && echo alive || echo gone")
                    .exec().out.lastOrNull()?.trim() == "alive"
                if (stopping) return@Thread
                if (alive) {
                    // sustained health resets the fast-fail counter
                    if (attempt > 0 && System.currentTimeMillis() - spawnTime > 30_000) {
                        attempt = 0
                    }
                    continue
                }
                attempt += 1
                if (attempt > 2) {
                    confirmToggle() // gave up: the failsafe window ends now
                    // the daemon stays dead: land the tight death posture
                    // (the flag stays on; the whitelist machinery from the
                    // crashed daemon keeps judging via the fail-closed tail)
                    daemonPid = null
                    applyGuard()
                    if (keepAliveMode()) {
                        // keep_alive reopen ladder: high-priority
                        // notification with full-screen intent (auto-
                        // opens where the OS allows; tap always works)
                        postReopenNotification()
                    } else {
                        updateNotif("Daemon keeps exiting; open the app to retry")
                    }
                    return@Thread
                }
                updateNotif("Daemon exited; restarting (attempt $attempt/2)")
                try {
                    Thread.sleep(3000)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                if (stopping) return@Thread
                if (!daemonEnabledByFlag()) {
                    // the daemon exited and the signed flag says off: the
                    // disable is CONFIRMED (fully torn down + exited)
                    confirmToggle()
                    // the daemon's fail_open teardown spared the static INPUT
                    // and the confinement — the leave-behind = correct for
                    // flag=off (the loose form matching !apIsolate)
                    daemonPid = null
                    logToDaemonLog("[*] daemon disabled by signed config; monitor standing down")
                    return@Thread
                }
                daemonPid = null
                applyGuard() // the death-hook: the tight posture holds through the respawn gap
                spawnDaemon()
                val newPid = daemonPid
                if (newPid == null || newPid == watchPid) {
                    // spawn failed: loop back around and retry after 3s
                    continue
                }
                watchPid = newPid
                spawnTime = System.currentTimeMillis()
            }
        }.apply { isDaemon = true; start() }
    }

    private fun stopDaemon() {
        stopping = true
        monitorThread?.interrupt()
        val pid = daemonPid ?: return
        // SIGTERM, wait, verify teardown in the log, escalate to SIGKILL.
        // 15s grace: the fail_open teardown sweeps legacy inline rules
        // (~14 gated -D commands), each iptables -w 5 can block 5s on the
        // xtables lock under contention — 5s risked SIGKILL mid-teardown
        // leaving half-deleted state.
        Shell.cmd("kill -TERM $pid").exec()
        val deadline = System.currentTimeMillis() + 15000
        var exited = false
        while (System.currentTimeMillis() < deadline) {
            val alive = Shell.cmd("kill -0 $pid 2>/dev/null && echo alive || echo gone").exec()
            if (alive.out.lastOrNull()?.trim() == "gone") {
                exited = true
                break
            }
            Thread.sleep(250)
        }
        if (!exited) {
            Shell.cmd("kill -KILL $pid").exec()
        }
        daemonPid = null
        rotateLog()
    }

    private fun buildNotification(text: String): Notification {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(CHANNEL_ID, "Daemon supervision", NotificationManager.IMPORTANCE_LOW)
        nm.createNotificationChannel(channel)
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_error) // placeholder icon
            .setContentTitle("DNS Whitelist")
            .setContentText(text)
            .setOngoing(true)
            .build()
    }

    private fun updateNotif(text: String) {
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        nm.notify(NOTIF_ID, buildNotification(text))
    }

    /** keep_alive mode: daemon exhausted restarts — post a high-priority
     *  notification whose full-screen intent reopens the app (auto-
     *  launches where the OS allows; tap-to-reopen always works). */
    private fun postReopenNotification() {
        val reopen = Intent(this, dev.dnswhitelist.app.MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK
        }
        val fullScreen = android.app.PendingIntent.getActivity(
            this, 0, reopen,
            android.app.PendingIntent.FLAG_UPDATE_CURRENT or android.app.PendingIntent.FLAG_IMMUTABLE,
        )
        val nm = getSystemService(NOTIFICATION_SERVICE) as NotificationManager
        val channel = NotificationChannel(REOPEN_CHANNEL_ID, "Daemon failure", NotificationManager.IMPORTANCE_HIGH)
        nm.createNotificationChannel(channel)
        val notif = Notification.Builder(this, REOPEN_CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_notify_error)
            .setContentTitle("DNS Whitelist daemon stopped")
            .setContentText("Tap to reopen and restart the whitelist firewall")
            .setCategory(Notification.CATEGORY_ALARM)
            .setFullScreenIntent(fullScreen, true)
            .setContentIntent(fullScreen)
            .setAutoCancel(true)
            .build()
        nm.notify(REOPEN_NOTIF_ID, notif)
    }

    private fun keepAliveMode(): Boolean = true // keep_alive is the only policy now

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        private const val MAX_LOG_BYTES = 5L * 1024 * 1024
        const val CHANNEL_ID = "daemon"
        const val REOPEN_CHANNEL_ID = "daemon_reopen"
        const val NOTIF_ID = 1
        const val REOPEN_NOTIF_ID = 2
        const val ACTION_STOP = "dev.dnswhitelist.app.STOP_DAEMON"
        const val ACTION_RESTART = "dev.dnswhitelist.app.RESTART_DAEMON"
        const val ACTION_DISABLE = "dev.dnswhitelist.app.DISABLE_DAEMON"
        /** The daemon's UDP/TCP proxy port (matches buildConfig's
         *  PROXY_LISTEN_PORT); the port-clear guard checks this. */
        const val PORT = 5353

        @Volatile private var libsuInitialized = false

        /** Toggle serialization: true from the moment a signed
         *  enable/disable write + service action is issued until the
         *  daemon CONFIRMS the target state (a running pid / a confirmed
         *  exit). The Settings switch gates on it — with a 15s failsafe —
         *  so the two directions cannot overlap (the 16:32 incident: the
         *  disable's signed write raced a respawn that read the flag as
         *  absent and spawned anyway). The signed files stay the daemon's
         *  only ground truth; this gates the USER side only. */
        @Volatile var toggleBusy: Boolean = false
        @Volatile var toggleBusyAt: Long = 0L
        fun beginToggle() {
            toggleBusy = true
            toggleBusyAt = System.currentTimeMillis()
        }

        fun confirmToggle() {
            toggleBusy = false
        }

        /** The failsafe read the switch gates on: busy only within the
         *  15s confirmation window — a crashed service must not brick
         *  the toggle, and a backwards clock jump must not wedge it
         *  (a negative elapsed reads as expired). Pure for the unit test. */
        fun busyNow(busy: Boolean, busyAt: Long, now: Long): Boolean =
            busy && (now - busyAt in 0 until 15_000)

        /**
         * libsu's setDefaultBuilder throws "main shell was already created"
         * when a previous service instance already built the shell — call
         * it exactly once per process, before any shell use (the crash the
         * user observed on service restart).
         */
        @Synchronized
        fun initLibsu() {
            if (libsuInitialized) return
            Shell.enableVerboseLogging = false
            Shell.setDefaultBuilder(
                Shell.Builder.create()
                    .setFlags(Shell.FLAG_MOUNT_MASTER or Shell.FLAG_REDIRECT_STDERR)
                    .setTimeout(10)
            )
            libsuInitialized = true
        }
    }
}

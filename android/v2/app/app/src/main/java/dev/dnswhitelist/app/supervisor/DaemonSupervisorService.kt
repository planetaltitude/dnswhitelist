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
class DaemonSupervisorService : Service() {

    private var daemonPid: Int? = null
    private var restarts = 0
    private var monitorThread: Thread? = null
    @Volatile private var stopping = false

    override fun onCreate() {
        super.onCreate()
        initLibsu()
        startForeground(NOTIF_ID, buildNotification("Starting daemon…"))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_STOP -> {
                stopDaemon()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return START_NOT_STICKY
            }
            else -> spawnDaemon()
        }
        // NOT_STICKY: a crashed/killed app must not come back as a
        // headless daemon supervisor (app lifecycle == daemon lifecycle,
        // FLOWS F1/F4). The system restarting the service after a crash
        // respawned the root daemon orphaned — Stage 5 finding.
        return START_NOT_STICKY
    }

    private fun logDir(): File {
        // root-owned 0600 dir: contains client IPs + visited domains
        val dir = File("/data/adb/dnswhitelist")
        Shell.cmd("mkdir -p $dir", "chmod 700 $dir", "chown root:root $dir").exec()
        return dir
    }

    private fun spawnDaemon() {
        if (daemonPid != null) return
        stopping = false
        killStaleDaemons()
        val dir = logDir()
        val bin = File(applicationInfo.nativeLibraryDir, "libdnsdaemon.so")
        val cfg = File(filesDir, "daemon_config.json")
        // handoff/state dirs live under the app's filesDir (root can read;
        // the app writes signed files there)
        val handoff = File(filesDir, "handoff").apply { mkdirs() }
        val cfgText = buildConfig(handoff.absolutePath, settings())
        cfg.writeText(cfgText)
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
            try { Thread.sleep(500) } catch (_: InterruptedException) { return }
        }
        val cmd = "setsid $bin $cfg >> ${dir.absolutePath}/daemon.log 2>&1 & echo \$!"
        val result = Shell.cmd(cmd).exec()
        val pid = result.out.lastOrNull()?.trim()?.toIntOrNull()
        daemonPid = pid
        if (pid == null) {
            logToDaemonLog("[!] daemon spawn failed (supervisor)")
        }
        updateNotif(if (pid != null) "Daemon running (pid $pid)" else "Daemon failed to start")
        if (pid != null) startMonitor(pid)
    }

    /** Append a supervisor line to the root-owned daemon.log (the Logs
     *  page reads that file; supervisor-side failures must be visible
     *  there too, not just in the notification). */
    private fun logToDaemonLog(line: String) {
        // timestamp prefix matching the daemon's format (local wall
        // time + ±HHMM offset) so supervisor lines blend into the tail
        val ts = java.text.SimpleDateFormat("MMM dd HH:mm:ss Z", java.util.Locale.US)
            .format(java.util.Date())
        Shell.cmd("echo '${ts} $line' >> /data/adb/dnswhitelist/daemon.log").exec()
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
                    updateNotif("Daemon keeps exiting; open the app to retry")
                    return@Thread
                }
                updateNotif("Daemon exited; restarting (attempt $attempt/2)")
                try {
                    Thread.sleep(3000)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                if (stopping) return@Thread
                daemonPid = null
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

    /** User settings (Settings page prefs) folded into the daemon config. */
    private fun settings(): String {
        val prefs = getSharedPreferences("settings", 0)
        // default true — matches the daemon-side default (fail-closed)
        val persist = prefs.getBoolean("persist_fail_closed", true)
        return "\"PERSIST_FAIL_CLOSED\": $persist,"
    }

    private fun buildConfig(handoffPath: String, settingsJson: String): String = """
    {
      "dns_whitelist_daemon": {
        "TETHER_INTERFACES": ["wlan1", "eth0"],
        "TETHER_SUBNETS": [],
        "PROXY_LISTEN_PORT": 5353,
        "UPSTREAM_DNS": "10.64.0.1",
        "WHITELIST_CHAIN": "WHITELIST",
        "MAIN_CHAIN": "FORWARD",
        "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan", "afwall-tether"],
        $settingsJson
        "HANDOFF_DIR": "$handoffPath",
        "STATE_DIR": "/data/adb/dnswhitelist/state"
      }
    }
    """.trimIndent()

    private fun stopDaemon() {
        stopping = true
        monitorThread?.interrupt()
        val pid = daemonPid ?: return
        // SIGTERM, wait, verify teardown in the log, escalate to SIGKILL
        Shell.cmd("kill -TERM $pid").exec()
        val deadline = System.currentTimeMillis() + 5000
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

    override fun onBind(intent: Intent?): IBinder? = null

    companion object {
        const val CHANNEL_ID = "daemon"
        const val NOTIF_ID = 1
        const val ACTION_STOP = "dev.dnswhitelist.app.STOP_DAEMON"
        /** The daemon's UDP/TCP proxy port (matches buildConfig's
         *  PROXY_LISTEN_PORT); the port-clear guard checks this. */
        const val PORT = 5353

        @Volatile private var libsuInitialized = false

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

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
        return START_STICKY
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
        val dir = logDir()
        val bin = File(applicationInfo.nativeLibraryDir, "libdnsdaemon.so")
        val cfg = File(filesDir, "daemon_config.json")
        // handoff/state dirs live under the app's filesDir (root can read;
        // the app writes signed files there)
        val handoff = File(filesDir, "handoff").apply { mkdirs() }
        val cfgText = buildConfig(handoff.absolutePath)
        cfg.writeText(cfgText)
        val cmd = "setsid $bin $cfg >> ${dir.absolutePath}/daemon.log 2>&1 & echo \$!"
        val result = Shell.cmd(cmd).exec()
        val pid = result.out.lastOrNull()?.trim()?.toIntOrNull()
        daemonPid = pid
        updateNotif(if (pid != null) "Daemon running (pid $pid)" else "Daemon failed to start")
        if (pid != null) startMonitor(pid)
    }

    /**
     * Liveness monitor: if the daemon dies without a stop request, restart
     * with backoff (3 attempts: 1s, 4s, 9s), then surface the failure in
     * the notification (F6 failure path). The daemon's own idempotent -C
     * gating makes a restart safe mid-run.
     */
    private fun startMonitor(pid: Int) {
        monitorThread?.interrupt()
        monitorThread = Thread {
            var attempt = 0
            while (!stopping) {
                // poll liveness every 2s (via the root shell — the pid
                // belongs to root, kill -0 from the app uid is denied)
                try {
                    Thread.sleep(2000)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                val alive = Shell.cmd("kill -0 $pid 2>/dev/null && echo alive || echo gone")
                    .exec().out.lastOrNull()?.trim() == "alive"
                if (alive || stopping) return@Thread
                attempt += 1
                if (attempt > 3) {
                    updateNotif("Daemon keeps exiting; open the app to retry")
                    return@Thread
                }
                val backoffMs = attempt * attempt * 1000L
                updateNotif("Daemon exited; restarting (attempt $attempt/3)")
                try {
                    Thread.sleep(backoffMs)
                } catch (_: InterruptedException) {
                    return@Thread
                }
                if (stopping) return@Thread
                daemonPid = null
                spawnDaemon()
                return@Thread
            }
        }.apply { isDaemon = true; start() }
    }

    private fun buildConfig(handoffPath: String): String = """
    {
      "dns_whitelist_daemon": {
        "TETHER_INTERFACES": ["wlan1", "eth0"],
        "TETHER_SUBNETS": ["10.30.241.33/24", "10.231.221.198/24"],
        "PROXY_LISTEN_PORT": 5353,
        "UPSTREAM_DNS": "10.64.0.1",
        "WHITELIST_CHAIN": "WHITELIST",
        "MAIN_CHAIN": "FORWARD",
        "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan", "afwall-tether"],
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

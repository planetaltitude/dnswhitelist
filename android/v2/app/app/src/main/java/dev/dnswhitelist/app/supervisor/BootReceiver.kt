package dev.dnswhitelist.app.supervisor

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import java.io.File

/**
 * BOOT_COMPLETED → the boot-start decision → the supervisor service.
 *
 * Delivery note (FBE): a non-direct-boot-aware receiver runs AFTER the
 * user's first unlock — the daemon comes up once the phone is unlocked,
 * not at the lock screen. That is structural: the signed handoff files
 * live in credential-encrypted storage and cannot be read earlier.
 *
 * The decision is LOGGED to daemon.log either way (the walk-diagnosable
 * convention: a boot-time no-op must be visible in the log, or a
 * "daemon didn't come up after reboot" report is undiagnosable). Plain
 * file IO — the log file is app-owned (spawnDaemonLocked pre-creates
 * it; here a first-boot receiver may be the first writer, so create it).
 */
class BootReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val decision = BootStart.decide(context)
        logBootDecision(context, decision)
        if (decision.start) {
            context.startForegroundService(
                Intent(context, DaemonSupervisorService::class.java)
                    .setAction(DaemonSupervisorService.ACTION_RESTART),
            )
        }
    }

    private fun logBootDecision(context: Context, decision: BootStart.Decision) {
        runCatching {
            val logFile = dev.dnswhitelist.app.store.DeviceStore.logFile(context)
            logFile.parentFile?.mkdirs()
            if (!logFile.exists()) logFile.createNewFile()
            val action = if (decision.start) "spawning the daemon" else "standing down"
            logFile.appendText("[*] boot start: ${decision.reason} → $action\n")
        }
    }
}

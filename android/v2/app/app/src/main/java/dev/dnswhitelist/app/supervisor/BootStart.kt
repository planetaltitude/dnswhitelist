package dev.dnswhitelist.app.supervisor

import android.content.Context
import dev.dnswhitelist.app.store.DeviceStore

/**
 * The BOOT_COMPLETED decision (pure, unit-testable): whether the device
 * boot should spawn the daemon supervisor.
 *
 * Two inputs, both gated writes:
 *  - START_AT_BOOT — the Gatekeeper-gated signed-config toggle
 *    (mirrored in the "settings" prefs at the same gated moment; the
 *    signed config is the auditable surface, the mirror is the read).
 *    Default ON — the safe posture: whitelist enforcement resumes
 *    after a reboot instead of silently staying off.
 *  - the signed daemon_enabled flag — the biometric-gated Daemon
 *    toggle, which stays the SOLE authority on enforcement.
 *
 * The matrix: off → hold; on + daemon-ON → start; on + daemon-OFF →
 * hold (a deliberate disable must never be bypassed by a reboot; the
 * fail-closed/toggle semantics are untouched). An unpaired install
 * reads the daemon flag as off → hold (matches the fail-closed
 * first-run behavior).
 */
object BootStart {
    data class Decision(val start: Boolean, val reason: String)

    fun decide(startAtBoot: Boolean, daemonEnabled: Boolean): Decision = when {
        !startAtBoot -> Decision(false, "start_at_boot=off")
        !daemonEnabled -> Decision(
            false,
            "start_at_boot=on but the signed daemon flag is off — respecting the disable",
        )
        else -> Decision(true, "start_at_boot=on, daemon flag on")
    }

    fun decide(context: Context): Decision = decide(
        context.getSharedPreferences("settings", Context.MODE_PRIVATE)
            .getBoolean(DeviceStore.START_AT_BOOT_PREF, true),
        DeviceStore.readDaemonEnabled(context),
    )
}

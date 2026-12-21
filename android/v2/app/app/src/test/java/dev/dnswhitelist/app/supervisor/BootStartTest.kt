package dev.dnswhitelist.app.supervisor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The BOOT_COMPLETED decision matrix: the Gatekeeper-gated signed
 *  START_AT_BOOT toggle AND the signed daemon_enabled flag — the daemon
 *  toggle stays the sole authority on enforcement, so a deliberate
 *  disable is never bypassed by a reboot. */
class BootStartTest {

    @Test
    fun `ticked and daemon on - starts`() {
        val d = BootStart.decide(startAtBoot = true, daemonEnabled = true)
        assertTrue(d.start)
        assertTrue(d.reason.contains("start_at_boot=on"))
    }

    @Test
    fun `unticked - holds regardless of daemon state`() {
        assertFalse(BootStart.decide(startAtBoot = false, daemonEnabled = true).start)
        assertFalse(BootStart.decide(startAtBoot = false, daemonEnabled = false).start)
        assertTrue(
            BootStart.decide(startAtBoot = false, daemonEnabled = true)
                .reason.contains("start_at_boot=off"),
        )
    }

    @Test
    fun `ticked but signed daemon flag off - holds (the disable wins)`() {
        val d = BootStart.decide(startAtBoot = true, daemonEnabled = false)
        assertFalse(d.start)
        assertTrue(d.reason.contains("signed daemon flag is off"))
    }

    @Test
    fun `unpaired install reads the flag off - holds`() {
        // DeviceStore.readDaemonEnabled defaults false with no signed
        // flag file — the same fail-closed first-run posture as spawn:
        // this pins the receiver's default through the mirror default
        // (the decision function takes the READ values, so the false
        // default flows through as the daemon-off hold)
        val d = BootStart.decide(startAtBoot = true, daemonEnabled = false)
        assertFalse(d.start)
    }
}

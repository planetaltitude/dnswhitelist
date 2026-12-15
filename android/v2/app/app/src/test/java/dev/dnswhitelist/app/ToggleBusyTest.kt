package dev.dnswhitelist.app

import dev.dnswhitelist.app.supervisor.DaemonSupervisorService.Companion.busyNow
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The toggle-serialization failsafe's matrix: the daemon enable/disable
 * switch gates on busyNow() — busy only within the 15s confirmation
 * window, so a crashed supervisor cannot brick the toggle.
 */
class ToggleBusyTest {
    private val t0 = 1_000_000L

    @Test
    fun freshBusy_gates() {
        assertTrue(busyNow(busy = true, busyAt = t0, now = t0 + 14_999))
    }

    @Test
    fun staleBusy_unblocks() {
        assertFalse(busyNow(busy = true, busyAt = t0, now = t0 + 15_000))
        assertFalse(busyNow(busy = true, busyAt = t0, now = t0 + 60_000))
    }

    @Test
    fun notBusy_neverGates() {
        assertFalse(busyNow(busy = false, busyAt = t0, now = t0))
        assertFalse(busyNow(busy = false, busyAt = t0 - 999_999, now = t0))
    }

    @Test
    fun clockGoingBackwards_unblocks() {
        // a backwards clock jump must not wedge the switch (busyAt in
        // the "future" → the window reads as unexpired forever)
        assertFalse(busyNow(busy = true, busyAt = t0 + 999_999, now = t0))
    }
}

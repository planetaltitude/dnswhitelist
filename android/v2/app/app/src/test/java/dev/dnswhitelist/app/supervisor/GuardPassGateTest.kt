package dev.dnswhitelist.app.supervisor

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The 30s guard pass's run-decision (DaemonSupervisorService.
 * guardPassShouldRun): every veto is a race this pass caused in the
 * field — the daemon-running veto is the single-writer split, the
 * toggleBusy veto is the enable/disable transition, and the settle
 * window is the bring-up race (the pass's stale-dump repairs shoved
 * the daemon's fresh FORWARD jump off position 1, rc4's field
 * finding). Pure: the clock's backwards jump reads as inside the
 * settle window (a clock jump cannot start a racing pass).
 */
class GuardPassGateTest {
    private fun run(
        root: Boolean = true,
        daemon: Boolean = false,
        busy: Boolean = false,
        lastSpawn: Long = 0L,
        now: Long = 60_000L,
    ) = DaemonSupervisorService.guardPassShouldRun(root, daemon, busy, lastSpawn, now)

    @Test
    fun runs_when_root_down_idle_and_settled() {
        assertTrue(run())
    }

    @Test
    fun vetoes_each_condition() {
        assertFalse(run(root = false))    // no root: nothing can apply
        assertFalse(run(daemon = true))   // daemon-owned: hands off
        assertFalse(run(busy = true))     // mid-toggle: the transition owns the surface
    }

    @Test
    fun settle_window_vetoes_the_bringup_race() {
        // a spawn 5s ago: the bring-up (and its re-assert settle) is in flight
        assertFalse(run(lastSpawn = 55_000L))
        // exactly at the boundary: settled (>=)
        assertTrue(run(lastSpawn = 45_000L))
    }

    @Test
    fun never_spawned_reads_as_settled() {
        assertTrue(run(lastSpawn = 0L))
    }

    @Test
    fun backwards_clock_reads_as_inside_the_window() {
        assertFalse(run(lastSpawn = 70_000L, now = 60_000L))
    }
}

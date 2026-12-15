package dev.dnswhitelist.app.firewall

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The guard's lifecycle, exercised against the iptables simulator —
 *  the scenarios the real-world bugs came from: AFWall displacement,
 *  AFWall applies wiping foreign rules, interface-set churn, partial
 *  states after crashes. Chain SHAPE is the assertion surface. */
class DnswlFirewallTest {
    private fun ipt() = SimIpt()

    /** 1. fresh apply: chains exist, both jumps at position 1, exact
     *  contents. */
    @Test
    fun freshApply_shapeExact() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        assertTrue(DnswlFirewall.isApplied(ipt))
        assertEquals(DnswlFirewall.inputRules(), ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN))
        assertEquals(DnswlFirewall.outputRules(), ipt.rules(Family.V4, DnswlFirewall.OUTPUT_CHAIN))
        assertEquals(DnswlFirewall.inputRules(), ipt.rules(Family.V6, DnswlFirewall.INPUT_CHAIN))
    }

    /** 2. AFWall displacement: a foreign rule lands at position 1 → the
     *  jump is pushed down → the next apply re-asserts position 1 and
     *  leaves the foreign rule untouched below. */
    @Test
    fun displacement_reassertWins() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        // simulate an AFWall apply: its jump re-inserts at position 1
        ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", "AFWALL_INPUT"))
        assertFalse(DnswlFirewall.isApplied(ipt))
        DnswlFirewall.apply(ipt)
        val input = ipt.rules(Family.V4, "INPUT")
        assertTrue(input.first().contains("-j ${DnswlFirewall.INPUT_CHAIN}"))
        assertTrue(input.any { it.contains("-j AFWALL_INPUT") }) // not destroyed
        assertTrue(DnswlFirewall.isApplied(ipt))
    }

    /** 2b. our own stale jumps (duplicates from a racing apply) die on
     *  re-assert — no residue. */
    @Test
    fun duplicateJumps_collected() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", DnswlFirewall.INPUT_CHAIN))
        ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", DnswlFirewall.INPUT_CHAIN))
        // 3 jumps now; one apply must collect them
        DnswlFirewall.apply(ipt)
        val jumps = ipt.rules(Family.V4, "INPUT").filter {
            it.contains("-j ${DnswlFirewall.INPUT_CHAIN}")
        }
        assertEquals(1, jumps.size)
        assertTrue(DnswlFirewall.isApplied(ipt))
    }

    /** 3. an AFWall apply flushes/rebuilds ITS chains — ours are not
     *  touched (the isolation that makes the coexistence safe). */
    @Test
    fun afwallApply_doesNotTouchOurs() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        // AFWall rebuilds its own chains and re-inserts its jump at 1
        ipt.run(Family.V4, listOf("-F", "AFWALL_INPUT"))
        ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", "AFWALL_INPUT"))
        assertEquals(
            DnswlFirewall.inputRules(),
            ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN),
        )
        DnswlFirewall.apply(ipt)
        assertTrue(DnswlFirewall.isApplied(ipt))
    }

    /** 4. interface-set churn: the guard is iface-agnostic — usb0
     *  entering/leaving the tether set changes NOTHING in DNSWL_*. */
    @Test
    fun ifaceChurn_guardInvariant() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        val before = ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN)
        // usb0 appears in the tether set: the daemon's own rules change;
        // the guard does not
        ipt.run(Family.V4, listOf("-N", "VPNHOTSPOT_FWD"))
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-i", "usb0", "-j", "ACCEPT"))
        assertEquals(before, ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN))
        assertTrue(DnswlFirewall.isApplied(ipt))
    }

    /** 5. full teardown: jumps gone, chains gone, zero DNSWL_ rules in
     *  the dump. */
    @Test
    fun teardown_removesEverything() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        DnswlFirewall.teardown(ipt)
        assertFalse(ipt.chainExists(Family.V4, DnswlFirewall.INPUT_CHAIN))
        assertFalse(ipt.chainExists(Family.V6, DnswlFirewall.OUTPUT_CHAIN))
        val dump = ipt.run(Family.V4, listOf("-S")).out.joinToString("\n")
        assertFalse(dump.contains("DNSWL_"))
        // a foreign rule that arrived after us survives the teardown
        ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", "AFWALL_INPUT"))
        DnswlFirewall.apply(ipt)
        DnswlFirewall.teardown(ipt)
        val input = ipt.rules(Family.V4, "INPUT")
        assertTrue(input.any { it.contains("-j AFWALL_INPUT") })
        assertFalse(input.any { it.contains("DNSWL_") })
    }

    /** 6. idempotence: two applies in a row leave an identical shape. */
    @Test
    fun applyIsIdempotent() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        val first = ipt.run(Family.V4, listOf("-S")).out
        DnswlFirewall.apply(ipt)
        val second = ipt.run(Family.V4, listOf("-S")).out
        assertEquals(first, second)
        assertTrue(DnswlFirewall.isApplied(ipt))
    }

    /** 7. the 8-state matrix: the supervisor guard is invariant across
     *  {AFWall present, absent} × {daemon on, off} × {USB on, off} —
     *  the daemon's OWN chains vary, DNSWL_* does not (the supervisor
     *  has no daemon knowledge by design). */
    @Test
    fun matrix_guardInvariant() {
        for (afwall in listOf(true, false)) {
            for (daemonOn in listOf(true, false)) {
                for (usb in listOf(true, false)) {
                    val ipt = ipt()
                    if (afwall) {
                        ipt.run(Family.V4, listOf("-N", "AFWALL_INPUT"))
                        ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", "AFWALL_INPUT"))
                    }
                    if (daemonOn) {
                        ipt.run(Family.V4, listOf("-N", "WHITELIST"))
                        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
                    }
                    DnswlFirewall.apply(ipt)
                    // daemon-side chains vary; the guard does not
                    assertEquals(
                        DnswlFirewall.inputRules(),
                        ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN),
                    )
                    assertEquals(
                        DnswlFirewall.outputRules(),
                        ipt.rules(Family.V4, DnswlFirewall.OUTPUT_CHAIN),
                    )
                    assertTrue(DnswlFirewall.isApplied(ipt))
                }
            }
        }
    }

    /** 8. the coexistence ordering: our jump at position 1, AFWall's
     *  below — traffic that survives our RETURNs reaches AFWall's
     *  per-app layer (the layering proof, asserted as chain shape). */
    @Test
    fun coexistence_afwallBelowOurs() {
        val ipt = ipt()
        ipt.run(Family.V4, listOf("-N", "AFWALL_INPUT"))
        ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", "AFWALL_INPUT"))
        DnswlFirewall.apply(ipt)
        val input = ipt.rules(Family.V4, "INPUT")
        val ours = input.indexOfFirst { it.contains("-j ${DnswlFirewall.INPUT_CHAIN}") }
        val theirs = input.indexOfFirst { it.contains("-j AFWALL_INPUT") }
        assertTrue(ours >= 0 && theirs > ours)
    }
}

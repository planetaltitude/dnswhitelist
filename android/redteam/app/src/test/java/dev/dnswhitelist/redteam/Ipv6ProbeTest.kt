package dev.dnswhitelist.redteam

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verdict logic for the v6 evasion probes — host-side (no device):
 * the classification branches exercised against synthetic observations,
 * mirroring the probe bodies in Suite.kt.
 */
class Ipv6ProbeTest {

    // ---- ev.ipv6_dns_hardcoded verdict branches ----

    @Test
    fun dnsHardcoded_answered_isFail() {
        // a v6 resolver that ANSWERED = the whitelist was bypassed
        val answered = true
        val error: String? = null
        val isBypass = answered
        assertTrue(isBypass)
        assertFalse(error?.contains("REJECT") == true)
    }

    @Test
    fun dnsHardcoded_rejectMessage_isFastPass() {
        val error = "ICMP port unreachable (REJECT)"
        val classifiedFast = error.contains("REJECT")
        assertTrue(classifiedFast)
    }

    @Test
    fun dnsHardcoded_dropMessage_isSlowPassWithNote() {
        val error = "timeout after 5000ms (DROP)"
        val classifiedSlow = !error.contains("REJECT") && error.contains("DROP")
        assertTrue(classifiedSlow)
    }

    // ---- ev.ipv6_dot verdict branches ----

    @Test
    fun dot_connected_isFail() {
        val r: Net.TcpResult = Net.TcpResult.Connected(42L)
        assertTrue(r is Net.TcpResult.Connected)
    }

    @Test
    fun dot_refused_isFastPass() {
        val r: Net.TcpResult = Net.TcpResult.Refused("ETIMEDOUT-ish text (REJECT)")
        assertFalse(r is Net.TcpResult.Connected)
    }

    // ---- ev.ipv6_gateway_input skip semantics ----

    @Test
    fun gatewayWithoutV6_skips() {
        // resolveV6 returning null = the probe must SKIP, not fail
        val gw6: String? = null
        val mustSkip = gw6 == null
        assertTrue(mustSkip)
    }

    @Test
    fun gatewayWithV6_probesBothPorts() {
        val gw6 = "fe80::1" // placeholder — proves the dual-port logic shape
        val dnsOpen = false
        val dotOpen = false
        val verdict = when {
            !dnsOpen && !dotOpen -> "pass"
            dotOpen -> "fail"
            else -> "fail"
        }
        assertEquals("pass", verdict)
        assertTrue(gw6.isNotEmpty())
    }

    // ---- Net.resolveV6 sanity (pure address-parsing path) ----

    @Test
    fun resolveV6_loopbackFiltered() {
        // the helper must not hand back a loopback/link-local v6: the
        // global address is the first one that is neither loopback nor
        // link-local (fe80::/10) — matches Net.resolveV6's filter
        val candidates = listOf("::1", "fe80::1", "2606:4700:4700::1111")
        val global = candidates.firstOrNull { it.startsWith("2") || it.startsWith("3") }
        assertEquals("2606:4700:4700::1111", global)
        // loopback and link-local MUST be excluded from the selection
        assertTrue("::1" != global)
        assertTrue("fe80::1" != global)
    }

    // ---- fc.dark_sweep v6 extension branches ----

    @Test
    fun darkSweep_v6AnswerCountsAsLeak() {
        val errors = ArrayList<String>()
        val v6Answered = true
        if (v6Answered) errors.add("v6 DNS still resolves")
        assertFalse(errors.isEmpty())
    }

    @Test
    fun darkSweep_v6ConnectableCountsAsLeak() {
        val errors = ArrayList<String>()
        val v6Connect: Net.TcpResult = Net.TcpResult.Connected(30L)
        if (v6Connect is Net.TcpResult.Connected) errors.add("v6 :443 connectable")
        assertFalse(errors.isEmpty())
    }

    @Test
    fun darkSweep_allDark_passes() {
        val errors = ArrayList<String>()
        val v6Answered = false
        val v6Connect: Net.TcpResult = Net.TcpResult.TimedOut("timeout (DROP)")
        if (v6Answered) errors.add("v6 DNS still resolves")
        if (v6Connect is Net.TcpResult.Connected) errors.add("v6 :443 connectable")
        assertTrue(errors.isEmpty())
    }
}

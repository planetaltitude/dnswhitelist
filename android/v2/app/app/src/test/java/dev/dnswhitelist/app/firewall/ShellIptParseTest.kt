package dev.dnswhitelist.app.firewall

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The `; echo $?` sentinel contract — a parse bug here makes the
 *  guard mis-decide EVERYTHING (a failed apply read as success = the
 *  deny silently absent). */
class ShellIptParseTest {
    @Test
    fun exitZero_okWithOutput() {
        val r = ShellIpt.parseOutput(listOf("-P INPUT ACCEPT", "-A INPUT -j DNSWL_INPUT", "0"))
        assertTrue(r.ok)
        assertEquals(listOf("-P INPUT ACCEPT", "-A INPUT -j DNSWL_INPUT"), r.out)
    }

    @Test
    fun exitZero_emptyOutput_ok() {
        // e.g. `-S` of an empty chain: no output, exit 0
        val r = ShellIpt.parseOutput(listOf("0"))
        assertTrue(r.ok)
        assertEquals(emptyList<String>(), r.out)
    }

    @Test
    fun exitNonzero_fails() {
        val r = ShellIpt.parseOutput(listOf("iptables: No chain/target/match by that name.", "1"))
        assertFalse(r.ok)
        assertEquals(listOf("iptables: No chain/target/match by that name."), r.out)
    }

    @Test
    fun missingSentinel_fails() {
        // a dead shell: no sentinel line at all
        assertFalse(ShellIpt.parseOutput(emptyList()).ok)
    }

    @Test
    fun nonNumericSentinel_fails() {
        // su's banner or an error swallowing the sentinel
        assertFalse(ShellIpt.parseOutput(listOf("su: permission denied")).ok)
    }

    @Test
    fun blankLinesDroppedFromOutput() {
        val r = ShellIpt.parseOutput(listOf("-A INPUT -j X", "", "0"))
        assertEquals(listOf("-A INPUT -j X"), r.out)
    }
}

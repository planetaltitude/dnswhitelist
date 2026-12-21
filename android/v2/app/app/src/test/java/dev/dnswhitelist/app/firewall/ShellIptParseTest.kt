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

    @Test
    fun restoreCommand_heredocNoflushLockWaitAndSentinel() {
        // the pre-rc4 "restore" verb was a shell-joined pseudo-command
        // that never ran a real iptables-restore — the command shape is
        // now a tested contract: the stream on stdin via a QUOTED
        // heredoc (inline, no temp files, no expansion of the body)
        val stream = "*filter\n:DNSWL_INPUT - [0:0]\n-A DNSWL_INPUT -j DROP\nCOMMIT"
        val cmd = ShellIpt.restoreCommand("iptables-restore", stream)
        assertTrue(cmd.startsWith("iptables-restore --noflush -w 5 <<'DNSWL_EOF'\n*filter\n"))
        // the body verbatim, the delimiter, then the sentinel capturing
        // the RESTORE's exit status
        assertTrue(cmd.contains("\n-A DNSWL_INPUT -j DROP\nCOMMIT\nDNSWL_EOF\nec=\$?; echo \$ec"))
    }

    @Test
    fun restoreCommand_v6binary() {
        val cmd = ShellIpt.restoreCommand("ip6tables-restore", "*filter\nCOMMIT")
        assertTrue(cmd.startsWith("ip6tables-restore --noflush -w 5 <<'DNSWL_EOF'"))
        assertTrue(cmd.endsWith("COMMIT\nDNSWL_EOF\nec=\$?; echo \$ec"))
    }
}

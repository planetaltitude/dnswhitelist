package dev.dnswhitelist.app.firewall

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** The simulator's verb semantics — the contract the guard's lifecycle
 *  code is written against. If these break, the lifecycle tests lie. */
class SimIptTest {
    @Test
    fun insertPositions() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "T"))
        ipt.run(Family.V4, listOf("-A", "T", "-j", "A"))
        ipt.run(Family.V4, listOf("-A", "T", "-j", "B"))
        ipt.run(Family.V4, listOf("-I", "T", "-j", "C")) // default position 1
        ipt.run(Family.V4, listOf("-I", "T", "2", "-j", "D")) // explicit 2
        assertEquals(listOf("-j C", "-j D", "-j A", "-j B"), ipt.rules(Family.V4, "T"))
    }

    @Test
    fun insertPastEndClampsToAppend() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "T"))
        ipt.run(Family.V4, listOf("-I", "T", "50", "-j", "X"))
        assertEquals(listOf("-j X"), ipt.rules(Family.V4, "T"))
    }

    @Test
    fun deleteBySpecRemovesFirstMatch() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "T"))
        ipt.run(Family.V4, listOf("-A", "T", "-j", "R"))
        ipt.run(Family.V4, listOf("-A", "T", "-j", "R"))
        assertTrue(ipt.run(Family.V4, listOf("-D", "T", "-j", "R")).ok)
        assertEquals(listOf("-j R"), ipt.rules(Family.V4, "T"))
    }

    @Test
    fun deleteMissingRuleFails() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "T"))
        assertFalse(ipt.run(Family.V4, listOf("-D", "T", "-j", "NOPE")).ok)
        assertFalse(ipt.run(Family.V4, listOf("-D", "NOPE", "-j", "T")).ok)
    }

    @Test
    fun checkMatchesExactSpec() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "T"))
        ipt.run(Family.V4, listOf("-A", "T", "-j", "X", "-m", "comment", "--comment", "m"))
        assertTrue(ipt.run(Family.V4, listOf("-C", "T", "-j", "X", "-m", "comment", "--comment", "m")).ok)
        assertFalse(ipt.run(Family.V4, listOf("-C", "T", "-j", "X")).ok)
    }

    @Test
    fun dumpFormatAndPolicies() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "T"))
        ipt.run(Family.V4, listOf("-A", "T", "-j", "X"))
        val r = ipt.run(Family.V4, listOf("-S", "INPUT"))
        assertTrue(r.ok)
        assertEquals(listOf("-P INPUT ACCEPT"), r.out)
        val t = ipt.run(Family.V4, listOf("-S", "T"))
        assertEquals(listOf("-A T -j X"), t.out)
    }

    @Test
    fun builtinsExistAndSurviveFlush() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-A", "INPUT", "-j", "DROP"))
        ipt.run(Family.V4, listOf("-F", "INPUT"))
        assertEquals(emptyList<String>(), ipt.rules(Family.V4, "INPUT"))
        assertFalse(ipt.run(Family.V4, listOf("-X", "INPUT")).ok)
    }

    @Test
    fun chainDeleteRequiresEmpty() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "T"))
        ipt.run(Family.V4, listOf("-A", "T", "-j", "X"))
        assertFalse(ipt.run(Family.V4, listOf("-X", "T")).ok)
        ipt.run(Family.V4, listOf("-F", "T"))
        assertTrue(ipt.run(Family.V4, listOf("-X", "T")).ok)
        assertFalse(ipt.chainExists(Family.V4, "T"))
    }

    @Test
    fun familiesAreIndependent() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "T"))
        ipt.run(Family.V6, listOf("-N", "T"))
        ipt.run(Family.V6, listOf("-A", "T", "-j", "V6"))
        assertEquals(listOf("-j V6"), ipt.rules(Family.V6, "T"))
        // same name, other family: a separate chain, still empty
        assertEquals(emptyList<String>(), ipt.rules(Family.V4, "T"))
    }

    @Test
    fun restore_creates_flushes_and_appends() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "OLD"))
        ipt.run(Family.V4, listOf("-A", "OLD", "-j", "STALE"))
        val stream = """
            *filter
            :DNSWL_INPUT - [0:0]
            :DNSWL_OUTPUT - [0:0]
            -A DNSWL_INPUT -i lo -j RETURN
            -A DNSWL_INPUT -m conntrack --ctstate NEW -j DROP
            -A DNSWL_OUTPUT -o tun+ -p udp --dport 53 -j ACCEPT
            COMMIT
        """.trimIndent()
        assertTrue(ipt.run(Family.V4, listOf("restore", stream)).ok)
        assertEquals(
            listOf("-i lo -j RETURN", "-m conntrack --ctstate NEW -j DROP"),
            ipt.rules(Family.V4, "DNSWL_INPUT"),
        )
        assertEquals(listOf("-o tun+ -p udp --dport 53 -j ACCEPT"), ipt.rules(Family.V4, "DNSWL_OUTPUT"))
        // the OLD chain: untouched (the restore replaces only the DECLARED chains)
        assertEquals(listOf("-j STALE"), ipt.rules(Family.V4, "OLD"))
    }

    @Test
    fun restore_flushes_existing_contents() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "DNSWL_INPUT"))
        ipt.run(Family.V4, listOf("-A", "DNSWL_INPUT", "-j", "STALE"))
        ipt.run(Family.V4, listOf("-A", "DNSWL_INPUT", "-j", "STALE2"))
        val stream = "*filter\n:DNSWL_INPUT - [0:0]\n-A DNSWL_INPUT -j FRESH\nCOMMIT"
        assertTrue(ipt.run(Family.V4, listOf("restore", stream)).ok)
        assertEquals(listOf("-j FRESH"), ipt.rules(Family.V4, "DNSWL_INPUT"))
    }

    @Test
    fun restore_guardApply_neverWipesTheDaemon() {
        // THE rc3 field-failure regression: the supervisor's guard apply
        // must not touch a single rule outside its three declared
        // chains — the daemon's whitelist machinery, a foreign chain,
        // and built-in jumps all survive the restore
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "WHITELIST"))
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-j", "REJECT"))
        ipt.run(Family.V4, listOf("-N", "AFWALL"))
        ipt.run(Family.V4, listOf("-I", "OUTPUT", "1", "-j", "AFWALL"))
        val stream = """
            *filter
            :DNSWL_INPUT - [0:0]
            :DNSWL_OUTPUT - [0:0]
            :DNSWL_FWD_CONFINE - [0:0]
            -A DNSWL_INPUT -j DROP
            -A DNSWL_OUTPUT -o tun+ -p tcp --dport 853 -j ACCEPT
            -A DNSWL_FWD_CONFINE -o tun+ -j RETURN
            -A DNSWL_FWD_CONFINE -j DROP
            COMMIT
        """.trimIndent()
        assertTrue(ipt.restore(Family.V4, stream).ok)
        assertEquals(listOf("-j WHITELIST"), ipt.rules(Family.V4, "FORWARD"))
        assertEquals(listOf("-j REJECT"), ipt.rules(Family.V4, "WHITELIST"))
        assertEquals(listOf("-j AFWALL"), ipt.rules(Family.V4, "OUTPUT"))
    }

    @Test
    fun save_dumps_all_chains() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "DNSWL_INPUT"))
        ipt.run(Family.V4, listOf("-A", "DNSWL_INPUT", "-j", "DROP"))
        ipt.run(Family.V4, listOf("-A", "INPUT", "-j", "DNSWL_INPUT"))
        val r = ipt.run(Family.V4, listOf("save"))
        assertTrue(r.ok)
        val joined = r.out.joinToString("\n")
        assertTrue(joined.contains("-A DNSWL_INPUT -j DROP"))
        assertTrue(joined.contains("-A INPUT -j DNSWL_INPUT"))
        assertTrue(joined.contains("-P INPUT ACCEPT"))
    }
}

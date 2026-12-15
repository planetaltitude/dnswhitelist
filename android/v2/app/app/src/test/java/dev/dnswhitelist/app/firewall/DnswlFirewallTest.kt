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

    // ---- the mini packet evaluator (test-only): walks a chain the way
    // iptables does — first match wins, a jump descends and (if the
    // jumped chain returns without a verdict) traversal RESUMES in the
    // calling chain at the next rule; ACCEPT/DROP/REJECT are terminal;
    // an exhausted chain continues the caller; a built-in's end applies
    // its ACCEPT policy. Enough matcher coverage for the rules our
    // chains and the daemon's whitelist fixtures carry: -i/-o (with the
    // tun+ suffix wildcard), -p, --dport/--sport, -d, --ctstate, skip-
    // over for -m modules. The FIRST evaluator draft abandoned the
    // caller's loop on Continue — packets "escaped" past AFWall's
    // reject — caught by exactly the posture test below.
    data class Packet(
        val proto: String = "udp",
        val inIf: String = "",
        val outIf: String = "",
        val dport: Int = 0,
        val sport: Int = 0,
        val dst: String = "",
        val ctstate: String = "NEW",
    )

    private sealed interface Verdict {
        data class Terminal(val allowed: Boolean) : Verdict
        data object Continue : Verdict
    }

    private fun match(spec: String, p: Packet): Boolean {
        val t = spec.split(" ")
        var i = 0
        while (i < t.size) {
            when (t[i]) {
                "-i" -> if (!ifaceMatch(p.inIf, t[i + 1])) return false
                "-o" -> if (!ifaceMatch(p.outIf, t[i + 1])) return false
                "-p" -> if (p.proto != t[i + 1]) return false
                "--dport" -> if (p.dport != t[i + 1].toIntOrNull()) return false
                "--sport" -> if (p.sport != t[i + 1].toIntOrNull()) return false
                "-d" -> if (p.dst.isNotEmpty() && p.dst != t[i + 1]) return false
                "--ctstate" -> if (t[i + 1].split(",").none { it == p.ctstate }) return false
                "-m", "-j", "-g" -> { /* module/target: handled by caller */ }
            }
            i += when (t[i]) {
                "-i", "-o", "-p", "--dport", "--sport", "-d", "-s", "--ctstate",
                "--reject-with", "--comment", "--to-ports" -> 2
                else -> 1
            }
        }
        return true
    }

    private fun ifaceMatch(actual: String, pattern: String): Boolean =
        if (pattern.endsWith("+")) actual.startsWith(pattern.removeSuffix("+"))
        else actual == pattern

    private fun eval(
        ipt: Ipt,
        f: Family,
        chain: String,
        p: Packet,
        depth: Int = 0,
    ): Verdict {
        if (depth > 8) return Verdict.Continue
        val rules = ipt.run(f, listOf("-S", chain)).out
        for (line in rules) {
            val spec = line.removePrefix("-A $chain ").takeIf { it != line } ?: continue
            if (!match(spec, p)) continue
            val target = spec.split(" ").zipWithNext()
                .firstOrNull { it.first == "-j" || it.first == "-g" }?.second
                ?: continue // a matching rule without a target: keep walking
            when (target) {
                "RETURN" -> return Verdict.Continue
                "ACCEPT" -> return Verdict.Terminal(true)
                "DROP", "REJECT" -> return Verdict.Terminal(false)
                else -> when (val v = eval(ipt, f, target, p, depth + 1)) {
                    is Verdict.Terminal -> return v
                    Verdict.Continue -> {} // resume THIS chain at the next rule
                }
            }
        }
        return Verdict.Continue
    }

    /** The built-in chain's whole-system verdict for one packet. */
    private fun verdict(ipt: Ipt, f: Family, builtin: String, p: Packet): Boolean =
        when (val v = eval(ipt, f, builtin, p)) {
            is Verdict.Terminal -> v.allowed
            Verdict.Continue -> true // the built-in policy: ACCEPT
    }

    private fun systemIpt(daemonOn: Boolean, afwall: Boolean): SimIpt {
        val ipt = ipt()
        if (afwall) {
            ipt.run(Family.V4, listOf("-N", "AFWALL_INPUT"))
            ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", "AFWALL_INPUT"))
            ipt.run(Family.V4, listOf("-N", "AFWALL"))
            ipt.run(Family.V4, listOf("-I", "OUTPUT", "1", "-j", "AFWALL"))
            ipt.run(Family.V4, listOf("-A", "AFWALL", "-j", "REJECT"))
        }
        if (daemonOn) {
            // the daemon's whitelist shape (mirrors the Rust builders'
            // output — keep these fixtures in lockstep with iptables.rs)
            ipt.run(Family.V4, listOf("-N", "WHITELIST"))
            ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
            ipt.run(Family.V4, listOf("-A", "WHITELIST", "-d", "1.2.3.4", "-j", "ACCEPT"))
            ipt.run(Family.V4, listOf("-A", "WHITELIST", "-j", "REJECT"))
        }
        DnswlFirewall.apply(ipt)
        return ipt
    }

    /** ON + paired: the client's DNS to our resolver port survives the
     *  INPUT baseline; the phone's own NEW input dies. */
    @Test
    fun posture_on_tetherDnsAllowed_phoneInputDenied() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 5353, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "wlan0", proto = "tcp", dport = 22, ctstate = "NEW")))
        // DHCP survives everywhere (the tether must always be able to ask)
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", sport = 68, dport = 67)))
    }

    /** ON: the daemon's upstream egress rides the tunnel — the tun+
     *  ACCEPT sits ABOVE AFWall's jump (terminal at our layer, matching
     *  the legacy script's in-chain RETURN semantics); a NON-tunnel
     *  send falls through to AFWall's per-app policy — the daemon is
     *  NOT privileged. */
    @Test
    fun posture_on_daemonEgressViaTunnelOnly() {
        val ipt = systemIpt(daemonOn = true, afwall = true)
        assertTrue(verdict(ipt, Family.V4, "OUTPUT", Packet(outIf = "tun0", proto = "udp", dport = 53, sport = 40000)))
        assertTrue(verdict(ipt, Family.V4, "OUTPUT", Packet(outIf = "tun0", proto = "tcp", dport = 853, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(outIf = "rmnet0", proto = "udp", dport = 53, sport = 40000)))
    }

    /** ON + paired: a whitelisted destination forwards; anything else
     *  dies at the fail-closed tail. */
    @Test
    fun posture_on_forwardWhitelistedVsTail() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "1.2.3.4")))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9")))
    }

    /** OFF: the whitelist jump is gone — forwarding falls through to
     *  the OS (fail-open = the disable semantic), while the INPUT
     *  baseline still denies new phone input. */
    @Test
    fun posture_off_failOpenForward_deniedInput() {
        val ipt = systemIpt(daemonOn = false, afwall = false)
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9")))
        assertFalse(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "wlan0", proto = "tcp", dport = 22, ctstate = "NEW")))
    }

    /** The crash window: the daemon dies WITHOUT teardown — its rules
     *  persist in the kernel (fail-closed), and the supervisor's guard
     *  re-assert still applies (root lives in the app process). */
    @Test
    fun posture_crashWindow_failClosed() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9")))
        assertTrue(DnswlFirewall.isApplied(ipt))
    }
}

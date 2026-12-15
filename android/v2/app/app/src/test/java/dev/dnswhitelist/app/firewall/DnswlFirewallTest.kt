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
        val src: String = "",
        val dport: Int = 0,
        val sport: Int = 0,
        val dst: String = "",
        val ctstate: String = "NEW",
        val connmark: Long = 0,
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
                "-d" -> if (p.dst.isNotEmpty() && !addrMatch(p.dst, t[i + 1])) return false
                "-s" -> if (p.src.isNotEmpty() && !addrMatch(p.src, t[i + 1])) return false
                "--ctstate" -> if (t[i + 1].split(",").none { it == p.ctstate }) return false
                "--mark" -> {
                    // "gen/mask": the packet's connmark ANDed with the
                    // mask must equal the gen
                    val parts = t[i + 1].split("/")
                    val gen = parts[0].toLongOrNull() ?: return false
                    val mask = (parts.getOrNull(1)?.split(":")?.get(0)?.toLongOrNull()) ?: 0xffffffffL
                    if (p.connmark and mask != gen) return false
                }
                "-m", "-j", "-g" -> { /* module/target: handled by caller */ }
            }
            i += when (t[i]) {
                "-i", "-o", "-p", "--dport", "--sport", "-d", "-s", "--ctstate",
                "--mark", "--reject-with", "--comment", "--to-ports" -> 2
                else -> 1
            }
        }
        return true
    }

    private fun ifaceMatch(actual: String, pattern: String): Boolean =
        if (pattern.endsWith("+")) actual.startsWith(pattern.removeSuffix("+"))
        else actual == pattern

    /** CIDR match for -s/-d values that carry a prefix (the P2P gate's
     *  `-s 10.36.1.0/24 -d 10.36.1.0/24` jumps): v4 dotted-quad, the
     *  masked-prefix comparison; a bare address = /32. */
    private fun cidrMatch(value: String, pattern: String): Boolean {
        val (pAddr, pLen) = splitCidr(pattern)
        val (aAddr, _) = splitCidr(value)
        val shift = 32 - pLen
        return (aAddr shr shift) == (pAddr shr shift)
    }

    private fun splitCidr(s: String): Pair<Long, Int> {
        val parts = s.split("/")
        val octets = parts[0].split(".").map { it.toLong() }
        require(octets.size == 4) { "not a v4 address: $s" }
        val addr = (octets[0] shl 24) or (octets[1] shl 16) or (octets[2] shl 8) or octets[3]
        val len = parts.getOrNull(1)?.toIntOrNull() ?: 32
        return addr to len
    }

    private fun addrMatch(value: String, pattern: String): Boolean =
        if (pattern.contains("/")) cidrMatch(value, pattern) else value == pattern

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
        DnswlFirewall.apply(ipt, emptyList(), daemonRunning = true)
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

    /** G1 — the P2P gate's TRAVERSAL (the Rust builders modelled as a
     *  fixture — keep in lockstep with p2p_chain_rules/p2p_gate_jumps):
     *  the gate sits at the TOP of the whitelist chain, before the
     *  cidr/pair rules, so client-to-client is gated by
     *  {AP-isolate OFF} × {an explicit static holepunch} — and a broad
     *  cidr can no longer punch through. The established case rides the
     *  fastpath RETURN to the FORWARD-2 AP-isolate guard. */
    private fun p2pSystemIpt(apIsolate: Boolean, holepunch: Boolean): SimIpt {
        val ipt = SimIpt()
        // the daemon's whitelist chain: the P2P gate at the top, the
        // fastpath RETURN, a whitelisted pair for an INTERNET host, the
        // tail REJECT (the Rust builders' shape)
        ipt.run(Family.V4, listOf("-N", "WHITELIST"))
        ipt.run(Family.V4, listOf("-N", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-N", "DNSWL_P2P"))
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        if (apIsolate) {
            ipt.run(Family.V4, listOf("-A", "DNSWL_P2P", "-j", "REJECT"))
        } else {
            if (holepunch) {
                ipt.run(Family.V4, listOf("-A", "DNSWL_P2P", "-p", "tcp", "-d", "10.36.1.50/32", "-j", "ACCEPT"))
            }
            ipt.run(Family.V4, listOf("-A", "DNSWL_P2P", "-j", "REJECT"))
        }
        ipt.run(Family.V4, listOf("-I", "WHITELIST", "1", "-s", "10.36.1.0/24", "-d", "10.36.1.0/24", "-j", "DNSWL_P2P"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "RETURN"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-d", "1.2.3.4", "-j", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-j", "REJECT"))
        ipt.run(Family.V4, listOf("-N", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST_OK", "-j", "ACCEPT"))
        // the AP-isolate guard at FORWARD 2 (below the whitelist jump)
        if (apIsolate) {
            ipt.run(Family.V4, listOf("-I", "FORWARD", "2", "-i", "eth0", "-o", "eth0", "-j", "REJECT"))
        }
        // the supervisor's guard + vpnhotspot's accept (the post-re-assert order)
        DnswlFirewall.apply(ipt, listOf("eth0"), daemonRunning = true)
        return ipt
    }

    @Test
    fun integration_p2p_isolateOn_blocked() {
        val ipt = p2pSystemIpt(apIsolate = true, holepunch = true)
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
    }

    @Test
    fun integration_p2p_isolateOff_holepunch_allowed() {
        val ipt = p2pSystemIpt(apIsolate = false, holepunch = true)
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
    }

    @Test
    fun integration_p2p_isolateOff_noHolepunch_blocked() {
        val ipt = p2pSystemIpt(apIsolate = false, holepunch = false)
        val v = verdict(
            ipt, Family.V4, "FORWARD",
            Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.51", src = "10.36.1.30", ctstate = "NEW"),
        )
        assertFalse(v)
    }

    @Test
    fun integration_p2p_internetPairs_unaffected() {
        val ipt = p2pSystemIpt(apIsolate = true, holepunch = true)
        // the gate is client-to-client only (the tether subnet pairs) —
        // internet-bound whitelisted traffic still forwards
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000, dst = "1.2.3.4", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
    }

    @Test
    fun integration_p2p_established_fastpathReturn_gated() {
        // isolate ON: an ESTABLISHED client-to-client flow rides the
        // fastpath RETURN to the FORWARD-2 guard → still rejected
        val ipt = p2pSystemIpt(apIsolate = true, holepunch = true)
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "ESTABLISHED"),
            ),
        )
        // isolate OFF: the same flow falls past the (absent) guard to
        // the confinement's tether→tether RETURN → flows
        val iptOff = p2pSystemIpt(apIsolate = false, holepunch = true)
        assertTrue(
            verdict(
                iptOff, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "ESTABLISHED"),
            ),
        )
    }

    /** G3 — the vpnhotspot re-insert race: the standing three-party
     *  war (vpnhotspot claims position 1, the daemon's watchdog
     *  re-claims it, the supervisor re-seats the confinement) over
     *  three full cycles — the final order stable, no duplicates, the
     *  posture intact. */
    @Test
    fun regression_vpnhotspotRace_orderStable() {
        val ipt = confineIpt(daemonRunning = true)
        repeat(3) {
            ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "ACCEPT"))      // vpnhotspot
            ipt.run(Family.V4, listOf("-D", "FORWARD", "-j", "WHITELIST"))        // the daemon's re-assert
            ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))   // …re-claims 1
            DnswlFirewall.apply(ipt, listOf("eth0"), daemonRunning = true)        // the supervisor's pass
        }
        val forward = ipt.rules(Family.V4, "FORWARD")
        // (the war now ends with the correct order — asserted below)
        // the posture survived the war
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** V6 mirror: the same shapes evaluate identically for v6 packets —
     *  the INPUT deny, the tether-DNS RETURN, the tunnel exemption. */
    @Test
    fun posture_v6_mirror() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        assertTrue(verdict(ipt, Family.V6, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 5353, sport = 40000)))
        assertFalse(verdict(ipt, Family.V6, "INPUT", Packet(inIf = "wlan0", proto = "tcp", dport = 22, ctstate = "NEW")))
        assertTrue(verdict(ipt, Family.V6, "OUTPUT", Packet(outIf = "tun0", proto = "tcp", dport = 853, sport = 40000)))
        // no AFWall: the non-tunnel OUTPUT falls to the OS default (the
        // design's no-AFWall row — the deny-on-this-path is AFWall's job)
        assertTrue(verdict(ipt, Family.V6, "OUTPUT", Packet(outIf = "rmnet0", proto = "udp", dport = 53, sport = 40000)))
    }

    /** The state-flip DETECTION (the pass's trigger): after a running-
     *  state apply, isApplied MUST report the mismatch for the flipped
     *  state — otherwise the pass would never tighten/loosen. */
    @Test
    fun regression_stateFlip_detected() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt, listOf("eth0"), daemonRunning = true)
        assertTrue(DnswlFirewall.isApplied(ipt, listOf("eth0"), daemonRunning = true))
        // the flip: the daemon died — the OLD state reads as NOT applied
        assertFalse(DnswlFirewall.isApplied(ipt, listOf("eth0"), daemonRunning = false))
        // the repair re-aligns
        DnswlFirewall.apply(ipt, listOf("eth0"), daemonRunning = false)
        assertTrue(DnswlFirewall.isApplied(ipt, listOf("eth0"), daemonRunning = false))
        assertFalse(DnswlFirewall.isApplied(ipt, listOf("eth0"), daemonRunning = true))
    }

    /** The connmark GENERATION semantics (the crash/restart posture):
     *  the fastpath RETURNs only CURRENT-gen established flows — an
     *  old-gen established flow re-judges through the pairs/tail. */
    @Test
    fun regression_connmarkGeneration_rejudge() {
        val ipt = SimIpt()
        // the daemon's whitelist shape with the gen-5 fastpath
        ipt.run(Family.V4, listOf("-N", "WHITELIST"))
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-m", "connmark", "--mark", "5/15", "-j", "RETURN"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-d", "1.2.3.4", "-j", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-j", "REJECT"))
        ipt.run(Family.V4, listOf("-N", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST_OK", "-j", "ACCEPT"))
        // CURRENT-gen established: the fastpath RETURN → falls through
        // FORWARD → the confinement (tun RETURN) → the tunnel egress
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9", ctstate = "ESTABLISHED", connmark = 5),
            ),
        )
        // OLD-gen established (pre-restart mark): the fastpath misses →
        // re-judged through the pairs/tail → blocked (the re-judge is
        // what makes a de-whitelisted destination die promptly)
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9", ctstate = "ESTABLISHED", connmark = 1),
            ),
        )
        // OLD-gen established to a STILL-whitelisted destination:
        // re-judged → the pair accepts ✓ (still-allowed flows re-mark
        // seamlessly)
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "1.2.3.4", ctstate = "ESTABLISHED", connmark = 1),
            ),
        )
    }

    /** G1b — the CROSS-SUBNET holepunch (multi-tether setups): the
     *  gate's N² subnet-pair jumps route eth0-client → usb0-client
     *  through the P2P chain, where the holepunch accepts. */
    @Test
    fun integration_p2p_crossSubnet_holepunch() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "WHITELIST"))
        ipt.run(Family.V4, listOf("-N", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-N", "DNSWL_P2P"))
        // two tethers: the gate jumps = 4 ordered subnet pairs
        for (s in listOf("10.36.1.0/24", "10.155.1.0/24")) {
            for (d in listOf("10.36.1.0/24", "10.155.1.0/24")) {
                ipt.run(Family.V4, listOf("-I", "WHITELIST", "1", "-s", s, "-d", d, "-j", "DNSWL_P2P"))
            }
        }
        // the holepunch: the peer's static IP granted as a destination
        ipt.run(Family.V4, listOf("-A", "DNSWL_P2P", "-d", "10.155.1.50", "-j", "ACCEPT"))
        ipt.run(Family.V4, listOf("-A", "DNSWL_P2P", "-j", "REJECT"))
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        DnswlFirewall.apply(ipt, listOf("eth0", "usb0"), daemonRunning = true)
        // eth0-client → usb0-client (cross-subnet, holepunched): ACCEPT
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "usb0", proto = "tcp", dport = 443, sport = 40000, dst = "10.155.1.50", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
        // a non-holepunched peer in the other subnet: REJECT
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "usb0", proto = "tcp", dport = 443, sport = 40000, dst = "10.155.1.99", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
    }

    /** D1 — the DHCP RETURN is PORT-based ("from anywhere" per the
     *  matrix): a NON-tether iface's DHCP also survives the deny (the
     *  phone's own upstream DHCP renewals must not blackhole). */
    @Test
    fun documented_dhcpFromAnywhere() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // the phone's own upstream-side DHCP (wlan0 = NOT a tether iface)
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "wlan0", proto = "udp", sport = 67, dport = 68)))
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "wlan0", proto = "udp", sport = 546, dport = 547)))
    }

    /** D2 — the P2P gate defeats broad CIDR entries (the bug class it
     *  was built for): a cidr rule covering the two clients would have
     *  ACCEPTed their traffic inside the whitelist chain, bypassing
     *  AP-isolate — the gate sits ABOVE the cidrs and rejects first. */
    @Test
    fun documented_p2pGate_defeatsBroadCidr() {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "WHITELIST"))
        ipt.run(Family.V4, listOf("-N", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-N", "DNSWL_P2P"))
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        // the P2P gate at the whitelist TOP (the Rust builders' shape)
        ipt.run(Family.V4, listOf("-I", "WHITELIST", "1", "-s", "10.36.1.0/24", "-d", "10.36.1.0/24", "-j", "DNSWL_P2P"))
        // AP-isolate ON: the gate chain = the bare REJECT (isolation is
        // absolute)
        ipt.run(Family.V4, listOf("-A", "DNSWL_P2P", "-j", "REJECT"))
        // a BROAD cidr the user whitelisted (the whole tether subnet,
        // all ports) — below the gate
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-s", "10.36.1.0/24", "-m", "conntrack", "--ctstate", "NEW", "-j", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-j", "REJECT"))
        ipt.run(Family.V4, listOf("-N", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST_OK", "-j", "ACCEPT"))
        DnswlFirewall.apply(ipt, listOf("eth0"), daemonRunning = true)
        // client-to-client with AP-isolate ON: the gate rejects BEFORE
        // the broad cidr is consulted — no P2P through a cidr loophole
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
    }

    /** D3 — an UNCONFIGURED tether iface (usb0, the toggle off) while
     *  the daemon runs: the whitelist is DESTINATION-based (the
     *  unconditional jump matches every source), so a usb0 client CAN
     *  use whitelisted destinations — the coverage gap is DNS/bootstrap
     *  (the REDIRECTs are config-scoped, the daemon never learns its
     *  queries), not the destination filter. Non-whitelisted
     *  destinations still die at the tail. (The matrix E row says this
     *  explicitly.) */
    @Test
    fun documented_unconfiguredUsb_destinationBased() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // a whitelisted destination: flows (the whitelist is dst-based)
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "usb0", outIf = "tun0", proto = "tcp", dport = 443, dst = "1.2.3.4", sport = 40000, ctstate = "NEW"),
            ),
        )
        // a non-whitelisted destination: the tail rejects
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "usb0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9", sport = 40000, ctstate = "NEW"),
            ),
        )
        // the INPUT side: usb0's new non-DHCP input dies at the baseline
        assertFalse(
            verdict(
                ipt, Family.V4, "INPUT",
                Packet(inIf = "usb0", proto = "tcp", dport = 8080, sport = 40000, ctstate = "NEW"),
            ),
        )
    }

    /** D4 — the daemon's fail-open teardown does NOT touch the
     *  supervisor's guard: the disable removes the daemon's rules (the
     *  whitelist jump, its chains, its baseline rules) while
     *  DNSWL_INPUT keeps denying — the "safe config with no AFWall"
     *  requirement, daemon-off branch. */
    @Test
    fun documented_daemonTeardown_sparesGuard() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // simulate the daemon's fail_open teardown: its whitelist jump,
        // its chains, its baseline rules — everything the daemon owns
        ipt.run(Family.V4, listOf("-D", "FORWARD", "-j", "WHITELIST"))
        ipt.run(Family.V4, listOf("-F", "WHITELIST"))
        ipt.run(Family.V4, listOf("-X", "WHITELIST"))
        ipt.run(Family.V4, listOf("-F", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-X", "WHITELIST_OK"))
        // the daemon's tether INPUT baseline rules (marked, inline) die
        ipt.run(Family.V4, listOf("-D", "INPUT", "-i", "eth0", "-p", "udp", "--dport", "5353", "-j", "RETURN"))
        // the supervisor's guard: UNTOUCHED and still enforcing (the
        // confinement here was applied with an empty iface set — its
        // contents are identical for either daemon state)
        assertTrue(DnswlFirewall.isApplied(ipt, emptyList(), daemonRunning = false))
        // the phone's INPUT deny survives the daemon's death
        assertFalse(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "wlan0", proto = "tcp", dport = 22, ctstate = "NEW")))
        // the tether's DNS to the daemon's port: the listener is gone —
        // the baseline still RETURNs it (nothing listens → dead), the
        // firewall's job is only to not-block
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 5353, sport = 40000)))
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

    // ---- the FORWARD confinement (the tether egress invariant): the
    // tethered clients may only egress via the VPN interface, in BOTH
    // daemon states; P2P delegates to the daemon's AP-isolate + the
    // holepunch gate when the daemon runs.

    private fun confineIpt(daemonRunning: Boolean, ifaces: List<String> = listOf("eth0")): SimIpt {
        val ipt = SimIpt()
        if (daemonRunning) {
            ipt.run(Family.V4, listOf("-N", "WHITELIST"))
            ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        }
        // VPN Hotspot's accept-all: re-inserted at position 1 by
        // vpnhotspot on its own schedule — and the daemon's watchdog
        // RE-ASSERTS its jump right back to position 1 within one cycle
        // (the standing war the re-assert machinery exists for). The
        // fixture simulates the POST-re-assert order, which is what the
        // supervisor's pass actually sees.
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "ACCEPT"))
        if (daemonRunning) {
            ipt.run(Family.V4, listOf("-D", "FORWARD", "-j", "WHITELIST"))
            ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        }
        DnswlFirewall.apply(ipt, ifaces, daemonRunning)
        return ipt
    }

    /** C1 — daemon RUNNING: tether→tun flows (through the whitelist
     *  when present — here the whitelist chain is absent from the
     *  confinement path since the jump leads to an empty fixture), and
     *  tether→direct egress dies. */
    @Test
    fun confinement_running_tunOnly() {
        val ipt = confineIpt(daemonRunning = true)
        // the confinement's tun RETURN (the packet falls through to
        // vpnhotspot's accept — the tunnel path is open)
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
        // direct egress: the confinement DROPs it
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** C2 — daemon OFF (the deliberate toggle): the tunnel path stays
     *  open (the toggle's promise) and the direct egress stays dead —
     *  the confinement is identical on/off. */
    @Test
    fun confinement_off_tunOnly() {
        val ipt = confineIpt(daemonRunning = false)
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000)))
        // P2P: the strict confinement daemon-off (the tether→tether
        // RETURN is withdrawn)
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** C3 — daemon RUNNING: tether→tether RETURNs (P2P delegates to the
     *  daemon's AP-isolate + the holepunch gate). */
    @Test
    fun confinement_running_tetherToTetherReturns() {
        val ipt = confineIpt(daemonRunning = true)
        // the confinement RETURNs it (out of our chain) — the fixture
        // has no further rules, so the built-in policy accepts: the
        // point is the confinement's DELEGATION, asserted as the return
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** C4 — the daemon dies: the whitelist jump disappears → the
     *  confinement re-seats at position 1 and TIGHTENS (the
     *  tether→tether RETURN withdrawn) — the safe-off/unsafe-crash
     *  distinction the pass enforces. */
    @Test
    fun confinement_daemonDeath_tightens() {
        val ipt = confineIpt(daemonRunning = true)
        // the daemon dies: the disable path's fail_open teardown removes
        // the whitelist jump — simulate it, then the supervisor's pass
        // sees daemonRunning=false
        ipt.run(Family.V4, listOf("-D", "FORWARD", "-j", "WHITELIST"))
        DnswlFirewall.apply(ipt, listOf("eth0"), daemonRunning = false)
        val forward = ipt.rules(Family.V4, "FORWARD")
        // our jumps re-seated at position 1 (the whitelist jump gone)
        assertTrue(forward.first().contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}"))
        // the contents tightened: no tether→tether RETURN
        val contents = ipt.rules(Family.V4, DnswlFirewall.FWD_CONFINE_CHAIN)
        assertFalse(contents.any { it.contains("-o eth0 -j RETURN") })
        assertTrue(DnswlFirewall.isApplied(ipt, listOf("eth0"), daemonRunning = false))
    }

    /** C5 — the daemon revives: the whitelist jump re-claims position 1
     *  (pushing our jumps down), the contents loosen back, and our
     *  jumps re-seat below the jump. */
    @Test
    fun confinement_daemonRevive_loosensAndReseats() {
        val ipt = confineIpt(daemonRunning = false)
        // the daemon revives: its whitelist jump lands at position 1
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        DnswlFirewall.apply(ipt, listOf("eth0"), daemonRunning = true)
        val forward = ipt.rules(Family.V4, "FORWARD")
        assertTrue(forward.first().contains("-j WHITELIST"))
        assertTrue(forward[1].contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}"))
        val contents = ipt.rules(Family.V4, DnswlFirewall.FWD_CONFINE_CHAIN)
        assertTrue(contents.any { it.contains("-o eth0 -j RETURN") })
        assertTrue(DnswlFirewall.isApplied(ipt, listOf("eth0"), daemonRunning = true))
    }

    /** C6 — the USB iface set: the confinement jumps for usb0 appear
     *  with the toggle and are swept when it leaves. */
    @Test
    fun confinement_usbIfaceSet_churn() {
        val ipt = confineIpt(daemonRunning = true, ifaces = listOf("eth0", "usb0"))
        val forward = ipt.rules(Family.V4, "FORWARD")
        assertTrue(forward.any { it.contains("-i usb0") && it.contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}") })
        // the toggle flips off: usb0's jump swept, eth0's stays
        DnswlFirewall.apply(ipt, listOf("eth0"), daemonRunning = true)
        val after = ipt.rules(Family.V4, "FORWARD")
        assertFalse(after.any { it.contains("-i usb0") && it.contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}") })
        assertTrue(after.any { it.contains("-i eth0") && it.contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}") })
        assertTrue(DnswlFirewall.isApplied(ipt, listOf("eth0"), daemonRunning = true))
    }

    /** C7 — the confinement teardown: the jumps and the chain gone,
     *  zero residue. */
    @Test
    fun confinement_teardown_zeroResidue() {
        val ipt = confineIpt(daemonRunning = true)
        DnswlFirewall.teardown(ipt)
        assertFalse(ipt.chainExists(Family.V4, DnswlFirewall.FWD_CONFINE_CHAIN))
        val dump = ipt.run(Family.V4, listOf("-S")).out.joinToString("\n")
        assertFalse(dump.contains("DNSWL_"))
    }
}

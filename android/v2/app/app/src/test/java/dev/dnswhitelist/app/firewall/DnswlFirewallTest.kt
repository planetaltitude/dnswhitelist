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

    /** 4. interface-set churn: the guard's JUMPS are the constant
     *  candidate set (row E — usb0 is jumped whether or not the toggle
     *  covers it); a foreign FRONT insert disturbs the seat, the probe
     *  reports it, and the next apply re-seats without destroying the
     *  foreign rule. */
    @Test
    fun ifaceChurn_guardInvariant() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        val before = ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN)
        // the candidate jumps exist with NO configured ifaces at all
        val forward = ipt.rules(Family.V4, "FORWARD")
        for (iface in dev.dnswhitelist.app.store.DeviceStore.CANDIDATE_TETHER_INTERFACES) {
            assertTrue(
                "candidate jump missing: $iface",
                forward.any { it.contains("-i $iface ") && it.contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}") },
            )
        }
        // usb0 appears in the tether set: the daemon's own rules change;
        // the guard does not
        ipt.run(Family.V4, listOf("-N", "VPNHOTSPOT_FWD"))
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-i", "usb0", "-j", "ACCEPT"))
        assertEquals(before, ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN))
        // a foreign FRONT insert disturbs the confinement seat: the
        // probe must say so (the daemon re-asserts its own jump in the
        // same situation on-device), and the re-apply re-seats ours
        // ABOVE the foreign accept (the confinement must stay real when
        // the daemon is down) without deleting the foreign rule
        assertFalse(DnswlFirewall.isApplied(ipt))
        DnswlFirewall.apply(ipt)
        assertTrue(DnswlFirewall.isApplied(ipt))
        assertTrue(ipt.rules(Family.V4, "FORWARD").any { it.contains("-j ACCEPT") && it.contains("-i usb0") })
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

    /** The reply-path's AFWall-independence — the design note's promised
     *  behavioral row. The AFWall-rebuild scenario: AFWall's rebuild
     *  cycle wiped our uid-0 RETURN inside ITS chains (the fixture's
     *  AFWALL chain carries only the REJECT — the wiped state). The
     *  resolver's reply (sport :5353, any iface) must still ACCEPT at
     *  OUR layer, above AFWall's jump — the rebuild cycle cannot
     *  blackhole the replies.
     *
     *  The replies are uid-0-scoped now (UDP by owner, TCP by
     *  conntrack): a non-root process emitting from sport 5353
     *  (spoofed mDNS-style) must NOT ride the exemption. The TCP
     *  variant keys on ESTABLISHED,RELATED because xt_owner evaluates
     *  FALSE for TCP server-side SYN-ACK / TIME_WAIT segments
     *  (sk_socket == NULL in owner_mt()) — conntrack matches those
     *  kernel-generated segments while an app's outbound NEW TCP from
     *  sport 5353 stays governed. */
    @Test
    fun reply_sport5353_acceptsAboveAfwall_despiteWipedUidReturn() {
        val ipt = systemIpt(daemonOn = true, afwall = true)
        // the resolver's replies — udp and tcp, tether and non-tether ifaces
        assertTrue(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "udp", sport = 5353, dport = 40000, outIf = "eth0", uid = 0)))
        assertTrue(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "tcp", sport = 5353, dport = 40001, outIf = "wlan1", uid = 0, ctstate = "ESTABLISHED")))
        // the contrast: everything else the phone emits still dies at AFWall
        assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "udp", sport = 40000, dport = 443, outIf = "eth0")))
        // the uid scoping is real: a non-root sport-5353 sender (udp) and
        // an outbound NEW tcp sport-5353 flow both fall to AFWall's REJECT
        assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "udp", sport = 5353, dport = 40000, outIf = "eth0", uid = 20000)))
        assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "tcp", sport = 5353, dport = 40001, outIf = "eth0", uid = 0, ctstate = "NEW")))
    }

    /** The off-tunnel DNS lockdown: netd/NetworkStack's connectivity
     *  probes are PROTECTED_FROM_VPN — they bypass VpnService (Mullvad
     *  "block connections without VPN" does not stop them) and egress
     *  via the physical iface. The static :53/:853 REJECTs kill them
     *  at DNS resolution, ANY uid, v4 AND v6 — before the packets hit
     *  the wire. The contrast rows: loopback (:53 to netd's local
     *  proxy) and the tunnel egress stay open; off-tunnel NON-DNS
     *  (Mullvad's WireGuard handshake, DHCP renewal) is untouched. */
    @Test
    fun posture_offTunnelDnsKilled_probesAndLeaks() {
        val ipt = systemIpt(daemonOn = true, afwall = true)
        // the probe DNS dies at resolution — every uid, every off-tunnel iface
        for (outIf in listOf("wlan0", "eth0", "rmnet0")) {
            assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "udp", dport = 53, sport = 40000, outIf = outIf, uid = 0)))
            assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "tcp", dport = 53, sport = 40000, outIf = outIf, uid = 9999)))
            assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "tcp", dport = 853, sport = 40000, outIf = outIf, uid = 9999)))
            assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(proto = "udp", dport = 853, sport = 40000, outIf = outIf, uid = 9999)))
        }
        // the v6 family carries the same shape (same stream, both families)
        assertFalse(verdict(ipt, Family.V6, "OUTPUT", Packet(proto = "udp", dport = 53, sport = 40000, outIf = "wlan0", uid = 0)))
        assertFalse(verdict(ipt, Family.V6, "OUTPUT", Packet(proto = "tcp", dport = 853, sport = 40000, outIf = "wlan0", uid = 9999)))
        // loopback DNS (netd's local proxy) and off-tunnel NON-DNS are
        // untouched at OUR layer: no AFWall in the picture — the
        // loopback RETURN and the fall-through are the proof (Mullvad's
        // WireGuard handshake and the DHCP renewal keep flowing)
        val bare = systemIpt(daemonOn = true, afwall = false)
        assertTrue(verdict(bare, Family.V4, "OUTPUT", Packet(proto = "udp", dport = 53, sport = 40000, outIf = "lo", uid = 9999)))
        assertTrue(verdict(bare, Family.V4, "OUTPUT", Packet(proto = "udp", dport = 51820, sport = 40000, outIf = "wlan0", uid = 0, ctstate = "NEW")))
        assertTrue(verdict(bare, Family.V4, "OUTPUT", Packet(proto = "udp", sport = 68, dport = 67, outIf = "wlan0", uid = 0)))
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
        /** The sending process's uid (xt_owner): 0 = root (the daemon),
         *  the default = an ordinary app uid. The DNSWL_OUTPUT
         *  exemptions are uid-0-scoped, so a packet's uid decides
         *  whether it rides them. */
        val uid: Int = 20000,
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
                // the pair grammar's port lists (ALLOWED_PORTS_TCP/UDP):
                // "22,80,123,443,1025:65535" — comma-separated, each
                // item a port or a low:high inclusive range
                "--dports" -> if (!portListMatch(p.dport, t[i + 1])) return false
                "--sports" -> if (!portListMatch(p.sport, t[i + 1])) return false
                // the conntrack ORIGINAL-port match: in the simulator's
                // raw-packet model the client's pre-NAT dport IS the
                // packet's dport — the ctorig match and the plain dport
                // match coincide, which is what makes the DNAT'd-query
                // rows testable at this layer. The real device's netd
                // DNATs the client's :53 to an ephemeral proxy port
                // before INPUT (the post-NAT port can never match) —
                // the pre-NAT tuple's :53 is what the rule keys on.
                "--ctorigdstport" -> if (p.dport != t[i + 1].toIntOrNull()) return false
                "--uid-owner" -> if (p.uid != t[i + 1].toIntOrNull()) return false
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
                "-i", "-o", "-p", "--dport", "--dports", "--sport", "--sports", "-d", "-s", "--ctstate",
                "--ctorigdstport", "--uid-owner",
                "--mark", "--reject-with", "--comment", "--to-ports" -> 2
                else -> 1
            }
        }
        return true
    }

    private fun ifaceMatch(actual: String, pattern: String): Boolean =
        if (pattern.endsWith("+")) actual.startsWith(pattern.removeSuffix("+"))
        else actual == pattern

    /** The pair grammar's port list: "22,80,123,443,1025:65535" —
     *  comma-separated ports and low:high inclusive ranges. */
    private fun portListMatch(port: Int, list: String): Boolean =
        list.split(",").any { item ->
            val range = item.split(":")
            if (range.size == 2) {
                val lo = range[0].toIntOrNull() ?: return false
                val hi = range[1].toIntOrNull() ?: return false
                port in lo..hi
            } else {
                port == item.toIntOrNull()
            }
        }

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

    private fun systemIpt(daemonOn: Boolean, afwall: Boolean, flagOn: Boolean = daemonOn): SimIpt {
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
            // output — keep these fixtures in lockstep with iptables.rs:
            // the pair grammar is PORT-SCOPED — ALLOWED_PORTS_TCP
            // "22,80,123,443,1025:65535", ALLOWED_PORTS_UDP
            // "123,443,1025:65535", both directions, plus icmp)
            ipt.run(Family.V4, listOf("-N", "WHITELIST"))
            ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
            ipt.run(Family.V4, listOf("-A", "WHITELIST", "-s", "192.168.43.50", "-d", "1.2.3.4", "-p", "tcp", "-m", "multiport", "--dports", "22,80,123,443,1025:65535", "-j", "ACCEPT"))
            ipt.run(Family.V4, listOf("-A", "WHITELIST", "-s", "1.2.3.4", "-d", "192.168.43.50", "-p", "tcp", "-m", "multiport", "--sports", "22,80,123,443,1025:65535", "-j", "ACCEPT"))
            ipt.run(Family.V4, listOf("-A", "WHITELIST", "-s", "192.168.43.50", "-d", "1.2.3.4", "-p", "udp", "-m", "multiport", "--dports", "123,443,1025:65535", "-j", "ACCEPT"))
            ipt.run(Family.V4, listOf("-A", "WHITELIST", "-s", "1.2.3.4", "-d", "192.168.43.50", "-p", "udp", "-m", "multiport", "--sports", "123,443,1025:65535", "-j", "ACCEPT"))
            ipt.run(Family.V4, listOf("-A", "WHITELIST", "-j", "REJECT"))
            // the v6 fail-closed inline REJECTs (build_ipv6_block_commands'
            // shape: every tether proto REJECTed inline in v6 FORWARD —
            // the v6 has no whitelist, it fails closed wholesale)
            for (proto in listOf("udp", "tcp")) {
                ipt.run(Family.V6, listOf("-I", "FORWARD", "1", "-i", "eth0", "-p", proto, "-j", "REJECT"))
            }
        }
        // the configured set = the base tethers (the USB toggle off in
        // this fixture): the unconfigured-candidate DROPs must NOT
        // swallow wlan1/eth0 — they are configured by definition
        DnswlFirewall.apply(
            ipt,
            dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES,
            flagOn = flagOn, daemonRunning = daemonOn, apIsolate = false,
        )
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

    /** OFF (the deliberate disable): the STATIC shape — the ctorig
     *  :53 RETURN is present in every state. With the daemon down its
     *  REDIRECT is gone (the fail_open teardown), so the client's :53
     *  reaches netd's DNAT → the local proxy; the rule's conntrack
     *  ORIGINAL-port match sees the pre-NAT :53 and returns it toward
     *  the delivery. The lockdown is kept: the clients reach the phone
     *  for DNS/DHCP only; the phone's other NEW input still dies. */
    @Test
    fun posture_off_netdDnsFlows_lockdownKept() {
        val ipt = systemIpt(daemonOn = false, afwall = false, flagOn = false)
        // netd's proxied DNS: the client → the phone's :53 → netd's
        // DNAT → the local proxy — the ctorigdstport match keys on the
        // pre-NAT :53 (the post-NAT port is netd's ephemeral and can
        // never match a port-scoped rule)
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 53, sport = 40000)))
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "tcp", dport = 53, sport = 40001)))
        // our dead :5353: the static RETURN hands it toward the dead
        // listener — the iptables level ACCEPTs (the fall-through),
        // the socket layer kills it (the ICMP unreachable). The
        // fail-closed reality is the dead port, not the firewall.
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 5353, sport = 40000)))
        // the lockdown: the phone's other NEW input still dies
        assertFalse(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "wlan0", proto = "tcp", dport = 22, ctstate = "NEW")))
        // DHCP survives
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", sport = 68, dport = 67)))
        // the lockdown is real: the tether's other ports to the phone die
        assertFalse(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "tcp", dport = 8080, sport = 40000, ctstate = "NEW")))
    }

    /** CRASH with intent-ON: the SIGNED flag stays on → the STRICT
     *  shape (fail-closed): netd's :53 does NOT open (the DNS dies
     *  visibly — the fail-closed alert, never a silent fail-open to
     *  unfiltered DNS), the lockdown held. */
    @Test
    fun posture_crash_strictInput_failClosed() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // the static :53 row exists in every state, but on a crash it
        // is unreachable end-to-end: the daemon's PREROUTING REDIRECT
        // is kernel-resident and persists through the death, so the
        // clients' :53 stays intercepted to the dead :5353 — the
        // fail-closed DNS-dead-visibly posture, exactly as the design's
        // state machine specifies (no netd fall-open)
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 53, sport = 40000)))
        // the dead :5353: the strict shape RETURNs it toward the
        // listener socket — which no longer exists (the kernel replies
        // ICMP-unreachable = the packet is lost). The iptables-level
        // model shows "accepted"; the fail-closed reality is the dead
        // listener. Not assertable at this model's layer.
    }

    /** ON: the daemon's upstream egress rides the tunnel — the uid-0
     *  tun+ ACCEPT sits ABOVE AFWall's jump (terminal at our layer);
     *  a NON-root tunnel-bound send no longer rides the exemption (it
     *  falls to AFWall's per-app policy — the all-UID bypass is
     *  closed), and a NON-tunnel send dies at the off-tunnel :53
     *  REJECT (previously it fell to AFWall; either way it never
     *  leaves). */
    @Test
    fun posture_on_daemonEgressViaTunnelOnly() {
        val ipt = systemIpt(daemonOn = true, afwall = true)
        assertTrue(verdict(ipt, Family.V4, "OUTPUT", Packet(outIf = "tun0", proto = "udp", dport = 53, sport = 40000, uid = 0)))
        assertTrue(verdict(ipt, Family.V4, "OUTPUT", Packet(outIf = "tun0", proto = "tcp", dport = 853, sport = 40000, uid = 0)))
        // the off-tunnel reject (uid-independent — netd's probes included)
        assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(outIf = "rmnet0", proto = "udp", dport = 53, sport = 40000, uid = 0)))
        // the uid scoping: a non-root app's tunnel-bound :53/:443 no
        // longer bypasses AFWall via our chain (the blanket -o tun+
        // ACCEPTs are gone)
        assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(outIf = "tun0", proto = "udp", dport = 53, sport = 40000, uid = 20000)))
        assertFalse(verdict(ipt, Family.V4, "OUTPUT", Packet(outIf = "tun0", proto = "tcp", dport = 443, sport = 40000, uid = 20000)))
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
    /** G1 — the client-to-client early-RETURNs modelled as a fixture
     *  (in lockstep with the Rust client_to_client_returns): the
     *  whitelist chain carries them at the TOP when AP-isolate is OFF —
     *  client↔client leaves the whitelist before the pairs/cidrs/tail;
     *  the confinement's matching tether↔tether RETURN then lets it
     *  flow. AP-isolate ON: no early-RETURNs — the packets fall to the
     *  tail / the FORWARD-2 guard: isolation is absolute. */
    private fun c2cSystemIpt(apIsolate: Boolean, daemonRunning: Boolean = true, flagOn: Boolean = true): SimIpt {
        val ipt = SimIpt()
        ipt.run(Family.V4, listOf("-N", "WHITELIST"))
        ipt.run(Family.V4, listOf("-N", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        if (!apIsolate) {
            // the daemon's early-RETURNs (the client_to_client_returns shape)
            ipt.run(Family.V4, listOf("-I", "WHITELIST", "1", "-s", "10.36.1.0/24", "-d", "10.36.1.0/24", "-j", "RETURN"))
        }
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "RETURN"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-d", "1.2.3.4", "-j", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST", "-j", "REJECT"))
        ipt.run(Family.V4, listOf("-N", "WHITELIST_OK"))
        ipt.run(Family.V4, listOf("-A", "WHITELIST_OK", "-j", "ACCEPT"))
        // the AP-isolate guard at FORWARD 2 (below the whitelist jump)
        if (apIsolate) {
            ipt.run(Family.V4, listOf("-I", "FORWARD", "2", "-i", "eth0", "-o", "eth0", "-j", "REJECT"))
        }
        DnswlFirewall.apply(ipt, listOf("eth0"), flagOn, daemonRunning, apIsolate)
        return ipt
    }

    @Test
    fun integration_c2c_isolateOn_blocked() {
        val ipt = c2cSystemIpt(apIsolate = true)
        // NEW: no early-RETURNs → the fail-closed tail
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
        // ESTABLISHED: the fastpath RETURN → the FORWARD-2 guard
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "ESTABLISHED"),
            ),
        )
    }

    @Test
    fun integration_c2c_isolateOff_flows() {
        val ipt = c2cSystemIpt(apIsolate = false)
        // NEW: the early-RETURN → the confinement's tether↔tether RETURN
        // → the vpnhotspot accept (the plain P2P flow)
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
        // ESTABLISHED: the fastpath RETURN → the confinement's RETURN → flows
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "ESTABLISHED"),
            ),
        )
    }

    @Test
    fun integration_c2c_internetPairs_unaffected() {
        val ipt = c2cSystemIpt(apIsolate = true)
        // the gate is client-to-client only — internet-bound whitelisted
        // traffic still forwards
        assertTrue(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000, dst = "1.2.3.4", src = "10.36.1.30", ctstate = "NEW"),
            ),
        )
    }

    /** The daemon-dead fail-safe: the whitelist early-RETURNs PERSIST
     *  in the kernel (the daemon died without teardown) — but the
     *  supervisor's pass tightens the confinement on the death
     *  detection → client↔client drops, as with all other traffic. */
    @Test
    fun integration_c2c_crashTighten_drops() {
        val ipt = c2cSystemIpt(apIsolate = false, daemonRunning = true)
        // the daemon dies WITHOUT teardown: the whitelist chain persists
        // (the early-RETURNs stay) — the confinement tightens
        DnswlFirewall.apply(ipt, listOf("eth0"), flagOn = true, daemonRunning = false, apIsolate = false)
        // NEW client↔client: the persisting early-RETURN returns it to
        // FORWARD → the tightened confinement → DROP
        assertFalse(
            verdict(
                ipt, Family.V4, "FORWARD",
                Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000, dst = "10.36.1.50", src = "10.36.1.30", ctstate = "NEW"),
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
            DnswlFirewall.apply(ipt, listOf("eth0"), flagOn = true, daemonRunning = true, apIsolate = false) // the supervisor's pass
        }
        val forward = ipt.rules(Family.V4, "FORWARD")
        assertTrue(forward.first().contains("-j WHITELIST"))
        // the constant candidate set: one jump per tether-capable iface
        val candidates = dev.dnswhitelist.app.store.DeviceStore.CANDIDATE_TETHER_INTERFACES
        for ((i, iface) in candidates.withIndex()) {
            val rule = forward[1 + i]
            assertTrue("seat $i: $rule", rule.contains("-i $iface ") && rule.contains(DnswlFirewall.FWD_CONFINE_CHAIN))
        }
        assertTrue(forward[1 + candidates.size].contains("-j ACCEPT"))
        assertEquals(
            candidates.size,
            forward.count { it.contains(DnswlFirewall.FWD_CONFINE_CHAIN) },
        )
        // the posture survived the war
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** The crash window: the daemon dies WITHOUT teardown — its rules
     *  persist in the kernel (fail-closed), and the supervisor's guard
     *  re-assert still applies (root lives in the app process). */
    @Test
    fun posture_crashWindow_failClosed() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9")))
        assertTrue(
            DnswlFirewall.isApplied(
                ipt,
                dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES,
                flagOn = true, daemonRunning = true, apIsolate = false,
            ),
        )
    }

    // ---- the FORWARD confinement (the tether egress invariant): the
    // tethered clients may only egress via the VPN interface, in BOTH
    // daemon states; P2P delegates to the daemon's AP-isolate + the
    // holepunch gate when the daemon runs.

    private fun confineIpt(
        daemonRunning: Boolean,
        ifaces: List<String> = listOf("eth0"),
        apIsolate: Boolean = false,
        flagOn: Boolean = true,
    ): SimIpt {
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
        DnswlFirewall.apply(ipt, ifaces, flagOn, daemonRunning, apIsolate)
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
        // the DELIBERATE off: the confinement follows the AP-isolate
        // toggle in the normal state (isolate OFF here → the
        // tether↔tether RETURNs stay)
        val ipt = confineIpt(daemonRunning = false, apIsolate = false, flagOn = false)
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000)))
        // P2P: flows — strictly the AP-isolate toggle in the normal state
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** C2b — the DELIBERATE off with AP-isolate ON: the toggle's
     *  "open" is tunnel-only, and the isolation setting is honored
     *  even with the daemon down (P2P blocked). */
    @Test
    fun confinement_off_isolateOn_p2pBlocked() {
        val ipt = confineIpt(daemonRunning = false, apIsolate = true, flagOn = false)
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** C2c — the DELIBERATE off vs the CRASH, the distinction the flag
     *  makes: the flag ON with the daemon dead = the fail-safe
     *  tightens (P2P blocked) even with AP-isolate OFF; the flag OFF
     *  with the daemon "dead" (the deliberate off) = the loose form
     *  stands. Same iptables shape otherwise. */
    @Test
    fun regression_crashVsDeliberateOff() {
        val crash = confineIpt(daemonRunning = false, apIsolate = false, flagOn = true)
        assertFalse(verdict(crash, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000)))
        val deliberate = confineIpt(daemonRunning = false, apIsolate = false, flagOn = false)
        assertTrue(verdict(deliberate, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "eth0", proto = "tcp", dport = 443, sport = 40000)))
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
        DnswlFirewall.apply(ipt, listOf("eth0"), flagOn = true, daemonRunning = false, apIsolate = false)
        val forward = ipt.rules(Family.V4, "FORWARD")
        // our jumps re-seated at position 1 (the whitelist jump gone)
        assertTrue(forward.first().contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}"))
        // the contents tightened: no tether→tether RETURN
        val contents = ipt.rules(Family.V4, DnswlFirewall.FWD_CONFINE_CHAIN)
        assertFalse(contents.any { it.contains("-o eth0 -j RETURN") })
        assertTrue(DnswlFirewall.isApplied(ipt, listOf("eth0"), flagOn = true, daemonRunning = false, apIsolate = false))
    }

    /** C5 — the daemon revives: the whitelist jump re-claims position 1
     *  (pushing our jumps down), the contents loosen back, and our
     *  jumps re-seat below the jump. */
    @Test
    fun confinement_daemonRevive_loosensAndReseats() {
        val ipt = confineIpt(daemonRunning = false)
        // the daemon revives: its whitelist jump lands at position 1
        ipt.run(Family.V4, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        DnswlFirewall.apply(ipt, listOf("eth0"), flagOn = true, daemonRunning = true, apIsolate = false)
        val forward = ipt.rules(Family.V4, "FORWARD")
        assertTrue(forward.first().contains("-j WHITELIST"))
        assertTrue(forward[1].contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}"))
        val contents = ipt.rules(Family.V4, DnswlFirewall.FWD_CONFINE_CHAIN)
        assertTrue(contents.any { it.contains("-o eth0 -j RETURN") })
        assertTrue(DnswlFirewall.isApplied(ipt, listOf("eth0"), flagOn = true, daemonRunning = true, apIsolate = false))
    }

    /** C6 — row E, the USB candidate lockdown: the usb0 jump is
     *  TOGGLE-INDEPENDENT (an unconfigured-but-plugged iface stays
     *  ruled); the CONTENTS follow the toggle — the loose form's
     *  `-o usb0 RETURN` is a configured privilege. Toggle off → the
     *  usb0 client loses P2P and direct egress but keeps the tunnel. */
    @Test
    fun confinement_usbCandidates_toggleGovernsContents() {
        // configured: eth0 + usb0 (the toggle on) → the loose form's
        // RETURNs cover both
        val on = confineIpt(daemonRunning = true, ifaces = listOf("eth0", "usb0"))
        val onContents = on.rules(Family.V4, DnswlFirewall.FWD_CONFINE_CHAIN)
        assertTrue(onContents.any { it.contains("-o usb0 -j RETURN") })
        assertTrue(
            on.rules(Family.V4, "FORWARD")
                .any { it.contains("-i usb0") && it.contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}") },
        )
        // the toggle flips off: usb0's jump STAYS (the constant set),
        // its RETURN is withdrawn — locked down
        DnswlFirewall.apply(on, listOf("eth0"), flagOn = true, daemonRunning = true, apIsolate = false)
        val after = on.rules(Family.V4, "FORWARD")
        assertTrue(after.any { it.contains("-i usb0") && it.contains("-j ${DnswlFirewall.FWD_CONFINE_CHAIN}") })
        val offContents = on.rules(Family.V4, DnswlFirewall.FWD_CONFINE_CHAIN)
        assertFalse(offContents.any { it.contains("-o usb0 -j RETURN") })
        assertTrue(offContents.any { it.contains("-o eth0 -j RETURN") })
        assertTrue(DnswlFirewall.isApplied(on, listOf("eth0"), flagOn = true, daemonRunning = true, apIsolate = false))
        // the locked-down posture is TOTAL (row E, the user's rule):
        // tunnel flows die too — the unconfigured iface gets nothing
        assertFalse(verdict(on, Family.V4, "FORWARD", Packet(inIf = "usb0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(on, Family.V4, "FORWARD", Packet(inIf = "usb0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(on, Family.V4, "FORWARD", Packet(inIf = "usb0", outIf = "usb0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** C6b — the ESTABLISHED escape: the terminal DROP is
     *  unconditional, so a pre-existing conntrack entry (a flow that
     *  was open before the lockdown) dies with the new ones. The rc3
     *  field report's "fully open USB client" was this hole. */
    @Test
    fun confinement_usbLockdown_catchesEstablished() {
        val ipt = confineIpt(daemonRunning = true, ifaces = listOf("eth0"))
        // an ESTABLISHED direct-egress flow from the pre-lockdown window
        val p = Packet(inIf = "usb0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000, ctstate = "ESTABLISHED")
        assertFalse(verdict(ipt, Family.V4, "FORWARD", p))
    }

    /** C8 — the duplicate-jump collapse (the rc4 field case): two
     *  writers once both seated their own confinement set and every
     *  check stayed green with TEN jumps (the daemon's bring-up
     *  inserts, the supervisor's daemon-down apply re-seats, and the
     *  seat check was satisfied by the first five). The seat decision
     *  now demands EXACTLY the candidate count: isApplied flags it
     *  and the next apply collapses the excess. */
    @Test
    fun duplicateConfinementJumps_collapsedByApply() {
        val ipt = confineIpt(daemonRunning = true)
        val candidates = dev.dnswhitelist.app.store.DeviceStore.CANDIDATE_TETHER_INTERFACES
        // a second writer splices its own set right below the whitelist
        // jump — the same shape, so the order check alone stays green
        var insertAt = ipt.rules(Family.V4, "FORWARD")
            .indexOfFirst { it.contains("-j WHITELIST") } + 2
        for (iface in candidates) {
            ipt.run(
                Family.V4,
                listOf("-I", "FORWARD", insertAt.toString(), "-i", iface, "-j", DnswlFirewall.FWD_CONFINE_CHAIN),
            )
            insertAt++
        }
        assertEquals(
            10,
            ipt.rules(Family.V4, "FORWARD").count { it.contains(DnswlFirewall.FWD_CONFINE_CHAIN) },
        )
        // the pre-fix blind spot: the probe must now FLAG the excess
        assertFalse(
            DnswlFirewall.isApplied(ipt, listOf("eth0"), flagOn = true, daemonRunning = true, apIsolate = false),
        )
        // and the apply collapses to exactly the candidate set
        DnswlFirewall.apply(ipt, listOf("eth0"), flagOn = true, daemonRunning = true, apIsolate = false)
        assertEquals(
            candidates.size,
            ipt.rules(Family.V4, "FORWARD").count { it.contains(DnswlFirewall.FWD_CONFINE_CHAIN) },
        )
        assertTrue(DnswlFirewall.isApplied(ipt, listOf("eth0"), flagOn = true, daemonRunning = true, apIsolate = false))
    }

    /** C7 — the interleaved-apply survival (the rc3 wipe class, made
     *  order-independent): the supervisor's guard apply and the
     *  daemon's own bring-up (--noflush restore: flush + re-add ITS
     *  chains) must leave each other's rules untouched in BOTH
     *  orders, twice each. Any disappearance = the whole-table wipe
     *  regression. */
    @Test
    fun interleaved_applies_neverWipeEachOther() {
        val ipt = ipt()
        // the daemon's v4+v6 machinery (its own bring-up shape: the
        // whitelist jump, the INPUT delivery jump, the fail-closed tail)
        for (f in listOf(Family.V4, Family.V6)) {
            ipt.run(f, listOf("-N", "WHITELIST"))
            ipt.run(f, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
            ipt.run(f, listOf("-A", "WHITELIST", "-j", "REJECT"))
            ipt.run(f, listOf("-I", "INPUT", "1", "-j", "WHITELIST_IN"))
        }
        val whitelistV4 = ipt.rules(Family.V4, "WHITELIST")

        // 1. the guard's apply → the daemon's machinery survives
        DnswlFirewall.apply(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = false, apIsolate = false)
        assertEquals(whitelistV4, ipt.rules(Family.V4, "WHITELIST"))
        assertTrue(ipt.rules(Family.V4, "FORWARD").first().contains("-j WHITELIST"))
        assertTrue(ipt.rules(Family.V6, "FORWARD").first().contains("-j WHITELIST"))

        // 2. the daemon's re-bring-up (its --noflush restore rebuilds
        //    only ITS chains; the dedup sweep deletes its stale jump
        //    before re-inserting) → the guard's surface survives
        for (f in listOf(Family.V4, Family.V6)) {
            ipt.run(f, listOf("-F", "WHITELIST"))
            ipt.run(f, listOf("-A", "WHITELIST", "-j", "REJECT"))
            ipt.run(f, listOf("-D", "FORWARD", "-j", "WHITELIST"))
            ipt.run(f, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
        }
        assertTrue(
            "the guard's chains + jumps must survive the daemon's re-bring-up",
            DnswlFirewall.isApplied(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = false, apIsolate = false),
        )

        // 3. once more, both directions — the idempotence that makes the
        //    30s pass and the subnet-churn restarts safe
        DnswlFirewall.apply(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = false, apIsolate = false)
        assertEquals(whitelistV4, ipt.rules(Family.V4, "WHITELIST"))
        assertTrue(
            DnswlFirewall.isApplied(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = false, apIsolate = false),
        )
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

    // ── the lifecycle transition chains (the toggle's state machine) ──
    //
    // The posture rows above assert the STATIC states; these assert the
    // TRANSITIONS survive intact: the enable/disable/crash/restart
    // sequences through the simulator, the full posture (the INPUT
    // shape + the FORWARD layout + the machinery) at every stage.

    /** The daemon's fail_open teardown, simulated: its chains flushed,
     *  its jumps removed — "our rules removed, other apps' rules
     *  intact" (the signed-disable semantics). */
    private fun daemonFailOpenTeardownSim(ipt: SimIpt) {
        for (f in listOf(Family.V4, Family.V6)) {
            ipt.run(f, listOf("-F", "WHITELIST"))
            ipt.run(f, listOf("-D", "FORWARD", "-j", "WHITELIST"))
            ipt.run(f, listOf("-X", "WHITELIST"))
            ipt.run(f, listOf("-D", "INPUT", "-j", "WHITELIST_IN"))
            ipt.run(f, listOf("-F", "WHITELIST_IN"))
            ipt.run(f, listOf("-X", "WHITELIST_IN"))
        }
    }

    /** The daemon's re-bring-up, simulated: its chains rebuilt (the
     *  whitelist machinery + the jumps; the dedup-before-insert is the
     *  real daemon's discipline). */
    private fun daemonBringUpSim(ipt: SimIpt) {
        for (f in listOf(Family.V4, Family.V6)) {
            ipt.run(f, listOf("-N", "WHITELIST"))
            ipt.run(f, listOf("-I", "FORWARD", "1", "-j", "WHITELIST"))
            ipt.run(f, listOf("-A", "WHITELIST", "-j", "REJECT"))
            ipt.run(f, listOf("-D", "INPUT", "-j", "WHITELIST_IN"))
            ipt.run(f, listOf("-N", "WHITELIST_IN"))
            ipt.run(f, listOf("-I", "INPUT", "1", "-j", "WHITELIST_IN"))
        }
    }

    private fun assertOnPosture(ipt: SimIpt) {
        // the INPUT: the static shape — both DNS RETURNs, the :53
        // pre-empted by the REDIRECT in PREROUTING (the iptables level
        // shows the RETURN, the interception is upstream of it)
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 5353, sport = 40000)))
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 53, sport = 40000)))
        // the FORWARD: the whitelist machinery + the confinement
        assertTrue(ipt.rules(Family.V4, "FORWARD").first().contains("-j WHITELIST"))
        assertTrue(ipt.rules(Family.V4, "FORWARD").any { it.contains(DnswlFirewall.FWD_CONFINE_CHAIN) })
        assertTrue(DnswlFirewall.isApplied(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = true, apIsolate = false))
    }

    private fun assertOffPosture(ipt: SimIpt) {
        // the INPUT: the static shape — the :53 flows (netd's restore ✓),
        // the :5353 fall-through (the iptables level ACCEPTs, the dead
        // listener kills it at the socket layer)
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 53, sport = 40000)))
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 5353, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "wlan0", proto = "tcp", dport = 22, ctstate = "NEW")))
        // the FORWARD: the whitelist machinery gone, the confinement holding,
        // the tunnel-bound flows passing unfiltered
        assertFalse(ipt.rules(Family.V4, "FORWARD").any { it.contains("-j WHITELIST") })
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "rmnet0", proto = "tcp", dport = 443, sport = 40000)))
        assertTrue(DnswlFirewall.isApplied(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = false, daemonRunning = false, apIsolate = false))
    }

    /** L1 — the enable→disable chain: the OFF posture → the ON posture
     *  → back to the OFF posture, every stage matching the spec. */
    @Test
    fun lifecycle_enableThenDisable_matchesSpec() {
        // the fresh state: the daemon absent, the flag off
        val ipt = systemIpt(daemonOn = false, afwall = false, flagOn = false)
        assertOffPosture(ipt)
        // the user enables: the daemon spawns and brings its machinery
        daemonBringUpSim(ipt)
        DnswlFirewall.apply(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = true, apIsolate = false)
        assertOnPosture(ipt)
        // the user disables: the daemon tears down and exits; the
        // supervisor lands the daemon-down posture at disable-time
        daemonFailOpenTeardownSim(ipt)
        DnswlFirewall.apply(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = false, daemonRunning = false, apIsolate = false)
        assertOffPosture(ipt)
    }

    /** L2 — the disable→enable chain (the re-enable path): the OFF
     *  posture → the ON posture, the whitelist serving again. */
    @Test
    fun lifecycle_disableThenEnable_restoresWhitelist() {
        val ipt = systemIpt(daemonOn = false, afwall = false, flagOn = false)
        assertOffPosture(ipt)
        daemonBringUpSim(ipt)
        DnswlFirewall.apply(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = true, apIsolate = false)
        assertOnPosture(ipt)
    }

    /** L3 — the crash with intent-ON: the daemon dies WITHOUT teardown
     *  (its rules persist, fail-closed), the death-hook re-applies the
     *  same strict shape — idempotent, nothing flips open. */
    @Test
    fun lifecycle_crashWithFlagOn_failClosed() {
        val ipt = systemIpt(daemonOn = true, afwall = false, flagOn = true)
        assertOnPosture(ipt)
        // the crash: NO teardown — the rules persist, the process is gone
        DnswlFirewall.apply(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = false, apIsolate = false)
        // the static INPUT survives the death-hook; the :53 row is
        // present but unreachable end-to-end — the daemon's PREROUTING
        // REDIRECT is kernel-resident and persists through the crash,
        // so the clients' :53 stays intercepted to the dead :5353:
        // fail-closed held (the design's state machine), no netd
        // fall-open
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "eth0", proto = "udp", dport = 53, sport = 40000)))
        assertTrue(
            "the static shape must re-assert idempotently after a crash",
            DnswlFirewall.isApplied(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = false, apIsolate = false),
        )
    }

    /** L4 — the restart/config/whitelist churn: the daemon's chains
     *  rebuilt twice in a row — the guard's shapes byte-stable across
     *  every cycle (the no-leak invariant: the INPUT shape flips only
     *  on the SIGNED flag, never on a restart or a config change). */
    @Test
    fun lifecycle_restartChurn_shapesStable() {
        val ipt = systemIpt(daemonOn = true, afwall = false, flagOn = true)
        assertOnPosture(ipt)
        val inputBefore = ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN)
        val forwardBefore = ipt.rules(Family.V4, "FORWARD")
        // restart 1: the daemon's churn (its chains flushed + rebuilt)
        daemonFailOpenTeardownSim(ipt)
        daemonBringUpSim(ipt)
        DnswlFirewall.apply(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = true, apIsolate = false)
        assertEquals(inputBefore, ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN))
        assertEquals(forwardBefore, ipt.rules(Family.V4, "FORWARD"))
        // restart 2: the same, again
        daemonFailOpenTeardownSim(ipt)
        daemonBringUpSim(ipt)
        DnswlFirewall.apply(ipt, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_TETHER_INTERFACES, flagOn = true, daemonRunning = true, apIsolate = false)
        assertEquals(inputBefore, ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN))
        assertEquals(forwardBefore, ipt.rules(Family.V4, "FORWARD"))
        assertOnPosture(ipt)
    }

    // ── the red-team: the adversarial patterns at the FORWARD layer ──
    //
    // The verdict-level assertions for the patterns the red-team walk
    // probes: the C2 beacons, the CDN-fronting limit, the mislabeled
    // destinations, the stale-generation flows — v4 and v6. The
    // resolver-layer and rate-limiter bounds live in the daemon's own
    // tests (the Rust suite).

    /** RT1 — the CS HTTP(S) C2: the periodic :443/:80 to the
     *  non-whitelisted IPs — the fail-closed tail REJECTs every one,
     *  v4 and v6. The whitelist's answers never open these. */
    @Test
    fun redteam_httpC2_failClosed_bothFamilies() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // v4: the C2's SYNs to the non-whitelisted IPs
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9", sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 80, dst = "9.9.9.9", sport = 40000)))
        // the retransmits (the C2's retry pattern): still rejected
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9", sport = 40000, ctstate = "ESTABLISHED")))
        // v6: the client's v6 traffic is fail-closed rejected wholesale
        assertFalse(verdict(ipt, Family.V6, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, sport = 40000)))
    }

    /** RT2 — the CDN-fronting: the C2 behind the WHITELISTED domain's
     *  own IP on :443 — the IP-hole ACCEPTs it. THE DOCUMENTED L3/L4
     *  GRANULARITY LIMIT: the host-header fronting is invisible at the
     *  IP layer; the DNS-whitelist's granularity ends at the resolved
     *  address. Pinned here so the limit is a known, tested fact —
     *  not a surprise. */
    @Test
    fun redteam_cdnFronting_onWhitelistedIp_accepted_documentedLimit() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // the hole = the (client ↔ 1.2.3.4) pair from the fixture — the
        // C2's :443 to THE SAME IP rides the hole
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "1.2.3.4", sport = 40000)))
        // the DIFFERENT IP on the same port: still dark (the granularity
        // is per-address, not per-domain-intent)
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "1.2.3.5", sport = 40000)))
    }

    /** RT3 — the mislabeled destination: a flow toward an IP the
     *  client never resolved through us — no hole, the tail REJECTs
     *  regardless of how the address was labeled upstream. */
    @Test
    fun redteam_mislabeledDestination_failClosed() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // the client's flow to an address outside every hole/pair —
        // labeled "whitelisted" by the client's own resolver, our
        // kernel has no hole for it
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "198.51.100.7", sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "udp", dport = 123, dst = "198.51.100.7", sport = 40000)))
    }

    /** RT4 — the stale-generation flows: a flow connmark-marked with an
     *  OLD generation (pre-restart) — the fastpath's gen-match fails,
     *  the packet re-judges through the rules and the hole re-accepts
     *  + re-marks (the still-allowed flows survive the restart; the
     *  de-whitelisted ones die at the tail). */
    @Test
    fun redteam_staleGeneration_reJudged_stillAllowedSurvives() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // the paired dst with a STALE connmark: the fastpath misses,
        // the rules re-judge — the pair rule re-accepts (the hole is
        // destination-scoped, not generation-scoped)
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "1.2.3.4", sport = 40000, ctstate = "ESTABLISHED", connmark = 0x1L)))
        // the stale-marked flow to a NON-hole dst: dies at the tail
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 443, dst = "9.9.9.9", sport = 40000, ctstate = "ESTABLISHED", connmark = 0x1L)))
    }

    /** RT5 — the client-DoT: the tether client's :853 attempts —
     *  policy-rejected (the clients use our resolver); the DNS still
     *  works via the intercepted :53. Both families. */
    @Test
    fun redteam_clientDot853_rejected_bothFamilies() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 853, dst = "45.83.223.209", sport = 40000)))
        assertFalse(verdict(ipt, Family.V6, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 853, sport = 40000)))
    }

    /** RT6 — the CS default listener: the beacon's :4444 (and any
     *  malleable high port) to a NON-learned destination — the port
     *  grammar is irrelevant outside a pair: no DNS, no pair, the tail
     *  REJECTs regardless of the port (the "no query, no pair"
     *  invariant — a hardcoded-IP C2 gains nothing from port choice).
     *  The DOCUMENTED L4 PERMISSIVENESS, consciously pinned: :4444 to
     *  a LEARNED pair ACCEPTs (4444 ∈ 1025:65535) — the pair grammar
     *  is port-scoped but wide; tightening it is a deliberate
     *  grammar change, not a bug fix. */
    @Test
    fun redteam_csDefaultListener_portScoping() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // hardcoded-IP C2 on the default listener: no query was ever
        // resolved, no pair exists — the port is irrelevant, the tail
        // rejects
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 4444, dst = "6.6.6.6", sport = 40000)))
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "udp", dport = 4444, dst = "6.6.6.6", sport = 40000)))
        // the DOCUMENTED LIMIT: :4444 to the LEARNED pair rides the
        // 1025:65535 hole
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 4444, dst = "1.2.3.4", sport = 40000)))
        // the grammar's edges are exact: 1024 is OUTSIDE 1025:65535 —
        // a learned pair does NOT open it
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 1024, dst = "1.2.3.4", sport = 40000)))
        // 1025 — the range's first port — is IN
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "eth0", outIf = "tun0", proto = "tcp", dport = 1025, dst = "1.2.3.4", sport = 40000)))
    }

    /** RT9 — the CS pivot callbacks: the C2 dialing BACK through the
     *  tunnel. Three truths, pinned separately: (1) the C2 behind a
     *  LEARNED pair can dial the tether client's own address — the
     *  pair's return-direction rule accepts it (the same bidirectional-
     *  pair L4 permissiveness as RT6 — documented, not a surprise);
     *  (2) the same dial from a NON-paired source dies at the tail;
     *  (3) the C2 dialing the PHONE itself — the INPUT baseline's
     *  terminal DROP: the phone is never addressable from the tunnel
     *  side beyond DNS/DHCP. */
    @Test
    fun redteam_csPivotCallbacks_pairScoped() {
        val ipt = systemIpt(daemonOn = true, afwall = false)
        // (1) the paired C2's pivot dial to the client's tether address:
        // the pair's return-direction rule (-s 1.2.3.4 -d the client,
        // --sports the grammar) accepts it — the DOCUMENTED
        // bidirectional-pair limit
        assertTrue(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "tun0", outIf = "eth0", proto = "tcp", src = "1.2.3.4", dst = "192.168.43.50", sport = 4444, dport = 445)))
        // (2) the same dial from a NON-paired source: the tail rejects
        assertFalse(verdict(ipt, Family.V4, "FORWARD", Packet(inIf = "tun0", outIf = "eth0", proto = "tcp", src = "9.9.9.9", dst = "192.168.43.50", dport = 445, sport = 4444)))
        // (3) the C2 dialing the PHONE itself: the INPUT baseline's
        // terminal DROP (the phone answers DNS/DHCP only)
        assertFalse(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "tun0", proto = "tcp", dport = 445, sport = 4444, ctstate = "NEW")))
        // the distinction that matters: the CLIENT's own established
        // pair-flow's return leg is conntrack-ESTABLISHED — the INPUT
        // baseline RETURNs it (that is the client's own connection,
        // not a C2 dial)
        assertTrue(verdict(ipt, Family.V4, "INPUT", Packet(inIf = "tun0", proto = "tcp", dport = 40000, sport = 443, ctstate = "ESTABLISHED")))
    }

    /** The mirror lock: the app's static guard builders must equal the
     *  checked-in `guard_mirror.spec` — the same fixture the daemon's
     *  Rust suite asserts against. Either side drifting from the
     *  fixture fails ITS suite, so the Kotlin/Rust mirror pair cannot
     *  diverge silently again (the rc9 audit: the Rust INPUT lacked
     *  the :53 RETURNs while the Kotlin had them, and both suites
     *  stayed green because each only tested itself). */
    @Test
    fun guardBuilders_matchMirrorFixture() {
        val txt = mirrorFixtureText()
        val sections = LinkedHashMap<String, MutableList<String>>()
        var current: String? = null
        for (raw in txt.lines()) {
            val line = raw.substringBefore('#').trim()
            if (line.isEmpty()) continue
            if (line.startsWith("[") && line.endsWith("]")) {
                val name = line.removeSurrounding("[", "]")
                sections.getOrPut(name) { mutableListOf() }
                current = name
                continue
            }
            sections[current ?: throw AssertionError("rule line outside a [section]")]
                ?.add(line)
        }

        assertEquals(
            "the app's DNSWL_INPUT drifted from guard_mirror.spec — " +
                "update the builder AND the fixture together, never one alone",
            sections["input"], DnswlFirewall.inputRules(),
        )
        assertEquals(
            "the app's DNSWL_OUTPUT drifted from guard_mirror.spec — " +
                "update the builder AND the fixture together, never one alone",
            sections["output"], DnswlFirewall.outputRules(),
        )
        // the toggle's OFF variant: ON minus exactly the four off-tunnel
        // REJECTs (the client-without-VPN role)
        assertEquals(
            "the app's DNSWL_OUTPUT OFF variant drifted — the OFF shape " +
                "must be the ON shape minus exactly the four REJECTs",
            sections.getValue("output").filter {
                    !it.endsWith("--dport 53 -j REJECT") && !it.endsWith("--dport 853 -j REJECT")
                },
            DnswlFirewall.outputRules(blockOffTunnelDns = false),
        )
        assertEquals(
            "the app's confinement-candidate set drifted from " +
                "guard_mirror.spec — update the list AND the fixture " +
                "together, never one alone (the daemon's " +
                "TETHER_CANDIDATES must stay in lockstep)",
            sections["candidates"],
            dev.dnswhitelist.app.store.DeviceStore.CANDIDATE_TETHER_INTERFACES,
        )
    }

    /** The fixture lives at the v2 root (shared with the daemon's Rust
     *  suite) — resolve it by walking up from the test working dir, so
     *  the test is independent of Gradle's cwd convention. */
    private fun mirrorFixtureText(): String {
        var dir = java.io.File(".").absoluteFile
        repeat(6) {
            val f = java.io.File(dir, "guard_mirror.spec")
            if (f.exists()) return f.readText()
            dir = dir.parentFile ?: dir
        }
        throw AssertionError(
            "guard_mirror.spec not found above ${java.io.File(".").absolutePath} — " +
                "the mirror lock fixture is missing from the checkout"
        )
    }

    /** The disable-residue sweep: the daemon's marked inline rules (the
     *  per-iface INPUT block-drop, the DHCP/DNAT accepts, the FORWARD
     *  whitelist jump) die on the disable path; the guard jumps and the
     *  guard chains' contents survive; unmarked foreign rules are
     *  untouched. The client-mode killer this closes: the inline
     *  `-i <upstream-iface> -j DROP` surviving an unclean daemon death
     *  sits directly below the static chain's ESTABLISHED,RELATED
     *  RETURN and eats the phone's own inbound DNS replies. */
    @Test
    fun disableResidueSweep_sparedAndCollected() {
        val ipt = ipt()
        DnswlFirewall.apply(ipt)
        // the daemon's marked inline residue (the daemon-down leave-behind
        // of an unclean kill)
        ipt.run(
            Family.V4,
            listOf("-I", "INPUT", "1", "-i", "usb0", "-j", "DROP",
                "-m", "comment", "--comment", "dnswhitelist"),
        )
        ipt.run(
            Family.V4,
            listOf("-I", "INPUT", "2", "-i", "usb0", "-p", "udp",
                "--sport", "68", "--dport", "67", "-j", "ACCEPT",
                "-m", "comment", "--comment", "dnswhitelist"),
        )
        ipt.run(
            Family.V4,
            listOf("-I", "FORWARD", "1", "-j", "WHITELIST",
                "-m", "comment", "--comment", "dnswhitelist"),
        )
        // a foreign (unmarked) rule must survive
        ipt.run(Family.V4, listOf("-I", "INPUT", "1", "-j", "AFWALL_INPUT"))

        val summary = DnswlFirewall.sweepDisableResidue(ipt)
        assertEquals(3, summary.deleted)
        assertEquals(0, summary.failed)

        val input = ipt.rules(Family.V4, "INPUT")
        // the inline block-drop and its DHCP accept are gone
        assertFalse(input.any { it.contains("-i usb0 -j DROP") })
        assertFalse(input.any { it.contains("dport 67") })
        // the guard jump and the foreign rule survive
        assertTrue(input.any { it.contains("-j ${DnswlFirewall.INPUT_CHAIN}") })
        assertTrue(input.any { it.contains("-j AFWALL_INPUT") })
        // the daemon's whitelist jump is collected from FORWARD
        assertFalse(ipt.rules(Family.V4, "FORWARD").any { it.contains("-j WHITELIST") })
        // the guard chains' contents untouched
        assertEquals(DnswlFirewall.inputRules(), ipt.rules(Family.V4, DnswlFirewall.INPUT_CHAIN))
        assertEquals(DnswlFirewall.outputRules(), ipt.rules(Family.V4, DnswlFirewall.OUTPUT_CHAIN))

        // idempotent: a second pass over the swept state collects nothing
        val again = DnswlFirewall.sweepDisableResidue(ipt)
        assertEquals(0, again.deleted)
        assertEquals(0, again.failed)
    }
}

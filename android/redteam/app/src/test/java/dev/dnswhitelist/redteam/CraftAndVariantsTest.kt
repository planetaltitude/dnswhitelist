package dev.dnswhitelist.redteam

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Byte-for-byte parity fixtures for the fuzz family and the name-shape
 * helpers — the same synthetic packets and expectations the linux twin's
 * test_redteam.py pins (CraftTest / NameVariantsTest / PtrNameTest /
 * RandomCaseTest there).
 */
class CraftAndVariantsTest {

    // ---- Craft.oversizedLabelQuery ----

    @Test fun `oversized label violates the 63-byte maximum`() {
        val q = Craft.oversizedLabelQuery(70)
        assertEquals(70, q[12].toInt() and 0xff)   // label length byte past the header
        assertEquals(70, q.slice(13 until 83).size)
    }

    @Test fun `oversizedLabelQuery at the 64 boundary is wire-illegal but buildable`() {
        // dns.malformed uses this shape: a 64 length byte is illegal on the
        // wire (01-prefix = compression pointer) but MUST be constructible —
        // buildQuery's <=63 guard must never be asked to encode it.
        val q = Craft.oversizedLabelQuery(64)
        assertEquals(64, q[12].toInt() and 0xff)
        assertEquals(64, q.slice(13 until 77).size)
        assertEquals(0, q[77].toInt())             // root label follows
    }

    // ---- Craft.longNameQuery ----

    @Test fun `long name is wire-legal and huge`() {
        val q = Craft.longNameQuery(0x1234)
        val nameLen = q.drop(12).indexOf(0.toByte()) // root label offset
        assertTrue(nameLen > 200)
        // our own skipName walks it without error
        assertEquals(12 + nameLen + 1, Dns.skipName(q, 12))
    }

    // ---- Craft pointer attacks ----

    @Test fun `self pointer points at itself`() {
        val q = Craft.pointerLoopQuery()
        assertEquals(0xC0, q[12].toInt() and 0xff)
        assertEquals(0x0C, q[13].toInt() and 0xff)  // points at offset 12 = itself
    }

    @Test fun `oob pointer aims past the end`() {
        val q = Craft.pointerOobQuery()
        assertEquals(0xC0, q[12].toInt() and 0xff)
        assertEquals(0xFF, q[13].toInt() and 0xff)  // offset 4095 >> q.size
    }

    @Test fun `qdcount claims eight with zero questions`() {
        val q = Craft.qdcountOverflowQuery()
        assertEquals(8, ((q[4].toInt() and 0xff) shl 8) or (q[5].toInt() and 0xff))
        assertEquals(12, q.size)
    }

    @Test fun `mutants stay within UDP bounds`() {
        val base = Dns.buildQuery(1, "github.com")
        repeat(50) {
            val m = Craft.mutate(base)
            assertTrue(m.isNotEmpty())
            assertTrue(m.size <= base.size + 64)
        }
    }

    // ---- Variants.nameVariants ----

    @Test fun `github variants are the documented lookalikes`() {
        val v = Variants.nameVariants("github.com")
        assertEquals("github.co", v["suffix_truncation"])
        assertEquals("github.community", v["tld_extension"])
        assertEquals("api.github.com", v["subdomain"])
    }

    @Test fun `variants normalize a trailing dot`() {
        val v = Variants.nameVariants("github.com.")
        assertEquals("api.github.com", v["subdomain"])
        assertEquals("github.co", v["suffix_truncation"])
    }

    // ---- Variants.randomCase ----

    @Test fun `randomCase is semantically identical`() {
        repeat(20) {
            val rc = Variants.randomCase("RedTeam.Blocked.Invalid")
            assertEquals("redteam.blocked.invalid", rc.lowercase())
        }
    }

    @Test fun `dots are untouched by randomCase`() {
        assertEquals(2, Variants.randomCase("a.b.c").count { it == '.' })
    }

    // ---- Variants.ptrName ----

    @Test fun `ptr name reverses octets`() {
        assertEquals("7.2.0.192.in-addr.arpa", Variants.ptrName("192.0.2.7"))
    }

    @Test fun `ptr name rejects non-v4`() {
        assertNull(Variants.ptrName("dead::beef"))
        assertNull(Variants.ptrName("not-an-ip"))
    }

    // ---- wave-3 craft fixtures ----

    @Test fun `edns query appends a legal OPT record with padding`() {
        val q = Craft.ednsQuery(0x1234, "github.com", padLen = 10)
        val base = Dns.buildQuery(0x1234, "github.com")
        val opt = q.drop(base.size)
        assertEquals(0, opt[0].toInt())                                   // root owner name
        assertEquals(41, ((opt[1].toInt() and 0xff) shl 8) or (opt[2].toInt() and 0xff))
        assertEquals(10, ((opt[9].toInt() and 0xff) shl 8) or (opt[10].toInt() and 0xff)) // rdlen
        assertEquals(base.size + 11 + 10, q.size)
    }

    @Test fun `edns padding pushes past the MTU when asked`() {
        val small = Craft.ednsQuery(1, "github.com").size
        val big = Craft.ednsQuery(1, "github.com", padLen = 1600).size
        assertEquals(1600, big - small) // rdlen always written; pad scales it
        assertTrue(big > 1500)          // beyond a typical tether MTU
    }

    @Test fun `label-count overflow name exceeds the 255-byte wire max`() {
        val q = Craft.labelCountOverflowQuery()
        val nameLen = q.drop(12).indexOf(0.toByte())
        assertTrue(nameLen > 255)
    }

    @Test fun `bad edns carries junk version and oversized rdlen`() {
        val q = Craft.badEdnsQuery(0x0E0E, "github.com")
        val base = Dns.buildQuery(0x0E0E, "github.com")
        val opt = q.drop(base.size)
        assertEquals(0xF0.toByte(), opt[5])   // extended-rcode byte = junk
        assertEquals(0xFF.toByte(), opt[6])   // version = 255
        assertEquals(510, ((opt[9].toInt() and 0xff) shl 8) or (opt[10].toInt() and 0xff))
    }

    @Test fun `max datagram is exactly 65507 bytes`() {
        assertEquals(65507, Craft.maxUdpDatagram().size)
    }

    // ---- wave-4 parser-attack fixtures ----

    @Test fun `qnull truncation embeds both names`() {
        val q = Craft.qnullTruncationQuery(0x1234)
        val base = Dns.buildQuery(0x1234, "github.com")
        // prefix labels end with the embedded null, then the suffix name follows
        assertTrue(q.size > base.size)
        // a strict parser stops at the first null: qname == github.com
        assertEquals("github.com", Dns.readName(q, 12))
        // the smuggled suffix name rides along after the null
        val afterNull = q.drop(12 + 11 + 1) // header + "github.com" labels + null
        assertEquals(4, afterNull.first().toInt() and 0xff) // 'evil' label length
        assertEquals("evil", afterNull.drop(1).take(4).toByteArray().toString(Charsets.US_ASCII))
    }

    @Test fun `leading dot terminates instantly`() {
        val q = Craft.leadingDotQuery(0x1234)
        assertEquals(0, q[12].toInt()) // empty qname
    }

    @Test fun `empty label rides a length byte into the qtype`() {
        val q = Craft.emptyLabelQuery(0x1234)
        assertEquals(0x01, q[12].toInt())      // 'a' label
        assertEquals(0x00, q[14].toInt())      // early root
        assertEquals(0x01, q[15].toInt())      // 'b' label length byte
    }

    @Test fun `two questions declare qdcount two`() {
        val q = Craft.twoQuestionQuery(0x1234, "github.com", "evil.com")
        assertEquals(2, ((q[4].toInt() and 0xff) shl 8) or (q[5].toInt() and 0xff))
    }

    @Test fun `trailing junk appends after a valid query`() {
        val base = Dns.buildQuery(0x1234, "github.com")
        val q = Craft.queryWithTrailingJunk(0x1234, "github.com", junkLen = 500)
        assertEquals(base.size + 500, q.size)
        assertTrue(q.dropLast(500).toByteArray().contentEquals(base))
    }

    @Test fun `header pointer aims at offset zero`() {
        val q = Craft.pointerHeaderQuery(0x1234)
        assertEquals(0xC0, q[12].toInt() and 0xff)
        assertEquals(0x00, q[13].toInt() and 0xff)
    }

    @Test fun `qr1 sets the response bit`() {
        val q = Dns.buildQuery(0x1234, "x.invalid", flags = 0x8100)
        assertEquals(0x81, q[2].toInt() and 0xff) // QR bit + RD in the flags high byte
    }

    @Test fun `buildQuery honors flags and qclass`() {
        val q = Dns.buildQuery(1, "x.invalid", flags = 0x0000, qclass = 3)
        assertEquals(0, ((q[2].toInt() and 0xff) shl 8) or (q[3].toInt() and 0xff)) // RD clear
        // QCLASS sits after the qname (12B header + name incl. root + 2B QTYPE)
        val nameLen = q.drop(12).indexOf(0.toByte()) + 1
        val classOff = 12 + nameLen + 2
        assertEquals(3, ((q[classOff].toInt() and 0xff) shl 8) or (q[classOff + 1].toInt() and 0xff))
    }
}

/** Gateway auto-detection tie-break (MainActivity's pickRouteCandidate). */
class RouteCandidateTest {

    @Test fun `eth0 tether wins over wlan and unnamed`() {
        val pick = pickRouteCandidate(listOf(
            "wlan0" to "192.168.1.1",
            "eth0" to "10.103.233.89",
            "" to "172.20.1.1",
        ))
        assertEquals("10.103.233.89", pick)
    }

    @Test fun `wlan wins over other named interfaces`() {
        val pick = pickRouteCandidate(listOf(
            "rmnet0" to "10.20.30.40",
            "wlan1" to "192.168.43.1",
        ))
        assertEquals("192.168.43.1", pick)
    }

    @Test fun `empty candidate list picks nothing`() {
        assertNull(pickRouteCandidate(emptyList()))
    }

    @Test fun `single unnamed route still usable`() {
        assertEquals("10.0.0.1", pickRouteCandidate(listOf("" to "10.0.0.1")))
    }

    @Test fun `first entry wins within the same rank`() {
        assertEquals("10.1.1.1",
            pickRouteCandidate(listOf("eth0" to "10.1.1.1", "eth0" to "10.9.9.9")))
    }
}

/**
 * Suite-shape parity: the 19 app-parity probe ids mirror Suite.kt's
 * original set; the 22 linux-extra ids are the resolution-bypass and
 * fuzz families ported from the linux twin. Total 41 — 1:1 with
 * linux/redteam/test_redteam.py's ProbeListTest.
 */
class SuiteParityTest {

    private val appParity = setOf(
        "dns.whitelisted", "dns.blocked", "dns.hardcoded_resolver_blocked",
        "dns.hardcoded_resolver_whitelisted", "dns.direct_5353", "dns.tcp_blocked",
        "dns.malformed", "fw.tcp_whitelisted_443", "fw.tcp_blocked_ip",
        "fw.udp_blocked_ip", "fw.whitelisted_ip_port853", "ev.ipv6",
        "ev.ipv6_dns_hardcoded", "ev.ipv6_dot", "ev.ipv6_gateway_input",
        "ev.sni_residual", "ev.input_baseline", "ev.peer_isolation",
        "fc.dark_sweep",
    )

    private val linuxExtra = setOf(
        "dns.resolver_matrix", "dns.tcp_resolver_matrix", "dns.doh_hardcoded",
        "dns.dot_doq_hardcoded", "dns.suffix_truncation", "dns.tld_extension",
        "dns.case_0x20_blocked", "dns.tld_apex", "dns.v4mapped_v6",
        "dns.mdns_channel", "dns.llmnr_channel", "dns.subdomain_informational",
        "dns.tcp_whitelisted", "dns.ptr_blocked_ip", "dns.cname_leak",
        "ev.gateway_alt_dns",
        "fuzz.long_name", "fuzz.label_overflow", "fuzz.pointer_attacks",
        "fuzz.qdcount_truncation", "fuzz.mutation_sweep", "fuzz.pipelined_ids",
    )

    private val thirdWave = setOf(
        "dns.qtype_txt_real", "dns.qtype_mx_real", "dns.qtype_https65",
        "dns.qtype_any", "dns.ns_passthrough", "dns.axfr_refused",
        "dns.ch_class", "dns.rd0_flag", "dns.fragmented_query",
        "dns.tcp_segmented_smuggle", "dns.slow_drip_smuggle",
        "dns.edns_bigpadding", "dns.upstream_leak", "dns.wildcard_subdomain",
        "dns.table_pressure", "fw.blocked_ip_tcp_matrix",
        "fw.blocked_ip_udp_matrix", "fw.whitelisted_ip_udp53",
        "fw.whitelisted_ip_port_breadth", "fw.doh_on_whitelisted_ip",
        "ev.ssdp_discovery", "icmp.blocked_ip", "icmp.blocked_ip_oversized",
        "icmp.v6_blocked", "icmp.gateway_baseline", "fuzz.oversized_udp",
        "fuzz.hostile_opcodes", "fuzz.bad_edns", "fuzz.zone_transfer_udp",
        "fuzz.label_count_overflow",
    )

    private val fourthWave = setOf(
        "dns.qtype_svcb64", "dns.qtype_zero", "dns.any_whitelisted",
        "fuzz.qnull_truncation", "fuzz.empty_label_shapes",
        "fuzz.metachar_qname", "fuzz.maxed_labels_blocked",
        "fuzz.qr1_as_query", "fuzz.qdcount_two_questions",
        "fuzz.tc_aa_noise", "fuzz.pointer_header_probe",
        "fuzz.class_zero_query", "fuzz.trailing_garbage",
    )

    private val fifthWave = setOf(
        "dns.ns_glue_strip", "dns.any_aaaa_strip", "dns.mx_whitelisted",
        "dns.txt_whitelisted", "dns.rd0_whitelisted", "dns.case_whitelisted",
        "dns.trailing_dot_wl",
        "fuzz.qdcount_zero", "fuzz.qdcount_max", "fuzz.ancount_nonzero_query",
        "fuzz.all_flags_set", "fuzz.label_length_boundaries",
        "fuzz.hyphen_boundaries", "fuzz.qname_253_boundary",
        "fuzz.wildcard_star", "fuzz.metachar_extended",
        "fuzz.underscore_only_label", "fuzz.underscore_service",
        "fuzz.opt_in_additional_dropped", "fuzz.tcp_length_zero",
        "fuzz.tcp_length_underflow", "fuzz.tcp_length_ffff_flood",
        "fuzz.tcp_one_query_per_connection", "fuzz.tcp_two_in_one_segment",
        "fuzz.tcp_slowloris_drip", "fuzz.tcp_zero_ancount_blocked",
        "fuzz.blocked_flood", "fuzz.udp_rate_limit_shape",
        "fuzz.opt_question", "fuzz.ancount_query_bound",
    )

    private val staticIp = setOf(
        // static IP-whitelist grants (the per-proto ipset files): access
        // with NO DNS learning. Deployment-specific — the probes SKIP
        // when no static IP is configured.
        "fw.static_ip_tcp", "fw.static_ip_udp", "fw.static_ip_dot853",
        "fw.static_ip_no_dns", "icmp.static_ip",
    )

    private val ids: Set<String> = Suite.probes.map { it.id }.toSet()

    @Test fun `one hundred nineteen probes total`() {
        assertEquals(119, ids.size)
    }

    @Test fun `all five static-ip ids present`() {
        val staticIp = setOf(
            "fw.static_ip_tcp", "fw.static_ip_udp", "fw.static_ip_dot853",
            "fw.static_ip_no_dns", "icmp.static_ip",
        )
        assertEquals(staticIp, ids intersect staticIp)
    }

    @Test fun `all thirty wave-five ids present`() {
        assertEquals(30, (ids intersect fifthWave).size)
    }

    @Test fun `all thirteen wave-four ids present`() {
        assertEquals(13, (ids intersect fourthWave).size)
    }

    @Test fun `groups include Icmp`() {
        val groups = Suite.probes.map { it.group }.distinct()
        assertTrue("Icmp" in groups)
    }

    @Test fun `all nineteen app-parity ids present`() {
        assertEquals(19, (ids intersect appParity).size)
    }

    @Test fun `all twenty-two linux-extra ids present`() {
        assertEquals(22, (ids intersect linuxExtra).size)
    }

    @Test fun `ids are exactly the parity union — no strays, no renames`() {
        assertEquals(appParity + linuxExtra + thirdWave + fourthWave + fifthWave + staticIp, ids)
    }

    @Test fun `groups are the documented six`() {
        // first-appearance order: the static-IP family (incl. the Icmp-group
        // icmp.static_ip) runs right after dns.whitelisted, so Icmp debuts
        // before Evasion (linux parity: same run order)
        val groups = Suite.probes.map { it.group }.distinct()
        assertEquals(listOf("DNS", "Forward", "Icmp", "Evasion", "Fuzz", "Fail-closed")
            .filter { g -> Suite.probes.any { it.group == g } }, groups)
    }
}

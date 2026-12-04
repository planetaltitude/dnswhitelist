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

    private val ids: Set<String> = Suite.probes.map { it.id }.toSet()

    @Test fun `forty-one probes total`() {
        assertEquals(41, ids.size)
    }

    @Test fun `all nineteen app-parity ids present`() {
        assertEquals(19, (ids intersect appParity).size)
    }

    @Test fun `all twenty-two linux-extra ids present`() {
        assertEquals(22, (ids intersect linuxExtra).size)
    }

    @Test fun `ids are exactly the parity union — no strays, no renames`() {
        assertEquals(appParity + linuxExtra, ids)
    }

    @Test fun `groups are the documented five`() {
        val groups = Suite.probes.map { it.group }.distinct()
        assertEquals(listOf("DNS", "Forward", "Evasion", "Fuzz", "Fail-closed")
            .filter { g -> Suite.probes.any { it.group == g } }, groups)
    }
}

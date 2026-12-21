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
 * Suite-shape parity against the REGISTRY fixture (`suite_parity.spec`) —
 * the one place the suite shape is declared, shared with the linux
 * twin's ProbeListTest (the guard_mirror.spec pattern). The old hand
 * sets (the 119 literal, the "documented six" groups, the per-wave id
 * blocks) were a three-places-to-update trap: the C2 family added
 * probes + updated this README, the test pins stayed stale, CI broke.
 * Now: adding a probe = one id line in the fixture; a new family = one
 * section + the groups/prefixes lines. Forgetting = these tests fail
 * NAMING the stale fixture line — never a mystery count mismatch.
 */
class SuiteParityTest {

    /** The fixture's path, resolved by walking up from the test working
     *  dir (the guard_mirror.spec pattern — independent of Gradle's
     *  cwd convention). */
    private fun fixturePath(): String {
        var dir = java.io.File(".").absoluteFile
        repeat(6) {
            val f = java.io.File(dir, "suite_parity.spec")
            if (f.exists()) return f.absolutePath
            dir = dir.parentFile ?: dir
        }
        throw AssertionError(
            "suite_parity.spec not found above ${java.io.File(".").absolutePath} — " +
                "the parity registry is missing from the checkout"
        )
    }

    /** The parsed registry: the header keys (groups in first-appearance
     *  order, the total, the family prefixes) + every declared id (the
     *  section grouping is documentation; the id SET is the contract). */
    private data class Registry(
        val groups: List<String>,
        val total: Int,
        val prefixes: Set<String>,
        val ids: Set<String>,
    )

    private val reg: Registry by lazy {
        val keys = mutableMapOf<String, String>()
        val ids = linkedSetOf<String>()
        var inHeader = true
        for (raw in java.io.File(fixturePath()).readText().lines()) {
            val line = raw.substringBefore('#').trim()
            when {
                line.isEmpty() -> {}
                line.startsWith("[") -> inHeader = false
                inHeader && line.contains('=') -> {
                    val (k, v) = line.split('=', limit = 2).map { it.trim() }
                    keys[k] = v
                }
                !inHeader -> ids.add(line)
            }
        }
        Registry(
            groups = keys.getValue("groups").split(',').map { it.trim() },
            total = keys.getValue("total").toInt(),
            prefixes = keys.getValue("prefixes").split(',').map { it.trim() }.toSet(),
            ids = ids.toSet(),
        )
    }

    /** THE parity contract: the live suite == the declared registry.
     *  A stray id = renamed or added without its fixture line; a
     *  missing id = deleted or renamed. Fix the FIXTURE, not this test. */
    @Test fun `the suite matches the registry — no strays, no missing ids`() {
        val live = Suite.probes.map { it.id }.toSet()
        val failure = "suite_parity.spec diverged from the live suite — " +
            "update the FIXTURE (the registry), never this test. " +
            "in-suite-but-undeclared: ${live - reg.ids}; " +
            "declared-but-absent: ${reg.ids - live}"
        assertEquals(failure, reg.ids, live)
        assertEquals(
            "the fixture's total=${reg.total} disagrees with its own id list (${reg.ids.size})",
            reg.total, reg.ids.size,
        )
    }

    /** The group RUN ORDER is the fixture's groups line: session-
     *  dependent probes (dns.whitelisted learns the IP the FORWARD
     *  probes reuse; the ICMP baseline contextualizes its family) depend
     *  on it, and the linux twin's run order mirrors it. Exact equality:
     *  a suite group missing from the fixture fails too (no silent
     *  filter). */
    @Test fun `groups run in the registry's first-appearance order`() {
        val live = Suite.probes.map { it.group }.distinct()
        assertEquals(
            "the group run order drifted from suite_parity.spec's groups line — " +
                "update the FIXTURE's groups line (in run order), never this test",
            reg.groups, live,
        )
    }

    /** The id-shape rule that replaced the hand union: every id is
     *  `<family>.<name>` with the family declared in the fixture's
     *  prefixes. A new probe in an existing family costs NOTHING here;
     *  a new family = one prefixes/groups edit in the fixture. */
    @Test fun `every id carries a declared family prefix`() {
        val strays = Suite.probes.map { it.id }.filter { id ->
            reg.prefixes.none { id.startsWith("$it.") }
        }
        assertTrue(
            "ids without a declared prefix — add the family to " +
                "suite_parity.spec's prefixes line: $strays",
            strays.isEmpty(),
        )
    }
}

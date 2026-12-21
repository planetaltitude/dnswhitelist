package dev.dnswhitelist.app.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.assertTrue
import org.junit.Test

class CanonicalizerTest {
    @Test
    fun `domains sorted unique lowercase trailing dot stripped`() {
        val out = Canonicalizer.domains(
            setOf("B.com", "a.com", "A.com", "Maps.GOOGLE.com.", "example.org")
        )
        assertEquals("a.com\nb.com\nexample.org\nmaps.google.com\n", out)
    }

    @Test
    fun `empty set produces empty string`() {
        assertEquals("", Canonicalizer.domains(emptySet()))
    }

    /** The mirror-lock pair for the daemon's grammar.rs tests
     *  (test_valid_hostnames) — the SAME cases, asserting the app-side
     *  qname gate accepts exactly what the daemon's strict
     *  domain_grammar accepts. Keep in lockstep with grammar.rs. */
    @Test
    fun `qnameIsSafe accepts the daemon-grammar valid set`() {
        for (name in listOf(
            "example.com",
            "a-b.c.d",
            "www3.google.com",
            "x".repeat(63) + ".com",
            "xn--80ak6aa92e.com",
            "_service._tcp.example.com",
        )) {
            assertTrue(name, Canonicalizer.qnameIsSafe(name))
        }
    }

    @Test
    fun `qnameIsSafe rejects log-injection payloads`() {
        for (name in listOf(
            "1.2.3.4 ↔ 5.6.7.8",
            "x: 9.9.9.9 ↔ 8.8.8.8",
            "a b",
            "evil/../../x",
            "a\tb",
            "a\nb",
            "a↔b",
            "host:1.2.3.4:evil",
            "sp ace.example.com",
        )) {
            assertFalse(name, Canonicalizer.qnameIsSafe(name))
        }
    }

    @Test
    fun `qnameIsSafe rejects structural violations`() {
        for (name in listOf(
            "",
            "..",
            ".example.com",
            "a..b.com",
            "x".repeat(64) + ".com",
            "-bad.example.com",
            "bad-.example.com",
        )) {
            assertFalse(name, Canonicalizer.qnameIsSafe(name))
        }
    }

    @Test
    fun `ip entries sorted`() {
        val out = Canonicalizer.ipEntries(
            setOf("198.51.100.0/24", "192.0.2.10", "10.0.0.1/8")
        )
        assertEquals("10.0.0.1/8\n192.0.2.10\n198.51.100.0/24\n", out)
    }

    @Test
    fun `comments and blanks dropped`() {
        val out = Canonicalizer.ipEntries(setOf("# comment", "", "192.0.2.1"))
        assertEquals("192.0.2.1\n", out)
    }

    // ---- entry validation (the import/add path: comma-split + strict filter) ----

    @Test
    fun `isIpOrCidr validates exactly like the writer filter`() {
    val cases = listOf(
        "151.101.3.42" to true,
        "10.0.0.0/24" to true,
        "0.0.0.0/0" to true,
        "255.255.255.255/32" to true,
        "256.1.1.1" to false,
        "1.2.3" to false,
        "1.2.3.4.5" to false,
        "example.com" to false,
        "::1" to false,
        "" to false,
        "1.2.3.4,5.6.7.8" to false, // a comma-joined line is NOT an IP
        "1.2.3.4/33" to false,
        "1.2.3.4/-1" to false,
        " 1.2.3.4" to false,        // untrimmed input rejected (trim first)
    )
    for ((s, ok) in cases) {
        assertEquals("isIpOrCidr($s)", ok, Canonicalizer.isIpOrCidr(s))
    }
}
}

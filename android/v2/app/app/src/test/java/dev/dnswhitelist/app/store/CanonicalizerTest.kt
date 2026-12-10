package dev.dnswhitelist.app.store

import org.junit.Assert.assertEquals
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

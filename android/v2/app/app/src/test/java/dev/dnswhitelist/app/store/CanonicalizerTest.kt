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
}

package dev.dnswhitelist.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Blocked-line parsing for the Logs page's inline whitelist action
 * (the daemon's [-] Blocked: <qname> from <client> parity format).
 */
class LogLineParserTest {

    @Test
    fun `parses standard blocked line`() {
        val e = LogLineParser.parseBlocked(
            "[-] Blocked: www.bing.com from 10.27.41.186"
        )!!
        assertEquals("www.bing.com", e.qname)
        assertEquals("10.27.41.186", e.client)
    }

    @Test
    fun `parses deep subdomain qnames`() {
        val e = LogLineParser.parseBlocked(
            "[-] Blocked: a.b.c.d.e.example.co.uk from 192.168.1.1"
        )!!
        assertEquals("a.b.c.d.e.example.co.uk", e.qname)
    }

    @Test
    fun `ignores matched and raw-block lines`() {
        assertNull(LogLineParser.parseBlocked("[.] Matched bing.com: 1.2.3.4 ↔ 5.6.7.8"))
        assertNull(LogLineParser.parseBlocked("[-] Raw block: 1.2.3.4 -> 5.6.7.8"))
        assertNull(LogLineParser.parseBlocked("[*] Stopped"))
        assertNull(LogLineParser.parseBlocked(""))
    }

    @Test
    fun `ignores malformed blocked lines`() {
        // missing client
        assertNull(LogLineParser.parseBlocked("[-] Blocked: evil.com from"))
        // non-ipv4 client (ipv6 literals not produced by the daemon, but
        // garbage must not crash the parser)
        assertNull(LogLineParser.parseBlocked("[-] Blocked: evil.com from fe80::1"))
        // no qname
        assertNull(LogLineParser.parseBlocked("[-] Blocked: from 1.2.3.4"))
    }

    @Test
    fun `trailing content after client is tolerated`() {
        val e = LogLineParser.parseBlocked(
            "[-] Blocked: evil.com from 10.0.0.1 (rate-limited)"
        )!!
        assertEquals("evil.com", e.qname)
        assertEquals("10.0.0.1", e.client)
    }
}

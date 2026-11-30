package dev.dnswhitelist.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LogParserTest {
    @Test
    fun `parses raw block lines newest first deduped`() {
        val lines = listOf(
            "Oct 27 14:00:01 [-] Raw block: 10.0.0.5 -> 1.2.3.4",
            "Oct 27 14:00:02 [-] Raw block: 10.0.0.6 -> 1.2.3.4",
            "Oct 27 14:00:03 [-] Raw block: 10.0.0.5 -> 1.2.3.4",
            "Oct 27 14:00:04 [.] Matched example.com: 10.0.0.5 ↔ 5.6.7.8",
        )
        val parsed = LogParser.parse(lines)
        assertEquals(2, parsed.size)
        // newest first by each pair's LATEST line: 10.0.0.5's newest is
        // 14:00:03, 10.0.0.6's is 14:00:02
        assertEquals("10.0.0.5", parsed[0].src)
        assertEquals("10.0.0.6", parsed[1].src)
    }

    @Test
    fun `garbage lines ignored`() {
        assertTrue(LogParser.parse(listOf("", "[!] error", "random text")).isEmpty())
    }

    @Test
    fun `matched lines are not raw-block candidates`() {
        val parsed = LogParser.parse(
            listOf("[.] Matched x.com: 10.0.0.5 ↔ 5.6.7.8")
        )
        assertTrue(parsed.isEmpty())
    }

    // --- Nov-2026 regression: the daemon's tap-discrimination format ---

    @Test
    fun `parses tap-suffixed lines - the ab209ae format that emptied the IPs tab`() {
        val parsed = LogParser.parse(
            listOf(
                "Nov 24 21:22:33 -0800 [-] Raw block (?): 10.0.0.5 -> 8.8.8.8",
                "Nov 24 21:22:34 -0800 [-] Raw block (raw53): 10.0.0.6 -> 8.8.8.8",
                "Nov 24 21:22:35 -0800 [-] Tail reject (tail): 10.0.0.7 -> 185.199.108.153",
            )
        )
        assertEquals(3, parsed.size)
        // newest first: the tail-reject line (21:22:35) leads
        assertEquals("10.0.0.7", parsed[0].src)
        assertEquals("185.199.108.153", parsed[0].dst)
        assertEquals("tail", parsed[0].tap)
        assertEquals("10.0.0.6", parsed[1].src)
        assertEquals("raw53", parsed[1].tap)
        assertEquals("10.0.0.5", parsed[2].src)
        assertEquals("8.8.8.8", parsed[2].dst)
        assertEquals(null, parsed[2].tap) // '?' carries no usable tap id
    }

    @Test
    fun `parses legacy lines still in rotated logs`() {
        val parsed = LogParser.parse(
            listOf("Oct 27 14:00:01 [-] Raw block: 10.0.0.5 -> 1.2.3.4")
        )
        assertEquals(1, parsed.size)
        assertEquals("10.0.0.5", parsed[0].src)
        assertEquals(null, parsed[0].tap)
    }

    @Test
    fun `tolerates port suffixes and NUL bytes`() {
        val parsed = LogParser.parse(
            listOf(
                "[-] Raw block (raw53): 10.0.0.5:51234\u0000 -> 8.8.8.8:853 proto=tcp",
            )
        )
        assertEquals(1, parsed.size)
        assertEquals("10.0.0.5", parsed[0].src)
        assertEquals("8.8.8.8", parsed[0].dst)
    }

    @Test
    fun `ipv6 endpoints are skipped not crashing the parse`() {
        val parsed = LogParser.parse(
            listOf("[-] Raw block (?): fe80::1234 -> 8.8.8.8")
        )
        assertTrue(parsed.isEmpty())
    }

    @Test
    fun `raw block classifier matches both tags`() {
        assertTrue(LogParser.isRawBlockLine("x [-] Raw block (?): 1.2.3.4 -> 5.6.7.8"))
        assertTrue(LogParser.isRawBlockLine("x [-] Tail reject (tail): 1.2.3.4 -> 5.6.7.8"))
        assertTrue(!LogParser.isRawBlockLine("[-] Blocked: x from 1.2.3.4"))
        assertTrue(!LogParser.isRawBlockLine("[!] error"))
    }
}

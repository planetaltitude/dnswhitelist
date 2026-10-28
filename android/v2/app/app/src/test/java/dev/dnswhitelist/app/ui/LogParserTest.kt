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
}

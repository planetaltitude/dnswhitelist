package dev.dnswhitelist.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Log-contract test — the APP half of the cross-repo contract whose
 * single sync point is the daemon's fixture:
 * `../../daemon/tests/fixtures/raw_block_lines.txt` (relative to this
 * module dir, the unit-test working directory). The daemon half
 * (`android/v2/daemon/tests/log_contract.rs`) asserts that what the
 * daemon formats is EXACTLY a line in that file; THIS test asserts that
 * everything in the same file parses with [LogParser] into the expected
 * (src, dst).
 *
 * Regression being guarded: the daemon's tap-discrimination change
 * (ab209ae, Nov 2026) added the `(<tap>)` segment to raw-block lines
 * without touching the app regex — the IPs tab silently stayed empty
 * while the Logs page (substring filter) kept showing the lines. Any
 * future daemon format change now fails a test on BOTH sides in the
 * same run unless the fixture + parser move together.
 */
class LogParserContractTest {

    private fun fixtureFile(): File {
        // gradle unit tests run with CWD = the module dir (app/app)
        val f = File("../../daemon/tests/fixtures/raw_block_lines.txt")
        assertTrue(
            "log-contract fixture missing at ${f.absolutePath} — " +
                "run from the module dir or restore android/v2/daemon/tests/fixtures",
            f.exists(),
        )
        return f
    }

    private fun fixtureLines(): List<String> =
        fixtureFile().readLines()
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }

    /** Every fixture line MUST parse — a daemon shape the app rejects
     *  is the exact regression class that emptied the IPs tab. */
    @Test
    fun `every contract line parses into an observed pair`() {
        val lines = fixtureLines()
        assertTrue("contract fixture must be non-empty", lines.isNotEmpty())
        for (line in lines) {
            // [.] Flow lines are informational (Logs-page flavor): not
            // ObservedIp rows — excluded from the block-parse assertion
            if (line.startsWith("[.] Flow")) continue
            val parsed = LogParser.parse(listOf(line))
            assertEquals(
                "contract line failed to parse: $line",
                1,
                parsed.size,
            )
        }
    }

    /** The [.] Flow lines: the daemon's informational conntrack events
     *  — must parse NOTHING into the IPs page (not block candidates). */
    @Test
    fun `flow lines parse to zero observed pairs`() {
        for (line in fixtureLines().filter { it.startsWith("[.] Flow") }) {
            assertEquals(
                "flow line must not become an ObservedIp: $line",
                0,
                LogParser.parse(listOf(line)).size,
            )
        }
    }

    /** The exact shape that shipped in ab209ae and silently emptied the
     *  IPs tab on this kernel (NFULA_PREFIX dropped → tap renders '?'). */
    @Test
    fun `the regression shape parses with correct endpoints`() {
        val line = "[-] Raw block (?): 10.144.21.188 -> 8.8.8.8"
        assertTrue("regression shape must stay in the fixture", line in fixtureLines())
        val parsed = LogParser.parse(listOf(line)).single()
        assertEquals("10.144.21.188", parsed.src)
        assertEquals("8.8.8.8", parsed.dst)
        assertEquals(null, parsed.tap) // '?' is not a usable tap id
    }

    /** The conntrack-poll plane's shape (conntrack_poll.rs): tap id is
     *  'conntrack' — usable, surfaced on the IPs page. */
    @Test
    fun `the conntrack shape parses with the conntrack tap`() {
        val line = "[-] Raw block (conntrack): 172.18.175.128 -> 151.101.3.42"
        assertTrue("conntrack shape must stay in the fixture", line in fixtureLines())
        val parsed = LogParser.parse(listOf(line)).single()
        assertEquals("172.18.175.128", parsed.src)
        assertEquals("151.101.3.42", parsed.dst)
        assertEquals("conntrack", parsed.tap)
    }

    /** The tee-mirror plane's shape (tapmirror.rs): port-suffixed dst,
     *  tap id 'tee' — the reject-moment log on this kernel. */
    @Test
    fun `the tee shape parses with port and tee tap`() {
        val line = "[-] Raw block (tee): 172.18.175.128 -> 151.101.3.42:443 (tcp)"
        assertTrue("tee shape must stay in the fixture", line in fixtureLines())
        val parsed = LogParser.parse(listOf(line)).single()
        assertEquals("172.18.175.128", parsed.src)
        assertEquals("151.101.3.42", parsed.dst)
        assertEquals("tee", parsed.tap)
    }

    /** Real daemon.log lines carry a timestamp prefix before the tag —
     *  the parsers must match mid-line (both fixture families do). */
    @Test
    fun `contract lines parse with a realistic timestamp prefix`() {
        for (line in fixtureLines()) {
            if (line.startsWith("[.] Flow")) continue
            val parsed = LogParser.parse(listOf("Nov 30 09:00:01 -0800 $line"))
            assertEquals("timestamped contract line failed: $line", 1, parsed.size)
        }
    }
}

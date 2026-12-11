package dev.dnswhitelist.app.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * The handoff files' SINGLE format (wire: version_le64 || content) and
 * the restore path that reads them.
 *
 * THE "9" REGRESSION (Dec-2026): two writers shared one path —
 * writeRepoFiles wrote raw text, publish() overwrote with wire format.
 * restore() parsed as text, ingesting the version header as an entry:
 * version_le64(569) starts 0x39 0x02 0x00... = "9" + control bytes, and
 * the row rendered as just "9" (NULs invisible). 204 garbage-bearing
 * commits in the audit history. The fix: ONE format (wire) + one writer
 * (publish before commit); restore strips the header and never sees it.
 */
class WireRestoreTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun wireFile(content: String, version: Long = 569): File {
        val f = File(tmp.newFolder(), "whitelist_cidrs")
        val header = ByteArray(8)
        var v = version
        for (i in 0 until 8) {
            header[i] = (v and 0xFF).toByte()
            v = v ushr 8
        }
        f.writeBytes(header + content.toByteArray(Charsets.ISO_8859_1))
        return f
    }

    @Test
    fun `the 9 regression - version header never becomes an entry`() {
        // version 569 = 0x239 little-endian → first byte 0x39 = ASCII '9'.
        // The old text parser saw "9\x02\x00\x00\x00\x00\x00\x00" as line 1.
        val f = wireFile("151.101.3.42\n")
        val got = Canonicalizer.readWireEntries(f)
        assertNotNull(got)
        assertEquals(setOf("151.101.3.42"), got)
        assertFalse("no '9' fragment may survive", got!!.any { it.startsWith("9") && it.length == 1 })
    }

    @Test
    fun `wire file with empty body parses to empty set`() {
        val f = wireFile("")
        assertEquals(emptySet<String>(), Canonicalizer.readWireEntries(f))
    }

    @Test
    fun `wire file body multi-line cidrs`() {
        val f = wireFile("1.2.3.4\n10.0.0.0/24\n")
        assertEquals(setOf("1.2.3.4", "10.0.0.0/24"), Canonicalizer.readWireEntries(f))
    }

    @Test
    fun `wire body normalization - trim lowercase trailing dot`() {
        val f = wireFile("  B.COM.  \nexample.org\n")
        assertEquals(setOf("b.com", "example.org"), Canonicalizer.readWireEntries(f))
    }

    @Test
    fun `wire body comment lines skipped`() {
        val f = wireFile("# header comment\na.com\n")
        assertEquals(setOf("a.com"), Canonicalizer.readWireEntries(f))
    }

    @Test
    fun `short file - under 8 bytes - is not wire`() {
        val f = File(tmp.newFolder(), "x")
        f.writeBytes(byteArrayOf(0x39, 0x02, 0x00))
        assertNull(Canonicalizer.readWireEntries(f))
    }

    @Test
    fun `missing file is null not crash`() {
        assertNull(Canonicalizer.readWireEntries(File("/nonexistent/x")))
    }

    @Test
    fun `legacy raw text file fails the wire header check`() {
        // "151.101." as little-endian u64 = 0x2E3130312E313531 ≈ 3.3e17 ≫ 1e6
        val f = File(tmp.newFolder(), "whitelist_cidrs")
        f.writeText("151.101.3.42\n10.0.0.0/24\n")
        assertNull(Canonicalizer.readWireEntries(f))
        assertFalse(Canonicalizer.wireHeaderPlausible(f.readBytes()))
    }

    @Test
    fun `migration path - legacy text parsed with garbage filtered`() {
        // the legacy binary-import era: per-entry version headers +
        // U+FFFD replacements, one good line in the middle
        val garbage = "151.101.3.42\n\uFFFD\u0001\u0000\u0000\u0000\u0000\u0000\u0000\n" +
            "\u0002\u0000\u0000\u0000\u0000\u0000\u0000\u0000\n" +
            "10.64.0.1/32\n\uFFFD\uFFFD\n"
        val f = File(tmp.newFolder(), "whitelist_cidrs")
        f.writeBytes(garbage.toByteArray(Charsets.ISO_8859_1))
        val got = WhitelistState.parseLegacyFiltered(f, ipFilter = true)
        assertEquals(setOf("151.101.3.42", "10.64.0.1/32"), got)
    }

    @Test
    fun `migration path - domains keep non-ip lines but drop control garbage`() {
        val f = File(tmp.newFolder(), "whitelist.txt")
        f.writeBytes("a.com\n\uFFFD\u0001\u0000\u0000\nb.org\n".toByteArray(Charsets.ISO_8859_1))
        val got = WhitelistState.parseLegacyFiltered(f, ipFilter = false)
        assertEquals(setOf("a.com", "b.org"), got)
    }

    @Test
    fun `round trip - ipEntries output into wire format restores identically`() {
        val entries = setOf("151.101.3.42", "10.0.0.0/24", "8.8.8.8")
        val canonical = Canonicalizer.ipEntries(entries)
        assertEquals(entries, Canonicalizer.readWireEntries(wireFile(canonical)))
    }

    @Test
    fun `round trip - domains output into wire format restores identically`() {
        val entries = setOf("example.com", "xkcd.com", "a.slack-edge.com")
        val canonical = Canonicalizer.domains(entries)
        assertEquals(entries, Canonicalizer.readWireEntries(wireFile(canonical)))
    }

    @Test
    fun `header plausibility boundary - one million is wire, 1m+1 is not`() {
        assertTrue(Canonicalizer.wireHeaderPlausible(headerBytes(1_000_000L)))
        assertFalse(Canonicalizer.wireHeaderPlausible(headerBytes(1_000_001L)))
        assertTrue(Canonicalizer.wireHeaderPlausible(headerBytes(0L)))
        assertTrue(Canonicalizer.wireHeaderPlausible(headerBytes(569L)))
    }

    @Test
    fun `wire version decodes for every historical version shape`() {
        // versions observed in the audit history: v1..v569, all must
        // decode as wire (the migration must never misread them)
        for (v in listOf(1L, 9L, 255L, 256L, 4095L, 4096L, 523L, 569L)) {
            assertTrue(Canonicalizer.wireHeaderPlausible(headerBytes(v)))
        }
    }

    private fun headerBytes(v: Long): ByteArray {
        val b = ByteArray(8)
        var x = v
        for (i in 0 until 8) {
            b[i] = (x and 0xFF).toByte()
            x = x ushr 8
        }
        return b
    }
}

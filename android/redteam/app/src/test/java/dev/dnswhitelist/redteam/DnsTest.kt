package dev.dnswhitelist.redteam

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream

class DnsTest {

    /** A question section for "example.com" A: 12B header + 5 labels... exactly 29B. */
    private fun question(): ByteArray = Dns.buildQuery(0x1234, "example.com")

    private fun reply(an: Int, rcode: Int, answers: ByteArray = ByteArray(0)): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x81.toByte(), (0x80 or rcode).toByte(), 0, 1, (an shr 8).toByte(), an.toByte(), 0, 0, 0, 0))
        val q = question()
        out.write(q, 12, q.size - 12) // echo the question section
        out.write(answers)
        return out.toByteArray()
    }

    @Test fun `query has the expected wire shape`() {
        val q = question()
        assertEquals(29, q.size)
        assertEquals(0x12, q[0].toInt() and 0xff)
        assertEquals(1, q[2].toInt() and 1) // RD bit
    }

    @Test fun `parses a real A answer`() {
        val answer = byteArrayOf(
            0xC0.toByte(), 0x0C,        // pointer to the question name
            0, 1, 0, 1,                 // type A, class IN
            0, 0, 1, 0x2C,              // ttl 300
            0, 4,                       // rdlen
            93, -72, -40, 34,           // 93.184.216.34
        )
        val r = Dns.parse(reply(1, 0, answer), 12 + 17 + 16)
        assertTrue(r.realAnswer)
        assertEquals(listOf("93.184.216.34"), r.a)
        assertEquals("NOERROR", r.rcodeName)
    }

    @Test fun `parses NXDOMAIN with no answers`() {
        val r = Dns.parse(reply(0, 3), 12 + 17)
        assertFalse(r.realAnswer)
        assertEquals(3, r.rcode)
        assertEquals("NXDOMAIN", r.rcodeName)
    }

    @Test fun `AAAA answers are collected separately`() {
        val answer = byteArrayOf(
            0xC0.toByte(), 0x0C, 0, 28, 0, 1, 0, 0, 1, 0x2C, 0, 16,
            0x26, 6, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, -6, -119, // 2606:4700::... (truncated-form bytes)
        )
        val r = Dns.parse(reply(1, 0, answer), 64)
        assertTrue(r.answered)
        assertTrue(r.a.isEmpty())
        assertEquals(1, r.aaaa.size)
        assertFalse(r.realAnswer) // realAnswer counts A records only
    }

    @Test fun `short reply is not an answer`() {
        val r = Dns.parse(byteArrayOf(1, 2, 3), 3)
        assertFalse(r.answered)
        assertTrue(r.error!!.contains("short reply"))
    }

    @Test fun `oversized label is rejected at build time`() {
        var threw = false
        try {
            Dns.buildQuery(1, "a".repeat(64) + ".com")
        } catch (e: IllegalArgumentException) {
            threw = true
        }
        assertTrue(threw)
    }

    // ---- CNAME extraction (linux-extra parity) ----

    private fun cnameReply(): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x81.toByte(), 0x80.toByte(), 0, 1, 0, 2, 0, 0, 0, 0))
        val q = Dns.buildQuery(0x1234, "github.com")
        out.write(q, 12, q.size - 12) // echo the question section
        // CNAME record: rdata is a compression pointer back to the question (rdlen=2)
        out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 5, 0, 1, 0, 0, 1, 0x2C, 0, 2, 0xC0.toByte(), 0x0C))
        // A record
        out.write(byteArrayOf(0xC0.toByte(), 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 1, 2, 3, 4))
        return out.toByteArray()
    }

    @Test fun `cname chain is extracted from compressed rdata`() {
        val buf = cnameReply()
        val r = Dns.parse(buf, buf.size)
        assertEquals(listOf("github.com"), r.cname)  // compressed -> question name
        assertEquals(listOf("1.2.3.4"), r.a)
        assertTrue(r.realRoutableAnswer)
    }

    @Test fun `error-path results carry an empty cname chain`() {
        val r = Dns.parse(byteArrayOf(1, 2, 3), 3)
        assertEquals(emptyList<String>(), r.cname)
        assertEquals(emptyList<String>(), Dns.parse(ByteArray(12), 12).cname)
    }

    // ---- sinkhole semantics (linux-extra parity) ----

    @Test fun `sinkhole answer is not routable`() {
        val answer = byteArrayOf(0xC0.toByte(), 0x0C, 0, 1, 0, 1, 0, 0, 1, 0x2C, 0, 4, 0, 0, 0, 0)
        val r = Dns.parse(reply(1, 0, answer), 12 + 17 + 16)
        assertTrue(r.realAnswer)                       // the old contract: an answer
        assertEquals(emptyList<String>(), r.realA)     // ...but 0.0.0.0 is a block, not a route
        assertFalse(r.realRoutableAnswer)
    }

    // ---- TXT extraction (wave-3 parity) ----

    @Test fun `txt records are extracted from character-strings`() {
        val payload = "v=spf1 -all".toByteArray(Charsets.US_ASCII)
        val answer = byteArrayOf(
            0xC0.toByte(), 0x0C, 0, 16, 0, 1, 0, 0, 1, 0x2C,
            0, (payload.size + 1).toByte(), payload.size.toByte()
        ) + payload
        val r = Dns.parse(reply(1, 0, answer), 12 + 17 + answer.size)
        assertTrue(r.answered)
        assertEquals(listOf("v=spf1 -all"), r.txt)
    }

    // ---- readName (decompression with a loop guard) ----

    @Test fun `readName walks a plain name`() {
        val buf = byteArrayOf(7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(),
            'm'.code.toByte(), 'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(),
            3, 'c'.code.toByte(), 'o'.code.toByte(), 'm'.code.toByte(), 0, 0, 0)
        assertEquals("example.com", Dns.readName(buf, 0))
    }

    @Test fun `readName follows a pointer back to the question`() {
        val buf = byteArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            7, 'e'.code.toByte(), 'x'.code.toByte(), 'a'.code.toByte(), 'm'.code.toByte(),
            'p'.code.toByte(), 'l'.code.toByte(), 'e'.code.toByte(), 3, 'c'.code.toByte(),
            'o'.code.toByte(), 'm'.code.toByte(), 0, 0xC0.toByte(), 0x0C, 0, 0)
        assertEquals("example.com", Dns.readName(buf, 25))
    }

    @Test fun `readName terminates on a self-pointing pointer`() {
        val buf = byteArrayOf(0xC0.toByte(), 0x00, 0, 0)
        var threw = false
        try { Dns.readName(buf, 0) } catch (_: IndexOutOfBoundsException) { threw = true }
        assertTrue(threw)
    }
}

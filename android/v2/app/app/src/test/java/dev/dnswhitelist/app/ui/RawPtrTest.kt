package dev.dnswhitelist.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** RawPtr's pure pieces: wire-query construction and answer decoding. */
class RawPtrTest {

    // ---- queryFor: in-addr.arpa wire encoding ----

    @Test
    fun `queryFor encodes reversed labels + PTR type`() {
        val q = RawPtr.queryFor("34.202.253.6")!!
        // header: ID=0, flags RD=1, QDCOUNT=1
        assertEquals(0, q[0].toInt()); assertEquals(0, q[1].toInt())
        assertEquals(0x01, q[2].toInt()) // RD bit
        assertEquals(0, q[3].toInt() and 0x0f)
        assertEquals(0, q[4].toInt()); assertEquals(1, q[5].toInt()) // QDCOUNT=1
        // qname: 6.253.202.34.in-addr.arpa (octets REVERSED), then root,
        // then QTYPE=12 (PTR), QCLASS=1 (IN)
        val tail = String(q, 12, q.size - 12, Charsets.US_ASCII)
        val expectedTail = "\u00016\u00001253\u00013\u0001202\u00013\u000134" +
            "\u0007in-addr\u0004arpa\u0000\u0000\u000c\u0000\u0001"
        // build it the readable way: length-prefixed labels
        val expected = buildString {
            for (label in listOf("6", "253", "202", "34")) {
                append(label.length.toChar()); append(label)
            }
            append(7.toChar()); append("in-addr")
            append(4.toChar()); append("arpa")
            append(0.toChar())
            append(0.toChar()); append(12.toChar()) // QTYPE=12
            append(0.toChar()); append(1.toChar())  // QCLASS=1
        }
        assertEquals(expected, tail)
    }

    @Test
    fun `queryFor rejects non-v4`() {
        assertNull(RawPtr.queryFor("2606:4700:4700::1111"))
        assertNull(RawPtr.queryFor("not.an.ip"))
        assertNull(RawPtr.queryFor("999.1.1.1"))
        assertNull(RawPtr.queryFor("1.2.3"))
    }

    // ---- parsePtr: answer decoding ----

    private fun reply(rcode: Int, ancount: Int, answer: ByteArray? = null): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        out.write(byteArrayOf(0, 0, 0x81.toByte(), rcode.toByte(), 0, 1, (ancount shr 8).toByte(), ancount.toByte(), 0, 0, 0, 0))
        // question: 6.253.202.34.in-addr.arpa PTR IN
        // question qname for 34.202.253.6, REVERSED: 6.253.202.34 —
        // length-prefixed labels: 01'6' 03'253' 03'202' 02'34' 07'in-addr'
        // 04'arpa' 00 — 27 bytes total (matches qnameSize below)
        val qname = byteArrayOf(1, '6'.code.toByte(), 3, '2'.code.toByte(), '5'.code.toByte(), '3'.code.toByte(), 3, '2'.code.toByte(), '0'.code.toByte(), '2'.code.toByte(), 2, '3'.code.toByte(), '4'.code.toByte(), 7) +
            "in-addr".toByteArray() + byteArrayOf(4) + "arpa".toByteArray() + byteArrayOf(0) +
            byteArrayOf(0, 12, 0, 1)
        out.write(qname)
        if (answer != null) out.write(answer)
        return out.toByteArray()
    }

    private fun ptrAnswer(name: String): ByteArray {
        // Realistic PTR answer: OWNER = compression pointer to the
        // question qname (offset 12); RDLEN = 2; RDATA = compression
        // pointer to the TARGET name stored inline AFTER the answer
        // (this is how resolvers emit PTR when the target name has not
        // been seen earlier in the packet — the name rides in the
        // additional section or right after the record).
        // Layout: [owner(2)][type(2)][class(2)][ttl(4)][rdlen(2)][ptr(2)]
        // [inline target name]
        val labels = name.split('.')
        val inline = java.io.ByteArrayOutputStream()
        for (l in labels) {
            inline.write(l.length); inline.write(l.toByteArray(Charsets.US_ASCII))
        }
        inline.write(0)
        val inlineBytes = inline.toByteArray()
        // inline name offset: header(12) + question(qname 27 + qtype/qclass 4)
        // + answer fixed part (owner 2 + type 2 + class 2 + ttl 4 + rdlen 2
        // + rdata-ptr 2)
        val targetOffset = 12 + qnameSize + 4 + (2 + 2 + 2 + 4 + 2 + 2)
        val out = java.io.ByteArrayOutputStream()
        out.write(byteArrayOf(0xc0.toByte(), 12)) // owner -> question name
        out.write(byteArrayOf(0, 12, 0, 1, 0, 0, 0, 60)) // TYPE=PTR CLASS=IN TTL=60
        out.write(byteArrayOf(0, 2)) // RDLEN=2: rdata is a single pointer
        out.write(byteArrayOf(0xc0.toByte(), (targetOffset and 0xff).toByte())) // rdata
        out.write(inlineBytes) // the pointed-to target name
        return out.toByteArray()
    }

    // the question section of the fixture (kept in sync with reply())
    private val qnameSize = 27

    @Test
    fun `parsePtr decodes a PTR answer through the compression pointer`() {
        val buf = reply(0, 1, ptrAnswer("ec2-34-202-253-6.compute-1.amazonaws.com"))
        val name = RawPtr.parsePtr(buf, buf.size)
        assertEquals("ec2-34-202-253-6.compute-1.amazonaws.com", name)
    }

    @Test
    fun `parsePtr maps NXDOMAIN`() {
        val buf = reply(3, 0)
        assertEquals("NXDOMAIN", RawPtr.parsePtr(buf, buf.size))
    }

    @Test
    fun `parsePtr maps NOERROR with zero answers to NXDOMAIN`() {
        // NODATA: the zone exists but this name has no PTR
        val buf = reply(0, 0)
        assertEquals("NXDOMAIN", RawPtr.parsePtr(buf, buf.size))
    }

    @Test
    fun `parsePtr rejects short packets`() {
        assertEquals("", RawPtr.parsePtr(ByteArray(5), 5))
    }

    @Test
    fun `parsePtr rejects non-PTR answer`() {
        val buf = reply(0, 1, byteArrayOf(0xc0.toByte(), 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4))
        assertEquals("", RawPtr.parsePtr(buf, buf.size)) // A record, not PTR
    }

    // ---- IpUtil.isLocalDst ----

    @Test
    fun `local dsts classified by design`() {
        for (ip in listOf(
            "10.15.241.61",   // RFC1918 10/8 (gateway)
            "192.168.1.1",    // RFC1918
            "172.16.0.9",     // RFC1918
            "172.31.255.255",
            "127.0.0.1",      // loopback
            "100.100.5.5",    // CGNAT 100.64/10
            "169.254.1.1",    // link-local
            "::1",            // v6 loopback
            "fe80::1234",     // v6 link-local
        )) {
            assertTrue("$ip should be local", IpUtil.isLocalDst(ip))
        }
    }

    @Test
    fun `public dsts are not local`() {
        for (ip in listOf(
            "34.202.253.6",   // AWS (the live-confirmed case)
            "140.82.113.26",  // github
            "1.1.1.1",
            "8.8.8.8",
            "172.32.0.1",     // just outside RFC1918
            "100.63.0.1",     // just below CGNAT
            "100.128.0.1",    // just above CGNAT
        )) {
            assertFalse("$ip should be public", IpUtil.isLocalDst(ip))
        }
    }
}

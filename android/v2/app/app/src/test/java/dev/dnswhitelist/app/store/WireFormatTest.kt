package dev.dnswhitelist.app.store

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * Stage 5 live finding: the daemon parses .sig as base64(DER) and
 * pubkey as base64(SEC1) (signed_files.rs contract, matching the python
 * daemon). The app used to write raw DER — every push was rejected with
 * ".sig not base64" and the daemon served empty. These tests pin the
 * wire contract on the app side (b64_decode parity).
 */
class WireFormatTest {

    @Test
    fun `b64 round-trips arbitrary DER-like bytes`() {
        val raw = byteArrayOf(0x0f.toByte(), 0x02, 0x21, 1, 2, 3, 0xff.toByte(), 0x7f, 0)
        val encoded = WireFormat.b64(raw)
        // no newlines, decodable, identical round-trip
        assertEquals(-1, encoded.indexOf('\n'.code.toByte()))
        assertArrayEquals(raw, WireFormat.decode(String(encoded, Charsets.ISO_8859_1)))
    }

    @Test
    fun `decode tolerates trailing whitespace like the daemon trim`() {
        val encoded = WireFormat.b64(byteArrayOf(1, 2, 3))
        assertEquals(
            byteArrayOf(1, 2, 3).toList(),
            WireFormat.decode(String(encoded, Charsets.ISO_8859_1) + "\n")!!.toList(),
        )
    }

    @Test
    fun `decode of raw DER garbage returns null`() {
        // what the daemon saw before the fix: raw DER bytes as text
        assertNull(WireFormat.decode(String(byteArrayOf(0x0f, 0x02, 0x21), Charsets.ISO_8859_1)))
    }
}

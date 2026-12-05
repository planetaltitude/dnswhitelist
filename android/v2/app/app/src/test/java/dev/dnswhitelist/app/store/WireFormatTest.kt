package dev.dnswhitelist.app.store

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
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

    // ---- format v2: algorithm-negotiated pubkey files ----

    @Test
    fun `pubkeyFileV2 carries the header, tag and base64 key`() {
        val key = ByteArray(32) { 0xAB.toByte() }
        val file = String(WireFormat.pubkeyFileV2("ed25519", key), Charsets.US_ASCII)
        assertTrue(file.startsWith("dnswhitelist pubkey v2 ed25519\n"))
        assertEquals(key.toList(), WireFormat.decode(file.lines()[1])!!.toList())
    }

    @Test
    fun `parseAlgoTag reads the tag and rejects legacy files`() {
        assertEquals(
            "mldsa65",
            WireFormat.parseAlgoTag("dnswhitelist pubkey v2 mldsa65\nAAAA\n"),
        )
        assertNull("legacy untagged file parses as null", WireFormat.parseAlgoTag("AAAA"))
        assertNull("v1 header is not v2", WireFormat.parseAlgoTag("dnswhitelist pubkey v1 (ECDSA P-256)\nAAAA"))
    }

    @Test
    fun `SigningKey spkiRawKey unwraps a real Ed25519 SPKI`() {
        // Ed25519 SPKI: 44-byte wrapper (12B header + 32B raw key)
        val raw = ByteArray(32) { (it + 1).toByte() }
        val spki = byteArrayOf(
            0x30, 0x2A,                              // SEQUENCE, 42 bytes
            0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, // OID 1.3.101.112 (Ed25519)
            0x03, 0x21, 0x00,                        // BIT STRING, 33 bytes, no pad bits
        ) + raw
        assertArrayEquals(raw, dev.dnswhitelist.app.security.SigningKey.spkiRawKey(spki))
    }

    @Test
    fun `SigningKey spkiRawKey rejects garbage`() {
        assertNull(dev.dnswhitelist.app.security.SigningKey.spkiRawKey(ByteArray(4)))
    }
}

package dev.dnswhitelist.app.store

import java.util.Base64

/**
 * The handoff wire encodings (daemon signed_files.rs contract, shared
 * with the python daemon): the .sig file holds base64(raw signature
 * bytes — DER for ECDSA-P256, fixed-length for Ed25519/ML-DSA), the
 * pubkey file is format v2:
 *   "dnswhitelist pubkey v2 <algo>\n" + base64(raw key)
 * — standard alphabet, padded, no line breaks. (Stage 5: raw DER was
 * written; the daemon rejected every push with ".sig not base64".)
 */
object WireFormat {
    const val PUBKEY_HEADER = "dnswhitelist pubkey v2 "

    fun b64(raw: ByteArray): ByteArray =
        Base64.getEncoder().encode(raw)

    fun decode(text: String): ByteArray? = runCatching {
        Base64.getDecoder().decode(text.trim())
    }.getOrNull()

    /** The format-v2 pubkey file body: header line + base64 key. */
    fun pubkeyFileV2(tag: String, keyBytes: ByteArray): ByteArray {
        val text = "dnswhitelist pubkey v2 $tag\n" +
            Base64.getEncoder().encodeToString(keyBytes) + "\n"
        return text.toByteArray(Charsets.US_ASCII)
    }

    /** The algo tag from a format-v2 pubkey file, or null (legacy). */
    fun parseAlgoTag(fileText: String): String? =
        fileText.lineSequence().firstOrNull()
            ?.takeIf { it.startsWith(PUBKEY_HEADER) }
            ?.removePrefix(PUBKEY_HEADER)
            ?.trim()
}

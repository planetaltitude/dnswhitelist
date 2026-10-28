package dev.dnswhitelist.app.store

import java.util.Base64

/**
 * The handoff wire encodings (daemon signed_files.rs contract, shared
 * with the python daemon): the .sig file holds base64(DER), the pubkey
 * file base64(SEC1) — standard alphabet, padded, no line breaks.
 * (Stage 5: raw DER was written; the daemon rejected every push with
 * ".sig not base64" and served empty.)
 */
object WireFormat {
    fun b64(raw: ByteArray): ByteArray =
        Base64.getEncoder().encode(raw)

    fun decode(text: String): ByteArray? = runCatching {
        Base64.getDecoder().decode(text.trim())
    }.getOrNull()
}

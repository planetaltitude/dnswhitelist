package dev.dnswhitelist.app.crypto

/**
 * RSA PKCS#1 v1.5 building blocks for OpenPGP-card signing.
 *
 * The OpenPGP card's PSO:CDS does the PKCS#1 v1.5 PADDING ON CARD (the
 * card expects the bare `DigestInfo` — sending a pre-padded block
 * exceeds modLen-11 and the card fails with 0x6581). So the card
 * receives [digestInfo] and returns the padded-block RSA signature —
 * exactly what the SSH wire wants raw.
 *
 * [digestWithin] is the EC adaptation: the EC slot's INTERNAL
 * AUTHENTICATE wants the RAW hash, but every caller builds the
 * RSA-shaped DigestInfo — the strip happens inside the card op's EC
 * branch, so the callers never branch on the key type.
 *
 * Ported from offlinepass (com.offlinepass.app.crypto.SshRsaPkcs1).
 */
object SshRsaPkcs1 {

    // The DigestInfo prefixes for the supported hashes (RFC 8017 §9.2 fn. 1).
    private val SHA1_PREFIX = byteArrayOf(
        0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a,
        0x05, 0x00, 0x04, 0x14.toByte())
    private val SHA256_PREFIX = byteArrayOf(
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x01, 0x05, 0x00, 0x04, 0x20)
    private val SHA384_PREFIX = byteArrayOf(
        0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x02, 0x05, 0x00, 0x04, 0x30)
    private val SHA512_PREFIX = byteArrayOf(
        0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86.toByte(), 0x48, 0x01, 0x65,
        0x03, 0x04, 0x02, 0x03, 0x05, 0x00, 0x04, 0x40.toByte())

    /** The bare `DigestInfo` — the input the OpenPGP card's PSO:CDS
     *  expects; the card pads it to the modulus size. Accepts the SSH
     *  algorithm names (JSch's "rsa-sha2-512", "ecdsa-sha2-nistp521")
     *  and the JCA names. */
    fun digestInfo(hashAlg: String, message: ByteArray): ByteArray {
        val prefix = prefixFor(hashAlg)
        return prefix + java.security.MessageDigest
            .getInstance(jcaHashName(hashAlg)).digest(message)
    }

    /** THE EC ADAPTATION: the digest embedded in a known DigestInfo.
     *  Null = an unrecognized prefix (passing a raw hash straight
     *  through would be wrong). */
    fun digestWithin(digestInfo: ByteArray): ByteArray? {
        for (prefix in listOf(SHA256_PREFIX, SHA384_PREFIX, SHA512_PREFIX, SHA1_PREFIX)) {
            if (digestInfo.size > prefix.size &&
                digestInfo.copyOfRange(0, prefix.size).contentEquals(prefix)) {
                return digestInfo.copyOfRange(prefix.size, digestInfo.size)
            }
        }
        return null
    }

    private fun prefixFor(hashAlg: String): ByteArray = when (hashAlg) {
        "rsa-sha2-512", "ecdsa-sha2-nistp521", "SHA-512" -> SHA512_PREFIX
        "ecdsa-sha2-nistp384", "SHA-384" -> SHA384_PREFIX
        "rsa-sha2-256", "ecdsa-sha2-nistp256", "SHA-256" -> SHA256_PREFIX
        "ssh-rsa", "SHA-1" -> SHA1_PREFIX
        else -> throw IllegalArgumentException("unsupported hash: $hashAlg")
    }

    private fun jcaHashName(hashAlg: String): String = when (hashAlg) {
        "rsa-sha2-512", "ecdsa-sha2-nistp521", "SHA-512" -> "SHA-512"
        "ecdsa-sha2-nistp384", "SHA-384" -> "SHA-384"
        "rsa-sha2-256", "ecdsa-sha2-nistp256", "SHA-256" -> "SHA-256"
        "ssh-rsa", "SHA-1" -> "SHA-1"
        else -> throw IllegalArgumentException("unsupported hash: $hashAlg")
    }
}

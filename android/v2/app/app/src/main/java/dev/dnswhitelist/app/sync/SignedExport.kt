package dev.dnswhitelist.app.sync

import dev.dnswhitelist.app.security.BackupCrypto
import dev.dnswhitelist.app.store.WireFormat
import org.bouncycastle.openpgp.PGPPublicKey
import dev.dnswhitelist.app.crypto.OpenPgpCardCrypto
import java.io.ByteArrayOutputStream

/**
 * The signed (+ optionally encrypted) export container — the format ALL
 * exports (logs, rulesets, backups) carry by default, and the import
 * path verifies:
 *
 * ```
 * DNSWLEXPORT1\n
 * signer-alg: <handoff tag>          (rsa2048-pss / rsa4096-pss / ecdsa-p256 / mldsa87)
 * signer-pubkey: <base64 raw key>    (the signer's public key — self-describing:
 *                                     any device verifies without a prior pin)
 * signature: <base64>                (the screenlock key over le64(1)||content —
 *                                     the same wire semantics as the handoff
 *                                     files, version 1)
 * \n
 * <content bytes to EOF>             (binary-safe: the backup zip rides it)
 * ```
 *
 * When the "encrypt log file" enrollment is on, the WHOLE bundle is
 * OpenPGP-encrypted to EVERY enrolled recipient (one PKESK per YubiKey
 * — any one card opens the export), ASCII-armored:
 * `-----BEGIN PGP MESSAGE-----`. The import path detects the armature,
 * decrypts via the plugged card (the card's own PIN/touch is the only
 * interaction — no app-level prompt), then verifies the signature
 * against the EMBEDDED pubkey before the content reaches any importer.
 *
 * The signing lambda is injected — the Gatekeeper ceremony wraps it at
 * the call sites (SigningKey.sign refuses without a fresh screenlock
 * auth; the prompt precedes the call).
 */
object SignedExport {

    private val MAGIC = "DNSWLEXPORT1\n".toByteArray(Charsets.US_ASCII)
    /** The wire version the signature rides (le64-prefixed). */
    const val VERSION: Long = 1

    /** The PGP armature an encrypted export starts with. */
    const val PGP_ARMOR_BEGIN = "-----BEGIN PGP MESSAGE-----"

    /** Builds the signed container around [content]. */
    fun build(
        content: ByteArray,
        signerTag: String,
        signerPubRaw: ByteArray,
        sign: (ByteArray) -> ByteArray,
    ): ByteArray {
        val message = messageFor(content)
        val sig = sign(message)
        val header = buildString {
            append("signer-alg: ").append(signerTag).append('\n')
            append("signer-pubkey: ").append(WireFormat.b64(signerPubRaw).toString(Charsets.US_ASCII)).append('\n')
            append("signature: ").append(WireFormat.b64(sig).toString(Charsets.US_ASCII)).append('\n')
        }
        val out = ByteArrayOutputStream()
        out.write(MAGIC)
        out.write(header.toByteArray(Charsets.US_ASCII))
        out.write('\n'.code)
        out.write(content)
        return out.toByteArray()
    }

    private fun messageFor(content: ByteArray): ByteArray {
        val message = ByteArray(8 + content.size)
        var v = VERSION
        for (i in 0 until 8) {
            message[i] = (v and 0xFF).toByte()
            v = v ushr 8
        }
        content.copyInto(message, 8)
        return message
    }

    /** TRUE when [bytes] is an OpenPGP-encrypted export (the armored
     *  armature) — the import path decrypts before unwrapping. */
    fun isEncrypted(bytes: ByteArray): Boolean =
        bytes.size > PGP_ARMOR_BEGIN.length &&
            bytes.copyOfRange(0, PGP_ARMOR_BEGIN.length)
                .toString(Charsets.US_ASCII) == PGP_ARMOR_BEGIN

    /** TRUE when [bytes] parses as a signed export container. */
    fun isContainer(bytes: ByteArray): Boolean =
        bytes.size > MAGIC.size &&
            bytes.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)

    /** The unwrapped, verified content — or [VerificationFailure] naming
     *  exactly why the container was refused (a tampered import must
     *  never reach the importers). */
    @Throws(VerificationFailure::class)
    fun verifyAndExtract(bytes: ByteArray): ByteArray {
        if (!isContainer(bytes)) {
            throw VerificationFailure("not a dnswhitelist export (no container header)")
        }
        val headerEnd = indexOfHeaderEnd(bytes)
            ?: throw VerificationFailure("malformed export (no header terminator)")
        val header = String(bytes, MAGIC.size, headerEnd - MAGIC.size, Charsets.US_ASCII)
        // headerEnd = the first '\n' of the "\n\n" terminator — the
        // content starts after BOTH newlines (the header's last line
        // already ends with one)
        val content = bytes.copyOfRange(headerEnd + 2, bytes.size)
        val alg = headerLine(header, "signer-alg")
            ?: throw VerificationFailure("the export names no signer algorithm")
        val pubB64 = headerLine(header, "signer-pubkey")
            ?: throw VerificationFailure("the export carries no signer pubkey")
        val sigB64 = headerLine(header, "signature")
            ?: throw VerificationFailure("the export carries no signature")
        val pubRaw = WireFormat.decode(pubB64)
            ?: throw VerificationFailure("the signer pubkey is not base64")
        val sig = WireFormat.decode(sigB64)
            ?: throw VerificationFailure("the signature is not base64")
        val ok = BackupCrypto.verify(BackupCrypto.BackupPubkey(alg, pubRaw), messageFor(content), sig)
        if (!ok) {
            throw VerificationFailure(
                "the export signature FAILED verification — the file is corrupt " +
                    "or not signed by the claimed device")
        }
        return content
    }

    private fun indexOfHeaderEnd(bytes: ByteArray): Int? {
        // the header ends at the first "\n\n" after the magic
        for (i in MAGIC.size until bytes.size - 1) {
            if (bytes[i] == '\n'.code.toByte() && bytes[i + 1] == '\n'.code.toByte()) return i
        }
        return null
    }

    private fun headerLine(header: String, key: String): String? =
        header.lineSequence().firstOrNull { it.startsWith("$key: ") }?.substring("$key: ".length)

    /** Wraps the signed bundle in OpenPGP armor encrypted to EVERY
     *  enrolled recipient (the multi-YubiKey requirement — any one card
     *  opens the export). */
    fun encryptToRecipients(bundle: ByteArray, filename: String, recipients: List<PGPPublicKey>): ByteArray {
        val binary = OpenPgpCardCrypto.encryptToBytes(bundle, filename, recipients)
        val out = ByteArrayOutputStream()
        org.bouncycastle.bcpg.ArmoredOutputStream(out).use { armor -> armor.write(binary) }
        return out.toByteArray()
    }

    /** A refused import — the message goes to the user verbatim. */
    class VerificationFailure(message: String) : Exception(message)
}

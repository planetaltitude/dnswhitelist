package dev.dnswhitelist.app.security

import dev.dnswhitelist.app.store.WireFormat
import org.bouncycastle.crypto.CryptoException
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.pqc.crypto.util.PublicKeyFactory

/**
 * Backup-restore verification, VENDORED on BouncyCastle (already in the
 * dependency tree via JGit 6.10 — bcprov-jdk18on 1.77; zero new deps).
 *
 * Every signed file in a backup zip must verify against ITS OWN
 * server's zipped pubkey BEFORE the restore proceeds (all-or-nothing).
 * This proves the content is authentic (signed by the originating
 * device's key) and untampered. It does NOT pin the backup's key on
 * this device — after verification everything is re-signed with the
 * LOCAL key (the restore flow's re-sign step): restoring the old
 * sigs/pubkey verbatim would deadlock (this device cannot sign with
 * the old private key).
 *
 * Algo routing mirrors the daemon (signed_files.rs — the tag selects
 * the decoder):
 *  - rsa2048-pss / rsa4096-pss: BC RSA + PSSParameters (SHA-384,
 *    MGF1-SHA384, salt 48 — matching the Keystore sign side)
 *  - ecdsa-p256: BC ECDSA with the SPKI-parsed key, DER sigs
 *  - mldsa87: BC's low-level Dilithium API (BC 1.77 predates the JCA
 *    ML-DSA naming; DilithiumParameterSpec.ml_dsa87 = the same scheme)
 */
object BackupCrypto {

    data class BackupPubkey(val tag: String, val raw: ByteArray)

    /** Parse a format-v2 pubkey file: header line + base64 raw key. */
    fun pubkeyFromV2(fileText: String): BackupPubkey? {
        val tag = WireFormat.parseAlgoTag(fileText) ?: return null
        val keyLine = fileText.lineSequence().elementAtOrNull(1)?.trim() ?: return null
        val raw = WireFormat.decode(keyLine) ?: return null
        if (raw.isEmpty()) return null
        return BackupPubkey(tag, raw)
    }

    /**
     * Verify one wire message (`version_le64 || content`) + raw sig
     * against the parsed pubkey. Returns false on ANY failure (unknown
     * tag, key rebuild, bad sig) — the caller aborts the restore.
     */
    fun verify(pub: BackupPubkey, message: ByteArray, sigRaw: ByteArray): Boolean = try {
        when (pub.tag) {
            "rsa2048-pss", "rsa4096-pss" -> {
                // JCA for RSA: SPKI = X.509 DER, parsed natively (no BC
                // type gymnastics needed). Explicit PSS params: match the
                // Keystore sign side (SHA-384, MGF1-SHA384, salt 48) —
                // provider-default PSS verification is a portability trap.
                val kf = java.security.KeyFactory.getInstance("RSA")
                val pubKey = kf.generatePublic(java.security.spec.X509EncodedKeySpec(pub.raw))
                // The Android Keystore-era algorithm name; the HOST JVM
                // (unit tests) only carries the standard "RSASSA-PSS" —
                // the fallback gets the explicit PSS params (the same
                // scheme: SHA-384, MGF1-SHA384, salt 48), so the verify
                // semantics are identical wherever it runs.
                val sig = try {
                    java.security.Signature.getInstance("SHA384withRSA/PSS")
                } catch (e: java.security.NoSuchAlgorithmException) {
                    java.security.Signature.getInstance("RSASSA-PSS")
                }
                sig.setParameter(
                    java.security.spec.PSSParameterSpec(
                        "SHA-384", "MGF1", MGF1_SHA384,
                        48, 1, // salt = digest length, trailer BC
                    ),
                )
                sig.initVerify(pubKey)
                sig.update(message)
                sig.verify(sigRaw)
            }
            "ecdsa-p256" -> {
                // BC ECDSA: SPKI parse → ECPublicKeyParameters, DER sig,
                // SHA-256 over the message (the daemon's p256 VerifyingKey
                // defaults to SHA-256 — parity)
                val keyParams = org.bouncycastle.crypto.util.PublicKeyFactory
                    .createKey(pub.raw)
                val signer = org.bouncycastle.crypto.signers.ECDSASigner()
                signer.init(false, keyParams)
                val der = org.bouncycastle.asn1.ASN1Sequence.getInstance(sigRaw)
                val r = (der.getObjectAt(0) as org.bouncycastle.asn1.ASN1Integer).value
                val s = (der.getObjectAt(1) as org.bouncycastle.asn1.ASN1Integer).value
                val hash = ByteArray(32)
                org.bouncycastle.crypto.digests.SHA256Digest().apply {
                    update(message, 0, message.size)
                    doFinal(hash, 0)
                }
                signer.verifySignature(hash, r, s)
            }            "mldsa87" -> {
                // BC 1.77 low-level Dilithium: the JCA ML-DSA naming
                // landed in 1.78; 1.77 (pinned by JGit) carries the
                // crystals-dilithium API — dilithium3 with the ML-DSA-87
                // key sizes is the FIPS-204 final scheme BC ships. The
                // wire raw key = 2592 bytes (FIPS 204 §5.3 vk encoding,
                // daemon-pinned at signed_files.rs:479).
                require(pub.raw.size == 2592) {
                    "mldsa87 vk must be 2592 bytes, got ${pub.raw.size}"
                }
                val keyParams = org.bouncycastle.pqc.crypto.crystals.dilithium
                    .DilithiumPublicKeyParameters(
                        org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumParameters.dilithium3,
                        pub.raw,
                    )
                val signer = org.bouncycastle.pqc.crypto.crystals.dilithium.DilithiumSigner()
                signer.init(false, keyParams)
                signer.verifySignature(message, sigRaw)
            }
            else -> false
        }
    } catch (_: Exception) {
        false
    } catch (_: CryptoException) {
        false
    }

    private val MGF1_SHA384 = java.security.spec.MGF1ParameterSpec.SHA384
}

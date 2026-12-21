package dev.dnswhitelist.app.sync

import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyConverter
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import dev.dnswhitelist.app.crypto.OpenPgpCardCrypto
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.PSSParameterSpec
import java.util.Date

/**
 * The signed export container's JVM tests: the build/verify round-trip
 * (the SAME RSA-PSS params the hardware Keystore key uses — SHA-384,
 * MGF1-SHA384, salt 48, verified by BackupCrypto's PSS path), the
 * tamper refusal, the OpenPGP encryption to MULTIPLE recipients with
 * the card-seam decrypt (the multi-YubiKey flow end-to-end minus the
 * card), and the legacy-plaintext pass-through.
 */
class SignedExportTest {

    /** The Keystore-equivalent RSA signer: PSS(SHA-384, MGF1-SHA384,
     *  salt 48) — the same params BackupCrypto.verify's rsa-pss path
     *  expects, so the round-trip proves the exact wire semantics. */
    private class PssSigner {
        val kpg = KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048, SecureRandom())
        }
        val jca = kpg.generateKeyPair()
        val pubRaw = jca.public.encoded // the full SPKI (BackupCrypto's RSA path)
        val algTag = "rsa2048-pss"

        fun sign(message: ByteArray): ByteArray {
            // The device name is "SHA384withRSA/PSS" (Android Keystore);
            // the host JVM's name is "SHA384withRSAandMGF1" — the params
            // are explicit either way (the exact wire semantics)
            val sig = try {
                Signature.getInstance("SHA384withRSA/PSS")
            } catch (e: java.security.NoSuchAlgorithmException) {
                try {
                    Signature.getInstance("SHA384withRSAandMGF1")
                } catch (e2: java.security.NoSuchAlgorithmException) {
                    // the standard JCA name — the explicit params carry
                    // the exact scheme (SHA-384, MGF1-SHA384, salt 48)
                    Signature.getInstance("RSASSA-PSS")
                }
            }
            sig.setParameter(pssSpec())
            sig.initSign(jca.private)
            sig.update(message)
            return sig.sign()
        }
    }

    companion object {
        private fun pssSpec(): PSSParameterSpec =
            PSSParameterSpec("SHA-384", "MGF1",
                java.security.spec.MGF1ParameterSpec.SHA384, 48, 1)
    }

    private fun signer(): PssSigner = PssSigner()

    private class SigAdapter(private val s: PssSigner) : (ByteArray) -> ByteArray {
        override fun invoke(message: ByteArray): ByteArray = s.sign(message)
    }

    private class RsaCard {
        val kpg = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, SecureRandom()) }
        val jca = kpg.generateKeyPair()
        val key: PGPPublicKey = JcaPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, jca, Date()).publicKey

        /** The PSO:DEC stand-in: raw RSA → the PKCS#1 type-2 block. */
        fun decrypt(mpiValue: ByteArray): ByteArray {
            val cipher = javax.crypto.Cipher.getInstance("RSA/ECB/NoPadding")
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE, jca.private)
            val raw = cipher.doFinal(mpiValue)
            val block = ByteArray(256)
            raw.copyInto(block, 256 - raw.size)
            return block
        }
    }

    @Test
    fun build_verify_roundTrip() {
        val s = signer()
        val content = "the export payload \u0000 binary-safe".toByteArray(Charsets.ISO_8859_1)
        val bundle = SignedExport.build(content, s.algTag, s.pubRaw, SigAdapter(s))
        assertTrue(SignedExport.isContainer(bundle))
        assertFalse(SignedExport.isEncrypted(bundle))
        assertArrayEquals(content, SignedExport.verifyAndExtract(bundle))
    }

    @Test
    fun verify_tamperedContent_refused() {
        val s = signer()
        val bundle = SignedExport.build("integrity".toByteArray(), s.algTag, s.pubRaw, SigAdapter(s))
        val tampered = bundle.copyOf().also { it[bundle.size - 1] = (it[bundle.size - 1] + 1).toByte() }
        try {
            SignedExport.verifyAndExtract(tampered)
            throw AssertionError("a tampered export must be refused")
        } catch (e: SignedExport.VerificationFailure) {
            assertTrue(e.message!!.contains("FAILED"))
        }
    }

    @Test
    fun verify_wrongSignerKey_refused() {
        val s = signer()
        val other = signer()
        val bundle = SignedExport.build("x".toByteArray(), s.algTag, other.pubRaw, SigAdapter(s))
        try {
            SignedExport.verifyAndExtract(bundle)
            throw AssertionError("a pubkey/signature mismatch must be refused")
        } catch (e: SignedExport.VerificationFailure) {
            assertTrue(e.message!!.contains("FAILED"))
        }
    }

    @Test
    fun notAContainer_refused() {
        try {
            SignedExport.verifyAndExtract("plain text import".toByteArray())
            throw AssertionError("plain text must be refused by verifyAndExtract")
        } catch (e: SignedExport.VerificationFailure) {
            assertTrue(e.message!!.contains("not a dnswhitelist export"))
        }
    }

    @Test
    fun encrypt_multiRecipients_cardDecrypt_roundTrip() {
        val s = signer()
        val content = "logs to sync".toByteArray(Charsets.UTF_8)
        val bundle = SignedExport.build(content, s.algTag, s.pubRaw, SigAdapter(s))
        val card = RsaCard()
        val other = RsaCard()
        val encrypted = SignedExport.encryptToRecipients(
            bundle, "logs.txt", listOf(card.key, other.key))

        assertTrue(SignedExport.isEncrypted(encrypted))
        // THE IMPORT PATH: the plugged card (one of the recipients)
        // decrypts via the card seam, then the container verifies
        val plain = OpenPgpCardCrypto.decrypt(
            encrypted,
            preferredCardKeyIds = longArrayOf(card.key.keyID),
            cardDecrypt = { mpi -> card.decrypt(mpi) })
        assertArrayEquals(bundle, plain)
        assertArrayEquals(content, SignedExport.verifyAndExtract(plain))
    }

    @Test
    fun encrypt_softwareDecryptor_roundTrip() {
        val s = signer()
        val bundle = SignedExport.build("ruleset".toByteArray(), s.algTag, s.pubRaw, SigAdapter(s))
        val cardA = RsaCard()
        val cardB = RsaCard()
        val encrypted = SignedExport.encryptToRecipients(
            bundle, "r.txt", listOf(cardA.key, cardB.key))
        val privKey: PGPPrivateKey = BcPGPKeyConverter().getPGPPrivateKey(
            cardB.key,
            org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters(
                (cardB.jca.private as java.security.interfaces.RSAPrivateCrtKey).modulus,
                (cardB.jca.private as java.security.interfaces.RSAPrivateCrtKey).publicExponent,
                (cardB.jca.private as java.security.interfaces.RSAPrivateCrtKey).privateExponent,
                (cardB.jca.private as java.security.interfaces.RSAPrivateCrtKey).primeP,
                (cardB.jca.private as java.security.interfaces.RSAPrivateCrtKey).primeQ,
                (cardB.jca.private as java.security.interfaces.RSAPrivateCrtKey).primeExponentP,
                (cardB.jca.private as java.security.interfaces.RSAPrivateCrtKey).primeExponentQ,
                (cardB.jca.private as java.security.interfaces.RSAPrivateCrtKey).crtCoefficient))
        val plain = OpenPgpCardCrypto.decrypt(encrypted, cardDecrypt = { throw java.io.IOException("no card") },
            softwareDecryptors = mapOf(cardB.key.keyID to
                org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory(privKey)))
        // the decrypt recovers the SIGNED BUNDLE; the container verifies
        // back to the content
        assertArrayEquals(bundle, plain)
        assertArrayEquals("ruleset".toByteArray(), SignedExport.verifyAndExtract(plain))
    }

}

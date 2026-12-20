package dev.dnswhitelist.app.crypto

import org.bouncycastle.bcpg.ArmoredOutputStream
import org.bouncycastle.bcpg.BCPGOutputStream
import org.bouncycastle.bcpg.HashAlgorithmTags
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.crypto.params.AsymmetricKeyParameter
import org.bouncycastle.crypto.params.RSAPrivateCrtKeyParameters
import org.bouncycastle.openpgp.PGPPrivateKey
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPSignature
import org.bouncycastle.openpgp.PGPSignatureGenerator
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPContentSignerBuilder
import org.bouncycastle.openpgp.operator.bc.BcPGPKeyConverter
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyDataDecryptorFactory
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.SecureRandom
import javax.crypto.Cipher

/**
 * The sync crypto core's JVM tests: the multi-recipient envelope, the
 * card seam (a software RSA stand-in for PSO:DEC), the type-2 strip,
 * the recipient-ring parse, and the ECDH packet construction — the
 * exact machinery the exports/imports and the YubiKey decrypt ride.
 * No Android, no card: the cardDecrypt lambda is the software RSA op,
 * and the private keys ride BcPGPKeyConverter (the same conversion
 * BcPublicKeyDataDecryptorFactory consumes).
 */
class OpenPgpCryptoTest {

    /** A test RSA "card": an OpenPGP keypair whose private half answers
     *  the cardDecrypt contract (the raw RSA result over the MPI value —
     *  the full PKCS#1 type-2 block, exactly the classic card's shape). */
    private class SoftwareCard {
        val jca: KeyPair = run {
            val kpg = KeyPairGenerator.getInstance("RSA")
            kpg.initialize(2048, SecureRandom())
            kpg.generateKeyPair()
        }
        val keyPair: org.bouncycastle.openpgp.PGPKeyPair =
            JcaPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, jca, java.util.Date())
        val publicKey: PGPPublicKey get() = keyPair.publicKey
        val keyId: Long get() = publicKey.keyID

        /** The BC private parameters — the shape BcPGPKeyConverter and
         *  BcPublicKeyDataDecryptorFactory consume. */
        fun bcPrivate(): AsymmetricKeyParameter {
            val k = jca.private as java.security.interfaces.RSAPrivateCrtKey
            return RSAPrivateCrtKeyParameters(
                k.modulus, k.publicExponent, k.privateExponent,
                k.primeP, k.primeQ, k.primeExponentP, k.primeExponentQ, k.crtCoefficient)
        }

        val privateKey: PGPPrivateKey =
            BcPGPKeyConverter().getPGPPrivateKey(publicKey, bcPrivate())

        /** PSO:DEC stand-in: the raw RSA private op over the ciphertext
         *  value → the PKCS#1 type-2 block (00 02 PS 00 M), zero-padded
         *  to the modulus length (the classic card's response shape). */
        fun decrypt(mpiValue: ByteArray): ByteArray {
            val cipher = Cipher.getInstance("RSA/ECB/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, jca.private)
            val raw = cipher.doFinal(mpiValue)
            val modulusLen = (publicKey.bitStrength + 7) / 8
            val block = ByteArray(modulusLen)
            raw.copyInto(block, modulusLen - raw.size)
            return block
        }
    }

    private fun softwareDecryptor(card: SoftwareCard): org.bouncycastle.openpgp.operator.PublicKeyDataDecryptorFactory =
        BcPublicKeyDataDecryptorFactory(card.privateKey)

    // ── the type-2 strip ────────────────────────────────────────────

    @Test
    fun stripType2_fullBlock() {
        // 00 02 PS 00 M — the byte-preserving (card APDU) shape
        val m = byteArrayOf(1, 2, 3, 4, 5)
        val block = byteArrayOf(0x00, 0x02) + byteArrayOf(9, 9, 9) + byteArrayOf(0x00) + m
        assertArrayEquals(m, OpenPgpSeipd.stripType2(block))
    }

    @Test
    fun stripType2_alreadyStripped() {
        // 02 PS 00 M — the BigInteger-based shape (the leading 00 gone)
        val m = byteArrayOf(7, 8, 9, 10)
        val block = byteArrayOf(0x02) + byteArrayOf(1, 1) + byteArrayOf(0x00) + m
        assertArrayEquals(m, OpenPgpSeipd.stripType2(block))
    }

    @Test(expected = IllegalArgumentException::class)
    fun stripType2_rejectsGarbage() {
        OpenPgpSeipd.stripType2(byteArrayOf(0x00, 0x00, 1, 2, 3))
    }

    // ── the multi-recipient envelope ────────────────────────────────

    @Test
    fun encrypt_twoRecipients_softwareDecryptOpensEither() {
        val cardA = SoftwareCard()
        val cardB = SoftwareCard()
        val plain = ("the export bundle bytes \u0000 with binary \u0001")
            .toByteArray(Charsets.ISO_8859_1)
        val msg = OpenPgpCardCrypto.encryptToBytes(
            plain, "export.txt", listOf(cardA.publicKey, cardB.publicKey))

        // The PKESK pre-check sees BOTH recipients
        val ids = OpenPgpCardCrypto.pkeskKeyIds(msg)
        assertEquals(2, ids.size)
        assertTrue(ids.contains(cardA.keyId) && ids.contains(cardB.keyId))

        // Either recipient's software decryptor opens the message
        val noCard = { _: ByteArray -> throw java.io.IOException("no card") }
        val outA = OpenPgpCardCrypto.decrypt(msg, cardDecrypt = noCard,
            softwareDecryptors = mapOf(cardA.keyId to softwareDecryptor(cardA)))
        assertArrayEquals(plain, outA)
        val outB = OpenPgpCardCrypto.decrypt(msg, cardDecrypt = noCard,
            softwareDecryptors = mapOf(cardB.keyId to softwareDecryptor(cardB)))
        assertArrayEquals(plain, outB)
    }

    @Test
    fun encrypt_cardSeamDecrypt_multiRecipientOneCardOp() {
        val card = SoftwareCard()
        val other = SoftwareCard()
        val plain = "multi-recipient export".toByteArray(Charsets.UTF_8)
        val msg = OpenPgpCardCrypto.encryptToBytes(
            plain, "export.txt", listOf(other.publicKey, card.publicKey))

        // The CARD path: the card seam answers its own PKESK (preferred
        // first — one op); the other recipient's PKESK is never touched.
        var cardOps = 0
        val out = OpenPgpCardCrypto.decrypt(
            msg,
            preferredCardKeyIds = longArrayOf(card.keyId),
            cardDecrypt = { mpi ->
                cardOps++
                card.decrypt(mpi)
            })
        assertArrayEquals(plain, out)
        assertEquals("the card op must run exactly once (its PKESK dispatches first)", 1, cardOps)
    }

    @Test
    fun decrypt_wrongCardOnly_failsCleanly() {
        val card = SoftwareCard()
        val stranger = SoftwareCard()
        val msg = OpenPgpCardCrypto.encryptToBytes(
            "secret".toByteArray(), "e.txt", listOf(stranger.publicKey))
        try {
            OpenPgpCardCrypto.decrypt(msg, preferredCardKeyIds = longArrayOf(card.keyId),
                cardDecrypt = { card.decrypt(it) })
            throw AssertionError("a non-recipient card must not open the message")
        } catch (e: org.bouncycastle.openpgp.PGPException) {
            assertTrue(e.message!!.contains("none of"))
        }
    }

    @Test
    fun decrypt_tamperedMessage_failsOnMdc() {
        val card = SoftwareCard()
        val msg = OpenPgpCardCrypto.encryptToBytes(
            "integrity".toByteArray(), "e.txt", listOf(card.publicKey))
        val tampered = msg.copyOf().also { it[msg.size - 3] = (it[msg.size - 3] + 1).toByte() }
        try {
            OpenPgpCardCrypto.decrypt(tampered, preferredCardKeyIds = longArrayOf(card.keyId),
                cardDecrypt = { card.decrypt(it) })
            throw AssertionError("the MDC must fail on tampered bytes")
        } catch (e: org.bouncycastle.openpgp.PGPException) {
            // The tamper surfaced (the MDC verdict or the CFB corruption)
        }
    }

    // ── the recipient ring parse ────────────────────────────────────

    @Test
    fun loadRecipientKeys_picksTheEncryptionSubkey() {
        // A sign-capable primary + an encryption-capable subkey (the
        // [CE]-shape trap: an ALGORITHM-based filter would pick the RSA
        // primary, whose flags forbid encryption)
        val primary = SoftwareCard()
        val subkey = SoftwareCard()
        val armored = signedRing(primary, flags = 0x02, subkey, subkeyFlags = 0x0C)
        val keys = OpenPgpCardCrypto.loadRecipientKeys(armored.toByteArray(Charsets.ISO_8859_1))
        assertEquals(1, keys.size)
        assertEquals(subkey.keyId, keys[0].keyID)
    }

    @Test
    fun loadRecipientKeys_flaglessRing_fallsBackToAlgorithm() {
        // The card-constructed bare keys carry no flags — the RFC default
        val card = SoftwareCard()
        val armored = OpenPgpCardCrypto.armoredKey(card.publicKey)
        val keys = OpenPgpCardCrypto.loadRecipientKeys(armored.toByteArray(Charsets.ISO_8859_1))
        assertEquals(1, keys.size)
        assertEquals(card.keyId, keys[0].keyID)
    }

    @Test
    fun loadRecipientKeys_signOnlyRing_refused() {
        val primary = SoftwareCard()
        val subkey = SoftwareCard()
        // BOTH keys carry sign-only flags — sealing would produce PKESKs
        // nothing can open; the parse refuses by name
        val armored = signedRing(primary, flags = 0x02, subkey, subkeyFlags = 0x02)
        try {
            OpenPgpCardCrypto.loadRecipientKeys(armored.toByteArray(Charsets.ISO_8859_1))
            throw AssertionError("a sign-only ring must be refused")
        } catch (e: org.bouncycastle.openpgp.PGPException) {
            assertTrue(e.message!!.contains("no encryption capability"))
        }
    }

    /** A minimal armored ring with KEY-FLAGS subpackets: the primary
     *  carries [flags], the subkey [subkeyFlags]. The subkey is written
     *  as a real PublicSubkeyPacket (tag 14) — a packet-constructed
     *  PGPPublicKey is master-shaped (tag 6), and a tag-6 packet would
     *  start a SECOND ring, hiding the subkey from the parse. The
     *  signatures are self-made; the flags parse reads the subpackets,
     *  nothing verifies the sigs here. */
    private fun signedRing(
        primary: SoftwareCard, flags: Int,
        subkey: SoftwareCard, subkeyFlags: Int,
    ): String {
        val out = ByteArrayOutputStream()
        ArmoredOutputStream(out).use { armor ->
            val bcOut = BCPGOutputStream(armor)
            bcOut.write(primary.publicKey.encoded)
            keySig(bcOut, primary, PGPSignature.DIRECT_KEY, flags, target = primary)
            bcOut.writePacket(org.bouncycastle.bcpg.PublicSubkeyPacket(
                subkey.publicKey.publicKeyPacket!!.algorithm,
                subkey.publicKey.creationTime,
                subkey.publicKey.publicKeyPacket!!.key!!))
            keySig(bcOut, primary, PGPSignature.SUBKEY_BINDING, subkeyFlags, target = subkey)
        }
        return out.toString(Charsets.ISO_8859_1.name())
    }

    /** One signature packet (DIRECT_KEY over the primary, or
     *  SUBKEY_BINDING over the subkey), carrying KEY FLAGS [flags]. */
    private fun keySig(
        out: BCPGOutputStream,
        signer: SoftwareCard,
        type: Int,
        flags: Int,
        target: SoftwareCard,
    ) {
        val spGen = PGPSignatureSubpacketGenerator()
        spGen.setKeyFlags(false, flags)
        val sigGen = PGPSignatureGenerator(BcPGPContentSignerBuilder(PublicKeyAlgorithmTags.RSA_GENERAL, HashAlgorithmTags.SHA256))
        sigGen.init(type, signer.privateKey)
        sigGen.setHashedSubpackets(spGen.generate())
        sigGen.update(target.publicKey.publicKeyPacket?.encoded ?: target.publicKey.encoded)
        sigGen.generate().encode(out)
    }

    // ── the ECDH recipient packet ───────────────────────────────────

    @Test
    fun recipientKeyFromEc_roundTripThroughTheEnvelope() {
        // An ECDH (nistp256) recipient built the same way the card
        // enrollment builds it — the curve's DER OID, the SEC1 point,
        // gpg's curve KDF params (SHA-256/AES-128) — then the full
        // envelope round-trip through a software ECDH decryptor.
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(java.security.spec.ECGenParameterSpec("secp256r1"), SecureRandom())
        val jca = kpg.generateKeyPair()
        val spec = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("secp256r1")
        val ecPriv = jca.private as java.security.interfaces.ECPrivateKey
        val ecPub = jca.public as java.security.interfaces.ECPublicKey
        val point = spec.curve.createPoint(ecPub.w.affineX, ecPub.w.affineY)
        val encodedPoint = point.getEncoded(false)

        val pub = OpenPgpCardCrypto.recipientKeyFromEc(
            "1.2.840.10045.3.1.7",
            encodedPoint,
            creationSecs = 1767000000,
            hashAlg = HashAlgorithmTags.SHA256,
            symAlg = SymmetricKeyAlgorithmTags.AES_128,
        )
        assertNotNull(pub.fingerprint)
        assertTrue(pub.isEncryptionKey)

        val msg = OpenPgpCardCrypto.encryptToBytes("ecdh".toByteArray(), "e.txt", listOf(pub))
        // Decrypt via BC's own ECDH factory: the private side rebuilt
        // from the JCA key pair (the test stands in for the card).
        val domain = org.bouncycastle.crypto.params.ECDomainParameters(spec.curve, spec.g, spec.n)
        val privKey = BcPGPKeyConverter().getPGPPrivateKey(
            pub, org.bouncycastle.crypto.params.ECPrivateKeyParameters(ecPriv.s, domain))
        val out = OpenPgpCardCrypto.decrypt(msg, cardDecrypt = { throw java.io.IOException("no card") },
            softwareDecryptors = mapOf(pub.keyID to BcPublicKeyDataDecryptorFactory(privKey)))
        assertArrayEquals("ecdh".toByteArray(), out)
    }

    @Test
    fun recipientKeyFromEc_allNistCurves_roundTripAndExactFingerprintVector() {
        // 1. Exact vector from a real YubiKey nistp521 DEC slot (no secrets):
        //    proves YubiKeyCard's (curveOid, point, creationSecs, SHA-512, AES-256)
        //    reconstructs the exact OpenPGP v4 fingerprint the card reports.
        val hexPoint = "0400a76c90a0f36886c1f60b8100d32c934d9e39690050fdf76fd6fa117c54c2" +
            "c1e6579dca5f380d71ae6990c1848fbf0d00cb02f29ca8eb0ea205b50fc1d9c6" +
            "059a6200c7f62e7e927263a3f80f3db35dd6628c86e10e5d002efec7390944f7" +
            "106ce7f6e5147944910e8004d439d55d3fe91396bf3d3008748a395358e977c4" +
            "d6f1d5c0ff"
        val pointBytes = hexPoint.chunked(2).map { it.toInt(16).toByte() }.toByteArray()
        val vecPub = OpenPgpCardCrypto.recipientKeyFromEc(
            curveOid = "1.3.132.0.35", // SECP521R1
            encodedPoint = pointBytes,
            creationSecs = 1797636000,
            hashAlg = HashAlgorithmTags.SHA512,
            symAlg = SymmetricKeyAlgorithmTags.AES_256,
        )
        assertEquals(
            "FEDA5057F5B6B6E40C434CA9A52388EE86CD63CC",
            vecPub.fingerprint.joinToString("") { "%02X".format(it) },
        )
        assertEquals("A52388EE86CD63CC", "%016X".format(vecPub.keyID))

        // 2. Full envelope round-trips for nistp384 and nistp521 (mirrors nistp256)
        for ((curve, oid, hash, sym) in listOf(
            listOf("secp384r1", "1.3.132.0.34", HashAlgorithmTags.SHA384, SymmetricKeyAlgorithmTags.AES_192),
            listOf("secp521r1", "1.3.132.0.35", HashAlgorithmTags.SHA512, SymmetricKeyAlgorithmTags.AES_256),
        )) {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(java.security.spec.ECGenParameterSpec(curve as String), SecureRandom())
            val jca = kpg.generateKeyPair()
            val spec = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec(curve)
            val ecPriv = jca.private as java.security.interfaces.ECPrivateKey
            val ecPub = jca.public as java.security.interfaces.ECPublicKey
            val pt = spec.curve.createPoint(ecPub.w.affineX, ecPub.w.affineY).getEncoded(false)
            val pub = OpenPgpCardCrypto.recipientKeyFromEc(
                oid as String, pt, 1797636000, hash as Int, sym as Int)
            val msg = OpenPgpCardCrypto.encryptToBytes("ec-$curve".toByteArray(), "e.txt", listOf(pub))
            val domain = org.bouncycastle.crypto.params.ECDomainParameters(spec.curve, spec.g, spec.n)
            val privKey = BcPGPKeyConverter().getPGPPrivateKey(
                pub, org.bouncycastle.crypto.params.ECPrivateKeyParameters(ecPriv.s, domain))
            val out = OpenPgpCardCrypto.decrypt(msg, cardDecrypt = { throw java.io.IOException("no card") },
                softwareDecryptors = mapOf(pub.keyID to BcPublicKeyDataDecryptorFactory(privKey)))
            assertArrayEquals("ec-$curve".toByteArray(), out)
        }
    }

    @Test
    fun recipientKeyFromX25519_roundTripThroughTheEnvelope() {
        // Curve25519 (X25519) ECDH DEC slot: raw 32-byte LE key ->
        // OpenPGP 0x40-prefixed packet -> encrypt -> decrypt via BC X25519.
        val kpGen = org.bouncycastle.crypto.generators.X25519KeyPairGenerator()
        kpGen.init(org.bouncycastle.crypto.params.X25519KeyGenerationParameters(SecureRandom()))
        val kp = kpGen.generateKeyPair()
        val pubParam = kp.public as org.bouncycastle.crypto.params.X25519PublicKeyParameters
        val privParam = kp.private as org.bouncycastle.crypto.params.X25519PrivateKeyParameters

        val pub = OpenPgpCardCrypto.recipientKeyFromX25519(pubParam.encoded, creationSecs = 1797636000)
        assertTrue(pub.isEncryptionKey)
        val msg = OpenPgpCardCrypto.encryptToBytes("x25519-secret".toByteArray(), "e.txt", listOf(pub))
        val privKey = BcPGPKeyConverter().getPGPPrivateKey(pub, privParam)
        val out = OpenPgpCardCrypto.decrypt(msg, cardDecrypt = { throw java.io.IOException("no card") },
            softwareDecryptors = mapOf(pub.keyID to BcPublicKeyDataDecryptorFactory(privKey)))
        assertArrayEquals("x25519-secret".toByteArray(), out)
    }

    @Test
    fun recipientKeyFromRaw_rsa4096_roundTrip() {
        val kpg = KeyPairGenerator.getInstance("RSA").apply { initialize(4096, SecureRandom()) }
        val jca = kpg.generateKeyPair()
        val rsaPub = jca.public as java.security.interfaces.RSAPublicKey
        val pub = OpenPgpCardCrypto.recipientKeyFromRaw(
            rsaPub.modulus, rsaPub.publicExponent, creationSecs = 1786229613)
        val msg = OpenPgpCardCrypto.encryptToBytes("rsa4096".toByteArray(), "e.txt", listOf(pub))
        val priv = jca.private as java.security.interfaces.RSAPrivateCrtKey
        val privKey = BcPGPKeyConverter().getPGPPrivateKey(
            pub, RSAPrivateCrtKeyParameters(
                priv.modulus, priv.publicExponent, priv.privateExponent,
                priv.primeP, priv.primeQ, priv.primeExponentP, priv.primeExponentQ, priv.crtCoefficient))
        val out = OpenPgpCardCrypto.decrypt(msg, cardDecrypt = { throw java.io.IOException("no card") },
            softwareDecryptors = mapOf(pub.keyID to BcPublicKeyDataDecryptorFactory(privKey)))
        assertArrayEquals("rsa4096".toByteArray(), out)
    }

    @Test
    fun loadRecipientKeys_multiKeyringArmoredPaste_collectsAll() {
        val cardA = SoftwareCard()
        val cardB = SoftwareCard()
        val combined = OpenPgpCardCrypto.armoredKey(cardA.publicKey) + "\n" +
            OpenPgpCardCrypto.armoredKey(cardB.publicKey)
        val keys = OpenPgpCardCrypto.loadRecipientKeys(combined.toByteArray(Charsets.ISO_8859_1))
        assertEquals(listOf(cardA.keyId, cardB.keyId), keys.map { it.keyID })
    }
}

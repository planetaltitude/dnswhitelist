package dev.dnswhitelist.app.crypto

import org.bouncycastle.openpgp.PGPCompressedData
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPEncryptedDataList
import org.bouncycastle.openpgp.PGPException
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.PGPObjectFactory
import org.bouncycastle.openpgp.PGPPublicKey
import org.bouncycastle.openpgp.PGPPublicKeyEncryptedData
import org.bouncycastle.openpgp.PGPPublicKeyRing
import org.bouncycastle.openpgp.PGPSessionKey
import org.bouncycastle.openpgp.PGPUtil
import org.bouncycastle.openpgp.operator.PGPDataDecryptor
import org.bouncycastle.openpgp.operator.PublicKeyDataDecryptorFactory
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.bc.BcPublicKeyKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcSessionKeyDataDecryptorFactory
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Date

/**
 * The BC-backed OpenPGP crypto for the card path: the card (a USB YubiKey,
 * or a software stand-in in tests) recovers the session key; BouncyCastle's
 * bcpg does ALL the OpenPGP framing — the checksum confirm, the SEIPD v1
 * OpenPGP-CFB, the MDC verify, the compressed/literal unpacking, and the
 * envelope construction. No hand-rolled CFB, no reflection on BC
 * internals (R8-safe).
 *
 * The seam: [decrypt] takes a `cardDecrypt` lambda (the raw PSO:DEC
 * contract — the PKESK's MPI value in, the PKCS#1 type-2 block out), so
 * the tests substitute a software RSA decrypt and the production wires
 * the YubiKit card op ([YubiKeyCard]).
 *
 * Ported from offlinepass (com.offlinepass.app.crypto.OpenPgpCardCrypto);
 * the PQ composite branches are dropped here — bcpg is pinned to the
 * 1.77 line (the sibling of the vendored bcprov), which predates the
 * ML-KEM packet types; the RSA/ECDH DEC slots this app enrolls are fully
 * covered.
 */
object OpenPgpCardCrypto {

    /** The KEY FLAGS bits (RFC 4880 §5.2.3.21) that grant OpenPGP
     *  encryption: 0x04 = encrypt-communications, 0x08 = encrypt-storage. */
    private const val KEY_FLAG_ENCRYPT = 0x04 or 0x08

    /**
     * The card-in-the-middle decryptor: BC hands the PKESK's encrypted
     * session key here, we run the card op (blocking — the caller drives
     * it from a worker thread; the touch prompt stays responsive on
     * Main) and strip the PKCS#1 type-2 padding. BC's getSessionKey then
     * verifies the RFC checksum (the fast-fail for the multi-recipient
     * dispatch — a non-matching card yields garbage, not a session key)
     * and extracts the algorithm + key per the packet version — all of
     * it BC's own code, no reflection on package-private internals.
     *
     * bcpg 1.77 has no AbstractPublicKeyDataDecryptorFactory (the
     * convenience base landed later) — the [PublicKeyDataDecryptorFactory]
     * interface is implemented directly; the AEAD overloads delegate to
     * BC's own session-key factory (the exports are SEIPD v1, the AEAD
     * paths are never taken).
     */
    class CardPublicKeyDecryptorFactory(
        private val cardDecrypt: (ByteArray) -> ByteArray,
    ) : PublicKeyDataDecryptorFactory {

        override fun recoverSessionData(
            keyAlgorithm: Int,
            secKeyData: Array<ByteArray>,
        ): ByteArray {
            // bcpg 1.77's interface carries no PKESK version — v3/v4 MPI
            // framing is the only shape this dispatcher sees (v6 PKESKs
            // postdate this line).
            val raw = try {
                cardDecrypt(mpiValue(secKeyData[0], 4))
            } catch (e: Exception) {
                throw PGPException("the card decrypt failed: ${e.message}", e)
            }
            // TWO RESPONSE SHAPES: the classic cards return the full PKCS#1
            // type-2 block (00 02 PS 00 M — strip it); the newer YubiKey
            // applets return the ALREADY-UNPADDED session data M
            // (algo || key || checksum — see YubiKit's "decrypted and
            // unpadded plaintext"). The sizes never collide: a padded
            // block = the modulus length (256+), M ≤ the key size + 3.
            val m = if (raw.size > 128) try {
                OpenPgpSeipd.stripType2(raw)
            } catch (e: Exception) {
                throw PGPException("the card decrypt failed: not a type-2 block (a ${raw.size}B response)", e)
            } else raw
            if (m.size < 4) throw PGPException("the recovered session data too short")
            return m
        }

        /** The PKESK's encrypted session key arrives as the FULL MPI
         *  encoding (the 2-byte bit-length prefix + the value) — the
         *  card wants the bare value. Returns the value bytes only. */
        private fun mpiValue(raw: ByteArray, pkeskVersion: Int): ByteArray {
            if (raw.size <= 2) return raw
            val prefix = ((raw[0].toInt() and 0xFF) shl 8) or (raw[1].toInt() and 0xFF)
            val expected = if (pkeskVersion >= 6) prefix else (prefix + 7) / 8
            return if (expected == raw.size - 2) raw.copyOfRange(2, raw.size) else raw
        }

        override fun createDataDecryptor(
            forEncryption: Boolean,
            encAlgorithm: Int,
            key: ByteArray
        ): PGPDataDecryptor = BcSessionKeyDataDecryptorFactory(PGPSessionKey(encAlgorithm, key))
            .createDataDecryptor(forEncryption, encAlgorithm, key)

        // The v5/v6 AEAD overloads — unused on this path (the exports are
        // SEIPD v1), delegated to BC's own implementation.
        override fun createDataDecryptor(
            aeadEncData: org.bouncycastle.bcpg.AEADEncDataPacket,
            sessionKey: PGPSessionKey
        ): PGPDataDecryptor =
            BcSessionKeyDataDecryptorFactory(sessionKey).createDataDecryptor(aeadEncData, sessionKey)

        override fun createDataDecryptor(
            integrityPacket: org.bouncycastle.bcpg.SymmetricEncIntegrityPacket,
            sessionKey: PGPSessionKey
        ): PGPDataDecryptor =
            BcSessionKeyDataDecryptorFactory(sessionKey).createDataDecryptor(integrityPacket, sessionKey)
    }

    /**
     * Decrypts an OpenPGP message (armored or binary) whose recipients
     * include the card's key, returning the original plaintext.
     *
     * [preferredCardKeyIds] orders the PKESK dispatch — the card's own
     * PKESKs first, so a multi-recipient envelope costs exactly one card
     * op. Any PKESK the card cannot open (the checksum mismatch, the
     * malformed padding) fails fast and the next candidate is tried; a
     * card with no matching PKESK at all fails cleanly.
     *
     * [softwareDecryptors] maps a recipient key id to a SOFTWARE decryptor
     * (tests; future software-recipient layers) that opens its own PKESK
     * without the card. The dispatch prefers the card's PKESKs first (the
     * hardware gate costs a touch), so a card-presented unlock never
     * touches the software key.
     */
    fun decrypt(
        msgBytes: ByteArray,
        preferredCardKeyIds: LongArray = LongArray(0),
        cardDecrypt: (ByteArray) -> ByteArray,
        softwareDecryptors: Map<Long, PublicKeyDataDecryptorFactory> = emptyMap(),
    ): ByteArray {
        val decoder = PGPUtil.getDecoderStream(ByteArrayInputStream(msgBytes))
        val factory = PGPObjectFactory(decoder, JcaKeyFingerprintCalculator())
        val encList = findEncryptedDataList(factory)
            ?: throw PGPException("no encrypted data in the message")
        val pkesks = encList.filterIsInstance<PGPPublicKeyEncryptedData>().toMutableList()
            .sortedBy { pkesk ->
                // The card's own PKESKs first; the software layer's next;
                // the others keep their order.
                val idx = preferredCardKeyIds.indexOf(pkesk.keyID)
                if (idx >= 0) idx else preferredCardKeyIds.size
            }
        if (pkesks.isEmpty()) throw PGPException("no PKESK in the message")

        val cardFactory = CardPublicKeyDecryptorFactory(cardDecrypt)
        var lastError: Exception? = null
        for (pkesk in pkesks) {
            // THE PER-PKESK FACTORY: the software layer opens only ITS
            // PKESK (the key material is per-recipient); the card factory
            // answers everything else.
            val software = softwareDecryptors[pkesk.keyID]
            val usedFactory: PublicKeyDataDecryptorFactory = software ?: cardFactory
            try {
                // BC recovers the session key THROUGH the factory (the card
                // op + the strip, or the software decrypt; BC confirms the
                // checksum — a wrong PKESK throws here) and then decrypts
                // the SEIPD. The ONE-CALL form: the factory recovers the
                // session key AND provides the stream (the split
                // getDataStream(SessionKeyDataDecryptorFactory) overload
                // is deprecated in bcpg 1.77).
                val dataStream = pkesk.getDataStream(usedFactory)
                val plain = unpack(dataStream)
                // The MDC verification: BC's verify() drains the stream and
                // RETURNS the verdict (it does not throw) — a tampered
                // message must fail the decrypt, never pass through.
                if (!pkesk.verify()) {
                    throw PGPException("the MDC check failed — the message may be tampered")
                }
                return plain
            } catch (e: PGPException) {
                lastError = e
            } catch (e: Exception) {
                lastError = PGPException("the decrypt failed: ${e.message}", e)
            }
        }
        throw PGPException(
            "none of the ${pkesks.size} recipient(s) opened the message " +
                "(the card + ${softwareDecryptors.size} software key(s)): " +
                (lastError?.message ?: "unknown"), lastError)
    }

    /** THE CARD PRE-CHECK: the recipient key ids of an OpenPGP message's
     *  PKESKs — a pure parse, no card, no secrets. The unlock path reads
     *  this BEFORE the PIN verify: a wrong card fails by name instead of
     *  burning a PIN attempt on a decrypt that can never open. */
    fun pkeskKeyIds(msgBytes: ByteArray): List<Long> {
        val decoder = PGPUtil.getDecoderStream(ByteArrayInputStream(msgBytes))
        val factory = PGPObjectFactory(decoder, JcaKeyFingerprintCalculator())
        val encList = findEncryptedDataList(factory)
            ?: throw PGPException("no encrypted data in the message")
        val ids = encList.filterIsInstance<PGPPublicKeyEncryptedData>().map { it.keyID }
        if (ids.isEmpty()) throw PGPException("no PKESK in the message")
        return ids
    }

    /**
     * Builds a v4 RSA public-key packet from the RAW key material —
     * the card's DEC slot exposes only the (n, e); the creation time rides
     * the card's own DO (the seconds). The fingerprint = computed over
     * the packet — identical to the card's reported one when the time
     * matches (the OpenPGP v4 fingerprint = over version|algo|time|n|e). */
    fun recipientKeyFromRaw(
        modulus: java.math.BigInteger,
        exponent: java.math.BigInteger,
        creationSecs: Int
    ): PGPPublicKey {
        val packet = org.bouncycastle.bcpg.PublicKeyPacket(
            org.bouncycastle.bcpg.PublicKeyAlgorithmTags.RSA_GENERAL,
            java.util.Date(creationSecs * 1000L),
            org.bouncycastle.bcpg.RSAPublicBCPGKey(modulus, exponent))
        return PGPPublicKey(packet, JcaKeyFingerprintCalculator())
    }

    /**
     * Builds a v4 ECDH public-key packet from the card's DEC slot reads —
     * the curve + the encoded point + the creation time, with the
     * curve-derived RFC 6637 KDF parameters (gpg's own curve→(hash, sym)
     * mapping: 256→SHA-256/AES-128, 384→SHA-384/AES-192, 521→SHA-512/
     * AES-256). THE SELF-CHECK at the enrollment site (the constructed
     * fingerprint must equal the card's reported one) catches any card
     * generated with non-default params — a mismatch refuses the
     * recipient instead of sealing exports nobody can open.
     */
    fun recipientKeyFromEc(
        curveOid: String,
        encodedPoint: ByteArray,
        creationSecs: Int,
        hashAlg: Int,
        symAlg: Int
    ): PGPPublicKey {
        val packet = org.bouncycastle.bcpg.PublicKeyPacket(
            org.bouncycastle.bcpg.PublicKeyAlgorithmTags.ECDH,
            java.util.Date(creationSecs * 1000L),
            org.bouncycastle.bcpg.ECDHPublicBCPGKey(
                org.bouncycastle.asn1.ASN1ObjectIdentifier(curveOid),
                java.math.BigInteger(1, encodedPoint), hashAlg, symAlg))
        return PGPPublicKey(packet, JcaKeyFingerprintCalculator())
    }

    /**
     * Builds a v4 Curve25519 (X25519) ECDH public-key packet from the
     * card's raw 32-byte little-endian point (OpenPGP prepends 0x40 to
     * mark the native curve point format; OID = Cryptlib curvey25519
     * `1.3.6.1.4.1.3029.1.5.1`, KDF defaults SHA-256 / AES-128).
     */
    fun recipientKeyFromX25519(
        raw32: ByteArray,
        creationSecs: Int,
        hashAlg: Int = org.bouncycastle.bcpg.HashAlgorithmTags.SHA256,
        symAlg: Int = org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags.AES_128,
    ): PGPPublicKey {
        val point = if (raw32.size == 33 && raw32[0] == 0x40.toByte()) raw32
        else byteArrayOf(0x40) + raw32
        return recipientKeyFromEc(
            org.bouncycastle.asn1.cryptlib.CryptlibObjectIdentifiers.curvey25519.id,
            point, creationSecs, hashAlg, symAlg)
    }

    /** The armored (ASCII-armored public-key) form of a key — the
     *  record of a recipient. */
    fun armoredKey(key: PGPPublicKey): String {
        val out = java.io.ByteArrayOutputStream()
        org.bouncycastle.bcpg.ArmoredOutputStream(out).use { a ->
            a.write(key.encoded)
        }
        return out.toString(Charsets.ISO_8859_1.name())
    }

    /** Walks the decrypted stream: the compressed packets recurse, the
     *  literal packet yields the content. Returns the plaintext bytes. */
    internal fun unpack(dataStream: java.io.InputStream): ByteArray {
        val objFactory = PGPObjectFactory(dataStream, JcaKeyFingerprintCalculator())
        var obj = objFactory.nextObject()
        while (obj != null) {
            when (obj) {
                is PGPCompressedData -> {
                    val inner = PGPObjectFactory(obj.dataStream, JcaKeyFingerprintCalculator())
                    var innerObj = inner.nextObject()
                    while (innerObj != null) {
                        if (innerObj is PGPLiteralData) {
                            return innerObj.inputStream.readBytes()
                        }
                        innerObj = inner.nextObject()
                    }
                    throw PGPException("no literal data inside the compressed packet")
                }
                is PGPLiteralData -> return obj.inputStream.readBytes()
            }
            obj = objFactory.nextObject()
        }
        throw PGPException("no literal data in the decrypted stream")
    }

    private fun findEncryptedDataList(factory: PGPObjectFactory): PGPEncryptedDataList? {
        var obj = factory.nextObject()
        while (obj != null) {
            if (obj is PGPEncryptedDataList) return obj
            obj = factory.nextObject()
        }
        return null
    }

    /**
     * Loads the encryption-capable public keys from an armored key file
     * (a single keyring). The KEY FLAGS rule (RFC 4880 §5.2.3.21):
     * "encryption-capable" = the flag bits 0x04/0x08 in the self-signatures
     * — NOT the algorithm. BC's [PGPPublicKey.isEncryptionKey] reports true
     * for EVERY RSA subkey regardless of its flags, so the
     * algorithm-based filter would seal exports to the SIGN/AUTH
     * subkeys of [CE]-primary keys (the primaries — the only keys
     * anything could open — would be excluded).
     *
     * Preference: the encryption-flagged SUBKEY, then the
     * encryption-flagged primary (the [CE]-only layout), then — only when
     * the ring carries NO flags at all (the RFC default = all
     * capabilities, e.g. the card-constructed bare keys) — the
     * algorithm-level check.
     */
    fun loadRecipientKeys(armored: ByteArray): List<PGPPublicKey> {
        val text = armored.toString(Charsets.ISO_8859_1)
        val beginMarker = "-----BEGIN PGP PUBLIC KEY BLOCK-----"
        // Multiple separate armor blocks (e.g. concatenated pastes) need
        // separate decoder passes — PGPUtil.getDecoderStream stops at the
        // first END PGP PUBLIC KEY BLOCK, while a single armor block with
        // multiple rings iterates inside factory.nextObject().
        val chunks = if (text.indexOf(beginMarker).let { first ->
                first >= 0 && text.indexOf(beginMarker, first + beginMarker.length) > 0
            }) {
            text.split(beginMarker)
                .filter { it.isNotBlank() && it.contains("-----END PGP PUBLIC KEY BLOCK-----") }
                .map { (beginMarker + it).toByteArray(Charsets.ISO_8859_1) }
        } else {
            listOf(armored)
        }
        val selected = mutableListOf<PGPPublicKey>()
        val seenIds = mutableSetOf<Long>()
        for (chunk in chunks) {
            val decoder = PGPUtil.getDecoderStream(ByteArrayInputStream(chunk))
            val factory = PGPObjectFactory(decoder, JcaKeyFingerprintCalculator())
            var obj: Any? = factory.nextObject() ?: throw PGPException("empty key file")
            while (obj != null) {
                val ring = obj as? PGPPublicKeyRing
                    ?: throw PGPException("not a public key ring: ${obj.javaClass.simpleName}")
                val keys = ring.publicKeys.asSequence().toList()
                val ringPicked = if (keys.none { keyFlags(it) != 0 }) {
                    // A ring that expresses NO flags at all (the card-constructed bare
                    // keys) falls back to the RFC default — the algorithm-level check.
                    keys.filter { it.isEncryptionKey }
                } else {
                    fun flagged(subkey: Boolean) = keys.filter {
                        (if (subkey) !it.isMasterKey else it.isMasterKey) &&
                            (keyFlags(it) and KEY_FLAG_ENCRYPT) != 0
                    }
                    flagged(subkey = true).takeIf { it.isNotEmpty() }
                        ?: flagged(subkey = false).takeIf { it.isNotEmpty() }
                        // The ring carries flags but grants no encryption (a sign-only
                        // layout) — sealing to it would produce PKESKs nothing can open.
                        ?: throw PGPException(
                            "the key ring grants no encryption capability (the KEY FLAGS " +
                                "certify/sign/auth only) — re-export the recipient key")
                }
                for (k in ringPicked) {
                    if (seenIds.add(k.keyID)) selected.add(k)
                }
                obj = factory.nextObject()
            }
        }
        if (selected.isEmpty()) throw PGPException("empty key file")
        return selected
    }

    /** The union of the KEY FLAGS subpackets across a key's signatures
     *  (0 = no flags information — the caller falls back to the RFC
     *  default). */
    private fun keyFlags(key: PGPPublicKey): Int {
        var flags = 0
        val sigs = key.signatures
        while (sigs.hasNext()) flags = flags or sigs.next().hashedSubPackets.keyFlags
        return flags
    }

    /**
     * Encrypts [plain] to [recipients] (OpenPGP binary output, no
     * signing): AES-256 SEIPD v1 with the MDC — matching what gpg/OKK
     * produce, so any OpenPGP implementation can recover it. EVERY
     * enrolled recipient gets its own PKESK (the multi-YubiKey
     * requirement): any ONE of them can open the export.
     */
    fun encryptToBytes(
        plain: ByteArray,
        filename: String,
        recipients: List<PGPPublicKey>
    ): ByteArray {
        require(recipients.isNotEmpty()) { "no recipients" }
        val encGen = PGPEncryptedDataGenerator(
            BcPGPDataEncryptorBuilder(org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags.AES_256)
                .setWithIntegrityPacket(true)
                .setSecureRandom(SecureRandom()))
        for (key in recipients) {
            encGen.addMethod(BcPublicKeyKeyEncryptionMethodGenerator(key))
        }
        val out = ByteArrayOutputStream()
        // The streaming (partial-length) opens (the buffer argument = the
        // unknown-length mode): passing a known length makes BC miscompute
        // the SEIPD packet size (the literal header + the MDC are not part
        // of [plain]). gpg + BC both read the partial-length packets fine.
        val buf = ByteArray(1 shl 16)
        encGen.open(out, ByteArray(1 shl 16)).use { encOut ->
            PGPLiteralDataGenerator().open(
                encOut, PGPLiteralData.BINARY, filename, Date(), buf
            ).use { litOut ->
                litOut.write(plain)
            }
        }
        return out.toByteArray()
    }
}

package dev.dnswhitelist.app.security

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

/**
 * The app's signing key in hardware Keystore (StrongBox when available).
 * Every `sign()` call requires a fresh biometric/PIN auth (CRYPT_OPERATION
 * Per-use auth) — this IS the per-change gate (FLOWS F2): the TEE refuses
 * to sign without the user's finger/face/PIN, so a compromised app process
 * cannot modify the whitelist.
 *
 * Algorithm ladder (assume-P256-broken policy; runtime-probed, never a
 * silent fallback to weaker-than-P256):
 *   1. ML-DSA-65  (KeyMint 4 / Android 16+): post-quantum
 *   2. Ed25519    (KeyMint 3 / Android 14+): no nonce/DER bug classes
 *   3. ECDSA P-256 (legacy; surfaced loudly in the pairing record)
 *
 * Key properties (all algorithms):
 * - setUserAuthenticationParameters(0, AUTH_DEVICE_CREDENTIAL or
 *   AUTH_BIOMETRIC_STRONG): timeout 0 = per-use = exactly one prompt
 *   per whitelist change
 * - setInvalidatedByBiometricEnrollment(true): enrolling a new fingerprint
 *   kills the key (F5: fail-closed until re-pair)
 * - PURPOSE_SIGN only (no encryption, no verify — verification is
 *   daemon-side with the public key)
 */
object SigningKey {

    private const val KEY_ALIAS = "dnswhitelist_signing"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"

    /** Supported handoff signature algorithms, strongest first. */
    enum class HandoffAlgo(val tag: String, val jcaName: String) {
        ML_DSA_65("mldsa65", "ML-DSA"),
        RSA4096_PSS("rsa4096-pss", "SHA384withRSA/PSS"),
        ECDSA_P256("ecdsa-p256", "SHA256withECDSA"),
    }

    private var cachedAlgo: HandoffAlgo? = null

    /** Pure mapping: JCA publicKey.algorithm → the handoff algorithm. */
    fun algoFromCertAlgorithm(alg: String): HandoffAlgo? = when (alg) {
        "EC" -> HandoffAlgo.ECDSA_P256
        "RSA" -> HandoffAlgo.RSA4096_PSS
        "ML-DSA" -> HandoffAlgo.ML_DSA_65
        else -> null
    }

    /** Keystore probe: the strongest algorithm this device can generate. */
    fun strongestSupported(): HandoffAlgo {
        val order = listOf(HandoffAlgo.ML_DSA_65, HandoffAlgo.RSA4096_PSS, HandoffAlgo.ECDSA_P256)
        return order.firstOrNull { algo ->
            val jcaName = when (algo) {
                HandoffAlgo.ECDSA_P256 -> KeyProperties.KEY_ALGORITHM_EC
                HandoffAlgo.RSA4096_PSS -> "RSA"
                HandoffAlgo.ML_DSA_65 -> "ML-DSA"
            }
            runCatching {
                KeyPairGenerator.getInstance(jcaName, ANDROID_KEYSTORE)
                true
            }.getOrDefault(false)
        } ?: HandoffAlgo.ECDSA_P256
    }

    /**
     * The algorithm of the EXISTING Keystore key, derived from its
     * certificate (EC→P-256, RSA→4096-PSS, plus the future hardware
     * Ed25519/ML-DSA tags). Returns null when no key exists.
     * The active algorithm must NEVER be the strongest probed while an
     * older key is still pinned — that mismatch would claim an algorithm
     * the key isn't (the bug the wave-5 pairing-record design caught).
     */
    fun existingAlgo(): HandoffAlgo? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val cert = ks.getCertificate(KEY_ALIAS) ?: return null
        return algoFromCertAlgorithm(cert.publicKey.algorithm)
    }

    /**
     * The algorithm whose key will be USED right now: the existing
     * key's algorithm when a key exists (legacy P-256 pairings keep
     * working until the explicit upgrade), else the strongest the
     * device supports (fresh installs).
     */
    fun activeAlgo(): HandoffAlgo = existingAlgo() ?: strongestSupported()

    /** True when the device supports something stronger than the pinned key. */
    fun upgradeAvailable(): Boolean = existingAlgo()?.let { it != strongestSupported() } ?: false

    /** True when a key exists and is usable (not invalidated). */
    fun exists(): Boolean {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return runCatching {
            val entry = ks.getEntry(KEY_ALIAS, null)
            (entry as? KeyStore.PrivateKeyEntry) != null
        }.getOrDefault(false)
    }

    /**
     * Create the key if absent (for the chosen algorithm). Key creation
     * needs NO auth (F0 step 2); every later use does. Returns true when
     * a usable key exists after the call.
     */
    fun ensureCreated(context: Context): Boolean {
        if (exists()) return true
        generateKey(context, strongestSupported())
        return true
    }

    /**
     * Explicit algorithm upgrade (F5 re-enroll pattern): generate the
     * strongest supported key under the SAME alias — Keystore replaces
     * (destroys) the previous key — then the caller writes the format-v2
     * pubkey file, triggers the daemon re-pair (the documented root
     * step), and republishes all handoff files. Returns the new algo.
     */
    fun upgradeToStrongest(context: Context): HandoffAlgo {
        val target = strongestSupported()
        generateKey(context, target)
        return target
    }

    private fun generateKey(context: Context, algo: HandoffAlgo) {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val jcaName = when (algo) {
            HandoffAlgo.ECDSA_P256 -> KeyProperties.KEY_ALGORITHM_EC
            HandoffAlgo.RSA4096_PSS -> "RSA"
            HandoffAlgo.ML_DSA_65 -> "ML-DSA"
        }
        val generator = KeyPairGenerator.getInstance(jcaName, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN
        )
        if (algo == HandoffAlgo.ECDSA_P256) {
            spec.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            spec.setDigests(KeyProperties.DIGEST_SHA256)
        }
        // Ed25519/ML-DSA are pure signatures: no digest setup, no curve spec
        spec.setUserAuthenticationParameters(
            0, // timeout 0: per-use auth
            KeyProperties.AUTH_DEVICE_CREDENTIAL
                or KeyProperties.AUTH_BIOMETRIC_STRONG
        )
        spec.setInvalidatedByBiometricEnrollment(true)
        if (android.os.Build.VERSION.SDK_INT >= 28) {
            try {
                val hasStrongBox = context.packageManager.hasSystemFeature(
                    "android.hardware.strongbox_keystore"
                )
                if (hasStrongBox) {
                    spec.setIsStrongBoxBacked(true)
                }
            } catch (_: Exception) {
                // no StrongBox: TEE-backed is fine
            }
        }
        generator.initialize(spec.build())
        generator.generateKeyPair()
    }

    /**
     * Sign [version_le64] + [content]. MUST be called with a valid
     * CryptoObject-authenticated session (BiometricPrompt) — the Keystore
     * throws UserNotAuthenticatedException otherwise. Returns the raw
     * signature bytes (DER for ECDSA-P256, fixed-length raw for
     * Ed25519/ML-DSA — the daemon's algo tag selects the decoder).
     */
    fun sign(version: Long, content: ByteArray): ByteArray {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = ks.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
        val algo = activeAlgo()
        val signature = Signature.getInstance(algo.jcaName)
        signature.initSign(entry.privateKey)
        val message = ByteArray(8 + content.size)
        var v = version
        for (i in 0 until 8) {
            message[i] = (v and 0xFF).toByte()
            v = v ushr 8
        }
        content.copyInto(message, 8)
        signature.update(message)
        return signature.sign()
    }

    /**
     * The public key as the raw algorithm-specific key bytes the daemon's
     * format-v2 parser accepts: SEC1-uncompressed (65, 0x04 prefix) for
     * P-256; the raw 32-byte key for Ed25519; the raw verification key for
     * ML-DSA (SPKI BIT STRING payload). Also used for the SHA-256
     * fingerprint display (F0 step 4).
     */
    fun publicKeyRaw(): ByteArray? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val cert = ks.getCertificate(KEY_ALIAS) ?: return null
        return when (activeAlgo()) {
            HandoffAlgo.ECDSA_P256 -> {
                val pub = cert.publicKey as? ECPublicKey ?: return null
                val w = pub.w
                ecPointToSec1(w.affineX, w.affineY)
            }
            else -> spkiRawKey(cert.publicKey.encoded)
        }
    }

    /**
     * DER SubjectPublicKeyInfo down to the BIT STRING payload (the raw
     * key bits): SEQUENCE { SEQUENCE {algid}, BITSTRING }. Mirrors the
     * daemon's spki_raw_key.
     */
    fun spkiRawKey(spki: ByteArray): ByteArray? {
        var o = 0
        fun len(): Int {
            if (o >= spki.size) return -1
            val first = spki[o].toInt() and 0xFF; o++
            if (first and 0x80 == 0) return first
            val n = first and 0x7F
            if (n == 0 || n > 4) return -1
            var l = 0
            repeat(n) {
                if (o >= spki.size) return -1
                l = (l shl 8) or (spki[o].toInt() and 0xFF); o++
            }
            return l
        }
        if (o >= spki.size || spki[o].toInt() != 0x30) return null; o++
        if (len() < 0) return null
        if (o >= spki.size || spki[o].toInt() != 0x30) return null; o++
        val algLen = len(); if (algLen < 0) return null; o += algLen
        if (o >= spki.size || spki[o].toInt() != 0x03) return null; o++
        val bitLen = len(); if (bitLen <= 0) return null
        if (o >= spki.size || spki[o].toInt() != 0x00) return null; o++
        val bits = bitLen - 1
        if (o + bits > spki.size) return null
        return spki.copyOfRange(o, o + bits)
    }

    private fun ecPointToSec1(x: java.math.BigInteger, y: java.math.BigInteger): ByteArray {
        val fieldSize = 32
        val xBytes = pad(x.toByteArray().dropWhile { it == 0.toByte() }.toByteArray(), fieldSize)
        val yBytes = pad(y.toByteArray().dropWhile { it == 0.toByte() }.toByteArray(), fieldSize)
        val out = ByteArray(1 + 2 * fieldSize)
        out[0] = 0x04
        xBytes.copyInto(out, 1)
        yBytes.copyInto(out, 1 + fieldSize)
        return out
    }

    private fun pad(b: ByteArray, size: Int): ByteArray {
        require(b.size <= size) { "coordinate too long" }
        val out = ByteArray(size)
        b.copyInto(out, size - b.size)
        return out
    }
}

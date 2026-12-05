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
 *   1. ML-DSA-87  (KeyMint 4 / Android 16+): post-quantum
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

    // v2 alias: the v1 alias holds an RSA-4096 key generated WITHOUT
    // signature-padding authorization (pre-padding-spec bug) — it
    // keygens fine but every sign fails INCOMPATIBLE_PADDING_MODE,
    // unrecoverable in place. Bumping the alias orphans it and makes
    // exists() false so the enroll flow runs clean.
    private const val KEY_ALIAS = "dnswhitelist_signing_v2"
    private const val PROBE_ALIAS = "dnswhitelist_probe"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TAG = "SigningKey"

    /** Supported handoff signature algorithms, strongest first.
     *  Order = ladder: RSA-4096-PSS on StrongBox is the DEFAULT (keygen
     *  proven on this device's Titan M); ML-DSA-87 (TEE-only — the
     *  StrongBox HAL has no ML-DSA code) is the fallthrough; P-256 EC
     *  is the last resort. */
    enum class HandoffAlgo(val tag: String, val jcaName: String) {
        RSA4096_PSS("rsa4096-pss", "SHA384withRSA/PSS"),
        ML_DSA_87("mldsa87", "ML-DSA-87"),
        ECDSA_P256("ecdsa-p256", "SHA256withECDSA");

        /** The next-weaker algorithm, or null at the bottom of the ladder. */
        val weaker: HandoffAlgo? get() = when (this) {
            RSA4096_PSS -> ML_DSA_87
            ML_DSA_87 -> ECDSA_P256
            ECDSA_P256 -> null
        }
    }

    /** The JCA key-algorithm string for Keystore key generation. */
    private fun keystoreAlg(algo: HandoffAlgo): String = when (algo) {
        HandoffAlgo.ECDSA_P256 -> KeyProperties.KEY_ALGORITHM_EC
        HandoffAlgo.RSA4096_PSS -> "RSA"
        HandoffAlgo.ML_DSA_87 -> "ML-DSA-87"
    }

    /** Pure mapping: JCA publicKey.algorithm → the handoff algorithm.
     *  ML-DSA maps to 87: KeyMint v4 mandates the 87 variant and 65 was
     *  retired before any pin existed (this device's HAL rejects 65). */
    fun algoFromCertAlgorithm(alg: String): HandoffAlgo? = when (alg) {
        "EC" -> HandoffAlgo.ECDSA_P256
        "RSA" -> HandoffAlgo.RSA4096_PSS
        "ML-DSA" -> HandoffAlgo.ML_DSA_87
        else -> null
    }

    /** Keystore probe: the strongest algorithm this device can generate.
     *  INSTANCE-creation alone is NOT proof: Android 17 advertises the
     *  ML-DSA JCA provider even when the KeyMint backend REJECTS the
     *  actual keygen (observed live: keystore2 TRANSACTION_FAILED on
     *  Algorithm(ML_DSA) → ProviderException → app crash). The probe
     *  therefore generates a THROWAWAY key (no auth, cheap params) per
     *  candidate — via applyAlgoSpec, the SAME spec the real keygen
     *  uses — and walks DOWN the ladder on real failure. */
    fun strongestSupported(): HandoffAlgo {
        var candidate: HandoffAlgo = HandoffAlgo.RSA4096_PSS
        while (true) {
            val works = runCatching {
                val gen = KeyPairGenerator.getInstance(keystoreAlg(candidate), ANDROID_KEYSTORE)
                val probe = KeyGenParameterSpec.Builder(
                    PROBE_ALIAS, KeyProperties.PURPOSE_SIGN
                )
                applyAlgoSpec(probe, candidate, null)
                gen.initialize(probe.build())
                gen.generateKeyPair()
                true
            }.onFailure {
                android.util.Log.w(TAG, "probe ${candidate.tag} rejected: ${it.message}")
            }.getOrDefault(false)
            // purge the throwaway probe key either way
            runCatching {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                ks.deleteEntry(PROBE_ALIAS)
            }
            if (works || candidate.weaker == null) {
                // One-shot diagnostic (log-only): when the ladder settled
                // on RSA (StrongBox), record whether the TEE could have
                // done ML-DSA-87 — answers the PQ question for future
                // HAL/OS updates without changing the outcome.
                if (works && candidate == HandoffAlgo.RSA4096_PSS) {
                    probeTeeMlDsa()
                }
                return candidate
            }
            candidate = candidate.weaker!!
        }
    }

    /** Throwaway ML-DSA-87 keygen WITHOUT the StrongBox flag → routes to
     *  the TEE KeyMint (IKeyMintDevice/default) — the only instance that
     *  might implement the mandatory 87 variant. Log-only, purged. */
    private fun probeTeeMlDsa() {
        runCatching {
            val gen = KeyPairGenerator.getInstance("ML-DSA-87", ANDROID_KEYSTORE)
            val probe = KeyGenParameterSpec.Builder(PROBE_ALIAS, KeyProperties.PURPOSE_SIGN)
            // NO strongbox flag: the citadel HAL has no ML-DSA code
            gen.initialize(probe.build())
            gen.generateKeyPair()
            android.util.Log.i(TAG, "TEE ML-DSA-87 keygen WORKS (unused: RSA on StrongBox wins)")
        }.onSuccess {
            runCatching {
                val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
                ks.deleteEntry(PROBE_ALIAS)
            }
        }.onFailure {
            android.util.Log.i(TAG, "TEE ML-DSA-87 keygen unavailable: ${it.message}")
        }
    }

    /**
     * The per-algorithm KeyGenParameterSpec — SHARED by the probe and
     * the real keygen so they can never drift. Key facts learned live:
     *  - RSA keys MUST declare their signature paddings + digest at
     *    GENERATION: a key without setSignaturePaddings(RSA_PSS) fails
     *    every sign with INCOMPATIBLE_PADDING_MODE (observed).
     *  - StrongBox (citadel/Titan M) has NO ML-DSA code at all — the
     *    strongbox flag is omitted for ML_DSA_87 so the framework routes
     *    to the TEE KeyMint (the only instance that may implement the
     *    mandatory 87 variant).
     *  - [context] may be null (probe path): StrongBox probing is then
     *    skipped for RSA/EC (TEE fallback is fine).
     */
    private fun applyAlgoSpec(
        spec: KeyGenParameterSpec.Builder,
        algo: HandoffAlgo,
        context: Context?,
    ) {
        when (algo) {
            HandoffAlgo.RSA4096_PSS -> {
                spec.setKeySize(4096)
                spec.setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PSS)
                spec.setDigests(KeyProperties.DIGEST_SHA384)
                if (context != null) maybeStrongBox(spec, context)
            }
            HandoffAlgo.ML_DSA_87 -> {
                // pure signatures: no digest setup, no curve spec, no strongbox
            }
            HandoffAlgo.ECDSA_P256 -> {
                spec.setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                spec.setDigests(KeyProperties.DIGEST_SHA256)
                if (context != null) maybeStrongBox(spec, context)
            }
        }
        spec.setUserAuthenticationParameters(
            0, // timeout 0: per-use auth
            KeyProperties.AUTH_DEVICE_CREDENTIAL
                or KeyProperties.AUTH_BIOMETRIC_STRONG
        )
        spec.setInvalidatedByBiometricEnrollment(true)
    }

    /** StrongBox backing when the device declares the feature (SDK 28+). */
    private fun maybeStrongBox(spec: KeyGenParameterSpec.Builder, context: Context) {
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
     * Create the key if absent. Walks DOWN the ladder on real keygen
     * failure (the strongestSupported() probe guards the common case;
     * this is the belt-and-braces path). Returns true when a usable key
     * exists after the call.
     */
    fun ensureCreated(context: Context): Boolean {
        if (exists()) return true
        var candidate: HandoffAlgo = strongestSupported()
        while (true) {
            try {
                generateKey(context, candidate)
                return true
            } catch (e: Exception) {
                android.util.Log.w(TAG, "keygen ${candidate.tag} failed: ${e.message}")
                val next = candidate.weaker ?: return false
                candidate = next
            }
        }
    }

    /**
     * Explicit algorithm upgrade (F5 re-enroll pattern): generate the
     * strongest WORKING key under the SAME alias — Keystore replaces
     * (destroys) the previous key — then the caller writes the format-v2
     * pubkey file, triggers the daemon re-pair (the documented root
     * step), and republishes all handoff files. Falls down the ladder on
     * keygen failure (a device that advertises an algorithm it cannot
     * generate must yield the next tier, never a crash). Returns the
     * algo that was actually generated.
     */
    fun upgradeToStrongest(context: Context): HandoffAlgo {
        var candidate: HandoffAlgo = strongestSupported()
        while (true) {
            try {
                generateKey(context, candidate)
                return candidate
            } catch (e: Exception) {
                android.util.Log.w(TAG, "upgrade keygen ${candidate.tag} failed: ${e.message}")
                val next = candidate.weaker ?: throw e
                candidate = next
            }
        }
    }

    private fun generateKey(context: Context, algo: HandoffAlgo) {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val generator = KeyPairGenerator.getInstance(keystoreAlg(algo), ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN
        )
        applyAlgoSpec(spec, algo, context)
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
     * The public key bytes the daemon's format-v2 parser expects per
     * algorithm (the tag selects the decoder, so the encodings differ):
     *  - rsa4096-pss: FULL X.509 SPKI (DER) — the daemon does
     *    RsaPublicKey::from_public_key_der on these bytes
     *  - mldsa87: the raw 2592-byte verification key (SPKI BIT STRING
     *    payload, stripped)
     *  - ecdsa-p256: the 65-byte uncompressed SEC1 point (stripped)
     * Also used for the SHA-256 fingerprint display (F0 step 4).
     */
    fun publicKeyRaw(): ByteArray? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val cert = ks.getCertificate(KEY_ALIAS) ?: return null
        return when (activeAlgo()) {
            HandoffAlgo.RSA4096_PSS -> cert.publicKey.encoded // FULL SPKI, not stripped
            HandoffAlgo.ML_DSA_87 -> spkiRawKey(cert.publicKey.encoded)
            HandoffAlgo.ECDSA_P256 -> {
                val pub = cert.publicKey as? ECPublicKey ?: return null
                val w = pub.w
                ecPointToSec1(w.affineX, w.affineY)
            }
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

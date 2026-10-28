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
 * The app's ECDSA P-256 signing key in hardware Keystore (StrongBox when
 * available). Every `sign()` call requires a fresh biometric/PIN auth
 * (CRYPT_OPERATION Per-use auth) — this IS the per-change gate (FLOWS F2):
 * the TEE refuses to sign without the user's finger/face/PIN, so a
 * compromised app process cannot modify the whitelist.
 *
 * Key properties:
 * - setUserAuthenticationParameters(0, AUTH_DEVICE_CREDENTIAL or
 *   AUTH_BIOMETRIC_STRONG): timeout 0 = per-use
 * - setInvalidatedByBiometricEnrollment(true): enrolling a new fingerprint
 *   kills the key (F5: fail-closed until re-pair)
 * - PURPOSE_SIGN only (no encryption, no verify — verification is
 *   daemon-side with the public key)
 */
object SigningKey {

    private const val KEY_ALIAS = "dnswhitelist_signing"
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"

    /** True when a key exists and is usable (not invalidated). */
    fun exists(): Boolean {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        return runCatching {
            val entry = ks.getEntry(KEY_ALIAS, null)
            (entry as? KeyStore.PrivateKeyEntry) != null
        }.getOrDefault(false)
    }

    /**
     * Create the key if absent. Key creation needs NO auth (F0 step 2);
     * every later use does. Returns true when a usable key exists after
     * the call.
     */
    fun ensureCreated(context: Context): Boolean {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        if (exists()) return true
        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE
        )
        val spec = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_SIGN
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationParameters(
                0, // timeout 0: per-use auth
                KeyProperties.AUTH_DEVICE_CREDENTIAL
                    or KeyProperties.AUTH_BIOMETRIC_STRONG
            )
            .setInvalidatedByBiometricEnrollment(true)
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
        return true
    }

    /**
     * Sign [version_le64] + [content]. MUST be called with a valid
     * CryptoObject-authenticated session (BiometricPrompt) — the Keystore
     * throws UserNotAuthenticatedException otherwise. Returns the raw
     * DER-encoded signature bytes.
     */
    fun sign(version: Long, content: ByteArray): ByteArray {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val entry = ks.getEntry(KEY_ALIAS, null) as KeyStore.PrivateKeyEntry
        val signature = Signature.getInstance("SHA256withECDSA")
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
     * The public key as SEC1-uncompressed bytes (65, 0x04 prefix) — the
     * format the Rust daemon's parse_pubkey accepts directly. Also used
     * for the SHA-256 fingerprint display (F0 step 4).
     */
    fun publicKeySec1(): ByteArray? {
        val ks = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        val cert = ks.getCertificate(KEY_ALIAS) ?: return null
        val pub = cert.publicKey as? ECPublicKey ?: return null
        // Unwrap the X.509 SPKI to the raw point: use the EC point encoding
        val w = pub.w
        return ecPointToSec1(w.affineX, w.affineY)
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

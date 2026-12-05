package dev.dnswhitelist.app.security

import android.content.Context
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64

/**
 * TOFU record of the daemon's pinned public key (F0 step 4): the app
 * displays its public key + SHA-256 fingerprint so the user can
 * screenshot/copy it into a password manager or OpenKeychain. The
 * fingerprint string the daemon logs must MATCH what the app shows.
 */
object KeyRecord {

    fun sha256Fingerprint(data: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(data)
        return digest.joinToString("") { "%02x".format(it) }
    }

    /** The user-visible record line (copyable to a password manager).
     *  Format v2: the algorithm is part of the record. */
    fun displayRecord(tag: String, keyBytes: ByteArray): String {
        val b64 = Base64.getEncoder().encodeToString(keyBytes)
        return "dnswhitelist pubkey v2 ($tag)\n" +
            "sha256: ${sha256Fingerprint(keyBytes)}\n" +
            "base64: $b64"
    }

    /** One-time pairing nonce persisted app-side (first-run marker). */
    fun firstRunMarker(context: Context): Boolean {
        val prefs = context.getSharedPreferences("pairing", Context.MODE_PRIVATE)
        if (prefs.getBoolean("paired_record_shown", false)) return false
        prefs.edit().putBoolean("paired_record_shown", true).apply()
        return true
    }

    /** Random hex id for the handoff state dir (defensive uniqueness). */
    fun randomHex(n: Int): String {
        val bytes = ByteArray(n)
        SecureRandom().nextBytes(bytes)
        return bytes.joinToString("") { "%02x".format(it) }
    }
}

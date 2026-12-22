package dev.dnswhitelist.app.store

import android.content.Context
import java.io.File

/**
 * The sync/encryption settings (the Settings page's Encryption + Remote
 * sections):
 *
 *  - the "encrypt log file" checkbox (exports encrypt to the enrolled
 *    recipients when on);
 *  - the enrolled OpenPGP RECIPIENTS (the YubiKey cards' DEC slots /
 *    imported armored keys — MULTIPLE supported; every export carries a
 *    PKESK per recipient, any one card opens it);
 *  - the remote github address + the one-click-enrollment state.
 *
 * Storage: the toggles live in the app's "settings" prefs; the
 * recipients are a line-based index (`keyId \t serial \t fingerprint`)
 * in `filesDir/sync/recipients.idx` plus one armored key file per
 * recipient (`filesDir/sync/recipient-<keyId-hex>.asc`) — no JSON
 * parsing anywhere (plain JVM-testable lines), the armored blobs stay
 * whole files.
 */
object SyncStore {

    private const val PREF_ENCRYPT = "sync_encrypt_log"
    private const val PREF_REMOTE_URL = "sync_remote_url"
    private const val PREF_REMOTE_ENROLLED = "sync_remote_enrolled"
    private const val PREF_SSH_SOURCE = "sync_ssh_source"

    /** One enrolled encryption recipient. */
    data class Recipient(
        /** The card's OpenPGP serial (0 for imported armored keys). */
        val serial: Int,
        /** The DEC key id (the v4 fingerprint's low half) — the PKESK id. */
        val keyId: Long,
        /** The DEC fingerprint, uppercase hex. */
        val fingerprint: String,
    ) {
        /** The display identity for the Settings page: the card serial
         *  (or "imported") + the fingerprint head. */
        fun display(): String {
            val card = if (serial == 0) "imported" else "card $serial"
            return "$card · ${fingerprint.take(16)}…"
        }
    }

    private fun prefs(context: Context) =
        context.getSharedPreferences("settings", 0)

    private fun syncDir(context: Context): File =
        File(context.filesDir, "sync").apply { mkdirs() }

    private fun indexFile(context: Context): File =
        File(syncDir(context), "recipients.idx")

    // ── the checkbox ────────────────────────────────────────────────

    /**
     * The export-encryption default. AUTO-ON when recipients are
     * enrolled (the whole point of enrolling a security key is
     * encrypted exports — plaintext exports of whitelist + logs in
     * Downloads are readable by any storage app) and OFF otherwise
     * (an on-but-unusable posture). An explicit checkbox toggle
     * always wins: setEncryptLogEnabled persists the user's choice
     * and this default only applies when the pref is absent.
     */
    fun encryptLogEnabled(context: Context): Boolean =
        prefs(context).getBoolean(PREF_ENCRYPT, recipients(context).isNotEmpty())

    fun setEncryptLogEnabled(context: Context, on: Boolean) {
        prefs(context).edit().putBoolean(PREF_ENCRYPT, on).apply()
    }

    // ── the section status lines (survive composition) ─────────────
    //
    // The interstitial's early-return in AppNav removes SettingsPage
    // from composition while an export/push runs — composable state
    // (remember/rememberSaveable) written DURING the operation is
    // lost or restored stale. These process-wide holders are the
    // status lines' source of truth; the Settings page observes them
    // with a lightweight poll.

    /** The last Encryption-section event (scan/import/remove result). */
    @Volatile var encryptionStatus: String? = null

    /** The last Remote-section event (copy/push/enroll result). */
    @Volatile var remoteStatus: String? = null

    // ── the recipients ──────────────────────────────────────────────

    fun recipients(context: Context): List<Recipient> {
        val f = indexFile(context)
        if (!f.exists()) return emptyList()
        return f.readLines().mapNotNull { line ->
            val parts = line.split('\t')
            if (parts.size != 3) return@mapNotNull null
            // OpenPGP key ids are UNSIGNED 64-bit values — any id with
            // its high bit set (0x8000…-0xFFFF…, incl. F3E2A264FA4B09AB
            // and A52388EE86CD63CC) overflows signed Long.MAX_VALUE, so
            // parse via ULong first instead of toLongOrNull(16).
            val keyId = parts[0].toULongOrNull(16)?.toLong() ?: return@mapNotNull null
            val serial = parts[1].toIntOrNull() ?: return@mapNotNull null
            Recipient(serial, keyId, parts[2])
        }
    }

    fun addRecipient(context: Context, r: Recipient): Boolean {
        if (recipients(context).any { it.keyId == r.keyId }) return false
        indexFile(context).appendText(
            "%016x\t%d\t%s\n".format(r.keyId, r.serial, r.fingerprint))
        return true
    }

    fun removeRecipient(context: Context, keyId: Long) {
        val f = indexFile(context)
        if (!f.exists()) return
        val kept = f.readLines().filter {
            val id = it.split('\t').firstOrNull()?.toULongOrNull(16)?.toLong()
            id != keyId
        }
        f.writeText(kept.joinToString("\n", postfix = if (kept.isEmpty()) "" else "\n"))
        // the armored record dies with the index entry
        File(syncDir(context), "recipient-%016x.asc".format(keyId)).delete()
    }

    fun armoredKeyFile(context: Context, keyId: Long): File =
        File(syncDir(context), "recipient-%016x.asc".format(keyId))

    /** The armored public keys of every enrolled recipient — the
     *  encryption pass's input (parsed fresh per export; a corrupted
     *  record fails THAT export loudly, never silently skips). */
    fun recipientArmoredKeys(context: Context): List<Pair<Recipient, String>> =
        recipients(context).mapNotNull { r ->
            val f = armoredKeyFile(context, r.keyId)
            if (f.exists()) r to f.readText() else null
        }

    /** The display identity for the Settings page: the card serial (or
     *  "imported") + the fingerprint. */

    // ── the remote ──────────────────────────────────────────────────

    fun remoteUrl(context: Context): String =
        prefs(context).getString(PREF_REMOTE_URL, "") ?: ""

    fun setRemoteUrl(context: Context, url: String) {
        prefs(context).edit().putString(PREF_REMOTE_URL, url.trim()).apply()
    }

    /** TRUE once the remote has received its first (scaffold) push —
     *  the one-click enrollment's confirm dialogue guards only the
     *  very first push; later pushes are prompt-free. */
    fun remoteEnrolled(context: Context): Boolean =
        prefs(context).getBoolean(PREF_REMOTE_ENROLLED, false)

    fun setRemoteEnrolled(context: Context, enrolled: Boolean) {
        prefs(context).edit().putBoolean(PREF_REMOTE_ENROLLED, enrolled).apply()
    }

    /** The SSH identity source for the push transport: the screenlock
     *  Keystore key (the default — pushes ride the biometric window)
     *  or the YubiKey's AUTH slot (card-bound — the card's PIN + touch
     *  per push). The Remote page's key display follows the source. */
    const val SSH_SOURCE_SCREENLOCK = "screenlock"
    const val SSH_SOURCE_YUBIKEY = "yubikey"

    fun sshSource(context: Context): String =
        prefs(context).getString(PREF_SSH_SOURCE, SSH_SOURCE_SCREENLOCK)
            ?: SSH_SOURCE_SCREENLOCK

    fun setSshSource(context: Context, source: String) {
        prefs(context).edit().putString(PREF_SSH_SOURCE, source).apply()
    }
}

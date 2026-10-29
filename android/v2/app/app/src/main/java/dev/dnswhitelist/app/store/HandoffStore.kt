package dev.dnswhitelist.app.store

import android.content.Context
import java.io.File
import java.security.MessageDigest

/**
 * Canonical whitelist state (FLOWS.md canonicalization contract):
 * sorted case-insensitive, unique, LF endings, no trailing blank line.
 * The signature covers EXACTLY the handoff bytes, so the canonical form
 * must be stable — this is the single source of truth shared with the
 * daemon's parser (tests/grammar.rs transcribes the same rules).
 */
object Canonicalizer {

    fun domains(entries: Set<String>): String {
        val sorted = entries
            .map { it.trim().lowercase().trimEnd('.') }
            .filter { it.isNotEmpty() }
            .distinct()
            .sortedBy { it }
        return if (sorted.isEmpty()) "" else sorted.joinToString("\n") + "\n"
    }

    fun ipEntries(entries: Set<String>): String {
        val sorted = entries
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .distinct()
            .sorted()
        return if (sorted.isEmpty()) "" else sorted.joinToString("\n") + "\n"
    }
}

/**
 * The handoff store: filesDir/handoff/{whitelist.txt,whitelist.sig,...}.
 * Atomic writes (temp + rename). The version counter is the monotonic
 * number signed into the message; persisted in prefs so app restarts
 * continue the sequence (the daemon ALSO persists its own floor).
 */
class HandoffStore(private val context: Context, private val serverName: String) {

    // Signed files + version floors live INSIDE the repo: the daemon's
    // HANDOFF_DIR/STATE_DIR both point at servers/<id>/ (two-head layout).
    val dir: File = DeviceStore.serverDir(context, serverName)
    private val prefs = context.getSharedPreferences("handoff", Context.MODE_PRIVATE)
    // version counters keyed per-server in the shared prefs file
    private fun versionKey(base: String) = "version_${serverName}_$base"

    /**
     * Version counter with self-seeding: when the app counter is 0 but
     * the daemon's persisted floor file (<base>.version, same folder —
     * STATE_DIR == HANDOFF_DIR) is higher, adopt it. Covers migration
     * (legacy counters lost on key rename) and future repo clones: the
     * app never republishes a version the daemon would reject as
     * rollback (the Stage 5 live bug: app pushed v1 against floor 27 →
     * whitelist rejected → "serving empty" → everything blocked).
     */
    fun currentVersion(base: String): Long {
        val own = prefs.getLong(versionKey(base), 0L)
        if (own > 0) return own
        val floor = File(dir, "$base.version")
        val daemonFloor = runCatching {
            java.lang.Long.parseLong(floor.readText().trim())
        }.getOrDefault(0L)
        if (daemonFloor > 0) {
            prefs.edit().putLong(versionKey(base), daemonFloor).apply()
            return daemonFloor
        }
        return 0L
    }

    data class Entry(
        val base: String,
        val content: String,
        val version: Long,
        val sigDer: ByteArray,
    ) {
        override fun equals(other: Any?) = other is Entry && other.base == base
        override fun hashCode() = base.hashCode()
    }

    /**
     * Write one signed file atomically: message = version_le64 || content.
     * Called ONLY from a BiometricPrompt-onSuccess path (the signature
     * operation enforces the gate in hardware).
     *
     * Wire contract (daemon signed_files.rs): the .sig file holds
     * base64(DER), the pubkey file base64(SEC1) — standard alphabet,
     * padded. (Stage 5: raw DER was written; the daemon rejected every
     * push with ".sig not base64".)
     */
    fun writeSigned(base: String, content: String, signFn: (Long, ByteArray) -> ByteArray): Entry {
        val version = currentVersion(base) + 1
        val bytes = content.toByteArray(Charsets.ISO_8859_1)
        val sig = signFn(version, bytes)
        // content file: version_le64 || content (the daemon parses [0..8) as
        // version and the rest as the canonical body)
        atomicWrite(base) { ByteArray(8).also { msg ->
            var v = version
            for (i in 0 until 8) {
                msg[i] = (v and 0xFF).toByte()
                v = v ushr 8
            }
        } + bytes }
        atomicWrite("$base.sig") { WireFormat.b64(sig) }
        prefs.edit().putLong(versionKey(base), version).apply()
        return Entry(base, content, version, sig)
    }

    /**
     * Re-present the CURRENT signed state after a daemon restart (F1):
     * no new signature needed — we store the last message bytes + sig and
     * rewrite them verbatim so the daemon's mtime poll sees fresh files.
     * Returns false when nothing was signed yet (unpaired startup).
     */
    fun republishCurrent(base: String): Boolean {
        val msg = peekFile(base) ?: return false
        val sig = peekFile("$base.sig") ?: return false
        atomicWrite(base) { msg }
        atomicWrite("$base.sig") { sig }
        return true
    }

    fun republishAll(): Boolean {
        var any = false
        for (base in listOf("whitelist", "tcp/whitelist_cidrs", "udp/whitelist_cidrs")) {
            if (republishCurrent(base)) any = true
        }
        if (any) atomicWrite("pubkey") { pubkeyBytes() }
        return any
    }

    fun writePubkey() {
        val sec1 = dev.dnswhitelist.app.security.SigningKey.publicKeySec1()
            ?: error("signing key missing")
        atomicWrite("pubkey") { WireFormat.b64(sec1) }
    }

    fun pubkeyBytes(): ByteArray {
        return dev.dnswhitelist.app.security.SigningKey.publicKeySec1()
            ?: error("signing key missing")
    }

    fun pubkeyFingerprint(): String? {
        val sec1 = dev.dnswhitelist.app.security.SigningKey.publicKeySec1()
            ?: return null
        return MessageDigest.getInstance("SHA-256").digest(sec1)
            .joinToString("") { "%02x".format(it) }
    }

    private fun peekFile(name: String): ByteArray? {
        val f = File(dir, name)
        return if (f.exists()) f.readBytes() else null
    }

    private fun atomicWrite(name: String, content: () -> ByteArray) {
        val tmp = File(dir, "$name.tmp")
        tmp.writeBytes(content())
        val dst = File(dir, name)
        if (!tmp.renameTo(dst)) {
            // rename can fail across mount quirks; fall back to write+sync
            dst.writeBytes(tmp.readBytes())
            tmp.delete()
        }
    }

    /** The local JGit repo root (the two-head layout lives here). */
    fun repoDir(): File = DeviceStore.repoRoot(context)
}

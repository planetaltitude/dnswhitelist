package dev.dnswhitelist.app.store

import android.content.Context
import java.io.File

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
            // STRICT: hostname-safe entries only — the daemon's
            // domain_grammar is strict (one unsafe line rejects the WHOLE
            // signed file, fail-closed to the previous state), so an
            // unsafe entry must never enter the file. This is the exact
            // mirror of daemon/src/grammar.rs `qname_is_safe` — keep in
            // lockstep (the IP side learned this the hard way: the
            // daemon's ip_grammar rejected the whole file silently and
            // the grant never landed).
            .filter { qnameIsSafe(it) }
            .distinct()
            .sortedBy { it }
        return if (sorted.isEmpty()) "" else sorted.joinToString("\n") + "\n"
    }

    /** Mirror of the daemon's `qname_is_safe` (grammar.rs): RFC 1123
     *  hostname chars only (letters, digits, hyphen, dot; underscore
     *  kept for DNS-SD), ≤253 chars, no empty labels (".."), no leading
     *  dot, per-label ≤63 and no label edge-hyphens. The daemon logs
     *  and firewall-builds these strings — anything else is log
     *  poisoning / argv injection surface. */
    fun qnameIsSafe(qname: String): Boolean {
        if (qname.isEmpty() || qname.length > 253) return false
        if (!qname.all { it in 'a'..'z' || it in '0'..'9' || it == '.' || it == '-' || it == '_' }) {
            return false
        }
        if (qname.contains("..") || qname.startsWith('.')) return false
        for (label in qname.split('.')) {
            if (label.length > 63) return false
            if (label.startsWith('-') || label.endsWith('-')) return false
        }
        return true
    }

    fun ipEntries(entries: Set<String>): String {
        val sorted = entries
            .map { it.trim() }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            // STRICT: valid IPv4 or IPv4-CIDR only. The legacy binary-
            // format import left garbage byte-strings in the state;
            // every publish re-serialized them and the daemon's
            // ip_grammar rejected the whole file (silently — the grant
            // never landed). Non-IP strings never enter the file.
            .filter { isIpOrCidr(it) }
            .distinct()
            .sorted()
        return if (sorted.isEmpty()) "" else sorted.joinToString("\n") + "\n"
    }

    /**
     * Parse a handoff file: EXACTLY the wire format
     * `version_le64 || content` — the same bytes the daemon verifies
     * (signed_files.rs: version parsed at [0..8), body at [8..]).
     *
     * ONE FORMAT, no dual-read: a legacy raw-text file (the pre-fix
     * writeRepoFiles output — canonical text with NO header) fails the
     * header sanity check ([wireHeaderPlausible]) and returns null; the
     * caller MIGRATES it (reads as text, filters, republishes via the
     * normal gated path) rather than guessing per read. The check:
     * a real version ≤ 1M (the repo commit count; 1000 commits/day for
     * 3 years barely reaches it). Legacy text's first 8 bytes are ASCII
     * ("151.101." → little-endian u64 ≈ 4.8e17) — astronomically above.
     *
     * Returns null when: file unreadable, < 8 bytes, implausible header
     * (legacy text — caller migrates), or read error. Empty body is a
     * valid wire file (an empty whitelist) → empty set.
     */
    fun readWireEntries(f: File): Set<String>? = runCatching {
        if (!f.exists()) return@runCatching null
        val bytes = f.readBytes()
        if (bytes.size < 8) return@runCatching null
        var v = 0L
        for (i in 7 downTo 0) {
            v = (v shl 8) or (bytes[i].toLong() and 0xFF)
        }
        if (v < 0 || v > 1_000_000L) return@runCatching null
        val body = String(bytes, 8, bytes.size - 8, Charsets.ISO_8859_1)
        body.lines()
            .map { it.trim().lowercase().trimEnd('.') }
            .filter { it.isNotEmpty() && !it.startsWith("#") }
            .toSet()
    }.getOrNull()

    /** The header sanity check, exposed for the migration path. */
    fun wireHeaderPlausible(bytes: ByteArray): Boolean {
        if (bytes.size < 8) return false
        var v = 0L
        for (i in 7 downTo 0) {
            v = (v shl 8) or (bytes[i].toLong() and 0xFF)
        }
        return v in 0..1_000_000L
    }

    /** Valid IPv4 dotted-quad, optionally with a /0-32 prefix. */
    fun isIpOrCidr(s: String): Boolean {
        val (ipPart, prefixOk) = if (s.contains('/')) {
            val (ip, p) = s.split('/', limit = 2).let { it[0] to it.getOrNull(1) }
            val prefix = p?.toIntOrNull() ?: return false
            (ip to (prefix in 0..32))
        } else {
            s to true
        }
        if (!prefixOk) return false
        val octets = ipPart.split('.')
        if (octets.size != 4) return false
        return octets.all { o ->
            o.isNotEmpty() && o.length <= 3 && o.all { it.isDigit() } &&
                (o.toIntOrNull() ?: return false) in 0..255
        }
    }
}

/**
 * The handoff store: filesDir/handoff/{whitelist.txt,whitelist.sig,...}.
 * Atomic writes (temp + rename). The version counter is the monotonic
 * number signed into the message; the version is the repo's commit
 * count (monotonic by construction — history IS the version)
 * continue the sequence (the daemon ALSO persists its own floor).
 */
class HandoffStore(private val context: Context, private val serverName: String) {

    // Signed files + version floors live INSIDE the repo: the daemon's
    // HANDOFF_DIR/STATE_DIR both point at servers/<id>/ (two-head layout).
    val dir: File = DeviceStore.serverDir(context, serverName)
    private val repo: File = DeviceStore.repoRoot(context)

    /**
     * Version = the repo's commit count. Every gated change is a commit,
     * so the number is monotonic BY CONSTRUCTION — no counters, no
     * seeding, no migration. A repo with 27 history commits yields
     * version 28 for the next change; the daemon's persisted floor can
     * never exceed it (the floor itself was earned from this same
     * history). Rollback protection (daemon-side *.version floors) still
     * guards against genuine downgrades; ordering lives in the history.
     *
     * Residual risk, documented and accepted: the commit count is SHARED
     * by the whitelist and config versions — both derive from one
     * history. REINSTALLS ARE SAFE: an update-in-place keeps filesDir
     * (count and floors survive together); a true uninstall wipes
     * filesDir ENTIRELY — the repo, the daemon's *.version floors AND
     * the pinned pubkey die together, so the daemon simply comes up
     * unpaired (embedded defaults, dark tether until re-import) with NO
     * version trap. The rollback-rejection trap requires losing the
     * .git history while the servers/<id> version floors survive — a manual
     * repo wipe only: the count resets while the floors stay high, and
     * every push is rejected as "rollback" until the count passes the
     * floor again. Recovery paths: keep making gated changes until the
     * count passes the floor, or (root shell) delete the stale
     * the servers/<id> version floors. Not a security issue — rejection
     * is fail-closed — but a confusing availability trap. A per-file
     * persisted sequence number would remove it; not implemented by
     * decision.
     */
    fun currentVersion(): Long =
        try {
            val r = org.eclipse.jgit.storage.file.FileRepositoryBuilder()
                .setGitDir(File(repo, ".git"))
                .build()
            r.use { repository ->
                org.eclipse.jgit.api.Git(repository).use { git ->
                    git.log().call().count().toLong()
                }
            }
        } catch (_: Exception) {
            0L // uninitialized repo: first change becomes v1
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
     * The cross-process handoff lock: an fcntl record lock (java.nio
     * FileLock) on `<serverDir>/.handoff.lock`, held across every write
     * batch. The daemon takes the SAME fcntl lock (bounded F_SETLK) across
     * its bring-up reads — flock and fcntl do not interoperate, so both
     * sides use fcntl deliberately. Each file is atomic (temp+rename),
     * but a signed PAIR (config + config.sig) spans two renames —
     * without the lock the daemon's read can land between them,
     * verify a mismatched pair, and fail-close to embedded defaults on
     * a perfectly good publish.
     *
     * Deadlock discipline: the lock is held ONLY across fast local
     * work (the version count, the hardware sign, the renames —
     * milliseconds; never a user prompt, a shell round-trip, or the
     * network — the Gatekeeper prompt always completes BEFORE the
     * onSuccess callback reaches the store). The daemon holds it only
     * across its bootstrap reads. fcntl locks die with the owning
     * process, so a killed app cannot wedge the daemon's bring-up.
     *
     * Adversary note: the lock file lives inside the app's sandbox
     * (other apps cannot touch it); root can delete or hold it, but
     * root is already the trust boundary. Semantics stay simple by
     * decision: a bounded tryLock wait, then a HELD lock FAILS the
     * write loudly (the Gatekeeper error path surfaces it as a
     * retryable failure) — no unlocked mode, because an unlocked
     * write would reintroduce the exact config/sig pair race the
     * lock exists to close. Nothing in this codebase deletes the
     * lock file — deleting it while held swaps the inode and
     * silently breaks mutual exclusion (any directory-wide cleanup
     * must exclude `.handoff.lock`).
     */
    private fun <T> withHandoffLock(block: () -> T): T {
        val lockFile = File(dir, ".handoff.lock")
        java.io.RandomAccessFile(lockFile, "rw").use { raf ->
            var l: java.nio.channels.FileLock? = null
            val deadline = System.currentTimeMillis() + 2000
            while (l == null && System.currentTimeMillis() < deadline) {
                l = raf.channel.tryLock()
                if (l == null) Thread.sleep(50)
            }
            if (l == null) {
                // FAIL HARD: an unlocked write would reintroduce the exact
                // config/sig pair race the lock exists to close. The signed
                // write's callers run inside the Gatekeeper error handling,
                // so the user sees a retryable failure.
                throw java.io.IOException("the handoff lock is held — write refused (retry)")
            }
            try {
                return block()
            } finally {
                runCatching { l.release() }
            }
        }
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
    fun writeSigned(base: String, content: String, signFn: (Long, ByteArray) -> ByteArray): Entry =
        withHandoffLock {
            val version = currentVersion() + 1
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
            Entry(base, content, version, sig)
        }

    /**
     * Re-present the CURRENT signed state after a daemon restart (F1):
     * no new signature needed — we store the last message bytes + sig and
     * rewrite them verbatim so the daemon's mtime poll sees fresh files.
     * Returns false when nothing was signed yet (unpaired startup).
     */
    fun republishCurrent(base: String): Boolean =
        withHandoffLock {
            val msg = peekFile(base) ?: return@withHandoffLock false
            val sig = peekFile("$base.sig") ?: return@withHandoffLock false
            atomicWrite(base) { msg }
            atomicWrite("$base.sig") { sig }
            true
        }

    fun republishAll(): Boolean {
        var any = false
        for (base in listOf("config", "whitelist", "tcp/whitelist_cidrs", "udp/whitelist_cidrs")) {
            if (republishCurrent(base)) any = true
        }
        if (any) atomicWrite("pubkey") { pubkeyBytes() }
        return any
    }

    fun writePubkey() {
        withHandoffLock {
            val keyBytes = dev.dnswhitelist.app.security.SigningKey.publicKeyRaw()
                ?: error("signing key missing")
            atomicWrite("pubkey") { WireFormat.pubkeyFileV2(
                dev.dnswhitelist.app.security.SigningKey.activeAlgo().tag, keyBytes) }
        }
    }

    fun pubkeyBytes(): ByteArray {
        val keyBytes = dev.dnswhitelist.app.security.SigningKey.publicKeyRaw()
            ?: error("signing key missing")
        return WireFormat.pubkeyFileV2(
            dev.dnswhitelist.app.security.SigningKey.activeAlgo().tag, keyBytes)
    }


    private fun peekFile(name: String): ByteArray? {
        val f = File(dir, name)
        return if (f.exists()) f.readBytes() else null
    }

    private fun atomicWrite(name: String, content: () -> ByteArray) {
        val tmp = File(dir, "$name.tmp")
        // nested names (tcp/whitelist_cidrs on a FRESH repo) need the
        // parent dir — restore-from-zero hit ENOENT here (the old
        // writeRepoFiles carried the mkdirs guard; its deletion dropped it)
        tmp.parentFile?.mkdirs()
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

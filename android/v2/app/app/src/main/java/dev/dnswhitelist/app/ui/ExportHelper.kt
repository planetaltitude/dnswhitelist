package dev.dnswhitelist.app.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import dev.dnswhitelist.app.security.BackupCrypto
import dev.dnswhitelist.app.crypto.OpenPgpCardCrypto
import dev.dnswhitelist.app.crypto.OpenPgpPinRejected
import dev.dnswhitelist.app.crypto.YubiKeyCard
import dev.dnswhitelist.app.sync.SignedExport
import dev.dnswhitelist.app.store.Canonicalizer
import dev.dnswhitelist.app.store.DeviceStore
import dev.dnswhitelist.app.store.WireFormat
import java.io.File
import java.io.OutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

/**
 * Export helpers (Settings):
 *  - plaintext ruleset (active server's canonical files, one text file)
 *  - daemon log (device head)
 *  - FULL backup (zip of the servers tree — all servers' configs; restore
 *    rebuilds every server from scratch, fresh git history, re-signed
 *    with THIS device's key — after VERIFYING the zipped pubkey/sigs)
 * All user-facing flows ride the system dialogs (SAF — no storage
 * permission); the heavy lifting lives in PURE helpers below so the
 * JVM test suite covers the real logic (BackupRestoreTest).
 */
object ExportHelper {

    private const val MIME_TEXT = "text/plain"
    private const val MIME_ZIP = "application/zip"

    // ─── Pure helpers (JVM-testable) ────────────────────────────────

    /** The BACKUP MANIFEST: the exact per-server file set that zipRepo
     *  emits, verifyBackupDir verifies, and unzipToDir accepts — ONE
     *  definition so export = verified = restored (1:1 guarantee).
     *  Excluded on purpose:
     *  - connmark_gen: the daemon's per-device RUNTIME counter (never
     *    signed — the daemon recreates + bumps it every bring-up, wraps
     *    mod 16); including it demanded a sig that can never exist
     *    (the live failure "connmark_gen: content without sig").
     *  - legacy strays (pre-v2 ips_tcp/ips_udp): foreign-key-era sigs
     *    that can never verify against the current pubkey — they don't
     *    belong in the backup's trust set. Old zips carrying them stay
     *    importable: the extraction drops out-of-manifest entries. */
    val BACKUP_SERVER_FILES = setOf(
        "pubkey",
        "whitelist", "whitelist.sig", "whitelist.version",
        "tcp/whitelist_cidrs", "tcp/whitelist_cidrs.sig", "tcp/whitelist_cidrs.version",
        "udp/whitelist_cidrs", "udp/whitelist_cidrs.sig", "udp/whitelist_cidrs.version",
        "config", "config.sig", "config.version",
        "daemon_enabled", "daemon_enabled.sig", "daemon_enabled.version",
    )

    /** One export section's body from a handoff file: WIRE-aware (the
     *  version_le64 header is stripped, never emitted). Missing file =
     *  empty string. The old readText() leaked header bytes (the "9"
     *  fragment) into the exported file. */
    fun readSectionForExport(f: File): String {
        if (!f.exists()) return ""
        val entries = Canonicalizer.readWireEntries(f) ?: return ""
        return if (entries.isEmpty()) "" else entries.sorted().joinToString("\n") + "\n"
    }

    /** Assemble the plaintext ruleset text (the export producer — used
     *  by exportRuleset AND the round-trip tests). */
    fun buildRulesetText(server: String, dir: File): String {
        val sb = StringBuilder()
        sb.appendLine("# server: $server (exported)")
        sb.appendLine("# --- whitelist ---")
        sb.append(readSectionForExport(File(dir, "whitelist")))
        sb.appendLine("# --- tcp/whitelist_cidrs ---")
        sb.append(readSectionForExport(File(dir, "tcp/whitelist_cidrs")))
        sb.appendLine("# --- udp/whitelist_cidrs ---")
        sb.append(readSectionForExport(File(dir, "udp/whitelist_cidrs")))
        return sb.toString()
    }

    /** Zip the repo's per-server BACKUP MANIFEST files into `out`
     *  (relative paths; dirs created for structure). One definition with
     *  verifyBackupDir/unzipToDir — export = verified = restored (1:1).
     *  Excludes .git/, devices/, and anything outside the manifest
     *  (legacy strays: pre-v2 ips_tcp/ips_udp whose foreign-era sigs
     *  could never verify). Returns the entry count. */
    fun zipRepo(root: File, out: OutputStream): Int {
        val zos = ZipOutputStream(out)
        var n = 0
        val servers = File(root, "servers").listFiles()?.filter { it.isDirectory } ?: emptyList()
        for (server in servers.sortedBy { it.name }) {
            for (rel in BACKUP_SERVER_FILES.sorted()) {
                val f = File(server, rel)
                if (!f.isFile) continue
                zos.putNextEntry(ZipEntry("servers/${server.name}/$rel"))
                f.inputStream().use { it.copyTo(zos) }
                zos.closeEntry()
                n++
            }
        }
        zos.finish()
        zos.flush()
        return n
    }

    /** Extract a backup zip into dst. MANIFEST-FILTERED: only entries
     *  matching the per-server backup manifest (servers/<id>/<file>)
     *  are written — legacy strays (pre-v2 ips_tcp/ips_udp with
     *  foreign-key sigs) and unknown files never reach the restored
     *  repo. Dirs created for structure. ZIP-SLIP GUARD: an entry whose
     *  resolved path escapes dst aborts the whole extraction (partial
     *  state deleted by the caller). Returns the file count. */
    fun unzipToDir(input: java.io.InputStream, dst: File): Int {
        dst.mkdirs()
        val canonDst = dst.canonicalFile
        var n = 0
        ZipInputStream(input).use { zis ->
            while (true) {
                val e = zis.nextEntry ?: break
                val out = File(canonDst, e.name)
                if (!out.canonicalFile.path.startsWith(canonDst.path + File.separator)) {
                    throw SecurityException("zip-slip entry: ${e.name}")
                }
                // manifest filter: servers/<id>/<manifest-rel> only —
                // manifest rels can be nested ("tcp/whitelist_cidrs")
                val inManifest = e.name.split('/').let { p ->
                    p.size >= 3 && p[0] == "servers" &&
                        p.drop(2).joinToString("/") in BACKUP_SERVER_FILES
                }
                if (!inManifest) {
                    zis.closeEntry()
                    continue
                }
                if (e.isDirectory) {
                    out.mkdirs()
                } else {
                    out.parentFile?.mkdirs()
                    out.outputStream().use { zis.copyTo(it) }
                    n++
                }
                zis.closeEntry()
            }
        }
        return n
    }

    /** The restore gate: TRUE when no server carries CONFIGURED state.
     *  A bare `pubkey` alone does NOT count — the app recreates the TOFU
     *  pin immediately after a storage wipe (the wiped device must still
     *  offer import). "Configured" = at least one signed content file
     *  (whitelist / cidrs / config / daemon_enabled, content or sig). */
    val SIGNED_CONTENT_NAMES = setOf(
        "whitelist", "whitelist.sig",
        "whitelist_cidrs", "whitelist_cidrs.sig",
        "config", "config.sig",
        "daemon_enabled", "daemon_enabled.sig",
    )

    fun repoIsEmpty(root: File): Boolean =
        File(root, "servers").listFiles()?.filter { it.isDirectory }
            .isNullOrEmpty() ||
            File(root, "servers").walkTopDown()
                .filter { it.isFile && it.name in SIGNED_CONTENT_NAMES }
                .none()

    /** Verify the BACKUP MANIFEST files in the unzipped tree against
     *  each server's zipped pubkey. ONLY manifest files are verified —
     *  legacy strays (pre-v2 ips_tcp/ips_udp: foreign-key-era sigs that
     *  can never verify) are not part of the trust set; unzipToDir
     *  already dropped them. Returns the failure list (empty = all
     *  good; each entry "server/file: reason"). All-or-nothing: the
     *  caller aborts on ANY failure. Checks:
     *  - servers/ exists with ≥1 server
     *  - each server's pubkey parses (v2 format, known tag)
     *  - every manifest content file with a present .sig verifies
     *    (message = the file's raw bytes = version_le64||content)
     *  - the daemon_enabled flag body parses (on/off) when sig'd */
    fun verifyBackupDir(tmp: File): List<String> {
        val failures = mutableListOf<String>()
        val serversDir = File(tmp, "servers")
        val servers = serversDir.listFiles()?.filter { it.isDirectory } ?: emptyList()
        if (servers.isEmpty()) {
            failures.add("servers/: no servers in backup")
            return failures
        }
        for (server in servers.sortedBy { it.name }) {
            val pubText = File(server, "pubkey").takeIf { it.exists() }?.readText()
            if (pubText == null) {
                failures.add("${server.name}/pubkey: missing")
                continue
            }
            val pub = BackupCrypto.pubkeyFromV2(pubText)
            if (pub == null) {
                failures.add("${server.name}/pubkey: unparseable (not v2 / unknown tag)")
                continue
            }
            for (rel in BACKUP_SERVER_FILES) {
                if (rel.endsWith(".sig") || rel == "pubkey" || rel.endsWith(".version")) continue
                val contentFile = File(server, rel)
                val sig = File(server, "$rel.sig")
                if (!contentFile.exists()) continue          // optional section
                if (!sig.exists()) {
                    failures.add("${server.name}/$rel: content without sig")
                    continue
                }
                val sigRaw = WireFormat.decode(sig.readText())
                if (sigRaw == null) {
                    failures.add("${server.name}/$rel.sig: sig not base64")
                    continue
                }
                // daemon_enabled: body sanity (on/off) before verify
                if (contentFile.name == "daemon_enabled") {
                    val body = contentFile.readBytes().drop(8)
                        .toByteArray().toString(Charsets.ISO_8859_1).trim()
                if (body != "on" && body != "off") {
                        failures.add("${server.name}/daemon_enabled: body not on/off")
                        continue
                    }
                }
                val ok = BackupCrypto.verify(pub, contentFile.readBytes(), sigRaw)
                if (!ok) {
                    failures.add("${server.name}/$rel: signature verification FAILED")
                }
            }
        }
        return failures
    }

    // ─── User-facing flows (SAF) ────────────────────────────────────

    const val REQUEST_SAVE = 4201
    const val REQUEST_RESTORE = 4202
    const val REQUEST_IMPORT_DOMAINS = 4203
    const val REQUEST_IMPORT_IPS = 4204

    // Import file guards (the picked file is UNTRUSTED input):
    const val IMPORT_MAX_BYTES: Long = 1 shl 20 // 1 MiB — megabyte lists are absurd; a multi-GB file must not OOM the app
    const val IMPORT_MAX_TOKENS = 10_000        // token-flood cap (the state sets cap well below this already)

    /** Launch the text-file picker (the page imports). The caller
     *  registers its continuation in MainActivity.pendingCallbacks
     *  keyed by [requestCode]. */
    fun openTextFile(activity: Activity, requestCode: Int) {
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "text/*"
        }
        activity.startActivityForResult(intent, requestCode)
    }

    /**
     * Read + guard an untrusted picked text file. Returns null when the
     * file must be rejected (reason via [error]):
     *  - unreadable / provider failure
     *  - size > [IMPORT_MAX_BYTES] (checked via the stream BEFORE any
     *    allocation — a multi-GB pick must not OOM)
     *  - invalid UTF-8 (binary payloads — zips, executables — decode
     *    with replacement chars; any U+FFFD → reject, this is a TEXT import)
     * Control chars beyond \n/\r/\t survive decoding (they may be
     * legitimate separators) — the tokenizer's line-split + the pages'
     * garbage filters handle them; the U+FFFD check is the binary tripwire.
     */
    fun readTextFromUri(context: Context, uri: android.net.Uri, error: (String) -> Unit): String? {
        val bytes = try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                // size guard BEFORE allocation: read up to max+1, not the whole stream
                val cap = IMPORT_MAX_BYTES + 1
                val buf = java.io.ByteArrayOutputStream()
                val chunk = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(chunk, 0, minOf(chunk.size.toLong(), cap - buf.size()).toInt())
                    if (n < 0) break
                    buf.write(chunk, 0, n)
                    if (buf.size() > IMPORT_MAX_BYTES) {
                        error("file too large (max ${IMPORT_MAX_BYTES / 1024} KiB)")
                        return null
                    }
                }
                buf.toByteArray()
            } ?: run {
                error("cannot open file")
                return null
            }
        } catch (_: Exception) {
            error("cannot read file")
            return null
        }
        val text = runCatching { bytes.toString(Charsets.UTF_8) }.getOrNull() ?: run {
            error("not a text file")
            return null
        }
        if (text.contains('\uFFFD')) {
            error("not a text file (binary content)")
            return null
        }
        return text
    }

    /** Token-flood guard: the tokenizer output is capped — a file of
     *  millions of 1-char tokens must not spin the main thread or blow
     *  the state sets. Returns null (rejected) when over the cap. */
    fun capTokens(tokens: List<String>, error: (String) -> Unit): List<String>? {
        if (tokens.size > IMPORT_MAX_TOKENS) {
            error("too many entries (max $IMPORT_MAX_TOKENS)")
            return null
        }
        return tokens
    }

    /** Full backup: zip of the servers tree (all servers) — the
     *  UNSIGNED legacy flow (kept for the pre-sync containers; the
     *  Settings page uses [backupRepoSigned]). Binary-safe: the
     *  zip bytes flow through PendingWrite.bytes (NOT the String holder
     *  — a zip through UTF-8 round-trips corrupts it). */
    fun backupRepo(context: Context, activeServer: String) {
        val activity = context as? android.app.Activity ?: return
        val root: File = DeviceStore.repoRoot(context)
        val sb = java.io.ByteArrayOutputStream()
        zipRepo(root, sb)
        val name = "dnswhitelist-backup-$activeServer.zip"
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = MIME_ZIP
            putExtra(Intent.EXTRA_TITLE, name)
        }
        activity.startActivityForResult(intent, REQUEST_SAVE)
        PendingWrite.bytes = sb.toByteArray()
        PendingWrite.content = null
    }

    /** Log export: the device head's daemon.log (app-owned; plain read). */
    fun exportLog(context: Context) {
        val activity = context as? androidx.fragment.app.FragmentActivity ?: return
        val stamp = java.text.SimpleDateFormat("yyyyMMdd-HHmmss", java.util.Locale.US)
            .format(java.util.Date())
        val encrypted = dev.dnswhitelist.app.store.SyncStore.encryptLogEnabled(activity)
        val suffix = if (encrypted) ".txt.asc" else ".txt"
        val f: File = DeviceStore.logFile(context)
        val daemonLog = f.takeIf { it.exists() }?.readText()
            ?: "(daemon.log not created yet — the daemon has not run)"
        exportSigned(activity, buildReport(context, daemonLog).toByteArray(Charsets.UTF_8),
            "dnswhitelist-logs-$stamp$suffix", MIME_TEXT)
    }

    /**
     * The SIGNED export path (the default for every export since the
     * sync/encryption feature): the Gatekeeper ceremony (the screenlock
     * key refuses without a fresh auth — the prompt IS the signature's
     * gate), then the [SignedExport] container around the payload
     * (self-describing: the signer's pubkey rides the bundle), then —
     * when the "encrypt log file" enrollment is ON — OpenPGP encryption
     * to EVERY enrolled recipient (one PKESK per YubiKey; any one card
     * opens the export).
     *
     * Encrypt-on with zero recipients = a loud refusal, never a silent
     * plaintext fallback (the user asked for encryption; shipping the
     * log unencrypted because a recipient is missing would betray that).
     */
    fun exportSigned(activity: androidx.fragment.app.FragmentActivity, content: ByteArray, filename: String, mime: String, encrypt: Boolean = dev.dnswhitelist.app.store.SyncStore.encryptLogEnabled(activity)) {
        dev.dnswhitelist.app.security.Gatekeeper.authenticate(
            activity,
            title = "Sign export",
            subtitle = if (encrypt) "signed + encrypted (enrolled recipients)" else "signed",
            onSuccess = {
                // the signing + report assembly ride the shared interstitial
                ProgressEvents.begin("signing export…", bumpEpoch = false)
                ProgressEvents.logLine(if (encrypt) "signing + encrypting to the enrolled recipients…" else "signing…")
                Thread {
                    try {
                        val bundle = buildSignedBundle(activity, content, encrypt, filename)
                        activity.runOnUiThread {
                            ProgressEvents.done()
                            save(activity, bundle, filename, mime)
                        }
                    } catch (e: Exception) {
                        val msg = e.message ?: e.javaClass.simpleName
                        activity.runOnUiThread {
                            ProgressEvents.done()
                            PendingExportError.message = msg
                        }
                    }
                }.start()
            },
            onError = { PendingExportError.message = "export canceled: $it" },
        )
    }

    /** The export error surface (the settings page observes and shows). */
    object PendingExportError {
        @Volatile var message: String? = null
    }    /** The signed (+ encrypted) bundle for one export payload. */
    fun buildSignedBundle(activity: androidx.fragment.app.FragmentActivity, content: ByteArray, encrypt: Boolean, filename: String): ByteArray {
        val signerTag = dev.dnswhitelist.app.security.SigningKey.activeAlgoTag()
        val signerPub = dev.dnswhitelist.app.security.SigningKey.publicKeyRaw()
            ?: throw IllegalStateException("the signing key is not enrolled (open the app first)")
        val bundle = SignedExport.build(content, signerTag, signerPub) { message ->
            // the message = le64(SignedExport.VERSION)||content — exactly
            // SigningKey.sign's wire semantics
            if (message.size != 8 + content.size) {
                throw IllegalStateException("the sign callback received an unexpected message shape")
            }
            dev.dnswhitelist.app.security.SigningKey.sign(SignedExport.VERSION, content)
        }
        if (!encrypt) return bundle
        val recipients = dev.dnswhitelist.app.store.SyncStore
            .recipientArmoredKeys(activity)
            .flatMap { (_, armored) ->
                OpenPgpCardCrypto.loadRecipientKeys(armored.toByteArray(Charsets.ISO_8859_1))
            }
        if (recipients.isEmpty()) throw IllegalStateException(
            "encryption is ON but no recipients are enrolled — add one in " +
                "Settings → Encryption, or turn the checkbox off")
        return SignedExport.encryptToRecipients(bundle, filename, recipients)
    }

    /** The SIGNED backup flow (the Export → rulesets button): the same
     *  screenlock-sign (+ encrypt-to-recipients) path as the log
     *  export, around the backup zip (the container is binary-safe —
     *  the zip rides the content section verbatim). */
    fun backupRepoSigned(context: Context, activeServer: String) {
        val activity = context as? androidx.fragment.app.FragmentActivity ?: return
        val root: File = DeviceStore.repoRoot(context)
        val sb = java.io.ByteArrayOutputStream()
        zipRepo(root, sb)
        val encrypted = dev.dnswhitelist.app.store.SyncStore.encryptLogEnabled(activity)
        val suffix = if (encrypted) ".zip.asc" else ".zip"
        exportSigned(activity, sb.toByteArray(), "dnswhitelist-backup-$activeServer$suffix", MIME_ZIP)
    }

    /** The log bundle's bytes for the PUSH flow (the same report the
     *  Export → logs button saves — buildReport is private to keep the
     *  export surface small; the push needs the same bytes). */
    fun buildLogBundle(context: Context): ByteArray {
        val f: File = DeviceStore.logFile(context)
        val daemonLog = f.takeIf { it.exists() }?.readText()
            ?: "(daemon.log not created yet — the daemon has not run)"
        return buildReport(context, daemonLog).toByteArray(Charsets.UTF_8)
    }

    /**
     * The full bug-report text: a header (export timestamp + app
     * version + a warning that the contents are PUBLIC), the daemon
     * log, the app's own logcat (non-root — an app may read its own
     * uid's log buffer), and — when root is granted — the LIVE
     * managed-chain dump (iptables-save + ip6tables-save + the
     * FORWARD/WHITELIST counters). The chain dump is the artifact that
     * diagnoses ordering disputes (AFWall's FORWARD DROPs vs the
     * daemon's whitelist jump) and pair-matching failures — without it
     * those bugs are undiagnosable from logs alone. Everything here
     * ships to a public GitHub issue unless the user redacts; the logs
     * contain visited domains and tether-client IPs.
     */
    private fun buildReport(context: Context, daemonLog: String): String {
        val sb = StringBuilder()
        val ver = try {
            context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "?"
        } catch (_: Exception) { "?" }
        val exportedAt = java.text.SimpleDateFormat("yyyy-MM-dd HH:mm:ss", java.util.Locale.US)
            .format(java.util.Date())
        sb.append("dnswhitelist bug-report bundle (app v$ver)\n")
        sb.append("exported at: $exportedAt\n")
        sb.append("WARNING: this file is PUBLIC if shared — it contains visited ")
        sb.append("domains, tether-client IPs, and (in the root logcat) ")
        sb.append("other apps' log lines. Redact before submitting.\n\n")
        sb.append("=== daemon.log ===\n")
        sb.append(daemonLog)
        sb.append("\n")
        // the logcat: ROOT first — the FULL device log (all buffers, all
        // uids: the runtime errors from netd/the tethering stack/the
        // other components that the app-only capture misses), capped to
        // a tail so the bundle stays a file; the NON-ROOT fallback reads
        // the app's own uid buffer (an app may read its own uid's log)
        val logcat = try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "logcat -d -b main,system,crash -t 4000"))
            val out = p.inputStream.bufferedReader().readText()
            if (out.isBlank()) throw Exception("empty")
            out
        } catch (_: Exception) {
            try {
                Runtime.getRuntime()
                    .exec(arrayOf("logcat", "-d", "--pid=${android.os.Process.myPid()}"))
                    .inputStream.bufferedReader().readText()
            } catch (_: Exception) { "" }
        }
        val logcatLabel = if (logcat.contains("beginning of")) "device (root, all buffers — other apps' lines may appear)" else "this app only (non-root fallback)"
        sb.append("\n=== logcat ($logcatLabel) ===\n")
        sb.append(logcat.ifEmpty { "(unavailable)" })
        sb.append("\n")
        // root-gated: the live chain state (empty section when su fails —
        // e.g. the very no-root situation this report may be about)
        val dump = try {
            val cmd = buildString {
                append("echo '=== iptables-save ==='; iptables-save; ")
                append("echo '=== ip6tables-save ==='; ip6tables-save; ")
                append("echo '=== counters: FORWARD ==='; iptables -L FORWARD -v -n | head -20; ")
                append("echo '=== counters: WHITELIST ==='; iptables -L WHITELIST -v -n | head -40")
            }
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", cmd))
            p.inputStream.bufferedReader().readText().trim()
        } catch (_: Exception) { "" }
        sb.append("\n=== live chains (root) ===\n")
        sb.append(dump.ifEmpty { "(unavailable — root not granted or su failed)" })
        sb.append("\n")
        return sb.toString()
    }

    /** Launch the system save dialog; the result is written by WriteResult. */
    private fun save(activity: Activity, content: String, suggestedName: String, mime: String) {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = mime
            putExtra(Intent.EXTRA_TITLE, suggestedName)
        }
        activity.startActivityForResult(intent, REQUEST_SAVE)
        // content handed to the activity via a holder (SAF result arrives
        // in onActivityResult; the app uses a static holder for brevity)
        PendingWrite.content = content
    }

    /** The BINARY payload save (the signed/encrypted export bundles —
     *  the container is binary-safe by design; a String round-trip is
     *  not). Same SAF flow as the text save. */
    private fun save(activity: Activity, bytes: ByteArray, suggestedName: String, mime: String) {
        val intent = Intent(Intent.ACTION_CREATE_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = mime
            putExtra(Intent.EXTRA_TITLE, suggestedName)
        }
        activity.startActivityForResult(intent, REQUEST_SAVE)
        PendingWrite.bytes = bytes
        PendingWrite.content = null
    }

    /** Static holder for the SAF result flow. `content` = text payloads
     *  (ruleset/log); `bytes` = binary payloads (the backup zip) — a
     *  zip through a String round-trip corrupts it. */
    object PendingWrite {
        @Volatile var content: String? = null
        @Volatile var bytes: ByteArray? = null
    }

    /** Holder for the picked backup file (read at the result callback). */
    object PendingRestore {
        @Volatile var uri: android.net.Uri? = null
    }

    /** The import-side pre-pass: an OpenPGP-encrypted export decrypts via
     *  the plugged card (the card's own PIN + touch — no app-level
     *  prompt; "prompt it not"), a signed container verifies against its
     *  EMBEDDED pubkey (any device can verify — no prior pin needed),
     *  and a legacy plaintext file passes through unchanged. Returns the
     *  PLAIN inner content (the backup zip bytes / the ruleset text) for
     *  the existing importers, or throws with the user-facing reason.
     */
    fun prepareRestoreContent(activity: android.app.Activity, raw: ByteArray, pin: CharArray): ByteArray {
        val bytes = if (SignedExport.isEncrypted(raw)) {
            YubiKeyCard.decryptEnvelopeBytes(
                activity, raw, pin,
                log = { android.util.Log.i("ExportHelper", "decrypt: $it") },
                touch = { op -> op() },
            )
        } else raw
        return if (SignedExport.isContainer(bytes)) SignedExport.verifyAndExtract(bytes) else bytes
    }

    /** TRUE when the picked restore file needs the card + PIN round-trip
     *  (the UI shows the PIN dialog before the background work). */
    fun restoreContentNeedsCard(raw: ByteArray): Boolean = SignedExport.isEncrypted(raw)

    /**
     * The ruleset-loading pre-pass for the TEXT importers (the same
     * semantics as [prepareRestoreContent]): a signed container unwraps
     * + verifies against its EMBEDDED pubkey; an OpenPGP-encrypted one
     * decrypts via the plugged card first ([askPin] drives the UI's PIN
     * dialog — the card's touch is the hardware's own); a legacy
     * plaintext file passes through untouched. [onReady] receives the
     * import bytes (null = canceled/failed — the reason already went to
     * [onError]).
     */
    fun unwrapImportBytes(
        activity: androidx.fragment.app.FragmentActivity,
        raw: ByteArray,
        askPin: ((cb: (CharArray?) -> Unit) -> Unit),
        onError: (String) -> Unit,
        onReady: (ByteArray?) -> Unit,
    ) {
        when {
            SignedExport.isEncrypted(raw) -> askPin { pin ->
                if (pin == null || pin.isEmpty()) {
                    onReady(null)
                    return@askPin
                }
                Thread {
                    try {
                        val plain = YubiKeyCard.decryptEnvelopeBytes(
                            activity, raw, pin,
                            log = { android.util.Log.i("ExportHelper", "import-decrypt: $it") },
                            touch = { op -> op() },
                        )
                        activity.runOnUiThread { deliverVerifiedImport(plain, onError, onReady) }
                    } catch (e: OpenPgpPinRejected) {
                        activity.runOnUiThread { onError(e.message ?: "the OpenPGP PIN was rejected") }
                        onReady(null)
                    } catch (e: Exception) {
                        activity.runOnUiThread { onError("import decrypt failed: ${e.message}") }
                        onReady(null)
                    }
                }.start()
            }
            SignedExport.isContainer(raw) -> deliverVerifiedImport(raw, onError, onReady)
            else -> onReady(raw) // the legacy plaintext passthrough
        }
    }

    private fun deliverVerifiedImport(
        bytes: ByteArray,
        onError: (String) -> Unit,
        onReady: (ByteArray?) -> Unit,
    ) {
        try {
            onReady(SignedExport.verifyAndExtract(bytes))
        } catch (e: SignedExport.VerificationFailure) {
            onError(e.message ?: "the export failed verification")
            onReady(null)
        }
    }

    /** The OpenPGP PIN prompt (a plain AlertDialog — it opens from both
     *  the Compose callbacks and the background-thread continuations).
     *  [cb] receives the typed PIN or null on cancel. */
    fun showOpenPgpPinDialog(
        activity: androidx.fragment.app.FragmentActivity,
        title: String,
        cb: (CharArray?) -> Unit,
    ) {
        activity.runOnUiThread {
            val input = android.widget.EditText(activity).apply {
                transformationMethod = android.text.method.PasswordTransformationMethod.getInstance()
                hint = "OpenPGP PIN"
            }
            android.app.AlertDialog.Builder(activity)
                .setTitle(title)
                .setMessage("The attached security key decrypts this import — enter its OpenPGP PIN, then touch the key when it blinks.")
                .setView(input)
                .setPositiveButton("decrypt") { _, _ -> cb(input.text.toString().toCharArray()) }
                .setNegativeButton("cancel") { _, _ -> cb(null) }
                .setOnCancelListener { cb(null) }
                .show()
        }
    }

    /** The picked import file's RAW bytes (the signed/encrypted
     *  containers are binary-shaped — the text decode happens after the
     *  unwrap). Same size guard as [readTextFromUri]. */
    fun readBytesFromUri(context: Context, uri: android.net.Uri, error: (String) -> Unit): ByteArray? {
        return try {
            context.contentResolver.openInputStream(uri)?.use { input ->
                val cap = IMPORT_MAX_BYTES + 1
                val buf = java.io.ByteArrayOutputStream()
                val chunk = ByteArray(64 * 1024)
                while (true) {
                    val n = input.read(chunk, 0, minOf(chunk.size.toLong(), cap - buf.size()).toInt())
                    if (n < 0) break
                    buf.write(chunk, 0, n)
                    if (buf.size() > IMPORT_MAX_BYTES) {
                        error("file too large (max ${IMPORT_MAX_BYTES / 1024} KiB)")
                        return null
                    }
                }
                buf.toByteArray()
            } ?: run { error("cannot open file"); null }
        } catch (_: Exception) {
            error("cannot read file")
            null
        }
    }

    /** Restore/Enroll progress signal (AppNav observes): the interstitial
     *  shows while [active]; the title/progress/log-tail render live.     *  Flipping false invokes [onComplete] (the restore path bumps the
     *  AppNav store epoch — fresh scoped states; enroll leaves it unset).
     *  State writes are thread-safe (Compose snapshots) — the background
     *  rebuild/keygen threads write directly. */
    object ProgressEvents {
        val active = androidx.compose.runtime.mutableStateOf(false)
        val title = androidx.compose.runtime.mutableStateOf("")
        val progress = androidx.compose.runtime.mutableStateOf(0)
        val total = androidx.compose.runtime.mutableStateOf(0) // 0 = indeterminate (spinner)
        val lines = androidx.compose.runtime.mutableStateOf(listOf<String>())

        /** Whether done() should trigger AppNav's post-epoch state reload
         *  (the RESTORE flow bumps the store epoch; a plain export push
         *  must NOT — the stores are untouched). */
        @Volatile var bumpEpochOnDone: Boolean = false

        var onComplete: (() -> Unit)? = null

        fun begin(title: String, bumpEpoch: Boolean = false) {
            this.title.value = title
            progress.value = 0
            total.value = 0
            lines.value = emptyList()
            bumpEpochOnDone = bumpEpoch
            active.value = true
        }

        fun logLine(s: String) {
            lines.value = (lines.value + s).takeLast(12)
        }

        fun step() {
            progress.value += 1
        }

        fun done() {
            active.value = false
            if (bumpEpochOnDone) onComplete?.invoke()
            onComplete = null
            bumpEpochOnDone = false
        }
    }

    /**
     * The restore flow, stage 1 (picker): gate FIRST (restore only on
     * an empty config set — repoIsEmpty), then the SAF open dialog.
     * Stage 2 (verification + rebuild) runs at the result callback
     * ([handleRestoreResult], registered via MainActivity.pendingCallbacks).
     */
    fun restoreBackup(activity: Activity): String? {
        // (the keyless case no longer dead-ends here: the Settings flow
        // auto-enrolls via its own ceremony before calling this)
        val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
            addCategory(Intent.CATEGORY_OPENABLE)
            type = "*/*"
            putExtra(Intent.EXTRA_MIME_TYPES, arrayOf(MIME_ZIP, MIME_TEXT, "application/pgp-encrypted", "application/pgp-signature"))
        }
        activity.startActivityForResult(intent, REQUEST_RESTORE)
        return null // picker launched; the callback continues
    }

    data class RestorePlan(val servers: Int, val domains: Int, val ips: Int, val daemonEnabled: Boolean)

    /**
     * The restore flow, stage 2 (the result callback): unwrap (the
     * signed/encrypted container — decrypt via the plugged card when
     * armored, verify against the EMBEDDED pubkey) → unzip → VERIFY
     * (all-or-nothing) → Gatekeeper → rebuild. Runs OUTSIDE the compose
     * tree (MainActivity), so the store instances are created here.
     *
     * Verification BEFORE any state change: the OUTER container's
     * signature (the exporting device's screenlock key, riding the
     * bundle), then every zipped server's signed files against ITS OWN
     * zipped pubkey. Then ONE Gatekeeper ceremony re-signs everything
     * with THIS device's key: fresh git history from v1, local pubkey
     * pinned, the zipped daemon_enabled flag honored.
     * [onResult] reports the outcome line (main thread).
     */
    fun handleRestoreResult(
        activity: Activity,
        requestCode: Int,
        resultCode: Int,
        data: Intent?,
        onResult: (String) -> Unit,
    ) {
        if (requestCode != REQUEST_RESTORE) return
        val fa = activity as? androidx.fragment.app.FragmentActivity
        val uri = data?.data
        if (resultCode != Activity.RESULT_OK || uri == null) return
        val context = activity
        Thread {
            val raw = readBytesFromUri(context, uri) { msg ->
                activity.runOnUiThread { onResult(msg) }
            } ?: return@Thread
            if (fa != null && (SignedExport.isEncrypted(raw) || SignedExport.isContainer(raw))) {
                // the unwrap rides the main thread only for the PIN
                // dialog; the card op blocks the worker it starts
                activity.runOnUiThread {
                    unwrapImportBytes(fa, raw,
                        askPin = { cb -> showOpenPgpPinDialog(fa, "Restore encrypted export", cb) },
                        onError = { msg -> onResult("restore ABORTED — $msg") },
                        onReady = { plain ->
                            if (plain == null) onResult("restore canceled")
                            else runRestoreFromBytes(activity, context, plain, onResult)
                        })
                }
            } else {
                // the legacy plaintext/zip (or a non-activity context —
                // no PIN prompt possible; passthrough)
                runRestoreFromBytes(activity, context, raw, onResult)
            }
        }.start()
    }

    /** The restore's second half (the decrypted/verified bytes → the
     *  existing unzip → verify → Gatekeeper → rebuild flow). */
    private fun runRestoreFromBytes(
        activity: Activity,
        context: Context,
        plain: ByteArray,
        onResult: (String) -> Unit,
    ) {
        Thread {
            val result = try {
                // 1. unzip to a scratch dir
                val tmp = File(context.cacheDir, "restore-tmp")
                tmp.deleteRecursively()
                tmp.mkdirs()
                val n = unzipToDir(java.io.ByteArrayInputStream(plain), tmp)
                if (n == 0) throw IllegalArgumentException("backup is empty")
                // 2. VERIFY (all-or-nothing)
                val failures = verifyBackupDir(tmp)
                if (failures.isNotEmpty()) {
                    tmp.deleteRecursively()
                    activity.runOnUiThread {
                        onResult("restore ABORTED — verification failed:\n" +
                            failures.take(3).joinToString("\n"))
                    }
                    return@Thread
                }
                // 3. the plan (counts for the gatekeeper subtitle)
                val serversDir = File(tmp, "servers")
                val servers = serversDir.listFiles()?.filter { it.isDirectory }
                    ?.sortedBy { it.name } ?: emptyList()
                var domains = 0
                var ips = 0
                for (s in servers) {
                    domains += Canonicalizer.readWireEntries(File(s, "whitelist"))?.size ?: 0
                    ips += (Canonicalizer.readWireEntries(File(s, "tcp/whitelist_cidrs"))?.size ?: 0)
                    ips += (Canonicalizer.readWireEntries(File(s, "udp/whitelist_cidrs"))?.size ?: 0)
                }
                // 4. ONE gatekeeper ceremony for the whole rebuild.
                // MAIN THREAD REQUIRED: BiometricPrompt/FragmentManager
                // state checks throw "must be called by main thread of
                // fragment host" when constructed off-main (the live
                // failure). The background thread here hops to main for
                // the prompt; the callbacks below run on main already
                // (getMainExecutor), and their heavy work re-hops to IO.
                activity.runOnUiThread {
                    dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                        activity as androidx.fragment.app.FragmentActivity,
                        title = "Restore servers",
                        subtitle = "${servers.size} server(s), $domains domains, $ips ips — re-signed with this device's key",
                        onSuccess = {
                            Thread {
                                val outcome = runCatching {
                                    ProgressEvents.begin("restoring servers…")
                                    ProgressEvents.logLine("verified: $servers.size server(s) OK")
                                    ProgressEvents.total.value = servers.size
                                    rebuildFromBackup(context, servers)
                                }.fold(
                                    { r -> r },
                                    { e -> "restore failed: ${e.message}" },
                                )
                                tmp.deleteRecursively()
                                // end() hides the interstitial AND bumps
                                // the AppNav store epoch (fresh restore of
                                // every scoped state) — even on failure (a
                                // partial rebuild is real on disk; the UI
                                // must show it)
                                activity.runOnUiThread {
                                    ProgressEvents.done()
                                    onResult(outcome)
                                }
                            }.start()
                        },
                        onError = { msg ->
                            tmp.deleteRecursively()
                            onResult("restore canceled: $msg")
                        },
                    )
                }
                null // the outcome flows via onResult above
            } catch (e: Exception) {
                "restore failed: ${e.message}"
            }
            if (result != null) activity.runOnUiThread { onResult(result) }
        }.start()
    }

    /** The rebuild: per server — create, import (fresh v1+ history,
     *  local pubkey + sigs), signed config, saved daemon_enabled flag.
     *  A failed server is NAMED in the error (the runCatching here used
     *  to swallow which server died). */
    private fun rebuildFromBackup(context: Context, servers: List<File>): String {
        val signFn = { v: Long, c: ByteArray -> dev.dnswhitelist.app.security.SigningKey.sign(v, c) }
        var restored = 0
        var lastEnabled = true
        for (s in servers) {
            val name = s.name
            try {
                ProgressEvents.logLine("$name: importing…")
                DeviceStore.createServer(context, name)
                val domains = Canonicalizer.readWireEntries(File(s, "whitelist")) ?: emptySet()
                val tcp = Canonicalizer.readWireEntries(File(s, "tcp/whitelist_cidrs"))?.filter { Canonicalizer.isIpOrCidr(it) }?.toSet() ?: emptySet()
                val udp = Canonicalizer.readWireEntries(File(s, "udp/whitelist_cidrs"))?.filter { Canonicalizer.isIpOrCidr(it) }?.toSet() ?: emptySet()
                val st = dev.dnswhitelist.app.store.WhitelistState(
                    dev.dnswhitelist.app.store.HandoffStore(context, name), name,
                )
                st.import(domains, tcp, udp, signFn, context, replace = true)
                // full detail: the per-file signed pushes (publish) + the
                // audit commit landed inside import
                ProgressEvents.logLine(
                    "$name: published (${domains.size} domains, ${tcp.size + udp.size} ips)",
                )
                // the SAVED flag (the zip's wire-format daemon_enabled file);
                // garbage/absent → on (restore intent: enforcement comes up)
                val flagFile = File(s, "daemon_enabled")
                val flagBody = if (flagFile.exists()) {
                    val entries = Canonicalizer.readWireEntries(flagFile)
                    entries?.firstOrNull()?.lowercase()
                } else null
                val enabled = flagBody != "off"
                DeviceStore.setDaemonEnabled(context, enabled)
                lastEnabled = enabled
                ProgressEvents.logLine("$name: daemon_enabled=${if (enabled) "on" else "off"}")
                ProgressEvents.step()
                restored++
            } catch (e: Exception) {
                ProgressEvents.logLine("$name: FAILED — ${e.message}")
                throw IllegalStateException("server '$name': ${e.message}", e)
            }
        }
        // the supervisor respawn picks everything up (the ACTIVE server's
        // daemon restarts with its restored state)
        context.startForegroundService(
            Intent(context, dev.dnswhitelist.app.supervisor.DaemonSupervisorService::class.java)
                .setAction(dev.dnswhitelist.app.supervisor.DaemonSupervisorService.ACTION_RESTART),
        )
        return "restored $restored server(s) (daemon_enabled: ${if (lastEnabled) "on" else "off"}) — restart issued"
    }

    /** Called from MainActivity.onActivityResult. */
    fun handleSaveResult(context: Context, requestCode: Int, data: Intent?) {
        if (requestCode != REQUEST_SAVE) return
        val uri = data?.data ?: return
        try {
            context.contentResolver.openOutputStream(uri)?.use { os ->
                PendingWrite.bytes?.let { bytes ->
                    os.write(bytes) // binary payload (the backup zip)
                    PendingWrite.bytes = null
                } ?: PendingWrite.content?.let { content ->
                    os.write(content.toByteArray(Charsets.UTF_8))
                    PendingWrite.content = null
                }
            }
        } catch (_: Exception) {
        }
    }
}

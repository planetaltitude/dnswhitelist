package dev.dnswhitelist.app.ui

import android.app.Activity
import android.content.Context
import android.content.Intent
import dev.dnswhitelist.app.store.DeviceStore
import java.io.File

/**
 * Export helpers (Settings): ruleset (active server's canonical files)
 * and daemon log (device head), written via the system save dialog
 * (SAF CreateDocument — no storage permission, user picks the name).
 */
object ExportHelper {

    private const val MIME_TEXT = "text/plain"

    /** Combined ruleset: whitelist + both IP files, labeled sections. */
    fun exportRuleset(context: Context, activeServer: String) {
        val activity = context as? android.app.Activity ?: return
        val dir: java.io.File = DeviceStore.serverDir(context, activeServer)
        val sb = StringBuilder()
        sb.appendLine("# server: $activeServer (exported)")
        sb.appendLine("# --- whitelist ---")
        sb.appendLine(File(dir, "whitelist.txt").takeIf { it.exists() }?.readText() ?: "")
        sb.appendLine("# --- tcp/whitelist_cidrs ---")
        sb.appendLine(File(dir, "tcp/whitelist_cidrs").takeIf { it.exists() }?.readText() ?: "")
        sb.appendLine("# --- udp/whitelist_cidrs ---")
        sb.appendLine(File(dir, "udp/whitelist_cidrs").takeIf { it.exists() }?.readText() ?: "")
        save(activity, sb.toString(), "dnswhitelist-$activeServer-ruleset.txt", MIME_TEXT)
    }

    /** Log export: the device head's daemon.log (root-owned; read via su). */
    fun exportLog(context: Context) {
        val activity = context as? android.app.Activity ?: return
        val f: java.io.File = DeviceStore.logFile(context)
        val content = try {
            val p = Runtime.getRuntime().exec(arrayOf("su", "-c", "cat ${f.absolutePath}"))
            p.inputStream.bufferedReader().readText()
        } catch (_: Exception) {
            f.takeIf { it.exists() }?.readText() ?: ""
        }
        save(activity, content, "dnswhitelist-daemon-log.txt", MIME_TEXT)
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

    const val REQUEST_SAVE = 4201

    /** Static holder for the SAF result flow (small payloads only). */
    object PendingWrite {
        @Volatile var content: String? = null
    }

    /** Called from MainActivity.onActivityResult. */
    fun handleSaveResult(context: Context, requestCode: Int, data: Intent?) {
        if (requestCode != REQUEST_SAVE) return
        val uri = data?.data ?: return
        val content = PendingWrite.content ?: return
        PendingWrite.content = null
        try {
            context.contentResolver.openOutputStream(uri)?.use { os ->
                os.write(content.toByteArray(Charsets.UTF_8))
            }
        } catch (_: Exception) {
        }
    }
}

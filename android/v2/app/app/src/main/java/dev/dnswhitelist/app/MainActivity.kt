package dev.dnswhitelist.app

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import dev.dnswhitelist.app.supervisor.DaemonSupervisorService
import dev.dnswhitelist.app.ui.AppNav
import dev.dnswhitelist.app.ui.ExportHelper

/**
 * App lifecycle == daemon lifecycle (FLOWS F1/F4), MODULATED BY THE
 * TEARDOWN POLICY (Settings):
 * - fail_closed / fail_open: supervisor starts on open, stops on close.
 * - keep_alive: the service keeps running when the app closes (the
 *   daemon keeps enforcing); on service death the supervisor posts a
 *   full-screen-intent notification that reopens the app (best-effort
 *   by OS policy). No boot persistence in any mode.
 */
class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // The sync transport's identity hooks: the card ops take a
        // Context; the OpenPGP PIN prompt must open on Main while the
        // SSH handshake blocks its worker thread.
        dev.dnswhitelist.app.crypto.SshSyncTransport.appContext = applicationContext
        dev.dnswhitelist.app.crypto.SshSyncTransport.uiRunner = { r -> runOnUiThread(r) }
        dev.dnswhitelist.app.crypto.SshSyncTransport.pinPrompt = { cb ->
            dev.dnswhitelist.app.ui.ExportHelper.showOpenPgpPinDialog(
                this, "OpenPGP PIN — the security key signs the push", cb)
        }
        setContent {
            MaterialTheme {
                Surface { AppNav() }
            }
        }
    }

    override fun onStart() {
        super.onStart()
        startForegroundService(Intent(this, DaemonSupervisorService::class.java))
    }

    override fun onDestroy() {
        // keep_alive machinery ALWAYS (the daemon survives app closes;
        // START_STICKY revives the supervisor). The only way to stop =
        // the Settings daemon toggle (Gatekeeper-gated signed flag).
        super.onDestroy()
    }

    @Deprecated("Deprecated in Java")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        ExportHelper.handleSaveResult(this, requestCode, data)
        // one-shot per-request-code callbacks (restore + the page import
        // pickers): the flow that launched the picker registered its
        // continuation here; consume and clear
        pendingCallbacks.remove(requestCode)?.invoke(resultCode, data)
    }

    companion object {
        /** One-shot SAF-result callbacks, keyed by request code (the
         *  restore flow + the domains/ips import pickers). ConcurrentHashMap
         *  is thread-safe; the map reference itself never changes. */
        val pendingCallbacks = java.util.concurrent.ConcurrentHashMap<Int, (Int, Intent?) -> Unit>()
    }
}

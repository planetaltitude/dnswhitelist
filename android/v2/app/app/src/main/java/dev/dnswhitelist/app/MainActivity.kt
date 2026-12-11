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

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        ExportHelper.handleSaveResult(this, requestCode, data)
        // the restore flow's verification + rebuild run in AppNav's
        // registered callback (the store + Gatekeeper live there)
        restoreCallback?.invoke(resultCode, data)
        restoreCallback = null
    }

    companion object {
        /** One-shot restore-result callback (set by the Settings page's
         *  restore flow; consumed by the next onActivityResult). */
        @Volatile var restoreCallback: ((Int, Intent?) -> Unit)? = null
    }
}

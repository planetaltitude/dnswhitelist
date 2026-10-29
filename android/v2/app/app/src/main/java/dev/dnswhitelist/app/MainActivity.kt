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
        // swipe-away/back-out close: teardown UNLESS keep_alive (the
        // daemon keeps running by user choice)
        val prefs = getSharedPreferences("settings", 0)
        val mode = prefs.getString("teardown_policy", "fail_closed") ?: "fail_closed"
        if (isFinishing && mode != "keep_alive") {
            stopService(Intent(this, DaemonSupervisorService::class.java)
                .setAction(DaemonSupervisorService.ACTION_STOP))
        }
        super.onDestroy()
    }

    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        ExportHelper.handleSaveResult(this, requestCode, data)
    }
}

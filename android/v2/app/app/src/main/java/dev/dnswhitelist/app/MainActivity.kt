package dev.dnswhitelist.app

import android.content.Intent
import android.os.Bundle
import androidx.appcompat.app.AppCompatActivity
import androidx.activity.compose.setContent
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import dev.dnswhitelist.app.supervisor.DaemonSupervisorService
import dev.dnswhitelist.app.ui.AppNav

/**
 * App lifecycle == daemon lifecycle (FLOWS F1/F4): the supervisor service
 * starts on app open (spawns the root daemon) and stops on app close
 * (teardown, fail-closed). No boot persistence.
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
        // swipe-away/back-out close: fail-closed teardown (F4)
        if (isFinishing) {
            stopService(Intent(this, DaemonSupervisorService::class.java)
                .setAction(DaemonSupervisorService.ACTION_STOP))
        }
        super.onDestroy()
    }
}

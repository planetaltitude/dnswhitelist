package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp

/**
 * Settings page: user-facing daemon options. Persisted in
 * SharedPreferences ("settings"); the supervisor reads them into
 * daemon_config.json on every spawn, so a toggle takes effect on the
 * next app open (config is re-written per spawn).
 */
@Composable
fun SettingsPage() {
    val context = LocalContext.current
    val prefs = remember { context.getSharedPreferences("settings", 0) }

    // PERSIST_FAIL_CLOSED: keep the raw :53 fail-closed drops after app
    // teardown — tether clients keep a DNS blackhole while the app is
    // closed (default ON: fail-closed posture; the toggle relaxes it).
    var persistFailClosed by remember {
        mutableStateOf(prefs.getBoolean("persist_fail_closed", true))
    }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Settings", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(12.dp))
        Row(verticalAlignment = androidx.compose.ui.Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Fail-closed DNS while closed")
                Text(
                    "Keep blocking tether DNS after the app is closed " +
                        "(clients cannot resolve anything until the app " +
                        "is reopened). Off: tether reverts to plain " +
                        "vpnhotspot behaviour when closed.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Spacer(Modifier.width(8.dp))
            Switch(
                checked = persistFailClosed,
                onCheckedChange = { checked ->
                    persistFailClosed = checked
                    prefs.edit().putBoolean("persist_fail_closed", checked).apply()
                },
            )
        }
        Spacer(Modifier.height(16.dp))
        Text(
            "Changes apply on the next app open (the daemon config is " +
                "rewritten at every start).",
            style = MaterialTheme.typography.labelSmall,
        )
    }
}

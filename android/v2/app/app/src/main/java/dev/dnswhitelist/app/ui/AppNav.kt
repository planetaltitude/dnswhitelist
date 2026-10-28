package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Settings
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import dev.dnswhitelist.app.store.HandoffStore
import dev.dnswhitelist.app.store.WhitelistState

/**
 * Three pages (APK_SCOPE v2 §4): Domains (gated CRUD), IPs (log parse →
 * PTR → gated add), Logs (tail + filter chips). File IPC only.
 *
 * One HandoffStore + WhitelistState for the whole app (hoisted here):
 * pages come and go with the NavHost back stack — per-page instances
 * restarted from empty sets and re-import churned the audit history
 * (a duplicate v1 commit per visit) and published dummy signatures over
 * the real handoff. IpsPage.addIp on a fresh instance would even wipe
 * the domains from the repo + handoff.
 */
@Composable
fun AppNav() {
    val nav = rememberNavController()
    val context = androidx.compose.ui.platform.LocalContext.current
    val handoff = remember { HandoffStore(context) }
    val state = remember { WhitelistState(handoff) }

    // Startup restore (F1): read the repo files into memory (no commit,
    // no publish), then re-present the last signed handoff bytes for a
    // fresh daemon. IO dispatcher (JGit/disk); a failure must never
    // crash the app at launch.
    LaunchedEffect(Unit) {
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching {
                if (dev.dnswhitelist.app.security.SigningKey.exists()) {
                    state.restore()
                    handoff.republishAll()
                }
            }.onFailure { e ->
                android.util.Log.w("AppNav", "state restore failed", e)
            }
        }
    }

    val entries = listOf(
        Triple("domains", "Domains", Icons.Filled.Dns),
        Triple("ips", "IPs", Icons.Filled.Block),
        Triple("logs", "Logs", Icons.Filled.Description),
        Triple("settings", "Settings", Icons.Filled.Settings),
    )
    val backStack by nav.currentBackStackEntryAsState()
    val current = backStack?.destination?.route ?: "domains"
    Scaffold(
        bottomBar = {
            NavigationBar {
                entries.forEach { (route, label, icon) ->
                    NavigationBarItem(
                        selected = current == route,
                        onClick = { nav.navigate(route) { launchSingleTop = true } },
                        icon = { Icon(icon, contentDescription = label) },
                        label = { Text(label) },
                    )
                }
            }
        },
    ) { padding ->
        NavHost(nav, startDestination = "domains", Modifier.padding(padding)) {
            composable("domains") { DomainsPage(handoff, state) }
            composable("ips") { IpsPage(handoff, state) }
            composable("logs") { LogsPage(handoff, state) }
            composable("settings") { SettingsPage() }
        }
    }
}

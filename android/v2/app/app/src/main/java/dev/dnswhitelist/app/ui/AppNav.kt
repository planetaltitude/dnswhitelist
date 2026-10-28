package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Dns
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController

/**
 * Three pages (APK_SCOPE v2 §4): Domains (gated CRUD), IPs (log parse →
 * PTR → gated add), Logs (tail + filter chips). File IPC only.
 */
@Composable
fun AppNav() {
    val nav = rememberNavController()
    val entries = listOf(
        Triple("domains", "Domains", Icons.Filled.Dns),
        Triple("ips", "IPs", Icons.Filled.Block),
        Triple("logs", "Logs", Icons.Filled.Description),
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
            composable("domains") { DomainsPage() }
            composable("ips") { IpsPage() }
            composable("logs") { LogsPage() }
        }
    }
}

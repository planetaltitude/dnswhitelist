package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.ui.unit.dp
import androidx.compose.material3.Icon
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Modifier
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Block
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Dns
import androidx.compose.material.icons.filled.Lan
import androidx.compose.material.icons.filled.Settings
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.currentBackStackEntryAsState
import androidx.navigation.compose.rememberNavController
import dev.dnswhitelist.app.store.HandoffStore
import dev.dnswhitelist.app.store.WhitelistState

/**
 * Pages (APK_SCOPE v2 §4): Domains (gated CRUD), IPs (the whitelist-IPs
 * manager: gated CRUD), IP Blocks (log parse → PTR → gated grant),
 * Logs (tail + filter chips). File IPC only.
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
    // Active server scopes everything: handoff dir, version counters,
    // repo folder (two-head layout). Keyed remember: a switch rebuilds
    // the scoped stores, and the LaunchedEffect below is keyed on the
    // same value so restore+republish re-runs for the new one.
    var activeServer by remember {
        mutableStateOf(dev.dnswhitelist.app.store.DeviceStore.activeServer(context))
    }
    // STORE EPOCH: bumped when a restore finishes — the scoped stores
    // re-key (fresh WhitelistStates) and restore() re-reads the disk:
    // without this the pages held the STALE in-memory sets (blank/partial
    // lists after a restore until a focus-loss recreation re-ran restore).
    var storeEpoch by remember { mutableStateOf(0) }
    val restoring = remember { ExportHelper.ProgressEvents.active }
    val handoff = remember(activeServer, storeEpoch) {
        dev.dnswhitelist.app.store.HandoffStore(context, activeServer)
    }
    val state = remember(activeServer, storeEpoch) {
        dev.dnswhitelist.app.store.WhitelistState(handoff, activeServer)
    }

    // Startup/switch restore (F1): migrate legacy state first (one-shot),
    // then read the repo files into memory (no commit, no publish), then
    // re-present the last signed handoff bytes for a fresh daemon. IO
    // dispatcher (JGit/disk); a failure must never crash the app.
    // Keyed on activeServer: a server switch re-keys the scoped stores
    // (fresh WhitelistState with empty sets) — without the re-run the
    // first gated edit on the new server would commit the EMPTY state
    // over that server's repo files + handoff (observed live: switching
    // a→b→a then adding a domain wiped a's allowlist).
    LaunchedEffect(activeServer, storeEpoch) {
        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
            runCatching {
                dev.dnswhitelist.app.store.DeviceStore.migrateLegacyIfNeeded(
                    context, dev.dnswhitelist.app.store.DeviceStore.DEFAULT_SERVER,
                )
                // restore ALWAYS: the in-memory sets must mirror the repo
                // files even when the key is frozen (new screen lock
                // invalidated it — setInvalidatedByBiometricEnrollment).
                // Without this, the first gated edit after re-enrollment
                // would publish from EMPTY memory and wipe the whitelist.
                state.restore()
                // re-presenting old bytes + old sigs needs the old key's
                // files to still verify — gated on a usable key.
                if (dev.dnswhitelist.app.security.SigningKey.exists()) {
                    handoff.republishAll()
                }
            }.onFailure { e ->
                android.util.Log.w("AppNav", "state restore failed", e)
             }
         }
     }

    // RESTORE/ENROLL INTERSTITIAL: while the operation runs, block the
    // whole scaffold (navigation mid-rebuild would read half-built
    // stores); a determinate bar when the total is known (restore: per
    // server), a spinner otherwise (enroll keygen); the log tail below
    // (monospace, newest at bottom, auto-scrolled). On completion: bump
    // the epoch (fresh scoped stores + restore) and stay on Settings
    // (the result message shows there).
    LaunchedEffect(Unit) {
        ExportHelper.ProgressEvents.onComplete = { storeEpoch++ }
    }
    if (restoring.value) {
        val scroll = androidx.compose.foundation.rememberScrollState()
        val lines = ExportHelper.ProgressEvents.lines.value
        LaunchedEffect(lines.size) {
            if (lines.isNotEmpty()) scroll.animateScrollTo(scroll.maxValue)
        }
        Box(
            Modifier.fillMaxSize().padding(24.dp),
            contentAlignment = androidx.compose.ui.Alignment.Center,
        ) {
            Column(horizontalAlignment = androidx.compose.ui.Alignment.CenterHorizontally) {
                Text(ExportHelper.ProgressEvents.title.value, style = MaterialTheme.typography.titleMedium)
                Spacer(Modifier.height(16.dp))
                val total = ExportHelper.ProgressEvents.total.value
                if (total > 0) {
                    val p = ExportHelper.ProgressEvents.progress.value
                    androidx.compose.material3.LinearProgressIndicator(
                        progress = { p.toFloat() / total },
                        modifier = Modifier.fillMaxSize().height(12.dp),
                    )
                    Spacer(Modifier.height(4.dp))
                    Text("$p / $total", style = MaterialTheme.typography.labelSmall)
                } else {
                    androidx.compose.material3.CircularProgressIndicator()
                }
                Spacer(Modifier.height(20.dp))
                Column(
                    Modifier
                        .height(230.dp)
                        .verticalScroll(scroll),
                ) {
                    for (line in lines) {
                        Text(
                            line,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
                        )
                    }
                }
            }
        }
        return
    }

    val entries = listOf(
        Triple("domains", "Domains", Icons.Filled.Dns),
        Triple("ipblocks", "IP Blocks", Icons.Filled.Block),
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
            composable("domains") { DomainsPage(handoff, state, activeServer) }
            composable("ipblocks") { IpHubPage(handoff, state, activeServer) }
            composable("logs") { LogsPage(handoff, state) }
            composable("settings") {
                SettingsPage(
                    activeServer = activeServer,
                    onServerSwitched = {
                        // DeviceStore.setActiveServer ran (gated);
                        // re-key the scoped stores for the new server
                        activeServer =
                            dev.dnswhitelist.app.store.DeviceStore.activeServer(context)
                        // Restart the daemon via explicit ACTION_RESTART:
                        // HANDOFF_DIR is per-process (baked into the
                        // config at spawn). A full respawn regenerates
                        // the config pointing at the new server folder —
                        // the daemon then loads that server's whitelist.
                        // Without this the running daemon keeps serving
                        // the OLD server (Stage 5: co2 added but daemon
                        // still on server_default → domains stayed
                        // blocked). The explicit action bypasses
                        // adoption, which must never keep the old
                        // server's daemon alive across a switch.
                        context.startForegroundService(
                            android.content.Intent(
                                context,
                                dev.dnswhitelist.app.supervisor.DaemonSupervisorService::class.java,
                            ).setAction(
                                dev.dnswhitelist.app.supervisor.DaemonSupervisorService.ACTION_RESTART
                            )
                        )
                    },
                )
            }
        }
    }
}

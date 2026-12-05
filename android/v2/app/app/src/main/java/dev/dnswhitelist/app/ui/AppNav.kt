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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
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
import kotlinx.coroutines.launch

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
    // Active server scopes everything: handoff dir, version counters,
    // repo folder (two-head layout). Keyed remember: a switch rebuilds
    // the scoped stores, and the LaunchedEffect below is keyed on the
    // same value so restore+republish re-runs for the new one.
    var activeServer by remember {
        mutableStateOf(dev.dnswhitelist.app.store.DeviceStore.activeServer(context))
    }
    val handoff = remember(activeServer) {
        dev.dnswhitelist.app.store.HandoffStore(context, activeServer)
    }
    val state = remember(activeServer) {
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
    LaunchedEffect(activeServer) {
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
        // One-shot algorithm upgrade (F5 re-enroll): fire exactly once,
        // on the first startup where the existing key is weaker than the
        // strongest the device supports. The prompt is the auto-upgrade —
        // Keystore signing is per-use gated, so the "automatic" run is
        // one biometric confirmation at startup, then the ENTIRE flow
        // (new key → re-sign whitelist + cidrs + write the v2 pubkey with
        // the new algo tag, all data together) runs inside onSuccess, and
        // the daemon restarts so it re-pins the new trust root. Consumed
        // on ANY outcome (success or cancel): this window only.
        // On the MAIN thread, onSuccess may only START the work: 30
        // keystore ops block ~10s → ANR (observed). The signFn session
        // survives thread switches, so the heavy part runs on IO.
        val prefs = context.getSharedPreferences("security", 0)
        if (dev.dnswhitelist.app.security.SigningKey.exists() &&
            dev.dnswhitelist.app.security.SigningKey.upgradeAvailable() &&
            !prefs.getBoolean("algo_upgraded", false)
        ) {
            val activity = context as? androidx.fragment.app.FragmentActivity
            if (activity != null &&
                dev.dnswhitelist.app.security.Gatekeeper.canAuthenticate(activity)
            ) {
                dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                    activity,
                    title = "Upgrade signature algorithm",
                    subtitle = "re-enrolls the whitelist trust root (strongest supported)",
                    onSuccess = {
                        // consume FIRST: this window only, no re-prompt
                        // loop if the heavy work below fails or ANRs
                        prefs.edit().putBoolean("algo_upgraded", true)
                            .putString("algo", "in-progress").apply()
                        kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
                            try {
                                val newAlgo = dev.dnswhitelist.app.security.SigningKey.upgradeToStrongest(context)
                                val n = dev.dnswhitelist.app.store.WhitelistState.reenrollAll(
                                    { v, c -> dev.dnswhitelist.app.store.WhitelistSigner.sign(v, c) },
                                    context,
                                )
                                if (n > 0) {
                                    context.startForegroundService(
                                        android.content.Intent(
                                            context,
                                            dev.dnswhitelist.app.supervisor.DaemonSupervisorService::class.java,
                                        ).setAction(
                                            dev.dnswhitelist.app.supervisor.DaemonSupervisorService.ACTION_RESTART
                                        )
                                    )
                                }
                                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                    prefs.edit().putString("algo", newAlgo.tag).apply()
                                }
                                android.util.Log.i("AppNav", "algo upgrade done: $newAlgo ($n servers)")
                            } catch (e: Exception) {
                                android.util.Log.w("AppNav", "algo upgrade failed", e)
                            }
                        }
                    },
                    onError = { e ->
                        // consumed either way: this window only
                        prefs.edit().putBoolean("algo_upgraded", true).apply()
                        android.util.Log.w("AppNav", "algo upgrade prompt: $e")
                    },
                )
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
            composable("domains") { DomainsPage(handoff, state, activeServer) }
            composable("ips") { IpsPage(handoff, state) }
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

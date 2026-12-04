package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import dev.dnswhitelist.app.security.Gatekeeper
import dev.dnswhitelist.app.store.DeviceStore
import dev.dnswhitelist.app.store.WhitelistSigner

/**
 * Settings page: teardown mode (3-way), server switcher (biometric
 * gate — switching rewrites the signed config), exports.
 *
 * Teardown policy: EVERY config change is signed — the toggle opens a
 * fresh Gatekeeper prompt, signs `config`+`config.sig` into the active
 * server's handoff dir (audit-committed; version = commit count), and
 * the daemon hot-reloads it within ~1s (policy-only diffs swap the
 * teardown policy; shape diffs clean-restart). The unsigned write path
 * (daemon_config.json) is gone — the daemon rejects unsigned config and
 * falls back to its embedded defaults (fail-closed).
 *
 * Server switch: gate → DeviceStore.setActiveServer → onServerSwitched
 * re-keys the scoped stores in AppNav → restore+republish for the new
 * server → daemon mtime-reloads → restart-on-change (fresh pair state).
 */
@Composable
fun SettingsPage(activeServer: String, onServerSwitched: () -> Unit) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val prefs = remember { context.getSharedPreferences("settings", 0) }

    var mode by remember { mutableStateOf(prefs.getString("teardown_policy", "fail_closed") ?: "fail_closed") }
    // fail_open is the one policy that REMOVES enforcement on app close —
    // switching to it requires an explicit confirm dialog before the
    // Gatekeeper prompt (two-step: warn, then authenticate)
    var confirmFailOpen by remember { mutableStateOf<String?>(null) } // pending mode awaiting confirm
    var message by remember { mutableStateOf<String?>(null) }
    var newDevice by remember { mutableStateOf("") }
    var newServer by remember { mutableStateOf("") }

    // listVersion bumps on create/switch so the enumeration refreshes
    // immediately (a created server doesn't change activeServer)
    var listVersion by remember { mutableStateOf(0) }
    val servers = remember(activeServer, listVersion) { DeviceStore.listServers(context) }
    val device = remember { DeviceStore.deviceName(context) }

    Column(Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState())) {
        Text("Settings", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(12.dp))

        // --- Teardown mode (3-way) ---
        Text("When app closes", style = MaterialTheme.typography.titleMedium)
        Spacer(Modifier.height(4.dp))
        Row {
            listOf("fail_closed", "fail_open", "keep_alive").forEach { m ->
                FilterChip(
                    selected = mode == m,
                    onClick = {
                        val previous = mode
                        mode = m
                        if (m == "fail_open" && previous != "fail_open") {
                            // hold the switch until the confirm dialog:
                            // keep the chip on the previous mode until
                            // confirmed (visual honesty — the policy is
                            // not in effect until signed anyway, but the
                            // UI must not imply it switched)
                            mode = previous
                            confirmFailOpen = m
                            return@FilterChip
                        }
                        prefs.edit().putString("teardown_policy", m).apply()
                        val act = activity ?: return@FilterChip
                        // Config change = signed + screenlock-gated (the
                        // daemon rejects unsigned config): one fresh
                        // Gatekeeper prompt, same as every whitelist change.
                        dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                            act,
                            title = "Config change",
                            subtitle = "teardown policy: $m",
                            onSuccess = {
                                val store = dev.dnswhitelist.app.store.HandoffStore(
                                    context,
                                    dev.dnswhitelist.app.store.DeviceStore.activeServer(context),
                                )
                                val body = dev.dnswhitelist.app.store.DeviceStore
                                    .daemonConfigBody(context, m)
                                    ?: return@authenticate
                                val entry = store.writeSigned(
                                    "config",
                                    body,
                                ) { v, c -> dev.dnswhitelist.app.store.WhitelistSigner.sign(v, c) }
                                // audit history (version = commit count, monotonic
                                // by construction — same as the whitelist files)
                                dev.dnswhitelist.app.store.WhitelistRepo(
                                    dev.dnswhitelist.app.store.DeviceStore.repoRoot(context),
                                    listOf(
                                        dev.dnswhitelist.app.store.DeviceStore
                                            .serverRepoPath(
                                                dev.dnswhitelist.app.store.DeviceStore
                                                    .activeServer(context)
                                            ) + "/config",
                                    ),
                                ).commit("config v${entry.version} teardown=$m")
                                message = "config v${entry.version} signed ($m applies on next app close)"
                            },
                            onError = { message = "config change failed: $it" },
                        )
                    },
                    label = {
                        Text(
                            when (m) {
                                "fail_closed" -> "Block all"
                                "fail_open" -> "Allow all"
                                else -> "Keep alive"
                            }
                        )
                    },
                )
                Spacer(Modifier.width(4.dp))
            }
        }
        Text(
            when (mode) {
                "fail_closed" -> "Fail-closed: all subnet traffic blocked until the app reopens."
                "fail_open" -> "Fail-open: closing the app removes ALL whitelist enforcement — tethered clients follow only afwall/vpnhotspot rules."
                else -> "Keep alive: daemon keeps running with the whitelist enforced; a notification reopens the app if it dies."
            },
            style = MaterialTheme.typography.bodySmall,
        )
        if (confirmFailOpen != null) {
            // The one policy that WIDENS the network on close: switching
            // to it is gated by an explicit warn+confirm before the
            // Gatekeeper crypto prompt. Cancel = no change at all.
            androidx.compose.material3.AlertDialog(
                onDismissRequest = { confirmFailOpen = null },
                title = { Text("Allow all when closed?") },
                text = {
                    Text(
                        "With fail-open, closing the app removes ALL " +
                            "whitelist enforcement — tethered clients " +
                            "follow only afwall/vpnhotspot rules (everything " +
                            "not blocked there passes, whitelisted or not). " +
                            "Continue?"
                    )
                },
                confirmButton = {
                    TextButton(onClick = {
                        val m = confirmFailOpen ?: return@TextButton
                        confirmFailOpen = null
                        mode = m
                        prefs.edit().putString("teardown_policy", m).apply()
                        val act = activity ?: return@TextButton
                        // the SAME signed-write flow as the other modes
                        dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                            act,
                            title = "Config change",
                            subtitle = "teardown policy: $m",
                            onSuccess = {
                                val store = dev.dnswhitelist.app.store.HandoffStore(
                                    context,
                                    dev.dnswhitelist.app.store.DeviceStore.activeServer(context),
                                )
                                val body = dev.dnswhitelist.app.store.DeviceStore
                                    .daemonConfigBody(context, m)
                                    ?: return@authenticate
                                val entry = store.writeSigned(
                                    "config",
                                    body,
                                ) { v, c -> dev.dnswhitelist.app.store.WhitelistSigner.sign(v, c) }
                                dev.dnswhitelist.app.store.WhitelistRepo(
                                    dev.dnswhitelist.app.store.DeviceStore.repoRoot(context),
                                    listOf(
                                        dev.dnswhitelist.app.store.DeviceStore
                                            .serverRepoPath(
                                                dev.dnswhitelist.app.store.DeviceStore
                                                    .activeServer(context)
                                            ) + "/config",
                                    ),
                                ).commit("config v${entry.version} teardown=$m")
                                message = "config v${entry.version} signed ($m applies on next app close)"
                            },
                            onError = { message = "config change failed: $it" },
                        )
                    }) { Text("Allow all") }
                },
                dismissButton = {
                    TextButton(onClick = { confirmFailOpen = null }) { Text("Cancel") }
                },
            )
        }
        Spacer(Modifier.height(16.dp))

        // --- AP isolation (inter-client guard) ---
        var apIsolate by remember {
            mutableStateOf(prefs.getBoolean("ap_isolate", true))
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("AP isolation", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Block tether client-to-client traffic (default on). " +
                        "Gateway↔client traffic is unaffected. Note: same-AP " +
                        "(wlan1↔wlan1) client traffic is bridged in the Wi-Fi " +
                        "driver and bypasses the firewall — this guard covers " +
                        "routed paths (cross-subnet, VPN private-space leaks).",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Switch(
                checked = apIsolate,
                onCheckedChange = { want ->
                    val act = activity ?: return@Switch
                    // Config-mutating change → signed + screenlock-gated,
                    // same as every whitelist/teardown change (both
                    // directions gate: isolation is a firewall-shape fact)
                    dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                        act,
                        title = "Config change",
                        subtitle = if (want) "AP isolation: ON" else "AP isolation: OFF",
                        onSuccess = {
                            apIsolate = want
                            prefs.edit().putBoolean("ap_isolate", want).apply()
                            val store = dev.dnswhitelist.app.store.HandoffStore(
                                context,
                                dev.dnswhitelist.app.store.DeviceStore.activeServer(context),
                            )
                            val body = dev.dnswhitelist.app.store.DeviceStore
                                .daemonConfigBody(context, mode)
                                ?: return@authenticate
                            val entry = store.writeSigned(
                                "config",
                                body,
                            ) { v, c -> dev.dnswhitelist.app.store.WhitelistSigner.sign(v, c) }
                            dev.dnswhitelist.app.store.WhitelistRepo(
                                dev.dnswhitelist.app.store.DeviceStore.repoRoot(context),
                                listOf(
                                    dev.dnswhitelist.app.store.DeviceStore
                                        .serverRepoPath(
                                            dev.dnswhitelist.app.store.DeviceStore
                                                .activeServer(context)
                                        ) + "/config",
                                ),
                            ).commit("config v${entry.version} ap_isolate=$want")
                            // AP_ISOLATE is a firewall-shape diff → the
                            // daemon's config hot-reload clean-restarts
                            // itself for fresh FORWARD rules (no explicit
                            // restart intent needed)
                            message = "config v${entry.version} signed (ap_isolate=$want; daemon restarts)"
                        },
                        onError = { message = "config change failed: $it" },
                    )
                },
            )
        }
        Spacer(Modifier.height(16.dp))

        // --- Server switcher ---
        Text("Server (whitelist set)", style = MaterialTheme.typography.titleMedium)
        Text(
            "Device: $device · active: $activeServer",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(4.dp))
        // plain column (not LazyColumn): the whole page scrolls, so the
        // server list just grows with the server count
        Column {
            servers.forEach { s ->
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(s, Modifier.weight(1f))
                    if (s != activeServer) {
                        TextButton(onClick = {
                            if (activity == null) return@TextButton
                            Gatekeeper.authenticate(
                                activity,
                                title = "Switch server",
                                subtitle = s,
                                onSuccess = {
                                    DeviceStore.setActiveServer(context, s)
                                    onServerSwitched()
                                    message = "switched to $s"
                                },
                                onError = { message = "switch failed: $it" },
                            )
                        }) { Text("switch") }
                    } else {
                        Text("active", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        }
        Spacer(Modifier.height(8.dp))
        Row {
            OutlinedTextField(
                value = newServer,
                onValueChange = { newServer = it },
                label = { Text("new server name") },
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            Spacer(Modifier.width(8.dp))
            Button(onClick = {
                if (newServer.isBlank()) return@Button
                if (activity == null) return@Button
                Gatekeeper.authenticate(
                    activity,
                    title = "Create server",
                    subtitle = newServer,
                    onSuccess = {
                        DeviceStore.createServer(context, newServer)
                        listVersion++
                        message = "created ${newServer.trim()}"
                        newServer = ""
                    },
                    onError = { message = "create failed: $it" },
                )
            }) { Text("create") }
        }
        Spacer(Modifier.height(16.dp))

        // --- Exports ---
        Text("Export", style = MaterialTheme.typography.titleMedium)
        Row {
            Button(onClick = { ExportHelper.exportRuleset(context, activeServer) }) {
                Text("ruleset")
            }
            Spacer(Modifier.width(8.dp))
            Button(onClick = { ExportHelper.exportLog(context) }) {
                Text("logs")
            }
        }
        Spacer(Modifier.height(8.dp))
        Text(
            "Exports go to Downloads via the system save dialog.",
            style = MaterialTheme.typography.labelSmall,
        )

        message?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary)
        }
    }
}

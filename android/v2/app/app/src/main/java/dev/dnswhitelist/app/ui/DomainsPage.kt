package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import dev.dnswhitelist.app.security.Gatekeeper
import dev.dnswhitelist.app.security.SigningKey
import dev.dnswhitelist.app.store.Canonicalizer
import dev.dnswhitelist.app.store.HandoffStore
import dev.dnswhitelist.app.store.WhitelistSigner
import dev.dnswhitelist.app.store.WhitelistState

/**
 * Domains page (FLOWS F2): list from WhitelistState, add/remove each
 * behind a fresh BiometricPrompt (hardware-enforced gate). Shows the
 * daemon's loaded version for cross-check once the log parser (IPs page
 * infrastructure) is wired.
 */
@Composable
fun DomainsPage(handoff: HandoffStore, state: WhitelistState, serverName: String) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity

    var newDomain by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    var keyReady by remember { mutableStateOf(SigningKey.exists()) }

    // import path (F0 step 5): paste canonical content
    var importText by remember { mutableStateOf("") }
    var showImport by remember { mutableStateOf(false) }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Whitelist domains", style = MaterialTheme.typography.titleLarge)
        // active server: the whitelist context for everything on this page
        Text(
            "server: $serverName",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.secondary,
        )
        Spacer(Modifier.height(8.dp))

        if (!keyReady) {
            // Frozen key (new screen lock invalidated it) or fresh
            // install: generate the strongest working key, then RE-SIGN
            // the existing server files (never start from scratch) and
            // restart the daemon so it re-pins the new trust root. The
            // repo files keep their content — only the signatures move.
            Button(onClick = {
                if (activity == null) return@Button
                Gatekeeper.authenticate(
                    activity,
                    title = "Enroll screen lock",
                    subtitle = "re-signs the existing whitelist under the new key",
                    onSuccess = {
                        try {
                            SigningKey.ensureCreated(context)
                            if (state.restore()) {
                                // re-sign EVERY server's files under the
                                // new key (this repo is single-device) +
                                // re-pin via daemon restart
                                val n = WhitelistState.reenrollAll(
                                    { v, c -> WhitelistSigner.sign(v, c) }, context,
                                )
                                context.startForegroundService(
                                    android.content.Intent(
                                        context,
                                        dev.dnswhitelist.app.supervisor.DaemonSupervisorService::class.java,
                                    ).setAction(
                                        dev.dnswhitelist.app.supervisor.DaemonSupervisorService.ACTION_RESTART
                                    )
                                )
                                message = "screen lock enrolled — $n server(s) re-signed"
                            } else {
                                // fresh install: first import pins TOFU live
                                message = "screen lock enrolled — import your whitelist"
                            }
                        } catch (e: Exception) {
                            message = "enroll failed: ${e.message}"
                        }
                        keyReady = SigningKey.exists()
                    },
                    onError = { message = "enroll canceled: $it" },
                )
            }) { Text("Enroll screen lock") }
            Spacer(Modifier.height(8.dp))
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = newDomain,
                onValueChange = { newDomain = it },
                label = { Text("example.com") },
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            Spacer(Modifier.width(8.dp))
            IconButton(onClick = {
                val d = newDomain.trim()
                if (d.isEmpty() || activity == null) return@IconButton
                Gatekeeper.authenticate(
                    activity,
                    title = "Add domain",
                    subtitle = d,
                    onSuccess = {
                        state.addDomain(d, { v, c -> WhitelistSigner.sign(v, c) }, context)
                        newDomain = ""
                        message = "added $d (handoff written)"
                    },
                    onError = { message = "add failed: $it" },
                )
            }) { Icon(Icons.Filled.Add, contentDescription = "add") }
        }

        Spacer(Modifier.height(8.dp))
        // direct read of snapshot state: recomposes on restore/import/add
        // regardless of composition timing
        LazyColumn(Modifier.weight(1f)) {
            items(state.domainList().sorted()) { d ->
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(d, Modifier.weight(1f))
                    IconButton(onClick = {
                        if (activity == null) return@IconButton
                        Gatekeeper.authenticate(
                            activity,
                            title = "Remove domain",
                            subtitle = d,
                            onSuccess = {
                                state.removeDomain(d, { v, c -> WhitelistSigner.sign(v, c) }, context)
                                message = "removed $d"
                            },
                            onError = { message = "remove failed: $it" },
                        )
                    }) { Icon(Icons.Filled.Delete, contentDescription = "remove") }
                }
            }
        }

        message?.let {
            Text(it, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary)
        }

        Spacer(Modifier.height(8.dp))
        OutlinedButton(onClick = { showImport = !showImport }) {
            Text(if (showImport) "hide import" else "import canonical list")
        }
        if (showImport) {
            OutlinedTextField(
                value = importText,
                onValueChange = { importText = it },
                label = { Text("paste whitelist.txt content") },
                modifier = Modifier.fillMaxWidth().height(120.dp),
            )
            Button(onClick = {
                if (activity == null) return@Button
                val parsed = importText.lines()
                    .map { it.trim().lowercase().trimEnd('.') }
                    .filter { it.isNotEmpty() && !it.startsWith("#") }
                    .toSet()
                Gatekeeper.authenticate(
                    activity,
                    title = "Import whitelist",
                    subtitle = "${parsed.size} domains",
                    onSuccess = {
                        state.import(parsed, emptySet(), emptySet(), { v, c -> WhitelistSigner.sign(v, c) }, context)
                        message = "imported ${parsed.size} domains"
                        showImport = false
                    },
                    onError = { message = "import failed: $it" },
                )
            }) { Text("import (gated)") }
        }
    }
}


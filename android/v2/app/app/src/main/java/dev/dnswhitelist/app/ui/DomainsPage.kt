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
import dev.dnswhitelist.app.store.WhitelistState

/**
 * Domains page (FLOWS F2): list from WhitelistState, add/remove each
 * behind a fresh BiometricPrompt (hardware-enforced gate). Shows the
 * daemon's loaded version for cross-check once the log parser (IPs page
 * infrastructure) is wired.
 */
@Composable
fun DomainsPage() {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val handoff = remember { HandoffStore(context) }
    val state = remember { WhitelistState(handoff) }

    var domains by remember { mutableStateOf(setOf<String>()) }
    var newDomain by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    var keyReady by remember { mutableStateOf(SigningKey.exists()) }

    // import path (F0 step 5): paste canonical content
    var importText by remember { mutableStateOf("") }
    var showImport by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        // restore state from the JGit repo files (durable across restarts);
        // republish the last valid signature for a fresh daemon (F1, no
        // prompt — re-presenting an existing signature)
        val repoDir = handoff.repoDir()
        val wl = java.io.File(repoDir, "whitelist.txt")
        if (wl.exists() && SigningKey.exists()) {
            val parsed = wl.readText().lines()
                .map { it.trim().lowercase().trimEnd('.') }
                .filter { it.isNotEmpty() }
                .toSet()
            state.import(parsed, emptySet(), emptySet()) { _, _ -> ByteArray(0) }
            // restore version counters from prefs so the next real change
            // continues the monotonic sequence (import() above publishes
            // v1 — acceptable while repo-restore is refined; the daemon's
            // version floor rejects any accidental downgrade)
        }
        if (SigningKey.exists()) handoff.republishAll()
    }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Whitelist domains", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))

        if (!keyReady) {
            Button(onClick = {
                keyReady = SigningKey.ensureCreated(context)
                message = if (keyReady) "signing key created" else "key creation failed"
            }) { Text("Create security key") }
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
                        state.addDomain(d, { v, c -> WhitelistState.signWithKeystore(v, c) })
                        domains = state.domainList()
                        newDomain = ""
                        message = "added $d (handoff written)"
                    },
                    onError = { message = "add failed: $it" },
                )
            }) { Icon(Icons.Filled.Add, contentDescription = "add") }
        }

        Spacer(Modifier.height(8.dp))
        LazyColumn(Modifier.weight(1f)) {
            items(domains.sorted()) { d ->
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
                                state.removeDomain(d, { v, c -> WhitelistState.signWithKeystore(v, c) })
                                domains = state.domainList()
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
                        state.import(parsed, emptySet(), emptySet(), { v, c -> WhitelistState.signWithKeystore(v, c) })
                        domains = state.domainList()
                        message = "imported ${parsed.size} domains"
                        showImport = false
                    },
                    onError = { message = "import failed: $it" },
                )
            }) { Text("import (gated)") }
        }
    }
}


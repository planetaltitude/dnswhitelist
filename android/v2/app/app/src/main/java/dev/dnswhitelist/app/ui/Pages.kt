package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

/**
 * Domains page placeholder — Phase 4 wires the gated CRUD (FLOWS F2):
 * list from the JGit repo state, add/remove behind BiometricPrompt.
 */
@Composable
fun DomainsPage() {
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Whitelist domains", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            "CRUD arrives in Phase 4: list, add (gated), remove (gated), " +
                "daemon version cross-check.",
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

/** IPs page placeholder — Phase 4: log parse → PTR → gated add (F3). */
@Composable
fun IpsPage() {
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("IP entries", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text(
            "Parsed from daemon.log (Matched / Raw block); tap → PTR lookup " +
                "(app-side, user action) → gated add tcp/udp/both.",
            style = MaterialTheme.typography.bodyMedium,
        )
    }
}

/** Logs page placeholder — Phase 4: live tail + filter chips. */
@Composable
fun LogsPage() {
    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Logs", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Text("Live tail + filter chips (Matched / Blocked / Raw block / [!] / [*]).",
            style = MaterialTheme.typography.bodyMedium)
    }
}

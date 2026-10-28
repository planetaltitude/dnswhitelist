package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.topjohnwu.superuser.Shell
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

private val CHIPS = listOf("All", "Matched", "Blocked", "Raw block", "[!]", "[*]")

/**
 * Logs page (FLOWS F4 view): live tail of the root-owned daemon.log
 * (read through su; the app never writes there) with filter chips and
 * 2s refresh. Copy support via the platform text selection.
 */
@Composable
fun LogsPage() {
    var lines by remember { mutableStateOf<List<String>>(emptyList()) }
    var chip by remember { mutableStateOf("All") }

    LaunchedEffect(Unit) {
        while (true) {
            val out = withContext(Dispatchers.IO) {
                Shell.cmd("tail -n 500 /data/adb/dnswhitelist/daemon.log 2>/dev/null").exec().out
            }
            lines = out
            delay(2000)
        }
    }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Daemon log", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(8.dp))
        Row {
            CHIPS.forEach { c ->
                FilterChip(
                    selected = chip == c,
                    onClick = { chip = c },
                    label = { Text(c) },
                )
                Spacer(Modifier.width(4.dp))
            }
        }
        Spacer(Modifier.height(8.dp))
        val filtered = when (chip) {
            "All" -> lines
            "Matched" -> lines.filter { "[.] Matched" in it }
            "Blocked" -> lines.filter { "[-] Blocked" in it }
            "Raw block" -> lines.filter { "[-] Raw block" in it }
            "[!]" -> lines.filter { "[!] " in it }
            "[*]" -> lines.filter { "[*] " in it }
            else -> lines
        }
        LazyColumn(Modifier.weight(1f)) {
            items(filtered) { line ->
                Text(
                    line,
                    style = MaterialTheme.typography.bodySmall,
                    softWrap = false,
                )
            }
        }
        Text("${filtered.size} lines", style = MaterialTheme.typography.labelSmall)
    }
}

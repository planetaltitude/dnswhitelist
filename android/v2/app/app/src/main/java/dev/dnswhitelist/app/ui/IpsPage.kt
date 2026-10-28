package dev.dnswhitelist.app.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import dev.dnswhitelist.app.security.Gatekeeper
import dev.dnswhitelist.app.store.HandoffStore
import dev.dnswhitelist.app.store.WhitelistState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * One observed pair from daemon.log: `[-] Raw block: <src> -> <dst>` or
 * `[.] Matched <qname>: <client> ↔ <ip>`. Raw-block sources are the
 * IP-whitelisting candidates (F3).
 */
data class ObservedIp(val src: String, val dst: String, val when_: String)

/** Parse daemon.log lines (the log contract is the machine interface). */
object LogParser {
    private val RAW_RE = Regex(
        """\[\-]\s*Raw block:\s*(\d{1,3}(?:\.\d{1,3}){3}) -> (\d{1,3}(?:\.\d{1,3}){3})"""
    )
    private val MATCHED_RE = Regex(
        """\[\.]\s*Matched (\S+): (\d{1,3}(?:\.\d{1,3}){3}) ↔ (\d{1,3}(?:\.\d{1,3}){3})"""
    )

    fun parse(lines: List<String>): List<ObservedIp> {
        val out = ArrayList<ObservedIp>()
        for (line in lines.asReversed()) { // newest first
            RAW_RE.find(line)?.let { m ->
                out += ObservedIp(m.groupValues[1], m.groupValues[2], line.take(15))
            }
        }
        return out.distinctBy { it.src to it.dst }
    }
}

/**
 * IPs page (FLOWS F3): raw-block sources from daemon.log; tap → PTR
 * lookup by the app itself (INTERNET permission, explicit user action);
 * one-tap gated add (tcp/udp/both).
 */
@Composable
fun IpsPage() {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val handoff = remember { HandoffStore(context) }
    val state = remember { WhitelistState(handoff) }
    val scope = rememberCoroutineScope()

    var observed by remember { mutableStateOf<List<ObservedIp>>(emptyList()) }
    var ptrCache by remember { mutableStateOf(mapOf<String, String>()) }
    var message by remember { mutableStateOf<String?>(null) }
    var chosenProto by remember { mutableStateOf("both") }

    // read daemon.log via libsu (root-owned 0600 dir; the app reads through
    // su — read-only, no writes)
    LaunchedEffect(Unit) {
        val out = withContext(Dispatchers.IO) {
            com.topjohnwu.superuser.Shell.cmd(
                "cat /data/adb/dnswhitelist/daemon.log 2>/dev/null"
            ).exec().out
        }
        observed = LogParser.parse(out)
    }

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Raw-block sources", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(4.dp))
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Add as:", Modifier.width(56.dp))
            listOf("tcp", "udp", "both").forEach { proto ->
                FilterChip(
                    selected = chosenProto == proto,
                    onClick = { chosenProto = proto },
                    label = { Text(proto) },
                )
                Spacer(Modifier.width(4.dp))
            }
        }
        Spacer(Modifier.height(8.dp))

        if (observed.isEmpty()) {
            Text("(no raw blocks logged yet)", style = MaterialTheme.typography.bodyMedium)
        }
        LazyColumn(Modifier.weight(1f)) {
            items(observed) { obs ->
                var expanded by remember { mutableStateOf(false) }
                Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(obs.src, style = MaterialTheme.typography.bodyLarge)
                            Text(
                                ptrCache[obs.src] ?: "→ ${obs.dst}",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        TextButton(onClick = { expanded = !expanded }) { Text("PTR") }
                    }
                    if (expanded) {
                        Row {
                            Button(onClick = {
                                scope.launch {
                                    val name = withContext(Dispatchers.IO) {
                                        runCatching {
                                            java.net.InetAddress.getByName(obs.src).hostName
                                        }.getOrNull()
                                    }
                                    ptrCache = ptrCache + (obs.src to (name ?: "no PTR"))
                                }
                            }) { Text("lookup") }
                            Spacer(Modifier.width(8.dp))
                            Button(onClick = {
                                if (activity == null) return@Button
                                Gatekeeper.authenticate(
                                    activity,
                                    title = "Add IP to whitelist",
                                    subtitle = "${obs.src} ($chosenProto)",
                                    onSuccess = {
                                        state.addIp(
                                            obs.src, chosenProto,
                                        ) { v, c -> WhitelistState.signWithKeystore(v, c) }
                                        message = "added ${obs.src} ($chosenProto)"
                                    },
                                    onError = { message = "add failed: $it" },
                                )
                            }) { Text("whitelist") }
                        }
                    }
                }
            }
        }
        message?.let {
            Text(it, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary)
        }
    }
}

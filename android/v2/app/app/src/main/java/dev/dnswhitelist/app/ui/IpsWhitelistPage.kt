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
import dev.dnswhitelist.app.store.WhitelistSigner
import dev.dnswhitelist.app.store.WhitelistState
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * The static-IP whitelist manager (nav label "IPs"): list / add /
 * delete / import the signed ipset grants (tcp + udp sets). Mirrors the
 * Domains page's UX; every mutation is Gatekeeper-gated.
 *
 * Add defaults to "both" protos (one tap to grant); the per-row tag
 * shows the granted protos; the add-row chips pick tcp/udp/both for
 * explicit grants. Import parses IPs/CIDRs (the Canonicalizer's strict
 * filter drops garbage at the door).
 */
@Composable
fun IpsWhitelistPage(state: WhitelistState, serverName: String) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity

    var newIp by remember { mutableStateOf("") }
    var newProto by remember { mutableStateOf("both") }
    var message by remember { mutableStateOf<String?>(null) }
    var keyReady by remember { mutableStateOf(SigningKey.exists()) }

    // import path: SAF file pick (the paste field is gone — the picked
    // file flows through the REQUEST_IMPORT_IPS callback)

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text(
            "static ipset grants — server: $serverName",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.secondary,
        )
        Spacer(Modifier.height(8.dp))

        if (!keyReady) {
            Button(onClick = {
                if (activity == null) return@Button
                Gatekeeper.authenticate(
                    activity,
                    title = "Enroll screen lock",
                    subtitle = "creates the signing key (RSA-2048) and re-signs the whitelist",
                    onSuccess = {
                        // heavy work off-main: keygen ~4s (StrongBox) +
                        // 30 sign ops. The interstitial (ProgressEvents →
                        // AppNav) covers the whole window — same ceremony
                        // as the Settings enroll-and-restore flow.
                        ExportHelper.ProgressEvents.begin("enrolling screen lock…")
                        ExportHelper.ProgressEvents.logLine("generating RSA-2048 key (StrongBox)…")
                        kotlinx.coroutines.CoroutineScope(
                            kotlinx.coroutines.Dispatchers.IO
                        ).launch {
                            var result: String
                            try {
                                if (!SigningKey.ensureCreated(context)) {
                                    result = "keygen failed — try again"
                                } else {
                                    ExportHelper.ProgressEvents.logLine("keygen done")
                                    val n = WhitelistState.reenrollAll(
                                        { v, c -> WhitelistSigner.sign(v, c) }, context,
                                    )
                                    if (n > 0) {
                                        ExportHelper.ProgressEvents.logLine("re-signed $n server(s)")
                                        context.startForegroundService(
                                            android.content.Intent(
                                                context,
                                                dev.dnswhitelist.app.supervisor.DaemonSupervisorService::class.java,
                                            ).setAction(
                                                dev.dnswhitelist.app.supervisor.DaemonSupervisorService.ACTION_RESTART
                                            )
                                        )
                                        result = "enrolled — $n server(s) re-signed"
                                    } else {
                                        result = "enrolled — import your whitelist"
                                    }
                                }
                            } catch (e: Exception) {
                                result = "enroll failed: ${e.message}"
                            }
                            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                ExportHelper.ProgressEvents.logLine(result)
                                ExportHelper.ProgressEvents.done()
                                message = result
                                keyReady = SigningKey.exists()
                            }
                        }
                    },
                    onError = { message = "enroll canceled: $it" },
                )
            }) { Text("Enroll screen lock") }
            Spacer(Modifier.height(8.dp))
        }

        Row(verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(
                value = newIp,
                onValueChange = { newIp = it },
                label = { Text("151.101.3.42 or 10.0.0.0/24") },
                modifier = Modifier.weight(1f),
                singleLine = true,
            )
            Spacer(Modifier.width(8.dp))
            Button(onClick = {
                if (activity == null) return@Button
                val ip = newIp.trim()
                // validate BEFORE the auth ceremony: garbage never reaches
                // Gatekeeper (the strict IP/CIDR filter = the writer's own)
                if (!Canonicalizer.isIpOrCidr(ip)) {
                    message = "not an IP/CIDR: $ip"
                    return@Button
                }
                Gatekeeper.authenticate(
                    activity,
                    title = "Add IP grant",
                    subtitle = "$ip ($newProto)",
                    onSuccess = {
                        state.addIp(ip, newProto, { v, c -> WhitelistSigner.sign(v, c) }, context)
                        newIp = ""
                        message = "added $ip ($newProto)"
                    },
                    onError = { message = "add failed: $it" },
                )
            }) { Icon(Icons.Filled.Add, contentDescription = "add") }
        }
        // proto chips for the add (default both)
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("as:", Modifier.width(48.dp), style = MaterialTheme.typography.bodySmall)
            listOf("tcp", "udp", "both").forEach { proto ->
                FilterChip(
                    selected = newProto == proto,
                    onClick = { newProto = proto },
                    label = { Text(proto) },
                )
                Spacer(Modifier.width(4.dp))
            }
        }

        Spacer(Modifier.height(8.dp))
        LazyColumn(Modifier.weight(1f)) {
            // combined list with per-row proto tags (a granted-in-both IP
            // shows once with the "tcp+udp" tag)
            val tcp = state.ipTcpList()
            val udp = state.ipUdpList()
            val rows = (tcp + udp).toSortedSet().map { ip ->
                ip to when {
                    ip in tcp && ip in udp -> "tcp+udp"
                    ip in tcp -> "tcp"
                    else -> "udp"
                }
            }
            items(rows) { (ip, protos) ->
                Row(
                    Modifier.fillMaxWidth().padding(vertical = 4.dp),
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Column(Modifier.weight(1f)) {
                        Text(ip)
                        Text(
                            protos,
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.secondary,
                        )
                    }
                    IconButton(onClick = {
                        if (activity == null) return@IconButton
                        Gatekeeper.authenticate(
                            activity,
                            title = "Remove IP grant",
                            subtitle = "$ip ($protos)",
                            onSuccess = {
                                state.removeIp(ip, protos, { v, c -> WhitelistSigner.sign(v, c) }, context)
                                message = "removed $ip"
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
        // import = SAF file pick (no paste field): read → guard →
        // tokenize → strict IP/CIDR filter → gate → import. One button.
        OutlinedButton(onClick = {
            if (activity == null) return@OutlinedButton
            dev.dnswhitelist.app.MainActivity.pendingCallbacks[ExportHelper.REQUEST_IMPORT_IPS] = { resultCode, data ->
                if (resultCode == android.app.Activity.RESULT_OK && data != null) {
                    val uri = data.data
                    if (uri != null) {
                        val text = ExportHelper.readTextFromUri(
                            context, uri,
                        ) { reason -> message = reason }
                        if (text != null) {
                            val rawTokens = ExportHelper.capTokens(
                                WhitelistState.tokenizeImport(text),
                            ) { reason -> message = reason }
                            if (rawTokens != null) {
                                // flexible separators via the tokenizer;
                                // port-bearing tokens are rejected inside
                                // it. Strict IP/CIDR filter: garbage never
                                // enters the state; the skip count surfaces
                                // the drops (no silent losses).
                                val valid = rawTokens.filter { Canonicalizer.isIpOrCidr(it) }.toSet()
                                val skipped = rawTokens.size - valid.size
                                if (valid.isEmpty()) {
                                    message = "nothing to import (no valid IPs/CIDRs)"
                                } else {
                                    Gatekeeper.authenticate(
                                        activity,
                                        title = "Import IP grants",
                                        subtitle = "${valid.size} ips (both protos)" +
                                            if (skipped > 0) " — $skipped skipped: not IPs" else "",
                                        onSuccess = {
                                            // publish+commit off-main (same
                                            // as the domains import — the
                                            // main-thread JGit block was
                                            // dropping list recomposition)
                                            kotlinx.coroutines.CoroutineScope(
                                                kotlinx.coroutines.Dispatchers.IO
                                            ).launch {
                                                state.import(
                                                    emptySet(), valid, valid,
                                                    { v, c -> WhitelistSigner.sign(v, c) }, context,
                                                )
                                                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                                    message = "imported ${valid.size} ips" +
                                                        if (skipped > 0) " ($skipped skipped: not IPs)" else ""
                                                }
                                            }
                                        },
                                        onError = { message = "import failed: $it" },
                                    )
                                }
                            }
                        }
                    }
                }
            }
            ExportHelper.openTextFile(activity, ExportHelper.REQUEST_IMPORT_IPS)
        }) {
            Text("import ips")
        }
    }
}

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

/**
 * Domains page (FLOWS F2): list from WhitelistState, add/remove each
 * behind a fresh BiometricPrompt (hardware-enforced gate). Shows the
 * daemon's loaded version for cross-check once the log parser (IPs page
 * infrastructure) is wired.
 */
@Composable
fun DomainsPage(state: WhitelistState, serverName: String) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity

    var newDomain by remember { mutableStateOf("") }
    var message by remember { mutableStateOf<String?>(null) }
    var keyReady by remember { mutableStateOf(SigningKey.exists()) }

    // Root state: the supervisor requests the su grant on first startup;
    // poll cheaply so the banner appears/disappears as the supervisor
    // updates the process-wide state (same 2s cadence as the Logs page).
    var rootDenied by remember {
        mutableStateOf(dev.dnswhitelist.app.supervisor.RootState
            .state == dev.dnswhitelist.app.supervisor.RootState.State.DENIED)
    }
    LaunchedEffect(Unit) {
        while (true) {
            kotlinx.coroutines.delay(2000)
            rootDenied = dev.dnswhitelist.app.supervisor.RootState
                .state == dev.dnswhitelist.app.supervisor.RootState.State.DENIED
        }
    }

    // import path: SAF file pick (the paste field is gone — the picked
    // file flows through the REQUEST_IMPORT_DOMAINS callback)

    Column(Modifier.fillMaxSize().padding(16.dp)) {
        Text("Whitelist domains", style = MaterialTheme.typography.titleLarge)
        // active server: the whitelist context for everything on this page
        Text(
            "server: $serverName",
            style = MaterialTheme.typography.labelMedium,
            color = MaterialTheme.colorScheme.secondary,
        )
        Spacer(Modifier.height(8.dp))

        if (rootDenied) {
            // No root = the whole firewall is inert (the supervisor
            // refuses to spawn a non-root daemon). This banner must be
            // unmissable: a dismissed su prompt used to fail silently.
            Text(
                "No root granted — the firewall cannot run. Open " +
                    "Magisk, grant DNS Whitelist superuser access, " +
                    "then restart your phone.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.error,
            )
            Spacer(Modifier.height(8.dp))
        }

        if (!keyReady) {
            // No usable key: fresh install OR the screen lock re-enrolled
            // and invalidated the previous one. One touch fixes both:
            // fingerprint → RSA-2048-PSS keygen (StrongBox, DEFAULT_ALGO)
            // → re-sign every server's existing files (content unchanged)
            // → daemon restart to re-pin. Initial installs have nothing
            // to re-sign (reenrollAll returns 0) — first import pins TOFU.
            Button(onClick = {
                if (activity == null) return@Button
                Gatekeeper.authenticate(
                    activity,
                    title = "Enroll screen lock",
                    subtitle = "creates the signing key (RSA-2048) and re-signs the whitelist",
                    onSuccess = {
                        // heavy work off-main: keygen ~4s (StrongBox) +
                        // 30 sign ops; the auth session survives switches.
                        // The interstitial (ProgressEvents → AppNav) covers
                        // the whole window — same ceremony as the Settings
                        // enroll-and-restore flow.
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
                // VISIBLE rejection before the gate: the daemon's
                // domain_grammar is strict (one unsafe line rejects the
                // WHOLE signed file — the entire whitelist would
                // silently fail to apply), so an unsafe entry must be
                // refused here, at input, where the user can see why.
                if (!Canonicalizer.qnameIsSafe(d.lowercase().trimEnd('.'))) {
                    message = "not a valid domain name: use letters, digits, dots and hyphens (no spaces, empty labels, or leading/trailing hyphens)"
                    return@IconButton
                }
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
        // import = SAF file pick (no paste field): read → guard →
        // tokenize → gate → import. One button, one flow.
        OutlinedButton(onClick = {
            if (activity == null) return@OutlinedButton
            dev.dnswhitelist.app.MainActivity.pendingCallbacks[ExportHelper.REQUEST_IMPORT_DOMAINS] = { resultCode, data ->
                if (resultCode == android.app.Activity.RESULT_OK && data != null) {
                    val uri = data.data
                    if (uri != null) {
                        // the ruleset-loading pre-pass: a signed/encrypted
                        // export unwraps (decrypt via the plugged card —
                        // the card's own PIN/touch, no app-level prompt —
                        // and verify against the EMBEDDED pubkey); a
                        // legacy plaintext file passes through
                        val raw = ExportHelper.readBytesFromUri(
                            context, uri,
                        ) { reason -> message = reason }
                        if (raw != null) {
                            ExportHelper.unwrapImportBytes(
                                activity, raw,
                                askPin = { cb ->
                                    ExportHelper.showOpenPgpPinDialog(activity, "Import encrypted ruleset", cb)
                                },
                                onError = { reason -> message = reason },
                            ) { plain ->
                                if (plain == null) return@unwrapImportBytes
                                val text = plain.toString(Charsets.UTF_8)
                                val tokens = ExportHelper.capTokens(
                                    WhitelistState.tokenizeImport(text),
                                ) { reason -> message = reason }
                                if (tokens != null) {
                                    val parsed = tokens.toSet()
                                    if (parsed.isEmpty()) {
                                        message = "no domains found in file"
                                    } else {
                                        Gatekeeper.authenticate(
                                            activity,
                                            title = "Import whitelist",
                                            subtitle = "${parsed.size} domains",
                                            onSuccess = {
                                                // publish+commit = JGit disk IO —
                                                // off-main (the main-thread block
                                                // during navigation was dropping
                                                // the list's recomposition: blank
                                                // until focus loss)
                                                kotlinx.coroutines.CoroutineScope(
                                                    kotlinx.coroutines.Dispatchers.IO
                                                ).launch {
                                                    state.import(
                                                        parsed, emptySet(), emptySet(),
                                                        { v, c -> WhitelistSigner.sign(v, c) }, context,
                                                    )
                                                    kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                                        message = "imported ${parsed.size} domains"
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
            }
            ExportHelper.openTextFile(activity, ExportHelper.REQUEST_IMPORT_DOMAINS)
        }) {
            Text("import domains")
        }
    }
}


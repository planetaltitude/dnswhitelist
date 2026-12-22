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
import kotlinx.coroutines.launch
import dev.dnswhitelist.app.security.Gatekeeper
import dev.dnswhitelist.app.store.DeviceStore
import dev.dnswhitelist.app.store.WhitelistSigner

/**
 * Settings page: daemon enable/disable (signed flag), AP isolation,
 * server switcher (biometric gate — switching rewrites the signed
 * config), exports.
 *
 * Teardown policy: keep_alive is the ONLY close policy (every config
 * publishes it; disabling = the signed daemon_enabled flag). Config
 * changes are still signed — the toggle opens a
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

    // keep_alive is the only close policy: no teardown_policy pref is
    // read or written anywhere (the config publisher hardcodes it).
    var message by remember { mutableStateOf<String?>(null) }
    var newServer by remember { mutableStateOf("") }
    var showReportDialog by remember { mutableStateOf(false) }

    // listVersion bumps on create/switch so the enumeration refreshes
    // immediately (a created server doesn't change activeServer)
    var listVersion by remember { mutableStateOf(0) }
    val servers = remember(activeServer, listVersion) { DeviceStore.listServers(context) }
    val device = remember { DeviceStore.deviceName(context) }

    Column(Modifier.fillMaxSize().padding(16.dp).verticalScroll(rememberScrollState())) {
        Text("Settings", style = MaterialTheme.typography.titleLarge)
        Spacer(Modifier.height(12.dp))

        // --- Daemon enable/disable (Gatekeeper-gated signed flag) ---
        // The ONLY close-behavior control: keep_alive machinery always
        // (the daemon survives app closes; START_STICKY revives the
        // supervisor); disabling = the explicit biometric-gated user
        // action → the signed daemon_enabled flag → the daemon runs the
        // fail_open teardown and exits; the supervisor idles while off.
        var daemonEnabled by remember {
            mutableStateOf(dev.dnswhitelist.app.store.DeviceStore
                .readDaemonEnabled(context))
        }
        // toggle serialization: the switch grays out while a signed
        // enable/disable write + service action is in flight (confirmed
        // by the supervisor: running pid / confirmed exit; 15s failsafe)
        var toggleBusy by remember {
            mutableStateOf(dev.dnswhitelist.app.supervisor.DaemonSupervisorService.toggleBusy)
        }
        // the sync status lines live in SyncStore (process-wide holders) —
        // the poll keeps local copies in sync with writes that happened
        // while this page was out of composition (the interstitial covers
        // it during exports/pushes)
        var encryptionStatusShown by remember { mutableStateOf(dev.dnswhitelist.app.store.SyncStore.encryptionStatus) }
        var remoteStatusShown by remember { mutableStateOf(dev.dnswhitelist.app.store.SyncStore.remoteStatus) }
        LaunchedEffect(Unit) {
            while (true) {
                kotlinx.coroutines.delay(2000)
                val svc = dev.dnswhitelist.app.supervisor.DaemonSupervisorService
                toggleBusy = svc.busyNow(svc.toggleBusy, svc.toggleBusyAt, System.currentTimeMillis())
                encryptionStatusShown = dev.dnswhitelist.app.store.SyncStore.encryptionStatus
                remoteStatusShown = dev.dnswhitelist.app.store.SyncStore.remoteStatus
            }
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Daemon", style = MaterialTheme.typography.titleMedium)
                Text(
                    if (daemonEnabled) "Running (keeps running when the app closes)." +
                        " Disabling turns off whitelist enforcement — tether" +
                        " clients keep flowing through the VPN unfiltered" +
                        " (tunnel-only tethering)."
                    else "DISABLED — no whitelist enforcement (tunnel-only" +
                        " tethering: tunnel-bound traffic flows unfiltered," +
                        " direct egress stays blocked). Enabling restores the" +
                        " whitelist and restarts the firewall.",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Switch(
                enabled = !toggleBusy,
                checked = daemonEnabled,
                onCheckedChange = { want ->
                    if (toggleBusy) return@Switch
                    val act = activity ?: return@Switch
                    dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                        act,
                        title = if (want) "Enable daemon" else "Disable daemon",
                        subtitle = if (want) "restores whitelist enforcement"
                        else "removes ALL whitelist enforcement (fail-open teardown)",
                        onSuccess = {
                            val store = dev.dnswhitelist.app.store.HandoffStore(
                                context,
                                dev.dnswhitelist.app.store.DeviceStore.activeServer(context),
                            )
                            val entry = store.writeSigned(
                                "daemon_enabled",
                                if (want) "on" else "off",
                            ) { v, c -> dev.dnswhitelist.app.store.WhitelistSigner.sign(v, c) }
                            dev.dnswhitelist.app.store.DeviceStore.setDaemonEnabled(context, want)
                            daemonEnabled = want
                            if (want) {
                                // on→off→on: the supervisor must re-spawn (the
                                // daemon exited on disable) — the restart action
                                context.startForegroundService(
                                    android.content.Intent(
                                        context,
                                        dev.dnswhitelist.app.supervisor.DaemonSupervisorService::class.java,
                                    ).setAction(
                                        dev.dnswhitelist.app.supervisor.DaemonSupervisorService.ACTION_RESTART
                                    )
                                )
                            } else {
                                // the daemon self-exits on the flag (mtime-watch);
                                // stop the foreground service UI (no respawn: the
                                // spawn paths consult the signed flag)
                                context.startForegroundService(
                                    android.content.Intent(
                                        context,
                                        dev.dnswhitelist.app.supervisor.DaemonSupervisorService::class.java,
                                    ).setAction(
                                        dev.dnswhitelist.app.supervisor.DaemonSupervisorService.ACTION_DISABLE
                                    )
                                )
                            }
                            message = "${entry.version}: daemon ${if (want) "enabled" else "disabled"}"
                        },
                        onError = { message = "daemon toggle failed: $it" },
                    )
                },
            )
        }

        // Start at boot (a Daemon subsection — the BOOT_COMPLETED
        // receiver consults this pref AND the signed daemon_enabled flag:
        // the daemon toggle stays the sole authority on enforcement)
        Spacer(Modifier.height(4.dp))
        var startAtBoot by remember {
            mutableStateOf(prefs.getBoolean(dev.dnswhitelist.app.store.DeviceStore
                .START_AT_BOOT_PREF, true))
        }
        // The off-tunnel DNS lockdown row (directly under Start at boot):
        // ON = the server posture. OFF = the client-without-VPN role.
        var blockOffTunnelDns by remember {
            mutableStateOf(prefs.getBoolean(dev.dnswhitelist.app.store.DeviceStore
                .BLOCK_OFF_TUNNEL_DNS_PREF, true))
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Block connections without a VPN", style = MaterialTheme.typography.bodyMedium)
                Text(
                    "This also blocks connectivity checks which can leak " +
                        "outside the VPN tunnel even in VPN lockdown modes " +
                        "in other apps. Turn off if you need to connect to " +
                        "an upstream that does not support VPNs (e.g. " +
                        "running as a client of another DNS Whitelist " +
                        "phone).",
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Switch(
                checked = blockOffTunnelDns,
                onCheckedChange = { want ->
                    val act = activity ?: return@Switch
                    dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                        act,
                        title = "Config change",
                        subtitle = if (want) "Off-tunnel lockdown: ON" else "Off-tunnel lockdown: OFF",
                        onSuccess = {
                            blockOffTunnelDns = want
                            prefs.edit().putBoolean(
                                dev.dnswhitelist.app.store.DeviceStore.BLOCK_OFF_TUNNEL_DNS_PREF,
                                want,
                            ).apply()
                            val store = dev.dnswhitelist.app.store.HandoffStore(
                                context,
                                dev.dnswhitelist.app.store.DeviceStore.activeServer(context),
                            )
                            // keep_alive ONLY (WhitelistState.writeSignedConfig's
                            // invariant): never publish a stale teardown_policy
                            // through a config re-sign
                            val body = dev.dnswhitelist.app.store.DeviceStore
                                .daemonConfigBody(context, "keep_alive")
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
                            ).commit("config v${entry.version} block_off_tunnel_dns=$want")
                            // firewall SHAPE (DNSWL_OUTPUT contents change):
                            // the daemon clean-restarts for fresh rules
                            message = "config v${entry.version} signed (block_off_tunnel_dns=$want; daemon restarts)"
                        },
                        onError = { message = "config change failed: $it" },
                    )
                },
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Start at boot", style = MaterialTheme.typography.bodyMedium)
            }
            Switch(
                checked = startAtBoot,
                onCheckedChange = { want ->
                    val act = activity ?: return@Switch
                    dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                        act,
                        title = "Config change",
                        subtitle = if (want) "Start at boot: ON" else "Start at boot: OFF",
                        onSuccess = {
                            startAtBoot = want
                            prefs.edit().putBoolean(
                                dev.dnswhitelist.app.store.DeviceStore.START_AT_BOOT_PREF,
                                want,
                            ).apply()
                            val store = dev.dnswhitelist.app.store.HandoffStore(
                                context,
                                dev.dnswhitelist.app.store.DeviceStore.activeServer(context),
                            )
                            // keep_alive ONLY (WhitelistState.writeSignedConfig's
                            // invariant): never publish a stale teardown_policy
                            // through a config re-sign
                            val body = dev.dnswhitelist.app.store.DeviceStore
                                .daemonConfigBody(context, "keep_alive")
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
                            ).commit("config v${entry.version} start_at_boot=$want")
                            // not a firewall-shape diff → no daemon restart;
                            // the mtime watch logs the hot-reload
                            message = "config v${entry.version} signed (start_at_boot=$want)"
                        },
                        onError = { message = "config change failed: $it" },
                    )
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
                            // keep_alive ONLY (WhitelistState.writeSignedConfig's
                            // invariant): never publish the stale teardown_policy
                            // pref here — a config re-sign must not resurrect a
                            // removed close policy through the AP-isolate path.
                            val body = dev.dnswhitelist.app.store.DeviceStore
                                .daemonConfigBody(context, "keep_alive")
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

        // --- USB tethering (client-facing usb0/rndis0; default OFF) ---
        // Same signed-config flow as AP isolation: TETHER_INTERFACES is a
        // firewall-shape diff → the daemon's hot-reload clean-restarts.
        var usbTether by remember {
            mutableStateOf(prefs.getBoolean(dev.dnswhitelist.app.store.DeviceStore
                .USB_TETHER_PREF, false))
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("USB tethering", style = MaterialTheme.typography.titleMedium)
                Text(
                    "Cover USB client interfaces (usb0, rndis0 on " +
                        "Samsung/Qualcomm, or ncm0) with the firewall. Default " +
                        "off — prefer ethernet (or Wi-Fi) tethering; USB " +
                        "network drivers have a weaker security record, " +
                        "and a malicious cable or accessory can present " +
                        "itself as a tether client.",
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    "The app manages the usb0/rndis0/ncm0 firewall rules " +
                        "itself — no AFWall+ custom-script changes needed.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.tertiary,
                )
            }
            Switch(
                checked = usbTether,
                onCheckedChange = { want ->
                    val act = activity ?: return@Switch
                    // Config-mutating change → signed + screenlock-gated,
                    // same as every whitelist/AP-isolate change (both
                    // directions gate: the covered iface set is a
                    // firewall-shape fact)
                    dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                        act,
                        title = "Config change",
                        subtitle = if (want) "USB tethering: ON" else "USB tethering: OFF",
                        onSuccess = {
                            usbTether = want
                            prefs.edit().putBoolean(
                                dev.dnswhitelist.app.store.DeviceStore.USB_TETHER_PREF,
                                want,
                            ).apply()
                            val store = dev.dnswhitelist.app.store.HandoffStore(
                                context,
                                dev.dnswhitelist.app.store.DeviceStore.activeServer(context),
                            )
                            // keep_alive ONLY (WhitelistState.writeSignedConfig's
                            // invariant): never publish a stale teardown_policy
                            // through a config re-sign
                            val body = dev.dnswhitelist.app.store.DeviceStore
                                .daemonConfigBody(context, "keep_alive")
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
                            ).commit("config v${entry.version} usb_tether=$want")
                            // TETHER_INTERFACES is a firewall-shape diff → the
                            // daemon's config hot-reload clean-restarts itself
                            // for fresh FORWARD/tap state (no explicit restart
                            // intent needed)
                            message = "config v${entry.version} signed (usb_tether=$want; daemon restarts)"
                        },
                        onError = { message = "config change failed: $it" },
                    )
                },
            )
        }
        Spacer(Modifier.height(16.dp))

        Spacer(Modifier.height(16.dp))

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

        // --- Import (empty config set only) ---
        Text("Import", style = MaterialTheme.typography.titleMedium)
        // computed FRESH per recomposition (a cheap walk): a storage wipe
        // + page reopen re-enables import without a process restart (the
        // old remember{} cached the gate across the wipe)
        val empty = ExportHelper.repoIsEmpty(dev.dnswhitelist.app.store.DeviceStore.repoRoot(context))
        // keyless (wiped keystore): the import auto-enrolls FIRST — one
        // ceremony ("Enroll screen lock & restore") creates the key, then
        // the picker launches; no dead end, no second prompt
        val keyReady = dev.dnswhitelist.app.security.SigningKey.exists()
        fun launchRestorePicker() {
            val act = activity ?: return
            val err = ExportHelper.restoreBackup(act)
            if (err != null) {
                message = err
            } else {
                dev.dnswhitelist.app.MainActivity.pendingCallbacks[ExportHelper.REQUEST_RESTORE] = { resultCode, data ->
                    ExportHelper.handleRestoreResult(
                        act, ExportHelper.REQUEST_RESTORE, resultCode, data,
                    ) { result -> message = result }
                }
            }
        }
        Button(
            enabled = empty,
            onClick = {
                val act = activity ?: return@Button
                if (keyReady) {
                    launchRestorePicker()
                } else {
                    dev.dnswhitelist.app.security.Gatekeeper.authenticate(
                        act,
                        title = "Enroll screen lock & restore",
                        subtitle = "creates the signing key, then restores the backup",
                        onSuccess = {
                            // keygen ~4s on StrongBox — off main, with the
                            // interstitial + log (the user sees the 5-10s)
                            ExportHelper.ProgressEvents.begin("enrolling screen lock…")
                            ExportHelper.ProgressEvents.logLine("generating RSA-2048 key (StrongBox)…")
                            kotlinx.coroutines.CoroutineScope(
                                kotlinx.coroutines.Dispatchers.IO
                            ).launch {
                                val ok = dev.dnswhitelist.app.security.SigningKey.ensureCreated(context)
                                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                    ExportHelper.ProgressEvents.logLine(
                                        if (ok) "keygen done" else "keygen FAILED",
                                    )
                                    ExportHelper.ProgressEvents.done()
                                    if (ok) {
                                        launchRestorePicker()
                                    } else {
                                        message = "keygen failed — try again"
                                    }
                                }
                            }
                        },
                        onError = { message = "enroll canceled: $it" },
                    )
                }
            },
        ) {
            Text("rulesets")
        }

        Spacer(Modifier.height(8.dp))
        // the disabled button swallows taps silently — explain why
        if (!empty) {
            Text(
                "import available only when app storage is cleared.",
                style = MaterialTheme.typography.labelSmall,
                color = MaterialTheme.colorScheme.error,
            )
        }

        Spacer(Modifier.height(16.dp))
        // --- Export ---
        Text("Export", style = MaterialTheme.typography.titleMedium)
        Row {
            Button(onClick = { ExportHelper.backupRepoSigned(context, activeServer) }) {
                Text("rulesets")
            }
            Spacer(Modifier.width(8.dp))
            Button(onClick = { ExportHelper.exportLog(context) }) {
                Text("logs")
            }
        }
        Spacer(Modifier.height(4.dp))
        Text(
            "Exports are screenlock-signed (+ encrypted to the enrolled " +
                "recipients when the checkbox is on); they go to Downloads " +
                "via the system save dialog.",
            style = MaterialTheme.typography.labelSmall,
        )

        Spacer(Modifier.height(16.dp))
        // --- Encryption (the sync/encryption enrollment) ---
        // The recipients = the OpenPGP DEC slots the exports encrypt to
        // (MULTIPLE: every export carries one PKESK per recipient — any
        // one card opens it). "Scan or import public key" ADDS a
        // recipient; "remove" removes exactly one. The "encrypt log
        // file" checkbox (Gatekeeper-gated) turns the encryption ON for
        // the exports; the signing is always on (the screenlock key).
        Text("Encryption", style = MaterialTheme.typography.titleMedium)
        var syncVersion by remember { mutableStateOf(0) }
        val recipients = remember(syncVersion) {
            dev.dnswhitelist.app.store.SyncStore.recipients(context)
        }
        var encryptLog by remember {
            mutableStateOf(dev.dnswhitelist.app.store.SyncStore.encryptLogEnabled(context))
        }
        var showImportArmored by remember { mutableStateOf(false) }
        var armoredInput by remember { mutableStateOf("") }
        // encryptionStatus lives in SyncStore (process-wide) — the
        // interstitial's early-return removes this page from composition
        // while the export/push runs, and composable state written during
        // the operation would be lost. Observed by the poll loop below.
        var scanning by remember { mutableStateOf(false) }
        fun runYubiKeyScan(act: FragmentActivity) {
            scanning = true
            // the USB card read: no PIN, no touch — the DEC slot's
            // public identity + the fingerprint self-check (a
            // mismatched key refuses the recipient)
            kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
                val outcome = runCatching {
                    val enrolled = dev.dnswhitelist.app.crypto.YubiKeyCard.enrollDecRecipient(act)
                    val st = dev.dnswhitelist.app.store.SyncStore
                    st.addRecipient(act, dev.dnswhitelist.app.store.SyncStore.Recipient(
                        enrolled.identity.serial, enrolled.identity.keyId,
                        enrolled.identity.fingerprintHex))
                    st.armoredKeyFile(act, enrolled.identity.keyId).writeText(
                        dev.dnswhitelist.app.crypto.OpenPgpCardCrypto.armoredKey(enrolled.key))
                    "enrolled card ${enrolled.identity.serial} " +
                        "(${enrolled.identity.fingerprintHex.take(16)}…)"
                }.recover { e ->
                    if (e.message?.contains("USB permission") == true) {
                        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                            dev.dnswhitelist.app.crypto.YubiKeyCard.requestUsbPermission(act) { granted ->
                                if (granted) {
                                    runYubiKeyScan(act)
                                } else {
                                    scanning = false
                                    dev.dnswhitelist.app.store.SyncStore.encryptionStatus = "USB permission denied"
                                }
                            }
                        }
                        "USB permission requested — approve the dialog…"
                    } else {
                        val info = dev.dnswhitelist.app.crypto.YubiKeyCard.deviceInfo(act)
                        "${e.message ?: "scan failed"} ($info)"
                    }
                }.getOrDefault("scan failed")
                kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                    if (!outcome.startsWith("USB permission requested")) {
                        scanning = false
                        if (!outcome.startsWith("USB permission")) syncVersion++
                    // first recipient = the encryption default flips to
                    // auto-ON — the checkbox must reflect it immediately
                    encryptLog = dev.dnswhitelist.app.store.SyncStore.encryptLogEnabled(context)
                    }
                    dev.dnswhitelist.app.store.SyncStore.encryptionStatus = outcome
                }
            }
        }
        Row {
            Button(enabled = !scanning, onClick = {
                val act = activity ?: return@Button
                runYubiKeyScan(act)
            }) { Text(if (scanning) "scanning…" else "scan YubiKey") }
            Spacer(Modifier.width(8.dp))
            OutlinedButton(enabled = !scanning, onClick = {
                armoredInput = ""
                showImportArmored = true
            }) { Text("import public key") }
        }
        // Enrolled recipients & status directly under the enroll actions
        if (recipients.isEmpty()) {
            Text(
                "no recipients enrolled — exports stay signed-only",
                style = MaterialTheme.typography.bodySmall,
            )
        } else {
            Text(
                "Recipients (${recipients.size}):",
                style = MaterialTheme.typography.labelMedium,
            )
            recipients.forEach { r ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text(
                        r.display(),
                        Modifier.weight(1f),
                        style = MaterialTheme.typography.bodySmall,
                    )
                    TextButton(onClick = {
                        dev.dnswhitelist.app.store.SyncStore.removeRecipient(context, r.keyId)
                        syncVersion++
                        // THE LAST RECIPIENT OUT = the encryption auto-off:
                        // the checkbox must never sit ON with zero
                        // recipients (an on-but-unusable posture)
                        if (dev.dnswhitelist.app.store.SyncStore.recipients(context).isEmpty() &&
                            dev.dnswhitelist.app.store.SyncStore.encryptLogEnabled(context)
                        ) {
                            dev.dnswhitelist.app.store.SyncStore.setEncryptLogEnabled(context, false)
                            encryptLog = false
                            dev.dnswhitelist.app.store.SyncStore.encryptionStatus = "removed recipient ${r.display()} — export encryption off (no recipients left)"
                        } else {
                            dev.dnswhitelist.app.store.SyncStore.encryptionStatus = "removed recipient ${r.display()}"
                        }
                    }) { Text("remove") }
                }
            }
        }
        encryptionStatusShown?.let {
            Text(it, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary)
        }
        if (showImportArmored) {
            AlertDialog(
                onDismissRequest = { showImportArmored = false },
                title = { Text("Import OpenPGP public key") },
                text = {
                    OutlinedTextField(
                        value = armoredInput,
                        onValueChange = { armoredInput = it },
                        label = { Text("-----BEGIN PGP PUBLIC KEY BLOCK-----") },
                        modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp, max = 220.dp),
                    )
                },
                confirmButton = {
                    TextButton(onClick = {
                        val raw = armoredInput.trim()
                        showImportArmored = false
                        val outcome = runCatching {
                            val keys = dev.dnswhitelist.app.crypto.OpenPgpCardCrypto
                                .loadRecipientKeys(raw.toByteArray(Charsets.ISO_8859_1))
                            var added = 0
                            val st = dev.dnswhitelist.app.store.SyncStore
                            for (k in keys) {
                                val fpr = k.fingerprint.joinToString("") { "%02X".format(it) }
                                if (st.addRecipient(context, dev.dnswhitelist.app.store.SyncStore.Recipient(
                                        serial = 0, keyId = k.keyID, fingerprint = fpr))) {
                                    added++
                                }
                                st.armoredKeyFile(context, k.keyID).writeText(
                                    dev.dnswhitelist.app.crypto.OpenPgpCardCrypto.armoredKey(k))
                            }
                            syncVersion++
                            // first recipient = auto-ON default — refresh
                            encryptLog = dev.dnswhitelist.app.store.SyncStore.encryptLogEnabled(context)
                            "imported $added recipient key(s)"
                        }.getOrElse { e -> "import key failed: ${e.message}" }
                        dev.dnswhitelist.app.store.SyncStore.encryptionStatus = outcome
                    }) { Text("import") }
                },
                dismissButton = {
                    TextButton(onClick = { showImportArmored = false }) { Text("cancel") }
                },
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Encrypt log file", style = MaterialTheme.typography.bodyMedium)
                Text(
                    if (recipients.isEmpty()) {
                        "Enroll a recipient above to enable encryption."
                    } else {
                        "Exports (logs, rulesets) encrypt to the enrolled " +
                            "recipients — any one security key opens them. " +
                            "Signing always applies (the screenlock prompt). " +
                            "Defaults ON once a recipient exists; unticking " +
                            "keeps it off (explicit choice wins)."
                    },
                    style = MaterialTheme.typography.bodySmall,
                )
            }
            Checkbox(
                enabled = recipients.isNotEmpty(), // no recipients = nothing to encrypt to
                checked = encryptLog && recipients.isNotEmpty(),
                onCheckedChange = { want ->
                    if (!want) {
                        dev.dnswhitelist.app.store.SyncStore.setEncryptLogEnabled(context, false)
                        encryptLog = false
                        dev.dnswhitelist.app.store.SyncStore.encryptionStatus = "export encryption off (exports stay signed)"
                        return@Checkbox
                    }
                    val act = activity ?: return@Checkbox
                    Gatekeeper.authenticate(
                        act,
                        title = "Enable export encryption",
                        subtitle = "exports encrypt to the enrolled recipients",
                        onSuccess = {
                            dev.dnswhitelist.app.store.SyncStore.setEncryptLogEnabled(context, true)
                            encryptLog = true
                            dev.dnswhitelist.app.store.SyncStore.encryptionStatus = "export encryption ON"
                        },
                        onError = { dev.dnswhitelist.app.store.SyncStore.encryptionStatus = "canceled: $it" },
                    )
                },
            )
        }

        Spacer(Modifier.height(16.dp))
        // --- Remote (the push target + the one-click enrollment) ---
        Text("Remote", style = MaterialTheme.typography.titleMedium)
        var remoteUrl by remember {
            mutableStateOf(dev.dnswhitelist.app.store.SyncStore.remoteUrl(context))
        }
        var remoteValid by remember(remoteUrl) {
            mutableStateOf(runCatching {
                dev.dnswhitelist.app.crypto.SshWire.validateRemoteUrl(remoteUrl)
            }.isSuccess)
        }
        OutlinedTextField(
            value = remoteUrl,
            onValueChange = {
                remoteUrl = it
                dev.dnswhitelist.app.store.SyncStore.setRemoteUrl(context, it)
            },
            label = { Text("remote git address (git@host:you/repo.git)") },
            modifier = Modifier.fillMaxWidth(),
            singleLine = true,
            isError = remoteUrl.isNotBlank() && !remoteValid,
            supportingText = {
                if (remoteUrl.isNotBlank() && !remoteValid) {
                    Text("the remote must be an SSH git address: git@<host>:<user>/<repo>.git")
                }
            },
        )
        // THE SSH IDENTITY SOURCE: the screenlock Keystore key (the
        // default — pushes ride the biometric window) or the YubiKey's
        // AUTH slot (card-bound: the card's PIN + touch per push). The
        // display + the transport follow the same source; the GitHub
        // deploy key must match the chosen line.
        var sshSource by remember {
            mutableStateOf(dev.dnswhitelist.app.store.SyncStore.sshSource(context))
        }
        var sshVersion by remember { mutableStateOf(0) }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("SSH key from:", style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.width(8.dp))
            listOf(
                dev.dnswhitelist.app.store.SyncStore.SSH_SOURCE_SCREENLOCK to "screenlock",
                dev.dnswhitelist.app.store.SyncStore.SSH_SOURCE_YUBIKEY to "YubiKey",
            ).forEach { (value, label) ->
                FilterChip(
                    selected = sshSource == value,
                    onClick = {
                        sshSource = value
                        dev.dnswhitelist.app.store.SyncStore.setSshSource(context, value)
                        sshVersion++
                    },
                    label = { Text(label) },
                )
                Spacer(Modifier.width(8.dp))
            }
        }
        var sshLineState by remember(sshSource, sshVersion) {
            mutableStateOf<String?>(null)
        }
        LaunchedEffect(sshSource, sshVersion) {
            sshLineState = kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.IO) {
                runCatching {
                    when (sshSource) {
                        dev.dnswhitelist.app.store.SyncStore.SSH_SOURCE_YUBIKEY ->
                            dev.dnswhitelist.app.crypto.YubiKeyCard.authSshLine(context)
                        else ->
                            dev.dnswhitelist.app.crypto.SshKeyManager().ensureKeyPair().openSshLine
                    }
                }.getOrElse { e ->
                    if (e.message?.contains("USB permission") == true && activity != null) {
                        kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                            dev.dnswhitelist.app.crypto.YubiKeyCard.requestUsbPermission(activity) { granted ->
                                if (granted) sshVersion++
                            }
                        }
                        "USB permission requested — approve the dialog…"
                    } else "unavailable: ${e.message}"
                }
            }
        }
        // THE UI SHOWS THE FINGERPRINT ONLY (the full line stays available
        // through the copy button — less screen real estate, less copy noise)
        val sshFingerprint = sshLineState?.takeIf {
            it.startsWith("ssh-") || it.startsWith("ecdsa-")
        }?.let { line ->
            runCatching { dev.dnswhitelist.app.crypto.SshWire.fingerprintOf(line) }.getOrNull()
        }
        Text(
            when {
                sshFingerprint != null -> "SSH key fingerprint: $sshFingerprint"
                else -> sshLineState ?: "resolving…"
            },
            style = MaterialTheme.typography.bodySmall,
            fontFamily = androidx.compose.ui.text.font.FontFamily.Monospace,
        )
        // remoteStatus lives in SyncStore (process-wide) — see
        // encryptionStatus above. Observed by the poll loop below.
        Row {
            val clipboard = androidx.compose.ui.platform.LocalClipboardManager.current
            TextButton(
                enabled = sshLineState?.let { it.startsWith("ssh-") || it.startsWith("ecdsa-") } == true,
                onClick = {
                    sshLineState?.let {
                        clipboard.setText(androidx.compose.ui.text.AnnotatedString(it))
                        dev.dnswhitelist.app.store.SyncStore.remoteStatus = "copied SSH public key (paste as a deploy key with write access)"
                    }
                },
            ) { Text("copy ssh key") }
            if (sshSource == dev.dnswhitelist.app.store.SyncStore.SSH_SOURCE_YUBIKEY) {
                TextButton(onClick = { sshVersion++ }) { Text("refresh card") }
            }
        }
        // THE DEPLOY-KEY INSTRUCTIONS: a clickable deep link built from
        // the configured remote address (GitHub: Settings → Deploy keys;
        // GitLab: Settings → Repository → Deploy keys; self-hosted: no
        // generic link) — shown only when the remote parses.
        val deployKeyUrl = runCatching {
            val u = remoteUrl.trim()
            when {
                u.startsWith("git@github.com:") ->
                    "https://github.com/" + u.removePrefix("git@github.com:")
                        .removeSuffix(".git") + "/settings/keys"
                u.startsWith("git@gitlab.com:") ->
                    "https://gitlab.com/" + u.removePrefix("git@gitlab.com:")
                        .removeSuffix(".git") + "/-/settings/repository"
                else -> null // self-hosted: no generic deep link
            }
        }.getOrNull()
        if (deployKeyUrl != null &&
            sshLineState?.let { it.startsWith("ssh-") || it.startsWith("ecdsa-") } == true
        ) {
            Text(
                "Paste the copied key as a deploy key (with write access):",
                style = MaterialTheme.typography.labelSmall,
            )
            androidx.compose.foundation.text.ClickableText(
                text = androidx.compose.ui.text.AnnotatedString(deployKeyUrl),
                style = MaterialTheme.typography.labelSmall.copy(
                    color = MaterialTheme.colorScheme.primary,
                    textDecoration = androidx.compose.ui.text.style.TextDecoration.Underline,
                ),
                onClick = {
                    runCatching {
                        context.startActivity(
                            android.content.Intent(
                                android.content.Intent.ACTION_VIEW,
                                android.net.Uri.parse(deployKeyUrl),
                            ).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK),
                        )
                    }.onFailure { dev.dnswhitelist.app.store.SyncStore.remoteStatus = "no browser available for the deploy-key link" }
                },
            )
        }

        // Push: Rulesets / Logs — the Gatekeeper ceremony first (it IS
        // the screenlock signature's gate AND unlocks the SSH identity's
        // 60s window the push's userauth signature rides)
        fun pushArtifact(kind: String) {
            val act = activity ?: return
            Gatekeeper.authenticate(
                act,
                title = "Push $kind",
                subtitle = "screenlock-signed (+ encrypted when the checkbox is on) → the remote",
                onSuccess = {
                    val encrypt = dev.dnswhitelist.app.store.SyncStore.encryptLogEnabled(act)
                    val stamp = java.text.SimpleDateFormat(
                        "yyyyMMdd-HHmmss", java.util.Locale.US).format(java.util.Date())
                    ExportHelper.ProgressEvents.begin("pushing $kind…", bumpEpoch = false)
                    kotlinx.coroutines.CoroutineScope(kotlinx.coroutines.Dispatchers.IO).launch {
                        try {
                            ExportHelper.ProgressEvents.logLine("assembling the report…")
                            val url = dev.dnswhitelist.app.store.SyncStore.remoteUrl(act)
                            dev.dnswhitelist.app.crypto.SshWire.validateRemoteUrl(url)
                            val (content, filename, dir) = when (kind) {
                                "rulesets" -> Triple(
                                    java.io.ByteArrayOutputStream().also {
                                        ExportHelper.zipRepo(DeviceStore.repoRoot(act), it)
                                    }.toByteArray(),
                                    "rulesets-$activeServer-$stamp.zip", "rulesets")
                                else -> Triple(
                                    ExportHelper.buildLogBundle(act),
                                    "logs-$stamp${if (encrypt) ".txt.asc" else ".txt"}", "logs")
                            }
                            ExportHelper.ProgressEvents.logLine("signing + encrypting…")
                            val bundle = ExportHelper.buildSignedBundle(act, content, encrypt, filename)
                            ExportHelper.ProgressEvents.logLine("committing + pushing to $url…")
                            val client = dev.dnswhitelist.app.sync.SyncClient(
                                java.io.File(act.filesDir, "sync-repo"),
                            )
                            client.pushArtifact(dir, filename, bundle, url)
                            if (!dev.dnswhitelist.app.store.SyncStore.remoteEnrolled(act)) {
                                // the scaffold rides the same first push —
                                // an empty remote auto-enrolls, silently
                                dev.dnswhitelist.app.store.SyncStore.setRemoteEnrolled(act, true)
                            }
                            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                ExportHelper.ProgressEvents.done()
                                dev.dnswhitelist.app.store.SyncStore.remoteStatus = "pushed $dir/$filename"
                            }
                        } catch (e: Exception) {
                            val msg = e.message ?: e.javaClass.simpleName
                            kotlinx.coroutines.withContext(kotlinx.coroutines.Dispatchers.Main) {
                                ExportHelper.ProgressEvents.done()
                                dev.dnswhitelist.app.store.SyncStore.remoteStatus = "push failed: $msg"
                            }
                        }
                    }
                },
                onError = { dev.dnswhitelist.app.store.SyncStore.remoteStatus = "push canceled: $it" },
            )
        }
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text("Push:", style = MaterialTheme.typography.bodyMedium)
            Spacer(Modifier.width(8.dp))
            Button(onClick = { pushArtifact("rulesets") }) {
                Text("Rulesets")
            }
            Spacer(Modifier.width(8.dp))
            Button(onClick = { pushArtifact("logs") }) {
                Text("Logs")
            }
        }
        remoteStatusShown?.let {
            Text(it, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary)
        }

        Spacer(Modifier.height(16.dp))

        // --- Submit ---
        Text("Submit", style = MaterialTheme.typography.titleMedium)
        Button(onClick = { showReportDialog = true }) {
            Text("Bug report")
        }

        message?.let {
            Spacer(Modifier.height(8.dp))
            Text(it, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary)
        }

        if (showReportDialog) {
            // the bundle itself travels via the Export → logs button (the
            // user redacts first); this dialog only warns + hands off
            val issueUrl = "https://github.com/planetaltitude/dnswhitelist/issues/new" +
                "?title=" + java.net.URLEncoder.encode(
                    "Bug report " + java.text.SimpleDateFormat(
                        "yyyy-MM-dd", java.util.Locale.US,
                    ).format(java.util.Date()),
                    "UTF-8",
                ) +
                "&body=" + java.net.URLEncoder.encode(
                    "Steps to reproduce:\n1. \n\nExpected:\n\nActual:\n\n" +
                        "--- AFTER filling the above, paste the output of the " +
                        "app's Settings → Export → logs button below (REDACT " +
                        "client IPs and visited domains first — GitHub issues " +
                        "are PUBLIC) ---\n\n<paste the dnswhitelist-logs-<date>.txt " +
                        "content here>\n",
                    "UTF-8",
                )
            AlertDialog(
                onDismissRequest = { showReportDialog = false },
                title = { Text("Submit bug report") },
                text = {
                    Text(
                        "WARNING: the log bundle is PUBLIC once submitted — " +
                            "it contains the domains you visit and your " +
                            "tether-client IPs. Redact before sharing.\n\n" +
                            "Steps:\n" +
                            "1. Export → logs — saves the full bundle (daemon " +
                            "log + live firewall chains) to Downloads.\n" +
                            "2. Open the file, redact client IPs / domains.\n" +
                            "3. Open GitHub issue, fill in the steps, paste " +
                            "the redacted bundle where indicated.",
                        style = MaterialTheme.typography.bodySmall,
                    )
                },
                // The ACTION is the secondary slot (left): the deploy-key
                // link; cancel stays the primary (right).
                dismissButton = {
                    TextButton(onClick = {
                        showReportDialog = false
                        runCatching {
                            context.startActivity(
                                android.content.Intent(
                                    android.content.Intent.ACTION_VIEW,
                                    android.net.Uri.parse(issueUrl),
                                ).addFlags(android.content.Intent.FLAG_ACTIVITY_NEW_TASK),
                            )
                        }.onFailure { message = "no browser available for the issue link" }
                    }) { Text("Open GitHub issue") }
                },
                confirmButton = {
                    TextButton(onClick = { showReportDialog = false }) { Text("cancel") }
                },
            )
        }

        Spacer(Modifier.height(24.dp))
        // --- Requirements ---
        Text("Requirements", style = MaterialTheme.typography.titleMedium)
        Text(
            "• Rooted device (Magisk) — grant the root prompt on first " +
                "run. If you denied or missed it: grant DNS Whitelist in " +
                "Magisk, then restart the phone.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "• VPN Hotspot (github.com/Mygod/VPNHotspot) — the tethering " +
                "app: ethernet (eth0) or Wi-Fi (wlan1) tether. USB " +
                "tethering (usb0/rndis0/ncm0) is optional — Settings " +
                "toggle, default off; prefer ethernet. Its service must " +
                "stay running: it provides the tether→VPN routing and " +
                "masquerade — without it no tether client reaches the " +
                "internet through the tunnel. Make sure the VPN uplink " +
                "is set to a tun entry (tun0 or tun1) in its settings — " +
                "not the uplink interface itself.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "• AFWall+ (optional) — per-app OUTPUT policy for the " +
                "phone's traffic. The app manages its own tether rules " +
                "directly — no custom script needed. Legacy installs " +
                "with the old script pasted keep working unchanged.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "• A VPN on this phone (Mullvad, Tailscale, …) — THIS client " +
                "maintains the VPN tunnel for ALL tethered devices: they " +
                "get the VPN's egress without configuring anything.",
            style = MaterialTheme.typography.bodySmall,
        )

        Spacer(Modifier.height(24.dp))

        // --- Use (daily flow) ---
        val repoUrl = "github.com/planetaltitude/dnswhitelist"
        Text("Use", style = MaterialTheme.typography.titleMedium)
        Text(
            "1. Set up the phone's upstream: cell service or a " +
                "Wi-Fi/network link.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "2. AFWall+ and the VPN (Mullvad, Tailscale, …) per the " +
                "Requirements section above.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "3. Connect a tethering client via ethernet or wireless " +
                "tethering (VPN Hotspot) — or via USB tethering if you " +
                "enabled it in Settings (not recommended; see that " +
                "toggle's warning). Disable any VPN on the CLIENT " +
                "device while the whitelist is ON — this phone provides " +
                "the VPN for all tethered clients, and a client-side " +
                "VPN's endpoint is not whitelisted, so the firewall " +
                "blocks it (the whitelist is OFF: a client-side VPN " +
                "flows unfiltered through the tunnel instead).",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "4. Monitor traffic (IP Blocks) and whitelist the DNS " +
                "domains the client needs for each server (add servers " +
                "as needed). Whitelist IPs sparingly — usually only " +
                "voice/video streaming setups need them.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "Note: the tether client's network icon showing \"!\" " +
                "(\"connected, no internet\") is expected while the " +
                "whitelist is ON — the OS's connectivity-check probe " +
                "isn't whitelisted, so the firewall blocks it; the icon " +
                "is the filtering working (often a feature, not a " +
                "fault). To silence it, whitelist the client OS's " +
                "connectivity-check domain (Android: " +
                "connectivitycheck.gstatic.com) — on a dual-network " +
                "client that also keeps it from silently routing around " +
                "the tether instead of using the whitelist. The DNS " +
                "redteam app (android/redteam) can verify what the " +
                "tether actually passes.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "5. Turn the whitelist off with the Settings toggle " +
                "(biometric-gated): the daemon pauses, tether clients " +
                "switch to this phone's own DNS resolvers (unfiltered " +
                "answers), tunnel-bound traffic keeps flowing through " +
                "the VPN unfiltered (the VPN's egress policy governs), " +
                "direct (non-tunnel) egress stays blocked, and tether " +
                "clients still cannot reach this phone itself. " +
                "Re-enabling restores the whitelist DNS and filtering. " +
                "Closing the app while the toggle is ON changes nothing — " +
                "keep-alive keeps the supervisor (and the confinement) " +
                "enforcing.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(10.dp))
        Text(
            "Note: keep this app's NETWORK permission OFF (GrapheneOS → " +
                "App permissions) unless you want PTR queries in IP " +
                "Blocks to resolve names — the firewall itself needs no " +
                "network access; without the permission IP Blocks shows " +
                "raw IPs only.",
            style = MaterialTheme.typography.bodySmall,
        )

        Spacer(Modifier.height(24.dp))
        Text("How it works", style = MaterialTheme.typography.titleMedium)
        Text(
            "Traditional setups filter DNS: a custom resolver refuses " +
                "bad lookups, but once any app learns an IP another way " +
                "(hardcoded, DoH, a cached answer) it can connect " +
                "unfiltered. This firewall inverts that: DNS is only the " +
                "door-knock — the kernel firewall opens an IP hole ONLY " +
                "for destinations that a whitelisted domain actually " +
                "resolved to, per client. Everything else is rejected " +
                "in the forwarding path regardless of how the address " +
                "was obtained: hardcoded IPs, DoH/DoT bypasses, and " +
                "lookalike domains all stay dark. The allow-list lives " +
                "in the kernel (netfilter), not in a resolver that " +
                "clients can route around — so the enforcement point " +
                "is the network itself, not an endpoint's DNS settings.",
            style = MaterialTheme.typography.bodySmall,
        )
        Spacer(Modifier.height(6.dp))
        Text(
            "Every configuration change is signed with a hardware-bound " +
                "key: the signing key lives in the phone's secure " +
                "element and each edit (whitelist, IPs, settings, " +
                "enable/disable) requires your screen-lock " +
                "fingerprint/PIN. The daemon rejects any config it " +
                "cannot verify — even root-level tampering with the " +
                "config files cannot change the firewall without the " +
                "key ceremony.",
            style = MaterialTheme.typography.bodySmall,
        )

        Spacer(Modifier.height(16.dp))
        Text(
            "Full guide: $repoUrl (android/v2/README.md — setup, " +
                "troubleshooting, security model).",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.secondary,
        )
    }
}

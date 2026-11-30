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
import dev.dnswhitelist.app.store.WhitelistSigner
import dev.dnswhitelist.app.store.WhitelistState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * One observed pair from daemon.log: `[-] Raw block (<tap>): <src> ->
 * <dst>` or `[-] Tail reject (tail): <src> -> <dst>` (the daemon's
 * nflog_consumer::format_block_line — THE log contract, pinned by
 * daemon/tests/fixtures/raw_block_lines.txt on both sides), or the
 * legacy pre-tap `[-] Raw block: <src> -> <dst>`. Raw-block sources are
 * the IP-whitelisting candidates (F3).
 */
data class ObservedIp(
    val src: String,
    val dst: String,
    val when_: String,
    /** NFLOG tap id from the line's `(<tap>)` segment; '?' (this
     *  kernel's NFULA_PREFIX-less frames) and legacy lines → null. */
    val tap: String? = null,
)

/** Parse daemon.log lines (the log contract is the machine interface). */
object LogParser {
    // The Nov-2026 regression: the daemon gained the `(<tap>)` segment
    // (commit ab209ae) while this regex still required the colon right
    // after "Raw block" — every new-format line failed to match and the
    // IPs tab silently stayed empty (the Logs page's substring filter
    // kept matching, so the lines were visible there). The tag is now a
    // group, the tap segment optional, and :port suffixes tolerated —
    // pinned from BOTH directions by tests/log_contract.rs (daemon) and
    // LogParserContractTest (app).
    private val RAW_RE = Regex(
        """\[\-]\s*(Raw block|Tail reject)(?:\s*\(([^)]*)\))?:\s*""" +
            """(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?\s*->\s*""" +
            """(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?"""
    )
    private val MATCHED_RE = Regex(
        """\[\.]\s*Matched (\S+): (\d{1,3}(?:\.\d{1,3}){3}) ↔ (\d{1,3}(?:\.\d{1,3}){3})"""
    )

    /** A log line that is a raw-block event regardless of parseability
     *  (the Logs page's chip filter semantics; the contract tests'
     *  "seen but unparsed" diagnostic builds on this). */
    fun isRawBlockLine(line: String): Boolean =
        "[-] Raw block" in line || "[-] Tail reject" in line

    fun parse(lines: List<String>): List<ObservedIp> {
        val out = ArrayList<ObservedIp>()
        for (line in lines.asReversed()) { // newest first
            // NUL bytes (Android/Termux tooling emits them; see
            // notes/opencode-null-byte-session-crash.md) poison the match
            // silently — strip before the regex.
            val clean = line.replace("\u0000", "")
            RAW_RE.find(clean)?.let { m ->
                // '?' = this kernel drops NFULA_PREFIX; empty = legacy
                // line — both carry no usable tap id.
                val tap = m.groupValues[2].takeIf { it.isNotEmpty() && it != "?" }
                out += ObservedIp(m.groupValues[3], m.groupValues[4], clean.take(15), tap)
            }
        }
        return out.distinctBy { it.src to it.dst }
    }
}

/**
 * PTR result classification (pure, unit-testable). Android's
 * InetAddress.getByName(ip).hostName returns THE IP ITSELF when no PTR
 * record exists — the Stage 5 bug where that echo displayed as a
 * "resolved name" in the destination slot.
 */
object PtrResolver {
    sealed class Result {
        data class Name(val hostname: String) : Result()
        object NoPtr : Result()
        object Failed : Result()
    }

    /** Classify a lookup outcome; [lookup] returns null on exception. */
    fun classify(ip: String, lookup: (String) -> String?): Result =
        try {
            when (val name = lookup(ip)) {
                null -> Result.Failed
                ip -> Result.NoPtr // Android echoes the IP when no PTR
                else -> if (name.isBlank()) Result.Failed else Result.Name(name)
            }
        } catch (_: Exception) {
            Result.Failed
        }
}

/**
 * IPs page (FLOWS F3): raw-block sources from daemon.log; tap → PTR
 * lookup by the app itself (INTERNET permission, explicit user action);
 * one-tap gated add (tcp/udp/both).
 */
@Composable
fun IpsPage(handoff: HandoffStore, state: WhitelistState) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val scope = rememberCoroutineScope()

    var observed by remember { mutableStateOf<List<ObservedIp>>(emptyList()) }
    // raw-block events seen in the tail but NOT parsed — >0 while
    // observed is empty means a log-contract mismatch (the page says so
    // instead of a bare "no raw blocks"; that mismatch is exactly how
    // the Nov-2026 format regression hid for weeks)
    var seenRaw by remember { mutableStateOf(0) }
    var ptrCache by remember { mutableStateOf(mapOf<String, PtrResolver.Result>()) }
    var message by remember { mutableStateOf<String?>(null) }
    var chosenProto by remember { mutableStateOf("both") }

    // read daemon.log via libsu (root-owned 0600 dir; the app reads through
    // su — read-only, no writes). BOUNDED tail + 2s poll (the Logs-page
    // cadence): the log only rotates on graceful stop, so cat of the full
    // file can stall the one-shot read on a long-lived daemon — and a
    // one-shot never refreshes while the tab stays open.
    LaunchedEffect(Unit) {
        while (true) {
            val out = withContext(Dispatchers.IO) {
                com.topjohnwu.superuser.Shell.cmd(
                    "tail -n 2000 " +
                        "${dev.dnswhitelist.app.store.DeviceStore.logFile(context).absolutePath} " +
                        "2>/dev/null | tr -d '\\000'"
                ).exec().out
            }
            seenRaw = out.count { LogParser.isRawBlockLine(it) }
            observed = LogParser.parse(out)
            kotlinx.coroutines.delay(2000)
        }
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
            Text(
                if (seenRaw > 0) {
                    "$seenRaw raw-block lines in the log tail but none parsed — " +
                        "log-contract mismatch (update LogParser)"
                } else {
                    "(no raw blocks logged yet)"
                },
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        LazyColumn(Modifier.weight(1f)) {
            items(observed) { obs ->
                var expanded by remember { mutableStateOf(false) }
                Column(Modifier.fillMaxWidth().padding(vertical = 4.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(obs.src, style = MaterialTheme.typography.bodyLarge)
                            // tap id surfaces the discriminator the daemon
                            // logs (raw53 = pre-DNS drop, tail = whitelist-
                            // tail reject, in = INPUT baseline, dot853 = DoT)
                            val tapSuffix = obs.tap?.let { " · $it" } ?: ""
                            Text(
                                when (val r = ptrCache[obs.dst]) {
                                    is PtrResolver.Result.Name ->
                                        r.hostname + " → " + obs.dst + tapSuffix
                                    PtrResolver.Result.NoPtr ->
                                        "no PTR record (→ " + obs.dst + ")" + tapSuffix
                                    PtrResolver.Result.Failed ->
                                        "lookup failed (→ " + obs.dst + ")" + tapSuffix
                                    null -> "→ " + obs.dst + tapSuffix
                                },
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                        TextButton(onClick = {
                            expanded = !expanded
                            // auto-lookup on expand: skip when a result is
                            // already cached (incl. Failed — user can't
                            // accidentally re-fire a slow timeout)
                            if (expanded && ptrCache[obs.dst] == null) {
                                scope.launch {
                                    val result = withContext(Dispatchers.IO) {
                                        PtrResolver.classify(obs.dst) { ip ->
                                            java.net.InetAddress.getByName(ip).hostName
                                        }
                                    }
                                    ptrCache = ptrCache + (obs.dst to result)
                                }
                            }
                        }) { Text("PTR") }
                    }
                    if (expanded) {
                        Row {
                            Button(onClick = {
                                if (activity == null) return@Button
                                Gatekeeper.authenticate(
                                    activity,
                                    title = "Add IP to whitelist",
                                    subtitle = "${obs.src} ($chosenProto)",
                                    onSuccess = {
                                        state.addIp(
                                            obs.src, chosenProto,
                                        ) { v, c -> WhitelistSigner.sign(v, c) }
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

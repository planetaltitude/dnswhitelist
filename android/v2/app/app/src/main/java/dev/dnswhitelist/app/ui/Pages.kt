package dev.dnswhitelist.app.ui

import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.rememberScrollState
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.topjohnwu.superuser.Shell
import dev.dnswhitelist.app.security.Gatekeeper
import dev.dnswhitelist.app.store.WhitelistSigner
import dev.dnswhitelist.app.store.WhitelistState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val CHIPS = listOf("All", "Matched", "Blocked", "Raw block", "[!]", "[*]")

/** A parsed `[-] Blocked: <qname> from <client>` log line. */
data class BlockedEntry(val qname: String, val client: String, val line: String)

object LogLineParser {
    private val BLOCKED_RE = Regex(
        """\[-]\s*Blocked:\s*(\S+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})"""
    )

    fun parseBlocked(line: String): BlockedEntry? {
        val m = BLOCKED_RE.find(line) ?: return null
        return BlockedEntry(m.groupValues[1], m.groupValues[2], line)
    }
}

/**
 * Logs page (FLOWS F4 view): live tail of the root-owned daemon.log
 * (read through su; the app never writes there) with filter chips and
 * 2s refresh.
 *
 * Scroll UX: follows the newest line while the user is at the bottom;
 * scrolls to the last remembered position on entry (bottom on first
 * open). A floating "↓ latest" button appears whenever the view is not
 * at the bottom. Horizontal overflow scrolls.
 *
 * Blocked-domain shortcut: a `[-] Blocked:` line exposes an inline
 * "whitelist" action (same hardware gate as the Domains page) — the
 * observed failure is usually exactly the domain the user wants to
 * allow.
 */
@Composable
fun LogsPage(state: WhitelistState) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val scope = rememberCoroutineScope()

    var lines by remember { mutableStateOf<List<String>>(emptyList()) }
    var chip by remember { mutableStateOf("All") }
    var message by remember { mutableStateOf<String?>(null) }
    // the whitelist-confirm dialog's pending candidate (see the
    // confused-deputy guard at the whitelist button)
    var confirmDomain by remember { mutableStateOf<String?>(null) }

    val listState = rememberLazyListState()
    // last user scroll position across page re-entries (process-lifetime)
    val lastPos = remember { mutableStateOf<Int?>(null) }
    // sticky-follow: only while the user sits at the bottom
    var followTail by remember { mutableStateOf(true) }

    LaunchedEffect(Unit) {
        while (true) {
            val out = withContext(Dispatchers.IO) {
                val logFile = dev.dnswhitelist.app.store.DeviceStore.logFile(context)
                Shell.cmd("tail -n 500 ${logFile.absolutePath} 2>/dev/null").exec().out
            }
            lines = out
            delay(2000)
        }
    }

    // entry: restore last position, else jump to bottom
    LaunchedEffect(Unit) {
        val n = lines.size.coerceAtLeast(1)
        val target = lastPos.value?.coerceAtMost(n - 1) ?: (n - 1)
        if (target >= 0) listState.scrollToItem(target)
    }

    // track whether the user is at the bottom (follow tail while there)
    val atBottom by remember {
        derivedStateOf {
            val info = listState.layoutInfo
            val lastVisible = info.visibleItemsInfo.lastOrNull()?.index ?: 0
            lastVisible >= info.totalItemsCount - 1
        }
    }
    LaunchedEffect(atBottom) {
        if (atBottom) followTail = true
    }
    LaunchedEffect(lines.size, chip) {
        if (followTail && lines.isNotEmpty()) {
            listState.scrollToItem(lines.size - 1)
        }
    }
    // remember the user's position when they scroll away
    LaunchedEffect(listState.isScrollInProgress) {
        if (!listState.isScrollInProgress && !atBottom) {
            lastPos.value = listState.firstVisibleItemIndex
            followTail = false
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
            "Raw block" -> lines.filter {
                "[-] Raw block" in it || "[-] Tail reject" in it
            }
            "[!]" -> lines.filter { "[!] " in it }
            "[*]" -> lines.filter { "[*] " in it }
            else -> lines
        }
        Box(Modifier.weight(1f)) {
            LazyColumn(Modifier.fillMaxSize(), state = listState) {
                items(filtered) { line ->
                    val blocked = if (chip == "All" || chip == "Blocked") {
                        LogLineParser.parseBlocked(line)
                    } else null
                    val rowScroll = rememberScrollState()
                    Row(
                        Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Text(
                            line,
                            style = MaterialTheme.typography.bodySmall,
                            softWrap = false,
                            modifier = Modifier
                                .weight(1f, fill = false)
                                .horizontalScroll(rowScroll),
                        )
                        if (blocked != null) {
                            TextButton(onClick = {
                                if (activity == null) return@TextButton
                                // THE CONFUSED-DEPUTY GUARD: the qname is
                                // attacker-influenced text (a compromised
                                // tether client floods the log with
                                // lookalikes). Confirm on a dedicated
                                // dialog — the FULL domain prominent + a
                                // lookalike warning against the live
                                // whitelist — BEFORE the biometric
                                // ceremony; the tap-through risk is the
                                // human, not the matcher.
                                confirmDomain = blocked.qname.lowercase().trimEnd('.')
                            }) { Text("whitelist", style = MaterialTheme.typography.labelSmall) }
                        }
                    }
                }
            }
            confirmDomain?.let { candidate ->
                val lookalike = state.domainList()
                    .filter { it != candidate }
                    .minByOrNull { levenshtein(it, candidate) }
                    ?.takeIf { levenshtein(it, candidate) <= 2 }
                AlertDialog(
                    onDismissRequest = { confirmDomain = null },
                    title = { Text("Whitelist this domain?") },
                    text = {
                        Column {
                            Text(
                                candidate,
                                style = MaterialTheme.typography.titleLarge,
                                fontFamily = FontFamily.Monospace,
                            )
                            if (lookalike != null) {
                                Spacer(Modifier.height(8.dp))
                                Text(
                                    "⚠ very similar to whitelisted \"$lookalike\" — " +
                                        "check for lookalikes character by character",
                                    style = MaterialTheme.typography.bodySmall,
                                    color = MaterialTheme.colorScheme.error,
                                )
                            }
                            Spacer(Modifier.height(8.dp))
                            Text(
                                "Adds the domain to the signed whitelist (biometric " +
                                    "confirmation next).",
                                style = MaterialTheme.typography.bodySmall,
                            )
                        }
                    },
                    confirmButton = {
                        TextButton(onClick = {
                            confirmDomain = null
                            val act = activity ?: return@TextButton
                            Gatekeeper.authenticate(
                                act,
                                title = "Whitelist domain",
                                subtitle = candidate,
                                onSuccess = {
                                    // the daemon-originated qname is
                                    // usually grammar-clean, but a
                                    // crafted query must not reach the
                                    // signed file either (one unsafe
                                    // line rejects the WHOLE file)
                                    val safe =
                                        dev.dnswhitelist.app.store.Canonicalizer.qnameIsSafe(
                                            candidate
                                        )
                                    if (safe) {
                                        state.addDomain(
                                            candidate,
                                            { v, c -> WhitelistSigner.sign(v, c) },
                                            context,
                                        )
                                        message = "added $candidate"
                                    } else {
                                        message = "not a valid domain name: $candidate"
                                    }
                                },
                                onError = { message = "add failed: $it" },
                            )
                        }) { Text("Continue") }
                    },
                    dismissButton = {
                        TextButton(onClick = { confirmDomain = null }) { Text("Cancel") }
                    },
                )
            }
            if (!atBottom) {
                ExtendedFloatingActionButton(
                    onClick = {
                        followTail = true
                        scope.launch {
                            listState.animateScrollToItem((lines.size - 1).coerceAtLeast(0))
                        }
                    },
                    modifier = Modifier
                        .align(Alignment.BottomEnd)
                        .padding(8.dp),
                ) { Text("↓ latest") }
            }
        }
        message?.let {
            Text(it, style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.secondary)
            Spacer(Modifier.height(4.dp))
        }
        Text("${filtered.size} lines", style = MaterialTheme.typography.labelSmall)
    }
}

/** Plain Levenshtein distance — the lookalike detector behind the
 *  whitelist-confirm dialog (distance ≤ 2 against any existing entry
 *  triggers the warning: `mullvad.net` vs `mullvad-net.com` is 2). */
private fun levenshtein(a: String, b: String): Int {
    if (a == b) return 0
    var prev = IntArray(b.length + 1) { it }
    var cur = IntArray(b.length + 1)
    for (i in 1..a.length) {
        cur[0] = i
        for (j in 1..b.length) {
            val cost = if (a[i - 1] == b[j - 1]) 0 else 1
            cur[j] = minOf(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost)
        }
        val tmp = prev; prev = cur; cur = tmp
    }
    return prev[b.length]
}

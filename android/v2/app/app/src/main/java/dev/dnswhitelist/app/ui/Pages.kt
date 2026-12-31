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
                                Gatekeeper.authenticate(
                                    activity,
                                    title = "Whitelist domain",
                                    subtitle = blocked.qname,
                                    onSuccess = {
                                        // the daemon-originated qname is
                                        // usually grammar-clean, but a
                                        // crafted query must not reach the
                                        // signed file either (one unsafe
                                        // line rejects the WHOLE file)
                                        val safe =
                                            dev.dnswhitelist.app.store.Canonicalizer.qnameIsSafe(
                                                blocked.qname.lowercase().trimEnd('.')
                                            )
                                        if (safe) {
                                            state.addDomain(
                                                blocked.qname,
                                                { v, c -> WhitelistSigner.sign(v, c) },
                                                context,
                                            )
                                            message = "added ${blocked.qname}"
                                        } else {
                                            message = "not a valid domain name: ${blocked.qname}"
                                        }
                                    },
                                    onError = { message = "add failed: $it" },
                                )
                            }) { Text("whitelist", style = MaterialTheme.typography.labelSmall) }
                        }
                    }
                }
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


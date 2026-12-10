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
        // [.] Flow (conntrack) lines are informational events — NOT
        // blocks (the contract fixture pins them separately)
        !line.startsWith("[.] Flow") &&
            ("[-] Raw block" in line || "[-] Tail reject" in line)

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
 *
 * The ip-echo is AMBIGUOUS: a genuine NXDOMAIN (no PTR — the correct
 * NoPtr verdict) and a resolver failure returning no answer (bionic
 * then also echoes the IP) are indistinguishable at this layer. The
 * Dec-2026 incident: the app process's reverse lookups return no-answer
 * for IPs that HAVE PTR records (confirmed live: 34.202.253.6 →
 * ec2-34-202-253-6.compute-1.amazonaws.com resolves via gethostbyaddr
 * from Termux AND via a raw wire query, while the app shows "no PTR
 * record" even after a process restart — a fresh-cache discriminator
 * that rules out cache poisoning as the sole cause). [classify]'s
 * [rawPtrVerify] hook resolves the ambiguity with ground truth: the
 * caller supplies a raw in-addr.arpa wire query ([RawPtr]), and the
 * wire answer beats bionic.
 */
object PtrResolver {
    sealed class Result {
        data class Name(val hostname: String) : Result()
        /** [verified] = a raw wire query confirmed the no-PTR verdict
         *  (rcode 3 / no answers). false = the raw verify path was
         *  unavailable — the verdict is bionic's echo alone. */
        data class NoPtr(val verified: Boolean) : Result()
        data class Failed(val error: String) : Result()
    }

    /** Classify a lookup outcome; [lookup] returns null on exception.
     *  [rawPtrVerify] is called ONLY when bionic echoed the IP (the
     *  ambiguous branch). Its contract: null = verify unavailable (the
     *  caller treats it as an UNVERIFIED NoPtr); "NXDOMAIN" = the wire
     *  query confirmed no PTR; any other non-blank string = the PTR
     *  name from the wire (bionic's failure is overridden); blank =
     *  the wire query itself failed (caller decides Failed vs NoPtr —
     *  classify maps it to Failed, never to a silent no-PTR). */
    fun classify(
        ip: String,
        lookup: (String) -> String?,
        rawPtrVerify: ((ip: String) -> String?)? = null,
    ): Result =
        try {
            when (val name = lookup(ip)) {
                null -> Result.Failed("system lookup threw")
                ip -> {
                    val verified = rawPtrVerify?.invoke(ip)
                    when {
                        verified == null -> Result.NoPtr(verified = false)
                        verified == "NXDOMAIN" -> Result.NoPtr(verified = true)
                        verified.startsWith("FAILED:") ->
                            Result.Failed("raw PTR query failed:" +
                                verified.removePrefix("FAILED:"))
                        verified.isBlank() -> Result.Failed("raw PTR query failed")
                        else -> Result.Name(verified)
                    }
                }
                else -> if (name.isBlank()) Result.Failed("empty hostname") else Result.Name(name)
            }
        } catch (e: kotlinx.coroutines.CancellationException) {
            throw e // structured-concurrency contract: never swallow
        } catch (e: Exception) {
            Result.Failed(e.message ?: e.javaClass.simpleName)
        }
}

/**
 * Local-address classification for the IPs page: dsts in these ranges
 * have no PTR BY DESIGN (gateway, loopback, CGNAT, link-local) — the
 * row badge says so instead of firing a lookup that would (correctly)
 * come back empty and read as a broken feature. Testable pure logic.
 */
object IpUtil {
    /** True when [ip] is loopback, RFC1918 private, CGNAT 100.64/10,
     *  link-local 169.254/16, or (v6) ::1 / fe80::/10. Returns false
     *  for unparseable input (treat as public: lookups still fire). */
    fun isLocalDst(ip: String): Boolean {
        val v4 = ip.split('.').mapNotNull { it.toIntOrNull() }
        if (v4.size == 4 && v4.all { it in 0..255 }) {
            val (a, b) = listOf(v4[0], v4[1])
            return a == 10 || (a == 172 && b in 16..31) || (a == 192 && b == 168)
                || a == 127 || (a == 100 && b in 64..127) || (a == 169 && b == 254)
        }
        val low = ip.lowercase()
        if (low == "::1" || low == "::") return true
        return low.startsWith("fe80:") || low.startsWith("::ffff:127.")
    }
}

/**
 * Raw in-addr.arpa PTR wire query — the ground-truth path when bionic's
 * reverse lookup is untrustworthy (see PtrResolver's doc). Self-contained
 * DNS-over-UDP client: 12-byte header + qname + QTYPE=12 (PTR), response
 * decoded with compression-pointer-aware name parsing. Resolvers:
 * 1.1.1.1 then 8.8.8.8 — DIRECT public resolvers, NOT the gateway (the
 * daemon intercepts gateway :53 and serves whitelist-only answers) and
 * NOT the carrier (its resolver times out on PTR — observed live). The
 * phone's own egress is unfiltered: the whitelist governs the tether
 * plane, not the phone. Pure testable pieces: [queryFor] builds the wire
 * bytes, [parsePtr] decodes the answer — [verify] is the I/O wrapper.
 */
object RawPtr {
    /** Wire verdict contract (mirrors the classify hook's expectations):
     *  "NXDOMAIN" = no PTR (rcode 3, or rcode 0 with zero answers);
     *  a non-blank name = the PTR target; "FAILED: <detail>" = transport
     *  failure with the cause surfaced (classify maps it to Failed —
     *  the UI shows WHY instead of an opaque failure); "" is no longer
     *  produced (it used to silently flatten every failure). */
    fun verify(ip: String, timeoutMs: Int = 3_000, resolvers: Array<String> = RESOLVERS): String {
        val query = queryFor(ip) ?: return "FAILED: not an IPv4 address: $ip"
        var lastError: String? = null
        for (resolver in resolvers) {
            try {
                java.net.DatagramSocket().use { s ->
                    s.soTimeout = timeoutMs
                    s.send(java.net.DatagramPacket(
                        query, query.size,
                        java.net.InetAddress.getByName(resolver), 53))
                    val buf = ByteArray(4096)
                    val pkt = java.net.DatagramPacket(buf, buf.size)
                    s.receive(pkt)
                    parsePtr(buf, pkt.length)?.let { return it }
                    lastError = "$resolver: unusable reply"
                }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e // structured-concurrency contract: never swallow
            } catch (e: Exception) {
                lastError = "$resolver: ${e.message ?: e.javaClass.simpleName}"
            }
        }
        return "FAILED: ${lastError ?: "no resolver attempted"}"
    }

    /** The in-addr.arpa PTR wire query for a dotted-quad IPv4, or null
     *  for non-v4 input (v6 dsts use ip6.arpa — out of scope: the app's
     *  AAAA stripping means v6 dsts never appear in raw-block rows). */
    fun queryFor(ip: String): ByteArray? {
        val labels = ip.split('.')
        if (labels.size != 4 || labels.any { it.toIntOrNull() !in 0..255 }) return null
        val out = java.io.ByteArrayOutputStream()
        out.write(byteArrayOf(0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)) // header: RD=1, QDCOUNT=1
        for (label in labels.reversed()) {
            out.write(label.length); out.write(label.toByteArray(Charsets.US_ASCII))
        }
        out.write(7); out.write("in-addr".toByteArray())
        out.write(4); out.write("arpa".toByteArray())
        out.write(0) // root
        out.write(byteArrayOf(0, 12, 0, 1)) // QTYPE=PTR, QCLASS=IN
        return out.toByteArray()
    }

    /** Decode the PTR answer. Returns "NXDOMAIN" for rcode 3 (and for
     *  rcode 0 with zero answers), the first PTR name when present
     *  (compression pointers followed), "" when the packet is unusable. */
    fun parsePtr(buf: ByteArray, len: Int): String? {
        if (len < 12) return ""
        val rcode = buf[3].toInt() and 0x0f
        val ancount = ((buf[6].toInt() and 0xff) shl 8) or (buf[7].toInt() and 0xff)
        if (rcode == 3) return "NXDOMAIN"
        if (rcode != 0) return ""
        if (ancount == 0) return "NXDOMAIN" // NOERROR/NODATA = no PTR
        var o = 12
        // skip the question section
        o = skipName(buf, o) + 4
        // first answer record
        o = skipName(buf, o)
        if (o + 10 > len) return ""
        val rdtype = ((buf[o].toInt() and 0xff) shl 8) or (buf[o + 1].toInt() and 0xff)
        val rdlen = ((buf[o + 8].toInt() and 0xff) shl 8) or (buf[o + 9].toInt() and 0xff)
        if (rdtype != 12) return ""
        val rdata = o + 10
        if (rdata + rdlen > len) return ""
        return readName(buf, rdata)
    }

    /** Skip a (possibly compressed) name; returns the offset after it. */
    private fun skipName(buf: ByteArray, start: Int): Int {
        var o = start
        while (true) {
            if (o >= buf.size) return o
            val b = buf[o].toInt() and 0xff
            if (b == 0) return o + 1
            if (b and 0xc0 == 0xc0) return o + 2
            o += 1 + b
        }
    }

    /** Read a (possibly compressed) name starting at [start], following
     *  compression pointers (bounded jump count against loops). */
    private fun readName(buf: ByteArray, start: Int): String {
        val parts = ArrayList<String>()
        var o = start
        var jumps = 0
        var next: Int = -1 // the offset to resume at after the first jump
        while (o < buf.size && jumps <= 16) {
            val b = buf[o].toInt() and 0xff
            when {
                b == 0 -> break
                b and 0xc0 == 0xc0 -> {
                    if (o + 1 >= buf.size) break
                    val ptr = ((b and 0x3f) shl 8) or (buf[o + 1].toInt() and 0xff)
                    if (next < 0) next = o + 2 // resume AFTER this pointer once
                    o = ptr
                    jumps += 1
                }
                else -> {
                    val len = minOf(b, buf.size - o - 1)
                    if (len <= 0) break
                    parts.add(String(buf, o + 1, len, Charsets.US_ASCII))
                    if (next < 0) next = o + 1 + len // first label boundary
                    o += 1 + len
                }
            }
        }
        return if (parts.isEmpty()) "" else parts.joinToString(".")
    }

    private val RESOLVERS = arrayOf("1.1.1.1", "8.8.8.8")
}

/**
 * Network access for the PTR page's raw queries: the raw socket needs a
 * usable/validated network bound to the process. Observed live: after
 * VPN re-handling during AFWall churn the process's default network was
 * not usable and every raw query failed at the transport layer ("network
 * access flag" unset). [needsNetwork] is the pure decision (unit-tested);
 * [ensure] performs the framework dance: check the active network's
 * capabilities, REQUEST an INTERNET-capable network when the check fails
 * (bounded wait), bind the process to it, and report what happened so
 * the UI can show the real cause when even the request fails.
 */
object NetAccess {
    /** Pure decision: does the process need a network request+bind before
     *  a raw query? null capabilities = no active network → request.
     *  Missing INTERNET or VALIDATED → request (a network that cannot
     *  reach the internet blackholes the UDP query into a timeout). */
    fun needsNetwork(capabilities: Capabilities?): Boolean {
        if (capabilities == null) return true
        return !(capabilities.hasInternet && capabilities.isValidated)
    }

    /** The capability subset the decision needs (mirror of
     *  android.net.NetworkCapabilities for testability). */
    data class Capabilities(val hasInternet: Boolean, val isValidated: Boolean)

    /** The outcome of [ensure]: bound = the process is bound to a usable
     *  network (query can fire); reason = what happened (for the UI's
     *  failure text when the query still fails). */
    data class Outcome(val bound: Boolean, val reason: String)

    /** Check + (when needed) request + bind. Caller runs this BEFORE
     *  firing the lookup (it owns the Activity context); the result's
     *  reason flows into the Failed text when the query then fails.
     *  Timeout bounds the request wait — a network that never arrives
     *  yields bound=false with a descriptive reason, and the query is
     *  skipped (the UI shows why; the next tap retries). */
    fun ensure(context: android.content.Context, timeoutMs: Long = 5_000): Outcome {
        val cm = context.getSystemService(android.content.Context.CONNECTIVITY_SERVICE)
            as? android.net.ConnectivityManager
            ?: return Outcome(bound = false, reason = "no ConnectivityManager")
        val active = cm.activeNetwork
        val caps = active?.let { cm.getNetworkCapabilities(it) }
        val needs = needsNetwork(caps?.let {
            Capabilities(
                hasInternet = it.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET),
                isValidated = it.hasCapability(android.net.NetworkCapabilities.NET_CAPABILITY_VALIDATED),
            )
        })
        if (!needs) {
            // the active network is usable — bind to it explicitly anyway:
            // the default network for raw sockets may differ from the
            // validated one (VPN re-handling), and the bind is free
            active?.let { cm.bindProcessToNetwork(it) }
            return Outcome(bound = true, reason = "active network usable")
        }
        // request an INTERNET-capable network and bind to it when granted
        val request = android.net.NetworkRequest.Builder()
            .addCapability(android.net.NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .build()
        val latch = java.util.concurrent.CountDownLatch(1)
        var granted: android.net.Network? = null
        val callback = object : android.net.ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: android.net.Network) {
                granted = network
                latch.countDown()
            }
        }
        return try {
            cm.requestNetwork(request, callback)
            val arrived = latch.await(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS)
            val network = granted
            if (arrived && network != null) {
                cm.bindProcessToNetwork(network)
                Outcome(bound = true, reason = "network requested and bound")
            } else {
                Outcome(bound = false, reason = "no usable network (request timed out) — enable a network and retry")
            }
        } catch (e: Exception) {
            if (e is kotlinx.coroutines.CancellationException) throw e
            Outcome(bound = false, reason = "network request failed: ${e.message ?: e.javaClass.simpleName}")
        } finally {
            // release the request: the callback stays registered otherwise
            try {
                cm.unregisterNetworkCallback(callback)
            } catch (_: Exception) {
                // already unregistered / process teardown — nothing to do
            }
        }
    }
}

/**
 * IPs page (FLOWS F3): raw-block sources from daemon.log; tap → PTR
 * lookup by the app itself (INTERNET permission, explicit user action);
 * one-tap gated add (tcp/udp/both).
 */
/**
 * The IP hub page (nav tab "IP Blocks"): two internal tabs —
 *   Blocks    = the raw-block/pin view (IpsPage: the live blocked-flow
 *               stream; the pin-a-pair source)
 *   Whitelist = the static-IP grant manager (IpsWhitelistPage)
 */
@Composable
fun IpHubPage(handoff: HandoffStore, state: WhitelistState, serverName: String) {
    var tab by remember { mutableStateOf(0) }
    Column(Modifier.fillMaxSize()) {
        TabRow(selectedTabIndex = tab) {
            Tab(selected = tab == 0, onClick = { tab = 0 }, text = { Text("Blocks") })
            Tab(selected = tab == 1, onClick = { tab = 1 }, text = { Text("Whitelist") })
        }
        when (tab) {
            0 -> IpsPage(handoff, state)
            1 -> IpsWhitelistPage(handoff, state, serverName)
        }
    }
}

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
    // last LIVE verdict per dst IP (not a cache: every expand re-fires
    // the lookup; this only holds the current row's display state)
    var ptrResult by remember { mutableStateOf(mapOf<String, PtrResolver.Result>()) }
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
                            // src is context (the client), dst is the grantable
                            // entity — dst renders LARGER, order unchanged
                            Text(obs.src, style = MaterialTheme.typography.bodySmall)
                            // tap id surfaces the discriminator the daemon
                            // logs (raw53 = pre-DNS drop, tail = whitelist-
                            // tail reject, in = INPUT baseline, dot853 = DoT)
                            // local dsts have no PTR by design — say so
                            // instead of firing a lookup that would (correctly)
                            // come back empty and read as a broken feature
                            if (IpUtil.isLocalDst(obs.dst)) {
                                Text(
                                    "local dst — no PTR by design (→ " + obs.dst + ")",
                                    style = MaterialTheme.typography.bodyLarge,
                                )
                            } else {
                                Text(
                                    when (val r = ptrResult[obs.dst]) {
                                        is PtrResolver.Result.Name ->
                                            r.hostname + " → " + obs.dst
                                        is PtrResolver.Result.NoPtr -> {
                                            val suffix = if (r.verified) "" else " (unverified — tap PTR to retry)"
                                            "no PTR record$suffix (→ " + obs.dst + ")"
                                        }
                                        is PtrResolver.Result.Failed ->
                                            "lookup failed: ${r.error} (→ " + obs.dst + ")"
                                        null -> "→ " + obs.dst
                                    },
                                    style = MaterialTheme.typography.bodyLarge,
                                )
                            }
                        }
                        TextButton(onClick = {
                            expanded = !expanded
                            // no result cache — every expand re-fires the
                            // lookup live (bionic system path, then the raw
                            // wire query on ip-echo). Lookups are cheap
                            // (one UDP round-trip) and always fresh; the
                            // Dec-2026 poisoned-cache incident (NoPtr cached
                            // for the process lifetime) is structurally
                            // impossible without a cache.
                            if (expanded && !IpUtil.isLocalDst(obs.dst)) {
                                scope.launch {
                                    val result = withContext(Dispatchers.IO) {
                                        // network access FIRST: a raw query
                                        // on an unusable default network
                                        // fails at the transport layer
                                        // (observed after VPN re-handling);
                                        // ensure() checks, requests and
                                        // binds, and its reason flows into
                                        // the failure text when the query
                                        // still fails
                                        val net = NetAccess.ensure(context)
                                        val verdict = PtrResolver.classify(
                                            obs.dst,
                                            lookup = { ip -> java.net.InetAddress.getByName(ip).hostName },
                                            rawPtrVerify = { ip -> RawPtr.verify(ip) },
                                        )
                                        when (verdict) {
                                            // a transport-level Failed may be
                                            // the network, not the query —
                                            // annotate with the access reason
                                            is PtrResolver.Result.Failed ->
                                                PtrResolver.Result.Failed("${verdict.error} [net: ${net.reason}]")
                                            else -> verdict
                                        }
                                    }
                                    ptrResult = ptrResult + (obs.dst to result)
                                }
                            }
                        }) { Text("PTR") }
                    }
                    if (expanded) {
                        Row {
                            // grant the DST (the blocked remote) — raw IP only:
                            // the rows are client→remote flows, the ipset
                            // grants match destinations; src is the client
                            // (never grantable). Hidden for local dsts.
                            if (!IpUtil.isLocalDst(obs.dst)) {
                                Button(onClick = {
                                    if (activity == null) return@Button
                                    Gatekeeper.authenticate(
                                        activity,
                                        title = "Add IP to whitelist",
                                        subtitle = "${obs.dst} ($chosenProto)",
                                        onSuccess = {
                                            state.addIp(
                                                obs.dst, chosenProto,
                                                { v, c -> WhitelistSigner.sign(v, c) },
                                                context,
                                            )

                                            message = "added ${obs.dst} ($chosenProto)"
                                        },
                                        onError = { message = "add failed: $it" },
                                    )
                                }) { Text("whitelist") }
                            }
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

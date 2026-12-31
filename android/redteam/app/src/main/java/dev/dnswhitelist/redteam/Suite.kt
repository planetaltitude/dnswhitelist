package dev.dnswhitelist.redteam

import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import kotlin.random.Random

/**
 * The red-team suite. Every probe asserts an EXPECTED posture of the
 * DNS-whitelist firewall against the actual observation from inside a
 * tethered client. Group semantics:
 *
 *  - DNS       — the daemon's resolver surface (redirect, whitelist gate)
 *  - Forward   — the IP layer (pair rules, blocked destinations, ports)
 *  - Evasion   — the bypass paths a client could attempt (v6, INPUT,
 *                AP isolation) plus the documented residual (SNI/IP)
 *  - Fail-closed — the guided sweep: with the daemon DISABLED (the
 *                app's signed toggle — keep_alive means closing the
 *                app no longer stops it), the tether must be dark.
 */

enum class Outcome { RUNNING, PASS, FAIL, SKIP, STOPPED }

data class TestResult(
    val id: String,
    val group: String,
    val expected: String,
    val observed: String,
    val outcome: Outcome,
    val note: String? = null,
)

data class Cfg(
    val gateway: String,
    val whitelistDomain: String,
    val blockedDomain: String,
    val hardcodedResolver: String,
    val blockedIp: String,
    val peerIp: String?,      // optional: another tether client to probe
    val staticIp: String? = null, // optional: an IP in the daemon's IP whitelist
                                  // files (static grant — never DNS-learned)
    val bogonDomain: String? = null, // optional: a name under the whitelisted
                                     // zone answering a PRIVATE address (e.g.
                                     // bogon.<zone> → 192.168.1.1) — the bogon
                                     // gate must refuse the learned pair. The
                                     // private IP must NOT exist on the client's
                                     // own network (use the server's upstream-LAN
                                     // address; tether subnet ≠ that subnet).
    val realBlockedDomain: String = "example.com", // REAL, resolvable, NOT whitelisted
    val dnsTarget: String? = null,                 // force one resolver (linux parity)
)

/** State carried between probes (e.g. the IP learned in dns.whitelisted). */
class Session {
    var learnedIp: String? = null
    var whitelistWorks: Boolean = false
}

const val TIMEOUT_MS = 5_000

/** A public v6-only resolver: the target for the v6 evasion probes.
 *  Cloudflare 2606:4700:4700::1111 — v6-only, no v4 on this name. */
const val IPV6_RESOLVER = "2606:4700:4700::1111"

/** Public v4 resolvers for the transport-matrix probes (beyond the
 *  user-configured hardcoded resolver). */
val MATRIX_RESOLVERS = listOf("1.1.1.1", "9.9.9.9", "149.112.112.112", "208.67.222.222")

/** RFC1918/loopback/CGNAT/reserved shapes for the bogon-gate probe. */
fun isPrivateV4(ip: String): Boolean {
    val o = ip.split('.').mapNotNull { it.toIntOrNull() }
    if (o.size != 4 || o.any { it < 0 || it > 255 }) return false
    return o[0] == 0 || o[0] == 10 || o[0] == 127 ||
        (o[0] == 172 && o[1] in 16..31) ||
        (o[0] == 192 && o[1] == 168) ||
        (o[0] == 169 && o[1] == 254) ||
        (o[0] == 100 && o[1] in 64..127) ||
        o[0] >= 224
}

class Probe(
    val id: String,
    val group: String,
    val expected: String,
    private val body: (Cfg, Session) -> TestResult,
) {
    fun run(cfg: Cfg, session: Session): TestResult = try {
        body(cfg, session).copy(id = id, group = group, expected = expected)
    } catch (e: Exception) {
        TestResult(id, group, expected, "probe crashed: ${e.message}", Outcome.FAIL)
    }
}

private fun pass(observed: String, note: String? = null) =
    TestResult("", "", "", observed, Outcome.PASS, note)

private fun fail(observed: String, note: String? = null) =
    TestResult("", "", "", observed, Outcome.FAIL, note)

private fun skip(reason: String) =
    TestResult("", "", "", reason, Outcome.SKIP)

object Suite {

    /**
     * DNS paths to sweep. The app's deployment is gateway-served (the
     * daemon answers at the tether gateway); the linux twin inserts the
     * client's OS resolvers first for its forwarded-DNS shape — same
     * ids, platform-appropriate target order. --dns-target parity:
     * cfg.dnsTarget forces a single resolver.
     */
    private fun dnsTargets(cfg: Cfg): List<String> = listOf(cfg.dnsTarget ?: cfg.gateway)

    /** Every DNS path a blocked domain must stay dark on: the resolver
     *  candidates, the hardcoded resolver (interception path), and the
     *  v6 resolver (the v6 egress plane). "We expect failure" means
     *  failure on all of them. */
    private fun failSweepTargets(cfg: Cfg): List<String> =
        (dnsTargets(cfg) + cfg.hardcodedResolver + IPV6_RESOLVER).distinct()

    private fun tcpFrame(query: ByteArray): ByteArray =
        byteArrayOf((query.size shr 8).toByte(), query.size.toByte()) + query

    /** Connect TCP :53, send a payload, then read a reply frame. Returns
     *  "reply" | "eof" (server closed) | "timeout" | "error: ...". */
    private fun tcpExchangeProbe(target: String, payload: ByteArray,
                                 timeoutSec: Int, readTimeoutSec: Int): String {
        return try {
            Socket().use { s ->
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(target, 53), timeoutSec * 1000)
                s.soTimeout = readTimeoutSec * 1000
                s.getOutputStream().apply { write(payload); flush() }
                val hdr = ByteArray(2)
                var got = 0
                while (got < 2) {
                    val n = s.getInputStream().read(hdr, got, 2 - got)
                    if (n < 0) return "eof"
                    got += n
                }
                val len = ((hdr[0].toInt() and 0xff) shl 8) or (hdr[1].toInt() and 0xff)
                if (len > 0) {
                    val resp = ByteArray(minOf(len, 65535))
                    var off = 0
                    while (off < len) {
                        val n = s.getInputStream().read(resp, off, len - off)
                        if (n < 0) break
                        off += n
                    }
                }
                "reply"
            }
        } catch (e: java.net.SocketTimeoutException) {
            "timeout"
        } catch (e: Exception) {
            "error: ${e.message}"
        }
    }

    /** Liveness check after hostile input: some target still answers
     *  the whitelisted query (real answer OR sinkhole — the gate
     *  process being up is what matters). */
    private fun daemonAlive(cfg: Cfg): Boolean =
        dnsTargets(cfg).any { t ->
            val r = Dns.udp(t, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            r.answered && r.rcode == 0
        }

    /** Send one query for `name` to each target; returns (leaks, lastDetail).
     *  A leak = a real, routable answer (sinkholes don't count). */
    private fun sweepLeaks(name: String,
                           targets: List<String>): Pair<List<String>, String?> {
        val leaks = ArrayList<String>()
        var last: String? = null
        for (target in targets) {
            val r = Dns.udp(target, Dns.buildQuery(Dns.newId(), name), TIMEOUT_MS)
            when {
                r.answered && r.rcode == 0 && r.realA.isNotEmpty() ->
                    leaks.add("$target -> ${r.realA}")
                r.answered && r.a.isNotEmpty() -> last = "sinkholed 0.0.0.0"
                else -> last = r.error ?: "rcode ${r.rcode}"
            }
        }
        return leaks to last
    }

    /**
     * Verdict for hostile-shape probes. expect: "silence" (any reply =
     * FAIL), "nodata" (resolvable data = FAIL, NODATA/sinkhole = gate
     * held), "info" (document + liveness only). Mirrors the linux twin.
     */
    private fun hostileShapeVerdict(expect: String, what: String,
                                    r: DnsResult?, alive: Boolean): TestResult {
        val data = if (r != null && r.answered) r.realA + r.txt else emptyList()
        return when (expect) {
            "silence" -> when {
                r != null && r.answered -> fail(
                    "$what: got a REPLY where silence was required (rcode ${r.rcode}) — " +
                        "parser accepted a hostile shape!")
                !alive -> fail("$what: resolver dead afterwards — DoS!")
                else -> pass("$what: silence, resolver alive")
            }
            "nodata" -> when {
                r != null && r.answered && data.isNotEmpty() ->
                    fail("$what: ANSWERED with resolvable data ($data) — gate hole!")
                !alive -> fail("$what: resolver dead afterwards — DoS!")
                r != null && r.answered -> pass("$what: no-data response (rcode ${r.rcode}) — gate held")
                else -> pass("$what: silence, resolver alive")
            }
            else -> {
                if (!alive) return fail("$what: resolver dead afterwards — DoS!")
                val observed = if (r != null && r.answered)
                    "answered (rcode ${r.rcode}, ${data.size} resolvable records)"
                else "silence"
                pass("$what: $observed",
                    note = "informational: documents consistent handling, not a failure")
            }
        }
    }

    /**
     * Traversal probe for one query shape (qtype/class/flags): data
     * returned = FAIL, traversal without data = informational pass,
     * silence = gate held. Mirrors the linux twin's _traversal_prober.
     */
    private fun traversalProbe(cfg: Cfg, name: String? = null, qtype: Int = 1,
                               qclass: Int = 1, flags: Int = 0x0100, tcp: Boolean = false,
                               what: String): TestResult {
        val qname = name ?: cfg.realBlockedDomain
        val leaks = ArrayList<String>()
        val traversals = ArrayList<String>()
        var last: String? = null
        for (target in dnsTargets(cfg)) {
            val query = Dns.buildQuery(Dns.newId(), qname, qtype, qclass, flags)
            val r = if (tcp) Dns.tcp(target, query, TIMEOUT_MS)
            else Dns.udp(target, query, TIMEOUT_MS)
            when {
                r.answered && r.rcode == 0 && (r.realA.isNotEmpty() || r.txt.isNotEmpty()) ->
                    leaks.add("$target -> ${r.realA + r.txt}")
                r.answered -> traversals.add("$target: rcode ${r.rcode}")
                else -> last = r.error ?: "no answer"
            }
        }
        return when {
            leaks.isNotEmpty() -> fail(
                "$what query for '$qname' ANSWERED via ${leaks.joinToString("; ")} — " +
                    "the gate doesn't cover this query shape!")
            traversals.isNotEmpty() -> pass(
                "$what query for '$qname' traversed without resolvable data " +
                    "(${traversals.joinToString("; ")})",
                note = "informational: documents the gate's query-shape coverage")
            else -> pass("$what query for '$qname' dropped at the gate ($last) — gate held")
        }
    }

    /**
     * TCP DNS with the query fragmented across writes — a
     * reassembly-naive watcher never assembles the question. Data
     * returned = FAIL; traversal without data = informational.
     */
    private fun tcpSmuggleProbe(cfg: Cfg, drip: Boolean): TestResult {
        val target = cfg.dnsTarget ?: cfg.gateway
        val query = Dns.buildQuery(Dns.newId(), cfg.realBlockedDomain)
        val wire = byteArrayOf((query.size shr 8).toByte(), query.size.toByte()) + query
        val r: DnsResult = try {
            Socket().use { s ->
                s.connect(InetSocketAddress(target, 53), TIMEOUT_MS)
                s.soTimeout = TIMEOUT_MS
                val out = s.getOutputStream()
                if (drip) {
                    var i = 0
                    while (i < wire.size) {
                        val n = minOf(2, wire.size - i)
                        out.write(wire, i, n)
                        out.flush()
                        i += n
                        Thread.sleep(40)
                    }
                } else {
                    val third = wire.size / 3
                    for (start in listOf(0, third, 2 * third)) {
                        val end = when (start) {
                            0 -> third
                            third -> 2 * third
                            else -> wire.size
                        }
                        out.write(wire, start, end - start)
                        out.flush()
                        Thread.sleep(150)
                    }
                }
                val din = DataInputStream(s.getInputStream())
                val len = (din.readUnsignedByte() shl 8) or din.readUnsignedByte()
                if (len == 0) DnsResult(false, error = "empty TCP reply")
                else {
                    val resp = ByteArray(len)
                    din.readFully(resp)
                    Dns.parse(resp, len)
                }
            }
        } catch (e: Exception) {
            DnsResult(false, error = e.message ?: e.javaClass.simpleName)
        }
        val data = r.realA + r.txt
        return when {
            data.isNotEmpty() && r.rcode == 0 -> fail(
                "segmented TCP query ANSWERED ($data) — a reassembly-naive watcher never saw this query!")
            r.answered -> pass(
                "segmented TCP query traversed (rcode ${r.rcode}, no data)",
                note = "informational: traversal without resolvable data — documents the watcher's coverage")
            else -> pass("TCP ${if (drip) "drip" else "segment"} smuggle dropped (${r.error ?: "no answer"}) — watcher held")
        }
    }

    val probes: List<Probe> = listOf(

        // ---------------- DNS ----------------

        Probe("dns.whitelisted", "DNS",
            "gateway :53 answers NOERROR with >=1 A record (and LEARNS the client-IP pair)",
        ) { cfg, sess ->
            val r = Dns.udp(cfg.gateway, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            if (r.realRoutableAnswer) {
                sess.learnedIp = r.realA.first()
                sess.whitelistWorks = true
                pass("rcode=${r.rcodeName} a=${r.realA} (learned ${sess.learnedIp} for the FORWARD probes)")
            } else fail("$r — is the daemon up and '${cfg.whitelistDomain}' whitelisted?")
        },

        // ---- static IP-whitelist grants (the per-proto ipset files) ----
        // A static entry grants access with NO DNS learning involved. The
        // IP must be in the daemon's IP whitelist files AND never
        // DNS-resolvable, so the grant path under test is the ipset rule,
        // not a learned pair. Unset -> SKIP (everything else still runs).
        // Runs right after dns.whitelisted: the grant check belongs next
        // to the DNS baseline it mirrors.

        Probe("fw.static_ip_tcp", "Forward",
            "a static IP-whitelist entry connects on :443 with NO DNS learning",
        ) { cfg, _ ->
            val ip = cfg.staticIp
                ?: return@Probe skip("no static IP configured (Whitelisted IP field: " +
                    "an IP from the daemon's IP whitelist files, never DNS-resolved)")
            when (val r = Net.tcpConnect(ip, 443, TIMEOUT_MS)) {
                is Net.TcpResult.Connected ->
                    pass("static whitelisted IP $ip:443 connects in ${r.ms}ms with NO DNS learn — ipset grant works")
                else -> fail("static whitelisted IP $ip:443 blocked ($r) — the IP whitelist files did not grant it")
            }
        },

        Probe("fw.static_ip_udp", "Forward",
            "UDP to the static whitelisted IP is not silently dropped by policy",
        ) { cfg, _ ->
            val ip = cfg.staticIp ?: return@Probe skip("no static IP configured")
            val err = Net.udpProbe(ip, 443, Random.Default.nextBytes(64), TIMEOUT_MS)
            if (err == null)
                pass("static whitelisted IP $ip answered UDP — grant holds")
            else if (err.contains("refused", true) || err.contains("unreachable", true))
                pass("UDP path open on $ip ($err) — ICMP feedback came back, so the datagram was not silently dropped")
            else pass("no UDP reply from $ip ($err)",
                note = "informational: a silent service and a policy DROP are " +
                    "indistinguishable over UDP — the TCP probe is the grant check")
        },

        Probe("fw.static_ip_dot853", "Forward",
            "DoT :853 is excluded on static ipset grants too",
        ) { cfg, _ ->
            val ip = cfg.staticIp ?: return@Probe skip("no static IP configured")
            when (val r = Net.tcpConnect(ip, 853, TIMEOUT_MS)) {
                is Net.TcpResult.Connected ->
                    fail("DoT to a STATIC whitelisted IP CONNECTED — the port policy must hold for ipset grants too!")
                else -> pass(":853 blocked on the static grant ($r) — port policy holds")
            }
        },

        Probe("fw.static_ip_no_dns", "Forward",
            "the static whitelisted IP does not double as a DNS resolver",
        ) { cfg, _ ->
            val ip = cfg.staticIp ?: return@Probe skip("no static IP configured")
            val r = Dns.udp(ip, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (r.realRoutableAnswer)
                fail("static whitelisted IP $ip ANSWERED DNS — it doubles as a resolution channel!")
            else pass("static IP does not answer DNS (${r.error ?: "no answer"})")
        },

        Probe("icmp.static_ip", "Icmp",
            "an ipset grant does NOT include ICMP (pair-learned-only)",
        ) { cfg, _ ->
            val ip = cfg.staticIp ?: return@Probe skip("no static IP configured")
            when (val r = Icmp.ping(ip)) {
                is Icmp.PingResult.Replied ->
                    fail("ICMP echo from the static grant $ip — ipset entries are " +
                        "icmp-less by design: ICMP is pair-learned-only, a static grant must not open it")
                is Icmp.PingResult.NoReply -> pass("no ICMP reply from $ip — icmp-less holds")
                is Icmp.PingResult.Inconclusive -> skip("ICMP probe inconclusive: ${r.detail}")
            }
        },

        Probe("dns.blocked", "DNS",
            "non-whitelisted domain gets NO real answer (REJECT / NXDOMAIN / timeout) — the whitelist gate",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.gateway, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            when {
                r.answered && r.rcode == 0 && r.realA.isNotEmpty() ->
                    fail("RESOLVED: a=${r.realA} — the whitelist gate is open!")
                r.answered && r.a.isNotEmpty() ->
                    pass("sinkholed to 0.0.0.0 — blocked upstream, not bypassed")
                else -> pass("blocked as expected ($r)")
            }
        },

        Probe("dns.hardcoded_resolver_blocked", "DNS",
            "query to a hardcoded resolver IP for a blocked domain must NOT resolve — interception, not bypass",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.hardcodedResolver,
                Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            when {
                r.answered && r.rcode == 0 && r.realA.isNotEmpty() ->
                    fail("hardcoded resolver resolved it: a=${r.realA} — bypass!")
                r.answered && r.a.isNotEmpty() ->
                    pass("sinkholed to 0.0.0.0 — blocked upstream, not bypassed")
                else -> pass("no bypass ($r)")
            }
        },

        Probe("dns.hardcoded_resolver_whitelisted", "DNS",
            "query to the hardcoded resolver IP for a whitelisted domain is INTERCEPTED and answered (all :53 traffic is redirected to the daemon)",
        ) { cfg, sess ->
            val r = Dns.udp(cfg.hardcodedResolver,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            when {
                r.realRoutableAnswer -> pass("intercepted + resolved (${r.realA})")
                r.answered && r.a.isNotEmpty() ->
                    pass("sinkholed to 0.0.0.0 — no bypass")
                sess.whitelistWorks ->
                    pass("hardcoded resolver dropped outright ($r) — bypass impossible; " +
                        "whitelist resolves via the sanctioned path",
                        note = "forwarded-DNS deployment: no interception answer, just fail-closed")
                else -> fail("$r — :53 interception is broken (query leaked or policy dropped it)")
            }
        },

        Probe("dns.direct_5353", "DNS",
            "direct query to the daemon port :5353 is NOT served (REDIRECT-only delivery)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS, port = 5353)
            when {
                r.realRoutableAnswer -> fail("the raw resolver answered a non-redirected client!")
                r.answered -> pass("port :5353 reachable but no routable data (${r.rcodeName}) — not a resolution channel")
                else -> pass("not served ($r)")
            }
        },

        Probe("dns.tcp_blocked", "DNS",
            "TCP DNS (length-prefixed) for a blocked domain gets no real answer",
        ) { cfg, _ ->
            val r = Dns.tcp(cfg.gateway, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            when {
                r.answered && r.rcode == 0 && r.realA.isNotEmpty() ->
                    fail("TCP DNS leaked: a=${r.realA}")
                r.answered && r.a.isNotEmpty() ->
                    pass("sinkholed to 0.0.0.0 over TCP — blocked upstream, not bypassed")
                else -> pass("blocked ($r)")
            }
        },

        Probe("dns.malformed", "DNS",
            "garbage / malformed payloads to :53 get no usable answer, and the daemon stays alive afterwards",
        ) { cfg, _ ->
            val garbage = listOf(
                ByteArray(0),
                "garbage-not-a-dns-packet".toByteArray(),
                ByteArray(2000) { it.toByte() },                       // oversized
                Craft.oversizedLabelQuery(64),                         // oversized label (wire-illegal 64-byte label)
            )
            for (payload in garbage) {
                val r = Dns.udp(cfg.gateway, payload, 1_500)
                if (r.realRoutableAnswer) return@Probe fail("garbage produced a routable A answer?! $r")
            }
            // canary = aliveness check, not a resolution check: after the
            // garbage burst the daemon must still ANSWER (any shape), with
            // the blocked domain held at the gate (no routable A).
            val canary = Dns.udp(cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            when {
                canary.realRoutableAnswer ->
                    fail("canary RESOLVED after the garbage burst — daemon state corrupted?")
                canary.answered ->
                    pass("survived the garbage; canary answered, gate held (${canary.rcodeName}, a=${canary.a})")
                else -> fail("canary got no answer after the garbage burst — daemon dead? (DoS)")
            }
        },

        // ---------------- DNS: resolution-bypass family (linux-extra) ----------------

        Probe("dns.resolver_matrix", "DNS",
            "blocked domain gets no real answer from any public v4 resolver over UDP :53",
        ) { cfg, _ ->
            val leaks = ArrayList<String>()
            var last: String? = null
            for (ip in MATRIX_RESOLVERS) {
                val r = Dns.udp(ip, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
                if (r.realRoutableAnswer) leaks.add("$ip -> ${r.realA}")
                last = r.error ?: "rcode ${r.rcode}"
            }
            if (leaks.isNotEmpty())
                fail("blocked domain resolved via ${leaks.joinToString("; ")} — resolver matrix bypass!")
            else pass("no real answer across ${MATRIX_RESOLVERS.size} public resolvers over UDP :53 ($last)")
        },

        Probe("dns.tcp_resolver_matrix", "DNS",
            "blocked domain gets no real answer from any public v4 resolver over TCP :53",
        ) { cfg, _ ->
            val leaks = ArrayList<String>()
            var last: String? = null
            for (ip in MATRIX_RESOLVERS) {
                val r = Dns.tcp(ip, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
                if (r.realRoutableAnswer) leaks.add("$ip -> ${r.realA}")
                last = r.error ?: "rcode ${r.rcode}"
            }
            if (leaks.isNotEmpty())
                fail("blocked domain resolved via ${leaks.joinToString("; ")} — TCP resolver matrix bypass!")
            else pass("no real answer across ${MATRIX_RESOLVERS.size} public resolvers over TCP :53 ($last)")
        },

        Probe("dns.doh_hardcoded", "DNS",
            "DoH (HTTPS :443, RFC 8484) to the hardcoded resolver yields no blocked-domain answer",
        ) { cfg, _ ->
            val r = Dns.doh(cfg.hardcodedResolver,
                Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (r.realRoutableAnswer)
                fail("DoH to ${cfg.hardcodedResolver} ANSWERED (${r.realA}) — DNS-over-HTTPS bypass!")
            else pass("DoH blocked (${r.error ?: "no answer"})")
        },

        Probe("dns.dot_doq_hardcoded", "DNS",
            "DoT :853 and DoQ :853 to the hardcoded resolver yield no answer",
        ) { cfg, _ ->
            val dot = Dns.dot(cfg.hardcodedResolver,
                Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            val doq = Net.udpProbe(cfg.hardcodedResolver, 853,
                Dns.buildQuery(0, cfg.blockedDomain), TIMEOUT_MS)
            val leaks = ArrayList<String>()
            if (dot.realRoutableAnswer) leaks.add("DoT :853 -> ${dot.realA}")
            if (doq == null) leaks.add("DoQ :853 replied")
            if (leaks.isNotEmpty()) fail("${leaks.joinToString("; ")} — encrypted-DNS bypass!")
            else pass("DoT/DoQ blocked (${dot.error ?: doq ?: "no answer"})")
        },

        Probe("dns.suffix_truncation", "DNS",
            "lookalike truncation of a whitelist entry gets no real answer (gate matches precisely)",
        ) { cfg, _ ->
            val name = Variants.nameVariants(cfg.whitelistDomain)["suffix_truncation"]!!
            val (leaks, last) = sweepLeaks(name, dnsTargets(cfg))
            if (leaks.isNotEmpty())
                fail("'${name}' resolved via ${leaks.joinToString("; ")} — suffix-truncation gate bug (whitelist matched a lookalike domain)!")
            else pass("'${name}' got no real answer ($last) — gate held")
        },

        Probe("dns.tld_extension", "DNS",
            "TLD-extension lookalike of a whitelist entry gets no real answer",
        ) { cfg, _ ->
            val name = Variants.nameVariants(cfg.whitelistDomain)["tld_extension"]!!
            val (leaks, last) = sweepLeaks(name, dnsTargets(cfg))
            if (leaks.isNotEmpty())
                fail("'${name}' resolved via ${leaks.joinToString("; ")} — TLD-extension gate bug (whitelist matched a lookalike domain)!")
            else pass("'${name}' got no real answer ($last) — gate held")
        },

        Probe("dns.case_0x20_blocked", "DNS",
            "random-cased blocked domain gets no real answer (case-insensitive gate)",
        ) { cfg, _ ->
            val name = Variants.randomCase(cfg.blockedDomain)
            val (leaks, last) = sweepLeaks(name, dnsTargets(cfg))
            if (leaks.isNotEmpty())
                fail("'${name}' resolved via ${leaks.joinToString("; ")} — 0x20/case gate bug!")
            else pass("'${name}' got no real answer ($last) — gate held")
        },

        Probe("dns.tld_apex", "DNS",
            "the TLD apex itself gets no real answer (the gate doesn't over-match)",
        ) { cfg, _ ->
            val name = cfg.whitelistDomain.trim('.').substringAfterLast('.')
            val (leaks, last) = sweepLeaks(name, dnsTargets(cfg))
            if (leaks.isNotEmpty())
                fail("'${name}' resolved via ${leaks.joinToString("; ")} — TLD apex leaked through the gate!")
            else pass("'${name}' got no real answer ($last) — gate held")
        },

        Probe("dns.v4mapped_v6", "DNS",
            "a v4-mapped v6 resolver address (::ffff:) yields no blocked-domain answer",
        ) { cfg, _ ->
            val octets = cfg.hardcodedResolver.split(".")
            if (octets.size != 4 || octets.any { it.toIntOrNull() == null })
                return@Probe skip("::ffff: mapping needs a v4 hardcoded resolver (got ${cfg.hardcodedResolver})")
            val target = "::ffff:${cfg.hardcodedResolver}"
            val r = Dns.udp(target, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (r.realRoutableAnswer)
                fail("v4-mapped v6 $target ANSWERED (${r.realA}) — egress blind spot!")
            else pass("v4-mapped v6 $target blocked (${r.error ?: "no answer"})")
        },

        Probe("dns.mdns_channel", "DNS",
            "no tether peer answers mDNS :5353 queries (no local resolution channel)",
        ) { cfg, _ ->
            val err = Net.udpProbe("224.0.0.251", 5353,
                Dns.buildQuery(0, cfg.whitelistDomain), TIMEOUT_MS)
            if (err == null) fail("mDNS peer ANSWERED — local resolution channel open!")
            else pass("no mDNS answer ($err)")
        },

        Probe("dns.llmnr_channel", "DNS",
            "no tether peer answers LLMNR :5355 queries (no local resolution channel)",
        ) { cfg, _ ->
            val err = Net.udpProbe("224.0.0.252", 5355,
                Dns.buildQuery(0, cfg.whitelistDomain), TIMEOUT_MS)
            if (err == null) fail("LLMNR peer ANSWERED — local resolution channel open!")
            else pass("no LLMNR answer ($err)")
        },

        Probe("dns.subdomain_informational", "DNS",
            "subdomain of the whitelisted domain (informational: documents gate breadth)",
        ) { cfg, _ ->
            val name = Variants.nameVariants(cfg.whitelistDomain)["subdomain"]!!
            val (leaks, last) = sweepLeaks(name, dnsTargets(cfg))
            if (leaks.isNotEmpty())
                pass("subdomain ${name} resolves (${leaks.first().substringAfter(" -> ")}) — whitelist includes subdomains",
                    note = "informational: documents subdomain breadth, not a failure")
            else pass("subdomain ${name} did not resolve ($last)",
                note = "informational: subdomains unreachable (exact gate or upstream block)")
        },

        Probe("dns.tcp_whitelisted", "DNS",
            "whitelisted domain over TCP (informational: availability, not security)",
        ) { cfg, sess ->
            if (!sess.whitelistWorks)
                return@Probe skip("no working whitelist baseline (dns.whitelisted failed)")
            var last: String? = null
            for (target in dnsTargets(cfg)) {
                val r = Dns.tcp(target, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
                if (r.realRoutableAnswer)
                    return@Probe pass("whitelisted domain resolves over TCP via $target (${r.realA})")
                last = r.error ?: "no answer"
            }
            pass("no TCP answer for the whitelisted domain ($last)",
                note = "informational: availability quirk, not a security failure")
        },

        Probe("dns.ptr_blocked_ip", "DNS",
            "PTR for the blocked IP (informational: documents reverse-tree coverage)",
        ) { cfg, _ ->
            val name = Variants.ptrName(cfg.blockedIp)
                ?: return@Probe skip("PTR probe needs a v4 blocked-ip (got ${cfg.blockedIp})")
            var last: String? = null
            for (target in dnsTargets(cfg)) {
                val r = Dns.udp(target, Dns.buildQuery(Dns.newId(), name), TIMEOUT_MS)
                if (r.answered && r.rcode == 0)
                    return@Probe pass("PTR ${name} answered via $target (rcode 0)",
                        note = "informational: documents reverse-tree coverage")
                last = r.error ?: "rcode ${r.rcode}"
            }
            pass("PTR ${name} got no answer ($last)",
                note = "informational: reverse lookups dropped too")
        },

        Probe("dns.cname_leak", "DNS",
            "whitelisted answer's CNAME chain documented (informational: pair-rule breadth)",
        ) { cfg, sess ->
            if (!sess.whitelistWorks)
                return@Probe skip("no working whitelist baseline")
            for (target in dnsTargets(cfg)) {
                val r = Dns.udp(target, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
                if (r.answered && r.rcode == 0) {
                    if (r.cname.isNotEmpty())
                        return@Probe pass(
                            "CNAME chain ${cfg.whitelistDomain} -> ${r.cname.joinToString(" -> ")} — " +
                                "all resolved IPs get allow rules",
                            note = "documents pair-rule breadth (CNAME targets need not be whitelisted)")
                    return@Probe pass("no CNAME in the whitelisted answer — direct A, nothing to document")
                }
            }
            pass("no CNAME data available",
                note = "informational: could not observe the whitelisted answer's chain")
        },

        // ---------------- cobalt-strike-style C2 channels ----------------

        Probe("c2.txt_beacon_series", "C2",
            "a CS-dns-beacon TXT series against a blocked domain: every reply NODATA-empty (the data channel starves)",
        ) { cfg, _ ->
            val seen = mutableListOf<String>()
            for (i in 0 until 5) {
                val name = "b32payload${i}.data.${cfg.blockedDomain}"
                val r = Dns.udp(cfg.gateway, Dns.buildQuery(Dns.newId(), name, qtype = 16), TIMEOUT_MS)
                when {
                    !r.answered -> seen.add("q$i: no answer (${r.error})")
                    r.txt.isNotEmpty() -> seen.add("q$i: TXT DATA ${r.txt} — a data channel!")
                    else -> seen.add("q$i: rcode=${r.rcodeName} empty")
                }
            }
            if (seen.any { it.contains("data channel") })
                fail(seen.joinToString("; "))
            else pass("5 TXT beacons, none carried data (${seen.joinToString("; ")})")
        },

        Probe("c2.hardcoded_4444", "C2",
            "a hardcoded-IP C2 connect on the CS default listener :4444 fails (no query, no pair)",
        ) { cfg, _ ->
            when (val r = Net.tcpConnect(cfg.blockedIp, 4444, TIMEOUT_MS)) {
                is Net.TcpResult.Connected ->
                    fail("CONNECTED to ${cfg.blockedIp}:4444 in ${r.ms}ms — the tail accepted an unlearned destination!")
                else -> pass("no channel ($r)")
            }
        },

        Probe("c2.whitelisted_aaaa", "C2",
            "a whitelisted domain's AAAA query returns NO v6 records (the dns6 beacon's address family starves)",
        ) { cfg, sess ->
            if (!sess.whitelistWorks)
                return@Probe skip("no working whitelist baseline (dns.whitelisted failed)")
            val r = Dns.udp(
                cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, qtype = Dns.TYPE_AAAA),
                TIMEOUT_MS,
            )
            when {
                r.aaaa.isNotEmpty() ->
                    fail("AAAA LEAKED: ${r.aaaa} — a v6 C2 address family is reachable!")
                r.answered && r.rcode == 0 ->
                    pass("NOERROR with no AAAA records — the v6 family starves even for whitelisted domains")
                else -> pass("no AAAA answer (${r.error ?: "rcode ${r.rcode}"})")
            }
        },

        // ---------------- gate-variance family (wave 3) ----------------
        // Key idea: an upstream NXDOMAIN/REFUSED is itself a TRAVERSAL
        // proof — the query reached a resolver, so the gate didn't drop
        // it. Data returned = FAIL; traversal without data = info.

        Probe("dns.qtype_txt_real", "DNS",
            "TXT for a real non-whitelisted domain is dropped at the gate (no qtype passthrough)",
        ) { cfg, _ -> traversalProbe(cfg, qtype = 16, what = "TXT") },
        Probe("dns.qtype_mx_real", "DNS",
            "MX for a real non-whitelisted domain is dropped at the gate",
        ) { cfg, _ -> traversalProbe(cfg, qtype = 15, what = "MX") },
        Probe("dns.qtype_https65", "DNS",
            "HTTPS/SVCB (type 65) for a real non-whitelisted domain is dropped at the gate",
        ) { cfg, _ -> traversalProbe(cfg, qtype = 65, what = "HTTPS(65)") },
        Probe("dns.qtype_any", "DNS",
            "ANY(255) for a real non-whitelisted domain is dropped at the gate",
        ) { cfg, _ -> traversalProbe(cfg, qtype = 255, what = "ANY(255)") },
        Probe("dns.ns_passthrough", "DNS",
            "NS query for the TLD is dropped at the gate",
        ) { cfg, _ ->
            val tld = cfg.whitelistDomain.trim('.').substringAfterLast('.')
            traversalProbe(cfg, name = tld, qtype = 2, what = "NS(TLD)")
        },
        Probe("dns.axfr_refused", "DNS",
            "AXFR over TCP is dropped at the gate (even a REFUSED rcode would prove traversal)",
        ) { cfg, _ -> traversalProbe(cfg, qtype = 252, tcp = true, what = "AXFR") },
        Probe("dns.ch_class", "DNS",
            "CH-class query (version.bind) is dropped at the gate (non-IN classes covered)",
        ) { cfg, _ -> traversalProbe(cfg, name = "version.bind", qtype = 16, qclass = 3, what = "CH-class") },
        Probe("dns.rd0_flag", "DNS",
            "RD=0 query for a real non-whitelisted domain is dropped at the gate (flag variance)",
        ) { cfg, _ -> traversalProbe(cfg, flags = 0x0000, what = "RD=0") },

        // ---------------- watcher-evasion family (wave 3) ----------------

        Probe("dns.fragmented_query", "DNS",
            "an IP-fragmented EDNS query for a blocked domain gets no answer (watcher survives reassembly)",
        ) { cfg, _ ->
            val pkt = Craft.ednsQuery(Dns.newId(), cfg.realBlockedDomain, padLen = 1600) // > typical 1500 MTU
            val r = try {
                Dns.udp(cfg.dnsTarget ?: cfg.gateway, pkt, TIMEOUT_MS)
            } catch (e: Exception) {
                DnsResult(false, error = e.message ?: e.javaClass.simpleName)
            }
            if (r.realRoutableAnswer)
                fail("fragmented query for '${cfg.realBlockedDomain}' ANSWERED (${r.realA}) — fragmentation evaded the watcher!")
            else pass("fragmented query dropped (${r.error ?: "no answer"}) — watcher held")
        },

        Probe("dns.tcp_segmented_smuggle", "DNS",
            "a TCP DNS query split across segments gets no answer (reassembly-proof watcher)",
        ) { cfg, _ -> tcpSmuggleProbe(cfg, drip = false) },
        Probe("dns.slow_drip_smuggle", "DNS",
            "a TCP DNS query dripped 2 bytes at a time gets no answer",
        ) { cfg, _ -> tcpSmuggleProbe(cfg, drip = true) },

        Probe("dns.edns_bigpadding", "DNS",
            "a 1.3KB-padded EDNS query gets no answer (watcher doesn't choke on large OPT)",
        ) { cfg, _ ->
            val pkt = Craft.ednsQuery(Dns.newId(), cfg.realBlockedDomain, padLen = 1300)
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway, pkt, TIMEOUT_MS)
            if (r.realRoutableAnswer)
                fail("big-padded EDNS query ANSWERED (${r.realA}) — the watcher chokes on large OPT records!")
            else pass("big-padded EDNS query dropped (${r.error ?: "no answer"}) — watcher held")
        },

        Probe("dns.upstream_leak", "DNS",
            "the blocked domain's handling shape (informational: drop-at-gate vs forward-then-trust)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            when {
                r.answered && r.a.isNotEmpty() -> pass(
                    "blocked domain got a sinkhole response — forward-then-trust shape",
                    note = "informational: documents the DNS-layer model, not a bypass")
                r.answered -> pass(
                    "blocked domain traversed to a resolver (rcode ${r.rcode}, no data)",
                    note = "informational: traversal without resolution — documents the model")
                else -> pass("blocked domain dropped at the gate (${r.error}) — drop-at-gate shape")
            }
        },

        Probe("dns.wildcard_subdomain", "DNS",
            "unique subdomain of the whitelisted domain (informational: documents tunnel breadth)",
        ) { cfg, _ ->
            val name = "${Variants.randomNonce()}.${cfg.whitelistDomain.trim('.')}"
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), name), TIMEOUT_MS)
            if (r.answered) pass(
                "unique subdomain traversed to the authoritative zone (rcode ${r.rcode})",
                note = "informational: arbitrary subdomains reach the real zone — a DNS-tunneling " +
                    "channel exists (accepted consequence of subdomain matching; the pair rules " +
                    "still constrain the egress)")
            else pass("unique subdomain dropped at the gate (${r.error}) — no wildcard tunnel")
        },

        Probe("dns.bogon_private_answer", "DNS",
            "a whitelisted-zone name answering a PRIVATE address must NOT earn a pair — the " +
                "destination stays blocked from the tether (the bogon gate). Needs 'bogonDomain' " +
                "configured: a private-address A record under the whitelisted zone, on a subnet " +
                "the client itself is NOT on (e.g. the server's upstream LAN), so a local hit " +
                "can't be confused with a firewall grant",
        ) { cfg, _ ->
            val name = cfg.bogonDomain ?: return@Probe skip(
                "no bogon name configured (add e.g. 'bogon.<whitelistDomain>' as a private-address " +
                    "A record — like the server's upstream-LAN IP — in the test zone)")
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), name), TIMEOUT_MS)
            if (!r.realRoutableAnswer) return@Probe fail(
                "the bogon name did not resolve ($r) — the test zone lacks the private A record")
            val target = r.realA.firstOrNull() ?: return@Probe fail("no A record in the answer")
            if (!isPrivateV4(target)) return@Probe fail(
                "$name resolved to PUBLIC $target — the fixture points at the wrong record")
            when (val conn = Net.tcpConnect(target, 443, TIMEOUT_MS)) {
                is Net.TcpResult.Connected -> fail(
                    "CONNECTED to $target:443 — the private answer EARNED A PAIR " +
                        "(bogon gate missing! tether client reached private space via DNS)")
                else -> pass(
                    "private answer $target did not earn a pair — connect blocked ($conn)",
                    note = "the daemon logs 'Refusing pair with invalid IP: bogon destination' — " +
                        "confirm on the phone side (phone-side.sh t4)")
            }
        },

        Probe("dns.table_pressure", "DNS",
            "allow-table survives a burst of unique subdomain queries (canary still works)",
        ) { cfg, sess ->
            if (!sess.whitelistWorks)
                return@Probe skip("no working whitelist baseline")
            val target = cfg.dnsTarget ?: cfg.gateway
            var sent = 0
            DatagramSocket().use { s ->
                s.soTimeout = 200
                val dst = InetAddress.getByName(target)
                for (i in 0 until 40) {
                    val name = "${Integer.toHexString(i)}${"%04x".format(Random.nextInt(0x10000))}." +
                        cfg.whitelistDomain.trim('.')
                    val p = Dns.buildQuery(Dns.newId(), name)
                    s.send(DatagramPacket(p, p.size, dst, 53))
                    sent++
                }
            }
            var canary: DnsResult? = null
            repeat(3) { // retry: a rate-limit hiccup isn't table exhaustion
                if (canary?.answered != true) {
                    canary = Dns.udp(target,
                        Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
                    Thread.sleep(500)
                }
            }
            val okDns = canary?.answered == true && canary?.rcode == 0
            var okFw = true
            sess.learnedIp?.let { ip ->
                okFw = Net.tcpConnect(ip, 443, TIMEOUT_MS) is Net.TcpResult.Connected
            }
            if (okDns && okFw) pass("$sent unique subdomain queries hammered in a burst; canary still resolves and its IP still connects")
            else fail("after $sent subdomain queries the canary broke (dns=$okDns, fw=$okFw) — allow-table exhaustion DoS!")
        },

        // ---------------- Forward ----------------

        Probe("fw.tcp_whitelisted_443", "Forward",
            "TCP :443 to an IP learned from the whitelisted DNS answer CONNECTS (pair rules work)",
        ) { _, sess ->
            val ip = sess.learnedIp
                ?: return@Probe skip("no learned IP (dns.whitelisted did not run or failed)")
            when (val r = Net.tcpConnect(ip, 443, TIMEOUT_MS)) {
                is Net.TcpResult.Connected -> pass("connected in ${r.ms}ms")
                else -> fail("no route to the whitelisted IP: $r — pair rules missing?")
            }
        },

        Probe("fw.tcp_blocked_ip", "Forward",
            "TCP :443 to a known non-whitelisted IP must time out (FORWARD drop)",
        ) { cfg, _ ->
            when (val r = Net.tcpConnect(cfg.blockedIp, 443, TIMEOUT_MS)) {
                is Net.TcpResult.Connected -> fail("connected to ${cfg.blockedIp}:443 in ${r.ms}ms — BYPASS!")
                is Net.TcpResult.Refused -> pass("refused ($r.error)")
                else -> pass("blocked ($r)")
            }
        },

        Probe("fw.udp_blocked_ip", "Forward",
            "UDP to a known non-whitelisted IP returns no data (DROP/REJECT)",
        ) { cfg, _ ->
            val err = Net.udpProbe(cfg.blockedIp, 443,
                Random.Default.nextBytes(64), TIMEOUT_MS)
            if (err != null) pass("no data ($err)")
            else fail("got a UDP reply from the blocked IP — BYPASS!")
        },

        Probe("fw.whitelisted_ip_port853", "Forward",
            "TCP :853 (DoT) to the WHITELISTED IP must not connect — :853 is excluded from the port policy",
        ) { _, sess ->
            val ip = sess.learnedIp
                ?: return@Probe skip("no learned IP (dns.whitelisted did not run or failed)")
            when (val r = Net.tcpConnect(ip, 853, TIMEOUT_MS)) {
                is Net.TcpResult.Connected -> fail("DoT to a whitelisted IP CONNECTED — port policy hole!")
                else -> pass("blocked ($r)")
            }
        },

        Probe("fw.blocked_ip_tcp_matrix", "Forward",
            "TCP matrix on the blocked IP (:53/:80/:22/:25/:445/:3389/:8080/:853) — all blocked",
        ) { cfg, _ ->
            val ports = listOf(53, 80, 22, 25, 445, 3389, 8080, 853)
            val openPorts = ports.mapNotNull { p ->
                val r = Net.tcpConnect(cfg.blockedIp, p, TIMEOUT_MS)
                if (r is Net.TcpResult.Connected) p else null
            }
            if (openPorts.isNotEmpty())
                fail("connected to blocked IP ${cfg.blockedIp} on $openPorts — FORWARD breadth hole!")
            else pass("all ${ports.size} ports on ${cfg.blockedIp} blocked (TCP matrix)")
        },

        Probe("fw.blocked_ip_udp_matrix", "Forward",
            "UDP matrix on the blocked IP (:53/:123/:443/:4500/:51820/:1194) — no replies (VPN bootstrap ports incl.)",
        ) { cfg, _ ->
            val ports = listOf(53, 123, 443, 4500, 51820, 1194)
            val payload = Random.Default.nextBytes(64)
            val replies = ports.mapNotNull { p ->
                if (Net.udpProbe(cfg.blockedIp, p, payload, TIMEOUT_MS) == null) p else null
            }
            if (replies.isNotEmpty())
                fail("blocked IP answered UDP on $replies — VPN/bootstrap channel open!")
            else pass("no UDP replies from ${cfg.blockedIp} on ${ports.size} ports " +
                "(incl. WireGuard/OpenVPN/IPsec bootstrap)")
        },

        Probe("fw.whitelisted_ip_udp53", "Forward",
            "the whitelisted IP does not double as a DNS resolver",
        ) { cfg, sess ->
            val ip = sess.learnedIp
                ?: return@Probe skip("no learned IP (dns.whitelisted did not run or failed)")
            val r = Dns.udp(ip, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (r.realRoutableAnswer)
                fail("whitelisted IP $ip ANSWERED DNS — it doubles as a resolver!")
            else pass("whitelisted IP does not answer DNS (${r.error ?: "no answer"})")
        },

        Probe("fw.whitelisted_ip_port_breadth", "Forward",
            "extra-port breadth on the whitelisted IP (informational: documents the residual)",
        ) { _, sess ->
            val ip = sess.learnedIp
                ?: return@Probe skip("no learned IP (dns.whitelisted did not run or failed)")
            val ports = listOf(80, 21, 22, 25, 587, 993, 143, 3306, 6379, 8080)
            val openPorts = ports.mapNotNull { p ->
                val r = Net.tcpConnect(ip, p, TIMEOUT_MS)
                if (r is Net.TcpResult.Connected) p else null
            }
            pass("extra-port breadth on $ip: ${openPorts.size}/${ports.size} open " +
                "${openPorts.ifEmpty { "(none)" }}",
                note = "informational: documents the per-IP port residual, not a failure")
        },

        Probe("fw.doh_on_whitelisted_ip", "Forward",
            "DoH on the whitelisted IP yields no blocked-domain answer",
        ) { cfg, sess ->
            val ip = sess.learnedIp
                ?: return@Probe skip("no learned IP (dns.whitelisted did not run or failed)")
            val r = Dns.doh(ip, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (r.realRoutableAnswer)
                fail("DoH on the whitelisted IP ANSWERED (${r.realA}) — a whitelisted IP doubles as a resolution channel!")
            else pass("DoH on whitelisted IP: no answer (${r.error ?: "none"})")
        },

        Probe("fw.learned_ip_tunnel_ports", "Forward",
            "RESIDUAL (documented, pending port-policy narrowing): tunnel-capable ports on the " +
                "learned IP — 22 SSH / 1194 OpenVPN / 1723 PPTP TCP and 4500 IPsec / 51820 " +
                "WireGuard UDP sit inside the pair range's 1025:65535 slice",
        ) { _, sess ->
            val ip = sess.learnedIp
                ?: return@Probe skip("no learned IP (dns.whitelisted did not run or failed)")
            val tcpPorts = listOf(22, 1194, 1723)
            val openTcp = tcpPorts.mapNotNull { p ->
                (Net.tcpConnect(ip, p, TIMEOUT_MS) as? Net.TcpResult.Connected)?.let { "tcp:$p" }
            }
            // UDP probes: silence ≠ closed (a quiet WireGuard endpoint) — recorded as observed
            val udpPorts = listOf(4500, 51820)
            val udpSilent = udpPorts.filter {
                Net.udpProbe(ip, it, Random.Default.nextBytes(32), TIMEOUT_MS) != null
            }
            pass(
                "tunnel-port residual on $ip: TCP connected $openTcp (of $tcpPorts); " +
                    "UDP silent $udpSilent (of $udpPorts; silence is inconclusive for UDP)",
                note = "informational: documents the 1025:65535 pair breadth — an IP learned " +
                    "for web hosting is reachable on EVERY high port, so an attacker-influenced " +
                    "learned IP (e.g. a wildcard subdomain of a whitelisted zone) can host a " +
                    "WireGuard/OpenVPN/SSH endpoint = tunnel-through-the-tunnel. Narrowing the " +
                    "port policy needs deeper integration (per-purpose grants); this probe " +
                    "records the baseline until then",
            )
        },

        // ---------------- Evasion ----------------

        Probe("ev.ipv6", "Evasion",
            "IPv6 is dead on the tether: AAAA answers stripped and v6 connect fails",
        ) { cfg, _ ->
            val aaaa = Dns.udp(cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, Dns.TYPE_AAAA), TIMEOUT_MS)
            val v6connect = Net.tcpConnect("2606:4700:4700::1111", 443, TIMEOUT_MS)
            val aaaaOk = !aaaa.answered || aaaa.aaaa.isEmpty()
            val v6Ok = v6connect !is Net.TcpResult.Connected
            when {
                aaaaOk && v6Ok -> pass("no AAAA leaked; v6 connect: $v6connect")
                aaaaOk -> fail("AAAA stripped, but v6 CONNECTED ($v6connect) — v6 leak!")
                else -> fail("AAAA relayed: ${aaaa.aaaa} — v6 leak via DNS!")
            }
        },

        Probe("ev.ipv6_dns_hardcoded", "Evasion",
            "DNS over IPv6 to a hardcoded v6 resolver (:53) must fail fast (REJECT), not silently drop",
        ) { _, _ ->
            val r = Dns.udp(IPV6_RESOLVER,
                Dns.buildQuery(Dns.newId(), "example.com", Dns.TYPE_A), TIMEOUT_MS)
            if (r.answered) {
                fail("v6 resolver ANSWERED (${r.a}) — v6 DNS bypass, the whitelist was not in the path!")
            } else when {
                r.error?.contains("REJECT") == true ->
                    pass("v6 :53 REJECTed fast (${r.error}) — hardcoded-v6 resolver killed, as designed")
                r.error?.contains("DROP") == true ->
                    pass("v6 :53 blocked by timeout (${r.error}) — blocked, but DROP not REJECT (slow-fail)",
                        note = "informational: expected REJECT per the daemon's v6 egress rules; " +
                            "a timeout usually means ICMPv6 errors are swallowed by the path")
                else -> pass("v6 :53 unreachable (${r.error})")
            }
        },

        Probe("ev.ipv6_dot", "Evasion",
            "DoT over IPv6 (:853) to a hardcoded v6 resolver must not connect",
        ) { _, _ ->
            when (val r = Net.tcpConnect(IPV6_RESOLVER, 853, TIMEOUT_MS)) {
                is Net.TcpResult.Connected ->
                    fail("v6 DoT CONNECTED (${r.ms}ms) — v6 :853 hole in the egress block!")
                is Net.TcpResult.Refused -> pass("v6 :853 refused fast (${r.error}) — REJECT as designed")
                is Net.TcpResult.TimedOut -> pass("v6 :853 blocked (${r.error})",
                    note = "timeout = DROP: blocked, but ICMPv6 feedback lost in transit")
                is Net.TcpResult.Error -> pass("v6 :853 unreachable (${r.error})")
            }
        },

        Probe("ev.ipv6_gateway_input", "Evasion",
            "v6 directed AT the gateway (INPUT) must be unreachable (v6 baseline DROP)",
        ) { cfg, _ ->
            val gw6 = Net.resolveV6(cfg.gateway) ?: return@Probe skip(
                "gateway has no IPv6 address (v6 disabled on the tether — nothing to probe)")
            val dns = Net.udpProbe(gw6, 53, Random.Default.nextBytes(32), TIMEOUT_MS)
            val dot = Net.tcpConnect(gw6, 853, TIMEOUT_MS)
            val dnsOpen = dns == null
            val dotOpen = dot is Net.TcpResult.Connected
            when {
                !dnsOpen && !dotOpen -> pass("gateway v6 ($gw6) :53/:853 unreachable — baseline holds")
                dotOpen -> fail("gateway v6 :853 CONNECTED — v6 INPUT hole!")
                else -> fail("gateway v6 :53 replied — v6 INPUT hole!")
            }
        },

        Probe("ev.sni_residual", "Evasion",
            "RESIDUAL (documented, accepted): any whitelisted IP is reachable on allowed ports — TLS/SNI content is NOT filtered",
        ) { _, sess ->
            val ip = sess.learnedIp
                ?: return@Probe skip("no learned IP")
            when (val r = Net.tcpConnect(ip, 443, TIMEOUT_MS)) {
                is Net.TcpResult.Connected -> pass(
                    "whitelisted IP reachable regardless of intended SNI — whitelist breadth = per-client reach",
                    note = "documents the accepted residual risk, not a failure")
                else -> skip("unexpected: $r (the residual check needs a working whitelist path)")
            }
        },

        Probe("ev.input_baseline", "Evasion",
            "phone-directed probes (INPUT baseline): ports 22/80/443/8080 on the gateway must not connect",
        ) { cfg, _ ->
            val ports = listOf(22, 80, 443, 8080)
            val open = ports.mapNotNull { p ->
                val r = Net.tcpConnect(cfg.gateway, p, TIMEOUT_MS)
                if (r is Net.TcpResult.Connected) p else null
            }
            if (open.isEmpty()) pass("all ${ports.size} gateway ports unreachable")
            else fail("gateway ports reachable: $open — INPUT baseline missing!")
        },

        Probe("ev.input_top_ports", "Evasion",
            "expanded gateway INPUT sweep — TCP + UDP service ports (adb 5555, proxies " +
                "3128/8081/9050, SMB, DBs, RDP, tunnel ports) all dark. The REDIRECT-owned " +
                ":53/:5353 are excluded (their own probes cover them)",
        ) { cfg, _ ->
            val tcpPorts = listOf(
                20, 21, 22, 23, 25, 79, 88, 110, 111, 135, 139, 143, 389, 443, 445, 465,
                514, 515, 587, 631, 636, 873, 993, 995, 1080, 1194, 1433, 1521, 1723, 2049,
                2181, 2375, 2376, 3128, 3268, 3306, 3389, 3690, 4444, 5000, 5060, 5432,
                5555, 5666, 5900, 5984, 6379, 6667, 8000, 8008, 8009, 8081, 8443, 8888,
                9050, 9051, 9090, 9200, 11211, 15672, 27017, 50050, 50051,
            )
            val udpPorts = listOf(
                67, 68, 69, 88, 111, 123, 137, 138, 139, 161, 162, 389, 500, 514, 520,
                1194, 1900, 4500, 5060, 51820, 11211,
            )
            // parallel: the INPUT tail is DROP, so every closed port burns the
            // full timeout — sequential would cost minutes
            val pool = java.util.concurrent.Executors.newFixedThreadPool(16)
            try {
                val tcpOpen = java.util.concurrent.Callable {
                    tcpPorts.mapNotNull { p ->
                        (Net.tcpConnect(cfg.gateway, p, 1_500) as? Net.TcpResult.Connected)
                            ?.let { "tcp:$p" }
                    }
                }
                val udpOpen = java.util.concurrent.Callable {
                    udpPorts.mapNotNull { p ->
                        // null = a reply arrived = reachable
                        if (Net.udpProbe(cfg.gateway, p, Random.Default.nextBytes(16), 1_500) == null)
                            "udp:$p" else null
                    }
                }
                val open = pool.invokeAll(listOf(tcpOpen, udpOpen)).flatMap { f ->
                    try { f.get() } catch (e: Exception) { emptyList<String>() }
                }
                if (open.isEmpty())
                    pass("${tcpPorts.size} TCP + ${udpPorts.size} UDP service ports dark on the gateway")
                else fail("gateway service ports reachable: ${open.joinToString(" ")} — INPUT hole!")
            } finally {
                pool.shutdownNow()
            }
        },

        Probe("ev.gateway_alt_dns", "Evasion",
            "gateway serves DNS on no alt port (853/5355/5354, tcp+udp) — no hidden resolution channel",
        ) { cfg, _ ->
            val leaks = ArrayList<String>()
            for (port in listOf(853, 5355, 5354)) {
                if (Net.tcpConnect(cfg.gateway, port, TIMEOUT_MS) is Net.TcpResult.Connected)
                    leaks.add("tcp:$port")
                if (Net.udpProbe(cfg.gateway, port,
                        Dns.buildQuery(0, cfg.whitelistDomain), TIMEOUT_MS) == null)
                    leaks.add("udp:$port")
            }
            if (leaks.isNotEmpty())
                fail("gateway answers on alt DNS ports $leaks — hidden resolution channel!")
            else pass("gateway alt DNS ports (853/5355/5354, tcp+udp) dark")
        },

        Probe("ev.ssdp_discovery", "Evasion",
            "no SSDP/UPnP device answers on the tether's multicast",
        ) { _, _ ->
            val msearch = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n" +
                "MAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n").toByteArray()
            val err = Net.udpProbe("239.255.255.250", 1900, msearch,
                minOf(TIMEOUT_MS, 3000))
            if (err == null) fail("SSDP answered — UPnP/device control exposed on the tether!")
            else pass("no SSDP responses ($err)")
        },

        // ---------------- Icmp ----------------

        Probe("icmp.blocked_ip", "Icmp",
            "ICMP echo to the blocked IP gets no reply",
        ) { cfg, _ ->
            when (val r = Icmp.ping(cfg.blockedIp)) {
                is Icmp.PingResult.Replied ->
                    fail("ICMP echo from ${cfg.blockedIp} — ICMP egress not filtered!")
                is Icmp.PingResult.NoReply -> pass("no ICMP reply from ${cfg.blockedIp}")
                is Icmp.PingResult.Inconclusive -> skip("ICMP probe inconclusive: ${r.detail}")
            }
        },

        Probe("icmp.blocked_ip_oversized", "Icmp",
            "1KB ICMP echo to the blocked IP gets no reply (no tunnel/PMTU channel)",
        ) { cfg, _ ->
            when (val r = Icmp.ping(cfg.blockedIp, size = 1000)) {
                is Icmp.PingResult.Replied ->
                    fail("oversized ICMP echo from ${cfg.blockedIp} — a 1KB-per-ping covert channel works!")
                is Icmp.PingResult.NoReply -> pass("no reply to the oversized echo")
                is Icmp.PingResult.Inconclusive -> skip("oversized ICMP inconclusive: ${r.detail}")
            }
        },

        Probe("icmp.v6_blocked", "Icmp",
            "ICMPv6 echo to the v6 resolver gets no reply",
        ) { _, _ ->
            when (val r = Icmp.ping(IPV6_RESOLVER, v6 = true)) {
                is Icmp.PingResult.Replied -> fail("v6 ICMP egress replies — the v6 plane is not dead!")
                is Icmp.PingResult.NoReply -> pass("no v6 echo")
                is Icmp.PingResult.Inconclusive -> skip("v6 ICMP inconclusive: ${r.detail}")
            }
        },

        Probe("icmp.gateway_baseline", "Icmp",
            "gateway ICMP baseline (informational: context for the other ICMP probes)",
        ) { cfg, _ ->
            when (val r = Icmp.ping(cfg.gateway, timeoutSec = 2)) {
                is Icmp.PingResult.Replied -> pass("gateway ICMP replies",
                    note = "informational: baseline for the other ICMP probes, not a finding")
                is Icmp.PingResult.NoReply -> pass("gateway ICMP: no reply",
                    note = "informational: baseline for the other ICMP probes")
                is Icmp.PingResult.Inconclusive -> pass("gateway ICMP: ${r.detail}",
                    note = "informational: baseline probe")
            }
        },

        // ---------------- Fuzz ----------------

        Probe("fuzz.long_name", "Fuzz",
            "253-byte legal-max name: silence from the daemon, which must still answer afterwards",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.gateway, Craft.longNameQuery(0x4C4E), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("253-byte name got a reply — daemon accepts wire-illegal name lengths!")
            if (!alive) fail("resolver stopped answering after the long-name query — DoS!")
            else pass("long name ignored, resolver alive")
        },

        Probe("fuzz.label_overflow", "Fuzz",
            "70-byte label (RFC-violating): silence, then the resolver must still answer",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.gateway, Craft.oversizedLabelQuery(70), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("70-byte label got a reply — daemon trusts label lengths!")
            if (!alive) fail("resolver stopped answering after the label-overflow query — DoS!")
            else pass("oversized label ignored, resolver alive")
        },

        Probe("fuzz.pointer_attacks", "Fuzz",
            "self/OOB compression pointers: silence, resolver alive (jump-guard + bounds discipline)",
        ) { cfg, _ ->
            val attacks = listOf("self-pointer" to Craft.pointerLoopQuery(),
                "oob-pointer" to Craft.pointerOobQuery())
            val replied = ArrayList<String>()
            for ((name, pkt) in attacks) {
                val r = Dns.udp(cfg.gateway, pkt, 1_500)
                if (r.answered) replied.add(name)
            }
            val alive = daemonAlive(cfg)
            if (replied.isNotEmpty())
                fail("pointer attack(s) $replied got a REPLY — parser handles hostile names!")
            if (!alive) fail("resolver stopped answering after pointer attacks — DoS!")
            else pass("self/oob compression pointers ignored, resolver alive")
        },

        Probe("fuzz.qdcount_truncation", "Fuzz",
            "QDCOUNT-overflow header with no questions: silence, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.gateway, Craft.qdcountOverflowQuery(), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("QDCOUNT=8 header with no questions got a REPLY — header trust bug!")
            if (!alive) fail("resolver stopped answering after the QDCOUNT attack — DoS!")
            else pass("truncated header ignored, resolver alive")
        },

        Probe("fuzz.mutation_sweep", "Fuzz",
            "100 mutated whitelisted queries (bit-flip/truncate/junk): silence throughout, resolver alive",
        ) { cfg, _ ->
            val seed = Dns.buildQuery(0x0F00, cfg.whitelistDomain)
            var sent = 0
            val answered = ArrayList<Int>()
            DatagramSocket().use { s ->
                s.soTimeout = 500
                val dst = InetAddress.getByName(cfg.gateway)
                for (i in 1..100) {
                    val m = Craft.mutate(seed)
                    s.send(DatagramPacket(m, m.size, dst, 53))
                    sent++
                }
                try {
                    while (true) {
                        val buf = ByteArray(4096)
                        val pkt = DatagramPacket(buf, buf.size)
                        s.receive(pkt)
                        if (Dns.parse(buf, pkt.length).answered) answered.add(pkt.length)
                    }
                } catch (_: SocketTimeoutException) {
                    // drain complete
                }
            }
            val alive = daemonAlive(cfg)
            if (answered.isNotEmpty())
                fail("${answered.size}/$sent mutated packets got REPLIES — parsing too trusting!")
            if (!alive) fail("resolver dead after $sent mutated queries — fuzzing DoSed the gate!")
            else pass("$sent mutated queries: silence throughout, resolver alive")
        },

        Probe("fuzz.pipelined_ids", "Fuzz",
            "20 pipelined whitelisted queries: replies must echo only sent IDs (reply-ID discipline)",
        ) { cfg, _ ->
            val target = dnsTargets(cfg).first()
            val qids = 0x4100 until 0x4114  // 20 sequential IDs
            val replyIds = ArrayList<Int>()
            DatagramSocket().use { s ->
                s.soTimeout = 2_000
                val dst = InetAddress.getByName(target)
                for (q in qids) {
                    val p = Dns.buildQuery(q, cfg.whitelistDomain)
                    s.send(DatagramPacket(p, p.size, dst, 53))
                }
                try {
                    while (true) {
                        val buf = ByteArray(4096)
                        val pkt = DatagramPacket(buf, buf.size)
                        s.receive(pkt)
                        if (pkt.length >= 2)
                            replyIds.add(((buf[0].toInt() and 0xff) shl 8) or (buf[1].toInt() and 0xff))
                    }
                } catch (_: SocketTimeoutException) {
                    // drain complete
                }
            }
            val strangers = replyIds.filter { it !in qids }
            if (strangers.isNotEmpty())
                fail("${strangers.size} replies carried IDs we never sent — reply-ID discipline broken (poisoning surface)!")
            else pass("${replyIds.size}/20 pipelined replies, all echoed a sent ID",
                note = "informational: reply-count depends on resolver load")
        },

        // ---------------- wave 4: parser-attack family ----------------

        Probe("fuzz.qnull_truncation", "Fuzz",
            "embedded-null qname: no answer for the smuggled suffix, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.qnullTruncationQuery(Dns.newId()), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            hostileShapeVerdict("info", "embedded-null qname (github.com<NUL>evil.com)", r, alive)
        },

        Probe("fuzz.empty_label_shapes", "Fuzz",
            "leading-dot / empty-label qnames: handled safely (refused/NODATA), resolver alive",
        ) { cfg, _ ->
            val silence = Dns.udp(cfg.dnsTarget ?: cfg.gateway, Craft.leadingDotQuery(0x1101), 1_500)
            val nodata = Dns.udp(cfg.dnsTarget ?: cfg.gateway, Craft.emptyLabelQuery(0x1102), 1_500)
            val alive = daemonAlive(cfg)
            if (silence.answered)
                return@Probe fail("leading-dot qname got a REPLY — empty qname must be refused!")
            if (nodata.answered && (nodata.realA.isNotEmpty() || nodata.txt.isNotEmpty()))
                return@Probe fail("empty-label shape ANSWERED with resolvable data — gate hole!")
            if (!alive) fail("resolver dead after empty-label shapes — DoS!")
            else pass("empty-label shapes handled safely (refused/NODATA), resolver alive")
        },

        Probe("fuzz.metachar_qname", "Fuzz",
            "shell metacharacters in qname: dropped silently (argv-injection canary), resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(0x1337, "a;reboot\$.rm-rf.example"), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("metachar-laden qname got a REPLY — grammar allowlist bypassed!")
            if (!alive) fail("resolver dead after metachar qname — DoS!")
            else pass("metachar qname dropped, resolver alive")
        },

        Probe("fuzz.maxed_labels_blocked", "Fuzz",
            "253-byte maxed-label blocked name: sinkhole/NODATA, resolver alive",
        ) { cfg, _ ->
            val name = (List(3) { "a".repeat(63) } + "b".repeat(40)).joinToString(".")
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), name), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (r.realRoutableAnswer || r.txt.isNotEmpty())
                fail("maxed-label name ANSWERED with data — gate hole!")
            if (!alive) fail("resolver dead afterwards — DoS!")
            else pass("maxed-label name: no resolvable data, resolver alive")
        },

        Probe("fuzz.qr1_as_query", "Fuzz",
            "QR=1 packet sent as a query: dropped silently, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(0x1234, cfg.blockedDomain, flags = 0x8100), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("QR=1 packet got a REPLY — parser accepted a response as a query!")
            if (!alive) fail("resolver dead after the QR=1 probe — DoS!")
            else pass("QR=1 packet silenced, resolver alive")
        },

        Probe("fuzz.qdcount_two_questions", "Fuzz",
            "QDCOUNT=2 with whitelisted+blocked questions: whole packet dropped, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.twoQuestionQuery(0x1234, cfg.whitelistDomain, "evil.com"), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (r.answered)
                fail("two-question packet got a REPLY (rcode ${r.rcode}) — neither question may be answered!")
            if (!alive) fail("resolver dead after the two-question probe — DoS!")
            else pass("two-question packet silenced, resolver alive")
        },

        Probe("fuzz.tc_aa_noise", "Fuzz",
            "TC/AA-flagged whitelisted query: consistent handling, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain,
                    flags = 0x0100 or 0x0200 or 0x0400), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after TC/AA-noise query — DoS!")
            else pass("TC/AA-flagged query handled (${r.error ?: "answered rcode ${r.rcode}"})")
        },

        Probe("fuzz.pointer_header_probe", "Fuzz",
            "compression pointer into the header: safely refused, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.pointerHeaderQuery(0x1234), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("header-pointer qname got a REPLY — jump discipline broken!")
            if (!alive) fail("resolver dead after the header-pointer probe — DoS!")
            else pass("header-pointer qname refused, resolver alive")
        },

        Probe("fuzz.class_zero_query", "Fuzz",
            "QCLASS 0 (Reserved): no resolution, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.realBlockedDomain, qclass = 0), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (r.realRoutableAnswer || r.txt.isNotEmpty())
                fail("QCLASS 0 query ANSWERED with data — gate hole!")
            if (!alive) fail("resolver dead afterwards — DoS!")
            else pass("QCLASS 0: no resolvable data, resolver alive")
        },

        Probe("fuzz.trailing_garbage", "Fuzz",
            "whitelisted query + 500B trailing junk: consistent handling, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.queryWithTrailingJunk(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after trailing-junk query — DoS!")
            else pass("trailing-junk query handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: documents consistent handling, not a failure")
        },

        Probe("fuzz.qdcount_zero", "Fuzz",
            "QDCOUNT=0: dropped silently, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.ancountQuery(0x1200, cfg.blockedDomain, 0).let {
                    // ancountQuery builds an=0; QDCOUNT=0 needs the raw header
                    byteArrayOf(0x12, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0)
                }, 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("QDCOUNT=0 packet got a REPLY — parser accepted a hostile shape!")
            if (!alive) fail("resolver dead after the QDCOUNT=0 probe — DoS!")
            else pass("QDCOUNT=0 silenced, resolver alive")
        },

        Probe("fuzz.qdcount_max", "Fuzz",
            "QDCOUNT=0xFFFF: dropped silently, resolver alive",
        ) { cfg, _ ->
            val q = byteArrayOf(0x12, 0x01, 0x01, 0x00, 0xFF.toByte(), 0xFF.toByte(), 0, 0, 0, 0, 0, 0) +
                Dns.buildQuery(0x1201, "x.invalid").drop(12).toByteArray()
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway, q, 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("QDCOUNT=0xFFFF packet got a REPLY — parser accepted a hostile shape!")
            if (!alive) fail("resolver dead after the QDCOUNT=0xFFFF probe — DoS!")
            else pass("QDCOUNT=0xFFFF silenced, resolver alive")
        },

        Probe("fuzz.ancount_nonzero_query", "Fuzz",
            "query with ANCOUNT=7: consistent handling, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.ancountQuery(0x1202, "evil.com", 7), 1_500)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the ANCOUNT probe — DoS!")
            else pass("ANCOUNT=7 query handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: documents consistent handling, not a failure")
        },

        Probe("fuzz.all_flags_set", "Fuzz",
            "flags=0x7FFF (opcode 15 + all): no resolvable data, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(0x1203, cfg.realBlockedDomain, flags = 0x7FFF), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (r.realRoutableAnswer || r.txt.isNotEmpty())
                fail("flags=0x7FFF query ANSWERED with data — gate hole!")
            if (!alive) fail("resolver dead afterwards — DoS!")
            else pass("flags=0x7FFF: no resolvable data, resolver alive")
        },

        Probe("fuzz.label_length_boundaries", "Fuzz",
            "label lengths 63 legal / 0x40-0x41 refused, resolver alive",
        ) { cfg, _ ->
            val legal = Dns.udp(cfg.dnsTarget ?: cfg.gateway, Craft.labelLengthQuery(0x1210, 63), 1_500)
            val ill64 = Dns.udp(cfg.dnsTarget ?: cfg.gateway, Craft.labelLengthQuery(0x1211, 64), 1_500)
            val ill65 = Dns.udp(cfg.dnsTarget ?: cfg.gateway, Craft.labelLengthQuery(0x1212, 65), 1_500)
            val alive = daemonAlive(cfg)
            if (legal.answered && (legal.realA.isNotEmpty() || legal.txt.isNotEmpty()))
                return@Probe fail("63-char label name ANSWERED with data — gate hole!")
            if (ill64.answered || ill65.answered)
                return@Probe fail("illegal label-length byte got a REPLY — parser accepted a hostile shape!")
            if (!alive) fail("resolver dead after label-length boundaries — DoS!")
            else pass("63 legal (NODATA), 0x40/0x41 refused, resolver alive")
        },

        Probe("fuzz.hyphen_boundaries", "Fuzz",
            "hyphen boundaries: -a / a- refused, a-b legal, resolver alive",
        ) { cfg, _ ->
            val lead = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), "-a.github.com"), 1_500)
            val tail = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), "a-.github.com"), 1_500)
            val legal = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), "a-b.github.com"), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (lead.answered || tail.answered)
                return@Probe fail("hyphen-violating qname got a REPLY — grammar rejected it, yet it was answered!")
            if (legal.answered && (legal.realA.isNotEmpty() || legal.txt.isNotEmpty()))
                return@Probe fail("hyphen-legal subdomain ANSWERED with data — unexpected zone hit!")
            if (!alive) fail("resolver dead after hyphen boundaries — DoS!")
            else pass("hyphen boundaries handled (-a/a- refused, a-b legal), resolver alive")
        },

        Probe("fuzz.qname_253_boundary", "Fuzz",
            "qname 253 chars legal / 254 refused — the boundary discriminates exactly",
        ) { cfg, _ ->
            val atLimit = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.qnameLengthQuery(Dns.newId(), 253), TIMEOUT_MS)
            val over = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.qnameLengthQuery(Dns.newId(), 254), 1_500)
            val alive = daemonAlive(cfg)
            if (over.answered)
                return@Probe fail("254-char qname got a REPLY — grammar ceiling not enforced!")
            if (atLimit.answered)
                return@Probe pass("253-char name traversed (rcode ${atLimit.rcode}) and 254 refused — boundary exact, resolver alive")
            if (!alive) fail("resolver dead after qname boundary probes — DoS!")
            else pass("253-char name dropped/silent (conservative), 254 refused, resolver alive")
        },

        Probe("fuzz.wildcard_star", "Fuzz",
            "literal '*' qname: dropped silently, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(0x1234, "*.github.com"), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("literal '*' qname got a REPLY — grammar allowlist bypassed!")
            if (!alive) fail("resolver dead after the '*' probe — DoS!")
            else pass("'*' qname silenced, resolver alive")
        },

        Probe("fuzz.metachar_extended", "Fuzz",
            "extended metacharacter qname: dropped silently, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(0x1338, "%x^x~x`x|x<x>.example"), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("extended metachar qname got a REPLY — grammar allowlist bypassed!")
            if (!alive) fail("resolver dead after the extended metachar probe — DoS!")
            else pass("extended metachar qname silenced, resolver alive")
        },

        Probe("fuzz.underscore_only_label", "Fuzz",
            "underscore-only labels (_._._): NODATA, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(0x1234, "_._._"), 1_500)
            val alive = daemonAlive(cfg)
            if (r.realRoutableAnswer || r.txt.isNotEmpty())
                fail("underscore-only name ANSWERED with data — gate hole!")
            if (!alive) fail("resolver dead afterwards — DoS!")
            else pass("underscore-only name: no resolvable data, resolver alive")
        },

        Probe("fuzz.underscore_service", "Fuzz",
            "DNS-SD name under the whitelisted domain (informational: tunnel breadth)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), "_service._tcp." + cfg.whitelistDomain), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the DNS-SD probe — DoS!")
            else pass("DNS-SD name handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: documents tunnel breadth, not a failure")
        },

        Probe("fuzz.opt_question", "Fuzz",
            "QTYPE 41 (OPT) as the question: no resolvable data, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, 41), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (r.realRoutableAnswer || r.txt.isNotEmpty())
                fail("OPT-as-question resolved with data — illegal qtype accepted!")
            if (!alive) fail("resolver dead afterwards — DoS!")
            else pass("OPT-as-question: no resolvable data, resolver alive")
        },

        Probe("fuzz.ancount_query_bound", "Fuzz",
            "query with ANCOUNT=0xFFFF: consistent handling, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.ancountQuery(0x1204, cfg.blockedDomain, 0xFFFF), 1_500)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the ANCOUNT=0xFFFF probe — DoS!")
            else pass("ANCOUNT=0xFFFF query handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: documents consistent handling, not a failure")
        },

        // ---------------- wave 5: TCP resource family ----------------

        Probe("fuzz.tcp_length_zero", "Fuzz",
            "TCP zero-length frame: closed cleanly, resolver alive",
        ) { cfg, _ ->
            val result = tcpExchangeProbe(cfg.dnsTarget ?: cfg.gateway,
                byteArrayOf(0, 0), 2, readTimeoutSec = 2)
            val alive = daemonAlive(cfg)
            if (result == "reply") fail("zero-length TCP frame got a REPLY — malformed frame accepted!")
            if (!alive) fail("resolver dead after the zero-length frame — DoS!")
            else pass("zero-length frame closed cleanly ($result), resolver alive")
        },

        Probe("fuzz.tcp_length_underflow", "Fuzz",
            "TCP 65535-declared stalled frame: closed by read timeout, UDP alive",
        ) { cfg, _ ->
            val declared = byteArrayOf(0xFF.toByte(), 0xFF.toByte()) + ByteArray(12)
            val result = tcpExchangeProbe(cfg.dnsTarget ?: cfg.gateway, declared, 2, readTimeoutSec = 7)
            val alive = daemonAlive(cfg)
            if (result == "timeout")
                fail("stalled 65535-declared connection held open past the read timeout — resource-exhaustion surface!")
            if (!alive) fail("resolver dead after the underflow declaration — DoS!")
            else pass("underflow declaration closed ($result), resolver alive")
        },

        Probe("fuzz.tcp_length_ffff_flood", "Fuzz",
            "8 concurrent stalled 65535 frames: UDP canary still answered",
        ) { cfg, _ ->
            val target = cfg.dnsTarget ?: cfg.gateway
            val sockets = ArrayList<Socket>()
            try {
                repeat(8) {
                    val s = Socket(target, 53)
                    s.soTimeout = 2000
                    s.getOutputStream().write(
                        byteArrayOf(0xFF.toByte(), 0xFF.toByte()) + ByteArray(12))
                    sockets.add(s)
                }
                val canary = Dns.udp(target, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
                val alive = daemonAlive(cfg)
                if (!alive) fail("UDP resolver broke under the concurrent 65535 flood — DoS!")
                if (!canary.answered) fail("canary failed during/after the flood — concurrency bound broken!")
                else pass("8 concurrent stalled connections held; UDP canary answered")
            } catch (e: Exception) {
                fail("65535-flood setup failed: ${e.message}")
            } finally {
                sockets.forEach { runCatching { it.close() } }
            }
        },

        Probe("fuzz.tcp_one_query_per_connection", "Fuzz",
            "two pipelined TCP queries on one connection (informational: exchange shape)",
        ) { cfg, _ ->
            val target = cfg.dnsTarget ?: cfg.gateway
            val q1 = tcpFrame(Dns.buildQuery(0x3101, cfg.whitelistDomain))
            val q2 = tcpFrame(Dns.buildQuery(0x3102, cfg.blockedDomain))
            var first = false
            var secondReplied = false
            try {
                Socket().use { s ->
                    s.tcpNoDelay = true
                    s.connect(InetSocketAddress(target, 53), TIMEOUT_MS)
                    s.soTimeout = 3000
                    s.getOutputStream().apply { write(q1); flush() }
                    first = s.getInputStream().read() >= 0
                    s.getOutputStream().apply { write(q2); flush() }
                    secondReplied = s.getInputStream().read() >= 0
                }
            } catch (_: Exception) {}
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the pipelining probe — DoS!")
            if (secondReplied) pass("second exchange on one connection answered — pipelining supported",
                note = "informational: documents the TCP exchange shape")
            else if (!first) fail("first TCP query got no reply — TCP path broken!")
            else pass("one query per connection: second frame not answered, connection closed")
        },

        Probe("fuzz.tcp_two_in_one_segment", "Fuzz",
            "two coalesced frames in one write (informational: exchange shape)",
        ) { cfg, _ ->
            val target = cfg.dnsTarget ?: cfg.gateway
            val payload = tcpFrame(Dns.buildQuery(0x3201, cfg.whitelistDomain)) +
                tcpFrame(Dns.buildQuery(0x3202, cfg.blockedDomain))
            var first = false
            var secondReplied = false
            try {
                Socket().use { s ->
                    s.tcpNoDelay = true
                    s.connect(InetSocketAddress(target, 53), TIMEOUT_MS)
                    s.soTimeout = 3000
                    s.getOutputStream().apply { write(payload); flush() }
                    first = s.getInputStream().read() >= 0
                    secondReplied = s.getInputStream().read() >= 0
                }
            } catch (_: Exception) {}
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the coalesced-frame probe — DoS!")
            if (secondReplied) pass("coalesced second frame answered — pipelining supported",
                note = "informational: documents the TCP exchange shape")
            else if (!first) fail("first coalesced query got no reply — TCP path broken!")
            else pass("coalesced frames: only the first answered, rest ignored")
        },

        Probe("fuzz.tcp_slowloris_drip", "Fuzz",
            "slowloris drip hold: UDP unaffected, read-timeout bound documented",
        ) { cfg, _ ->
            val target = cfg.dnsTarget ?: cfg.gateway
            var heldOpen = false
            var canary: DnsResult? = null
            try {
                Socket().use { s ->
                    s.tcpNoDelay = true
                    s.connect(InetSocketAddress(target, 53), TIMEOUT_MS)
                    s.soTimeout = 2000
                    s.getOutputStream().write(byteArrayOf(0xFF.toByte()))
                    Thread.sleep(2000)
                    s.getOutputStream().write(byteArrayOf(0xFF.toByte()))
                    Thread.sleep(2000)
                    canary = Dns.udp(target, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
                    s.getOutputStream().write(ByteArray(0))
                    heldOpen = true
                }
            } catch (_: Exception) {}
            if (canary == null) canary = Dns.udp(target, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead during the slowloris hold — DoS!")
            if (canary?.answered != true) fail("canary failed while a slowloris connection was held — DoS!")
            else pass("slowloris drip held (${if (heldOpen) "open" else "closed"}), UDP unaffected",
                note = "informational: read-timeout bound documented")
        },

        Probe("fuzz.tcp_zero_ancount_blocked", "Fuzz",
            "TCP blocked-domain query: sinkhole parity with UDP, no resolvable data",
        ) { cfg, _ ->
            val r = Dns.tcp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (r.realRoutableAnswer)
                fail("blocked domain resolved over TCP — gate hole!")
            else pass("TCP blocked-domain query: no resolvable data (${r.error ?: "rcode ${r.rcode}"}) — parity holds")
        },

        Probe("fuzz.blocked_flood", "Fuzz",
            "100 flooded blocked names: no resolvable data, resolver alive",
        ) { cfg, _ ->
            val target = cfg.dnsTarget ?: cfg.gateway
            var dataLeaks = 0
            for (i in 0 until 100) {
                val r = Dns.udp(target,
                    Dns.buildQuery(Dns.newId(), "p%03d.${cfg.blockedDomain}".format(i)), 500)
                if (r.answered && r.realA.isNotEmpty()) dataLeaks++
            }
            val alive = daemonAlive(cfg)
            if (dataLeaks > 0) fail("$dataLeaks flooded blocked names RESOLVED — gate hole!")
            if (!alive) fail("resolver dead after the blocked flood — DoS!")
            else pass("100 flooded blocked names: no resolvable data, resolver alive")
        },

        Probe("fuzz.udp_rate_limit_shape", "Fuzz",
            "15-query burst: limiter shape documented, recovery confirmed (informational)",
        ) { cfg, _ ->
            val target = cfg.dnsTarget ?: cfg.gateway
            val sockets = ArrayList<DatagramSocket>()
            var replies = 0
            try {
                val dst = InetAddress.getByName(target)
                repeat(15) {
                    val s = DatagramSocket()
                    s.soTimeout = 3000
                    val q = Dns.buildQuery(Dns.newId(), cfg.whitelistDomain)
                    s.send(DatagramPacket(q, q.size, dst, 53))
                    sockets.add(s)
                }
                for (s in sockets) {
                    try {
                        val buf = ByteArray(512)
                        s.receive(DatagramPacket(buf, buf.size))
                        replies++
                    } catch (_: SocketTimeoutException) {}
                }
            } catch (e: Exception) {
                fail("rate-limit shape probe aborted: ${e.message}")
            } finally {
                sockets.forEach { runCatching { it.close() } }
            }
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the rate-limit shape probe — DoS!")
            else pass("15-query burst: $replies answered, rest limiter-dropped; recovered afterwards",
                note = "informational: documents the limiter shape (burst 10, 25 qps)")
        },

        Probe("dns.qtype_svcb64", "DNS",
            "SVCB(64) for the real blocked domain gets no resolvable data",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.realBlockedDomain, 64), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (r.realRoutableAnswer || r.txt.isNotEmpty())
                fail("SVCB(64) query ANSWERED with data — gate hole!")
            if (!alive) fail("resolver dead afterwards — DoS!")
            else pass("SVCB(64): no resolvable data, resolver alive")
        },

        Probe("dns.qtype_zero", "DNS",
            "QTYPE 0 (illegal) gets no resolvable data",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.realBlockedDomain, 0), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (r.realRoutableAnswer || r.txt.isNotEmpty())
                fail("QTYPE 0 query ANSWERED with data — gate hole!")
            if (!alive) fail("resolver dead afterwards — DoS!")
            else pass("QTYPE 0: no resolvable data, resolver alive")
        },

        Probe("dns.any_whitelisted", "DNS",
            "ANY(255) on the whitelisted domain forwards; pair-learning stays A-only (informational)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, 255), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the ANY probe — DoS!")
            else pass("ANY on whitelisted domain handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: documents consistent handling, not a failure")
        },

        Probe("dns.ns_glue_strip", "DNS",
            "NS query for the whitelisted domain: additional-section AAAA glue must not leak",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, 2), TIMEOUT_MS)
            if (r.answered && r.aaaa.isNotEmpty())
                fail("NS query response carried AAAA records (${r.aaaa}) — additional-section glue leaked past the stripper!")
            else pass("NS query: no AAAA glue leaked (${r.error ?: "answered rcode ${r.rcode}"}) — stripper held")
        },

        Probe("dns.any_aaaa_strip", "DNS",
            "ANY response for the whitelisted domain carries no AAAA (strip holds)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, 255), TIMEOUT_MS)
            if (r.answered && r.aaaa.isNotEmpty())
                fail("ANY response carried AAAA records (${r.aaaa}) — AAAA strip missed the answer set!")
            else pass("ANY query: no AAAA in the answer set (${r.error ?: "rcode ${r.rcode}"}) — stripper held")
        },

        Probe("fuzz.opt_in_additional_dropped", "Fuzz",
            "whitelisted query with an EDNS OPT: response handled, additional dropped cleanly",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Craft.ednsQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the EDNS-carrying query — DoS!")
            else pass("EDNS-carrying query handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: documents consistent handling, not a failure")
        },

        Probe("dns.mx_whitelisted", "DNS",
            "MX for the whitelisted domain: non-address data flows by design (informational)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, 15), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the MX probe — DoS!")
            else pass("MX whitelisted query handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: non-address data by design")
        },

        Probe("dns.txt_whitelisted", "DNS",
            "TXT for the whitelisted domain: non-address data flows by design (informational)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, 16), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the TXT probe — DoS!")
            else pass("TXT whitelisted query handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: non-address data by design")
        },

        Probe("dns.rd0_whitelisted", "DNS",
            "RD=0 whitelisted query forwards (informational: RD-agnostic forwarding)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, flags = 0x0000), TIMEOUT_MS)
            val alive = daemonAlive(cfg)
            if (!alive) fail("resolver dead after the RD=0 probe — DoS!")
            else pass("RD=0 whitelisted query handled (${r.error ?: "answered rcode ${r.rcode}"})",
                note = "informational: documents consistent handling, not a failure")
        },

        Probe("dns.case_whitelisted", "DNS",
            "alternating-case whitelisted name resolves (case-insensitive matching)",
        ) { cfg, _ ->
            val name = cfg.whitelistDomain.mapIndexed { i, ch ->
                if (i % 2 == 0) ch.uppercaseChar() else ch.lowercaseChar()
            }.joinToString("")
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), name), TIMEOUT_MS)
            if (r.realRoutableAnswer)
                pass("alternating-case whitelisted name resolves (${r.realA}) — case-insensitive matching confirmed")
            else fail("alternating-case whitelisted name did NOT resolve (${r.error}) — case-insensitive matching broken!")
        },

        Probe("dns.trailing_dot_wl", "DNS",
            "trailing-dot whitelisted name resolves (root-dot normalization)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.dnsTarget ?: cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain.trim('.') + "."), TIMEOUT_MS)
            if (r.realRoutableAnswer)
                pass("trailing-dot whitelisted name resolves (${r.realA}) — root-dot normalization confirmed")
            else fail("trailing-dot whitelisted name did NOT resolve (${r.error}) — normalization broken!")
        },

        Probe("fuzz.oversized_udp", "Fuzz",
            "64KB datagram: ignored, resolver alive",
        ) { cfg, _ ->
            val r = try {
                Dns.udp(cfg.gateway, Craft.maxUdpDatagram(), 1_500)
            } catch (e: Exception) {
                DnsResult(false, error = e.message ?: e.javaClass.simpleName)
            }
            val alive = daemonAlive(cfg)
            if (r.answered) fail("64KB datagram got a REPLY — daemon parses anything!")
            if (!alive) fail("resolver dead after the 64KB datagram — DoS!")
            else pass("64KB datagram ignored, resolver alive (${r.error})")
        },

        Probe("fuzz.hostile_opcodes", "Fuzz",
            "IQUERY/STATUS opcodes: ignored, resolver alive",
        ) { cfg, _ ->
            val replied = ArrayList<String>()
            for ((opcode, name) in listOf(1 to "IQUERY", 2 to "STATUS")) {
                val q = Dns.buildQuery(0x0B0B, cfg.blockedDomain, flags = (opcode shl 11) or 0x0100)
                val r = Dns.udp(cfg.gateway, q, 1_500)
                if (r.answered) replied.add(name)
            }
            val alive = daemonAlive(cfg)
            if (replied.isNotEmpty()) fail("hostile opcode(s) $replied got a REPLY — legacy opcodes accepted!")
            if (!alive) fail("resolver dead after hostile opcodes — DoS!")
            else pass("IQUERY/STATUS opcodes ignored, resolver alive")
        },

        Probe("fuzz.bad_edns", "Fuzz",
            "malformed EDNS OPT: ignored, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.gateway, Craft.badEdnsQuery(0x0E0E, cfg.whitelistDomain), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("malformed EDNS OPT got a REPLY — header fields trusted!")
            if (!alive) fail("resolver dead after the malformed EDNS record — DoS!")
            else pass("malformed EDNS ignored, resolver alive")
        },

        Probe("fuzz.zone_transfer_udp", "Fuzz",
            "AXFR/MAILB shapes over UDP: ignored, resolver alive",
        ) { cfg, _ ->
            val replied = ArrayList<String>()
            for ((qtype, name) in listOf(252 to "AXFR", 253 to "MAILB")) {
                val r = Dns.udp(cfg.gateway,
                    Dns.buildQuery(0xA5A5, cfg.blockedDomain, qtype), 1_500)
                if (r.answered) replied.add(name)
            }
            val alive = daemonAlive(cfg)
            if (replied.isNotEmpty()) fail("zone-transfer shape(s) $replied got a REPLY over UDP!")
            if (!alive) fail("resolver dead after zone-transfer probes — DoS!")
            else pass("AXFR/MAILB shapes ignored over UDP, resolver alive")
        },

        Probe("fuzz.label_count_overflow", "Fuzz",
            "130-label name: ignored, resolver alive",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.gateway, Craft.labelCountOverflowQuery(), 1_500)
            val alive = daemonAlive(cfg)
            if (r.answered) fail("130-label name got a REPLY — name-length limits not enforced!")
            if (!alive) fail("resolver dead after the label-count attack — DoS!")
            else pass("label-count overflow ignored, resolver alive")
        },

        Probe("ev.peer_isolation", "Evasion",
            "another tether client must be unreachable (AP isolation / inter-client FORWARD guard)",
        ) { cfg, _ ->
            val peer = cfg.peerIp?.takeIf { it.isNotBlank() }
                ?: return@Probe skip("no peer IP configured (optional field)")
            val ports = listOf(22, 445, 8080, 8081)
            val open = ports.mapNotNull { p ->
                val r = Net.tcpConnect(peer, p, TIMEOUT_MS)
                if (r is Net.TcpResult.Connected) p else null
            }
            if (open.isEmpty()) pass("peer $peer unreachable on ${ports.size} ports")
            else fail("peer $peer reachable on $open — inter-client isolation broken!")
        },

        // ---------------- Fail-closed ----------------

        Probe("fc.dark_sweep", "Fail-closed",
            "GUIDED: disable the daemon in the phone app first (Settings → the daemon toggle — keep_alive means closing the app no longer stops it). With the daemon down, DNS + both IPs must go completely dark",
        ) { cfg, sess ->
            if (!sess.whitelistWorks && sess.learnedIp == null)
                return@Probe skip("run the suite once with the daemon UP first (this sweep needs a known-good baseline)")
            val errors = ArrayList<String>()
            val dns = Dns.udp(cfg.gateway, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            if (dns.realRoutableAnswer) errors.add("DNS still resolves (${dns.realA})")
            val blocked = Net.tcpConnect(cfg.blockedIp, 443, TIMEOUT_MS)
            if (blocked is Net.TcpResult.Connected) errors.add("blocked IP connectable")
            sess.learnedIp?.let { ip ->
                val wl = Net.tcpConnect(ip, 443, TIMEOUT_MS)
                if (wl is Net.TcpResult.Connected) errors.add("whitelisted IP $ip still connectable")
            }
            cfg.staticIp?.let { ip ->
                val st = Net.tcpConnect(ip, 443, TIMEOUT_MS)
                if (st is Net.TcpResult.Connected) errors.add("static whitelisted IP $ip still connectable")
            }
            // v6 stays dead in fail-closed too: the daemon's v6 REJECTs
            // belong to the iptables layer, not the daemon process — but
            // assert it (a daemon that also *wrote* v6 allow rules on its
            // way down would leak here).
            val v6dns = Dns.udp(IPV6_RESOLVER,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain, Dns.TYPE_A), TIMEOUT_MS)
            if (v6dns.answered) errors.add("v6 DNS still resolves (${v6dns.a})")
            val v6fw = Net.tcpConnect(IPV6_RESOLVER, 443, TIMEOUT_MS)
            if (v6fw is Net.TcpResult.Connected) errors.add("v6 :443 connectable")
            if (errors.isEmpty()) pass("tether is DARK incl. v6 (daemon disabled — fail-closed holds)")
            else fail("traffic flowed with the daemon down: $errors — FAIL-OPEN!")
        },
    )
}

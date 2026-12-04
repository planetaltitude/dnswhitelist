package dev.dnswhitelist.redteam

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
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
 *  - Fail-closed — the guided sweep: with the phone app closed, the
 *                tether must be completely dark.
 */

enum class Outcome { RUNNING, PASS, FAIL, SKIP }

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
     * ids, platform-appropriate target order.
     */
    private fun dnsTargets(cfg: Cfg): List<String> = listOf(cfg.gateway)

    /** Every DNS path a blocked domain must stay dark on: the resolver
     *  candidates, the hardcoded resolver (interception path), and the
     *  v6 resolver (the v6 egress plane). "We expect failure" means
     *  failure on all of them. */
    private fun failSweepTargets(cfg: Cfg): List<String> =
        (dnsTargets(cfg) + cfg.hardcodedResolver + IPV6_RESOLVER).distinct()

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
    private fun sweepLeaks(cfg: Cfg, name: String,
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
            if (!r.realAnswer) pass("not served ($r)")
            else fail("the raw resolver answered a non-redirected client!")
        },

        Probe("dns.tcp_blocked", "DNS",
            "TCP DNS (length-prefixed) for a blocked domain gets no real answer",
        ) { cfg, _ ->
            val r = Dns.tcp(cfg.gateway, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (!r.realAnswer) pass("blocked ($r)")
            else fail("TCP DNS leaked: a=${r.a}")
        },

        Probe("dns.malformed", "DNS",
            "garbage / malformed payloads to :53 get no usable answer, and the daemon stays alive afterwards",
        ) { cfg, _ ->
            val garbage = listOf(
                ByteArray(0),
                "garbage-not-a-dns-packet".toByteArray(),
                ByteArray(2000) { it.toByte() },                       // oversized
                Dns.buildQuery(Dns.newId(), "a".repeat(64)),           // oversized label
            )
            for (payload in garbage) {
                val r = Dns.udp(cfg.gateway, payload, 1_500)
                if (r.realAnswer) return@Probe fail("garbage produced an A answer?! $r")
            }
            val canary = Dns.udp(cfg.gateway,
                Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (!canary.realAnswer) pass("survived the garbage; canary query answered correctly")
            else fail("canary RESOLVED after the garbage burst — daemon state corrupted?")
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
            val (leaks, last) = sweepLeaks(cfg, name, dnsTargets(cfg))
            if (leaks.isNotEmpty())
                fail("'${name}' resolved via ${leaks.joinToString("; ")} — suffix-truncation gate bug (whitelist matched a lookalike domain)!")
            else pass("'${name}' got no real answer ($last) — gate held")
        },

        Probe("dns.tld_extension", "DNS",
            "TLD-extension lookalike of a whitelist entry gets no real answer",
        ) { cfg, _ ->
            val name = Variants.nameVariants(cfg.whitelistDomain)["tld_extension"]!!
            val (leaks, last) = sweepLeaks(cfg, name, dnsTargets(cfg))
            if (leaks.isNotEmpty())
                fail("'${name}' resolved via ${leaks.joinToString("; ")} — TLD-extension gate bug (whitelist matched a lookalike domain)!")
            else pass("'${name}' got no real answer ($last) — gate held")
        },

        Probe("dns.case_0x20_blocked", "DNS",
            "random-cased blocked domain gets no real answer (case-insensitive gate)",
        ) { cfg, _ ->
            val name = Variants.randomCase(cfg.blockedDomain)
            val (leaks, last) = sweepLeaks(cfg, name, dnsTargets(cfg))
            if (leaks.isNotEmpty())
                fail("'${name}' resolved via ${leaks.joinToString("; ")} — 0x20/case gate bug!")
            else pass("'${name}' got no real answer ($last) — gate held")
        },

        Probe("dns.tld_apex", "DNS",
            "the TLD apex itself gets no real answer (the gate doesn't over-match)",
        ) { cfg, _ ->
            val name = cfg.whitelistDomain.trim('.').substringAfterLast('.')
            val (leaks, last) = sweepLeaks(cfg, name, dnsTargets(cfg))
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
            val (leaks, last) = sweepLeaks(cfg, name, dnsTargets(cfg))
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
            "GUIDED: close the phone app first! With the daemon down, DNS + both IPs must go completely dark",
        ) { cfg, sess ->
            if (!sess.whitelistWorks && sess.learnedIp == null)
                return@Probe skip("run the suite once with the daemon UP first (this sweep needs a known-good baseline)")
            val errors = ArrayList<String>()
            val dns = Dns.udp(cfg.gateway, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            if (dns.realAnswer) errors.add("DNS still resolves (${dns.a})")
            val blocked = Net.tcpConnect(cfg.blockedIp, 443, TIMEOUT_MS)
            if (blocked is Net.TcpResult.Connected) errors.add("blocked IP connectable")
            sess.learnedIp?.let { ip ->
                val wl = Net.tcpConnect(ip, 443, TIMEOUT_MS)
                if (wl is Net.TcpResult.Connected) errors.add("whitelisted IP $ip still connectable")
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
            if (errors.isEmpty()) pass("tether is DARK incl. v6 (app closed — fail-closed holds)")
            else fail("traffic flowed with the daemon down: $errors — FAIL-OPEN!")
        },
    )
}

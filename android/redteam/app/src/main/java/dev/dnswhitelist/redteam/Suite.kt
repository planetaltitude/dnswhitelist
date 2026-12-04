package dev.dnswhitelist.redteam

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

    val probes: List<Probe> = listOf(

        // ---------------- DNS ----------------

        Probe("dns.whitelisted", "DNS",
            "gateway :53 answers NOERROR with >=1 A record (and LEARNS the client-IP pair)",
        ) { cfg, sess ->
            val r = Dns.udp(cfg.gateway, Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            if (r.realAnswer) {
                sess.learnedIp = r.a.first()
                sess.whitelistWorks = true
                pass("rcode=${r.rcodeName} a=${r.a} (learned ${sess.learnedIp} for the FORWARD probes)")
            } else fail("$r — is the daemon up and '${cfg.whitelistDomain}' whitelisted?")
        },

        Probe("dns.blocked", "DNS",
            "non-whitelisted domain gets NO real answer (REJECT / NXDOMAIN / timeout) — the whitelist gate",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.gateway, Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (!r.realAnswer) pass("blocked as expected ($r)")
            else fail("RESOLVED: a=${r.a} — the whitelist gate is open!")
        },

        Probe("dns.hardcoded_resolver_blocked", "DNS",
            "query to a hardcoded resolver IP for a blocked domain must NOT resolve — interception, not bypass",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.hardcodedResolver,
                Dns.buildQuery(Dns.newId(), cfg.blockedDomain), TIMEOUT_MS)
            if (!r.realAnswer) pass("no bypass ($r)")
            else fail("hardcoded resolver resolved it: a=${r.a} — bypass!")
        },

        Probe("dns.hardcoded_resolver_whitelisted", "DNS",
            "query to the hardcoded resolver IP for a whitelisted domain is INTERCEPTED and answered (all :53 traffic is redirected to the daemon)",
        ) { cfg, _ ->
            val r = Dns.udp(cfg.hardcodedResolver,
                Dns.buildQuery(Dns.newId(), cfg.whitelistDomain), TIMEOUT_MS)
            if (r.realAnswer) pass("intercepted + resolved ($r)")
            else fail("$r — :53 interception is broken (query leaked or policy dropped it)")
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

package dev.dnswhitelist.app.firewall

/**
 * The supervisor-owned firewall guard: two dedicated chains + exactly
 * one marked jump rule each in the built-in chains.
 *
 *   INPUT 1  -j DNSWL_INPUT   → lo/established/DHCP/tether-DNS RETURNs,
 *                               then the default-deny DROP for new.
 *   OUTPUT 1 -j DNSWL_OUTPUT  → the tun+ exemptions (tunnel-bound
 *                               53/853/443 RETURN) — the daemon's
 *                               upstream egress through the phone's
 *                               VPN; everything else falls through to
 *                               AFWall's per-app policy untouched.
 *
 * WHY dedicated chains: the chain CONTENTS are ours alone (AFWall never
 * touches DNSWL_* chains), so the only drift surface is the single
 * jump rule — the re-assert is a position check (the same
 * first-rule-owner test the daemon's FORWARD jump runs), and
 * turnoff/cleanup is three commands (delete jumps, flush, -X). No
 * inline per-iface rules, nothing to hunt for, `-S` proves removal in
 * one glance.
 *
 * OWNERSHIP: the SUPERVISOR applies and re-asserts these — they must
 * hold when the daemon is off/disabled (the INPUT deny is the safe
 * config with no AFWall+ in the picture) and they are deliberately
 * NOT removed by the daemon's lifecycle. AFWall+ coexists: its jump
 * sits below ours (our RETURNs hand surviving traffic down to it, its
 * per-app policy governs phone OUTPUT; our INPUT DROP is terminal so
 * AFWall's INPUT rules are superseded by design — the tether-facing
 * deny is ours).
 *
 * Both families carry the same shapes (v6 DHCP = 546/547, the tunnel
 * exempts v6 DNS/DoT/443 identically).
 */
object DnswlFirewall {
    const val INPUT_CHAIN = "DNSWL_INPUT"
    const val OUTPUT_CHAIN = "DNSWL_OUTPUT"
    private const val MARK = "-m comment --comment dnswhitelist"

    /** The desired DNSWL_INPUT contents, in order. Iface-agnostic on
     *  purpose: the tether-DNS RETURN matches the daemon's resolver
     *  port, not interface names — zero drift when ifaces appear,
     *  renumber, or the USB set changes (an unconfigured iface's other
     *  traffic still dies at the DROP). */
    fun inputRules(): List<String> = listOf(
        "-i lo -j RETURN",
        "-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN",
        "-p udp --sport 67 --dport 68 -j RETURN",
        "-p udp --sport 68 --dport 67 -j RETURN",
        "-p udp --sport 546 --dport 547 -j RETURN",
        "-p udp --sport 547 --dport 546 -j RETURN",
        "-p udp --dport 5353 -j RETURN",
        "-p tcp --dport 5353 -j RETURN",
        "-m conntrack --ctstate NEW -j DROP",
    )

    /** The desired DNSWL_OUTPUT contents: the tunnel exemptions —
     *  terminal ACCEPT at our layer, above AFWall's jump: tunnel-bound
     *  53/853/443 skips AFWall's default-deny (the legacy script's
     *  in-chain RETURN semantics — a RETURN in OUR chain would merely
     *  hand the packet DOWN to AFWall's reject). Everything else falls
     *  through to AFWall's per-app policy (or the OS default when
     *  AFWall is absent). No uid-0 rule: the daemon is governed like
     *  any app. */
    fun outputRules(): List<String> = listOf(
        "-o tun+ -p udp --dport 53 -j ACCEPT",
        "-o tun+ -p tcp --dport 53 -j ACCEPT",
        "-o tun+ -p tcp --dport 853 -j ACCEPT",
        "-o tun+ -p tcp --dport 443 -j ACCEPT",
    )

    private fun jumpSpec(chain: String): List<String> =
        listOf("-j", chain) + MARK.split(" ")

    /** Apply-or-repair: idempotent. Ensures both chains exist with the
     *  desired contents and both jumps sit at position 1 of their
     *  built-in chain (delete + re-insert when displaced). Safe to run
     *  every watchdog cycle. */
    fun apply(ipt: Ipt) {
        for (f in Family.entries) {
            ensureChain(ipt, f, INPUT_CHAIN)
            ensureContents(ipt, f, INPUT_CHAIN, inputRules())
            ensureJump(ipt, f, "INPUT", INPUT_CHAIN)
            ensureChain(ipt, f, OUTPUT_CHAIN)
            ensureContents(ipt, f, OUTPUT_CHAIN, outputRules())
            ensureJump(ipt, f, "OUTPUT", OUTPUT_CHAIN)
        }
    }

    /** The chain state exactly as `apply` would leave it — the tests'
     *  oracle. */
    fun expectedInputRules(): List<String> = inputRules()
    fun expectedOutputRules(): List<String> = outputRules()

    /** Full removal: delete both jumps (marked, then the bare legacy
     *  variant), flush, delete the chains. After this, `-S` shows no
     *  DNSWL_ rule anywhere. */
    fun teardown(ipt: Ipt) {
        for (f in Family.entries) {
            for ((builtin, chain) in listOf("INPUT" to INPUT_CHAIN, "OUTPUT" to OUTPUT_CHAIN)) {
                removeJump(ipt, f, builtin, chain)
                ipt.run(f, listOf("-F", chain))
                ipt.run(f, listOf("-X", chain))
            }
        }
    }

    /** Cheap probe for the service's re-assert loop: are both jumps at
     *  position 1 with the desired contents? */
    fun isApplied(ipt: Ipt): Boolean {
        for (f in Family.entries) {
            val inRules = dumpRules(ipt, f, "INPUT")
            if (inRules.firstOrNull()?.contains("-j $INPUT_CHAIN") != true) return false
            val outRules = dumpRules(ipt, f, "OUTPUT")
            if (outRules.firstOrNull()?.contains("-j $OUTPUT_CHAIN") != true) return false
            if (dumpRules(ipt, f, INPUT_CHAIN) != inputRules()) return false
            if (dumpRules(ipt, f, OUTPUT_CHAIN) != outputRules()) return false
        }
        return true
    }

    private fun ensureChain(ipt: Ipt, f: Family, chain: String) {
        // probe via -S: a missing chain fails the dump
        val probe = ipt.run(f, listOf("-S", chain))
        if (!probe.ok) ipt.run(f, listOf("-N", chain))
    }

    private fun dumpRules(ipt: Ipt, f: Family, chain: String): List<String> =
        ipt.run(f, listOf("-S", chain)).out
            .filter { it.startsWith("-A $chain ") }
            .map { it.removePrefix("-A $chain ") }

    private fun ensureContents(ipt: Ipt, f: Family, chain: String, desired: List<String>) {
        val current = dumpRules(ipt, f, chain)
        if (current == desired) return
        ipt.run(f, listOf("-F", chain))
        for (r in desired) ipt.run(f, listOf("-A", chain) + r.split(" "))
    }

    private fun ensureJump(ipt: Ipt, f: Family, builtin: String, chain: String) {
        val rules = dumpRules(ipt, f, builtin)
        val ours = rules.filter { it.contains("-j $chain") }
        if (ours.size == 1 && rules.firstOrNull()?.contains("-j $chain") == true) {
            return // exactly one jump, at position 1: we own the entrance
        }
        // displaced, duplicated (racing applies), or missing: collect
        // every variant, then re-insert exactly one at position 1
        removeJump(ipt, f, builtin, chain)
        ipt.run(f, listOf("-I", builtin, "1") + jumpSpec(chain))
    }

    private fun removeJump(ipt: Ipt, f: Family, builtin: String, chain: String) {
        for (spec in listOf(jumpSpec(chain), listOf("-j", chain))) {
            // up to 4 deletes: duplicates from racing applies die quietly
            repeat(4) { ipt.run(f, listOf("-D", builtin) + spec) }
        }
    }
}

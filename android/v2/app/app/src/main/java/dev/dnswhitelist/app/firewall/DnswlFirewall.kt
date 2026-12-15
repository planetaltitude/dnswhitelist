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

    const val FWD_CONFINE_CHAIN = "DNSWL_FWD_CONFINE"
    /** The daemon's whitelist jump (the Rust builders' default chain
     *  name — the confinement seats itself directly below it). */
    const val WHITELIST_JUMP_CHAIN = "WHITELIST"

    /**
     * The tether confinement contents: the tethered clients may only
     * egress via the VPN interface — in BOTH switch states. The
     * client↔client posture STRICTLY follows the AP-isolate toggle,
     * with ONE exception: an intended-on daemon that DIED tightens the
     * confinement regardless of the toggle (the fail-safe — the
     * persisting whitelist early-RETURNs hand client↔client packets
     * back to FORWARD, where the tightened confinement drops them, as
     * with all other traffic).
     *
     *   !apIsolate && (daemonRunning || !flagOn) → the loose form
     *     (tether↔tether RETURNs present — P2P flows, never
     *     whitelist-gated);
     *   otherwise → the tight form (client↔client dropped): AP-isolate
     *     ON, or the deliberate-off's strict confinement, or the
     *     crash fail-safe (the flag ON with the daemon dead).
     */
    fun confinementRules(
        flagOn: Boolean,
        daemonRunning: Boolean,
        apIsolate: Boolean,
        tetherIfaces: List<String>,
    ): List<String> = buildList {
        add("-o tun+ -j RETURN")
        if (!apIsolate && (daemonRunning || !flagOn)) {
            for (iface in tetherIfaces) add("-o $iface -j RETURN")
        }
        add("-m conntrack --ctstate NEW -j DROP")
    }

    /** The desired guard state for ONE family, as an iptables-restore
     *  stream: the three owned chains declared (create/flush), their
     *  contents in final order, COMMIT. The built-in chains are NOT in
     *  the stream (the restore appends to them — the jumps are separate
     *  ops). */
    fun guardStream(
        family: Family,
        tetherIfaces: List<String>,
        flagOn: Boolean,
        daemonRunning: Boolean,
        apIsolate: Boolean,
    ): String = buildString {
        append("*filter\n")
        for (chain in listOf(INPUT_CHAIN, OUTPUT_CHAIN, FWD_CONFINE_CHAIN)) {
            append(":$chain - [0:0]\n")
        }
        for (r in inputRules()) append("-A $INPUT_CHAIN $r\n")
        for (r in outputRules()) append("-A $OUTPUT_CHAIN $r\n")
        for (r in confinementRules(flagOn, daemonRunning, apIsolate, tetherIfaces)) {
            append("-A $FWD_CONFINE_CHAIN $r\n")
        }
        append("COMMIT\n")
    }

    /** The marked per-iface jumps: `-i <iface> -j DNSWL_FWD_CONFINE`. */
    fun confinementJumps(tetherIfaces: List<String>): List<List<String>> =
        tetherIfaces.map { iface -> listOf("-i", iface, "-j", FWD_CONFINE_CHAIN) + MARK.split(" ") }

    /**
     * The FORWARD confinement: ensure the chain (state-dependent
     * contents) and the per-iface jumps, seated directly BELOW the
     * daemon's whitelist jump (so the whitelist judges first) and above
     * VPN Hotspot's accept-all (so the confinement is real when the
     * daemon is down). When the whitelist jump is absent (daemon down,
     * rules torn down), the jumps seat at position 1. The daemon's
     * AP-isolate guard churns around position 2 — presence-checked by
     * the daemon, so no war.
     */


    private fun tetherIfaceOf(tokens: List<String>): String {
        val i = tokens.indexOf("-i")
        return if (i >= 0 && i + 1 < tokens.size) tokens[i + 1] else "?"
    }

    private fun jumpSpec(chain: String): List<String> =
        listOf("-j", chain) + MARK.split(" ")

    /** Apply-or-repair: idempotent. Ensures both chains exist with the
     *  desired contents and both jumps sit at position 1 of their
     *  built-in chain (delete + re-insert when displaced), plus the
     *  FORWARD confinement (state-dependent contents + the per-iface
     *  jumps seated below the daemon's whitelist jump). Safe to run
     *  every watchdog cycle.
     *
     * `tetherIfaces` = the CONFIGURED tether interface set (the signed
     * config's candidates, from the app's own knowledge — wlan1/eth0
     * plus usb0/rndis0 when the USB toggle is on). `daemonRunning` =
     * the supervisor's live daemon state (drives the confinement's
     * strictness). */
    fun apply(
        ipt: Ipt,
        tetherIfaces: List<String>,
        flagOn: Boolean,
        daemonRunning: Boolean,
        apIsolate: Boolean,
    ): ApplySummary {
        var restores = 0
        var restoreFailures = 0
        for (f in Family.entries) {
            val r = ipt.run(f, listOf("restore", guardStream(f, tetherIfaces, flagOn, daemonRunning, apIsolate)))
            restores++
            if (!r.ok) restoreFailures++
        }
        var jumpRepairs = 0
        var repairFailures = 0
        for (f in Family.entries) {
            val dump = ipt.run(f, listOf("save")).out.joinToString("\n")
            repairJump(ipt, f, "INPUT", INPUT_CHAIN, dump)?.let { s ->
                jumpRepairs += s.first
                repairFailures += s.second
            }
            repairJump(ipt, f, "OUTPUT", OUTPUT_CHAIN, dump)?.let { s ->
                jumpRepairs += s.first
                repairFailures += s.second
            }
            repairConfinementJumps(ipt, f, tetherIfaces, flagOn, daemonRunning, apIsolate, dump)?.let { s ->
                jumpRepairs += s.first
                repairFailures += s.second
            }
        }
        return ApplySummary(restores, restoreFailures, jumpRepairs, repairFailures)
    }

    /** One lifecycle pass's outcome — the caller logs it; every
     *  firewall action visible in daemon.log (the RC1 diagnosis's
     *  lesson: silent firewall failures are undiagnosable). */
    data class ApplySummary(
        val restores: Int,
        val restoreFailures: Int,
        val jumpRepairs: Int,
        val repairFailures: Int,
    ) {
        fun describe(): String =
            "restores=$restores (failed $restoreFailures), jump repairs=$jumpRepairs (failed $repairFailures)"
    }


    /** The jump repair: the jump must be the FIRST -A rule of the
     *  built-in chain (the forward_jump_owner discipline); displaced or
     *  missing → delete every variant + re-insert at position 1. */
    private fun repairJump(
        ipt: Ipt,
        f: Family,
        builtin: String,
        chain: String,
        dump: String,
    ): Pair<Int, Int> {
        val forward = dump.lines()
            .filter { it.startsWith("-A $builtin ") }
            .map { it.removePrefix("-A $builtin ") }
        val ours = forward.filter { it.contains("-j $chain") }
        val firstIsOurs = forward.firstOrNull()?.contains("-j $chain") == true
        // exactly one, at the top: done. Otherwise (displaced, missing,
        // or duplicated): delete every variant + re-insert at position 1
        if (ours.size == 1 && firstIsOurs) return 0 to 0
        var attempted = 0
        var failed = 0
        for (spec in ours) {
            attempted++
            if (!ipt.run(f, listOf("-D", builtin) + spec.split(" ")).ok) failed++
        }
        // the bare-variant sweep is best-effort (it only fires when the
        // exact-spec deletes above missed something, e.g. a mark-less
        // residue) — its "no such rule" failure is the NORMAL fresh
        // case, never a repair failure
        ipt.run(f, listOf("-D", builtin, "-j", chain))
        attempted++
        if (!ipt.run(f, listOf("-I", builtin, "1", "-j", chain) + MARK.split(" ")).ok) failed++
        return attempted to failed
    }

    /** The confinement jumps' repair: the jumps must sit exactly below
     *  the daemon's whitelist jump (above VPN Hotspot's accept-all) —
     *  displaced/mis-populated → delete every variant + re-seat. */
    private fun repairConfinementJumps(
        ipt: Ipt,
        f: Family,
        tetherIfaces: List<String>,
        flagOn: Boolean,
        daemonRunning: Boolean,
        apIsolate: Boolean,
        dump: String,
    ): Pair<Int, Int> {
        val forward = dump.lines()
            .filter { it.startsWith("-A FORWARD ") }
            .map { it.removePrefix("-A FORWARD ") }
        val wlIdx = forward.indexOfFirst { it.contains("-j $WHITELIST_JUMP_CHAIN") }
        val seatIdx = if (wlIdx >= 0) wlIdx + 1 else 0
        val desired = confinementJumps(tetherIfaces).map { it.joinToString(" ") }
        val current = forward.filter { it.contains("-j $FWD_CONFINE_CHAIN") }
        if (current.size == desired.size &&
            forward.drop(seatIdx).take(current.size) == desired
        ) return 0 to 0
        var attempted = 0
        var failed = 0
        for (spec in current) {
            attempted++
            if (!ipt.run(f, listOf("-D", "FORWARD") + spec.split(" ")).ok) failed++
        }
        var insertAt = seatIdx + 1
        for (iface in tetherIfaces) {
            attempted++
            val cmd = listOf("-I", "FORWARD", insertAt.toString(), "-i", iface, "-j", FWD_CONFINE_CHAIN) +
                MARK.split(" ")
            if (!ipt.run(f, cmd).ok) failed++
            insertAt++
        }
        return attempted to failed
    }

    /** The shape-test convenience: the base rules without the
     *  confinement (no tether ifaces, flag on, daemon running, isolate
     *  off). */
    fun apply(ipt: Ipt) = apply(ipt, emptyList(), flagOn = true, daemonRunning = true, apIsolate = false)

    /** The chain state exactly as `apply` would leave it — the tests'
     *  oracle. */
    fun expectedInputRules(): List<String> = inputRules()
    fun expectedOutputRules(): List<String> = outputRules()

    /** Full removal: delete all jumps (marked, then the bare legacy
     *  variant), flush, delete the chains — the built-in INPUT/OUTPUT
     *  jumps and the FORWARD confinement jumps. After this, `-S` shows
     *  no DNSWL_ rule anywhere. */
    fun teardown(ipt: Ipt) {
        for (f in Family.entries) {
            for ((builtin, chain) in listOf("INPUT" to INPUT_CHAIN, "OUTPUT" to OUTPUT_CHAIN)) {
                removeJump(ipt, f, builtin, chain)
                ipt.run(f, listOf("-F", chain))
                ipt.run(f, listOf("-X", chain))
            }
            for (iface in setOf("wlan1", "eth0", "usb0", "rndis0")) {
                ipt.run(f, listOf("-D", "FORWARD", "-i", iface, "-j", FWD_CONFINE_CHAIN))
                ipt.run(f, listOf("-D", "FORWARD", "-i", iface, "-j", FWD_CONFINE_CHAIN) + MARK.split(" "))
            }
            ipt.run(f, listOf("-F", FWD_CONFINE_CHAIN))
            ipt.run(f, listOf("-X", FWD_CONFINE_CHAIN))
        }
    }

    /** Cheap probe for the service's re-assert loop: are both jumps at
     *  position 1 with the desired contents? */
    /** Cheap probe for the service's re-assert loop: are both jumps at
     *  position 1, the contents exact, AND the confinement seated
     *  (state-dependent contents + the per-iface jumps)? */
    fun isApplied(
        ipt: Ipt,
        tetherIfaces: List<String>,
        flagOn: Boolean,
        daemonRunning: Boolean,
        apIsolate: Boolean,
    ): Boolean {
        for (f in Family.entries) {
            // ONE save-dump per family: the whole check from a single
            // round-trip. FOUR surfaces: the owned chains' contents, the
            // built-in INPUT/OUTPUT's first-rule ownership (the AFWall
            // displacement is INVISIBLE to the owned-chain checks — the
            // save-rewrite's first draft missed the built-ins entirely),
            // and the FORWARD's confinement seat.
            val dump = ipt.run(f, listOf("save")).out.joinToString("\n")

            fun ownedRules(chain: String): List<String> = dump.lines()
                .filter { it.startsWith("-A $chain ") }
                .map { it.removePrefix("-A $chain ") }

            if (ownedRules(INPUT_CHAIN) != inputRules()) return false
            if (ownedRules(OUTPUT_CHAIN) != outputRules()) return false
            if (ownedRules(FWD_CONFINE_CHAIN) !=
                confinementRules(flagOn, daemonRunning, apIsolate, tetherIfaces)
            ) return false

            // the built-in INPUT/OUTPUT: our jump must be the FIRST rule
            val builtInInput = dump.lines()
                .filter { it.startsWith("-A INPUT ") }
                .map { it.removePrefix("-A INPUT ") }
            if (builtInInput.firstOrNull()?.contains("-j $INPUT_CHAIN") != true) return false
            val builtInOutput = dump.lines()
                .filter { it.startsWith("-A OUTPUT ") }
                .map { it.removePrefix("-A OUTPUT ") }
            if (builtInOutput.firstOrNull()?.contains("-j $OUTPUT_CHAIN") != true) return false

            // the FORWARD's confinement seat: below the daemon's
            // whitelist jump, above VPN Hotspot's accept
            val builtInForward = dump.lines()
                .filter { it.startsWith("-A FORWARD ") }
                .map { it.removePrefix("-A FORWARD ") }
            val wlIdx = builtInForward.indexOfFirst { it.contains("-j $WHITELIST_JUMP_CHAIN") }
            val seatIdx = if (wlIdx >= 0) wlIdx + 1 else 0
            val desired = confinementJumps(tetherIfaces).map { it.joinToString(" ") }
            if (builtInForward.drop(seatIdx).take(desired.size) != desired) return false
        }
        return true
    }

    /** The no-confinement overload for the legacy tests/paths. */
    fun isApplied(ipt: Ipt): Boolean =
        isApplied(ipt, emptyList(), flagOn = true, daemonRunning = true, apIsolate = false)



    private fun removeJump(ipt: Ipt, f: Family, builtin: String, chain: String) {
        for (spec in listOf(jumpSpec(chain), listOf("-j", chain))) {
            // up to 4 deletes: duplicates from racing applies die quietly
            repeat(4) { ipt.run(f, listOf("-D", builtin) + spec) }
        }
    }
}

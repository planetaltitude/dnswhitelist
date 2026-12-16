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

    /** The desired DNSWL_INPUT contents. State-shaped by the SIGNED
     *  toggle (flagOn — NOT the process liveness: a crash with intent-ON
     *  keeps the strict shape, fail-closed, DNS visibly dead; a
     *  deliberate OFF flips to the restore shape):
     *  - flagOn (the daemon carries it): the strict — the clients' DNS
     *    = our :5353 resolver only; everything else NEW-dropped.
     *  - !flagOn (the deliberate OFF): the restore — the clients' DNS
     *    reaches netd's proxy. netd DNATs the clients' :53 to its own
     *    local proxy port (an ephemeral port, re-bound per session), so
     *    a post-NAT port match can never work — the match is on the
     *    CONNTRACK ORIGINAL port (--ctorigdstport 53), per configured
     *    tether interface. The NEW→DROP lockdown kept: no
     *    tether-iface RETURNs — the clients reach the phone for
     *    DNS/DHCP only, in both modes.
     *  The daemon-running case = flagOn by definition (the daemon only
     *  runs when enabled). */
    fun inputRules(flagOn: Boolean, configuredIfaces: List<String>): List<String> = buildList {
        add("-i lo -j RETURN")
        add("-m conntrack --ctstate ESTABLISHED,RELATED -j RETURN")
        add("-p udp --sport 67 --dport 68 -j RETURN")
        add("-p udp --sport 68 --dport 67 -j RETURN")
        add("-p udp --sport 546 --dport 547 -j RETURN")
        add("-p udp --sport 547 --dport 546 -j RETURN")
        if (flagOn) {
            // the daemon's resolver: the whitelist-only DNS
            add("-p udp --dport 5353 -j RETURN")
            add("-p tcp --dport 5353 -j RETURN")
        } else {
            // the deliberate OFF: netd's proxy DNS. The clients' :53 is
            // DNAT'd by netd to its local proxy port before INPUT — the
            // match is the conntrack ORIGINAL port (the pre-NAT :53),
            // scoped to each configured tether iface.
            for (iface in configuredIfaces) {
                add("-i $iface -m conntrack --ctorigdstport 53 -j RETURN")
            }
        }
        add("-m conntrack --ctstate NEW -j DROP")
    }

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
     *     (tether↔tether RETURNs for the CONFIGURED ifaces — P2P
     *     flows, never whitelist-gated);
     *   otherwise → the tight form (client↔client dropped): AP-isolate
     *     ON, or the deliberate-off's strict confinement, or the
     *     crash fail-safe (the flag ON with the daemon dead).
     *
     * Row E: the passthrough is a CONFIGURED privilege — the
     * unconfigured USB candidates keep their always-present jump but
     * get no RETURN, so a plugged-but-unconfigured iface is locked
     * down (its packets die at the terminal DROP) even in the loose
     * form.
     */
    fun confinementRules(
        flagOn: Boolean,
        daemonRunning: Boolean,
        apIsolate: Boolean,
        configuredIfaces: List<String>,
    ): List<String> = buildList {
        // Row E, total lockdown: an UNCONFIGURED candidate iface's jump
        // still exists (the set is constant), and its DROP comes FIRST
        // in the chain — before the tun RETURN — so a plugged-but-
        // unconfigured usb0/rndis0/ncm0 gets NOTHING (not even
        // tunnel-bound traffic). The -i scoping keeps the rule inert
        // for every other iface entering this shared chain.
        for (iface in dev.dnswhitelist.app.store.DeviceStore.CANDIDATE_TETHER_INTERFACES) {
            if (iface !in configuredIfaces) add("-i $iface -j DROP")
        }
        add("-o tun+ -j RETURN")
        if (!apIsolate && (daemonRunning || !flagOn)) {
            for (iface in configuredIfaces) add("-o $iface -j RETURN")
        }
        // UNCONDITIONAL terminal DROP (not --ctstate NEW): a NEW-only
        // tail lets pre-existing ESTABLISHED conntrack entries ride
        // straight through the lockdown (the RC3 field report: a
        // toggle-off USB client stayed fully open on its old flows).
        // The RETURNs above already cover everything legitimate.
        add("-j DROP")
    }

    /** The desired guard state for ONE family, as an iptables-restore
     *  stream: the three owned chains declared (create/flush), their
     *  contents in final order, COMMIT. The built-in chains are NOT in
     *  the stream (the jumps are separate ops). The contents are
     *  IDENTICAL for both families — the same stream is restored into
     *  filter v4 and v6. Restored with `--noflush` semantics: the
     *  daemon's WHITELIST machinery, AFWall's chains, and netd's are
     *  never touched (the RC3 field failure was this exact wipe). */
    fun guardStream(
        configuredIfaces: List<String>,
        flagOn: Boolean,
        daemonRunning: Boolean,
        apIsolate: Boolean,
    ): String = buildString {
        append("*filter\n")
        for (chain in listOf(INPUT_CHAIN, OUTPUT_CHAIN, FWD_CONFINE_CHAIN)) {
            append(":$chain - [0:0]\n")
        }
        for (r in inputRules(flagOn, configuredIfaces)) append("-A $INPUT_CHAIN $r\n")
        for (r in outputRules()) append("-A $OUTPUT_CHAIN $r\n")
        for (r in confinementRules(flagOn, daemonRunning, apIsolate, configuredIfaces)) {
            append("-A $FWD_CONFINE_CHAIN $r\n")
        }
        append("COMMIT\n")
    }

    /**
     * The marked per-iface confinement jumps: `-i <iface> -j
     * DNSWL_FWD_CONFINE` for EVERY tether-capable candidate iface —
     * CONSTANT, toggle-independent (row E: an unconfigured USB iface
     * is locked down, never unruled; only the chain's CONTENTS follow
     * the toggle via the configured-iface RETURNs).
     */
    fun confinementJumps(): List<List<String>> =
        dev.dnswhitelist.app.store.DeviceStore.CANDIDATE_TETHER_INTERFACES
            .map { iface -> listOf("-i", iface, "-j", FWD_CONFINE_CHAIN) + MARK.split(" ") }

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

    /** Apply-or-repair: idempotent. Ensures the three chains exist with
     *  the desired contents and both built-in jumps sit at position 1
     *  (delete + re-insert when displaced), plus the FORWARD confinement
     *  (state-dependent contents + the per-candidate jumps seated below
     *  the daemon's whitelist jump). Safe to run every watchdog cycle.
     *
     * `configuredIfaces` = the toggle-derived tether set (the signed
     * config's list — wlan1/eth0 plus usb0/rndis0/ncm0 when the USB
     * toggle is on); it drives the confinement CONTENTS only — the
     * jumps are the constant candidate set. `daemonRunning` = the
     * supervisor's live daemon state (drives the confinement's
     * strictness). The restore is `--noflush`: only the three declared
     * chains change; the daemon's machinery and every foreign chain
     * survive (the RC3 field failure was a whole-table wipe). */
    fun apply(
        ipt: Ipt,
        configuredIfaces: List<String>,
        flagOn: Boolean,
        daemonRunning: Boolean,
        apIsolate: Boolean,
    ): ApplySummary {
        var restores = 0
        var restoreFailures = 0
        for (f in Family.entries) {
            val r = ipt.restore(f, guardStream(configuredIfaces, flagOn, daemonRunning, apIsolate))
            restores++
            if (!r.ok) restoreFailures++
        }
        var jumpRepairs = 0
        var repairFailures = 0
        for (f in Family.entries) {
            val dump = ipt.run(f, listOf("save")).out.joinToString("\n")
            val input = repairJump(ipt, f, "INPUT", INPUT_CHAIN, dump)
            val output = repairJump(ipt, f, "OUTPUT", OUTPUT_CHAIN, dump)
            val confine = repairConfinementJumps(ipt, f, dump)
            jumpRepairs += input.first + output.first + confine.first
            repairFailures += input.second + output.second + confine.second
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
        /** Every failed operation across the pass — the log tag and
         *  the caller's alarm condition. */
        val failures: Int get() = restoreFailures + repairFailures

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
     *  displaced/mis-populated → delete every variant + re-seat. The
     *  STATE-dependent part (the chain's contents) is the restore
     *  stream's job; only the seat is repaired here. */
    private fun repairConfinementJumps(
        ipt: Ipt,
        f: Family,
        dump: String,
    ): Pair<Int, Int> {
        val forward = dump.lines()
            .filter { it.startsWith("-A FORWARD ") }
            .map { it.removePrefix("-A FORWARD ") }
        val wlIdx = forward.indexOfFirst { it.contains("-j $WHITELIST_JUMP_CHAIN") }
        val seatIdx = if (wlIdx >= 0) wlIdx + 1 else 0
        val desired = confinementJumps().map { it.joinToString(" ") }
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
        for (jump in confinementJumps()) {
            attempted++
            val cmd = listOf("-I", "FORWARD", insertAt.toString()) + jump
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
    fun expectedInputRules(flagOn: Boolean, configuredIfaces: List<String>): List<String> =
        inputRules(flagOn, configuredIfaces)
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
            for (iface in dev.dnswhitelist.app.store.DeviceStore.CANDIDATE_TETHER_INTERFACES) {
                ipt.run(f, listOf("-D", "FORWARD", "-i", iface, "-j", FWD_CONFINE_CHAIN))
                ipt.run(f, listOf("-D", "FORWARD", "-i", iface, "-j", FWD_CONFINE_CHAIN) + MARK.split(" "))
            }
            ipt.run(f, listOf("-F", FWD_CONFINE_CHAIN))
            ipt.run(f, listOf("-X", FWD_CONFINE_CHAIN))
        }
    }

    /** Cheap probe for the service's re-assert loop: are both jumps at
     *  position 1, the contents exact, AND the confinement seated
     *  (state-dependent contents + the per-candidate jumps)? */
    fun isApplied(
        ipt: Ipt,
        configuredIfaces: List<String>,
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

            if (ownedRules(INPUT_CHAIN) != inputRules(flagOn, configuredIfaces)) return false
            if (ownedRules(OUTPUT_CHAIN) != outputRules()) return false
            if (ownedRules(FWD_CONFINE_CHAIN) !=
                confinementRules(flagOn, daemonRunning, apIsolate, configuredIfaces)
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
            // whitelist jump, above VPN Hotspot's accept — and EXACTLY
            // the candidate count: trailing duplicates satisfy the
            // seat check forever (two writers once both seated their
            // own set — ten jumps, every check green); the pass must
            // collapse them
            val builtInForward = dump.lines()
                .filter { it.startsWith("-A FORWARD ") }
                .map { it.removePrefix("-A FORWARD ") }
            val wlIdx = builtInForward.indexOfFirst { it.contains("-j $WHITELIST_JUMP_CHAIN") }
            val seatIdx = if (wlIdx >= 0) wlIdx + 1 else 0
            val desired = confinementJumps().map { it.joinToString(" ") }
            if (builtInForward.count { it.contains("-j $FWD_CONFINE_CHAIN") } != desired.size) return false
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

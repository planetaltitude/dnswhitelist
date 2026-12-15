package dev.dnswhitelist.app.firewall

/**
 * The production [Ipt]: every invocation is one `iptables`/`ip6tables`
 * exec through the supervisor's root shell (libsu's main shell — the
 * same one spawnDaemon uses; no extra privilege session). Failures
 * surface as ok=false with the tool's stderr folded into `out` — the
 * guard's callers gate on `ok` and treat empty outputs as
 * "skip this cycle" (the daemon's run_gated discipline).
 */
class ShellIpt : Ipt {
    override fun run(family: Family, args: List<String>): IptResult {
        val bin = if (family == Family.V4) "iptables" else "ip6tables"
        val cmd = args.joinToString(" ", prefix = "$bin ", postfix = " 2>&1; echo \$?")
        return runCatching {
            parseOutput(com.topjohnwu.superuser.Shell.cmd(cmd).exec().out)
        }.getOrDefault(IptResult.fail("shell unavailable"))
    }

    companion object {
        /** The `; echo $?` sentinel contract: the LAST line of the
         *  output is the exit status — 0 = ok, anything else (including
         *  a missing/non-numeric sentinel, i.e. a dead shell) = failure.
         *  The remaining lines are the command's output, blanks
         *  dropped. Pure for the unit test. */
        fun parseOutput(lines: List<String>): IptResult {
            val last = lines.lastOrNull()?.trim()
            val ok = last == "0" || last?.toIntOrNull() == 0
            return IptResult(ok, lines.dropLast(1).filter { it.isNotBlank() })
        }
    }
}

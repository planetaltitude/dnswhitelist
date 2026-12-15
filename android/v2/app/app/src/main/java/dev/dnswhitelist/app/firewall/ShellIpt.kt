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
            val res = com.topjohnwu.superuser.Shell.cmd(cmd).exec()
            val out = res.out
            val last = out.lastOrNull()?.trim()
            if (last == "0" || last?.toIntOrNull() == 0) {
                IptResult(true, out.dropLast(1).filter { it.isNotBlank() })
            } else {
                IptResult(false, out.dropLast(1).filter { it.isNotBlank() })
            }
        }.getOrDefault(IptResult.fail("shell unavailable"))
    }
}

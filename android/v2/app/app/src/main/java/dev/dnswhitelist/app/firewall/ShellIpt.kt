package dev.dnswhitelist.app.firewall

import com.topjohnwu.superuser.Shell

/**
 * The production [Ipt]: every invocation is one `iptables`/`ip6tables`
 * exec through the supervisor's root shell (libsu's main shell — the
 * same one spawnDaemon uses; no extra privilege session). Failures
 * surface as ok=false with the tool's stderr folded into `out` — the
 * guard's callers gate on `ok` and treat empty outputs as
 * "skip this cycle" (the daemon's run_gated discipline).
 *
 * [restore] feeds the multi-line stream to `iptables-restore` on stdin
 * via a QUOTED heredoc — no temp files, no filesystem state; the
 * single-quoted delimiter means the shell never expands the body. (The
 * pre-rc4 "restore" verb was joined into `iptables restore <stream>`
 * and executed as shell script lines — it never ran a real restore;
 * the DNSWL chains it "applied" never existed on-device.)
 */
class ShellIpt : Ipt {
    override fun run(family: Family, args: List<String>): IptResult {
        val bin = if (family == Family.V4) "iptables" else "ip6tables"
        val cmd = args.joinToString(" ", prefix = "$bin ", postfix = " 2>&1; echo \$?")
        return runCatching {
            parseOutput(Shell.cmd(cmd).exec().out)
        }.getOrDefault(IptResult.fail("shell unavailable"))
    }

    override fun restore(family: Family, stream: String): IptResult {
        val bin = if (family == Family.V4) "iptables-restore" else "ip6tables-restore"
        return runCatching {
            parseOutput(Shell.cmd(restoreCommand(bin, stream)).exec().out)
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

        /**
         * The restore invocation, pure for the unit test: the stream on
         * stdin via a quoted heredoc (inline in the command — no temp
         * files; the quoted delimiter disables all expansion, so the
         * body reaches iptables-restore verbatim); `-w 5` waits on the
         * xtables lock (the daemon's run_restore discipline);
         * `--noflush` preserves every chain the stream does not
         * declare; the sentinel captures the RESTORE's exit status.
         */
        fun restoreCommand(bin: String, stream: String): String =
            "$bin --noflush -w 5 <<'DNSWL_EOF'\n$stream\nDNSWL_EOF\nec=\$?; echo \$ec"
    }
}

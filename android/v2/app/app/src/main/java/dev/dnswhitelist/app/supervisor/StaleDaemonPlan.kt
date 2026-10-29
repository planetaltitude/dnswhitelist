package dev.dnswhitelist.app.supervisor

/**
 * Stateless-start classification (Stage 5): before spawning, every
 * prior daemon must die. The raw inputs are `pgrep -f <name>` (which
 * matches the probing shell itself — proven repeatedly live) plus a
 * /proc/<pid>/exe readlink per pid; the PURE logic here turns that
 * into a kill plan. The service executes it (TERM → bounded wait →
 * KILL), logging each kill to daemon.log.
 */
object StaleDaemonPlan {

    /**
     * @param pgrepLines raw `pgrep -f <marker>` output lines (pids, or
     *   `pid <cmdline>` when -a was used — both tolerated)
     * @param exeFor pid → readlink /proc/<pid>/exe result ("" when the
     *   read failed or the process vanished mid-inventory)
     * @param marker exe basename identifying OUR daemon
     * @param keepAlive pid to spare (the tracked, still-alive daemon)
     * @return pids to kill, ordered (deterministic for tests)
     */
    fun victims(
        pgrepLines: List<String>,
        exeFor: (Int) -> String,
        marker: String,
        keepAlive: Int? = null,
    ): List<Int> {
        return pgrepLines
            .mapNotNull { line -> line.trim().split(Regex("\\s+")).firstOrNull()?.toIntOrNull() }
            .filter { it > 0 }
            .filter { pid -> pid != keepAlive }
            .filter { pid ->
                val exe = exeFor(pid)
                exe.substringAfterLast('/').substringBefore(" (deleted)") == marker
            }
            .distinct()
            .sorted()
    }

    /**
     * The kill schedule for one victim: TERM first (lets the daemon run
     * its own bounded rule teardown), then KILL if still alive after
     * the grace window. Expressed as (signal, waitMsAfter) steps.
     */
    fun killSteps(graceMs: Long): List<Pair<String, Long>> = listOf(
        "TERM" to graceMs,
        "KILL" to 1000L,
    )

    /**
     * Adoption decision: when the service is recreated (START_STICKY
     * revival, notification tap) a fresh instance has daemonPid == null
     * and used to kill the HEALTHY running daemon before respawning —
     * the keep_alive thrash storm (a kill/spawn cycle every ~4s while
     * Android kept restarting the sticky service). Instead, adopt.
     *
     * Pure decision over the same inventory killStaleDaemons() gathers:
     * exactly ONE exe-verified daemon alive → adopt it (return its pid,
     * suppress the kill+respawn). Zero or multiple → no adoption (zero:
     * nothing to adopt, normal spawn; multiple: a previous crash left
     * orphans, the kill sweep is still the right answer).
     *
     * @param daemonPids exe-verified daemon pids (candidates), any order
     * @return the pid to adopt, or null → proceed with kill+spawn
     */
    fun adoptable(daemonPids: List<Int>): Int? {
        val distinct = daemonPids.filter { it > 0 }.distinct()
        return if (distinct.size == 1) distinct[0] else null
    }
}

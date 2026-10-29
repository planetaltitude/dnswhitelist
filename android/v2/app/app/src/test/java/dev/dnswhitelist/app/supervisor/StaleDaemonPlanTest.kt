package dev.dnswhitelist.app.supervisor

import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Stateless-start kill planning (Stage 5): the pure classification from
 * raw pgrep + /proc/<pid>/exe output to a deterministic kill plan.
 * The live bugs these tests pin: pgrep self-matches (the probing shell
 * appeared as a "daemon" all session) and deleted-binary orphans
 * (readlink yields "<path> (deleted)").
 */
class StaleDaemonPlanTest {

    private val MARKER = "libdnsdaemon.so"

    @Test
    fun `only exe-matching pids are victims`() {
        val pgrep = listOf("101", "102", "103")
        val exes = mapOf(
            101 to "/data/app/x/lib/arm64/libdnsdaemon.so",
            102 to "/system/bin/sh", // probe shell self-match
            103 to "",               // vanished mid-inventory
        )
        assertEquals(
            listOf(101),
            StaleDaemonPlan.victims(pgrep, exes::getValue, MARKER),
        )
    }

    @Test
    fun `deleted-binary orphan is a victim`() {
        val pgrep = listOf("31860")
        val exes = mapOf(
            31860 to "/data/app/old==/lib/arm64/libdnsdaemon.so (deleted)",
        )
        assertEquals(
            listOf(31860),
            StaleDaemonPlan.victims(pgrep, exes::getValue, MARKER),
        )
    }

    @Test
    fun `tracked alive pid is spared`() {
        val pgrep = listOf("200", "201")
        val exes = mapOf(
            200 to "/data/app/x/lib/arm64/libdnsdaemon.so",
            201 to "/data/app/y/lib/arm64/libdnsdaemon.so",
        )
        assertEquals(
            listOf(201),
            StaleDaemonPlan.victims(pgrep, exes::getValue, MARKER, keepAlive = 200),
        )
    }

    @Test
    fun `pgrep -a output with cmdlines parses`() {
        val pgrep = listOf(
            "300 /system/bin/sh -c for p in pgrep-self-match",
            "301 libdnsdaemon.so /data/user/0/x/config.json",
        )
        val exes = mapOf(
            300 to "/system/bin/sh",
            301 to "/data/app/x/lib/arm64/libdnsdaemon.so",
        )
        assertEquals(
            listOf(301),
            StaleDaemonPlan.victims(pgrep, exes::getValue, MARKER),
        )
    }

    @Test
    fun `garbage and non-numeric lines ignored`() {
        val pgrep = listOf("", "abc", "  ", "402")
        val exes = mapOf(
            402 to "/data/app/x/lib/arm64/libdnsdaemon.so",
        )
        assertEquals(
            listOf(402),
            StaleDaemonPlan.victims(pgrep, exes::getValue, MARKER),
        )
    }

    @Test
    fun `result is deterministic and deduplicated`() {
        val pgrep = listOf("501", "501", "500")
        val exes = { pid: Int ->
            if (pid == 404) "" else "/x/libdnsdaemon.so"
        }
        assertEquals(
            listOf(500, 501),
            StaleDaemonPlan.victims(pgrep, exes, MARKER),
        )
    }

    @Test
    fun `kill steps are TERM then KILL with grace`() {
        assertEquals(
            listOf("TERM" to 3000L, "KILL" to 1000L),
            StaleDaemonPlan.killSteps(graceMs = 3000),
        )
    }

    @Test
    fun `basename match does not leak to similar names`() {
        val pgrep = listOf("601", "602")
        val exes = mapOf(
            601 to "/system/bin/libdnsdaemon.so.garbage", // suffix impostor
            602 to "/data/app/x/lib/arm64/xlibdnsdaemon.so", // prefix impostor
        )
        // impostors must NOT match: basename equality is exact
        assertEquals(
            emptyList<Int>(),
            StaleDaemonPlan.victims(pgrep, exes::getValue, MARKER),
        )
    }

    @Test
    fun `single daemon is adoptable`() {
        assertEquals(700, StaleDaemonPlan.adoptable(listOf(700)))
    }

    @Test
    fun `no daemon is not adoptable`() {
        assertEquals(null, StaleDaemonPlan.adoptable(emptyList()))
    }

    @Test
    fun `multiple daemons are not adoptable - kill sweep handles orphans`() {
        assertEquals(null, StaleDaemonPlan.adoptable(listOf(700, 701)))
    }

    @Test
    fun `adoptable dedupes and filters non-positive pids`() {
        assertEquals(700, StaleDaemonPlan.adoptable(listOf(700, 700, 0, -1)))
    }
}

package dev.dnswhitelist.app.store

import org.eclipse.jgit.internal.storage.file.FileRepository
import org.eclipse.jgit.revwalk.RevWalk
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * The Stage 5 live-test crash: commit() opened FileRepository on a
 * repoDir with no initialized repo → IOException inside the biometric
 * onSuccess path → import aborted before the handoff publish. The fix
 * inits the repo on first commit; this test reproduces the original
 * condition (fresh dir, plus the leftover empty .git from the crash).
 */
class WhitelistRepoTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun freshRepo(): File {
        val dir = tmp.newFolder("repo")
        // simulate the on-device leftover: an empty .git dir
        File(dir, ".git").mkdirs()
        File(dir, "whitelist.txt").writeText("example.com\n")
        File(dir, "ips_tcp.txt").writeText("")
        File(dir, "ips_udp.txt").writeText("")
        return dir
    }

    @Test
    fun `commit on uninitialized repo does not throw`() {
        val dir = freshRepo()
        WhitelistRepo(dir).commit("v1: import (1 entries)")
        assertTrue(File(dir, ".git/HEAD").exists())
        FileRepository(File(dir, ".git")).use { r ->
            assertTrue(r.resolve("HEAD") != null)
            // repo-local identity: JGit's default ident resolves the
            // hostname (NetworkOnMainThreadException on device)
            assertTrue(r.config.getString("user", null, "name") == "dnswhitelist")
            assertTrue(r.config.getString("user", null, "email") != null)
        }
    }

    @Test
    fun `commit does not require hostname resolution`() {
        // the reflog writer builds its own PersonIdent from config; with
        // the repo-local identity set, no InetAddress lookup happens
        val dir = freshRepo()
        val repo = WhitelistRepo(dir)
        repo.commit("v1: import (1 entries)")
        // reflog must exist and reference the configured ident
        val reflog = File(dir, ".git/logs/HEAD")
        assertTrue(reflog.exists())
        assertTrue(reflog.readText().contains("dnswhitelist <device-local@localhost>"))
    }

    @Test
    fun `parseLegacyFiltered normalizes and tolerates garbage`() {
        val f = File(tmp.newFolder(), "whitelist.txt")
        f.writeText("  B.COM.  \n\n# comment\na.com\nB.com\n")
        assertEquals(setOf("b.com", "a.com"), WhitelistState.parseLegacyFiltered(f, ipFilter = false))
    }

    @Test
    fun `parseLegacyFiltered missing file is empty not crash`() {
        assertEquals(emptySet<String>(), WhitelistState.parseLegacyFiltered(File("/nonexistent/x.txt"), ipFilter = false))
    }

    @Test
    fun `second commit appends history`() {
        val dir = freshRepo()
        val repo = WhitelistRepo(dir)
        repo.commit("v1: import (1 entries)")
        File(dir, "whitelist.txt").writeText("a.com\nb.com\n")
        repo.commit("v2: +b.com (2026-10-27T00:00)")
        FileRepository(File(dir, ".git")).use { r ->
            val walk = RevWalk(r)
            val headId = r.resolve("HEAD")
            val head = walk.parseCommit(headId)
            walk.parseCommit(head.parents[0])
            assertTrue(head.fullMessage.startsWith("v2"))
            assertTrue(head.fullMessage.contains("+b.com"))
        }
    }
}

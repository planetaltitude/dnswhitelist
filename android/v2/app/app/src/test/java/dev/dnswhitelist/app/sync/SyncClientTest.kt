package dev.dnswhitelist.app.sync

import org.eclipse.jgit.api.Git
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

/**
 * The sync repo's commit layer against a LOCAL bare remote (the file
 * transport — no network, no SSH): the scaffold establishes the remote
 * branch, artifacts commit and push, and a rejected (non-fast-forward)
 * push THROWS rather than reporting success. The SSH transport itself is
 * device-only (the Keystore identity cannot exist on the JVM).
 */
class SyncClientTest {

    @get:Rule
    val tmp = TemporaryFolder()

    private fun bareRemote(): File {
        val dir = tmp.newFolder("remote.git")
        Git.init().setBare(true).setDirectory(dir).call().close()
        return dir
    }

    private fun openRemote(remote: File): org.eclipse.jgit.lib.Repository =
        org.eclipse.jgit.storage.file.FileRepositoryBuilder()
            .setGitDir(remote)
            .setBare()
            .build()

    @Test
    fun scaffold_pushesTheSkeleton() {
        val remote = bareRemote()
        val repoDir = tmp.newFolder("sync-repo")
        val client = SyncClient(repoDir)
        client.scaffoldAndPush(remote.toURI().toString())
        // The remote branch exists and carries the scaffold commit
        openRemote(remote).use { repo ->
            val branch = repo.exactRef("refs/heads/main")
                ?: throw AssertionError("the remote branch was not created")
            val walk = org.eclipse.jgit.revwalk.RevWalk(repo)
            val commit = walk.parseCommit(branch.objectId)
            assertEquals("scaffold", commit.shortMessage)
        }
    }

    @Test
    fun pushArtifact_commitsAndPushes() {
        val remote = bareRemote()
        val repoDir = tmp.newFolder("sync-repo")
        val client = SyncClient(repoDir)
        client.scaffoldAndPush(remote.toURI().toString())
        val msg = client.pushArtifact(
            "rulesets", "home-2026.txt", "signed ruleset content".toByteArray(),
            remote.toURI().toString())
        assertEquals("rulesets: home-2026.txt", msg)
        // The pushed tree carries the file
        openRemote(remote).use { repo ->
            val ref = repo.exactRef("refs/heads/main") ?: throw AssertionError("branch missing")
            val walk = org.eclipse.jgit.revwalk.RevWalk(repo)
            val commit = walk.parseCommit(ref.objectId)
            val tree = org.eclipse.jgit.treewalk.TreeWalk.forPath(
                repo, "rulesets/home-2026.txt", commit.tree)
            assertTrue("the pushed tree must carry the artifact", tree != null)
        }
    }

    @Test
    fun rejectedPush_throws() {
        val remote = bareRemote()
        val repoDir = tmp.newFolder("sync-repo")
        val client = SyncClient(repoDir)
        client.scaffoldAndPush(remote.toURI().toString())
        // A SECOND writer advances the remote behind our back
        val rival = tmp.newFolder("rival")
        Git.cloneRepository().setURI(remote.toURI().toString()).setDirectory(rival).call().use { g ->
            File(rival, "rival.txt").writeText("rival push")
            g.add().addFilepattern(".").call()
            g.commit().setMessage("rival").call()
            g.push().call()
        }
        // Our next push is non-fast-forward → must THROW
        try {
            client.pushArtifact("logs", "l.txt", "x".toByteArray(), remote.toURI().toString())
            throw AssertionError("a rejected push must throw, not report success")
        } catch (e: java.io.IOException) {
            assertTrue(e.message!!.contains("push"))
        }
    }
}

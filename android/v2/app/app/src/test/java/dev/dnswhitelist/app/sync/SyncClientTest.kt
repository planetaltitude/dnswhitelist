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
    fun pushArtifact_pullsMergesThenPushes_whenRemoteAhead() {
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
        // our push: pull-merge-push — now SUCCEEDS; the remote carries BOTH
        client.pushArtifact("logs", "l.txt", "x".toByteArray(), remote.toURI().toString())
        openRemote(remote).use { repo ->
            val ref = repo.exactRef("refs/heads/main") ?: throw AssertionError("branch missing")
            val walk = org.eclipse.jgit.revwalk.RevWalk(repo)
            val commit = walk.parseCommit(ref.objectId)
            val rivalTree = org.eclipse.jgit.treewalk.TreeWalk.forPath(repo, "rival.txt", commit.tree)
            assertTrue("the rival's file must survive the merge", rivalTree != null)
            val oursTree = org.eclipse.jgit.treewalk.TreeWalk.forPath(repo, "logs/l.txt", commit.tree)
            assertTrue("our artifact must be pushed", oursTree != null)
        }
    }

    @Test
    fun pushArtifact_remoteEmpty_initializesAndPushes() {
        // a fresh bare remote: no main branch — the push creates it (init)
        val remote = bareRemote()
        val repoDir = tmp.newFolder("sync-repo")
        val client = SyncClient(repoDir)
        client.pushArtifact("logs", "l.txt", "x".toByteArray(), remote.toURI().toString())
        openRemote(remote).use { repo ->
            val ref = repo.exactRef("refs/heads/main")
                ?: throw AssertionError("the push must initialize the remote branch")
            val walk = org.eclipse.jgit.revwalk.RevWalk(repo)
            val commit = walk.parseCommit(ref.objectId)
            val tree = org.eclipse.jgit.treewalk.TreeWalk.forPath(repo, "logs/l.txt", commit.tree)
            assertTrue("the artifact must be in the initialized remote", tree != null)
        }
    }

    @Test
    fun pushArtifact_conflict_oursWins() {
        val remote = bareRemote()
        val repoDir = tmp.newFolder("sync-repo")
        val client = SyncClient(repoDir)
        client.scaffoldAndPush(remote.toURI().toString())
        // a rival writes the SAME filename with different content
        val rival = tmp.newFolder("rival")
        Git.cloneRepository().setURI(remote.toURI().toString()).setDirectory(rival).call().use { g ->
            File(rival, "logs").mkdirs()
            File(rival, "logs/l.txt").writeText("theirs")
            g.add().addFilepattern(".").call()
            g.commit().setMessage("rival").call()
            g.push().call()
        }
        // our push: ours wins on conflict — the remote carries OUR content
        client.pushArtifact("logs", "l.txt", "ours".toByteArray(), remote.toURI().toString())
        openRemote(remote).use { repo ->
            val ref = repo.exactRef("refs/heads/main") ?: throw AssertionError("branch missing")
            val walk = org.eclipse.jgit.revwalk.RevWalk(repo)
            val commit = walk.parseCommit(ref.objectId)
            val walk2 = org.eclipse.jgit.treewalk.TreeWalk.forPath(repo, "logs/l.txt", commit.tree)
                ?: throw AssertionError("the artifact must be present")
            val blobId = walk2.getObjectId(0)
            val loader = repo.newObjectReader()
            val bytes = loader.open(blobId).bytes
            assertEquals("ours", String(bytes))
        }
    }
}

package dev.dnswhitelist.app.sync

import dev.dnswhitelist.app.crypto.SshSyncTransport
import org.eclipse.jgit.api.Git
import java.io.File

/**
 * The sync repo's git transport: a SEPARATE local repo
 * (`filesDir/sync-repo`) holding the pushed rulesets and logs, committed
 * per action and pushed over SSH to the user's remote github address.
 * NOT the whitelist audit repo — the audit history is the device's
 * private record; the sync repo carries only what the user explicitly
 * pushed (the signed/encrypted exports).
 *
 * One commit per action; pushes THROW on rejection — a rejected push is
 * never reported as success (the offlinepass VaultGitClient discipline).
 * The SSH transport rides [SshSyncTransport] (the Keystore identity —
 * screenlock-gated; the Push actions run their Gatekeeper ceremony
 * first, which unlocks the key's 60s validity window the userauth
 * signature rides).
 *
 * The one-click enrollment: [scaffoldAndPush] initializes the local
 * repo, commits the skeleton (README), and pushes it — establishing the
 * remote branch on an empty repo (the "scaffold the new repo" flow).
 * [dev.dnswhitelist.app.store.SyncStore.remoteEnrolled] marks the
 * first-push-done state; the Settings UI's confirm dialogue guards only
 * the very first push.
 */
class SyncClient(private val repoDir: File) {

    /** The JGit author/committer identity — no user config exists on a
     *  bare app sandbox. */
    private fun ident() = org.eclipse.jgit.lib.PersonIdent("dnswhitelist", "sync@local")

    /** The local sync repo, initialized on first use (branch main). */
    fun ensureRepo(): Git {
        if (!File(repoDir, ".git").exists()) {
            Git.init().setDirectory(repoDir).setInitialBranch("main").call().use { git ->
                // The skeleton: the README names the repo's purpose so a
                // future reader of the remote knows what they host.
                File(repoDir, "README.md").writeText(
                    "# dnswhitelist sync\n\n" +
                        "Pushed rulesets (signed; encrypted when the enroll" +
                        "ment is on) and logs from a dnswhitelist device.\n",
                )
                git.add().addFilepattern(".").call()
                git.commit().setMessage("scaffold").setAuthor(ident()).setCommitter(ident()).call()
            }
        }
        return Git.open(repoDir)
    }

    /**
     * The one-click enrollment's push: the scaffold commit to the
     * configured remote (a new branch on an empty repo — the remote
     * needs no manual setup beyond the deploy key). Throws on any
     * failure; success marks the remote enrolled.
     */
    fun scaffoldAndPush(remoteUrl: String) {
        ensureRepo().use { git ->
            push(git, remoteUrl, "scaffold")
        }
    }

    /**
     * Writes [content] as `rulesets/<filename>` (or `logs/`), commits,
     * and pushes. Throws on any failure (a rejected push is never
     * success). Returns the commit message line for the UI.
     */
    fun pushArtifact(subdir: String, filename: String, content: ByteArray, remoteUrl: String): String {
        require(subdir == "rulesets" || subdir == "logs") { "unknown sync dir: $subdir" }
        ensureRepo().use { git ->
            val dir = File(repoDir, subdir).apply { mkdirs() }
            val out = File(dir, filename)
            out.writeBytes(content)
            git.add().addFilepattern("$subdir/$filename").call()
            val message = "$subdir: $filename"
            git.commit().setMessage(message).setAuthor(ident()).setCommitter(ident()).call()
            push(git, remoteUrl, message)
            return message
        }
    }

    /** The push: HEAD → refs/heads/main on the remote; a non-fast-forward
     *  or an auth rejection THROWS with the transport's diagnostics
     *  (GitHub's actual reason — JGit's generic message hides it). */
    private fun push(git: Git, remoteUrl: String, what: String) {
        if (remoteUrl.startsWith("git@") || remoteUrl.startsWith("ssh://")) {
            SshSyncTransport.register()
        }
        try {
            val results = git.push()
                .setRemote(remoteUrl)
                .setRefSpecs(org.eclipse.jgit.transport.RefSpec("HEAD:refs/heads/main"))
                .call()
            for (r in results) {
                val update = r.getRemoteUpdate("refs/heads/main")
                if (update != null && update.status != org.eclipse.jgit.transport.RemoteRefUpdate.Status.OK &&
                    update.status != org.eclipse.jgit.transport.RemoteRefUpdate.Status.UP_TO_DATE
                ) {
                    throw java.io.IOException(
                        "push rejected (${update.status}): " +
                            (update.message ?: SshSyncTransport.lastSessionDiagnostics))
                }
            }
        } catch (e: org.eclipse.jgit.api.errors.GitAPIException) {
            throw java.io.IOException(
                "push failed ($what): ${e.message}" +
                    (SshSyncTransport.lastSessionDiagnostics.takeIf { it.isNotBlank() }
                        ?.let { " — $it" } ?: ""))
        }
    }
}

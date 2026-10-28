package dev.dnswhitelist.app.store

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.dnswhitelist.app.security.SigningKey
import org.eclipse.jgit.api.Git
import org.eclipse.jgit.internal.storage.file.FileRepository
import org.eclipse.jgit.lib.PersonIdent
import java.io.File

/**
 * The local JGit audit repo (unsigned history; git never influences
 * daemon trust). Isolated from HandoffStore/Android types so the
 * init-on-first-commit logic is unit-testable on the JVM.
 *
 * Stage 5 crash: FileRepository.open on a repoDir with no initialized
 * repo throws (an empty .git dir is not a valid repo either), which
 * aborted the import inside the biometric onSuccess path before the
 * handoff publish.
 */
class WhitelistRepo(private val repoDir: File) {

    init { repoDir.mkdirs() }

    fun commit(message: String) {
        val dotGit = File(repoDir, ".git")
        if (!File(dotGit, "HEAD").exists()) {
            Git.init().setDirectory(repoDir).call()
        }
        val repo = FileRepository(dotGit)
        val git = Git(repo)
        try {
            // Repo-local identity: without it JGit's default PersonIdent
            // resolves the hostname (InetAddress.getLocalHost) — a network
            // call that crashes the app on the main thread
            // (NetworkOnMainThreadException, Stage 5). This also covers the
            // reflog writer, which builds its own ident.
            val cfg = repo.config
            if (cfg.getString("user", null, "name") == null) {
                cfg.setString("user", null, "name", "dnswhitelist")
                cfg.setString("user", null, "email", "device-local@localhost")
                cfg.save()
            }
            val add = git.add()
            add.addFilepattern("whitelist.txt")
            add.addFilepattern("ips_tcp.txt")
            add.addFilepattern("ips_udp.txt")
            add.call()
            git.commit()
                .setAuthor(PersonIdent("dnswhitelist", "device-local"))
                .setCommitter(PersonIdent("dnswhitelist", "device-local"))
                .setMessage(message)
                .setAllowEmpty(true)
                .call()
        } finally {
            git.close()
            repo.close()
        }
    }
}

/**
 * Whitelist state repository: in-memory sets (what the UI edits) backed by
 * a local JGit repo for audit history (UNSIGNED — git never influences
 * daemon trust; the signed handoff files are generated from this state).
 *
 * The sets are Compose snapshot state: pages observe them directly, so
 * a restore finishing after composition (activity recreation on return
 * from another app) recomposes the list instead of leaving it empty
 * until the next navigation.
 *
 * One repo, three files, one commit per change with auto-messages
 * `v17: +example.com (2026-10-27T14:02)` (FLOWS F2).
 */
class WhitelistState(private val handoff: HandoffStore) {

    private var domains: Set<String> by mutableStateOf(emptySet())
    private var ipsTcp: Set<String> by mutableStateOf(emptySet())
    private var ipsUdp: Set<String> by mutableStateOf(emptySet())

    fun domainList(): Set<String> = domains.toSet()
    fun ipTcpList(): Set<String> = ipsTcp.toSet()
    fun ipUdpList(): Set<String> = ipsUdp.toSet()

    /** Commit helper over the repo (initializes on first use). */
    private fun commit(message: String) {
        WhitelistRepo(handoff.repoDir()).commit(message)
    }

    private fun writeRepoFiles() {
        val repoDir = handoff.repoDir()
        File(repoDir, "whitelist.txt").writeText(Canonicalizer.domains(domains))
        File(repoDir, "ips_tcp.txt").writeText(Canonicalizer.ipEntries(ipsTcp))
        File(repoDir, "ips_udp.txt").writeText(Canonicalizer.ipEntries(ipsUdp))
    }

    /** Import (F0 step 5): replaces state, commit, new signature. */
    fun import(domainsIn: Set<String>, tcpIn: Set<String>, udpIn: Set<String>, signFn: (Long, ByteArray) -> ByteArray) {
        domains = domainsIn
        ipsTcp = tcpIn
        ipsUdp = udpIn
        writeRepoFiles()
        val n = domains.size + ipsTcp.size + ipsUdp.size
        val v = handoff.currentVersion("whitelist") + 1
        commit("v$v: import ($n entries)")
        publish(signFn)
    }

    /**
     * Read-only restore: load the in-memory sets from the repo files.
     * NO commit, NO publish — version counters live in prefs already.
     * (The old restore-as-import path committed a duplicate v1 and
     * published dummy 0-byte signatures on every DomainsPage visit.)
     */
    fun restore(): Boolean {
        val repoDir = handoff.repoDir()
        val wl = File(repoDir, "whitelist.txt")
        if (!wl.exists()) return false
        domains = parseEntries(wl)
        ipsTcp = parseEntries(File(repoDir, "ips_tcp.txt"))
        ipsUdp = parseEntries(File(repoDir, "ips_udp.txt"))
        return true
    }

    /** Gated change (F2): edit → commit → sign → handoff. */
    fun addDomain(domain: String, signFn: (Long, ByteArray) -> ByteArray) {
        domains = domains + domain.trim().lowercase().trimEnd('.')
        writeRepoFiles()
        val v = handoff.currentVersion("whitelist") + 1
        commit("v$v: +$domain (${now()})")
        publish(signFn)
    }

    fun removeDomain(domain: String, signFn: (Long, ByteArray) -> ByteArray) {
        domains = domains - domain.trim().lowercase().trimEnd('.')
        writeRepoFiles()
        val v = handoff.currentVersion("whitelist") + 1
        commit("v$v: -$domain (${now()})")
        publish(signFn)
    }

    fun addIp(network: String, proto: String, signFn: (Long, ByteArray) -> ByteArray) {
        when (proto) {
            "tcp" -> ipsTcp = ipsTcp + network
            "udp" -> ipsUdp = ipsUdp + network
            else -> { ipsTcp = ipsTcp + network; ipsUdp = ipsUdp + network }
        }
        writeRepoFiles()
        val base = if (proto == "udp") "ips_udp" else "ips_tcp"
        val v = handoff.currentVersion(base) + 1
        commit("v$v: +ip $network ($proto) (${now()})")
        publish(signFn)
    }

    fun removeIp(network: String, proto: String, signFn: (Long, ByteArray) -> ByteArray) {
        ipsTcp = ipsTcp - network
        ipsUdp = ipsUdp - network
        writeRepoFiles()
        val base = if (proto == "udp") "ips_udp" else "ips_tcp"
        val v = handoff.currentVersion(base) + 1
        commit("v$v: -ip $network ($proto) (${now()})")
        publish(signFn)
    }

    /** Sign + write all three handoff files (each file carries its own
     *  version counter; only changed files get new versions — the daemon
     *  polls mtimes per file). */
    private fun publish(signFn: (Long, ByteArray) -> ByteArray) {
        handoff.writePubkey()
        handoff.writeSigned("whitelist", Canonicalizer.domains(domains), signFn)
        handoff.writeSigned("ips_tcp", Canonicalizer.ipEntries(ipsTcp), signFn)
        handoff.writeSigned("ips_udp", Canonicalizer.ipEntries(ipsUdp), signFn)
    }

    private fun now(): String =
        java.text.SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss").format(java.util.Date())

    companion object {
        /** Line parser shared by restore (repo files use canonical form,
         *  but tolerate garbage defensively — empty on parse failure). */
        fun parseEntries(f: File): Set<String> = runCatching {
            f.readText().lines()
                .map { it.trim().lowercase().trimEnd('.') }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .toSet()
        }.getOrDefault(emptySet())
    }
}

/**
 * The signFn used everywhere: the hardware gate. MUST be invoked inside
 * BiometricPrompt's onSuccess (AuthenticationResult carries the
 * CryptoObject whose session permits the private key use).
 */
object WhitelistSigner {
    fun sign(version: Long, content: ByteArray): ByteArray =
        SigningKey.sign(version, content)
}

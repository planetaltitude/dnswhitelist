package dev.dnswhitelist.app.store

import dev.dnswhitelist.app.security.SigningKey
import org.eclipse.jgit.api.Git
import org.eclipse.jgit.internal.storage.file.FileRepository
import org.eclipse.jgit.lib.PersonIdent
import java.io.File

/**
 * Whitelist state repository: in-memory sets (what the UI edits) backed by
 * a local JGit repo for audit history (UNSIGNED — git never influences
 * daemon trust; the signed handoff files are generated from this state).
 *
 * One repo, three files, one commit per change with auto-messages
 * `v17: +example.com (2026-10-27T14:02)` (FLOWS F2).
 */
class WhitelistState(private val handoff: HandoffStore) {

    private var domains: MutableSet<String> = mutableSetOf()
    private var ipsTcp: MutableSet<String> = mutableSetOf()
    private var ipsUdp: MutableSet<String> = mutableSetOf()

    fun domainList(): Set<String> = domains.toSet()
    fun ipTcpList(): Set<String> = ipsTcp.toSet()
    fun ipUdpList(): Set<String> = ipsUdp.toSet()

    /** Commit helper over the repo (initializes on first use). */
    private fun commit(message: String) {
        val repoDir: File = handoff.repoDir()
        val repo = FileRepository(repoDir.resolve(".git"))
        val git = Git(repo)
        try {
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

    private fun writeRepoFiles() {
        val repoDir = handoff.repoDir()
        File(repoDir, "whitelist.txt").writeText(Canonicalizer.domains(domains))
        File(repoDir, "ips_tcp.txt").writeText(Canonicalizer.ipEntries(ipsTcp))
        File(repoDir, "ips_udp.txt").writeText(Canonicalizer.ipEntries(ipsUdp))
    }

    /** Import (F0 step 5): replaces state, initial commit, v1 signature. */
    fun import(domainsIn: Set<String>, tcpIn: Set<String>, udpIn: Set<String>, signFn: (Long, ByteArray) -> ByteArray) {
        domains = domainsIn.toMutableSet()
        ipsTcp = tcpIn.toMutableSet()
        ipsUdp = udpIn.toMutableSet()
        writeRepoFiles()
        val n = domains.size + ipsTcp.size + ipsUdp.size
        commit("v1: import ($n entries)")
        publish(signFn)
    }

    /** Gated change (F2): edit → commit → sign → handoff. */
    fun addDomain(domain: String, signFn: (Long, ByteArray) -> ByteArray) {
        domains.add(domain.trim().lowercase().trimEnd('.'))
        writeRepoFiles()
        val v = handoff.currentVersion("whitelist") + 1
        commit("v$v: +$domain (${now()})")
        publish(signFn)
    }

    fun removeDomain(domain: String, signFn: (Long, ByteArray) -> ByteArray) {
        domains.remove(domain.trim().lowercase().trimEnd('.'))
        writeRepoFiles()
        val v = handoff.currentVersion("whitelist") + 1
        commit("v$v: -$domain (${now()})")
        publish(signFn)
    }

    fun addIp(network: String, proto: String, signFn: (Long, ByteArray) -> ByteArray) {
        when (proto) {
            "tcp" -> ipsTcp.add(network)
            "udp" -> ipsUdp.add(network)
            else -> { ipsTcp.add(network); ipsUdp.add(network) }
        }
        writeRepoFiles()
        val base = if (proto == "udp") "ips_udp" else "ips_tcp"
        val v = handoff.currentVersion(base) + 1
        commit("v$v: +ip $network ($proto) (${now()})")
        publish(signFn)
    }

    fun removeIp(network: String, proto: String, signFn: (Long, ByteArray) -> ByteArray) {
        ipsTcp.remove(network)
        ipsUdp.remove(network)
        writeRepoFiles()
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
        /**
         * The signFn used everywhere: the hardware gate. MUST be invoked
         * inside BiometricPrompt's onSuccess (AuthenticationResult carries
         * the CryptoObject whose session permits the private key use).
         */
        fun signWithKeystore(version: Long, content: ByteArray): ByteArray =
            SigningKey.sign(version, content)
    }
}

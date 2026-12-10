package dev.dnswhitelist.app.store

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import dev.dnswhitelist.app.security.SigningKey
import dev.dnswhitelist.app.store.DeviceStore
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
class WhitelistRepo(private val repoDir: File, private val filePatterns: List<String> = listOf("whitelist.txt")) {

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
            for (pattern in filePatterns) {
                add.addFilepattern(pattern)
            }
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
class WhitelistState(internal val handoff: HandoffStore, private val serverName: String) {

    // Per-server folder in the shared repo (linux shape, singular heads):
    //   server/<id>/whitelist.txt, udp/whitelist_cidrs, tcp/whitelist_cidrs
    // The server dir IS the handoff dir (daemon reads/writes floors there).
    private val serverDir: File = handoff.dir
    private val serverRepoPath: String = DeviceStore.serverRepoPath(serverName)

    private fun ipFile(proto: String): File = File(serverDir, "$proto/whitelist_cidrs")


    private var domains: Set<String> by mutableStateOf(emptySet())
    private var ipsTcp: Set<String> by mutableStateOf(emptySet())
    private var ipsUdp: Set<String> by mutableStateOf(emptySet())

    fun domainList(): Set<String> = domains.toSet()
    fun ipTcpList(): Set<String> = ipsTcp.toSet()
    fun ipUdpList(): Set<String> = ipsUdp.toSet()

    /** Commit helper over the repo (initializes on first use). */
    private fun commit(message: String) {
        WhitelistRepo(
            handoff.repoDir(),
            listOf(
                "$serverRepoPath/whitelist.txt",
                "$serverRepoPath/udp/whitelist_cidrs",
                "$serverRepoPath/tcp/whitelist_cidrs",
                "$serverRepoPath/config",
            ),
        ).commit(message)
    }

    private fun writeRepoFiles() {
        val repoDir = handoff.repoDir()
        serverDir.mkdirs()
        File(serverDir, "whitelist.txt").writeText(Canonicalizer.domains(domains))
        ipFile("udp").parentFile?.mkdirs()
        File(serverDir, "udp/whitelist_cidrs").writeText(Canonicalizer.ipEntries(ipsUdp))
        ipFile("tcp").parentFile?.mkdirs()
        File(serverDir, "tcp/whitelist_cidrs").writeText(Canonicalizer.ipEntries(ipsTcp))
    }

    /** Import (F0 step 5): replaces state, commit, new signature. */
    fun import(domainsIn: Set<String>, tcpIn: Set<String>, udpIn: Set<String>, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        domains = domainsIn
        ipsTcp = tcpIn
        ipsUdp = udpIn
        writeRepoFiles()
        val n = domains.size + ipsTcp.size + ipsUdp.size
        val v = handoff.currentVersion() + 1
        commit("v$v: import ($n entries) (server: $serverName)")
        publish(signFn, context)
    }

    /**
     * Re-enroll (algorithm upgrade / screen-lock re-enrollment, F5):
     * republish ALL handoff files — pubkey (v2 file with the NEW algo
     * tag) + whitelist + both cidrs + config — under the just-upgraded
     * key, each with a fresh version. Content is UNCHANGED: restore()
     * first so the in-memory sets are guaranteed to mirror the repo
     * files even when the caller's instance never restored (frozen-key
     * startup path) — publishing from empty memory would wipe the
     * whitelist. The caller must have upgraded the key FIRST
     * (SigningKey.upgradeToStrongest / ensureCreated) and be inside a
     * Gatekeeper-authenticated session (signFn needs it).
     * [server] overrides the store's server (used by reenrollAll, which
     * iterates all servers through fresh per-server instances — there
     * the override is redundant but kept for explicitness).
     * Returns false when there is nothing on disk to re-sign (fresh
     * install — the first import handles pinning instead).
     */
    fun reenroll(
        signFn: (Long, ByteArray) -> ByteArray,
        context: android.content.Context,
        server: String = serverName,
    ): Boolean {
        if (!restore()) return false
        val algo = SigningKey.activeAlgo().tag
        val v = handoff.currentVersion() + 1
        commit("v$v: re-enroll ($algo) (server: $serverName)")
        publish(signFn, context, server)
        return true
    }

    /**
     * Read-only restore: load the in-memory sets from the repo files.
     * NO commit, NO publish — version counters live in prefs already.
     * (The old restore-as-import path committed a duplicate v1 and
     * published dummy 0-byte signatures on every DomainsPage visit.)
     */
    fun restore(): Boolean {
        val wl = File(serverDir, "whitelist.txt")
        if (!wl.exists()) return false
        domains = parseEntries(wl)
        ipsTcp = parseEntries(ipFile("tcp"))
        ipsUdp = parseEntries(ipFile("udp"))
        return true
    }

    /** Gated change (F2): edit → commit → sign → handoff. */
    fun addDomain(domain: String, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        domains = domains + domain.trim().lowercase().trimEnd('.')
        writeRepoFiles()
        val v = handoff.currentVersion() + 1
        commit("v$v: +$domain (${now()}) (server: $serverName)")
        publish(signFn, context)
    }

    fun removeDomain(domain: String, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        domains = domains - domain.trim().lowercase().trimEnd('.')
        writeRepoFiles()
        val v = handoff.currentVersion() + 1
        commit("v$v: -$domain (${now()}) (server: $serverName)")
        publish(signFn, context)
    }

    fun addIp(network: String, proto: String, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        when (proto) {
            "tcp" -> ipsTcp = ipsTcp + network
            "udp" -> ipsUdp = ipsUdp + network
            else -> { ipsTcp = ipsTcp + network; ipsUdp = ipsUdp + network }
        }
        writeRepoFiles()
        val v = handoff.currentVersion() + 1
        commit("v$v: +ip $network ($proto) (${now()}) (server: $serverName)")
        publish(signFn, context)
    }

    fun removeIp(network: String, proto: String, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        ipsTcp = ipsTcp - network
        ipsUdp = ipsUdp - network
        writeRepoFiles()
        val v = handoff.currentVersion() + 1
        commit("v$v: -ip $network ($proto) (${now()}) (server: $serverName)")
        publish(signFn, context)
    }

    /** Sign + write all three handoff files (each file carries its own
     *  version counter; only changed files get new versions — the daemon
     *  polls mtimes per file), plus the signed config for the CURRENT
     *  teardown policy. Config MUST be re-signed together with the rest
     *  after a key change: the daemon verifies it against the pin, and a
     *  stale sig (old key) would fail → embedded defaults (teardown
     *  policy silently reverted). Callers must pass a context for the
     *  prefs read (teardown_policy, ap_isolate). */
    fun publish(
        signFn: (Long, ByteArray) -> ByteArray,
        context: android.content.Context,
        server: String = serverName,
    ) {
        handoff.writePubkey()
        handoff.writeSigned("whitelist", Canonicalizer.domains(domains), signFn)
        handoff.writeSigned("tcp/whitelist_cidrs", Canonicalizer.ipEntries(ipsTcp), signFn)
        handoff.writeSigned("udp/whitelist_cidrs", Canonicalizer.ipEntries(ipsUdp), signFn)
        writeSignedConfig(signFn, context, server)
    }

    /**
     * Sign + write `config` for the CURRENT settings (teardown policy +
     * AP isolation read from prefs at call time). Shared by every config
     * writer (the Settings toggle and the re-enroll flows) so the body,
     * signing, and audit commit can't drift.
     */
    fun writeSignedConfig(
        signFn: (Long, ByteArray) -> ByteArray,
        context: android.content.Context,
        server: String = serverName,
    ): HandoffStore.Entry {
        // keep_alive is the ONLY close policy now (the daemon survives
        // app closes; disabling = the separate signed daemon_enabled flag)
        val policy = "keep_alive"
        // per-server config: the HANDOFF_DIR baked into the body must be
        // THAT server's dir (the daemon spawns pointing at one server)
        val body = DeviceStore.daemonConfigBodyFor(context, server, policy)
            ?: error("config body unavailable (teardown=$policy)")
        val entry = handoff.writeSigned("config", body, signFn)
        commit(
            "config v${entry.version} teardown=$policy (server: $serverName)",
        )
        return entry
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

        /**
         * Re-enroll EVERY server (one key change covers the whole repo):
         * per-server full re-sign for servers with data (whitelist.txt
         * present — restore() is the data guard), pubkey-only v2 rewrite
         * for empty ones. Each server gains a signed config (the current
         * prefs policy; the HANDOFF_DIR baked into the body is that
         * server's). Legacy pre-v2 pubkey files are upgraded to v2 by
         * the same pass. Single-device repo: no other-device re-pair
         * concern. Returns the count of servers fully re-signed.
         * MUST run inside a Gatekeeper-authenticated session (signFn).
         */
        fun reenrollAll(
            signFn: (Long, ByteArray) -> ByteArray,
            context: android.content.Context,
        ): Int {
            var n = 0
            for (server in DeviceStore.listServers(context)) {
                val st = WhitelistState(HandoffStore(context, server), server)
                if (st.reenroll(signFn, context, server)) {
                    n += 1
                } else {
                    // nothing to re-sign (fresh/empty server): still make
                    // the pin file v2 with the new algo tag
                    st.handoff.writePubkey()
                }
            }
            return n
        }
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

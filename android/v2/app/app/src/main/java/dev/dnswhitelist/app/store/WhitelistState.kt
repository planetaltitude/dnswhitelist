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
class WhitelistRepo(private val repoDir: File, private val filePatterns: List<String> = listOf("whitelist")) {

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
    //   server/<id>/whitelist (signed wire file, no extension), udp/whitelist_cidrs, tcp/whitelist_cidrs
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
                "$serverRepoPath/whitelist",
                "$serverRepoPath/udp/whitelist_cidrs",
                "$serverRepoPath/tcp/whitelist_cidrs",
                "$serverRepoPath/config",
            ),
        ).commit(message)
    }

    private fun writeRepoFiles() {
        // NO-OP REMOVED (the dual-format bug): this used to write RAW
        // TEXT over the same files publish() writes in WIRE format
        // (version_le64 || content). restore() then ingested the version
        // header as an entry — the "9" row (0x39 = '9', first byte of
        // version 569), garbage rows, and the -ip <garbage> audit
        // commits. ONE FORMAT now: the wire bytes publish() writes ARE
        // the repo files (JGit stages them); nothing writes raw text.
        // Kept as a stub so the historical call sites' removal is a
        // pure reorder (publish now runs BEFORE commit).
    }

    /**
     * Import: page flows MERGE (add to the existing state — "import these
     * too"); backup-restore REPLACES (rebuild from zero). [replace] picks.
     * Audit messages disambiguate: "import+ (N merged)" vs "import (N)".
     */
    fun import(
        domainsIn: Set<String>,
        tcpIn: Set<String>,
        udpIn: Set<String>,
        signFn: (Long, ByteArray) -> ByteArray,
        context: android.content.Context,
        replace: Boolean = false,
    ) {
        if (replace) {
            domains = domainsIn
            ipsTcp = tcpIn
            ipsUdp = udpIn
        } else {
            domains = domains + domainsIn
            ipsTcp = ipsTcp + tcpIn
            ipsUdp = ipsUdp + udpIn
        }
        val n = domains.size + ipsTcp.size + ipsUdp.size
        val v = handoff.currentVersion() + 1
        publish(signFn, context)
        if (replace) {
            commit("v$v: import ($n entries) (server: $serverName)")
        } else {
            commit("v$v: import+ ($n merged) (server: $serverName)")
        }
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
     * Read-only restore: load the in-memory sets from the handoff files
     * (WIRE format — `version_le64 || content`, the same bytes the
     * daemon verifies; the version header is stripped, never parsed as
     * an entry: the "9" row was 0x39, byte 0 of version 569).
     *
     * ONE-TIME MIGRATION: a file failing the wire header check
     * ([Canonicalizer.wireHeaderPlausible] — the pre-fix writeRepoFiles
     * raw-text output, or garbage from the legacy binary-import era) is
     * parsed as legacy text WITH the garbage filter (control chars /
     * U+FFFD lines dropped; cidrs additionally strict-IP), and the
     * in-memory result is left DIRTY (migrationDirty = true) so the
     * caller's next gated publish rewrites the file cleanly in wire
     * format. No version bump, no silent republish — the repair rides
     * the user's next explicit change (fail-closed: a legacy file with
     * no subsequent edit stays readable, never auto-modified).
     * NO commit, NO publish on the clean path (version counters live in
     * prefs already; the old restore-as-import path committed duplicate
     * v1s and published dummy signatures on every DomainsPage visit).
     */
    fun restore(): Boolean {
        // THE SIGNED WIRE FILE is `whitelist` (no extension — publish()
        // writes `writeSigned("whitelist", ...)`). The old restore read
        // `whitelist.txt` — the LEGACY raw-text repo file, which nothing
        // has written since the writeRepoFiles deletion: every activity
        // recreation resurrected the stale pre-import list over the
        // imported state (the "domains blank / old list returns" bug).
        val wl = File(serverDir, "whitelist")
        if (!wl.exists()) return false
        var dirty = false

        val wlParsed = Canonicalizer.readWireEntries(wl)
        domains = if (wlParsed != null) {
            wlParsed
        } else {
            dirty = true
            parseLegacyFiltered(wl, ipFilter = false)
        }

        for ((file, isIp) in listOf(ipFile("tcp") to true, ipFile("udp") to true)) {
            val parsed = Canonicalizer.readWireEntries(file)
            val set = if (parsed != null) {
                parsed
            } else {
                dirty = true
                parseLegacyFiltered(file, ipFilter = true)
            }
            if (file == ipFile("tcp")) ipsTcp = set else ipsUdp = set
        }
        migrationDirty = dirty
        return true
    }

    /** Set by restore() when any file needed legacy parsing — the NEXT
     *  gated publish rewrites everything in wire format (the migration
     *  ride-along). Read by the pages' gated flows via needsMigration(). */
    @Volatile
    private var migrationDirty: Boolean = false

    fun needsMigration(): Boolean = migrationDirty

    /** Gated change (F2): edit → commit → sign → handoff. */
    fun addDomain(domain: String, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        domains = domains + domain.trim().lowercase().trimEnd('.')
        val v = handoff.currentVersion() + 1
        publish(signFn, context)
        commit("v$v: +$domain (${now()}) (server: $serverName)")
    }

    fun removeDomain(domain: String, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        domains = domains - domain.trim().lowercase().trimEnd('.')
        val v = handoff.currentVersion() + 1
        publish(signFn, context)
        commit("v$v: -$domain (${now()}) (server: $serverName)")
    }

    fun addIp(network: String, proto: String, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        when (proto) {
            "tcp" -> ipsTcp = ipsTcp + network
            "udp" -> ipsUdp = ipsUdp + network
            else -> { ipsTcp = ipsTcp + network; ipsUdp = ipsUdp + network }
        }
        val v = handoff.currentVersion() + 1
        publish(signFn, context)
        commit("v$v: +ip $network ($proto) (${now()}) (server: $serverName)")
    }

    fun removeIp(network: String, proto: String, signFn: (Long, ByteArray) -> ByteArray, context: android.content.Context) {
        ipsTcp = ipsTcp - network
        ipsUdp = ipsUdp - network
        val v = handoff.currentVersion() + 1
        publish(signFn, context)
        commit("v$v: -ip $network ($proto) (${now()}) (server: $serverName)")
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
        /** Flexible import tokenizer (both import pages): lines, commas,
         *  tabs, semicolons, and whitespace runs all separate entries.
         *  URL-ish tokens lose their scheme/path; PORT-BEARING tokens
         *  are REJECTED (no port input supported — they come back empty
         *  and the caller's filter counts them skipped). Punctuation
         *  trimmed (quotes, angle brackets, trailing dots), lowercased,
         *  '#' comments and empties dropped. */
        fun tokenizeImport(text: String): List<String> =
            text
                .lines()
                .filter { !it.trim().startsWith("#") } // whole-line comments drop BEFORE tokenizing
                .flatMap { it.split('\n', ',', '\t', ';') }
                .flatMap { it.split(Regex("\\s+")) }
                .map { it.trim() }
                .filter { it.isNotEmpty() }
                .map { raw ->
                    val hadScheme = raw.startsWith("http://") || raw.startsWith("https://")
                    val noScheme = raw.removePrefix("http://").removePrefix("https://")
                    if (noScheme.contains(':')) "" // port-bearing: rejected
                    else (if (hadScheme) noScheme.substringBefore('/') else noScheme)
                        .trim('.', '"', '\'', '>', '<')
                        .lowercase()
                        .trimEnd('.')
                }
                .filter { it.isNotEmpty() }

        /** Legacy-text fallback (the migration path): parse the whole
         *  file as lines, dropping garbage — any line carrying a control
         *  char (below 0x20) or U+FFFD (the UTF-8 replacement the legacy
         *  binary-import era produced) is dropped; cidrs files
         *  additionally strict-IP filter. [ipFilter] = isIpOrCidr gate. */
        fun parseLegacyFiltered(f: File, ipFilter: Boolean): Set<String> = runCatching {
            val text = f.readBytes().toString(Charsets.ISO_8859_1)
            text.lines()
                .map { it.trim().lowercase().trimEnd('.') }
                .filter { it.isNotEmpty() && !it.startsWith("#") }
                .filter { line -> !line.any { c -> c.code < 0x20 || c == 'ÿ'.code.toChar() || c == '\uFFFD' } }
                .filter { !ipFilter || Canonicalizer.isIpOrCidr(it) }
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

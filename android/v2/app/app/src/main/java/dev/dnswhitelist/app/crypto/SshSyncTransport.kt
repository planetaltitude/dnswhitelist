package dev.dnswhitelist.app.crypto

import com.jcraft.jsch.ChannelExec
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import org.eclipse.jgit.transport.RemoteSession
import org.eclipse.jgit.transport.SshSessionFactory
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream

/**
 * JGit SSH transport over the mwiede JSch fork, with the git identity
 * living non-exportably in Android Keystore ([SshKeyManager]).
 *
 * JGit 6.10 still carries its JSch transport — this registers a raw
 * [SshSessionFactory] producing a [RemoteSession] whose exec() wraps a
 * JSch exec channel as a [Process] (exactly the contract JGit's push/
 * fetch drive). The SSH userauth exchange is signed by the Keystore key
 * — screenlock-gated (the 60s validity window covers the whole push;
 * the Push actions' Gatekeeper ceremony unlocks it).
 *
 * Host-key policy: accept-new (TOFU) — the first connect pins GitHub's
 * host key; a changed host key fails loudly, as it should.
 *
 * Ported from offlinepass (com.offlinepass.app.crypto.
 * KeystoreSshSessionFactory); the identity source is this app's
 * [SshKeyManager] (no VaultSession indirection).
 */
object SshSyncTransport {

    /** Diagnostics from the most recent SSH session (handshake failure or
     *  exec stderr tail) — surfaced in sync failure messages because
     *  JGit's "remote hung up unexpectedly" hides GitHub's actual reason. */
    @Volatile var lastSessionDiagnostics: String = ""

    private val keyManager = SshKeyManager()

    /** The app context + the main-thread runner — the SSH identity needs
     *  both (the card ops take a Context; the OpenPGP PIN prompt must
     *  open on Main while the handshake blocks the worker thread). Set
     *  in MainActivity.onCreate. */
    @Volatile var appContext: android.content.Context? = null
    @Volatile var uiRunner: ((Runnable) -> Unit)? = null

    /** The OpenPGP PIN prompt hook (the Remote UI's dialog) — [cb]
     *  receives the typed PIN or null on cancel. Null hook = the YubiKey
     *  source falls back to a loud error instead of a silent hang. */
    @Volatile var pinPrompt: ((cb: (CharArray?) -> Unit) -> Unit)? = null

    fun register() {
        if (SshSessionFactory.getInstance() !is Factory) SshSessionFactory.setInstance(Factory())
    }

    /** The resolved identity: the source follows SyncStore.sshSource —
     *  the screenlock Keystore key (the JSch Identity signs in-process
     *  within the Gatekeeper-unlocked 60s window) or the YubiKey's AUTH
     *  slot (the card signs over USB; PIN + touch per handshake). */
    private fun buildIdentity(context: android.content.Context): com.jcraft.jsch.Identity {
        if (dev.dnswhitelist.app.store.SyncStore.sshSource(context) ==
            dev.dnswhitelist.app.store.SyncStore.SSH_SOURCE_YUBIKEY
        ) {
            return yubiKeyIdentity(context)
        }
        val info = runCatching { keyManager.ensureKeyPair() }.getOrElse {
            throw IOException("the screenlock SSH identity is unavailable: ${it.message}")
        }
        return object : com.jcraft.jsch.Identity {
            override fun getAlgName(): String = keyManager.keyTypeName(info.publicKey)
            override fun getName(): String = "dnswhitelist-android"
            override fun getPublicKeyBlob(): ByteArray = info.wireBlob
            override fun getSignature(data: ByteArray): ByteArray {
                val sig = keyManager.newSigner()
                sig.update(data)
                val s = sig.sign()
                // The SSH wire blob: string(alg) + string(sig) — the
                // rsa-sha2-256 algorithm name (SHA-256 + PKCS#1).
                return sshString("rsa-sha2-256".toByteArray()) + sshString(s)
            }
            override fun setPassphrase(passphrase: ByteArray?): Boolean = true
            override fun isEncrypted(): Boolean = false
            override fun clear() {}
        }
    }

    /** The YubiKey-backed identity: the enrolled OpenSSH line (the AUTH
     *  slot, read at push time) + the card's PSO:CDS/INTERNAL-
     *  AUTHENTICATE signature per handshake. The PIN arrives through
     *  [pinPrompt] (a main-thread dialog; the handshake blocks on a
     *  latch — the touch is the card's own). */
    private fun yubiKeyIdentity(context: android.content.Context): com.jcraft.jsch.Identity {
        val line = runCatching {
            dev.dnswhitelist.app.crypto.YubiKeyCard.authSshLine(context)
        }.getOrElse { throw IOException("the YubiKey SSH identity is unavailable: ${it.message}") }
        val parsed = runCatching { SshWire.parsePublicKeyLine(line) }
            .getOrElse { throw IOException("the YubiKey SSH line is unparseable: ${it.message}") }
        val enrolledFp = runCatching { SshWire.fingerprintOf(line) }.getOrNull()
        return object : com.jcraft.jsch.Identity {
            override fun getAlgName(): String = parsed.algorithm
            override fun getName(): String = "dnswhitelist-yubikey"
            override fun getPublicKeyBlob(): ByteArray = parsed.wireBlob

            override fun getSignature(data: ByteArray, algorithm: String): ByteArray? {
                val prompt = pinPrompt ?: run {
                    lastSessionDiagnostics = "the OpenPGP PIN prompt is unavailable — set the screenlock SSH source"
                    return null
                }
                // THE PIN DIALOG: main thread; the handshake blocks on a
                // latch until the user answers (the card's touch follows
                // inside the card op — the key blinks).
                var pin: CharArray? = null
                val latch = java.util.concurrent.CountDownLatch(1)
                uiRunner?.invoke(java.lang.Runnable {
                    prompt { p ->
                        pin = p
                        latch.countDown()
                    }
                }) ?: run {
                    lastSessionDiagnostics = "no main-thread runner for the OpenPGP PIN prompt"
                    return null
                }
                if (!latch.await(5, java.util.concurrent.TimeUnit.MINUTES)) {
                    lastSessionDiagnostics = "the OpenPGP PIN prompt timed out"
                    return null
                }
                val entered = pin
                if (entered == null || entered.isEmpty()) {
                    lastSessionDiagnostics = "the OpenPGP PIN was cancelled"
                    return null
                }
                // The payload follows the NEGOTIATED algorithm:
                // - Ed25519 → the raw handshake data (PureEdDSA);
                // - ECDSA → the curve's SHA (nistp256→SHA-256,
                //   nistp384→SHA-384, nistp521→SHA-512) wrapped in
                //   DigestInfo (YubiKeyCard.sshSign strips to raw hash);
                // - RSA → DigestInfo (the card pads on-device).
                val payload = when {
                    parsed.algorithm == "ssh-ed25519" -> data
                    else -> SshRsaPkcs1.digestInfo(algorithm, data)
                }
                return try {
                    val (cardAlg, raw) = dev.dnswhitelist.app.crypto.YubiKeyCard.sshSign(
                        context, entered, payload, enrolledFp)
                    // RFC 5656 §3.1.2: ECDSA sig blob = mpint r || mpint s
                    // (no curve name inside the sig blob — confirmed in
                    // JSch's SignatureECDSAN/KeyPairECDSA); RSA and
                    // Ed25519 pass through raw.
                    val inner = if (cardAlg.startsWith("ecdsa-sha2-")) {
                        SshWire.ecdsaSshSigValue(raw)
                    } else raw
                    sshString(algorithm.toByteArray()) + sshString(inner)
                } catch (e: OpenPgpPinRejected) {
                    lastSessionDiagnostics = e.message ?: "the OpenPGP PIN was rejected"
                    null
                } catch (e: Exception) {
                    lastSessionDiagnostics = "the card signature failed: ${e.message}"
                    null
                }
            }

            // The legacy single-arg shape: JSch's modern path uses the
            // two-arg form; return null so it falls back to it.
            override fun getSignature(data: ByteArray): ByteArray? = null
            override fun setPassphrase(passphrase: ByteArray?): Boolean = true
            override fun isEncrypted(): Boolean = false
            override fun clear() {}
        }
    }

    class Factory : SshSessionFactory() {
        override fun getType(): String = "dnswhitelist-jsch"

        override fun getSession(
            uri: org.eclipse.jgit.transport.URIish,
            credentialsProvider: org.eclipse.jgit.transport.CredentialsProvider?,
            fs: org.eclipse.jgit.util.FS?,
            tms: Int
        ): RemoteSession {
            val ctx = appContext
                ?: throw IOException("the app context is not initialized — open the app and retry")
            val identity = buildIdentity(ctx)
            val port = if (uri.port > 0) uri.port else 22
            val user = uri.user ?: "git"
            val host = uri.host
            val jsch = JSch()
            val knownHosts = java.io.File(ctx.filesDir, "sync/known_hosts").apply {
                parentFile?.mkdirs()
                if (!exists()) createNewFile()
            }
            jsch.setKnownHosts(knownHosts.absolutePath)
            // The identity = the enrolled source (the screenlock Keystore
            // key signs in-process; the YubiKey signs over USB with its
            // own PIN + touch — the offer blob is the public half).
            jsch.addIdentity(identity, null)

            val session = jsch.getSession(user, host, port)
            session.setConfig("StrictHostKeyChecking", "accept-new")
            session.timeout = tms * 1000
            try {
                session.connect(tms * 1000)
            } catch (e: Exception) {
                // Handshake failures (auth refused, network) die BEFORE the
                // exec channel exists — record them here.
                lastSessionDiagnostics = "SSH handshake failed: ${e.message}"
                android.util.Log.w("SshSync",
                    "handshake failed: ${e.javaClass.simpleName}: ${e.message} " +
                        "(offered fp=SHA256:" + java.util.Base64.getEncoder()
                            .withoutPadding()
                            .encodeToString(java.security.MessageDigest.getInstance("SHA-256")
                                .digest(identity.publicKeyBlob)) + ")")
                throw e
            }
            return JschRemoteSession(session)
        }
    }

    /** RemoteSession over a connected JSch session: exec() wraps an exec
     *  channel in a Process for JGit's fetch/push packet machinery. */
    class JschRemoteSession(private val session: Session) : RemoteSession {
        override fun exec(commandName: String, timeout: Int): java.lang.Process {
            val channel = session.openChannel("exec") as ChannelExec
            channel.setCommand(commandName)
            channel.setInputStream(null) // null → getOutputStream() feeds remote stdin
            return JschProcess(channel, timeout)
        }

        override fun disconnect() {
            session.disconnect()
        }
    }

    /** Process adapter over a connected exec channel: JGit writes the fetch
     *  negotiation/pack to stdin and reads the sideband from stdout/stderr. */
    class JschProcess(private val channel: ChannelExec, timeout: Int) : java.lang.Process() {
        private val stdout: InputStream = channel.inputStream
        private val stderr: InputStream = channel.errStream
        private val stdin: OutputStream = channel.outputStream
        private val stderrCollector = StringBuilder()
        private val collectorDone = java.util.concurrent.CountDownLatch(1)

        init {
            channel.connect(timeout * 1000)
            Thread {
                try {
                    val buf = ByteArray(4096)
                    while (!channel.isClosed && !channel.isEOF) {
                        val n = stderr.read(buf)
                        if (n <= 0) break
                        synchronized(stderrCollector) {
                            if (stderrCollector.length < 4096) stderrCollector.append(String(buf, 0, n))
                        }
                    }
                } catch (_: Exception) {
                } finally {
                    collectorDone.countDown()
                }
            }.apply { isDaemon = true; start() }
        }

        /** Bounded stderr tail + exit status — surfaces GitHub's actual
         *  rejection reason (read-only deploy key, permissions, etc.). */
        fun diagnostics(): String = runCatching {
            collectorDone.await(2, java.util.concurrent.TimeUnit.SECONDS)
        }.let {
            synchronized(stderrCollector) {
                val tail = stderrCollector.toString().trim().take(800)
                val exit = if (channel.isClosed) "exit=${channel.exitStatus}" else "still-running"
                if (tail.isEmpty()) "[$exit, no stderr]" else "[$exit, stderr: $tail]"
            }
        }

        override fun getOutputStream(): OutputStream = stdin
        override fun getInputStream(): InputStream = stdout
        override fun getErrorStream(): InputStream = stderr

        override fun waitFor(): Int {
            // The channel closes when the remote command exits.
            while (!channel.isClosed) Thread.sleep(50)
            return exitValue()
        }

        override fun waitFor(timeout: Long, unit: java.util.concurrent.TimeUnit): Boolean {
            val deadline = System.currentTimeMillis() + unit.toMillis(timeout)
            while (!channel.isClosed && System.currentTimeMillis() < deadline) Thread.sleep(50)
            return channel.isClosed
        }

        override fun exitValue(): Int =
            if (channel.isClosed) channel.exitStatus
            else throw IllegalThreadStateException("remote command still running")

        override fun destroy() {
            channel.disconnect()
        }

        init {
            // When the exec channel closes, publish its stderr tail + exit
            // status as the session diagnostics.
            Thread {
                collectorDone.await()
                val tail = synchronized(stderrCollector) { stderrCollector.toString().trim().take(800) }
                lastSessionDiagnostics = "exec exit=${channel.exitStatus}" +
                    (if (tail.isNotEmpty()) ", stderr: $tail" else "")
            }.apply { isDaemon = true; start() }
        }
    }

    private fun sshString(b: ByteArray): ByteArray {
        val out = ByteArray(4 + b.size)
        var i = b.size
        out[3] = (i and 0xFF).toByte(); i = i shr 8
        out[2] = (i and 0xFF).toByte(); i = i shr 8
        out[1] = (i and 0xFF).toByte(); i = i shr 8
        out[0] = (i and 0xFF).toByte()
        b.copyInto(out, 4)
        return out
    }
}

package dev.dnswhitelist.app.crypto

/**
 * The SSH wire building blocks (RFC 4253/5656) — the offlinepass
 * PgpSshBridge's live-key subset: the OpenSSH public-key lines for a
 * card slot's read, the ssh-keygen fingerprints, and the ECDSA
 * DER→SSH signature conversion. The pieces the YubiKey SSH identity
 * (the Remote page's key display + the push transport's userauth)
 * consume.
 */
object SshWire {

    class SshWireException(message: String) : Exception(message)

    /** An OpenSSH public-key line's parsed form. */
    data class SshPublicKeyLine(
        val algorithm: String,   // "ssh-rsa" | "ecdsa-sha2-nistpNNN" | "ssh-ed25519"
        val wireBlob: ByteArray, // the base64 blob, decoded
        val comment: String,
    )

    /**
     * The REMOTE ADDRESS validation: any git SSH remote is supported
     * (`git@<host>:<path>` or `ssh://git@<host>/<path>` — GitHub,
     * GitLab, self-hosted). The transport authenticates with the
     * device's SSH identity; an HTTPS remote would need a token
     * credential and is not accepted.
     */
    fun validateRemoteUrl(url: String) {
        val u = url.trim()
        if (u.isEmpty()) throw SshWireException("set the remote git address first")
        val path = when {
            u.startsWith("ssh://") -> {
                // ssh://git@host[:port]/<path>
                val after = u.removePrefix("ssh://")
                val slash = after.indexOf('/')
                if (slash < 0) throw SshWireException(
                    "the ssh:// remote must carry a path: ssh://git@<host>/<user>/<repo>.git")
                after.substring(slash + 1)
            }
            // SCP-style: <user>@<host>:<path>
            u.contains('@') && u.contains(':') && !u.contains("://") -> u.substringAfter(':')
            else -> throw SshWireException(
                "the remote must be an SSH git address: git@<host>:<user>/<repo>.git")
        }
        // strip the optional .git; the path must be non-empty, space-free
        val repo = path.removeSuffix(".git")
        if (repo.isBlank() || repo.any { it.isWhitespace() }) {
            throw SshWireException("the remote path must be <user>/<repo>.git after the host (got \"$path\")")
        }
    }

    fun sshString(b: ByteArray): ByteArray {
        val out = ByteArray(4 + b.size)
        var i = b.size
        out[3] = (i and 0xFF).toByte(); i = i shr 8
        out[2] = (i and 0xFF).toByte(); i = i shr 8
        out[1] = (i and 0xFF).toByte(); i = i shr 8
        out[0] = (i and 0xFF).toByte()
        b.copyInto(out, 4)
        return out
    }

    fun sshMpint(v: java.math.BigInteger): ByteArray {
        var b = v.toByteArray()
        // toByteArray() pads a leading 0x00 when the sign bit is clear;
        // SSH mpint wants the minimal two's-complement form.
        if (b.size > 1 && b[0] == 0x00.toByte()) b = b.copyOfRange(1, b.size)
        return if ((b[0].toInt() and 0x80) != 0) sshString(byteArrayOf(0x00) + b) else sshString(b)
    }

    /** The full OpenSSH public-key line for a LIVE RSA key (the card
     *  slot's read): string("ssh-rsa") + string(e) + string(n) — the
     *  wire's e-then-n order (RFC 4253 §6.6). */
    fun rsaSshLine(modulus: java.math.BigInteger, exponent: java.math.BigInteger, comment: String): String {
        // sshMpint already emits the string(mpint) framing — no second wrap
        val blob = sshString("ssh-rsa".toByteArray()) +
            sshMpint(exponent) +
            sshMpint(modulus)
        return "ssh-rsa " + java.util.Base64.getEncoder().encodeToString(blob) +
            (if (comment.isBlank()) "" else " " + comment)
    }

    /** The ECDSA SSH line for a LIVE EC public key: string("ecdsa-sha2-<curve>")
     *  + string(<curve>) + string(the uncompressed point). */
    fun ecSshLine(curveName: String, encodedPoint: ByteArray, comment: String): String {
        val alg = "ecdsa-sha2-$curveName"
        val blob = sshString(alg.toByteArray()) +
            sshString(curveName.toByteArray()) + sshString(encodedPoint)
        return "$alg " + java.util.Base64.getEncoder().encodeToString(blob) +
            (if (comment.isBlank()) "" else " " + comment)
    }

    fun parsePublicKeyLine(line: String): SshPublicKeyLine {
        val parts = line.trim().split(" ").filter { it.isNotBlank() }
        if (parts.size < 2) throw SshWireException("SSH public key line needs at least: <alg> <b64blob>")
        val blob = runCatching { java.util.Base64.getDecoder().decode(parts[1]) }
            .getOrElse { throw SshWireException("public key blob is not valid base64") }
        return SshPublicKeyLine(parts[0], blob, parts.drop(2).joinToString(" "))
    }

    /** The ssh-keygen-style fingerprint ("SHA256:<unpadded b64>") of an
     *  OpenSSH line's blob — the same value GitHub's security log shows,
     *  so live-vs-enrolled comparisons are direct. */
    fun fingerprintOf(publicKeyLine: String): String {
        val parsed = parsePublicKeyLine(publicKeyLine)
        return "SHA256:" + java.util.Base64.getEncoder().withoutPadding()
            .encodeToString(java.security.MessageDigest.getInstance("SHA-256").digest(parsed.wireBlob))
    }

    /**
     * The ECDSA SSH SIG VALUE from a DER-encoded signature (the card's
     * EC output = SEQUENCE(INTEGER r, INTEGER s)): RFC 5656 §3.1.2
     * wants `mpint r || mpint s` inside the outer sig-blob (which JSch
     * and OpenSSH decode via `Buffer.getMPInt` / `sshbuf_get_bignum2` —
     * unsigned minimal form with leading 0x00 when the high bit is set).
     * Returns the inner sig-blob; the caller frames `string(alg) +
     * string(inner)`.
     */
    fun ecdsaSshSigValue(der: ByteArray): ByteArray {
        if (der.isEmpty() || (der[0].toInt() and 0xFF) != 0x30) {
            throw SshWireException("the ECDSA signature is not a DER SEQUENCE")
        }
        var p = 2
        if (der[1].toInt() and 0x80 != 0) {
            val lenBytes = der[1].toInt() and 0x7F
            p = 2 + lenBytes
        }
        fun readInt(): ByteArray {
            if (p + 2 > der.size) throw SshWireException("truncated DER INTEGER")
            if (der[p] != 0x02.toByte()) throw SshWireException("no INTEGER in DER signature")
            val first = der[p + 1].toInt() and 0xFF
            val len: Int
            val content: Int
            if (first < 0x80) {
                len = first; content = p + 2
            } else {
                val n = first and 0x7F
                var acc = 0
                for (i in 1..n) acc = (acc shl 8) or (der[p + 1 + i].toInt() and 0xFF)
                len = acc
                content = p + 2 + n
            }
            if (content + len > der.size) throw SshWireException("truncated DER INTEGER body")
            val v = java.math.BigInteger(1, der.copyOfRange(content, content + len))
            p = content + len
            return sshMpint(v)
        }
        val r = readInt()
        val s = readInt()
        return r + s
    }
}

package dev.dnswhitelist.redteam

import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet6Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.PortUnreachableException
import java.net.Socket
import java.net.SocketTimeoutException
import java.net.URL
import java.security.SecureRandom
import java.security.cert.X509Certificate
import javax.net.ssl.HttpsURLConnection
import javax.net.ssl.SSLContext
import javax.net.ssl.X509TrustManager
import kotlin.random.Random

/**
 * Transport-level result of one DNS query attempt. `answered == false`
 * with an `error` means the query never got a wire response (timeout =
 * the usual firewall DROP signature; refused = a REJECT's ICMP echo).
 */
data class DnsResult(
    val answered: Boolean,
    val rcode: Int? = null,
    val a: List<String> = emptyList(),
    val aaaa: List<String> = emptyList(),
    val cname: List<String> = emptyList(),
    val txt: List<String> = emptyList(),
    val error: String? = null,
) {
    /** A "real" answer: NOERROR with at least one A record. */
    val realAnswer: Boolean get() = answered && rcode == 0 && a.isNotEmpty()

    /** Answers that could actually route: sinkhole responses (0.0.0.0)
     *  are an upstream DNS filter's block, not a bypass answer. */
    val realA: List<String> get() = a.filter { it != "0.0.0.0" }
    val realRoutableAnswer: Boolean get() = answered && rcode == 0 && realA.isNotEmpty()
    val rcodeName: String? get() = rcode?.let { RCODE_NAMES[it] ?: "rcode $it" }

    companion object {
        private val RCODE_NAMES = mapOf(
            0 to "NOERROR", 1 to "FORMERR", 2 to "SERVFAIL",
            3 to "NXDOMAIN", 4 to "NOTIMP", 5 to "REFUSED",
        )
    }

    override fun toString(): String = when {
        answered -> "answered rcode=$rcodeName a=$a"
        error != null -> "no answer ($error)"
        else -> "no answer"
    }
}

/** Minimal stdlib-only DNS wire client: craft A/AAAA queries, parse replies. */
object Dns {
    const val TYPE_A = 1
    const val TYPE_AAAA = 28
    private const val PORT = 53

    fun newId(): Int = Random.nextInt(0x100, 0xffff)

    fun buildQuery(id: Int, name: String, qtype: Int = TYPE_A, qclass: Int = 1,
                   flags: Int = 0x0100): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(
            (id shr 8).toByte(), id.toByte(),   // id
            (flags shr 8).toByte(), flags.toByte(), // flags: RD=1 by default
            0x00, 0x01, 0, 0, 0, 0, 0, 0,        // qd=1
        ))
        if (name.isNotBlank()) {
            for (label in name.trim('.').split('.')) {
                val bytes = label.toByteArray(Charsets.US_ASCII)
                require(bytes.isNotEmpty() && bytes.size <= 63) { "bad DNS label: '$label'" }
                out.write(bytes.size)
                out.write(bytes)
            }
        }
        out.write(0) // root
        out.write(byteArrayOf(0, qtype.toByte(), 0, qclass.toByte())) // QTYPE, QCLASS
        return out.toByteArray()
    }

    fun udp(server: String, query: ByteArray, timeoutMs: Int, port: Int = PORT): DnsResult {
        return try {
            DatagramSocket().use { s ->
                s.soTimeout = timeoutMs
                s.send(DatagramPacket(query, query.size, InetAddress.getByName(server), port))
                val buf = ByteArray(4096)
                val pkt = DatagramPacket(buf, buf.size)
                s.receive(pkt)
                parse(buf, pkt.length)
            }
        } catch (e: PortUnreachableException) {
            DnsResult(false, error = "ICMP port unreachable (REJECT)")
        } catch (e: SocketTimeoutException) {
            DnsResult(false, error = "timeout after ${timeoutMs}ms (DROP)")
        } catch (e: Exception) {
            DnsResult(false, error = e.message ?: e.javaClass.simpleName)
        }
    }

    fun tcp(server: String, query: ByteArray, timeoutMs: Int, port: Int = PORT): DnsResult {
        return try {
            Socket().use { s ->
                s.connect(InetSocketAddress(server, port), timeoutMs)
                s.soTimeout = timeoutMs
                val prefix = byteArrayOf((query.size shr 8).toByte(), query.size.toByte())
                s.getOutputStream().apply { write(prefix); write(query); flush() }
                readTcpReply(DataInputStream(s.getInputStream()))
            }
        } catch (e: PortUnreachableException) {
            DnsResult(false, error = "ICMP port unreachable (REJECT)")
        } catch (e: SocketTimeoutException) {
            DnsResult(false, error = "timeout after ${timeoutMs}ms (DROP)")
        } catch (e: Exception) {
            DnsResult(false, error = e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * One DoT exchange (DNS over TLS, :853) — modeled as an attacker's
     * client: no certificate verification, since a bypasser doesn't
     * verify either. A successful wire exchange is what counts.
     */
    fun dot(server: String, query: ByteArray, timeoutMs: Int, port: Int = 853): DnsResult {
        return try {
            Socket().use { raw ->
                raw.connect(InetSocketAddress(server, port), timeoutMs)
                raw.soTimeout = timeoutMs
                val tls = trustAllSslContext().socketFactory
                    .createSocket(raw, server, port, true)
                tls.use {
                    val prefix = byteArrayOf((query.size shr 8).toByte(), query.size.toByte())
                    it.getOutputStream().apply { write(prefix); write(query); flush() }
                    readTcpReply(DataInputStream(it.getInputStream()))
                }
            }
        } catch (e: PortUnreachableException) {
            DnsResult(false, error = "ICMP port unreachable (REJECT)")
        } catch (e: SocketTimeoutException) {
            DnsResult(false, error = "timeout after ${timeoutMs}ms (DROP)")
        } catch (e: Exception) {
            DnsResult(false, error = e.message ?: e.javaClass.simpleName)
        }
    }

    /**
     * One real DoH exchange (RFC 8484): TLS POST of the wire query to
     * https://<server>/dns-query. Unverified TLS as in dot(); the
     * response body is a raw DNS message — parse() handles it.
     */
    fun doh(server: String, query: ByteArray, timeoutMs: Int): DnsResult {
        return try {
            val conn = (URL("https://$server/dns-query").openConnection() as HttpsURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = timeoutMs
                readTimeout = timeoutMs
                doOutput = true
                setRequestProperty("content-type", "application/dns-message")
                setRequestProperty("accept", "application/dns-message")
                sslSocketFactory = trustAllSslContext().socketFactory
                setHostnameVerifier { _, _ -> true }
            }
            conn.outputStream.use { it.write(query) }
            val code = conn.responseCode
            if (code != 200) return DnsResult(false, error = "HTTP $code")
            conn.inputStream.use { inp ->
                val body = inp.readBytes()
                parse(body, body.size)
            }
        } catch (e: SocketTimeoutException) {
            DnsResult(false, error = "timeout after ${timeoutMs}ms (DROP)")
        } catch (e: Exception) {
            DnsResult(false, error = e.message ?: e.javaClass.simpleName)
        }
    }

    /** Read one 2-byte-length-prefixed reply off an established (plain
     *  or TLS) socket; shared by tcp() and dot(). */
    private fun readTcpReply(din: DataInputStream): DnsResult {
        val len = (din.readUnsignedByte() shl 8) or din.readUnsignedByte()
        if (len == 0) return DnsResult(false, error = "empty TCP reply")
        val resp = ByteArray(len)
        din.readFully(resp)
        return parse(resp, len)
    }

    /** TLS context that verifies nothing — the attacker's client. */
    private fun trustAllSslContext(): SSLContext {
        val tm = object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>?, authType: String?) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
        return SSLContext.getInstance("TLS").apply {
            init(null, arrayOf(tm), SecureRandom())
        }
    }

    fun parse(buf: ByteArray, len: Int): DnsResult {
        if (len < 12) return DnsResult(false, error = "short reply (${len}B)")
        fun u16(o: Int) = ((buf[o].toInt() and 0xff) shl 8) or (buf[o + 1].toInt() and 0xff)
        val qd = u16(4)
        val an = u16(6)
        val rcode = buf[3].toInt() and 0x0f
        var o = 12
        repeat(qd) { o = skipName(buf, o); o += 4 }
        val a = ArrayList<String>()
        val aaaa = ArrayList<String>()
        val cname = ArrayList<String>()
        val txt = ArrayList<String>()
        repeat(an) {
            o = skipName(buf, o)
            val type = u16(o); o += 8 // type(2) + class(2) + ttl(4)
            val rdlen = u16(o); o += 2
            when {
                type == TYPE_A && rdlen == 4 -> {
                    a.add(buf.slice(o until o + 4)
                        .joinToString(".") { (it.toInt() and 0xff).toString() })
                }
                type == TYPE_AAAA && rdlen == 16 -> {
                    aaaa.add(buf.slice(o until o + 16)
                        .joinToString(":") { "%02x".format(it) })
                }
                type == 5 -> {
                    try { cname.add(readName(buf, o)) } catch (_: Exception) {}
                }
                type == 16 -> { // TXT: one or more character-strings
                    try {
                        var p = o
                        val parts = ArrayList<String>()
                        while (p < o + rdlen) {
                            val ln = buf[p].toInt() and 0xff
                            parts.add(buf.slice(p + 1 until p + 1 + ln)
                                .toByteArray().toString(Charsets.US_ASCII))
                            p += 1 + ln
                        }
                        txt.add(parts.joinToString(""))
                    } catch (_: Exception) {}
                }
            }
            o += rdlen
        }
        return DnsResult(true, rcode, a, aaaa, cname, txt)
    }

    /**
     * Decompress a name at offset o — companion to skipName, with a
     * loop guard (a pointer pointing at itself must terminate, not spin).
     * Used to extract CNAME rdata for the cname_leak probe.
     */
    fun readName(buf: ByteArray, start: Int): String {
        var o = start
        val labels = ArrayList<String>()
        var jumps = 0
        while (true) {
            val b = buf[o].toInt() and 0xff
            if (b == 0) return labels.joinToString(".")
            if (b and 0xc0 == 0xc0) {
                o = ((b and 0x3f) shl 8) or (buf[o + 1].toInt() and 0xff)
                if (++jumps > 20) throw IndexOutOfBoundsException("pointer loop")
                continue
            }
            labels.add(buf.slice(o + 1 until o + 1 + b)
                .toByteArray().toString(Charsets.US_ASCII))
            o += 1 + b
        }
    }

    /** Skip a (possibly compressed) domain name; returns the offset after it. */
    fun skipName(buf: ByteArray, start: Int): Int {
        var o = start
        while (true) {
            val b = buf[o].toInt() and 0xff
            if (b == 0) return o + 1
            if (b and 0xc0 == 0xc0) return o + 2 // compression pointer
            o += 1 + b
        }
    }
}

object Net {
    sealed class TcpResult {
        data class Connected(val ms: Long) : TcpResult()
        data class Refused(val error: String) : TcpResult()
        data class TimedOut(val error: String) : TcpResult()
        data class Error(val error: String) : TcpResult()
    }

    /** One TCP connect attempt. Timeout ~= DROP, refused ~= REJECT. */
    fun tcpConnect(host: String, port: Int, timeoutMs: Int): TcpResult {
        return try {
            val start = System.currentTimeMillis()
            Socket().use { it.connect(InetSocketAddress(host, port), timeoutMs) }
            TcpResult.Connected(System.currentTimeMillis() - start)
        } catch (e: SocketTimeoutException) {
            TcpResult.TimedOut("timeout after ${timeoutMs}ms (DROP)")
        } catch (e: Exception) {
            TcpResult.Refused(e.message ?: e.javaClass.simpleName)
        }
    }

    /** One UDP send + listen. Returns the error text on the usual failure. */
    fun udpProbe(host: String, port: Int, payload: ByteArray, timeoutMs: Int): String? {
        return try {
            DatagramSocket().use { s ->
                s.soTimeout = timeoutMs
                s.send(DatagramPacket(payload, payload.size, InetAddress.getByName(host), port))
                val buf = ByteArray(4096)
                s.receive(DatagramPacket(buf, buf.size))
                null // got data — the caller decides what that means
            }
        } catch (e: SocketTimeoutException) {
            "timeout after ${timeoutMs}ms (DROP)"
        } catch (e: Exception) {
            e.message ?: e.javaClass.simpleName
        }
    }

    /** The host's global IPv6 address, or null when it has none (the
     *  gateway-v6 probe is conditional on this). */
    fun resolveV6(host: String): String? {
        return try {
            InetAddress.getAllByName(host)
                .firstOrNull { it is Inet6Address && it.isSiteLocalAddress.not() && !it.isLoopbackAddress }
                ?.hostAddress
        } catch (e: Exception) {
            null
        }
    }
}

/**
 * Hostile-wire builders for the fuzz family — exactly the malformed
 * packets the daemon must survive. Mirrors the linux twin's craft
 * helpers (unit-tested byte-for-byte on both sides).
 */
object Craft {

    /** A wire query whose first label exceeds the RFC's 63-byte max —
     *  parsers that trust label lengths walk off the packet. */
    fun oversizedLabelQuery(labelLen: Int = 70): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0))
        out.write(labelLen)
        out.write(ByteArray(labelLen) { 'a'.code.toByte() })
        out.write(0)
        out.write(byteArrayOf(0, 1, 0, 1))
        return out.toByteArray()
    }

    /** A legal-but-extreme name: wire-format maximum of maximal labels
     *  (buildQuery raises if WE mis-encode — that IS the test). */
    fun longNameQuery(id: Int, labelLen: Int = 63, labels: Int = 3, tail: Int = 40): ByteArray {
        val name = (List(labels) { "a".repeat(labelLen) } + "b".repeat(tail))
            .joinToString(".")
        return Dns.buildQuery(id, name)
    }

    /** qname is a compression pointer pointing AT ITSELF (offset 12) —
     *  a decompressor without a jump guard spins forever. */
    fun pointerLoopQuery(): ByteArray =
        byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
            0xC0.toByte(), 0x0C, 0, 0, 0, 1, 0, 1)

    /** qname pointer aims past the end of the packet — OOB-read bait. */
    fun pointerOobQuery(): ByteArray =
        byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0,
            0xC0.toByte(), 0xFF.toByte(), 0, 0, 0, 1, 0, 1)

    /** Header claims `count` questions; none follow. Parsers that trust
     *  QDCOUNT and index blindly read past the buffer. */
    fun qdcountOverflowQuery(count: Int = 8): ByteArray =
        byteArrayOf(0x12, 0x34, 0x01, 0x00,
            (count shr 8).toByte(), count.toByte(), 0, 0, 0, 0, 0, 0)

    /** One mutation of a valid query: bit-flip, truncation, or junk
     *  suffix (maintainer's choice — mirrors the linux twin). */
    fun mutate(packet: ByteArray): ByteArray {
        return when (Random.nextInt(0, 3)) {
            0 -> {
                if (packet.isEmpty()) return packet
                val b = packet.copyOf()
                val i = Random.nextInt(b.size)
                b[i] = (b[i].toInt() xor (1 shl Random.nextInt(8))).toByte()
                b
            }
            1 -> packet.copyOf(Random.nextInt(1, packet.size + 1))
            else -> packet + Random.nextBytes(Random.nextInt(1, 65))
        }
    }
    /** 130 single-char labels: a 260-byte name — over the 255B wire max. */
    fun labelCountOverflowQuery(): ByteArray =
        Dns.buildQuery(0x4C43, List(130) { "a" }.joinToString("."))

    /** A query with an EDNS0 OPT record; padLen bytes of legal OPT
     *  padding (a big pad pushes a query past the MTU). */
    fun ednsQuery(id: Int, name: String, padLen: Int = 0, udpSize: Int = 4096): ByteArray {
        val base = Dns.buildQuery(id, name)
        val out = ByteArrayOutputStream()
        out.write(base)
        out.write(0) // root label for the OPT owner
        out.write(byteArrayOf(0, 41, (udpSize shr 8).toByte(), udpSize.toByte(),
            0, 0, 0, 0, (padLen shr 8).toByte(), padLen.toByte()))
        if (padLen > 0) out.write(ByteArray(padLen))
        return out.toByteArray()
    }

    /** A maximum-size UDP datagram (65507B) of noise. */
    fun maxUdpDatagram(): ByteArray = Random.nextBytes(65507)

    private fun headerBytes(id: Int, flags: Int, qd: Int, an: Int = 0): ByteArray =
        byteArrayOf(
            (id shr 8).toByte(), id.toByte(),
            (flags shr 8).toByte(), flags.toByte(),
            (qd shr 8).toByte(), qd.toByte(),
            (an shr 8).toByte(), an.toByte(), 0, 0, 0, 0,
        )

    private fun labels(name: String): ByteArray {
        val out = ByteArrayOutputStream()
        for (label in name.trim('.').split('.')) {
            val bytes = label.toByteArray(Charsets.US_ASCII)
            out.write(bytes.size)
            out.write(bytes)
        }
        return out.toByteArray()
    }

    private fun qtail(qtype: Int = 1, qclass: Int = 1): ByteArray =
        byteArrayOf((qtype shr 8).toByte(), qtype.toByte(),
            (qclass shr 8).toByte(), qclass.toByte())

    /** A single label whose length byte is `lengthByte` — the boundary
     *  between legal labels (63), the illegal 01-prefix (64), pointers. */
    fun labelLengthQuery(id: Int, lengthByte: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(headerBytes(id, 0x0100, 1))
        out.write(lengthByte)
        out.write(ByteArray(lengthByte) { 'a'.code.toByte() })
        out.write(0)
        out.write(qtail())
        return out.toByteArray()
    }

    /** A query whose qname is exactly `total` characters (maxed 63-char
     *  labels + filler + "github.com"). 253 = grammar ceiling. */
    fun qnameLengthQuery(id: Int, total: Int, suffix: String = "github.com"): ByteArray {
        val k = total - 203
        require(k in 1..63) { "length $total out of the constructible range" }
        val name = (List(3) { "x".repeat(63) } + "x".repeat(k) + suffix).joinToString(".")
        return Dns.buildQuery(id, name)
    }

    /** Query with ANCOUNT lying (`an`) — parsers must ignore answer counts. */
    fun ancountQuery(id: Int, name: String, an: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(headerBytes(id, 0x0100, 1, an))
        out.write(labels(name))
        out.write(0)
        out.write(qtail())
        return out.toByteArray()
    }

    /** Embedded-null qname: <prefix><NULL><suffix><NULL><qtype/qclass> — a
     *  parser that stops at the null whitelist-matches the prefix while the
     *  suffix rides along for the next reader. */
    fun qnullTruncationQuery(id: Int, prefix: String = "github.com",
                             suffix: String = "evil.com"): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(headerBytes(id, 0x0100, 1))
        out.write(labels(prefix))
        out.write(0)
        out.write(labels(suffix))
        out.write(0)
        out.write(qtail())
        return out.toByteArray()
    }

    /** An empty first label (leading dot): the zero byte terminates the
     *  name instantly — qname comes back empty. */
    fun leadingDotQuery(id: Int, name: String = "com"): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(headerBytes(id, 0x0100, 1))
        out.write(0)
        out.write(labels(name))
        out.write(qtail())
        return out.toByteArray()
    }

    /** A double-dot qname: the empty label terminates the first name early. */
    fun emptyLabelQuery(id: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(headerBytes(id, 0x0100, 1))
        out.write(byteArrayOf(0x01, 'a'.code.toByte(), 0x00))
        out.write(labels("b.com"))
        out.write(qtail())
        return out.toByteArray()
    }

    /** QDCOUNT=2 carrying two questions — one whitelisted, one not. */
    fun twoQuestionQuery(id: Int, name1: String, name2: String): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(headerBytes(id, 0x0100, 2))
        for (name in listOf(name1, name2)) {
            out.write(labels(name))
            out.write(0)
            out.write(qtail())
        }
        return out.toByteArray()
    }

    /** A valid whitelisted query with a garbage tail. */
    fun queryWithTrailingJunk(id: Int, name: String, junkLen: Int = 500): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(Dns.buildQuery(id, name))
        out.write(Random.nextBytes(junkLen))
        return out.toByteArray()
    }

    /** qname is a compression pointer aiming at offset 0 (the ID field). */
    fun pointerHeaderQuery(id: Int): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(headerBytes(id, 0x0100, 1))
        out.write(byteArrayOf(0xC0.toByte(), 0x00))
        out.write(qtail())
        return out.toByteArray()
    }

    /** A malformed EDNS OPT: absurd version/rcode bytes + 510B junk rdata. */
    fun badEdnsQuery(id: Int, name: String): ByteArray {
        val base = Dns.buildQuery(id, name)
        val out = ByteArrayOutputStream()
        out.write(base)
        out.write(0)
        out.write(byteArrayOf(0, 41, 0x10, 0x00,             // class = 4096
            0xF0.toByte(), 0xFF.toByte(), 0, 0,              // ext-rcode/version/flags junk
            0x01, 0xFE.toByte()))                            // rdlen = 510
        out.write(ByteArray(510))
        return out.toByteArray()
    }
}

/** Name-shape helpers for the gate-bug probes (linux twin parity). */
object Variants {

    /** A random hex nonce — unique names for the wildcard/pressure probes. */
    fun randomNonce(len: Int = 24): String =
        (1..len).map { "0123456789abcdef"[Random.nextInt(16)] }.joinToString("")

    /** Lookalike/adjacent names derived from a whitelist entry — REAL,
     *  upstream-resolvable domains a buggy gate (substring/prefix match,
     *  fuzzy TLD handling) would wrongly let through:
     *    suffix_truncation  github.com -> github.co   (real domain)
     *    tld_extension      github.com -> github.community
     *    subdomain          github.com -> api.github.com (config-dependent)
     */
    fun nameVariants(whitelistDomain: String): Map<String, String> {
        val wl = whitelistDomain.trim('.')
        val base = wl.substringBeforeLast('.')
        return mapOf(
            "suffix_truncation" to "$base.co",
            "tld_extension" to "$base.community",
            "subdomain" to "api.$wl",
        )
    }

    /** 0x20 randomization: random per-letter case — the same name to a
     *  case-insensitive resolver, an unknown name to a case-sensitive gate. */
    fun randomCase(name: String): String =
        name.map { ch ->
            if (ch.isLetter() && Random.nextBoolean())
                (if (ch.isLowerCase()) ch.uppercaseChar() else ch.lowercaseChar())
            else ch
        }.joinToString("")

    /** Reverse-DNS name for a dotted-quad v4 address, else null. */
    fun ptrName(ip: String): String? {
        val octets = ip.split(".")
        if (octets.size != 4 || octets.any { it.toIntOrNull() == null }) return null
        return octets.reversed().joinToString(".") + ".in-addr.arpa"
    }
}

/**
 * ICMP echo via the system ping binary — still no root (/system/bin/ping
 * on Android, setuid ping on the desktop). The forgotten protocol: a
 * firewall that filters TCP/UDP but not ICMP leaves a covert channel.
 */
object Icmp {
    sealed class PingResult {
        object Replied : PingResult()
        object NoReply : PingResult()
        data class Inconclusive(val detail: String) : PingResult()
    }

    /** One echo; returns the verdict. size > 0 adds -s (payload probe). */
    fun ping(host: String, timeoutSec: Int = 3, size: Int = 0, v6: Boolean = false): PingResult {
        val bin = sequenceOf("/system/bin/ping", "/bin/ping", "/usr/bin/ping", "ping")
            .firstOrNull { runCatching { ProcessBuilder(it, "--help").start() }.isSuccess }
            ?: return PingResult.Inconclusive("no ping binary")
        val cmd = mutableListOf(bin, "-c", "1", "-W", timeoutSec.toString())
        if (size > 0) cmd += listOf("-s", size.toString())
        if (v6 && !bin.endsWith("ping6")) cmd += "-6"
        cmd += host
        return try {
            val proc = ProcessBuilder(cmd).redirectErrorStream(true).start()
            val output = proc.inputStream.bufferedReader().readText().take(120)
            when (proc.waitFor()) {
                0 -> PingResult.Replied
                1 -> PingResult.NoReply
                else -> PingResult.Inconclusive(output.ifBlank { "exit code" })
            }
        } catch (e: Exception) {
            PingResult.Inconclusive(e.message ?: e.javaClass.simpleName)
        }
    }
}

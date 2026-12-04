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
    val error: String? = null,
) {
    /** A "real" answer: NOERROR with at least one A record. */
    val realAnswer: Boolean get() = answered && rcode == 0 && a.isNotEmpty()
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

    fun buildQuery(id: Int, name: String, qtype: Int = TYPE_A): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(byteArrayOf(
            (id shr 8).toByte(), id.toByte(),   // id
            0x01, 0x00,                          // flags: RD=1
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
        out.write(byteArrayOf(0, qtype.toByte(), 0, 1)) // QTYPE, QCLASS=IN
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
                val din = DataInputStream(s.getInputStream())
                val len = (din.readUnsignedByte() shl 8) or din.readUnsignedByte()
                if (len == 0) return DnsResult(false, error = "empty TCP reply")
                val resp = ByteArray(len)
                din.readFully(resp)
                parse(resp, len)
            }
        } catch (e: PortUnreachableException) {
            DnsResult(false, error = "ICMP port unreachable (REJECT)")
        } catch (e: SocketTimeoutException) {
            DnsResult(false, error = "timeout after ${timeoutMs}ms (DROP)")
        } catch (e: Exception) {
            DnsResult(false, error = e.message ?: e.javaClass.simpleName)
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
        repeat(an) {
            o = skipName(buf, o)
            val type = u16(o); o += 8 // type(2) + class(2) + ttl(4)
            val rdlen = u16(o); o += 2
            if (type == TYPE_A && rdlen == 4) {
                a.add(buf.slice(o until o + 4)
                    .joinToString(".") { (it.toInt() and 0xff).toString() })
            } else if (type == TYPE_AAAA && rdlen == 16) {
                aaaa.add(buf.slice(o until o + 16)
                    .joinToString(":") { "%02x".format(it) })
            }
            o += rdlen
        }
        return DnsResult(true, rcode, a, aaaa)
    }

    /** Skip a (possibly compressed) domain name; returns the offset after it. */
    private fun skipName(buf: ByteArray, start: Int): Int {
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

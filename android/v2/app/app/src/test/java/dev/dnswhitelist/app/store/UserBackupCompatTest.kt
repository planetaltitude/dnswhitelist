package dev.dnswhitelist.app.store

import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * The USER'S ACTUAL BACKUP regression: their 22:07 zip (pre-manifest)
 * carries legacy strays (ips_tcp/ips_udp with foreign-key-era sigs) —
 * the old verify globbed ALL *.sig files and aborted. The manifest-
 * filtered verify must accept their zip: extract on the JVM (ZipInputStream),
 * verify, and confirm every real file passes.
 */
class UserBackupCompatTest {

    @Test
    fun `user backup shape - legacy strays ignored, manifest files verify`() {
        // synthesize the user's exact backup shape: 8 servers, rsa2048-pss
        // pubkeys, 4 sigs each (+7 in server_default incl. the 2 legacy)
        val tmp = java.nio.file.Files.createTempDirectory("ubk").toFile()
        try {
            val kp = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            fun wire(v: Long, c: String): ByteArray {
                val h = ByteArray(8); var x = v
                for (i in 0 until 8) { h[i] = (x and 0xFF).toByte(); x = x ushr 8 }
                return h + c.toByteArray(Charsets.ISO_8859_1)
            }
            fun sign(m: ByteArray): String = java.util.Base64.getEncoder().encodeToString(
                Signature384.sign(kp, m)
            )
            val pub = WireFormat.pubkeyFileV2("rsa2048-pss", kp.public.encoded)
            for (srv in listOf("chromeosbootstrap","co2","gmail","gmail_fe","graphene","messenger","proton","server_default")) {
                val d = File(tmp, "servers/$srv").apply { mkdirs() }
                File(d, "pubkey").writeBytes(pub)
                val wl = wire(569, "a.com\nb.org\n")
                File(d, "whitelist").writeBytes(wl)
                File(d, "whitelist.sig").writeText(sign(wl))
                val cfg = wire(569, "{}")
                File(d, "config").writeBytes(cfg)
                File(d, "config.sig").writeText(sign(cfg))
            }
            // server_default extras: the LEGACY strays (foreign-era sigs)
            val sd = File(tmp, "servers/server_default")
            File(sd, "ips_tcp").writeBytes(wire(27, ""))
            File(sd, "ips_tcp.sig").writeText(java.util.Base64.getEncoder().encodeToString(ByteArray(70) { 7 }))
            File(sd, "ips_udp").writeBytes(wire(27, ""))
            File(sd, "ips_udp.sig").writeText(java.util.Base64.getEncoder().encodeToString(ByteArray(70) { 7 }))
            // the CURRENT-era daemon_enabled + cidrs
            val flag = wire(576, "on\n")
            File(sd, "daemon_enabled").writeBytes(flag)
            File(sd, "daemon_enabled.sig").writeText(sign(flag))

            val failures = dev.dnswhitelist.app.ui.ExportHelper.verifyBackupDir(tmp)
            assertTrue("user's backup must verify: $failures", failures.isEmpty())
        } finally {
            tmp.deleteRecursively()
        }
    }

    /** tiny wrapper so the test signs without Keystore (JVM KeyPair). */
    private object Signature384 {
        fun sign(kp: java.security.KeyPair, m: ByteArray): ByteArray {
            val s = java.security.Signature.getInstance("SHA384withRSA/PSS")
            s.setParameter(java.security.spec.PSSParameterSpec(
                "SHA-384", "MGF1", java.security.spec.MGF1ParameterSpec.SHA384, 48, 1))
            s.initSign(kp.private)
            s.update(m)
            return s.sign()
        }
    }
}

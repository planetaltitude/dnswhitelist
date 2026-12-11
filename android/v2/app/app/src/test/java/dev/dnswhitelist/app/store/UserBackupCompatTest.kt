package dev.dnswhitelist.app.store

import org.junit.Assert.assertFalse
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
            // AND the daemon's UNSIGNED runtime counter (connmark_gen —
            // the user's real backup carries it; the verify must NOT
            // demand a sig for it, and the extraction must drop it)
            val sd = File(tmp, "servers/server_default")
            File(sd, "connmark_gen").writeBytes(wire(9, ""))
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

    @Test
    fun `user backup shape - connmark_gen dropped at extraction (runtime state, not config)`() {
        val tmp = java.nio.file.Files.createTempDirectory("ucm").toFile()
        try {
            val kp = java.security.KeyPairGenerator.getInstance("RSA").apply { initialize(2048) }.generateKeyPair()
            fun wire(v: Long, c: String): ByteArray {
                val h = ByteArray(8); var x = v
                for (i in 0 until 8) { h[i] = (x and 0xFF).toByte(); x = x ushr 8 }
                return h + c.toByteArray(Charsets.ISO_8859_1)
            }
            val d = File(tmp, "servers/server_default").apply { mkdirs() }
            File(d, "pubkey").writeBytes(WireFormat.pubkeyFileV2("rsa2048-pss", kp.public.encoded))
            File(d, "connmark_gen").writeBytes(wire(9, ""))
            // zip it via the app's zipper (a fresh export would NOT include
            // connmark_gen — but an OLD zip like the user's does; simulate
            // by zipping with a raw stream, then extract with the app's
            // manifest filter)
            val baos = java.io.ByteArrayOutputStream()
            val zos = java.util.zip.ZipOutputStream(baos)
            zos.putNextEntry(java.util.zip.ZipEntry("servers/server_default/connmark_gen"))
            zos.write(wire(9, ""))
            zos.closeEntry()
            zos.putNextEntry(java.util.zip.ZipEntry("servers/server_default/whitelist"))
            zos.write(wire(1, "a.com\n"))
            zos.closeEntry()
            zos.close()
            val dst = java.nio.file.Files.createTempDirectory("ucx").toFile()
            dev.dnswhitelist.app.ui.ExportHelper.unzipToDir(
                java.io.ByteArrayInputStream(baos.toByteArray()), dst,
            )
            assertFalse(
                "connmark_gen must not reach the restored repo",
                File(dst, "servers/server_default/connmark_gen").exists(),
            )
            assertTrue(File(dst, "servers/server_default/whitelist").exists())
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

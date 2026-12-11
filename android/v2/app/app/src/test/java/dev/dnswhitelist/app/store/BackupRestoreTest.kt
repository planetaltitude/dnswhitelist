package dev.dnswhitelist.app.store

import dev.dnswhitelist.app.security.BackupCrypto
import dev.dnswhitelist.app.ui.ExportHelper
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.spec.MGF1ParameterSpec
import java.security.spec.PSSParameterSpec

/**
 * The backup/restore contract: a zip of the servers tree (all servers'
 * signed configs) restores a device from zero — after EVERY file verifies
 * against ITS OWN server's zipped pubkey (all-or-nothing; any failure
 * aborts), the rebuild re-signs everything with THIS device's key
 * (fresh history from v1 — restoring old sigs verbatim would deadlock:
 * this device cannot sign with the originating device's private key).
 *
 * The round trip covers the real producers: zipRepo (the export), the
 * section reader (the plaintext ruleset), parseLegacyFiltered +
 * readWireEntries (the restore-side set extraction).
 */
class BackupRestoreTest {

    @get:Rule
    val tmp = TemporaryFolder()

    // ── helpers: a real signing keypair (BC RSA-PSS — the JVM's default
    // provider lacks SHA384withRSA/PSS; BC ships it and is on the test
    // classpath via the app's vendored dependency) ──

    init {
        // register BC for the JVM tests (the app registers it at install
        // via the provider architecture automatically on some paths —
        // explicit here: tests must not depend on registration order)
        java.security.Security.addProvider(org.bouncycastle.jce.provider.BouncyCastleProvider())
    }

    private fun wireMessage(version: Long, content: String): ByteArray {
        val header = ByteArray(8)
        var v = version
        for (i in 0 until 8) {
            header[i] = (v and 0xFF).toByte()
            v = v ushr 8
        }
        return header + content.toByteArray(Charsets.ISO_8859_1)
    }

    private fun rsaKeypair(): java.security.KeyPair =
        KeyPairGenerator.getInstance("RSA").apply {
            initialize(2048)
        }.generateKeyPair()

    private fun rsaSign(kp: java.security.KeyPair, message: ByteArray): ByteArray {
        val sig = Signature.getInstance("SHA384withRSA/PSS")
        sig.setParameter(PSSParameterSpec(
            "SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1,
        ))
        sig.initSign(kp.private)
        sig.update(message)
        return sig.sign()
    }

    private fun rsaPubkeyV2(kp: java.security.KeyPair): ByteArray {
        val keyBytes = kp.public.encoded // X.509 SPKI (the wire encoding)
        return WireFormat.pubkeyFileV2("rsa2048-pss", keyBytes)
    }

    /** A fake repo: 2 servers with wire files signed by one keypair. */
    private fun fakeRepo(root: File, kp: java.security.KeyPair): File {
        val s1 = File(root, "servers/alpha").apply { mkdirs() }
        val s2 = File(root, "servers/beta").apply { mkdirs() }
        val pub = rsaPubkeyV2(kp)

        File(s1, "pubkey").writeBytes(pub)
        File(s1, "whitelist").writeBytes(wireMessage(10, "a.com\nb.org\n"))
        File(s1, "whitelist.sig").writeText(
            java.util.Base64.getEncoder().encodeToString(
                rsaSign(kp, wireMessage(10, "a.com\nb.org\n"))
            )
        )
        File(s1, "tcp/whitelist_cidrs").apply { parentFile.mkdirs() }
            .writeBytes(wireMessage(11, "1.2.3.4\n"))
        File(s1, "tcp/whitelist_cidrs.sig").writeText(
            java.util.Base64.getEncoder().encodeToString(
                rsaSign(kp, wireMessage(11, "1.2.3.4\n"))
            )
        )
        File(s1, "daemon_enabled").writeBytes(wireMessage(12, "on\n"))
        File(s1, "daemon_enabled.sig").writeText(
            java.util.Base64.getEncoder().encodeToString(
                rsaSign(kp, wireMessage(12, "on\n"))
            )
        )

        File(s2, "pubkey").writeBytes(pub)
        File(s2, "whitelist").writeBytes(wireMessage(13, "x.io\n"))
        File(s2, "whitelist.sig").writeText(
            java.util.Base64.getEncoder().encodeToString(
                rsaSign(kp, wireMessage(13, "x.io\n"))
            )
        )
        // beta carries NO cidrs files (optional-section case)

        // noise the real zip must skip: git internals + device logs
        File(root, ".git/objects/ab").apply { mkdirs() }
        File(root, ".git/objects/ab/cd").writeBytes(byteArrayOf(1, 2, 3))
        File(root, "devices/device_default/logs").apply { mkdirs() }
        File(root, "devices/device_default/logs/daemon.log").writeBytes(byteArrayOf(9, 9))
        return root
    }

    // ── zipRepo / unzipToDir ──

    @Test
    fun `zip round trip - manifest files survive, git devices legacy excluded`() {
        val root = tmp.newFolder("repo")
        val kp = rsaKeypair()
        fakeRepo(root, kp)
        // a LEGACY STRAY (pre-v2 ips_tcp, foreign-key era): must not ship
        File(root, "servers/alpha/ips_tcp").writeBytes(wireMessage(27, ""))
        File(root, "servers/alpha/ips_tcp.sig").writeText("AAAA")
        val out = ByteArrayOutputStream()
        val n = ExportHelper.zipRepo(root, out)

        val dst = tmp.newFolder("restored")
        val restored = ExportHelper.unzipToDir(ByteArrayInputStream(out.toByteArray()), dst)
        assertEquals(n, restored)

        assertTrue(File(dst, "servers/alpha/whitelist").exists())
        assertTrue(File(dst, "servers/beta/pubkey").exists())
        assertFalse("git internals must not ship", File(dst, ".git").exists())
        assertFalse("device logs must not ship", File(dst, "devices").exists())
        assertFalse(
            "legacy strays must not ship (their sigs can never verify)",
            File(dst, "servers/alpha/ips_tcp").exists(),
        )
        // 1:1: what zipRepo emits = what unzip accepts = what verify checks
        assertTrue(ExportHelper.verifyBackupDir(dst).isEmpty())
    }

    @Test
    fun `zip entries are relative paths (no leading slash, no dotdot)`() {
        val root = tmp.newFolder("repo2")
        fakeRepo(root, rsaKeypair())
        val out = ByteArrayOutputStream()
        ExportHelper.zipRepo(root, out)
        val text = out.toByteArray().toString(Charsets.ISO_8859_1)
        // entry names appear in the local file headers; the dangerous
        // shapes must be absent
        assertFalse(text.contains("../"))
    }

    @Test
    fun `zip-slip entry aborts extraction`() {
        // craft a zip with a ../ entry via raw ZipOutputStream
        val real = ByteArrayOutputStream()
        val z = java.util.zip.ZipOutputStream(real)
        z.putNextEntry(java.util.zip.ZipEntry("../evil.txt"))
        z.write(byteArrayOf(1))
        z.closeEntry()
        z.close()
        try {
            ExportHelper.unzipToDir(
                ByteArrayInputStream(real.toByteArray()),
                tmp.newFolder("slipdst"),
            )
            org.junit.Assert.fail("zip-slip must throw")
        } catch (e: SecurityException) {
            assertTrue(e.message!!.contains("zip-slip"))
        }
    }

    // ── verification (all-or-nothing) ──

    @Test
    fun `verify passes for a fully-signed backup`() {
        val root = tmp.newFolder("vrepo")
        val kp = rsaKeypair()
        fakeRepo(root, kp)
        val out = ByteArrayOutputStream()
        ExportHelper.zipRepo(root, out)
        val dst = tmp.newFolder("vrestored")
        ExportHelper.unzipToDir(ByteArrayInputStream(out.toByteArray()), dst)
        val failures = ExportHelper.verifyBackupDir(dst)
        assertTrue("expected clean, got: $failures", failures.isEmpty())
    }

    @Test
    fun `verify fails on tampered content (one byte)`() {
        val root = tmp.newFolder("trepo")
        val kp = rsaKeypair()
        fakeRepo(root, kp)
        // tamper: swap a.com for b.com (same length, same version header)
        val wl = File(root, "servers/alpha/whitelist")
        wl.writeBytes(wireMessage(10, "b.com\nb.org\n"))
        val out = ByteArrayOutputStream()
        ExportHelper.zipRepo(root, out)
        val dst = tmp.newFolder("trestored")
        ExportHelper.unzipToDir(ByteArrayInputStream(out.toByteArray()), dst)
        val failures = ExportHelper.verifyBackupDir(dst)
        assertTrue("tamper must fail verification", failures.isNotEmpty())
        assertTrue(failures.any { it.contains("whitelist") && it.contains("FAILED") })
    }

    @Test
    fun `verify fails on tampered sig`() {
        val root = tmp.newFolder("srepo")
        val kp = rsaKeypair()
        fakeRepo(root, kp)
        val sig = File(root, "servers/alpha/whitelist.sig")
        val flipped = sig.readText().toCharArray().also { it[10] = if (it[10] == 'A') 'B' else 'A' }
            .concatToString()
        sig.writeText(flipped)
        val out = ByteArrayOutputStream()
        ExportHelper.zipRepo(root, out)
        val dst = tmp.newFolder("srestored")
        ExportHelper.unzipToDir(ByteArrayInputStream(out.toByteArray()), dst)
        assertTrue(ExportHelper.verifyBackupDir(dst).isNotEmpty())
    }

    @Test
    fun `verify fails on missing servers dir or missing pubkey`() {
        val empty = tmp.newFolder("noservers")
        assertTrue(ExportHelper.verifyBackupDir(empty).isNotEmpty())
        val noPub = tmp.newFolder("nopub")
        File(noPub, "servers/lone").mkdirs()
        File(noPub, "servers/lone/whitelist.txt").writeBytes(wireMessage(1, "a.com\n"))
        File(noPub, "servers/lone/whitelist.txt.sig").writeText("AAAA")
        val failures = ExportHelper.verifyBackupDir(noPub)
        assertTrue(failures.any { it.contains("pubkey: missing") })
    }

    @Test
    fun `verify skips optional sections (server with no cidrs)`() {
        val root = tmp.newFolder("orepo")
        val kp = rsaKeypair()
        fakeRepo(root, kp)
        // beta has no cidrs files at all — must not fail
        val out = ByteArrayOutputStream()
        ExportHelper.zipRepo(root, out)
        val dst = tmp.newFolder("orestored")
        ExportHelper.unzipToDir(ByteArrayInputStream(out.toByteArray()), dst)
        val failures = ExportHelper.verifyBackupDir(dst)
        assertTrue("optional sections must skip: $failures", failures.isEmpty())
    }

    // ── the gate ──

    @Test
    fun `repoIsEmpty - fresh scaffold is empty, pubkey anywhere is not`() {
        val fresh = tmp.newFolder("fresh")
        assertTrue(ExportHelper.repoIsEmpty(fresh))
        val scaffold = tmp.newFolder("scaffold")
        File(scaffold, "servers/alpha").mkdirs() // dir but no pubkey
        assertTrue(ExportHelper.repoIsEmpty(scaffold))
        val configured = tmp.newFolder("configured")
        fakeRepo(configured, rsaKeypair())
        assertFalse(ExportHelper.repoIsEmpty(configured))
    }

    @Test
    fun `repoIsEmpty - a BARE pubkey (post-wipe scaffold) is still EMPTY`() {
        // the storage-wipe case: the app recreates the TOFU pin
        // immediately — pubkey alone must not count as "configured"
        val wiped = tmp.newFolder("wiped")
        File(wiped, "servers/server_default").mkdirs()
        File(wiped, "servers/server_default/pubkey").writeBytes(ByteArray(428))
        assertTrue(
            "wiped device (pubkey only) must offer import",
            ExportHelper.repoIsEmpty(wiped),
        )
    }

    @Test
    fun `repoIsEmpty - pubkey + any signed content file = configured`() {
        // each of these alone flips the gate (defense against a partial wipe)
        for (name in listOf(
            "whitelist", "whitelist.sig",
            "tcp/whitelist_cidrs", "tcp/whitelist_cidrs.sig",
            "udp/whitelist_cidrs", "config", "config.sig",
            "daemon_enabled", "daemon_enabled.sig",
        )) {
            val root = tmp.newFolder("cfg-${name.replace('/', '_')}")
            File(root, "servers/alpha").mkdirs()
            File(root, "servers/alpha/pubkey").writeBytes(ByteArray(10))
            File(root, "servers/alpha/$name").let { it.parentFile?.mkdirs(); it.writeBytes(ByteArray(4)) }
            assertFalse("pubkey + $name = configured", ExportHelper.repoIsEmpty(root))
        }
    }

    @Test
    fun `repoIsEmpty - one configured server among bare ones flips the gate`() {
        val root = tmp.newFolder("mixed")
        File(root, "servers/bare").mkdirs()
        File(root, "servers/bare/pubkey").writeBytes(ByteArray(10))
        val kp = rsaKeypair()
        File(root, "servers/full").mkdirs()
        File(root, "servers/full/pubkey").writeBytes(rsaPubkeyV2(kp))
        File(root, "servers/full/whitelist").writeBytes(wireMessage(1, "a.com\n"))
        assertFalse(ExportHelper.repoIsEmpty(root))
    }

    // ── the saved daemon_enabled flag ──

    @Test
    fun `daemon_enabled flag bodies parse from wire format`() {
        val dir = tmp.newFolder("flag")
        val on = File(dir, "on").writeBytes(wireMessage(1, "on\n"))
        assertEquals(
            "on",
            Canonicalizer.readWireEntries(File(dir, "on"))!!.first(),
        )
        File(dir, "off").writeBytes(wireMessage(2, "off\n"))
        assertEquals(
            "off",
            Canonicalizer.readWireEntries(File(dir, "off"))!!.first(),
        )
    }

    // ── the plaintext ruleset export (wire-aware sections) ──

    @Test
    fun `export sections carry no version-header fragments (the 9 echo)`() {
        val dir = tmp.newFolder("exp")
        File(dir, "whitelist").writeBytes(wireMessage(569, "a.com\nb.org\n"))
        File(dir, "tcp/whitelist_cidrs").apply { parentFile.mkdirs() }
            .writeBytes(wireMessage(569, "151.101.3.42\n"))
        val text = ExportHelper.buildRulesetText("srv", dir)
        assertTrue(text.contains("# --- whitelist ---"))
        assertTrue(text.contains("a.com"))
        assertTrue(text.contains("151.101.3.42"))
        // the actual "9" bug: 0x39 = '9' — no bare "9" line may appear
        assertFalse(text.lines().any { it.trim() == "9" })
        assertFalse("no raw header bytes", text.contains("\u0000"))
    }

    @Test
    fun `export section missing file renders empty not garbage`() {
        val dir = tmp.newFolder("exp2")
        val text = ExportHelper.buildRulesetText("srv", dir)
        // sections present, bodies empty
        assertTrue(text.contains("# --- whitelist ---"))
        assertFalse(text.contains("\u0000"))
    }

    // ── BackupCrypto directly (algorithm coverage) ──

    @Test
    fun `backupcrypto verifies rsa-pss wire messages directly`() {
        val kp = rsaKeypair()
        val pub = BackupCrypto.pubkeyFromV2(rsaPubkeyV2(kp).toString(Charsets.US_ASCII))
        assertNotNull(pub)
        val msg = wireMessage(7, "payload\n")
        val sig = rsaSign(kp, msg)
        assertTrue(BackupCrypto.verify(pub!!, msg, sig))
        // flipped byte → false (not an exception)
        val bad = msg.copyOf().also { it[10] = (it[10].toInt() xor 0x01).toByte() }
        assertFalse(BackupCrypto.verify(pub, bad, sig))
    }

    @Test
    fun `backupcrypto rejects unknown tags and garbage keys`() {
        val kp = rsaKeypair()
        val pub = BackupCrypto.pubkeyFromV2(rsaPubkeyV2(kp).toString(Charsets.US_ASCII))!!
        val wrongTag = BackupCrypto.BackupPubkey("ed25519-legacy", pub.raw)
        assertFalse(BackupCrypto.verify(wrongTag, wireMessage(1, "x"), ByteArray(32)))
        val garbageKey = BackupCrypto.BackupPubkey("rsa2048-pss", byteArrayOf(1, 2, 3))
        assertFalse(BackupCrypto.verify(garbageKey, wireMessage(1, "x"), ByteArray(32)))
    }

    @Test
    fun `pubkeyFromV2 - v2 file parses, legacy file does not`() {
        val kp = rsaKeypair()
        val v2 = rsaPubkeyV2(kp).toString(Charsets.US_ASCII)
        assertNotNull(BackupCrypto.pubkeyFromV2(v2))
        // legacy v1 file (no header) → null
        assertNull(BackupCrypto.pubkeyFromV2("YWJj\n"))
    }

    // ── merge semantics (import adds; restore replaces) ──

    @Test
    fun `mergeImport - page import unions into existing sets`() {
    // the pure merge math (the state class's sets are content-keyed):
    // import 2 domains onto 124 → 126, dedup collapses overlaps
    val existing = setOf("a.com", "b.com")
    val incoming = setOf("b.com", "c.com")
    val merged = existing + incoming
    assertEquals(setOf("a.com", "b.com", "c.com"), merged)
    assertEquals(3, merged.size)
}

    @Test
    fun `mergeImport - empty existing + incoming = incoming (fresh install import path)`() {
        val merged = emptySet<String>() + setOf("x.io")
        assertEquals(setOf("x.io"), merged)
    }

    @Test
    fun `import param - replace flag exists with default false (page flows merge)`() {
        // pin the signature: pages must NOT pass replace; the backup-restore
        // flow passes replace=true. The Kotlin default keeps one JVM method
        // with a synthetic $default overload.
        val defaultName = "import" + Char(36) + "default"
        val m = dev.dnswhitelist.app.store.WhitelistState::class.java.methods
            .firstOrNull { it.name == "import" }
        assertNotNull("import method must exist", m)
        val params = m!!.parameters
        // domainsIn, tcpIn, udpIn, signFn, context, replace
        assertEquals(6, params.size)
        assertEquals(java.lang.Boolean.TYPE, params[5].type)
        // the $default synthetic carries the mask (proves the default exists)
        val hasDefault = dev.dnswhitelist.app.store.WhitelistState::class.java.methods
            .any { it.name == defaultName }
        assertTrue("import must have a default value for replace", hasDefault)
    }
}

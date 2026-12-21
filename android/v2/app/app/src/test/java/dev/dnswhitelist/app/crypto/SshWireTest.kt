package dev.dnswhitelist.app.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec

/**
 * The SSH wire layer's JVM tests: the OpenSSH line shapes (RSA e-then-n,
 * ECDSA curve-named), the fingerprint round-trip, the ECDSA DER→SSH sig
 * conversion against REAL software ECDSA signatures (P-256, P-384, P-521)
 * AND against JSch's own SignatureECDSAN verifier, plus the DigestInfo
 * builder/stripper for every supported RSA/ECDSA algorithm.
 */
class SshWireTest {

    @Test
    fun rsaSshLine_verifiesAgainstJca() {
        val kpg = KeyPairGenerator.getInstance("RSA").apply { initialize(2048, SecureRandom()) }
        val kp = kpg.generateKeyPair()
        val rsa = kp.public as java.security.interfaces.RSAPublicKey
        val line = SshWire.rsaSshLine(rsa.modulus, rsa.publicExponent, "test")
        assertTrue(line.startsWith("ssh-rsa "))
        assertEquals("test", line.substringAfterLast(" "))
        val parsed = SshWire.parsePublicKeyLine(line)
        assertEquals("ssh-rsa", parsed.algorithm)
        // string(alg) + mpint(e) + mpint(n)
        val blob = parsed.wireBlob
        var off = 0
        fun readString(): ByteArray {
            val len = ((blob[off].toInt() and 0xFF) shl 24) or ((blob[off + 1].toInt() and 0xFF) shl 16) or
                ((blob[off + 2].toInt() and 0xFF) shl 8) or (blob[off + 3].toInt() and 0xFF)
            val out = blob.copyOfRange(off + 4, off + 4 + len)
            off += 4 + len
            return out
        }
        assertEquals("ssh-rsa", String(readString()))
        val e = BigInteger(1, readString())
        val n = BigInteger(1, readString())
        val rebuilt = java.security.KeyFactory.getInstance("RSA")
            .generatePublic(java.security.spec.RSAPublicKeySpec(n, e))
        assertArrayEquals(kp.public.encoded, rebuilt.encoded)
    }

    @Test
    fun ecSshLine_fingerprint_matchesTheEnrolledForm() {
        val kpg = KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"), SecureRandom())
        }
        val kp = kpg.generateKeyPair()
        val ec = kp.public as java.security.interfaces.ECPublicKey
        val point = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec("secp256r1")
            .curve.createPoint(ec.w.affineX, ec.w.affineY).getEncoded(false)
        val line = SshWire.ecSshLine("nistp256", point, "dnswhitelist-test")
        assertTrue(line.startsWith("ecdsa-sha2-nistp256 "))
        val fpLine = SshWire.fingerprintOf(line)
        val fpDirect = SshWire.fingerprintOf(SshWire.ecSshLine("nistp256", point, ""))
        assertEquals(fpLine, fpDirect)
        assertTrue(fpLine.startsWith("SHA256:"))
    }

    @Test
    fun ecdsaSshSigValue_convertsDerAndVerifiesViaJsch_allNistCurves() {
        val curves = listOf(
            Triple("secp256r1", "nistp256", "SHA256withECDSA"),
            Triple("secp384r1", "nistp384", "SHA384withECDSA"),
            Triple("secp521r1", "nistp521", "SHA512withECDSA"),
        )
        for ((jcaCurve, sshCurve, jcaSigAlg) in curves) {
            val kpg = KeyPairGenerator.getInstance("EC").apply {
                initialize(ECGenParameterSpec(jcaCurve), SecureRandom())
            }
            val kp = kpg.generateKeyPair()
            val ec = kp.public as java.security.interfaces.ECPublicKey
            val data = "the ssh handshake blob for $sshCurve".toByteArray()
            val der = Signature.getInstance(jcaSigAlg).apply {
                initSign(kp.private); update(data)
            }.sign()

            // 1. Convert DER -> RFC 5656 mpint(r) || mpint(s)
            val value = SshWire.ecdsaSshSigValue(der)
            val fullWire = SshWire.sshString("ecdsa-sha2-$sshCurve".toByteArray()) +
                SshWire.sshString(value)

            // 2. Verify with JSch's real ECDSA verifier (same format OpenSSH uses)
            val paramSpec = org.bouncycastle.jce.ECNamedCurveTable.getParameterSpec(jcaCurve)
            val fieldBytes = (paramSpec.curve.fieldSize + 7) / 8
            fun fixedCoord(v: BigInteger): ByteArray {
                val b = v.toByteArray()
                val stripped = if (b.size > 1 && b[0] == 0.toByte()) b.copyOfRange(1, b.size) else b
                val out = ByteArray(fieldBytes)
                stripped.copyInto(out, fieldBytes - stripped.size)
                return out
            }
            val cls = Class.forName(com.jcraft.jsch.JSch.getConfig("ecdsa-sha2-$sshCurve"))
                .asSubclass(com.jcraft.jsch.SignatureECDSA::class.java)
            val verifier = cls.getDeclaredConstructor().newInstance()
            verifier.init()
            verifier.setPubKey(fixedCoord(ec.w.affineX), fixedCoord(ec.w.affineY))
            verifier.update(data)
            assertTrue("JSch ECDSA verify failed for $sshCurve", verifier.verify(fullWire))
        }
    }

    @Test
    fun sshRsaPkcs1_digestInfo_roundTripsForRsaAndEcdsaAlgorithms() {
        val msg = "handshake session data".toByteArray()
        for ((alg, jcaHash) in listOf(
            "rsa-sha2-256" to "SHA-256",
            "rsa-sha2-512" to "SHA-512",
            "ecdsa-sha2-nistp256" to "SHA-256",
            "ecdsa-sha2-nistp384" to "SHA-384",
            "ecdsa-sha2-nistp521" to "SHA-512",
        )) {
            val di = SshRsaPkcs1.digestInfo(alg, msg)
            val extracted = SshRsaPkcs1.digestWithin(di)!!
            val expected = java.security.MessageDigest.getInstance(jcaHash).digest(msg)
            assertArrayEquals("digest mismatch for $alg", expected, extracted)
        }
    }

    @Test
    fun validateRemoteUrl_acceptsGitSshRemotesAndRejectsTheRest() {
        // the accepted shapes: SCP-style (any host) + ssh://
        SshWire.validateRemoteUrl("git@github.com:you/repo.git")
        SshWire.validateRemoteUrl("git@github.com:planetaltitude/dnswhitelist")
        SshWire.validateRemoteUrl("git@gitlab.com:you/repo.git")
        SshWire.validateRemoteUrl("git@git.example.com:whitelist/sync.git")
        SshWire.validateRemoteUrl("ssh://git@github.com/you/repo.git")
        SshWire.validateRemoteUrl("ssh://git@github.com:2222/you/repo.git")
        SshWire.validateRemoteUrl("  git@github.com:you/repo.git  ") // trimmed
        // rejects: empty, https, missing path, spaces
        for (bad in listOf(
            "",
            "   ",
            "https://github.com/you/repo.git",
            "git@github.com:",
            "git@github.com",
            "ssh://git@github.com",
            "git@github.com:you repo.git",
            "git@github.com:  ",
        )) {
            try {
                SshWire.validateRemoteUrl(bad)
                throw AssertionError("validateRemoteUrl accepted \"$bad\"")
            } catch (e: SshWire.SshWireException) {
                // expected
            }
        }
    }


    @Test
    fun fingerprintOf_roundTripsAcrossLineForms() {
        // a line built by rsaSshLine fingerprints identically when
        // re-serialized (the UI shows only the fingerprint; the copy
        // button carries the full line)
        val kpg = java.security.KeyPairGenerator.getInstance("RSA").apply {
            initialize(java.security.spec.RSAKeyGenParameterSpec(2048, java.security.spec.RSAKeyGenParameterSpec.F4))
        }
        val kp = kpg.generateKeyPair()
        val rsa = kp.public as java.security.interfaces.RSAPublicKey
        val line = SshWire.rsaSshLine(rsa.modulus, rsa.publicExponent, "dnswhitelist-test")
        val fp1 = SshWire.fingerprintOf(line)
        // the fingerprint is stable across trim/re-parse (the UI shows
        // the fingerprint; the copy button carries the full line)
        val fp2 = SshWire.fingerprintOf("  " + line + "  ")
        assertEquals(fp1, fp2)
        assertTrue(fp1.startsWith("SHA256:"))
        // a DIFFERENT key must fingerprint differently
        val other = SshWire.rsaSshLine(rsa.modulus.add(BigInteger.ONE), rsa.publicExponent, "")
        assertTrue(SshWire.fingerprintOf(other) != fp1)
    }
}

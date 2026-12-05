package dev.dnswhitelist.app.security

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

/**
 * The signing-algorithm ladder (assume-P256-broken policy): the tags are
 * the machine interface shared with the Rust daemon's SigAlgo — a tag
 * mismatch would break every pairing. Pure mappings only (Keystore paths
 * need a device).
 */
class SigningKeyTest {

    @Test
    fun `cert algorithm maps to the handoff algorithm`() {
        assertEquals(
            SigningKey.HandoffAlgo.ECDSA_P256,
            SigningKey.algoFromCertAlgorithm("EC"),
        )
        assertEquals(
            SigningKey.HandoffAlgo.RSA4096_PSS,
            SigningKey.algoFromCertAlgorithm("RSA"),
        )
        assertEquals(
            SigningKey.HandoffAlgo.ML_DSA_87,
            SigningKey.algoFromCertAlgorithm("ML-DSA"),
        )
    }

    @Test
    fun `unknown cert algorithms map to null (never guess)`() {
        assertNull(SigningKey.algoFromCertAlgorithm("DSA"))
        assertNull(SigningKey.algoFromCertAlgorithm(""))
    }

    @Test
    fun `tags match the daemon's SigAlgo contract exactly`() {
        assertEquals("mldsa87", SigningKey.HandoffAlgo.ML_DSA_87.tag)
        assertEquals("rsa4096-pss", SigningKey.HandoffAlgo.RSA4096_PSS.tag)
        assertEquals("ecdsa-p256", SigningKey.HandoffAlgo.ECDSA_P256.tag)
    }

    @Test
    fun `ladder order is strongest first`() {
        // RSA-4096-PSS on StrongBox is the DEFAULT (keygen proven on
        // this device); ML-DSA-87 (TEE-only) is the fallthrough; P-256
        // is the last resort.
        val order = listOf(
            SigningKey.HandoffAlgo.RSA4096_PSS,
            SigningKey.HandoffAlgo.ML_DSA_87,
            SigningKey.HandoffAlgo.ECDSA_P256,
        )
        assertEquals(order, SigningKey.HandoffAlgo.values().toList())
    }
}

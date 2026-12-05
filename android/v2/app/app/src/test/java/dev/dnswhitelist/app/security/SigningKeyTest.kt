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
            SigningKey.HandoffAlgo.RSA2048_PSS,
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
        assertEquals("rsa2048-pss", SigningKey.HandoffAlgo.RSA2048_PSS.tag)
        assertEquals("rsa4096-pss", SigningKey.HandoffAlgo.RSA4096_PSS.tag)
        assertEquals("ecdsa-p256", SigningKey.HandoffAlgo.ECDSA_P256.tag)
    }

    @Test
    fun `default keygen target is RSA-2048-PSS (StrongBox-mandated size)`() {
        // The single keygen target (no probes, no ladder): StrongBox
        // RSA-2048 — the ONLY RSA size the KeyMint spec requires
        // StrongBox to support; 3072/4096 rejected live with
        // UNSUPPORTED_KEY_SIZE. Padding authorization (the v1 bug) is
        // fixed in applyAlgoSpec.
        assertEquals("rsa2048-pss", SigningKey.DEFAULT_ALGO.tag)
        assertEquals(SigningKey.HandoffAlgo.RSA2048_PSS, SigningKey.DEFAULT_ALGO)
    }
}

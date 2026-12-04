package dev.dnswhitelist.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * NetAccess's pure decision + the FAILED: sentinel contract from the
 * surface-failures commit. The framework dance itself
 * (requestNetwork/bindProcessToNetwork) is not unit-testable; the
 * decision matrix and the error-channel contract are.
 */
class NetAccessTest {

    private fun caps(internet: Boolean, validated: Boolean) =
        NetAccess.Capabilities(hasInternet = internet, isValidated = validated)

    // ---- needsNetwork decision matrix ----

    @Test
    fun `no active network requests one`() {
        assertTrue(NetAccess.needsNetwork(null))
    }

    @Test
    fun `network without INTERNET capability requests one`() {
        assertTrue(NetAccess.needsNetwork(caps(internet = false, validated = false)))
    }

    @Test
    fun `internet but not validated requests one`() {
        // a network that cannot reach the internet blackholes UDP into
        // timeouts — the request is required even with INTERNET set
        assertTrue(NetAccess.needsNetwork(caps(internet = true, validated = false)))
    }

    @Test
    fun `validated internet network needs no request`() {
        assertFalse(NetAccess.needsNetwork(caps(internet = true, validated = true)))
    }

    // ---- FAILED: sentinel contract (RawPtr.verify → classify) ----

    private fun classifyWithRaw(verifyResult: String?) = PtrResolver.classify(
        "1.2.3.4", // ip-echo branch: bionic returns the IP
        lookup = { it },
        rawPtrVerify = { verifyResult },
    )

    @Test
    fun `FAILED transport failure maps to Failed with the detail`() {
        val r = classifyWithRaw("FAILED: 1.1.1.1: receive timed out")
        assertTrue(r is PtrResolver.Result.Failed)
        assertEquals("raw PTR query failed: 1.1.1.1: receive timed out",
            (r as PtrResolver.Result.Failed).error)
    }

    @Test
    fun `FAILED unreachable maps to Failed with the detail`() {
        val r = classifyWithRaw("FAILED: 8.8.8.8: Network is unreachable")
        assertTrue((r as PtrResolver.Result.Failed).error.contains("Network is unreachable"))
    }

    @Test
    fun `FAILED prefix can never parse as a hostname`() {
        // a resolver returning a literal "FAILED: ..." name would still
        // be a Failed verdict — the sentinel is reserved
        val r = classifyWithRaw("FAILED: not-a-real-ptr.example.com")
        assertTrue(r is PtrResolver.Result.Failed)
        assertFalse(r is PtrResolver.Result.Name)
    }

    @Test
    fun `real hostname still wins over the sentinel`() {
        val r = classifyWithRaw("ptr.example.com")
        assertEquals(PtrResolver.Result.Name("ptr.example.com"), r)
    }

    @Test
    fun `NXDOMAIN still verifies no-PTR`() {
        val r = classifyWithRaw("NXDOMAIN")
        assertEquals(PtrResolver.Result.NoPtr(verified = true), r)
    }

    @Test
    fun `null verify result stays unverified NoPtr`() {
        val r = classifyWithRaw(null)
        assertEquals(PtrResolver.Result.NoPtr(verified = false), r)
    }

    // ---- CancellationException must never be swallowed ----

    @Test
    fun `cancellation propagates out of classify`() {
        val ce = java.util.concurrent.CancellationException("scope cancelled")
        try {
            PtrResolver.classify("1.2.3.4",
                lookup = { throw ce },
                rawPtrVerify = null)
            org.junit.Assert.fail("CE must propagate")
        } catch (e: java.util.concurrent.CancellationException) {
            assertEquals(ce, e)
        }
    }
}

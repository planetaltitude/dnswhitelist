package dev.dnswhitelist.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * PTR result classification — the Stage 5 bug: Android's
 * InetAddress.getByName(ip).hostName returns THE IP ITSELF when no PTR
 * record exists, which previously displayed as a "resolved name" in
 * the destination slot.
 */
class PtrResolverTest {

    private val SRC = "10.75.238.186" // the client (never the lookup target)
    private val DST_GITHUB = "140.82.114.6"
    private val DST_MULLVAD = "45.83.222.99"

    @Test
    fun `real hostname classifies as Name`() {
        val r = PtrResolver.classify(DST_GITHUB) {
            "lb-140-82-114-6-iad.github.com" // what a PTR zone returns
        }
        assertTrue(r is PtrResolver.Result.Name)
        assertEquals("lb-140-82-114-6-iad.github.com", (r as PtrResolver.Result.Name).hostname)
    }

    @Test
    fun `android ip-echo classifies as NoPtr`() {
        val r = PtrResolver.classify(DST_MULLVAD) {
            DST_MULLVAD // Android's no-PTR behavior: hostname == input
        }
        assertEquals(PtrResolver.Result.NoPtr, r)
    }

    @Test
    fun `lookup exception classifies as Failed`() {
        val r = PtrResolver.classify(DST_GITHUB) {
            throw java.net.UnknownHostException(DST_GITHUB)
        }
        assertEquals(PtrResolver.Result.Failed, r)
    }

    @Test
    fun `null hostname classifies as Failed`() {
        val r = PtrResolver.classify(DST_GITHUB) { null }
        assertEquals(PtrResolver.Result.Failed, r)
    }

    @Test
    fun `blank hostname classifies as Failed`() {
        // defensive: empty string is neither a name nor the ip echo
        val r = PtrResolver.classify(DST_GITHUB) { "" }
        assertEquals(PtrResolver.Result.Failed, r)
    }

    @Test
    fun `client ip is never the lookup target by construction`() {
        // documents the fix: classify is invoked with the DST; a stray
        // call with SRC would classify as NoPtr (RFC1918, no PTR) —
        // the UI no longer passes src.
        val r = PtrResolver.classify(SRC) { SRC }
        assertEquals(PtrResolver.Result.NoPtr, r)
    }
}

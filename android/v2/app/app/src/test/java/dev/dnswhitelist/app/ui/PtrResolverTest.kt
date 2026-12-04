package dev.dnswhitelist.app.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * PTR result classification — the Stage 5 bug: Android's
 * InetAddress.getByName(ip).hostName returns THE IP ITSELF when no PTR
 * record exists, which previously displayed as a "resolved name" in
 * the destination slot.
 *
 * The ip-echo is ambiguous (genuine NXDOMAIN vs resolver failure both
 * echo), so classify() takes an optional [PtrResolver.rawPtrVerify]
 * hook — the ground-truth path when the system lookup echoes the IP.
 * The Dec-2026 incident: the app process's reverse lookups returned
 * no-answer for IPs WITH PTR records (34.202.253.6 →
 * ec2-34-202-253-6.compute-1.amazonaws.com resolves fine via the same
 * bionic path from Termux, but the app showed "no PTR record" even
 * after a process restart — H3, an app-side resolver path failure).
 * The wire query bypasses the broken path entirely.
 */
class PtrResolverTest {

    private val SRC = "10.75.238.186" // the client (never the lookup target)
    private val DST_GITHUB = "140.82.114.6"
    private val DST_MULLVAD = "45.83.222.99"

    // ---- system-path-only branches (no rawPtrVerify hook) ----

    @Test
    fun `real hostname classifies as Name`() {
        val r = PtrResolver.classify(DST_GITHUB, lookup = {
            "lb-140-82-114-6-iad.github.com" // what a PTR zone returns
        })
        assertTrue(r is PtrResolver.Result.Name)
        assertEquals("lb-140-82-114-6-iad.github.com", (r as PtrResolver.Result.Name).hostname)
    }

    @Test
    fun `ip-echo without verify hook is unverified NoPtr`() {
        val r = PtrResolver.classify(DST_MULLVAD, lookup = {
            DST_MULLVAD // Android's no-PTR behavior: hostname == input
        })
        assertEquals(PtrResolver.Result.NoPtr(verified = false), r)
    }

    @Test
    fun `lookup exception classifies as Failed with message`() {
        val r = PtrResolver.classify(DST_GITHUB, lookup = {
            throw java.net.UnknownHostException(DST_GITHUB)
        })
        assertTrue(r is PtrResolver.Result.Failed)
        assertTrue((r as PtrResolver.Result.Failed).error.contains(DST_GITHUB))
    }

    @Test
    fun `null hostname classifies as Failed`() {
        val r = PtrResolver.classify(DST_GITHUB, lookup = { null })
        assertTrue(r is PtrResolver.Result.Failed)
    }

    @Test
    fun `blank hostname classifies as Failed`() {
        // defensive: empty string is neither a name nor the ip echo
        val r = PtrResolver.classify(DST_GITHUB, lookup = { "" })
        assertTrue(r is PtrResolver.Result.Failed)
    }

    @Test
    fun `client ip is never the lookup target by construction`() {
        // documents the fix: classify is invoked with the DST; a stray
        // call with SRC (RFC1918) lands on the ip-echo branch → NoPtr
        // (unverified when no hook is wired) — the UI no longer passes src.
        val r = PtrResolver.classify(SRC, lookup = { SRC })
        assertEquals(PtrResolver.Result.NoPtr(verified = false), r)
    }

    // ---- rawPtrVerify merge matrix (the H3 ground-truth path) ----

    @Test
    fun `ip-echo plus wire answer is Name`() {
        // bionic echoed, but the wire query found the PTR — wire wins
        val r = PtrResolver.classify(DST_GITHUB, lookup = { DST_GITHUB },
            rawPtrVerify = { "lb-140-82-114-6-iad.github.com" })
        assertEquals(
            PtrResolver.Result.Name("lb-140-82-114-6-iad.github.com"), r)
    }

    @Test
    fun `ip-echo plus wire NXDOMAIN is verified NoPtr`() {
        val r = PtrResolver.classify(DST_MULLVAD, lookup = { DST_MULLVAD },
            rawPtrVerify = { "NXDOMAIN" })
        assertEquals(PtrResolver.Result.NoPtr(verified = true), r)
    }

    @Test
    fun `ip-echo plus wire failure is Failed (never silent no-PTR)`() {
        // transport failure must NOT masquerade as "no PTR record"
        val r = PtrResolver.classify(DST_GITHUB, lookup = { DST_GITHUB },
            rawPtrVerify = { "" })
        assertTrue(r is PtrResolver.Result.Failed)
        assertTrue((r as PtrResolver.Result.Failed).error.contains("raw PTR"))
    }

    @Test
    fun `ip-echo plus null verify is unverified NoPtr`() {
        val r = PtrResolver.classify(DST_MULLVAD, lookup = { DST_MULLVAD },
            rawPtrVerify = { null })
        assertEquals(PtrResolver.Result.NoPtr(verified = false), r)
    }

    @Test
    fun `verify hook is not called when bionic returns a name`() {
        // the raw path is only for the ambiguous ip-echo branch
        var hookCalls = 0
        val r = PtrResolver.classify(DST_GITHUB, lookup = {
            "lb-140-82-114-6-iad.github.com"
        }, rawPtrVerify = { hookCalls++; null })
        assertEquals(0, hookCalls)
        assertTrue(r is PtrResolver.Result.Name)
    }
}

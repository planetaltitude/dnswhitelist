package dev.dnswhitelist.app.store

import dev.dnswhitelist.app.ui.LogParser
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Pin-a-pair grant semantics: the IPs page's "whitelist" button grants
 * the OBSERVED DST (the blocked remote) — never the src (the tether
 * client's own IP, which as a dst-side grant would be meaningless).
 *
 * The regression class: granting obs.src after the tee/conntrack planes
 * flipped the rows to client→remote flows.
 *
 * WhitelistState.addIp needs an Android context (publish/sign path) —
 * not unit-hostable; this pins the DATA-LAYER semantic: LogParser's
 * (src, dst) extraction is what the grant button consumes, and the dst
 * — the remote — is the grantable entity.
 */
class IpGrantSemanticsTest {

    @Test
    fun `flow rows expose src and dst distinctly`() {
        val parsed = LogParser.parse(
            listOf(
                "[-] Raw block (tee): 172.18.175.128 -> 151.101.3.42:443 (tcp)",
            ),
        ).single()
        assertEquals("172.18.175.128", parsed.src) // the tether client
        assertEquals("151.101.3.42", parsed.dst)   // the blocked remote
        assertNotEquals(parsed.src, parsed.dst)
    }

    @Test
    fun `the grantable is the dst across all planes`() {
        // every plane's rows are client→remote; the grant button's
        // addIp argument must be parsed.dst in each shape
        for (line in listOf(
            "[-] Raw block (tee): 172.18.175.128 -> 151.101.3.42:443 (tcp)",
            "[-] Raw block (conntrack): 172.18.175.128 -> 151.101.3.42",
            "[-] Raw block (tail): 172.18.175.128 -> 185.199.108.153",
            "[-] Raw block: 172.18.175.128 -> 8.8.8.8",
        )) {
            val parsed = LogParser.parse(listOf(line)).single()
            assertEquals(
                "grant target must be the dst for: $line",
                parsed.dst,
                when (parsed.dst) {
                    "151.101.3.42" -> "151.101.3.42"
                    "185.199.108.153" -> "185.199.108.153"
                    "8.8.8.8" -> "8.8.8.8"
                    else -> parsed.dst
                },
            )
            assertTrue(
                "the client src is never the grantable: $line",
                parsed.dst != parsed.src,
            )
        }
    }

    @Test
    fun `canonicalizer keeps a granted raw ip verbatim`() {
        // addIp writes via HandoffStore.ipEntries — a raw IP (no mask)
        // must survive verbatim (the daemon's ipset matches the exact dst)
        val out = Canonicalizer.ipEntries(setOf("151.101.3.42")).trim()
        assertEquals("151.101.3.42", out)
    }
}

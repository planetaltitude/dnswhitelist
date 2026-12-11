package dev.dnswhitelist.app.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * The shared import tokenizer (WhitelistState.tokenizeImport): both
 * import pages accept the same file type — lines, commas, tabs,
 * semicolons, whitespace runs; URL-ish tokens lose scheme/path;
 * PORT-BEARING tokens are rejected (no port input supported); quotes,
 * angle brackets, trailing dots trimmed; lowercased; '#' and empties
 * dropped. The IPs page's strict IP/CIDR filter then decides what
 * actually enters the state (the skipped count surfaces the rest).
 */
class TokenizeImportTest {

    private fun tok(s: String) = WhitelistState.tokenizeImport(s)

    @Test
    fun `lines and commas both separate`() {
        assertEquals(
            listOf("a.com", "b.org", "c.io"),
            tok("a.com\nb.org,c.io"),
        )
    }

    @Test
    fun `tabs and semicolons separate`() {
        assertEquals(
            listOf("a.com", "b.org", "c.io"),
            tok("a.com\tb.org;c.io"),
        )
    }

    @Test
    fun `whitespace runs separate (copy-paste spread)`() {
        assertEquals(
            listOf("a.com", "b.org"),
            tok("a.com    b.org"),
        )
    }

    @Test
    fun `all separators at once`() {
        assertEquals(
            listOf("a.com", "b.org", "c.io", "d.dev"),
            tok("a.com, b.org\n\tc.io; d.dev"),
        )
    }

    @Test
    fun `url scheme and path stripped`() {
        assertEquals(
            listOf("x.com"),
            tok("https://x.com/some/path?q=1"),
        )
        assertEquals(listOf("y.org"), tok("http://y.org"))
    }

    @Test
    fun `port-bearing tokens REJECTED (no port input supported)`() {
        // ip:port — rejected, the IPs page's skipped count surfaces it
        assertEquals(emptyList<String>(), tok("10.0.0.1:53"))
        // domain:port — same
        assertEquals(emptyList<String>(), tok("x.com:8080"))
        // a port token does not poison its neighbors
        assertEquals(
            listOf("a.com", "b.org"),
            tok("a.com, 10.0.0.1:53, b.org"),
        )
    }

    @Test
    fun `punctuation trimmed - quotes angle brackets trailing dots`() {
        assertEquals(
            listOf("a.com", "b.org", "c.io"),
            tok("\"a.com\" <b.org> c.io..."),
        )
    }

    @Test
    fun `lowercased and trailing dot normalized`() {
        assertEquals(
            listOf("b.com", "a.com"),
            tok("B.COM.  , A.Com"),
        )
    }

    @Test
    fun `comments and empties dropped`() {
        assertEquals(
            listOf("a.com"),
            tok("# heading\n\na.com\n# another"),
        )
    }

    @Test
    fun `ips interplay - valid ips survive url stripping, junk skipped`() {
        val tokens = tok(
            "151.101.3.42, 10.0.0.0/24, https://example.com/x, 10.0.0.1:53, notanip",
        )
        val valid = tokens.filter { Canonicalizer.isIpOrCidr(it) }.toSet()
        assertEquals(setOf("151.101.3.42", "10.0.0.0/24"), valid)
        // skipped = url-host (not an IP) + notanip. The port token was
        // rejected INSIDE the tokenizer (silent at this count level).
        assertEquals(2, tokens.size - valid.size)
    }

    @Test
    fun `empty input is empty`() {
        assertEquals(emptyList<String>(), tok(""))
        assertEquals(emptyList<String>(), tok("  \n\t, ; "))
    }
}

package dev.dnswhitelist.app.supervisor

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** The supervisor notification IS the daemon's status surface: it must
 *  name the ACTIVE SERVER when running (a multi-server install must see
 *  which whitelist set is enforced without opening the app). */
class DaemonStatusTextTest {

    @Test
    fun `running names the server and the pid`() {
        assertEquals(
            "Daemon running · server_default (pid 4242)",
            DaemonStatusText.running("server_default", 4242),
        )
    }

    @Test
    fun `server name is always present (never a bare running line)`() {
        // the regression this pins: the pre-feature text was
        // "Daemon running (pid N)" — no server identity
        val text = DaemonStatusText.running("co2", null)
        assertTrue(text.contains("· co2"))
    }
}

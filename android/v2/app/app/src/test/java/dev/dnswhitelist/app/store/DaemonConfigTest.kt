package dev.dnswhitelist.app.store

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Daemon config contract: the daemon re-reads TEARDOWN_POLICY from the
 * config FILE at teardown time, so the app must write it on toggle AND
 * on spawn — this pins the exact JSON the file must carry for each
 * policy (fail_open not applying on close was the bug: the file held
 * the spawn-time policy).
 */
class DaemonConfigTest {

    @Test
    fun `teardown policy is embedded for all three modes`() {
        for (mode in listOf("fail_closed", "fail_open", "keep_alive")) {
            val json = DeviceStore.daemonConfigText("/data/x/servers/s1", mode)
            assertTrue(json.contains("\"TEARDOWN_POLICY\": \"$mode\""))
        }
    }

    @Test
    fun `handoff dir is baked into both dir keys`() {
        val json = DeviceStore.daemonConfigText("/data/x/servers/co2", "fail_closed")
        assertTrue(json.contains("\"HANDOFF_DIR\": \"/data/x/servers/co2\""))
        assertTrue(json.contains("\"STATE_DIR\": \"/data/x/servers/co2\""))
    }

    @Test
    fun `strict json - no trailing comma before closing brace`() {
        val json = DeviceStore.daemonConfigText("/x", "fail_open")
        val flat = json.replace(Regex("\\s+"), "")
        // inner object closes, then the outer one: "…<last-value>\"}}"
        assertTrue(flat.endsWith("\"TEARDOWN_POLICY\":\"fail_open\"}}"))
    }

    @Test
    fun `required daemon keys all present`() {
        val json = DeviceStore.daemonConfigText("/x", "fail_closed")
        for (key in listOf(
            "TETHER_INTERFACES", "TETHER_SUBNETS", "PROXY_LISTEN_PORT",
            "UPSTREAM_DNS", "WHITELIST_CHAIN", "MAIN_CHAIN",
            "AFWALL_RETURN_CHAINS", "AP_ISOLATE", "START_AT_BOOT",
            "HANDOFF_DIR", "STATE_DIR", "TEARDOWN_POLICY",
        )) {
            assertTrue("missing $key", json.contains("\"$key\""))
        }
    }

    @Test
    fun `start_at_boot defaults on and follows the toggle`() {
        // default ON (the safe posture: enforcement resumes after a
        // reboot); absent = the boot receiver starts the daemon (the
        // daemon's parse also defaults true — pre-feature configs keep
        // parsing unchanged)
        val default = DeviceStore.daemonConfigText("/x", "fail_closed")
        assertTrue(default.contains("\"START_AT_BOOT\": true"))
        val off = DeviceStore.daemonConfigText("/x", "fail_closed", startAtBoot = false)
        assertTrue(off.contains("\"START_AT_BOOT\": false"))
        // a START_AT_BOOT-only change must NOT be a firewall-shape fact:
        // the daemon hot-swaps it (no restart) — the JSON shape otherwise
        // identical is the property the hot-reload diff keys on
        assertEquals(
            default.replace("\"START_AT_BOOT\": true", "\"START_AT_BOOT\": false"),
            off,
        )
    }

    @Test
    fun `ap isolate defaults on and round-trips off`() {
        val json = DeviceStore.daemonConfigText("/x", "fail_closed")
        assertTrue("default ON", json.contains("\"AP_ISOLATE\": true"))
        val off = DeviceStore.daemonConfigText("/x", "fail_closed", apIsolate = false)
        assertTrue("explicit OFF", off.contains("\"AP_ISOLATE\": false"))
        // the daemon parses bool strictly: no quotes
        assertTrue(!off.contains("\"AP_ISOLATE\": \"false\""))
    }

    @Test
    fun `default tether interfaces are the fixed wlan1 and eth0`() {
        val json = DeviceStore.daemonConfigText("/x", "fail_closed")
        assertTrue(
            json.contains("\"TETHER_INTERFACES\": [\"wlan1\", \"eth0\"]"),
        )
        // subnets stay empty: the daemon auto-detects live addresses and
        // self-heals renumbering (static subnets blackhole renumbered
        // tethers)
        assertTrue(json.contains("\"TETHER_SUBNETS\": [],"))
    }

    @Test
    fun `usb tether toggle appends the gadget names only when on`() {
        // OFF (default): the config carries the base list unchanged
        assertEquals(
            DeviceStore.effectiveTetherInterfaces(false),
            DeviceStore.DEFAULT_TETHER_INTERFACES,
        )
        // ON: the USB gadget names appended after the base pair —
        // vendor-dependent (usb0, rndis0, ncm0: RC1's device presented
        // NCM and the usb0/rndis0 rules never matched it)
        val json = DeviceStore.daemonConfigText(
            "/x", "fail_closed",
            tetherInterfaces = DeviceStore.effectiveTetherInterfaces(true),
        )
        assertTrue(
            json.contains(
                "\"TETHER_INTERFACES\": [\"wlan1\", \"eth0\", \"usb0\", \"rndis0\", \"ncm0\"]",
            ),
        )
        assertTrue(json.contains("\"TETHER_SUBNETS\": [],"))
    }

    @Test
    fun `custom tether interfaces serialize in order and subnets stay empty`() {
        val json = DeviceStore.daemonConfigText(
            "/x", "fail_closed",
            tetherInterfaces = listOf("usb0", "wlan1"),
        )
        assertTrue(json.contains("\"TETHER_INTERFACES\": [\"usb0\", \"wlan1\"]"))
        assertTrue(json.contains("\"TETHER_SUBNETS\": [],"))
    }
}

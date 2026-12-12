package dev.dnswhitelist.redteam

import android.net.wifi.WifiManager
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.InetAddress

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val prefs = getSharedPreferences("redteam", MODE_PRIVATE)
        // Detection wins over the saved pref: a renumbered tether (vpnhotspot)
        // heals on every launch; the pref only fills in when detection is blind.
        val autoGateway = detectGateway()

        fun pref(key: String, def: String) = prefs.getString(key, def) ?: def

        // Config fields live in RunState too: unsaved edits survive activity
        // recreation (minimize -> return) alongside the run state. The `by`
        // delegate keeps the call sites unchanged.
        var gateway by RunState.stringField("gateway", autoGateway ?: pref("gateway", ""))
        var whitelistDomain by RunState.stringField("whitelistDomain", pref("whitelistDomain", "github.com"))
        var blockedDomain by RunState.stringField("blockedDomain", pref("blockedDomain", "redteam.blocked.invalid"))
        var hardcodedResolver by RunState.stringField("hardcodedResolver", pref("hardcodedResolver", "8.8.8.8"))
        var blockedIp by RunState.stringField("blockedIp", pref("blockedIp", "1.1.1.1"))
        var peerIp by RunState.stringField("peerIp", pref("peerIp", ""))
        var staticIp by RunState.stringField("staticIp", pref("staticIp", "151.101.3.42"))
        var realBlockedDomain by RunState.stringField("realBlockedDomain", pref("realBlockedDomain", "example.com"))

        fun persist() = prefs.edit()
            .putString("gateway", gateway).putString("whitelistDomain", whitelistDomain)
            .putString("blockedDomain", blockedDomain)
            .putString("hardcodedResolver", hardcodedResolver)
            .putString("blockedIp", blockedIp).putString("peerIp", peerIp)
            .putString("staticIp", staticIp)
            .putString("realBlockedDomain", realBlockedDomain)
            .apply()

        fun cfgFromFields() = Cfg(
            gateway = gateway.trim(),
            whitelistDomain = whitelistDomain.trim(),
            blockedDomain = blockedDomain.trim(),
            hardcodedResolver = hardcodedResolver.trim(),
            blockedIp = blockedIp.trim(),
            peerIp = peerIp.trim().takeIf { it.isNotEmpty() },
            staticIp = staticIp.trim().takeIf { it.isNotEmpty() },
            realBlockedDomain = realBlockedDomain.trim(),
        )

        fun runSuite() {
            if (RunState.running || RunState.stopping) return
            persist()
            RunState.launchRun(cfgFromFields())
        }

        fun stopSuite() = RunState.stopSuite()

        setContent {
            MaterialTheme {
                Surface(Modifier.fillMaxSize()) {
                    Column(Modifier.fillMaxSize().padding(12.dp)) {
                        Text("DNS Red Team", style = MaterialTheme.typography.headlineSmall)
                        Text(
                            "run on a TETHERED CLIENT (Wi-Fi/USB) — verifies the firewall's posture from the client side",
                            style = MaterialTheme.typography.bodySmall,
                        )
                        Spacer(Modifier.height(8.dp))
                        ConfigField("Gateway IP (tether router)", gateway) { gateway = it }
                        ConfigField("Whitelisted domain", whitelistDomain) { whitelistDomain = it }
                        ConfigField("Blocked domain", blockedDomain) { blockedDomain = it }
                        ConfigField("Hardcoded resolver IP", hardcodedResolver) { hardcodedResolver = it }
                        ConfigField("Blocked IP", blockedIp) { blockedIp = it }
                        ConfigField("Peer client IP (optional)", peerIp) { peerIp = it }
                        ConfigField("Whitelisted IP (static, from the IP whitelist files)",
                            staticIp) { staticIp = it }
                        ConfigField("Real blocked domain (resolvable, NOT whitelisted)",
                            realBlockedDomain) { realBlockedDomain = it }

                        Row(verticalAlignment = Alignment.CenterVertically) {
                            val idle = !RunState.running && !RunState.stopping
                            Button(onClick = {
                                if (idle) runSuite() else stopSuite()
                            }, enabled = idle || RunState.running) {
                                Text(if (idle) "Run suite"
                                     else if (RunState.stopping) "Stopping…"
                                     else "Stop")
                            }
                            if (RunState.running) {
                                Spacer(Modifier.width(12.dp))
                                val done = RunState.results.count { it.outcome != Outcome.RUNNING }
                                Text("$done / ${RunState.results.size}",
                                    style = MaterialTheme.typography.bodySmall)
                            }
                            Spacer(Modifier.width(12.dp))
                            val clipboard = LocalClipboardManager.current
                            OutlinedButton(onClick = {
                                clipboard.setText(AnnotatedString(report(RunState.results)))
                            }, enabled = RunState.results.isNotEmpty()) { Text("Copy report") }
                        }

                        Spacer(Modifier.height(8.dp))
                        Column(
                            Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
                        ) {
                            RunState.results.grouped().forEach { (group, groupResults) ->
                                Text(group,
                                    style = MaterialTheme.typography.titleMedium,
                                    modifier = Modifier.padding(top = 8.dp))
                                groupResults.forEach { r -> ResultCard(r) }
                            }
                        }
                    }
                }
            }
        }
    }

    /**
     * Best-effort tether gateway detection from the OS's own IP config —
     * no live probing. Layer 1: the installed default route(s) across all
     * networks via ConnectivityManager/LinkProperties (covers Wi-Fi AND
     * USB-ethernet tethering, unlike dhcpInfo). Layer 2: the DHCP-provided
     * DNS servers (on this tether the daemon phone IS the resolver).
     * Layer 3: the Wi-Fi DHCP lease. Detection wins over the saved pref so
     * a renumbered tether (vpnhotspot) heals automatically; the pref is
     * only the last resort.
     */
    private fun detectGateway(): String? {
        defaultRouteGateway()?.let { return it }
        dnsServerGateway()?.let { return it }
        return dhcpGateway()
    }

    /** Layer 1: default-route gateway from LinkProperties on any network.
     *  @Suppress(DEPRECATION): allNetworks is API-31-deprecated with NO
     *  enumeration replacement (the documented alternative — NetworkCallback
     *  tracking — only sees networks the callbacks fire for; a probe needs
     *  the full list. Re-evaluate if the warning ever becomes a failure.) */
    @Suppress("DEPRECATION")
    private fun defaultRouteGateway(): String? {
        return try {
            val cm = applicationContext.getSystemService(CONNECTIVITY_SERVICE)
                as android.net.ConnectivityManager
            val candidates = ArrayList<Pair<String, String>>() // ifname to gateway
            for (net in cm.allNetworks) {
                val lp = cm.getLinkProperties(net) ?: continue
                for (r in lp.routes) {
                    val gw = r.gateway ?: continue
                    if (!r.isDefaultRoute) continue
                    if (gw is java.net.Inet4Address) // the suite is v4-plane
                        candidates.add((lp.interfaceName ?: "") to gw.hostAddress!!)
                }
            }
            pickRouteCandidate(candidates)
        } catch (e: Exception) {
            null
        }
    }

    /** Layer 2: DHCP-provided DNS servers (tether gateway doubles as resolver).
     *  @Suppress(DEPRECATION): allNetworks — same rationale as
     *  defaultRouteGateway (no enumeration replacement). */
    @Suppress("DEPRECATION")
    private fun dnsServerGateway(): String? {
        return try {
            val cm = applicationContext.getSystemService(CONNECTIVITY_SERVICE)
                as android.net.ConnectivityManager
            val candidates = ArrayList<Pair<String, String>>()
            for (net in cm.allNetworks) {
                val lp = cm.getLinkProperties(net) ?: continue
                for (dns in lp.dnsServers) {
                    if (dns is java.net.Inet4Address && !dns.isLoopbackAddress)
                        candidates.add((lp.interfaceName ?: "") to dns.hostAddress!!)
                }
            }
            pickRouteCandidate(candidates)
        } catch (e: Exception) {
            null
        }
    }

    /** Layer 2: Wi-Fi DHCP lease (fallback for states layer 1 misses).
     *  @Suppress(DEPRECATION): dhcpInfo — deprecated Wi-Fi DHCP peek; the
     *  modern path is LinkProperties (layers 1-2 above cover it). This
     *  fallback catches the states those miss (VPN-only, callback-quiet). */
    @Suppress("DEPRECATION")
    private fun dhcpGateway(): String? {
        return try {
            val wifi = applicationContext.getSystemService(WIFI_SERVICE) as WifiManager
            val dhcp = wifi.dhcpInfo ?: return null
            val g = dhcp.gateway
            if (g == 0) return null
            String.format("%d.%d.%d.%d",
                g and 0xff, (g shr 8) and 0xff, (g shr 16) and 0xff, (g shr 24) and 0xff)
        } catch (e: Exception) {
            null
        }
    }

    /**
     * The UI is going away (recreate, swipe-away, back): interrupt a live
     * run — the in-flight probe finishes, the tail is marked STOPPED.
     * Results survive (process-scoped) so the partial report stays visible;
     * process death is a fresh app by design.
     */
    override fun onDestroy() {
        super.onDestroy()
        RunState.interruptIfRunning("activity destroyed")
    }
}

private fun List<TestResult>.grouped(): Map<String, List<TestResult>> =
    groupBy { it.group }.toSortedMap(compareBy { Suite.probes.indexOfFirst { p -> p.group == it } })

/**
 * Deterministic tie-break among default routes: prefer the tether
 * interfaces the daemon serves (eth0 = USB, then wlan*), then any named
 * interface, then unnamed; later entries with the same rank lose to
 * earlier ones (LinkProperties enumeration order).
 */
internal fun pickRouteCandidate(candidates: List<Pair<String, String>>): String? {
    fun rank(iface: String): Int = when {
        iface == "eth0" -> 0
        iface.startsWith("wlan") -> 1
        iface.isNotEmpty() -> 2
        else -> 3
    }
    return candidates.minByOrNull { (iface, _) -> rank(iface) }?.second
}

private fun report(results: List<TestResult>): String = buildString {
    appendLine("DNS Red Team report")
    appendLine("===================")
    Suite.probes.forEach { probe ->
        val r = results.firstOrNull { it.id == probe.id } ?: return@forEach
        appendLine("[${r.outcome}] ${r.id} — ${r.observed}")
    }
}

@Composable
private fun ConfigField(label: String, value: String, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        label = { Text(label) },
        singleLine = true,
        textStyle = TextStyle(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
        modifier = Modifier.fillMaxWidth().padding(vertical = 2.dp),
    )
}

@Composable
private fun ResultCard(r: TestResult) {
    val color = when (r.outcome) {
        Outcome.PASS -> Color(0xFF1B5E20)
        Outcome.FAIL -> Color(0xFFB71C1C)
        Outcome.SKIP -> Color(0xFF616161)
        Outcome.RUNNING -> Color(0xFF0D47A1)
        Outcome.STOPPED -> Color(0xFF8D6E63)
    }
    val bg = when (r.outcome) {
        Outcome.PASS -> Color(0xFFE8F5E9)
        Outcome.FAIL -> Color(0xFFFFEBEE)
        Outcome.SKIP -> Color(0xFFF5F5F5)
        Outcome.RUNNING -> Color(0xFFE3F2FD)
        Outcome.STOPPED -> Color(0xFFEFEBE9)
    }
    Column(Modifier.fillMaxWidth().padding(vertical = 3.dp).background(bg, MaterialTheme.shapes.small).padding(8.dp)) {
        Row(verticalAlignment = Alignment.CenterVertically) {
            Text(r.outcome.name, color = color, fontWeight = androidx.compose.ui.text.font.FontWeight.Bold,
                style = MaterialTheme.typography.labelLarge)
            Spacer(Modifier.width(8.dp))
            Text(r.id, fontFamily = FontFamily.Monospace, fontSize = 13.sp)
        }
        Text("expected: ${r.expected}", style = MaterialTheme.typography.bodySmall)
        if (r.observed.isNotBlank()) {
            Text("observed: ${r.observed}", style = MaterialTheme.typography.bodySmall, color = color)
        }
        r.note?.let { Text("note: ${it}", style = MaterialTheme.typography.bodySmall, fontStyle = androidx.compose.ui.text.font.FontStyle.Italic) }
    }
}

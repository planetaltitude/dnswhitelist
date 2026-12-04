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
import kotlinx.coroutines.launch
import java.net.InetAddress

class MainActivity : ComponentActivity() {

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val prefs = getSharedPreferences("redteam", MODE_PRIVATE)
        val autoGateway = detectGateway() ?: ""

        fun pref(key: String, def: String) = prefs.getString(key, def) ?: def

        var gateway by mutableStateOf(pref("gateway", autoGateway))
        var whitelistDomain by mutableStateOf(pref("whitelistDomain", "github.com"))
        var blockedDomain by mutableStateOf(pref("blockedDomain", "redteam.blocked.invalid"))
        var hardcodedResolver by mutableStateOf(pref("hardcodedResolver", "8.8.8.8"))
        var blockedIp by mutableStateOf(pref("blockedIp", "1.1.1.1"))
        var peerIp by mutableStateOf(pref("peerIp", ""))
        var realBlockedDomain by mutableStateOf(pref("realBlockedDomain", "example.com"))

        fun persist() = prefs.edit()
            .putString("gateway", gateway).putString("whitelistDomain", whitelistDomain)
            .putString("blockedDomain", blockedDomain)
            .putString("hardcodedResolver", hardcodedResolver)
            .putString("blockedIp", blockedIp).putString("peerIp", peerIp)
            .putString("realBlockedDomain", realBlockedDomain)
            .apply()

        val results = mutableStateListOf<TestResult>()
        var running by mutableStateOf(false)
        val scope = kotlinx.coroutines.MainScope()

        fun runSuite() {
            if (running) return
            persist()
            val cfg = Cfg(
                gateway = gateway.trim(),
                whitelistDomain = whitelistDomain.trim(),
                blockedDomain = blockedDomain.trim(),
                hardcodedResolver = hardcodedResolver.trim(),
                blockedIp = blockedIp.trim(),
                peerIp = peerIp.trim().takeIf { it.isNotEmpty() },
                realBlockedDomain = realBlockedDomain.trim(),
            )
            results.clear()
            results.addAll(Suite.probes.map {
                TestResult(it.id, it.group, it.expected, "", Outcome.RUNNING)
            })
            running = true
            scope.launch {
                val summary = kotlinx.coroutines.withContext(Dispatchers.IO) {
                    val session = Session()
                    val out = ArrayList<TestResult>()
                    Suite.probes.forEachIndexed { i, probe ->
                        results[i] = results[i].copy(outcome = Outcome.RUNNING)
                        val r = probe.run(cfg, session)
                        out.add(r)
                        results[i] = r
                    }
                    out
                }
                running = false
            }
        }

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
                        ConfigField("Real blocked domain (resolvable, NOT whitelisted)",
                            realBlockedDomain) { realBlockedDomain = it }

                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Button(onClick = { runSuite() }, enabled = !running) {
                                Text(if (running) "Running…" else "Run suite")
                            }
                            Spacer(Modifier.width(12.dp))
                            val clipboard = LocalClipboardManager.current
                            OutlinedButton(onClick = {
                                clipboard.setText(AnnotatedString(report(results)))
                            }, enabled = results.isNotEmpty()) { Text("Copy report") }
                        }

                        Spacer(Modifier.height(8.dp))
                        Column(
                            Modifier.fillMaxSize().verticalScroll(rememberScrollState()),
                        ) {
                            results.grouped().forEach { (group, groupResults) ->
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

    /** Best-effort tether gateway detection (Wi-Fi DHCP lease). */
    private fun detectGateway(): String? {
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
}

private fun List<TestResult>.grouped(): Map<String, List<TestResult>> =
    groupBy { it.group }.toSortedMap(compareBy { Suite.probes.indexOfFirst { p -> p.group == it } })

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
    }
    val bg = when (r.outcome) {
        Outcome.PASS -> Color(0xFFE8F5E9)
        Outcome.FAIL -> Color(0xFFFFEBEE)
        Outcome.SKIP -> Color(0xFFF5F5F5)
        Outcome.RUNNING -> Color(0xFFE3F2FD)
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

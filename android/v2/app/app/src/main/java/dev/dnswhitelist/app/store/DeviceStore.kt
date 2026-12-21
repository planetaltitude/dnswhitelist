package dev.dnswhitelist.app.store

import android.content.Context
import java.io.File

/**
 * Device identity + active-server binding (the DEVICE head).
 *
 * Repo layout (two heads, linux-shaped):
 *   devices/<device>/logs/daemon.log + active_server
 *   servers/<name>/  {whitelist.txt, udp/whitelist_cidrs, tcp/…, sigs, pubkey}
 *
 * The device is stable across server swaps; the server is switchable.
 */
object DeviceStore {

    const val DEFAULT_DEVICE = "device_default"
    const val DEFAULT_SERVER = "server_default"
    private const val PREFS = "device"

    /**
     * Fixed tether interface set (decision): the vpnhotspot Wi-Fi hotspot
     * (wlan1) and the ethernet tether (eth0). Extending later = changing
     * this constant — the daemon side is already interface-count-agnostic.
     *
     * GATING CONTRACT: the USB tethering toggle below mutates the
     * EFFECTIVE list at runtime, and that change goes through
     * [dev.dnswhitelist.app.security.Gatekeeper.authenticate] (fresh
     * screenlock prompt) before persisting to prefs and re-signing the
     * config — same as every whitelist change. The gate lives where a
     * human chooses WHICH interfaces are covered; the daemon's mid-run
     * subnet self-heal must stay ungated.
     */
    val DEFAULT_TETHER_INTERFACES = listOf("wlan1", "eth0")

    /**
     * Optional USB tether interfaces (Settings toggle, default OFF).
     * The client-facing gadget iface is vendor-dependent: `usb0`
     * (most devices), `rndis0` (Samsung/Qualcomm legacy RNDIS),
     * `ncm0` (the modern NCM class — the name RC1's device actually
     * presented; the RC1 logs' usb0/rndis0 rules never matched it).
     * Off by default on purpose: USB network drivers have a weaker
     * security record than ethernet, and a malicious cable or USB
     * accessory can present itself as a tether client. With the toggle
     * on but nothing plugged in, the daemon's subnet resolution drops
     * the unused names (no IPv4 → no rules) — they are inert.
     */
    const val USB_TETHER_PREF = "usb_tether"
    const val AP_ISOLATE_PREF = "ap_isolate"
    const val START_AT_BOOT_PREF = "start_at_boot"
    const val BLOCK_OFF_TUNNEL_DNS_PREF = "block_off_tunnel_dns"
    val USB_TETHER_INTERFACES = listOf("usb0", "rndis0", "ncm0")

    /**
     * The CONFINEMENT-JUMP set (row E of the firewall matrix): every
     * tether-capable iface gets a `DNSWL_FWD_CONFINE` jump REGARDLESS
     * of the USB toggle — an unconfigured-but-plugged USB iface is
     * LOCKED DOWN (no passthrough, no DNS), never unruled. The jump
     * set is a constant; only the CONFINEMENT CONTENTS (the loose
     * form's per-iface RETURNs) follow the toggle via
     * [configuredTetherInterfaces].
     */
    val CANDIDATE_TETHER_INTERFACES: List<String> =
        DEFAULT_TETHER_INTERFACES + USB_TETHER_INTERFACES

    /** The list the signed config carries: base + USB when opted in. */
    fun effectiveTetherInterfaces(usbTetherEnabled: Boolean): List<String> =
        if (usbTetherEnabled) DEFAULT_TETHER_INTERFACES + USB_TETHER_INTERFACES
        else DEFAULT_TETHER_INTERFACES

    /** The list the signed config carries: base + USB when opted in —
     *  also the loose confinement's passthrough set. Single source:
     *  the service's guard, the config writer, and the daemon's
     *  coverage all read this shape. */
    fun configuredTetherInterfaces(context: Context): List<String> =
        effectiveTetherInterfaces(
            context.getSharedPreferences("settings", Context.MODE_PRIVATE)
                .getBoolean(USB_TETHER_PREF, false),
        )

    /** Sanitize a user-entered name to a folder-safe id. */
    fun sanitize(name: String): String =
        name.trim().lowercase()
            .map { c -> if (c.isLetterOrDigit() || c == '_' || c == '-') c else '_' }
            .joinToString("")
            .trim { it == '_' || it == '-' }
            .take(48)
            .ifEmpty { "unnamed" }

    fun deviceName(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return prefs.getString("device", null) ?: DEFAULT_DEVICE
    }

    fun deviceDir(context: Context): File =
        File(repoRoot(context), "devices/${deviceName(context)}").apply { mkdirs() }

    fun activeServer(context: Context): String {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        return prefs.getString("active_server", null)
            ?: File(deviceDir(context), "active_server").takeIf { it.exists() }
                ?.readText()?.trim()?.takeIf { it.isNotEmpty() }
            ?: DEFAULT_SERVER
    }

    /**
     * The daemon_enabled flag's LAST-KNOWN UI state (the signed file is
     * the authority; this prefs mirror is written at the same gated
     * moment and read by the toggle before the daemon's own load).
     * Absent pref = enabled (pre-flag installs).
     */
    fun readDaemonEnabled(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .getBoolean("daemon_enabled", true)

    fun setDaemonEnabled(context: Context, enabled: Boolean) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putBoolean("daemon_enabled", enabled).apply()
    }

    /** Set the active server: pref mirror + the tracked binding file. */
    fun setActiveServer(context: Context, server: String) {
        val id = sanitize(server)
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
            .edit().putString("active_server", id).apply()
        val f = File(deviceDir(context), "active_server")
        f.writeText("$id\n")
    }

    /** Enumerate servers: the directories under servers/. */
    fun listServers(context: Context): List<String> =
        File(repoRoot(context), "servers")
            .listFiles { f -> f.isDirectory }
            ?.map { it.name }
            ?.sorted()
            ?: emptyList()

    /** Create a server folder (idempotent). */
    fun createServer(context: Context, name: String): String {
        val id = sanitize(name)
        val dir = File(File(repoRoot(context), "servers"), id)
        dir.mkdirs()
        return id
    }

    /** The one shared JGit repo root. */
    fun repoRoot(context: Context): File =
        File(context.filesDir, "whitelist-repo").apply { mkdirs() }

    /** Server folder: handoff files + version floors live HERE. */
    fun serverDir(context: Context, serverId: String): File =
        File(File(repoRoot(context), "servers"), sanitize(serverId)).apply { mkdirs() }

    /** Repo-relative path for JGit staging: server/<id>. */
    fun serverRepoPath(serverId: String): String = "servers/${sanitize(serverId)}"

    /** daemon.log path (device head, gitignored via .gitignore). */
    fun logFile(context: Context): File =
        File(File(deviceDir(context), "logs").apply { mkdirs() }, "daemon.log")

    /**
     * Migration (first run of the two-head layout): the pre-profile
     * state (legacy handoff dir + repo files at root) moves into
     * servers/\<server\>/ plus devices/\<device\>/logs/. One-shot: guarded
     * by a pref flag. The server name comes from the migration prompt
     * (empty → device_default).
     */
    fun migrateLegacyIfNeeded(context: Context, serverName: String) {
        val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
        if (prefs.getBoolean("migrated_two_head", false)) return
        val serverId = sanitize(serverName)
        val legacyHandoff = File(context.filesDir, "handoff")
        val legacyRepo = File(context.filesDir, "whitelist-repo")

        // server head: move handoff files + repo root files
        val serverDir = serverDir(context, serverId)
        if (legacyHandoff.exists()) {
            legacyHandoff.listFiles()?.forEach { f ->
                val dst = File(serverDir, f.name)
                if (!dst.exists()) f.renameTo(dst)
            }
            legacyHandoff.deleteRecursively()
        }
        val serverRoot = File(legacyRepo, "servers").apply { mkdirs() }
        if (legacyRepo.exists()) {
            // move tracked root files into the server folder
            // legacy flat names → linux shapes during the move
            val renames = listOf(
                "whitelist.txt" to "whitelist.txt",
                "ips_tcp.txt" to "tcp/whitelist_cidrs",
                "ips_udp.txt" to "udp/whitelist_cidrs",
            )
            renames.forEach { (src, dstName) ->
                val f = File(legacyRepo, src)
                if (f.exists()) {
                    val dst = File(serverDir, dstName)
                    if (!dst.exists()) {
                        dst.parentFile?.mkdirs()
                        f.renameTo(dst)
                    }
                }
            }
        }
        serverRoot.mkdirs()

        // Migrate per-server version counters: the legacy keys were
        // "version_<base>"; the scoped keys are "version_<server>_<base>".
        // Skipping this left the new counter at 0 → the app republished
        // v1 against a daemon floor of 27 → rollback-rejected, whitelist
        // silently dropped to EMPTY ("serving empty" → all domains
        // blocked) despite the add succeeding UI-side.
        val legacyPrefs = context.getSharedPreferences("handoff", Context.MODE_PRIVATE)
        val scopedPrefs = context.getSharedPreferences("handoff", Context.MODE_PRIVATE)
        val edit = scopedPrefs.edit()
        for (base in listOf("whitelist", "tcp/whitelist_cidrs", "udp/whitelist_cidrs")) {
            val legacyKey = "version_$base"
            val legacyVal = legacyPrefs.getLong(legacyKey, -1L)
            if (legacyVal >= 0) {
                edit.putLong("version_${serverId}_$base", legacyVal)
                edit.remove(legacyKey)
            }
        }
        edit.apply()

        prefs.edit().putBoolean("migrated_two_head", true).apply()
    }

    /**
     * Build the daemon config BODY for the ACTIVE server + the given
     * teardown policy. The body is UNSIGNED until it goes through
     * [HandoffStore.writeSigned] inside a Gatekeeper-onSuccess path —
     * the daemon only accepts the SIGNED handoff file (`config` +
     * `config.sig`), so a compromised app process cannot retarget
     * UPSTREAM_DNS / TETHER_INTERFACES / TEARDOWN_POLICY without the
     * screenlock-gated key session.
     *
     * There is no unsigned write path anymore: the old
     * writeDaemonConfig (plain daemon_config.json) is gone — the daemon
     * falls back to embedded defaults when the config is missing/
     * rejected (fail-closed, identical values).
     */
    fun daemonConfigBody(context: Context, teardownPolicy: String): String? =
        daemonConfigBodyFor(context, activeServer(context), teardownPolicy)

    /**
     * Config body for a SPECIFIC server: the handoff dir baked into the
     * body is THAT server's (the daemon spawns pointing at one server's
     * dir; a per-server signed config must name its own). The re-enroll
     * flow re-signs every server's config, so it needs this variant —
     * daemonConfigBody (active-server convenience) delegates here.
     */
    fun daemonConfigBodyFor(
        context: Context,
        server: String,
        teardownPolicy: String,
    ): String? {
        val handoff = serverDir(context, server)
        val apIsolate = context.getSharedPreferences("settings", 0)
            .getBoolean("ap_isolate", true)
        val usbTether = context.getSharedPreferences("settings", 0)
            .getBoolean(USB_TETHER_PREF, false)
        val startAtBoot = context.getSharedPreferences("settings", 0)
            .getBoolean(START_AT_BOOT_PREF, true)
        val blockOffTunnelDns = context.getSharedPreferences("settings", 0)
            .getBoolean(BLOCK_OFF_TUNNEL_DNS_PREF, true)
        return daemonConfigText(
            handoff.absolutePath,
            teardownPolicy,
            tetherInterfaces = effectiveTetherInterfaces(usbTether),
            apIsolate = apIsolate,
            startAtBoot = startAtBoot,
            blockOffTunnelDns = blockOffTunnelDns,
        )
    }

    /**
     * The daemon config body (strict JSON; TEARDOWN_POLICY last — no
     * trailing comma). Kept here so spawn, the signed write, and
     * toggle-time writes can't drift. TEARDOWN_POLICY comes from the
     * settings prefs.
     *
     * AFWALL_RETURN_CHAINS: the daemon inserts a marked
     * `uid-owner 0 RETURN` into each listed AFWall chain so its own
     * OUTPUT traffic (DNS replies, sport 5353) survives AFWall's
     * default-deny Wi-Fi rules. afwall-wifi-postcustom is the first
     * post-custom hop of the -o wlan+ branch — without a RETURN there,
     * replies to SoftAP (wlan1) clients hit afwall-wifi-wan-reject
     * (EPERM on send_to; observed live: 160 REJECTed reply packets).
     * eth0 replies escape via the rmnet branch and never needed this.
     *
     * TETHER_INTERFACES is serialized from the [tetherInterfaces]
     * parameter — single source of truth [DEFAULT_TETHER_INTERFACES],
     * never an inline literal. Subnets stay empty: the daemon
     * AUTO-DETECTS each interface's live address at startup and the
     * watchdog self-heals vpnhotspot renumbering (static subnets
     * blackhole renumbered tethers — the documented footgun).
     */
    fun daemonConfigText(
        handoffPath: String,
        teardownPolicy: String,
        tetherInterfaces: List<String> = DEFAULT_TETHER_INTERFACES,
        apIsolate: Boolean = true,
        startAtBoot: Boolean = true,
        blockOffTunnelDns: Boolean = true,
    ): String {
        val ifaceJson = tetherInterfaces.joinToString(
            prefix = "[", postfix = "]",
        ) { "\"$it\"" }
        return """
        {
          "dns_whitelist_daemon": {
            "TETHER_INTERFACES": $ifaceJson,
            "TETHER_SUBNETS": [],
            "PROXY_LISTEN_PORT": 5353,
            "UPSTREAM_DNS": "10.64.0.1",
            "MAX_ENTRIES": 500,
            "WHITELIST_CHAIN": "WHITELIST",
            "MAIN_CHAIN": "FORWARD",
            "AFWALL_RETURN_CHAINS": ["afwall-wifi-lan", "afwall-tether", "afwall-wifi-postcustom"],
            "AP_ISOLATE": $apIsolate,
            "START_AT_BOOT": $startAtBoot,
            "BLOCK_OFF_TUNNEL_DNS": $blockOffTunnelDns,
            "HANDOFF_DIR": "$handoffPath",
            "STATE_DIR": "$handoffPath",
            "TEARDOWN_POLICY": "$teardownPolicy"
          }
        }
        """.trimIndent()
    }
}
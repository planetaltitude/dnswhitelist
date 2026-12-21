package dev.dnswhitelist.app.supervisor

/**
 * The supervisor notification's status texts (pure, unit-testable —
 * the notification IS the daemon's status surface: enabled/disabled
 * and, when running, WHICH server's whitelist it serves).
 */
object DaemonStatusText {
    /** Running: the active server's whitelist is named — a multi-server
     *  install must be able to see which set is being enforced without
     *  opening the app. */
    fun running(server: String, pid: Int?): String =
        "Daemon running · $server (pid $pid)"
}

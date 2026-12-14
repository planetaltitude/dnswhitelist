package dev.dnswhitelist.app.supervisor

import com.topjohnwu.superuser.Shell

/**
 * Process-wide root acquisition state.
 *
 * Without an explicit request, root is acquired LAZILY: the first
 * `Shell.cmd` builds libsu's main shell, and — critically — libsu
 * FALLS BACK TO A NON-ROOT SHELL when su is denied. Every subsequent
 * command then "succeeds" unprivileged: the daemon spawns, its
 * iptables calls fail forever, and the notification happily reads
 * "Daemon running". This object makes the grant state explicit so
 * spawn can refuse and the UI can say WHY.
 *
 * The request itself = `Shell.getShell()` (cached main shell; the su
 * prompt fires exactly once). Called from the supervisor's spawn path
 * — i.e. the first app start (MainActivity.onStart starts the service)
 * — bounded by the builder's 10s timeout, so a never-answered prompt
 * degrades to DENIED instead of hanging.
 */
object RootState {
    enum class State { PENDING, GRANTED, DENIED }

    @Volatile
    var state: State = State.PENDING
        private set

    /**
     * Open the main shell (fires the su prompt on first use) and record
     * the grant. Cheap after the first call (shell is cached). A shell
     * build failure counts as DENIED — nothing privileged can follow.
     */
    fun request(): State {
        val ok = runCatching {
            Shell.getShell()
            Shell.isAppGrantedRoot() == true
        }.getOrDefault(false)
        state = if (ok) State.GRANTED else State.DENIED
        return state
    }
}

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
 * THE STALE-VERDICT TRAP (known, accepted): libsu's root verdict
 * (`isAppGrantedRoot` — BuilderImpl → setConfirmedRootState, from the
 * real su-exec outcome at shell construction) is PROCESS-STATIC: it
 * refreshes only when a NEW shell is built, and `getShell()` returns
 * the cached shell forever after the first build. So a denial cached a
 * non-root shell + a false verdict that no mid-session Magisk grant
 * can change — the "red text persists after granting" observation.
 * The accepted recovery is the RESTART-THE-PHONE instruction the
 * denial strings carry (the process restart rebuilds the shell, and
 * the stored grant applies). NO shell teardown in this object: the
 * close experiments interrupted every concurrent Shell.cmd user (the
 * RC1 logs' InterruptedIOException noise, racing the monitor's
 * liveness probes) and were reverted — the shell is cached for the
 * process lifetime, and the denial strings are the recovery.
 */
object RootState {
    enum class State { PENDING, GRANTED, DENIED }

    @Volatile
    var state: State = State.PENDING
        private set

    /**
     * Open-or-get the main shell (the su prompt fires on the FIRST
     * build in the process), record the confirmed verdict. NO shell
     * teardown: the shell is cached for the process lifetime, and the
     * stale-verdict recovery is the restart-the-phone instruction the
     * denial strings carry. A shell build failure counts as DENIED —
     * nothing privileged can follow.
     */
    fun request(): State {
        val ok = runCatching {
            Shell.getShell()
            Shell.isAppGrantedRoot() == true
        }.getOrDefault(false)
        state = if (ok) State.GRANTED else State.DENIED
        // NO shell teardown here, deliberately: the close interrupts
        // every concurrent Shell.cmd user (the RC1 logs'
        // InterruptedIOException noise, racing the monitor's liveness
        // probes) and has never been needed — the stale-verdict
        // recovery is the restart-the-phone instruction the denial
        // strings already carry (the process restart rebuilds the
        // shell and the stored Magisk grant applies).
        return state
    }
}

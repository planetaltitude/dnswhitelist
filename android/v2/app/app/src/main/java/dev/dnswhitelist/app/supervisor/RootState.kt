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
 * THE STALE-VERDICT TRAP (fixed here): libsu's root verdict
 * (`isAppGrantedRoot` — BuilderImpl → setConfirmedRootState, from the
 * real su-exec outcome at shell construction) is PROCESS-STATIC: it
 * refreshes only when a NEW shell is built, and `getShell()` returns
 * the cached shell forever after the first build. So a denial cached a
 * non-root shell + a false verdict that no mid-session Magisk grant
 * could ever change — the "red text persists after granting" bug. The
 * fix is UNCONDITIONAL teardown: every request() reads the verdict
 * from a shell built for THAT request and closes it before returning,
 * so the next invocation (any command — the next app open's spawn
 * path) reopens a shell, re-execs su, and a grant stored in the
 * interim applies. No process-lifetime verdict can go stale, and no
 * shell is ever opened AS a question (the ask rides the build that the
 * next real command triggers anyway). Cost: one `su` exec per
 * request() — i.e. per app open / respawn attempt; the concurrent
 * Shell.cmd users interrupted by the close are accepted (the commands
 * retry — the RC1 noise was this, by design).
 */
object RootState {
    enum class State { PENDING, GRANTED, DENIED }

    @Volatile
    var state: State = State.PENDING
        private set

    /**
     * Open a FRESH main shell (fires the su prompt / applies the
     * stored Magisk grant), record the confirmed verdict, then close
     * the shell ONLY when denied — the next invocation reopens one. A shell build
     * failure counts as DENIED — nothing privileged can follow.
     */
    fun request(): State {
        val ok = runCatching {
            Shell.getShell()
            Shell.isAppGrantedRoot() == true
        }.getOrDefault(false)
        state = if (ok) State.GRANTED else State.DENIED
        // UNCONDITIONAL teardown: the verdict is read from a shell built
        // for THAT request and the shell is closed on return — the next
        // app open reopens a shell, re-execs su, and the stored Magisk
        // grant applies (the app-restart recovery after a grant — the
        // behavior the user confirmed as wanted). The close interrupts
        // the concurrent Shell.cmd users — accepted (the commands
        // retry; the RC1 noise was this, by design).
        runCatching { Shell.getCachedShell()?.close() }
        return state
    }
}

package dev.dnswhitelist.app.firewall

/** IP family for a firewall command (iptables vs ip6tables). */
enum class Family { V4, V6 }

/** The outcome of one firewall invocation: the real shell reports
 *  success/failure via the exit status (iptables -C prints nothing on
 *  success, errors to stderr on a miss) — callers gate on `ok` and
 *  read `out` for diagnostics. */
data class IptResult(val ok: Boolean, val out: List<String>) {
    companion object {
        val OK = IptResult(true, emptyList())
        fun fail(vararg lines: String) = IptResult(false, lines.toList())
    }
}

/**
 * The firewall seam: the supervisor's guard rules are applied through
 * this interface — the production implementation shells out to
 * `su -c iptables …`/`ip6tables …`, and the tests inject an in-memory
 * simulator (SimIpt) that models the verb semantics (insert positions,
 * check/delete matching, -S dump format). Everything the lifecycle
 * needs is expressed through this seam so the apply/re-assert/teardown
 * logic is testable without a device.
 */
interface Ipt {
    fun run(family: Family, args: List<String>): IptResult
}

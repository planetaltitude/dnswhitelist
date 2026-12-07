package dev.dnswhitelist.redteam

import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * Process-scoped run state: survives activity recreation (rotation, theme,
 * unfreeze-into-recreate) so a recreate mid-run leaves the partial results
 * visible instead of resetting. Process death is a fresh app by design;
 * no persistence.
 *
 * The activity's onDestroy interrupts a live run: the in-flight probe
 * finishes (blocking socket I/O), the never-reached tail is marked STOPPED.
 */
object RunState {
    val results = mutableStateListOf<TestResult>()
    var running by mutableStateOf(false)
    // stopping: Stop was clicked; the loop winds down after the in-flight
    // probe (blocking socket I/O, up to ~TIMEOUT_MS). The button is
    // disabled with "Stopping..." for that window.
    var stopping by mutableStateOf(false)
    var runJob: Job? = null
    val scope = kotlinx.coroutines.MainScope()

    /** Seed the per-probe placeholders (all RUNNING, in suite order). */
    fun seed() {
        results.clear()
        results.addAll(Suite.probes.map {
            TestResult(it.id, it.group, it.expected, "", Outcome.RUNNING)
        })
    }

    /**
     * Interrupt a live run: cancel the job and mark every probe that never
     * completed as STOPPED. Completed entries (and the one in-flight probe,
     * which may still land its real result) are untouched. No-op when idle.
     * Returns true when a run was actually interrupted.
     */
    fun interruptIfRunning(reason: String): Boolean {
        if (!running) return false
        running = false
        stopping = false
        runJob?.cancel()
        runJob = null
        for (i in results.indices) {
            if (results[i].outcome == Outcome.RUNNING)
                results[i] = results[i].copy(
                    outcome = Outcome.STOPPED,
                    observed = "run interrupted ($reason)")
        }
        return true
    }

    /** Launch the suite against [cfg]; caller has validated idle-ness. */
    fun launchRun(cfg: Cfg) {
        if (running || stopping) return
        seed()
        running = true
        stopping = false
        runJob = scope.launch {
            withContext(Dispatchers.IO) {
                val session = Session()
                Suite.probes.forEachIndexed { i, probe ->
                    if (runJob?.isActive == false) return@withContext
                    results[i] = results[i].copy(outcome = Outcome.RUNNING)
                    results[i] = probe.run(cfg, session)
                }
            }
            running = false
            stopping = false
        }
    }

    /** Cooperative stop: cancel; the loop exits after the in-flight probe. */
    fun stopSuite() {
        if (!running || stopping) return
        stopping = true
        runJob?.cancel()
    }

    /**
     * A config field backed by process-scoped state (survives activity
     * recreation; persisted to prefs by the caller on Run). Use with the
     * `by` delegate: `var gateway by RunState.stringField("gateway", "")`.
     */
    fun stringField(key: String, initial: String):
        androidx.compose.runtime.MutableState<String> {
        @Suppress("UNCHECKED_CAST")
        fields[key]?.let { return it as androidx.compose.runtime.MutableState<String> }
        val s = mutableStateOf(initial)
        fields[key] = s
        return s
    }

    private val fields = HashMap<String, androidx.compose.runtime.MutableState<*>>()
}

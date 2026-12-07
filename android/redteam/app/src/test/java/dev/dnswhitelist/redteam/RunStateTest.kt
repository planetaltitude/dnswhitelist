package dev.dnswhitelist.redteam

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * RunState's pure-logic surface: seeding and interrupted-run marking.
 * The coroutine loop itself needs a Main dispatcher — not unit-tested.
 *
 * RunState is a stateful singleton; tests must not clobber each other,
 * so they only exercise seed()/interruptIfRunning() against a results
 * list they set up themselves.
 */
class RunStateTest {

    private fun fakeResult(id: String, outcome: Outcome) =
        TestResult(id, "DNS", "expected", "observed", outcome)

    @Test fun `interrupt marks only RUNNING entries stopped`() {
        RunState.results.clear()
        RunState.results.addAll(listOf(
            fakeResult("a.done", Outcome.PASS),
            fakeResult("b.failed", Outcome.FAIL),
            fakeResult("c.pending", Outcome.RUNNING),
            fakeResult("d.pending", Outcome.RUNNING),
            fakeResult("e.skipped", Outcome.SKIP),
        ))
        RunState.running = true

        assertTrue(RunState.interruptIfRunning("test"))
        assertFalse(RunState.running)
        assertFalse(RunState.stopping)

        val byId = RunState.results.associateBy { it.id }
        assertEquals(Outcome.PASS, byId["a.done"]!!.outcome)
        assertEquals(Outcome.FAIL, byId["b.failed"]!!.outcome)
        assertEquals(Outcome.SKIP, byId["e.skipped"]!!.outcome)
        assertEquals("observed preserved for completed probes",
            "observed", byId["a.done"]!!.observed)
        for (id in listOf("c.pending", "d.pending")) {
            assertEquals(Outcome.STOPPED, byId[id]!!.outcome)
            assertTrue(byId[id]!!.observed.contains("run interrupted (test)"))
        }
    }

    @Test fun `interrupt is a no-op when idle`() {
        RunState.running = false
        RunState.results.clear()
        RunState.results.addAll(listOf(fakeResult("x", Outcome.RUNNING)))

        assertFalse(RunState.interruptIfRunning("idle"))
        assertEquals(Outcome.RUNNING, RunState.results[0].outcome)
    }

    @Test fun `interrupt on an empty list is safe`() {
        RunState.running = true
        RunState.results.clear()
        assertTrue(RunState.interruptIfRunning("empty"))
    }

    @Test fun `seed produces one RUNNING placeholder per suite probe`() {
        RunState.seed()
        assertEquals(Suite.probes.size, RunState.results.size)
        assertTrue(RunState.results.all { it.outcome == Outcome.RUNNING })
        assertTrue(RunState.results.zip(Suite.probes).all { (r, p) -> r.id == p.id })
        RunState.results.clear()
        RunState.running = false
    }
}

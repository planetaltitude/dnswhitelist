package dev.dnswhitelist.app.firewall

/**
 * An in-memory iptables model implementing exactly the verbs the
 * guard's lifecycle uses — `-N/-A/-I [pos]/-D [spec|num]/-F/-X/-C/-S` —
 * with real iptables semantics where they matter to the logic:
 *
 *  - `-I CHAIN [pos]`: 1-based insertion; a position past the end
 *    clamps to append (iptables does not error).
 *  - `-D CHAIN <spec>`: removes the FIRST exact-spec match; missing
 *    rule = failure (callers must tolerate, the real tool errors too).
 *  - `-C CHAIN <spec>`: success iff the exact spec exists (silent).
 *  - `-S [CHAIN]`: the dump format the re-assert logic parses —
 *    `-A <chain> <spec>` lines (built-in chains additionally carry
 *    their `-P <chain> ACCEPT` policy line first).
 *  - built-in chains (INPUT/OUTPUT/FORWARD/PREROUTING/POSTROUTING)
 *    exist per family from the start and cannot be `-X`'d.
 *
 * This is deliberately NOT a packet evaluator: the tests assert chain
 * SHAPE (ordering, ownership, residue), which is what the lifecycle
 * bugs have been.
 */
class SimIpt : Ipt {
    private val builtins = setOf(
        "INPUT", "OUTPUT", "FORWARD", "PREROUTING", "POSTROUTING",
    )

    private class Chain(val builtin: Boolean) {
        val rules = mutableListOf<String>()
    }

    private val chains = mutableMapOf<Pair<Family, String>, Chain>()

    init {
        for (f in Family.entries) {
            for (b in builtins) chains[f to b] = Chain(builtin = true)
        }
    }

    /** Test introspection: the rule specs of a chain, in order. */
    fun rules(family: Family, chain: String): List<String> =
        chains[family to chain]?.rules?.toList() ?: emptyList()

    fun chainExists(family: Family, chain: String): Boolean =
        chains.containsKey(family to chain)

    override fun run(family: Family, args: List<String>): IptResult {
        if (args.isEmpty()) return IptResult.fail("empty invocation")
        return when (args[0]) {
            "-N" -> chainOp(args) { name ->
                if (chains.containsKey(family to name)) {
                    IptResult.fail("Chain already exists")
                } else {
                    chains[family to name] = Chain(builtin = false)
                    IptResult.OK
                }
            }
            "-X" -> chainOp(args) { name ->
                val c = chains[family to name]
                when {
                    c == null -> IptResult.fail("No such chain")
                    c.builtin -> IptResult.fail("cannot delete built-in")
                    c.rules.isNotEmpty() -> IptResult.fail("Chain is not empty")
                    else -> {
                        chains.remove(family to name)
                        IptResult.OK
                    }
                }
            }
            "-F" -> chainOp(args) { name ->
                val c = chains[family to name] ?: return@chainOp IptResult.fail("No such chain")
                c.rules.clear()
                IptResult.OK
            }
            "-A" -> ruleOp(family, args) { chain, spec, _ ->
                chain.rules.add(spec)
                IptResult.OK
            }
            "-I" -> ruleOp(family, args) { chain, spec, pos ->
                // iptables clamps an out-of-range insert position to append
                val idx = (pos ?: 1).coerceIn(1, chain.rules.size + 1) - 1
                chain.rules.add(idx, spec)
                IptResult.OK
            }
            "-D" -> deleteOp(family, args)
            "-C" -> checkOp(family, args)
            "-S" -> dumpOp(family, args)
            "save" -> dumpOp(family, listOf("-S"))
            "restore" -> restoreOp(family, args.getOrNull(1))
            else -> IptResult.fail("unsupported verb (simulator): ${args[0]}")
        }
    }

    private inline fun chainOp(args: List<String>, block: (String) -> IptResult): IptResult =
        if (args.size < 2) IptResult.fail("missing chain") else block(args[1])

    /** -A/-I share the shape `verb CHAIN [pos] <spec…>`; -I's position
     *  token is optional (iptables defaults to 1). */
    private inline fun ruleOp(
        family: Family,
        args: List<String>,
        block: (Chain, String, Int?) -> IptResult,
    ): IptResult {
        if (args.size < 3 && args[0] == "-I") return IptResult.fail("missing rule")
        if (args.size < 3) return IptResult.fail("missing rule")
        val chain = chains[family to args[1]]
            ?: return IptResult.fail("No chain/target/match by that name")
        var rest = args.drop(2)
        var pos: Int? = null
        if (args[0] == "-I" && args.size > 2 && args[2].toIntOrNull() != null) {
            pos = args[2].toInt()
            rest = args.drop(3)
        }
        if (rest.isEmpty()) return IptResult.fail("missing rule")
        return block(chain, rest.joinToString(" "), pos)
    }

    private fun deleteOp(family: Family, args: List<String>): IptResult {
        if (args.size < 3) return IptResult.fail("missing rule")
        val chain = chains[family to args[1]]
            ?: return IptResult.fail("No chain/target/match by that name")
        val num = args[2].toIntOrNull()
        if (num != null && (args.size == 3 || args[0] == "-D" && args.size == 3)) {
            // `-D CHAIN 3`: delete by position (1-based)
            val idx = num - 1
            if (idx < 0 || idx >= chain.rules.size) return IptResult.fail("Index wrong")
            chain.rules.removeAt(idx)
            return IptResult.OK
        }
        val spec = args.drop(2).joinToString(" ")
        val idx = chain.rules.indexOf(spec)
        if (idx < 0) return IptResult.fail("rule does not exist")
        chain.rules.removeAt(idx)
        return IptResult.OK
    }

    private fun checkOp(family: Family, args: List<String>): IptResult {
        if (args.size < 3) return IptResult.fail("missing rule")
        val chain = chains[family to args[1]]
            ?: return IptResult.fail("No chain/target/match by that name")
        val spec = args.drop(2).joinToString(" ")
        return if (chain.rules.contains(spec)) IptResult.OK
        else IptResult.fail("rule does not exist")
    }

    /** The [Ipt.restore] seam: same semantics as the "restore" verb —
     *  `--noflush` fidelity (only the DECLARED chains are touched;
     *  every other chain in the table survives — the regression test
     *  for the RC3 wipe class lives on this property). */
    override fun restore(family: Family, stream: String): IptResult =
        restoreOp(family, stream)

    /** The iptables-restore semantics for the guard's stream: the
     *  `*table` header, the `:CHAIN - [0:0]` declarations (create if
     *  missing, FLUSH if present), the `-A CHAIN <spec>` appends in
     *  stream order, and the `COMMIT` terminator. No -D/-I support (a
     *  restore replaces whole chains — the stream IS the final state).
     *  Chains the stream does not declare are UNTOUCHED — the
     *  `--noflush` contract the production ShellIpt now honors. */
    private fun restoreOp(family: Family, stream: String?): IptResult {
        if (stream == null) return IptResult.fail("missing restore stream")
        for (line in stream.split("\n")) {
            val l = line.trim()
            when {
                l.isEmpty() || l == "COMMIT" -> {}
                l.startsWith("*") -> {}
                l.startsWith(":") -> {
                    val name = l.drop(1).substringBefore(" ").trim()
                    if (name.isEmpty()) return IptResult.fail("bad chain declaration")
                    chains.getOrPut(family to name) { Chain(builtin = false) }.rules.clear()
                }
                l.startsWith("-A ") -> {
                    val chainName = l.split(" ").getOrNull(1) ?: return IptResult.fail("bad -A line")
                    val chain = chains[family to chainName]
                        ?: return IptResult.fail("restore: no such chain $chainName")
                    val spec = l.removePrefix("-A $chainName ")
                    chain.rules.add(spec)
                }
                else -> return IptResult.fail("unsupported restore line: $l")
            }
        }
        return IptResult.OK
    }

    private fun dumpOp(family: Family, args: List<String>): IptResult {
        if (args.size == 1) {
            // full dump: every chain, built-in policies first
            val out = mutableListOf<String>()
            for ((key, c) in chains) {
                if (key.first != family) continue
                if (c.builtin) out.add("-P ${key.second} ACCEPT")
                for (r in c.rules) out.add("-A ${key.second} $r")
            }
            return IptResult(true, out)
        }
        val name = args[1]
        val c = chains[family to name] ?: return IptResult.fail("No such chain")
        val out = mutableListOf<String>()
        if (c.builtin) out.add("-P $name ACCEPT")
        for (r in c.rules) out.add("-A $name $r")
        return IptResult(true, out)
    }
}

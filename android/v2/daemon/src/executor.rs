//! iptables executor — the -C-gated add pattern, snapshot capture, and the
//! reassert/owner-check logic. Root runs `iptables -w 5 <argv>` directly
//! (v2 has no helper). Failure memoization matches the python Iptables
//! class (log once per signature; -C absence and idempotent -N are
//! non-errors).

use crate::iptables::{afwall_uid0_return_present, cmd_op, FamilyArgv};
use std::collections::HashSet;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

pub fn binary_for(family: &str) -> &'static str {
    if family == "v6" {
        "ip6tables"
    } else {
        "iptables"
    }
}

pub struct Iptables {
    pub log: Arc<dyn Fn(String) + Send + Sync>,
    failed_once: Mutex<HashSet<(String, Vec<String>)>>,
    pub available: Mutex<bool>,
    /// Optional test seam: directory containing fake `iptables`/`ip6tables`
    /// executables to run instead of the system PATH ones (firewall-gate
    /// tests use a stateful shell-script fake to simulate AFWall flushes).
    pub binary_dir: Option<std::path::PathBuf>,
}

/// One run result, parsed into the gating vocabulary.
pub struct RunResult {
    pub rc: i32,
    pub stdout: String,
    pub stderr: String,
}

impl Iptables {
    pub fn new(log: Arc<dyn Fn(String) + Send + Sync>) -> Self {
        Iptables {
            log,
            failed_once: Mutex::new(HashSet::new()),
            available: Mutex::new(true),
            binary_dir: None,
        }
    }

    /// Test seam: run `<root>/iptables` / `<root>/ip6tables` instead of the
    /// system ones. The fake keeps a state file and answers like real
    /// iptables (rc 0 = rule present / applied, rc 1 = absent), which makes
    /// the supervisor's re-assert cycle unit-testable.
    pub fn with_binary_dir(log: Arc<dyn Fn(String) + Send + Sync>, root: &std::path::Path) -> Self {
        Iptables {
            log,
            failed_once: Mutex::new(HashSet::new()),
            available: Mutex::new(true),
            binary_dir: Some(root.to_path_buf()),
        }
    }

    /// Run one iptables command. Returns Ok(result) or Err when the binary
    /// is absent/unavailable (the daemon keeps running so the watchdog can
    /// retry; resolver-only degradation).
    pub fn run(&self, family_args: &FamilyArgv) -> Result<RunResult, std::io::Error> {
        let (family, args) = family_args;
        let binary = match &self.binary_dir {
            Some(root) => root.join(binary_for(family)),
            None => std::path::PathBuf::from(binary_for(family)),
        };
        let mut cmd = Command::new(binary);
        cmd.arg("-w").arg("5").args(args);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        match cmd.output() {
            Ok(out) => {
                *self.available.lock().unwrap() = true;
                Ok(RunResult {
                    rc: out.status.code().unwrap_or(-1),
                    stdout: String::from_utf8_lossy(&out.stdout).to_string(),
                    stderr: String::from_utf8_lossy(&out.stderr).to_string(),
                })
            }
            Err(e) => {
                *self.available.lock().unwrap() = false;
                Err(e)
            }
        }
    }

    /// The gating contract: -C failure is the EXPECTED signal (rule absent)
    /// and never logged; other failures log once per signature.
    pub fn run_gated(&self, family_args: &FamilyArgv) -> bool {
        let (family, args) = family_args;
        match self.run(family_args) {
            Err(_) => {
                (self.log)("[!] iptables unavailable (no root?); rules not applied".to_string());
                false
            }
            Ok(r) => {
                if r.rc == 0 {
                    self.failed_once
                        .lock()
                        .unwrap()
                        .remove(&(family.to_string(), args.clone()));
                    return true;
                }
                let stderr_last = r.stderr.lines().last().unwrap_or("rc=?").trim().to_string();
                if stderr_last.contains("Chain already exists") {
                    return true; // idempotent -N on restart
                }
                let op = cmd_op(args);
                if op == "-C" {
                    return false; // rule absent: expected gating signal
                }
                if op == "-D" && stderr_last.contains("No chain/target/match") {
                    return true; // purge of a rule that doesn't exist: fine
                }
                let signature = (family.to_string(), args.clone());
                if self.failed_once.lock().unwrap().insert(signature) {
                    (self.log)(format!(
                        "[!] iptables failed: {} [cmd: {}]",
                        crate::grammar::sanitize_log_message(&stderr_last, 512),
                        crate::grammar::sanitize_log_message(&args.join(" "), 512),
                    ));
                }
                false
            }
        }
    }

    /// Run a query command and capture stdout (-S snapshots). Ok("") on rc!=0.
    pub fn run_capture(&self, family_args: &FamilyArgv) -> String {
        match self.run(family_args) {
            Ok(r) if r.rc == 0 => r.stdout,
            _ => String::new(),
        }
    }

    /// Count `-A` rules in ONE chain (spec.table/spec.chain) matching a
    /// RuleSpec (normalized whitespace token match). Per-chain `-S` —
    /// the whole-table snapshot matched unrelated chains' rules and
    /// inflated residue counts (Stage 5 thrash, teardown reporting
    /// "1374 rules remain" that were never ours).
    pub fn list_count(&self, spec: &crate::iptables::RuleSpec) -> u32 {
        let args: Vec<String> = vec![
            "-t".into(),
            spec.table.into(),
            "-S".into(),
            spec.chain.clone(),
        ];
        let out = self.run_capture(&("v4", args));
        if out.is_empty() {
            return 0;
        }
        out.lines()
            .filter(|l| l.starts_with("-A "))
            .filter(|l| spec.matches(l))
            .count() as u32
    }

    /// Apply a multi-table restore stream atomically per table
    /// (`iptables-restore --noflush` — foreign rules preserved; probed
    /// live: -A/-D supported, -X NOT supported inside streams).
    /// [v6] switches to ip6tables-restore for the v6 stream.
    pub fn run_restore(&self, stream: &str, v6: bool) -> bool {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let binary = if v6 {
            "ip6tables-restore"
        } else {
            "iptables-restore"
        };
        // the test seam must cover the restore path too: init_firewall's
        // atomic bring-up is the only writer of the dedicated chains
        let program = match &self.binary_dir {
            Some(root) => root.join(binary),
            None => std::path::PathBuf::from(binary),
        };
        let mut child = match Command::new(program)
            .arg("--noflush")
            // -w: wait for the xtables lock like every other iptables
            // call (Stage 5 thrash: without it, restore fails instantly
            // whenever another process holds the lock → fallback churn)
            .arg("-w")
            .arg("5")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
        {
            Ok(c) => c,
            Err(_) => return false,
        };
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stream.as_bytes());
        }
        match child.wait_with_output() {
            Ok(out) if out.status.code() == Some(0) => true,
            Ok(out) => {
                let err = String::from_utf8_lossy(&out.stderr);
                (self.log)(format!(
                    "[!] iptables-restore failed: {}",
                    crate::grammar::sanitize_log_message(err.trim(), 512)
                ));
                false
            }
            Err(_) => false,
        }
    }
}

/// Given `iptables -t nat -S PREROUTING` lines, True when the FIRST
pub fn prerouting_dns_owner(list_rules: &[&str], ifaces: &[&str], proxy_port: &str) -> bool {
    // port-53 rule for EVERY tether interface is our REDIRECT. Per-iface
    // semantics are load-bearing (a displaced eth0 is invisible whenever
    // wlan1 is owned — observed live). Parity: _prerouting_dns_owner.
    let mut first_rule: std::collections::HashMap<&str, &str> = Default::default();
    for line in list_rules {
        if !line.contains("--dport 53") {
            continue;
        }
        for iface in ifaces {
            if !first_rule.contains_key(iface) && line.contains(&format!("-i {} ", iface)) {
                first_rule.insert(iface, line);
            }
        }
        if first_rule.len() == ifaces.len() {
            break;
        }
    }
    if first_rule.is_empty() {
        return true; // no dns rules at all: nothing displaced
    }
    for iface in ifaces {
        match first_rule.get(iface) {
            None => return true, // iface has no dns rules: nothing to displace
            Some(rule) => {
                if !rule.contains("REDIRECT")
                    || !rule.contains(&format!("--to-ports {} ", proxy_port))
                        && !rule.contains(&format!("--to-ports {}", proxy_port))
                {
                    return false; // something else (vpnhotspot DNAT) sits above ours
                }
            }
        }
    }
    true
}

/// Watchdog pass: re-assert managed rules (only missing ones get added via
/// the -C gating), detect baseline loss, re-assert REDIRECT position, and
/// report firewall readiness. Returns (baseline_repaired_transition,
/// firewall_ready).
pub struct Supervisor<'a> {
    pub ipt: &'a Iptables,
    pub cfg: &'a crate::config::Config,
    /// Static IP-whitelist grants (the signed ipset handoff files): read
    /// fresh at every cycle so a file change (version change → clean
    /// restart, but also the startup load racing the first cycle) is
    /// picked up without re-constructing the Supervisor.
    pub ipsets: Arc<std::sync::Mutex<crate::iptables::Ipsets>>,
    pub baseline_repaired: bool,
    /// THE AFWALL STATE (set in watchdog_cycle): any afwall-* -S probe
    /// FAILURE means AFWall+ is not running — its chains do not exist.
    /// The daemon's own tether plane stays fail-closed regardless; the
    /// flag only drives the loud warning (the phone's own-app/INPUT
    /// plane is AFWall's job and its absence must be visible).
    pub afwall_chains_missing: bool,
    /// one-time warning flag: xt_comment unavailable → conntrack
    /// fast-path re-assert disabled (see reassert_conntrack_fastpath)
    fastpath_warned: bool,
    /// Flush signal for the flush-repair path: set when THIS cycle
    /// repaired a missing inbound baseline (the AFWall-flush signature
    /// — a flush empties WHITELIST_IN, the -C INPUT check fails, the
    /// baseline_repaired false→true transition fires). The watchdog
    /// thread consumes it after the cycle (sweeps pair rules + clears
    /// dns_seen_v4) and the next cycle resets it.
    pub flush_detected: bool,
    /// Last cycle's WHITELIST chain -A count (the selective-flush
    /// detector's baseline; None = first cycle, learn only).
    whitelist_count_seen: Option<u32>,
}

impl<'a> Supervisor<'a> {
    pub fn new(
        ipt: &'a Iptables,
        cfg: &'a crate::config::Config,
        ipsets: Arc<std::sync::Mutex<crate::iptables::Ipsets>>,
    ) -> Self {
        Supervisor {
            ipt,
            cfg,
            ipsets,
            baseline_repaired: false,
            fastpath_warned: false,
            flush_detected: false,
            whitelist_count_seen: None,
            afwall_chains_missing: false,
        }
    }

    /// One watchdog cycle. Parity: Daemon.watchdog.
    /// NAT-position-only re-assert (the 1s fast path — see the watchdog's
    /// split cadence): the same detection + fix as reassert_prerouting_
    /// position, called EVERY tick so a vpnhotspot take-over costs ~1s of
    /// dead DNS instead of ~10s. Cheap: one capture + line scan; writes
    /// rules only when actually displaced.
    pub fn reassert_nat_position(&mut self) {
        self.reassert_prerouting_position();
    }

    pub fn watchdog_cycle(&mut self) -> bool {
        // fresh read every cycle: a startup load racing the first tick, a
        // signed-file change mid-run — the cycle re-asserts whatever the
        // CURRENT grant state says (missing rules inserted, extras left
        // to the restart path — there is no hot-swap by design)
        let ipsets = self.ipsets.lock().unwrap().clone();
        let mut check_failed = false;
        let mut baseline_missing = false;
        self.flush_detected = false;
        // pending afwall RETURN -S snapshots (the "-S <chain>" sentinel
        // followed by the -I insert — see build_iptables_commands)
        let mut afwall_snapshot: Option<String> = None;
        self.afwall_chains_missing = false;
        for (family, cmd) in crate::iptables::build_iptables_commands_with_ipsets(
            self.cfg,
            &ipsets,
            crate::tapmirror::tap_armed(),
        ) {
            let op = cmd_op(&cmd);
            if op == "-N" || op == "-F" {
                continue;
            }
            if op == "-S" && cmd.len() == 2 && cmd[1].starts_with("afwall-") {
                let snap = self.ipt.run_capture(&(family, cmd.clone()));
                // THE AFWALL STATE: a FAILED -S (the chain does not
                // exist) = AFWall+ not running
                if snap.trim().is_empty() {
                    self.afwall_chains_missing = true;
                }
                afwall_snapshot = Some(snap);
                continue;
            }
            if op == "-I"
                && cmd.len() >= 7
                && cmd[1].starts_with("afwall-")
                && cmd.windows(2).any(|w| w[0] == "-j" && w[1] == "RETURN")
            {
                // insert only when NO uid-0 RETURN (any token order,
                // marked or bare) is present in the snapshot: the -C
                // exact check loses to kernel module-order normalization
                let have = afwall_snapshot
                    .as_deref()
                    .map(|s| afwall_uid0_return_present(s))
                    .unwrap_or(true); // no snapshot: don't re-insert (fail-safe)
                afwall_snapshot = None;
                if have {
                    continue;
                }
                self.ipt.run_gated(&(family, cmd));
                continue;
            }
            if op == "-C" {
                check_failed = !self.ipt.run_gated(&(family, cmd.clone()));
                if check_failed
                    && cmd.len() >= 6
                    && cmd[1] == "INPUT"
                    && cmd[2] == "-i"
                    && cmd.windows(2).any(|w| w[0] == "-j" && w[1] == "DROP")
                    && !cmd.join(" ").contains("--dport")
                {
                    // baseline DROP check (-C INPUT -i <iface> -j DROP
                    // [+ -m comment --comment dnswhitelist]); keyed on the
                    // "-j DROP" PAIR, not the last token — appending the
                    // ownership marker moved it off the end
                    baseline_missing = true;
                }
            } else if check_failed {
                self.ipt.run_gated(&(family, cmd));
                check_failed = false;
            }
        }
        // state-change logging (dedup: no per-cycle spam)
        let transition = if baseline_missing && !self.baseline_repaired {
            (self.ipt.log)("[!] Inbound baseline missing; re-asserting".to_string());
            self.baseline_repaired = true;
            // the baseline does not vanish on its own: an external flush
            // (AFWall+) emptied WHITELIST_IN — signal the flush-repair
            // path (pair-rule sweep + dns_seen_v4 clear)
            self.flush_detected = true;
            true
        } else if !baseline_missing && self.baseline_repaired {
            (self.ipt.log)("[*] Inbound baseline restored".to_string());
            self.baseline_repaired = false;
            true
        } else {
            false
        };
        self.reassert_prerouting_position();
        self.reassert_forward_jump();
        self.reassert_guard_builtin_jumps();
        self.reassert_confinement_jumps();
        self.reassert_conntrack_fastpath();
        self.reassert_ap_isolate_guard();
        // selective-flush detector: one -S capture on the pair chain;
        // a material count drop (foreign flush that spared WHITELIST_IN)
        // fires flush_detected for the repair path
        let wl_rules = self
            .ipt
            .run_capture(&("v4", vec!["-S".into(), self.cfg.whitelist_chain.clone()]));
        if !wl_rules.is_empty() {
            self.detect_selective_flush(
                wl_rules.lines().filter(|l| l.starts_with("-A ")).count() as u32
            );
        }
        let _ = transition;
        self.firewall_ready()
    }

    /// AP-isolate guard position re-assert: each guard REJECT sits
    /// below our WHITELIST jump AND below the supervisor's confinement
    /// jumps (the constant candidate set — the confinement judges
    /// first, the guard's visible ICMP REJECT backs the fastpath
    /// RETURN behind it). Expected first-guard position = 2 + the
    /// candidate count. The bring-up restore appends the guards at the
    /// chain TAIL (observed live: guard at FORWARD 42, below
    /// vpnhotspot's per-iface DROPs at 2-6, so every inter-client
    /// packet died at the foreign DROP before our guard could REJECT
    /// it with a visible ICMP). Delete every guard copy and re-insert
    /// at the seat whenever one is not there. Skipped when ap_isolate
    /// is off (the rules shouldn't exist at all; the teardown sweep
    /// owns their removal).
    fn reassert_ap_isolate_guard(&mut self) {
        if !self.cfg.ap_isolate || self.cfg.tether_interfaces.is_empty() {
            return;
        }
        let out = self
            .ipt
            .run_capture(&("v4", vec!["-S".into(), self.cfg.main_chain.clone()]));
        if out.is_empty() {
            return; // capture failed: skip this cycle
        }
        let rules: Vec<&str> = out.lines().filter(|l| l.starts_with("-A ")).collect();
        let is_guard =
            |l: &str| -> bool {
                l.contains("-j REJECT")
                    && l.contains("--reject-with icmp-port-unreachable")
                    && l.contains("conntrack") == false
                    && self.cfg.tether_interfaces.iter().any(|i| {
                        l.contains(&format!("-i {} ", i)) && l.contains(&format!("-o {} ", i))
                    })
            };
        // expected: 1 = our jump, 2..=the confinement jumps, then the
        // guards (the confinement re-assert ran earlier this cycle, so
        // the seat is deterministic)
        let confine_n = crate::iptables::TETHER_CANDIDATES.len();
        let guard_pos = 2 + confine_n; // 1-based position of the first guard
        let jump_at_1 = rules
            .first()
            .map(|l| l.contains(&format!("-j {}", self.cfg.whitelist_chain)))
            .unwrap_or(false);
        let guard_ok = rules
            .get(guard_pos - 1)
            .map(|l| is_guard(l))
            .unwrap_or(false);
        if jump_at_1 && guard_ok {
            return; // positioned correctly
        }
        if rules.iter().any(|l| is_guard(l)) {
            (self.ipt.log)(format!(
                "[*] Re-asserting AP-isolate guard (FORWARD {})",
                guard_pos
            ));
            // delete every guard copy (exact -S inverse, marker-tolerant)
            for l in &rules {
                if !is_guard(l) {
                    continue;
                }
                let tokens: Vec<&str> = l.split_whitespace().collect();
                if tokens.len() >= 2 {
                    let mut d: Vec<String> = vec!["-D".into(), tokens[1].into()];
                    d.extend(tokens[2..].iter().map(|s| s.to_string()));
                    self.ipt.run_gated(&("v4", d));
                }
            }
            // re-insert at the seat (below the jump AND the confinement
            // jumps) — only when the jump owns 1
            if jump_at_1 {
                for iface in &self.cfg.tether_interfaces {
                    let mut i = vec![
                        "-I".into(),
                        self.cfg.main_chain.clone(),
                        guard_pos.to_string(),
                        "-i".into(),
                        iface.clone(),
                        "-o".into(),
                        iface.clone(),
                        "-j".into(),
                        "REJECT".into(),
                        "--reject-with".into(),
                        "icmp-port-unreachable".into(),
                    ];
                    i.extend(crate::iptables::comment_args(self.cfg));
                    self.ipt.run_gated(&("v4", i));
                }
            }
        }
    }

    /// Conntrack fast-path position re-assert: the ESTABLISHED,RELATED
    /// ACCEPT must own WHITELIST position 1 — pair rules insert at 2+
    /// and would otherwise bury it below the whole accumulated pair
    /// list (observed live: rule sank to position 1051 of 1051, every
    /// established packet walked the entire pair list → intermittent
    /// stalls on both tethers).
    ///
    /// Identification: our ownership MARKER (exact, immune to the
    /// kernel's ctstate-order normalization — shape matching alone
    /// failed live: -D "Bad rule" + re-insert every cycle). Without
    /// xt_comment (comment_mark=false) the re-assert is DISABLED with
    /// a one-time warning: shape matching against kernel-normalized
    /// ctstate order re-inserts every cycle (the exact failure class
    /// this marker-first rewrite exists to avoid), and a missing
    /// fast-path degrades to the tail-position copy — slow, not
    /// broken. All modern kernels carry xt_comment.
    fn reassert_conntrack_fastpath(&mut self) {
        if !self.cfg.comment_mark {
            if !self.fastpath_warned {
                (self.ipt.log)("[!] xt_comment unavailable: conntrack fast-path position re-assert disabled (established traffic falls back to the chain tail — slower, still correct)".to_string());
                self.fastpath_warned = true;
            }
            return;
        }
        let chain = &self.cfg.whitelist_chain;
        let out = self
            .ipt
            .run_capture(&("v4", vec!["-S".into(), chain.clone()]));
        if out.is_empty() {
            return; // capture failed: skip this cycle
        }
        let rules: Vec<&str> = out.lines().filter(|l| l.starts_with("-A ")).collect();
        let marked = crate::iptables::COMMENT_MARK;
        // marker anchor: any connmark-gated conntrack ACCEPT carrying
        // our marker (the gen-gated fastpath shape — the plain ctstate
        // rule no longer exists in our emissions)
        let is_fastpath = |l: &str| -> bool {
            l.contains("--comment")
                && l.contains(marked)
                && l.contains("conntrack")
                && l.contains("connmark")
                && l.ends_with("-j ACCEPT")
        };
        match rules.first() {
            Some(first) if is_fastpath(first) => return, // we own position 1
            _ => {}
        }
        // displaced (or absent): delete every fastpath copy, insert at 1
        (self.ipt.log)("[*] Re-asserting conntrack fast-path (WHITELIST 1)".to_string());
        for l in &rules {
            if !is_fastpath(l) {
                continue;
            }
            // build the -D from the ACTUAL -S line (swap the leading
            // "-A <chain>" for "-D <chain>") — exact inverse, no shape
            // guessing; run_gated tolerates already-gone rules
            let tokens: Vec<&str> = l.split_whitespace().collect();
            if tokens.len() >= 2 {
                let mut d: Vec<String> = vec!["-D".into(), tokens[1].into()];
                d.extend(tokens[2..].iter().map(|s| s.to_string()));
                self.ipt.run_gated(&("v4", d));
            }
        }
        let mut i = vec!["-I".into(), chain.clone(), "1".into()];
        i.extend(crate::iptables::connmark_fastpath_rule(
            crate::iptables::current_generation(),
        ));
        i.extend(crate::iptables::comment_args(self.cfg));
        self.ipt.run_gated(&("v4", i));
    }

    /// SELECTIVE-FLUSH DETECTOR: AFWall/netd can rebuild WHITELIST (or
    /// flush just the filter table's chains) WITHOUT touching
    /// WHITELIST_IN — the -C INPUT baseline check still passes, so the
    /// existing flush signal never fires, dns_seen_v4 keeps asserting
    /// "learned" for pairs the kernel no longer has, and every re-ask
    /// of those pairs logs "Matched" with no insert while the client's
    /// SYNs die at the tail REJECT forever (observed live 2026-12-11:
    /// alive.github.com → 140.82.112.25 rejected once per minute,
    /// clockwork, for hours).
    ///
    /// Detection: the WHITELIST -A count dropping MATERIALLY below the
    /// previous cycle's count. Legitimate shrinkage is bounded: pair
    /// inserts only grow it mid-run (evictions only happen via the
    /// flush-repair path itself or the teardown), so a drop > PAIR_
    /// DROP_MARGIN (12 = 2 pairs) cannot come from our own writes.
    /// One -S capture per cycle (the reasserts already do several);
    /// zero per-query cost. Fires flush_detected — the existing
    /// handle_flush_repair (pair sweep + dns_seen_v4 clear) re-learns
    /// everything on the next DNS answer, ≤10s heal.
    fn detect_selective_flush(&mut self, rule_count: u32) {
        match self.whitelist_count_seen {
            None => {} // first cycle: learn the baseline
            Some(prev) => {
                if rule_count + 12 < prev {
                    (self.ipt.log)(format!(
                        "[!] WHITELIST chain shrank {} -> {} rules without a teardown — selective flush; clearing learned pairs for re-learning",
                        prev, rule_count
                    ));
                    self.flush_detected = true;
                }
            }
        }
        self.whitelist_count_seen = Some(rule_count);
    }

    /// The INPUT/OUTPUT guard layout re-assert: the supervisor's guard
    /// jump owns position 1 of INPUT and our WHITELIST_IN jump rides at
    /// 2 (the phone-wide INPUT baseline judges before everything of
    /// ours); OUTPUT carries only the guard's jump. Two independent
    /// position-1 claimants would war — the layout is ONE fact, rebuilt
    /// together when either half is displaced.
    /// BOTH families: a displaced/flushed ip6tables OUTPUT or INPUT jump
    /// must re-seat too (v6 guard drift would otherwise stand forever —
    /// the off-tunnel v6 :53/:853 REJECTs live in DNSWL_OUTPUT).
    fn reassert_guard_builtin_jumps(&mut self) {
        let (in_chain, _, _) = crate::iptables::chain_names();
        let layouts: Vec<(&str, &str, Option<&str>)> = vec![
            ("INPUT", crate::iptables::GUARD_INPUT_CHAIN, Some(in_chain)),
            ("OUTPUT", crate::iptables::GUARD_OUTPUT_CHAIN, None),
        ];
        for family in ["v4", "v6"] {
            for (builtin, guard_chain, below) in &layouts {
                let out = self
                    .ipt
                    .run_capture(&(family, vec!["-S".into(), (*builtin).into()]));
                if out.is_empty() {
                    continue; // capture failed: skip this chain this cycle
                }
                let rules: Vec<&str> = out.lines().filter(|l| l.starts_with("-A ")).collect();
                let guard_at_1 = rules
                    .first()
                    .map(|l| l.contains(&format!("-j {}", guard_chain)))
                    .unwrap_or(false);
                let below_ok = match below {
                    None => true,
                    Some(chain) => rules
                        .get(1)
                        .map(|l| l.contains(&format!("-j {}", chain)))
                        .unwrap_or(false),
                };
                if guard_at_1 && below_ok {
                    continue; // the layout holds
                }
                (self.ipt.log)(format!(
                    "[*] Re-asserting guard layout ({} {}: {} at 1{})",
                    family,
                    builtin,
                    guard_chain,
                    below.map(|c| format!(", {} at 2", c)).unwrap_or_default(),
                ));
                // delete every variant of BOTH jumps (marked first, then the
                // bare legacy shape — reassert_forward_jump's parity), then
                // rebuild the layout top-down
                let mut targets: Vec<&str> = vec![guard_chain];
                if let Some(chain) = below {
                    targets.push(chain);
                }
                for t in &targets {
                    for variant in 0..2 {
                        for _ in 0..4 {
                            let mut d: Vec<String> =
                                vec!["-D".into(), (*builtin).into(), "-j".into(), (*t).into()];
                            if variant == 0 {
                                d.extend(crate::iptables::comment_args(self.cfg));
                            }
                            if !self.ipt.run_gated(&(family, d)) {
                                break;
                            }
                        }
                    }
                }
                let insert_at = |pos: u32, target: &str| {
                    let mut i: Vec<String> = vec![
                        "-I".into(),
                        (*builtin).into(),
                        pos.to_string(),
                        "-j".into(),
                        target.into(),
                    ];
                    i.extend(crate::iptables::comment_args(self.cfg));
                    self.ipt.run_gated(&(family, i));
                };
                insert_at(1, guard_chain);
                if let Some(chain) = below {
                    insert_at(2, chain);
                }
            }
        }
    }

    /// The FORWARD confinement seat: the supervisor's per-candidate
    /// jumps (`-i <iface> -j DNSWL_FWD_CONFINE`, the CONSTANT candidate
    /// set) sit directly below our whitelist jump — the whitelist judges
    /// first, and the confinement is real when we are down (above VPN
    /// Hotspot's accept-all). Port of the supervisor's
    /// repairConfinementJumps: the daemon carries the chain's CONTENTS
    /// in its restore; the SEAT is re-asserted here like every other
    /// jump ownership.
    fn reassert_confinement_jumps(&mut self) {
        let out = self
            .ipt
            .run_capture(&("v4", vec!["-S".into(), self.cfg.main_chain.clone()]));
        if out.is_empty() {
            return; // capture failed: skip this cycle
        }
        let rules: Vec<String> = out
            .lines()
            .filter(|l| l.starts_with("-A "))
            .map(String::from)
            .collect();
        // the seat decision is PURE (unit-tested): the runtime half is
        // delete-all + re-seat at the planned positions
        let plan = match crate::iptables::confinement_seat(
            &rules,
            &self.cfg.whitelist_chain,
            &crate::iptables::TETHER_CANDIDATES,
        ) {
            Ok(()) => return, // the seat holds
            Err(plan) => plan,
        };
        (self.ipt.log)("[*] Re-asserting tether confinement jumps (FORWARD)".to_string());
        for l in &rules {
            if !l.contains(&format!("-j {}", crate::iptables::GUARD_FWD_CONFINE_CHAIN)) {
                continue;
            }
            let tokens: Vec<&str> = l.split_whitespace().collect();
            if tokens.len() >= 2 {
                let mut d: Vec<String> = vec!["-D".into(), tokens[1].into()];
                d.extend(tokens[2..].iter().map(|s| s.to_string()));
                self.ipt.run_gated(&("v4", d));
            }
        }
        for (pos, iface) in plan {
            let mut a: Vec<String> = vec![
                "-I".into(),
                self.cfg.main_chain.clone(),
                pos.to_string(),
                "-i".into(),
                iface,
                "-j".into(),
                crate::iptables::GUARD_FWD_CONFINE_CHAIN.into(),
            ];
            a.extend(crate::iptables::comment_args(self.cfg));
            self.ipt.run_gated(&("v4", a));
        }
    }

    /// FORWARD jump reassert: vpnhotspot re-inserts its own jump at
    /// position 1 (observed live: WHITELIST sat at 4-6 with 0 packets
    /// while vpnhotspot_fwd ACCEPTed everything at 1). Pattern parity:
    /// reassert_prerouting_position — delete ALL our jumps (collapses
    /// stale duplicates), re-insert at position 1, no-op when owned.
    fn reassert_forward_jump(&mut self) {
        // 4-chain architecture: every owned chain gets a jump from its
        // table's entry chain; vpnhotspot can displace any of them.
        // NAT/RAW jumps are only meaningful when the tether is up —
        // re-adding them with the chains gone yields "Couldn't find
        // target" noise (Stage 5). The INPUT jump is re-asserted by
        // reassert_guard_builtin_jumps now (the guard layout owns
        // INPUT 1; ours rides at 2 — one fact, one re-assert).
        let (_, nat_chain, raw_chain) = crate::iptables::chain_names();
        let tether_up = !self.cfg.tether_interfaces.is_empty();
        let targets: [(String, &str, &str, bool); 3] = [
            (
                self.cfg.main_chain.clone(),
                "filter",
                &self.cfg.whitelist_chain.clone(),
                true,
            ),
            ("PREROUTING".into(), "nat", nat_chain, tether_up),
            ("PREROUTING".into(), "raw", raw_chain, tether_up),
        ];
        for (from_chain, table, to_chain, required) in targets {
            if !required {
                continue;
            }
            let snapshot_args: Vec<String> = if table == "filter" {
                vec!["-S".into(), from_chain.clone()]
            } else {
                vec!["-t".into(), table.into(), "-S".into(), from_chain.clone()]
            };
            let out = self.ipt.run_capture(&("v4", snapshot_args));
            if out.is_empty() {
                continue; // capture failed: skip this chain this cycle
            }
            let rules: Vec<&str> = out.lines().filter(|l| l.starts_with("-A ")).collect();
            if crate::iptables::forward_jump_owner(&rules, to_chain) {
                continue; // we own position 1
            }
            (self.ipt.log)(format!("[*] Re-asserting {} jump (displaced)", to_chain));
            // deletes: marked FIRST (current generations insert marked;
            // bare -D against a marked rule silently no-ops — stall #3
            // class, audit F3), then bare fallback (pre-marker legacy
            // jumps). The -D "no match = ok" leniency in run_gated means
            // failed deletes vanish into "success" otherwise.
            for variant in 0..2 {
                for _ in 0..4 {
                    let mut d: Vec<String> = if table == "filter" {
                        vec!["-D".into(), from_chain.clone()]
                    } else {
                        vec!["-t".into(), table.into(), "-D".into(), from_chain.clone()]
                    };
                    d.push("-j".into());
                    d.push(to_chain.into());
                    if variant == 0 {
                        d.extend(crate::iptables::comment_args(self.cfg));
                    }
                    if !self.ipt.run_gated(&("v4", d)) {
                        break;
                    }
                }
            }
            // insert marked (audit F4): the readiness gate checks marked;
            // a bare reassert insert could never satisfy it, and would be
            // invisible to the fail_open marker pass
            let mut i_cmd: Vec<String> = if table == "filter" {
                vec!["-I".into(), from_chain.clone(), "1".into()]
            } else {
                vec![
                    "-t".into(),
                    table.into(),
                    "-I".into(),
                    from_chain.clone(),
                    "1".into(),
                ]
            };
            i_cmd.push("-j".into());
            i_cmd.push(to_chain.into());
            i_cmd.extend(crate::iptables::comment_args(self.cfg));
            self.ipt.run_gated(&("v4", i_cmd));
        }
    }

    /// D+I position fix when displaced. Parity: _reassert_prerouting_position.
    fn reassert_prerouting_position(&mut self) {
        let out = self.ipt.run_capture(&(
            "v4",
            vec!["-t".into(), "nat".into(), "-S".into(), "PREROUTING".into()],
        ));
        if out.is_empty() {
            return; // capture failed: skip this cycle
        }
        let rules: Vec<&str> = out.lines().filter(|l| l.starts_with("-A ")).collect();
        // Jump-aware ownership: our nat jump (PREROUTING 1 → WHITELIST_NAT)
        // routes ALL tether :53 into our REDIRECTs — a foreign DNAT BELOW
        // the jump is inert, and the inline REDIRECT copies the legacy
        // builder re-adds are irrelevant while the jump owns position 1.
        // Checking only the inline :53 rules (pre-fix) logged a false
        // "Re-asserting DNS redirect above vpnhotspot DNAT" every cycle
        // while the path was already owned. Same pure decision as
        // forward_jump_owner.
        if crate::iptables::forward_jump_owner(&rules, &crate::iptables::chain_names().1) {
            return; // we own nat position 1: the path is ours
        }
        let iface_refs: Vec<&str> = self
            .cfg
            .tether_interfaces
            .iter()
            .map(|s| s.as_str())
            .collect();
        let port_str = self.cfg.proxy_listen_port.to_string();
        if prerouting_dns_owner(&rules, &iface_refs, &port_str) {
            return; // inline REDIRECTs own every tether iface's :53
        }
        (self.ipt.log)("[*] Re-asserting DNS redirect above vpnhotspot DNAT".to_string());
        for iface in &self.cfg.tether_interfaces {
            for proto in ["udp", "tcp"] {
                let port_str = self.cfg.proxy_listen_port.to_string();
                // deletes: marked FIRST (setup/per-call insert
                // redirect_spec_marked; bare -D silently no-ops against a
                // marked rule — audit F5), then bare fallback (legacy
                // generations). Insert MARKED: matches the generators and
                // stays visible to the fail_open marker pass.
                let bare = crate::iptables::redirect_spec(iface, proto, &port_str);
                let mut marked = bare.clone();
                marked.extend(crate::iptables::comment_args(self.cfg));
                for spec in [&marked, &bare] {
                    let mut d_cmd = vec![
                        "-t".to_string(),
                        "nat".into(),
                        "-D".to_string(),
                        "PREROUTING".into(),
                    ];
                    d_cmd.extend(spec.clone());
                    if !self.ipt.run_gated(&("v4", d_cmd)) {
                        break;
                    }
                }
                let mut i_cmd = vec![
                    "-t".into(),
                    "nat".into(),
                    "-I".into(),
                    "PREROUTING".into(),
                    "1".into(),
                ];
                i_cmd.extend(marked);
                self.ipt.run_gated(&("v4", i_cmd));
            }
        }
        // (the pinned-flow conntrack flush returns in a follow-up commit:
        // NAT take-over unpin only — whitelist hotswap re-judges per-packet
        // via the connmark generation, no flush there)
    }

    /// Listeners serve nothing until the FORWARD jump, one REDIRECT, and
    /// the tether-INPUT baseline are confirmed (fail-closed startup).
    /// Parity: _firewall_ready.
    pub fn firewall_ready(&self) -> bool {
        let (in_chain, nat_chain, raw_chain) = crate::iptables::chain_names();
        // all four jumps present (FORWARD→WHITELIST, INPUT→WHITELIST_IN,
        // nat PREROUTING→WHITELIST_NAT, raw PREROUTING→WHITELIST_RAW).
        // NAT/RAW jumps are only REQUIRED when the tether is up: with
        // zero interfaces the setup stream legitimately adds no rules
        // there (Stage 5: tether-down stall — the old per-iface REDIRECT
        // check vacuously passed; keep that semantic).
        let jump_checks: [(String, &str, &str, bool); 4] = [
            (
                self.cfg.main_chain.clone(),
                "filter",
                &self.cfg.whitelist_chain.clone(),
                true,
            ),
            ("INPUT".into(), "filter", in_chain, true),
            (
                "PREROUTING".into(),
                "nat",
                nat_chain,
                !self.cfg.tether_interfaces.is_empty(),
            ),
            (
                "PREROUTING".into(),
                "raw",
                raw_chain,
                !self.cfg.tether_interfaces.is_empty(),
            ),
        ];
        for (from_chain, table, to_chain, required) in jump_checks {
            let mut cmd: Vec<String> = if table == "filter" {
                vec!["-C".into(), from_chain.clone()]
            } else {
                vec!["-t".into(), table.into(), "-C".into(), from_chain.clone()]
            };
            cmd.push("-j".into());
            cmd.push(to_chain.into());
            // -C must match the rule EXACTLY: the setup inserts jumps
            // MARKED (--comment dnswhitelist) and iptables-legacy's -C
            // rejects the bare shape ("No chain/target/match by that
            // name") — the gate then waited forever despite the jump
            // being live. comment_args is empty when comment_mark is
            // off, matching unmarked insertions.
            cmd.extend(crate::iptables::comment_args(self.cfg));
            let present = self.ipt.run_gated(&("v4", cmd));
            if required && !present {
                return false;
            }
        }
        self.inbound_baseline_ready()
    }

    /// Baseline DROPs present (v4 + v6). Since the 4-chain architecture,
    /// the baseline lives in WHITELIST_IN (jumped from INPUT) — check
    /// there. Parity: _inbound_baseline_ready.
    fn inbound_baseline_ready(&self) -> bool {
        let (in_chain, _, _) = crate::iptables::chain_names();
        // -C must match exactly: the v6 baseline DROP is inserted MARKED
        // (build_inbound_baseline_commands adds comment_args), and the
        // bare check failed against it → the ready-gate stalled with the
        // tether UP (tether-down passed vacuously on the empty iface
        // list). comment_args is empty when comment_mark is off.
        for iface in &self.cfg.tether_interfaces {
            for family in ["v4", "v6"] {
                let mut cmd: Vec<String> = vec!["-C".to_string(), in_chain.into(), "-i".into()];
                cmd.push(iface.clone());
                cmd.push("-j".into());
                cmd.push("DROP".into());
                cmd.extend(crate::iptables::comment_args(self.cfg));
                let ok = self.ipt.run_gated(&(family, cmd));
                if !ok {
                    return false;
                }
            }
        }
        true
    }
}

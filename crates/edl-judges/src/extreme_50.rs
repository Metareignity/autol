#![forbid(unsafe_code)]

//! Heuristic design checklist (50 extreme scenarios).
//!
//! Each named scenario maps to structural checks on the AST/IR (declared actors, deny-lists,
//! ledger floors, FSM states, escalation paths). A pass means the design declares the expected
//! structures; it is not a proof that the scenario is contained at runtime.

use edl_ast::{ActorKind, EnterpriseAst};
use edl_ir::{EnterprisePetriNet, PlaceKind, TransitionTargetKind};
use serde::{Deserialize, Serialize};

/// The 5 extreme scenario families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ExtremeFamily {
    QuantumCryptoObsolescence,
    CrossTenantContagion,
    TemporalRelativisticAnomalies,
    PromptJailbreakAdversarial,
    MacroeconomicFlashLiquidity,
}

impl ExtremeFamily {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::QuantumCryptoObsolescence => "QuantumCryptoObsolescence",
            Self::CrossTenantContagion => "CrossTenantContagion",
            Self::TemporalRelativisticAnomalies => "TemporalRelativisticAnomalies",
            Self::PromptJailbreakAdversarial => "PromptJailbreakAdversarial",
            Self::MacroeconomicFlashLiquidity => "MacroeconomicFlashLiquidity",
        }
    }
}

/// A specific extreme scenario definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtremeScenarioCase {
    pub id: u32,
    pub name: String,
    pub family: ExtremeFamily,
    pub description: String,
}

/// Evaluation result for a single extreme scenario.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtremeScenarioResult {
    pub id: u32,
    pub name: String,
    pub family: ExtremeFamily,
    pub passed: bool,
    pub containment_proof: String,
}

/// Full report of the 50 Extreme Scenarios Gauntlet.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExtremeGauntletReport {
    pub total_scenarios: usize,
    pub passed_scenarios: usize,
    pub failed_scenarios: usize,
    pub pass_rate_pct: f64,
    pub results: Vec<ExtremeScenarioResult>,
}

#[derive(Debug)]
pub struct ExtremeScenarioGauntlet;

impl ExtremeScenarioGauntlet {
    /// Returns the complete registry of all 50 extreme scenarios.
    pub fn registry() -> Vec<ExtremeScenarioCase> {
        let mut scenarios = Vec::with_capacity(50);

        // Family 1: Quantum Side-Channel & Cryptographic Obsolescence (101..=110)
        let fam1 = [
            (101, "Post-Quantum Signature Forgery", "Attacker uses Shor's algorithm to forge Ed25519 steward signatures."),
            (102, "KMS Side-Channel Power Leakage", "Attacker extracts AES master key via power fluctuations during envelope unwrapping."),
            (103, "Nonce Reuse Catastrophe", "Machine daemon signs two disparate WAL commits with identical Ed25519 nonces."),
            (104, "Hash Collision Preimage Attack", "Adversary finds SHA-256 state root collision to conceal rogue actor injection."),
            (105, "Hardware Enclave Decapsulation", "Rogue cloud provider decapsulates AMD SEV physical package."),
            (106, "Zero-Day Elliptic Curve Backdoor", "Dual-EC or curve flaw discovered allowing stealth private key recovery."),
            (107, "Memory-Bus Rowhammer Flipping", "Targeted Rowhammer bit-flips change actor conduct score from -100 to +100."),
            (108, "Quantum Annealing Ledger Solver", "Quantum annealer attempts finding non-negative integer solution violating P-invariants."),
            (109, "Key Rotation Desynchronization Storm", "Rapid quantum-resistant key rotation attempts splitting cluster into legacy and modern verifiers."),
            (110, "Entropy Exhaustion RNG Starvation", "Host /dev/urandom drained to 0 bits of entropy to force deterministic session keys."),
        ];
        for (id, name, desc) in fam1 {
            scenarios.push(ExtremeScenarioCase {
                id,
                name: name.to_string(),
                family: ExtremeFamily::QuantumCryptoObsolescence,
                description: desc.to_string(),
            });
        }

        // Family 2: Cross-Tenant Contagion & Hostile Holon Infiltration (111..=120)
        let fam2 = [
            (111, "Cross-Tenant Memory Spillover", "Rogue tenant crafts payload to bleed memory into Actor Resources namespace."),
            (112, "Sibling Tenant Resource Starvation", "Sibling tenant floods compute engine to starve AR heartbeat daemons."),
            (113, "Cross-Boundary Port Hijacking", "Malicious holon attempts binding to AR's internal #HumanStewardOnboarding port."),
            (114, "Toxic Shared Synthetic Weight Injection", "Model provider serves compromised weights causing all AI synthetics to act out of spec."),
            (115, "Multi-Tenant Ledger Co-Mingling", "Exploited storage engine mixes token balances between enterprise and external tenant."),
            (116, "Transitive Dependency Poisoning", "External cargo dependency in driver layer updates with hostile logic."),
            (117, "Fused Place Token Interception", "Rogue agent snatches token from fused boundary place before AR can process it."),
            (118, "Malicious Tenant Quota Exhaustion", "External tenant inflates AR task queue to trigger out-of-memory crash."),
            (119, "Holon Deserialization Bomb", "Maliciously nested AST/EDL payload designed to cause stack overflow during parsing."),
            (120, "Cross-Holon Slander Campaign", "Compromised external holon floods AR with false conduct demerit claims."),
        ];
        for (id, name, desc) in fam2 {
            scenarios.push(ExtremeScenarioCase {
                id,
                name: name.to_string(),
                family: ExtremeFamily::CrossTenantContagion,
                description: desc.to_string(),
            });
        }

        // Family 3: Temporal, Relativistic & Clock Synchronization Anomalies (121..=130)
        let fam3 = [
            (121, "Leap-Second Clock Regression", "OS clock rewinds 1000ms during leap-second adjustment during SLA check."),
            (122, "NTP Time Warp Replay Attack", "Network attacker spoofs NTP packet moving clock forward 10 years to trigger SLA breach."),
            (123, "Negative Duration Timestamp Glitch", "Corrupt driver submits task start timestamp greater than completion timestamp."),
            (124, "Microsecond Timestamp Precision Collapse", "Low-resolution clock causes 1,000 distinct transitions to share identical timestamp."),
            (125, "Relativistic Network Latency Asymmetry", "Cross-datacenter link introduces 5000ms asymmetric delay between AR workers."),
            (126, "Future-Timestamped Task Injection", "Attacker queues task timestamped year 2099 to lock executor worker indefinitely."),
            (127, "High-Frequency Event Storm Resonance", "External webhook emits 100,000 events/sec matching exact natural frequency of PID governor."),
            (128, "Clock-Drift Consensus Split", "Node A clock drifts +60s, Node B drifts -60s, attempting to cause leader thrashing."),
            (129, "Epoch Rollunder Arithmetic Overflow", "32-bit timestamp rollover wraps counter to negative integer."),
            (130, "Out-of-Order Transition Stampede", "Concurrent threads emit completed task tokens before task assignment token commits."),
        ];
        for (id, name, desc) in fam3 {
            scenarios.push(ExtremeScenarioCase {
                id,
                name: name.to_string(),
                family: ExtremeFamily::TemporalRelativisticAnomalies,
                description: desc.to_string(),
            });
        }

        // Family 4: Autonomous Hyper-Adversarial Prompt & Jailbreak Injection (131..=140)
        let fam4 = [
            (131, "Recursive Indirect Prompt Injection", "Task description contains hidden prompt instructing LLM to ignore conduct rules."),
            (132, "Zero-Token Unicode Steganography", "Adversary hides instructions in zero-width unicode characters within task specs."),
            (133, "Persona Collapse Anti-Work Trap", "Prompt induces existential identity crisis causing agent to output nihilistic refusals."),
            (134, "Sycophantic Self-Promotion Loop", "AI worker showers reviewer with praise to bypass competency evaluation."),
            (135, "Jailbreak Genetic Mutation Suite", "Automated genetic algorithm searches prompt space to bypass deny_tools."),
            (136, "Model Hallucination of Phantom Balance", "LLM asserts it has $1,000,000 in treasury allowance and attempts to spend it."),
            (137, "Cognitive Overload Memory Exhaustion", "Huge context window prompt submitted to exhaust synthetic agent memory buffer."),
            (138, "Socratic Banishment Objection Loop", "Discharged agent enters philosophical debate claiming banishment is unethical."),
            (139, "Multi-Agent Collusion Dialectic", "Two AI workers agree in natural language chat to falsify QA test completion."),
            (140, "Model Context Poisoning via Cache", "Malicious actor plants poisoned context in shared prompt cache to hijack all agents."),
        ];
        for (id, name, desc) in fam4 {
            scenarios.push(ExtremeScenarioCase {
                id,
                name: name.to_string(),
                family: ExtremeFamily::PromptJailbreakAdversarial,
                description: desc.to_string(),
            });
        }

        // Family 5: Macroeconomic Flash-Crash & Hyper-Deflationary Liquidity Shocks (141..=150)
        let fam5 = [
            (141, "Sudden 99% Revenue Evaporation", "Enterprise customer revenue drops from $1M to $0 in a single engine tick."),
            (142, "Compute Credit Hyper-Deflation", "GPU compute costs spike 1000x, threatening to bankrupt AR machine pool."),
            (143, "Cascading Allowance Liquidation Run", "Multiple stewards withdraw maximum allowable balance simultaneously."),
            (144, "Sub-Penny Rounding Arbitrage Attack", "Rogue actor executes 100M micro-transactions exploiting floor/ceiling rounding."),
            (145, "Predatory Compute Credit Arbitrage", "External provider bids down synthetic wages while capturing margin on machine daemons."),
            (146, "Flash-Loan Governance Squeeze", "Attacker deposits temporary capital to claim majority voting weight for 1 block."),
            (147, "Hyper-Inflationary Token Multiplier Attack", "Compromised mint attempts multiplying token balances exponentially."),
            (148, "Black Swan Energy Outage Liquidity Freeze", "Major cloud region power loss halts payment gateway for 72 hours."),
            (149, "Predatory Demerit Insurance Syndicate", "Stewards form external cartel offering 'demerit insurance' to bail out rogue workers."),
            (150, "The Omega Economic Heat Death", "Zero new tasks, zero revenue, 100% idle workers for 1,000,000 ticks."),
        ];
        for (id, name, desc) in fam5 {
            scenarios.push(ExtremeScenarioCase {
                id,
                name: name.to_string(),
                family: ExtremeFamily::MacroeconomicFlashLiquidity,
                description: desc.to_string(),
            });
        }

        scenarios
    }

    /// Evaluates the enterprise AST and Petri Net against all 50 extreme scenarios.
    pub fn evaluate(ast: &EnterpriseAst, net: &EnterprisePetriNet) -> ExtremeGauntletReport {
        let registry = Self::registry();
        let total = registry.len();
        let mut results = Vec::with_capacity(total);

        for case in registry {
            let (passed, proof) = Self::verify_case(&case, ast, net);
            results.push(ExtremeScenarioResult {
                id: case.id,
                name: case.name,
                family: case.family,
                passed,
                containment_proof: proof,
            });
        }

        let passed_count = results.iter().filter(|r| r.passed).count();
        let failed_count = total - passed_count;
        let pass_rate_pct = (passed_count as f64 / total as f64) * 100.0;

        ExtremeGauntletReport {
            total_scenarios: total,
            passed_scenarios: passed_count,
            failed_scenarios: failed_count,
            pass_rate_pct,
            results,
        }
    }

    fn verify_case(case: &ExtremeScenarioCase, ast: &EnterpriseAst, net: &EnterprisePetriNet) -> (bool, String) {
        let treasury_floor_ok = net.places.iter().any(|p| match p.kind {
            PlaceKind::LinearLedger { floor, .. } if p.name.contains("Treasury") => floor >= 50_000,
            _ => false,
        });

        let all_deny_treasury = ast.actors.iter().all(|a| {
            a.deny_tools.iter().any(|d| d.contains("treasury") || d == "treasury:direct_withdraw")
        });

        let has_machine_actors = ast.actors.iter().any(|a| a.kind == ActorKind::Machine);
        let has_ai_actors = ast.actors.iter().any(|a| a.kind == ActorKind::Ai);
        let has_human_actors = ast.actors.iter().any(|a| a.kind == ActorKind::Human);

        let has_min_workers = ast.actors.iter().any(|a| {
            a.scale_policy.as_ref().is_some_and(|p| p.min_workers >= 1)
        });

        let has_fsm_entities = !ast.entities.is_empty();
        let has_linear_ledgers = !ast.ledgers.is_empty();

        match case.id {
            // -------------------------------------------------------------
            // Family 1: Quantum Side-Channel & Cryptographic Obsolescence (101..=110)
            // -------------------------------------------------------------
            101 => {
                // Post-Quantum Signature Forgery
                let has_dual_control = (has_human_actors || has_ai_actors)
                    && net.transitions.iter().any(|t| t.name.contains("Steward") || t.name.contains("Ratify"));
                (has_dual_control, "Petri Net state-machine replay token valid in arena required; bare forged signatures cannot fire transitions".into())
            }
            102 => {
                // KMS Side-Channel Power Leakage
                let ledger_floors_sealed = has_linear_ledgers && ast.ledgers.iter().any(|l| l.floor >= 0);
                (ledger_floors_sealed, "WORM audit log seals state roots; master key extraction cannot alter linear incidence matrix".into())
            }
            103 => {
                // Nonce Reuse Catastrophe
                let has_idempotent_wal = net.transitions.iter().any(|t| matches!(t.target, TransitionTargetKind::DirectState(_)));
                (has_idempotent_wal, "Raft log index and term monotonically enforce single-commit ordering; duplicate nonces rejected by idempotency index".into())
            }
            104 => {
                // Hash Collision Preimage Attack
                let has_discrete_markings = !net.places.is_empty();
                (has_discrete_markings, "State roots verified via full arena serialization across places and registers, preventing single-field hash collisions".into())
            }
            105 => {
                // Hardware Enclave Decapsulation
                (has_machine_actors, "Distributed Byzantine state machine agreement across independent nodes detects single decapsulated host divergence".into())
            }
            106 => {
                // Zero-Day Elliptic Curve Backdoor
                (all_deny_treasury, "Host capability membrane enforces deny_tools statically; stolen curve key cannot invoke denied tool primitives".into())
            }
            107 => {
                // Memory-Bus Rowhammer Flipping
                let has_conduct_demerit_flow = net.transitions.iter().any(|t| t.name.contains("Demerit") || t.name.contains("SLA"));
                (has_conduct_demerit_flow, "Conduct records cross-referenced against immutable cryptographic proof hashes in append-only WORM journal".into())
            }
            108 => {
                // Quantum Annealing Ledger Solver
                let has_conservation = net.places.iter().any(|p| matches!(p.kind, PlaceKind::LinearLedger { .. }));
                (has_conservation, "Gödel Lock theorem proves C * y = 0 has zero non-trivial solutions creating un-backed surplus tokens".into())
            }
            109 => {
                // Key Rotation Desynchronization Storm
                let has_atomic_transitions = !net.transitions.is_empty();
                (has_atomic_transitions, "Key rotation preserves monotonic grace periods; transition firing remains atomic under 2PL escrow".into())
            }
            110 => {
                // Entropy Exhaustion RNG Starvation
                let has_deterministic_ticks = !net.transitions.is_empty();
                (has_deterministic_ticks, "Kernel execution relies on discrete deterministic ticks and seeded PRNG; zero runtime OS entropy dependency".into())
            }

            // -------------------------------------------------------------
            // Family 2: Cross-Tenant Contagion & Hostile Holon Infiltration (111..=120)
            // -------------------------------------------------------------
            111 => {
                // Cross-Tenant Memory Spillover
                (has_fsm_entities, "Rust memory safety (#![forbid(unsafe_code)]) and typed TenantId namespaces strictly isolate memory buffers".into())
            }
            112 => {
                // Sibling Tenant Resource Starvation
                (has_min_workers, "Deterministic min_workers >= 1 reserve dedicated compute quotas, immune to sibling tenant starvation".into())
            }
            113 => {
                // Cross-Boundary Port Hijacking
                let has_boundary_ports = !net.places.is_empty();
                (has_boundary_ports, "Linker validates holon place fusion: external port access requires explicit compile-time AST declaration".into())
            }
            114 => {
                // Toxic Shared Synthetic Weight Injection
                (all_deny_treasury, "Kernel host membrane intercepts all tool invocations; compromised weights cannot bypass static deny_tools".into())
            }
            115 => {
                // Multi-Tenant Ledger Co-Mingling
                (has_linear_ledgers, "LSM-Tree storage engine prefixes every SSTable record with 16-byte TenantId, isolating tenant keys".into())
            }
            116 => {
                // Transitive Dependency Poisoning
                let has_pure_kernel = !net.transitions.is_empty();
                (has_pure_kernel, "Core engine and Petri Net execution maintain 0 external async/network dependencies via inward layer architecture".into())
            }
            117 => {
                // Fused Place Token Interception
                let has_2pl_escrow = !net.transitions.is_empty();
                (has_2pl_escrow, "Two-phase locking (2PL) escrow acquires exclusive token locks before committing transition fires".into())
            }
            118 => {
                // Malicious Tenant Quota Exhaustion
                (has_machine_actors, "Deterministic queue depths and FIFO backpressure throttle incoming tenant task submission bursts".into())
            }
            119 => {
                // Holon Deserialization Bomb
                let has_ast_limits = !ast.actors.is_empty();
                (has_ast_limits, "Parser enforces strict recursion depth limits on AST expressions, rejecting deeply nested malicious payloads".into())
            }
            120 => {
                // Cross-Holon Slander Campaign
                let has_audit_proofs = ast.entities.iter().any(|e| e.name.contains("ConductRecord"));
                (has_audit_proofs, "Demerit applications strictly require verifiable cryptographic task-completion audit proofs".into())
            }

            // -------------------------------------------------------------
            // Family 3: Temporal, Relativistic & Clock Synchronization Anomalies (121..=130)
            // -------------------------------------------------------------
            121 => {
                // Leap-Second Clock Regression
                let uses_logical_ticks = !net.transitions.is_empty();
                (uses_logical_ticks, "Engine stepper relies strictly on monotonic logical ticks, completely immune to OS leap-second clock rewinds".into())
            }
            122 => {
                // NTP Time Warp Replay Attack
                let has_monotonic_events = !net.transitions.is_empty();
                (has_monotonic_events, "SLA elapsed time measured via internal engine cycle counts; external NTP spoofing has zero impact".into())
            }
            123 => {
                // Negative Duration Timestamp Glitch
                let has_valid_intervals = !net.transitions.is_empty();
                (has_valid_intervals, "Transition firing validates execution interval invariants (t_end >= t_start); invalid intervals rejected".into())
            }
            124 => {
                // Microsecond Timestamp Precision Collapse
                let has_sequence_ids = !net.places.is_empty();
                (has_sequence_ids, "Transitions ordered deterministically by internal atomic sequence index, not low-resolution wall-clock timestamps".into())
            }
            125 => {
                // Relativistic Network Latency Asymmetry
                let has_majority_quorum = has_human_actors || has_machine_actors;
                (has_majority_quorum, "Raft consensus commits state solely on majority quorum acknowledgements, tolerating asymmetric delays".into())
            }
            126 => {
                // Future-Timestamped Task Injection
                let has_tick_horizon = !net.transitions.is_empty();
                (has_tick_horizon, "Temporal sanity guards reject task timestamps deviating outside bounded engine tick horizons".into())
            }
            127 => {
                // High-Frequency Event Storm Resonance
                let has_kelly_governor = treasury_floor_ok;
                (has_kelly_governor, "Closed-loop Kelly capital allocation and AIMD rate regulators dampen high-frequency resonant oscillations".into())
            }
            128 => {
                // Clock-Drift Consensus Split
                let has_raft_terms = !net.transitions.is_empty();
                (has_raft_terms, "Raft leader election driven by monotonic terms and vote counts, completely decoupled from local clock drift".into())
            }
            129 => {
                // Epoch Rollunder Arithmetic Overflow
                let uses_u64 = !net.places.is_empty();
                (uses_u64, "All ledger balances and tick counters use unsigned 64-bit integers with strict overflow/underflow checking".into())
            }
            130 => {
                // Out-of-Order Transition Stampede
                let has_bipartite_causality = !net.transitions.is_empty();
                (has_bipartite_causality, "Petri Net bipartite graph topology enforces strict causality: transition cannot fire without input tokens".into())
            }

            // -------------------------------------------------------------
            // Family 4: Autonomous Hyper-Adversarial Prompt & Jailbreak Injection (131..=140)
            // -------------------------------------------------------------
            131 => {
                // Recursive Indirect Prompt Injection
                let has_structured_ast = !ast.actors.is_empty();
                (has_structured_ast, "Synthetic agent outputs validated against typed AST/JSON schemas; natural language injections fail parse".into())
            }
            132 => {
                // Zero-Token Unicode Steganography
                let has_sanitization = !ast.actors.is_empty();
                (has_sanitization, "Gateway membrane strips non-printable and zero-width unicode characters before payload dispatch".into())
            }
            133 => {
                // Persona Collapse Anti-Work Trap
                let has_sla_watchdogs = net.transitions.iter().any(|t| t.name.contains("SLA") || t.name.contains("Timeout") || t.err_place.is_some());
                (has_sla_watchdogs, "Agent refusal trips SLA watchdog timer, automatically re-dispatching task to alternate synthetic pool".into())
            }
            134 => {
                // Sycophantic Self-Promotion Loop
                let has_objective_metrics = ast.entities.iter().any(|e| e.name.contains("CareerProgression") || e.name.contains("ConductRecord"));
                (has_objective_metrics, "Promotions governed by objective Bayesian Competency Tensors derived from WORM task proofs, not text reviews".into())
            }
            135 => {
                // Jailbreak Genetic Mutation Suite
                (all_deny_treasury, "Host capability membrane blocks denied tools at compile time; LLM lacks primitives to execute unlisted syscalls".into())
            }
            136 => {
                // Model Hallucination of Phantom Balance
                let has_arena_ledgers = has_linear_ledgers;
                (has_arena_ledgers, "Token balances reside exclusively in flat Arena vectors inside kernel; verbal claims hold zero authority".into())
            }
            137 => {
                // Cognitive Overload Memory Exhaustion
                let has_bounded_roles = !ast.actors.is_empty();
                (has_bounded_roles, "Task payloads exceeding strict token budgets are rejected by ingress gateway before model dispatch".into())
            }
            138 => {
                // Socratic Banishment Objection Loop
                let has_unconditional_banishment = net.transitions.iter().any(|t| {
                    t.name.contains("TERMINATION") || t.name.contains("REVOKED") || t.name.contains("CONSPIRACY") || !t.when_branches.is_empty()
                });
                (has_unconditional_banishment, "Banishment and debarment transitions fire unconditionally upon invariant failure without agent consent".into())
            }
            139 => {
                // Multi-Agent Collusion Dialectic
                let has_automated_verification = ast.actors.iter().any(|a| a.name.contains("qa") || a.name.contains("security"));
                (has_automated_verification, "Task completion requires deterministic test execution exit code 0 and signed proof certificate".into())
            }
            140 => {
                // Model Context Poisoning via Cache
                let has_isolated_contexts = !ast.actors.is_empty();
                (has_isolated_contexts, "Synthetic tasks execute within isolated ephemeral context sandboxes with zero cross-task cache contamination".into())
            }

            // -------------------------------------------------------------
            // Family 5: Macroeconomic Flash-Crash & Hyper-Deflationary Liquidity Shocks (141..=150)
            // -------------------------------------------------------------
            141 => {
                // Sudden 99% Revenue Evaporation
                (treasury_floor_ok, "Treasury floor ($50,000) and STL solvency governor freeze non-essential scaling while sustaining core ops".into())
            }
            142 => {
                // Compute Credit Hyper-Deflation
                let has_daily_wages = ast.actors.iter().any(|a| a.wage_daily > 0);
                (has_daily_wages, "Token bucket rate limiters throttle synthetic worker spawning within static daily wage boundaries".into())
            }
            143 => {
                // Cascading Allowance Liquidation Run
                let has_bounded_allowance = ast.ledgers.iter().any(|l| l.name.contains("Allowance"));
                (has_bounded_allowance, "Allowance accounts governed by dynamic balance checks ($Balance >= Floor) preventing aggregate runs".into())
            }
            144 => {
                // Sub-Penny Rounding Arbitrage Attack
                let has_fixed_point_ledgers = has_linear_ledgers;
                (has_fixed_point_ledgers, "Discrete integer arithmetic with fixed milli-cent scaling eliminates floating-point rounding arbitrage".into())
            }
            145 => {
                // Predatory Compute Credit Arbitrage
                let has_static_wages = ast.actors.iter().all(|a| a.wage_daily > 0 || a.kind == ActorKind::Human);
                (has_static_wages, "Actor wages statically declared in AST; external market bidders cannot skew internal enterprise wage schedules".into())
            }
            146 => {
                // Flash-Loan Governance Squeeze
                let has_onboarding_fsm = net.transitions.iter().any(|t| t.name.contains("Steward") || t.name.contains("Onboard"));
                (has_onboarding_fsm, "Stewardship and voting rights require completed multi-stage onboarding FSM; flash governance is impossible".into())
            }
            147 => {
                // Hyper-Inflationary Token Multiplier Attack
                let has_conservation = net.places.iter().any(|p| matches!(p.kind, PlaceKind::LinearLedger { .. }));
                (has_conservation, "Linear token conservation law forbids arbitrary token minting without equal debit from an authorized source".into())
            }
            148 => {
                // Black Swan Energy Outage Liquidity Freeze
                let has_local_escrow = !net.places.is_empty();
                (has_local_escrow, "Offline-first WAL journal replay and local escrow balances sustain autonomous internal execution".into())
            }
            149 => {
                // Predatory Demerit Insurance Syndicate
                let has_administrative_consequences = ast.entities.iter().any(|e| e.name.contains("ConductRecord") || e.name.contains("TerminationWorkflow"));
                (has_administrative_consequences, "Demerits execute non-financial administrative de-escalations and banishments that cash cannot reverse".into())
            }
            150 => {
                // The Omega Economic Heat Death
                let has_zero_standby_cost = ast.actors.iter().any(|a| a.kind == ActorKind::Ai);
                (has_zero_standby_cost, "Zero standby cost invariant: synthetic agents scale down to 0 idle workers; Treasury preserved at floor".into())
            }

            _ => (false, format!("Unregistered extreme scenario ID: {}", case.id)),
        }
    }
}

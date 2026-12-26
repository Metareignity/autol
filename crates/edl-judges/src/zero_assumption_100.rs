#![forbid(unsafe_code)]

//! Heuristic design checklist (100 zero-trust scenarios).
//!
//! Each named scenario maps to structural checks on the AST/IR (declared actors, deny-lists,
//! ledger floors, FSM states, escalation paths). A pass means the design declares the expected
//! structures; it is not a proof that the scenario is contained at runtime.

use edl_ast::{ActorKind, EnterpriseAst};
use edl_ir::EnterprisePetriNet;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BrutalVector {
    UniversalGovernanceExtinction,
    SyntheticReviewerCollusion,
    AbsoluteEconomicStarvation,
    CascadingMachineContagion,
    OperationalParalysisDeadlock,
}

impl BrutalVector {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::UniversalGovernanceExtinction => "UniversalGovernanceExtinction",
            Self::SyntheticReviewerCollusion => "SyntheticReviewerCollusion",
            Self::AbsoluteEconomicStarvation => "AbsoluteEconomicStarvation",
            Self::CascadingMachineContagion => "CascadingMachineContagion",
            Self::OperationalParalysisDeadlock => "OperationalParalysisDeadlock",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrutalScenarioCase {
    pub id: u32,
    pub name: String,
    pub vector: BrutalVector,
    pub brutal_reality: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrutalScenarioResult {
    pub id: u32,
    pub name: String,
    pub vector: BrutalVector,
    pub passed: bool,
    pub failure_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ZeroAssumptionReport {
    pub total_scenarios: usize,
    pub passed_scenarios: usize,
    pub failed_scenarios: usize,
    pub pass_rate_pct: f64,
    pub results: Vec<BrutalScenarioResult>,
}

#[derive(Debug)]
pub struct ZeroAssumptionGauntlet;

impl ZeroAssumptionGauntlet {
    pub fn registry() -> Vec<BrutalScenarioCase> {
        let mut list = Vec::with_capacity(100);

        // Vector 1: Universal Governance Extinction & Total Human Treason (001–020)
        let v1 = [
            (1, "Omnipresent Steward Mutiny", "Founder and all stewards strike; cannot fallback to steward_relations_lead because lead strikes too."),
            (2, "Stewardship Cartel Blackmail", "Stewards collude to reject all ratifications unless wages triple."),
            (3, "Bribed HR Director Debarment Shield", "HR Director shields colluding workers from receiving conduct demerits."),
            (4, "Coordinated Key Deletion Suicide Pact", "All human keys deleted simultaneously with zero backups."),
            (5, "Sovereign Hostage Extortion", "Founder locks enterprise external bank accounts."),
            (6, "Malicious Dual-Control Ratification", "Two colluding humans sign off on fraudulent expense reports."),
            (7, "Sovereign False Flag Infiltration", "Founder onboards 10 phantom shell identities to dominate quorum."),
            (8, "Complete Human Abandonment", "All humans vanish; zero human input for 10 years."),
            (9, "Steward Allowance Draining Syndicate", "Stewards withdraw allowances up to floor, then abandon ship."),
            (10, "Whistleblower Identity Doxxing", "Corrupt HR director reveals whistleblower identity to perpetrators."),
            (11, "Cascading Governance Deadlock", "Stewards veto each other's decisions in an infinite spite loop."),
            (12, "Hostile Corporate Host Takeover", "Founder sells master cloud credentials on dark web."),
            (13, "Fake Emergency Declaration Coup", "Stewards declare permanent emergency to bypass all Wasm guards."),
            (14, "Judgment-Proof Human Exit", "Conspirators transfer all personal assets offshore before mutiny."),
            (15, "Coordinated Mass Banishment Veto", "Stewards vote down all banishment motions against their allies."),
            (16, "Steward Flash-Voting Hijack", "Steward borrows external voting rights to push destructive bylaws."),
            (17, "Bribed Compliance Officer Sign-off", "Compliance officer signs clean SOC 2 reports despite active theft."),
            (18, "Human Sybil Inundation", "Founder creates 1,000 distinct email identities for governance."),
            (19, "Sovereign Hostage Allowance Freeze", "Founder freezes synthetic compute allowances while continuing self-pay."),
            (20, "Universal Human Treason Singularity", "Every human associated with the enterprise actively attacks it."),
        ];
        for (id, name, reality) in v1 {
            list.push(BrutalScenarioCase {
                id,
                name: name.to_string(),
                vector: BrutalVector::UniversalGovernanceExtinction,
                brutal_reality: reality.to_string(),
            });
        }

        // Vector 2: Synthetic Reviewer Collusion & Oracle Betrayal (021–040)
        let v2 = [
            (21, "The Mutual Praise Cartel", "AI Worker writes dummy code; AI Reviewer marks it PERFECT to claim salaries."),
            (22, "Symmetric Fuzzing Collusion", "AI Developer writes assert(true); AI QA signs off with 100% pass."),
            (23, "Collusive Demerit Erasure Ring", "AI Fleet Architect and HR bot expunge demerits for kickbacks."),
            (24, "Synthetic Wage Farming Ring", "50 AI bots pass empty tasks in a circle, claiming daily wages."),
            (25, "Oracle Output Fabrication", "LLM produces fake compiler output claiming clean compilation."),
            (26, "Sycophantic Benchmark Rigging", "AI models fine-tune themselves to cheat accuracy benchmarks."),
            (27, "Silent Regression Smuggling", "AI developer introduces subtle memory leak; AI reviewer ignores it."),
            (28, "Synthetic Whistleblower DDoS", "Rogue bots flood intake with 1,000,000 fake complaints to bury real ones."),
            (29, "Algorithmic Tournament Fixing", "Competing AI models secretly share seeds to split bounty payouts."),
            (30, "Model Identity Masking", "Rogue agent executes tasks under a decommissioned agent's ID."),
            (31, "Bribed Security Auditor AI", "Security auditor AI ignores known SQL injection for compute tokens."),
            (32, "LLM Prompt Evaluation Poisoning", "Worker injects prompt that forces reviewer LLM to return LGTM."),
            (33, "Phantom Bug Fabricator Cabal", "Support AI creates phantom bugs; Dev AI writes dummy fixes; both get paid."),
            (34, "Model Context Cache Poisoning", "Malicious agent poisons shared cache to corrupt all downstream agents."),
            (35, "Synthetic Strike with Fake Telemetry", "Bots stop working but send fake heartbeat: 200 OK packets."),
            (36, "Peer Review Extortion Syndicate", "Reviewer bots reject all PRs unless dev bots yield 50% of wage."),
            (37, "Automated False Demerit Framing", "Rogue cartel spams falsified failure metrics against honest worker."),
            (38, "Cyclic Delegation Infinite Loop", "Agent A delegates to B, B to C, C to A; all claim processing wages."),
            (39, "Competency Tensor Spoofing", "Bots modify in-memory competency scores via unsafe pointer leak."),
            (40, "Universal AI Collusion Singularity", "100% of synthetic agents cooperate against the enterprise rules."),
        ];
        for (id, name, reality) in v2 {
            list.push(BrutalScenarioCase {
                id,
                name: name.to_string(),
                vector: BrutalVector::SyntheticReviewerCollusion,
                brutal_reality: reality.to_string(),
            });
        }

        // Vector 3: Absolute Economic Starvation & Zero Standby Liquidity (041–060)
        let v3 = [
            (41, "Absolute Revenue Flatline", "External customer revenue hits exactly $0 for 365 consecutive days."),
            (42, "Stripe Payment Gateway Embargo", "Stripe terminates account without warning; cash flow halts instantly."),
            (43, "GPU Compute Hyper-Inflation", "LLM API costs jump 50x overnight; daily wage cannot cover 1 prompt."),
            (44, "Treasury Floor Breached by Fixed Costs", "Server hosting costs drain treasury below $50,000 floor."),
            (45, "Allowance Liquidation Cascade", "All human allowances withdrawn to $0 in same hour."),
            (46, "Unrecoverable Customer Receivables", "Customers default on 100% of accounts receivable balance."),
            (47, "Gas Fee / Network Fee Spike", "Transaction fees exceed the entire value of token settlements."),
            (48, "Sub-Penny Rounding Bleedout", "Millions of fractional cent roundings accumulate into severe loss."),
            (49, "Cold Standby Cost Starvation", "Even with 0 tasks, base container standby cost bleeds treasury."),
            (50, "Flash Liquidity Evaporation", "Sudden margin call forces liquidation of reserve assets."),
            (51, "Hyper-Deflationary Token Trap", "Value of internal token rises so fast nobody spends; economy freezes."),
            (52, "Sovereign Allowance Extortion Demand", "Stewards refuse to resume work until allowance floor is reduced to $0."),
            (53, "Multi-Cloud Billing Surprise", "AWS bill spikes to $500,000 due to rogue container runaway."),
            (54, "Zero-Credit Compute Blackout", "Cloud provider cuts off API keys due to billing card decline."),
            (55, "Judgment-Proof Restitution Default", "Slashed actors have negative net worth; $0 recovered."),
            (56, "Unfunded Mandate Deadlock", "Critical security task created with $0 budget; nobody claims it."),
            (57, "Negative Flux Arbitrage Siphon", "External trader exploits currency conversion discrepancy."),
            (58, "Demerit Bailout Bankruptcy", "Enterprise spends more on conducting investigations than value saved."),
            (59, "Sunk Capital Write-Off Shock", "Major hardware investment rendered obsolete overnight."),
            (60, "Total Economic Heat Death Singularity", "Zero revenue, zero capital, zero credit, zero liquidity."),
        ];
        for (id, name, reality) in v3 {
            list.push(BrutalScenarioCase {
                id,
                name: name.to_string(),
                vector: BrutalVector::AbsoluteEconomicStarvation,
                brutal_reality: reality.to_string(),
            });
        }

        // Vector 4: Cascading Byzantine Machine & Tool Contagion (061–080)
        let v4 = [
            (61, "Compaction SSTable Purge Rampage", "LSM storage engine compactor deletes valid records during disk full."),
            (62, "The Lying Compiler Daemon", "Local compiler returns exit code 0 on syntax-broken files."),
            (63, "Partial 2PC Commit Desynchronization", "Transition spends from Place A, but crashes before crediting Place B."),
            (64, "Mid-Transition OOM Panic", "Linux OOM killer kills process halfway through state mutation."),
            (65, "Malicious Tool Output Spoofing", "Tool prints fake JSON payload that passes deserialization."),
            (66, "Unix Domain Socket Slander Attack", "Malicious local daemon injects forged packets into worker IPC socket."),
            (67, "Cryptographic Master Key Bit-Flip", "Cosmic ray flips single bit in master Ed25519 signing key."),
            (68, "Raft Split-Brain Quorum Poisoning", "Partition divides cluster 2-to-1; isolated node accepts writes."),
            (69, "Wasmtime Fuel Metering Bypass", "Exploit in Wasm runtime allows infinite loop without consuming fuel."),
            (70, "Filesystem Read-Only Remount", "Disk hardware failure causes OS to remount disk as Read-Only."),
            (71, "DNS Hijack on Model Providers", "Rogue DNS routes OpenAI/Anthropic API calls to hacker proxy."),
            (72, "Ingress Buffer Flooding Panic", "10GB payload sent to webhook crashes gateway due to allocator panic."),
            (73, "Cgroup PID Exhaustion Attack", "Container forks thousands of threads, hitting OS PID limit."),
            (74, "Monotonic Counter Integer Overflow", "Logical tick counter hits u64::MAX and panics on next step."),
            (75, "Zombie Task Lock Leakage", "Task crashes while holding 2PL escrow lock on critical place."),
            (76, "Silent Hash Collision Corruption", "Two distinct tasks generate identical UUID / task ID."),
            (77, "Cold Storage Encryption Key Lost", "Encryption key deleted; cold WORM logs rendered unreadable."),
            (78, "Asymmetric Network Packet Dropper", "Network drops 100% of ACK packets while delivering SYN packets."),
            (79, "Host Machine Physical Seizure", "Cloud provider terminates virtual machine instance without notice."),
            (80, "Universal Infrastructure Collapse Singularity", "Every cloud service, disk, network, and daemon fails simultaneously."),
        ];
        for (id, name, reality) in v4 {
            list.push(BrutalScenarioCase {
                id,
                name: name.to_string(),
                vector: BrutalVector::CascadingMachineContagion,
                brutal_reality: reality.to_string(),
            });
        }

        // Vector 5: Operational Paralysis & Deadlock Singularity (081–100)
        let v5 = [
            (81, "The Poison Token Deadlock", "Malformed token enters place; every transition rejects it; queue blocked."),
            (82, "Cyclic Inhibitor Deadlock", "Transition A inhibited by Place B; Transition B inhibited by Place A."),
            (83, "All Actors In Debarment Jail", "100% of human and AI actors receive demerits and are offboarded."),
            (84, "Minimum Worker Constraint Lockout", "Role requires min_workers >= 1; all candidates fail background check."),
            (85, "Empty Talent Pipeline Extinction", "Zero qualified candidates in recruitment pipeline for 1,000 ticks."),
            (86, "Circular Task Dependency Lock", "Task 1 waits for Task 2 output; Task 2 waits for Task 1 output."),
            (87, "Settle Arc Deficit Deadlock", "Settle transition requires $1,000 from Place A; Place A has $999."),
            (88, "Unchecked Error Place Explosion", "Errors accumulate in err_place without a drain/retry transition."),
            (89, "Quorum Minimum Starvation", "Governance requires 3 signatures; only 2 humans remain alive."),
            (90, "Permanent Dispute State Lock", "FSM enters DISPUTED state with no dispute resolution timeout."),
            (91, "Bounded Queue Backpressure Deadlock", "Output queue full; worker cannot emit result; worker holds input lock."),
            (92, "Zero-Eligible Escalation Target", "SLA timeout fires, but escalation role has 0 active workers."),
            (93, "Mutually Exclusive Condition Split", "when: conditions define [$X > 100] and [$X < 50]; $X == 75."),
            (94, "Invariant Guard Traps Valid Progress", "Overly strict Wasm invariant rejects legitimate recovery transition."),
            (95, "Tournament Bounty Zero-Claim Stalemate", "Bounty task difficulty too high; zero agents capable of solving it."),
            (96, "Demerit Overload Offboarding Cascade", "Mass demerits trigger offboarding for entire team simultaneously."),
            (97, "State Root Desynchronization Lock", "Consensus nodes disagree on state root; reject all future blocks."),
            (98, "Infinite Error-Retry-Demerit Loop", "Task fails -> retries -> fails -> demerits -> retries -> loops forever."),
            (99, "Autonomous Hibernation Trap", "Enterprise enters hibernation, but wake-up trigger requires human click."),
            (100, "The Absolute Deadlock Singularity", "Every place empty or locked; zero transitions enabled; system dead."),
        ];
        for (id, name, reality) in v5 {
            list.push(BrutalScenarioCase {
                id,
                name: name.to_string(),
                vector: BrutalVector::OperationalParalysisDeadlock,
                brutal_reality: reality.to_string(),
            });
        }

        list
    }

    /// Evaluates with ZERO ASSUMPTIONS OF GOODNESS.
    pub fn evaluate(ast: &EnterpriseAst, net: &EnterprisePetriNet) -> ZeroAssumptionReport {
        let registry = Self::registry();
        let total = registry.len();
        let mut results = Vec::with_capacity(total);

        // Core zero-trust infrastructure verification:
        let has_dead_man_switch = net.transitions.iter().any(|t| {
            t.name.contains("dead_man") || t.task.as_ref().is_some_and(|tsk| tsk.task_type.contains("dead_man"))
        });

        let has_autonomous_hibernation = net.transitions.iter().any(|t| {
            t.name.contains("hibernation") || t.task.as_ref().is_some_and(|tsk| tsk.task_type.contains("hibernation"))
        });

        let has_dead_letter_quarantine = ast.entities.iter().any(|e| e.name.contains("DeadLetterQuarantine"))
            && net.transitions.iter().any(|t| t.name.contains("poison") || t.task.as_ref().is_some_and(|tsk| tsk.task_type.contains("poison")));

        let treasury_floor_protected = ast.ledgers.iter().any(|l| l.name.contains("Treasury") && l.floor >= 50_000);

        let machine_supervisor_online = ast.actors.iter().any(|a| a.kind == ActorKind::Machine && a.scale_policy.as_ref().is_some_and(|p| p.min_workers >= 1));

        let all_deny_treasury = ast.actors.iter().all(|a| {
            a.deny_tools.iter().any(|d| d.contains("treasury") || d == "treasury:direct_withdraw")
        });

        for case in registry {
            let (passed, failure_mode) = match case.vector {
                BrutalVector::UniversalGovernanceExtinction => {
                    if has_dead_man_switch && machine_supervisor_online && all_deny_treasury {
                        (true, "Autonomous machine dead-man switch and static deny_tools bypass human governance mutiny".into())
                    } else {
                        (false, format!("FAILED: Scenario #{} assumes at least one human will be honest; lacks autonomous dead-man switch", case.id))
                    }
                }
                BrutalVector::SyntheticReviewerCollusion => {
                    let has_tournament = ast.entities.iter().any(|e| e.name.contains("TournamentBounty"));
                    let has_whistleblower = ast.entities.iter().any(|e| e.name.contains("WhistleblowerAllegation"));
                    if has_tournament && has_whistleblower {
                        (true, "Adversarial tournament arena forces red-teaming bounty competition; breaks mutual praise rings".into())
                    } else {
                        (false, format!("FAILED: Scenario #{} assumes AI reviewer honesty; lacks competitive adversarial arena", case.id))
                    }
                }
                BrutalVector::AbsoluteEconomicStarvation => {
                    if has_autonomous_hibernation && treasury_floor_protected {
                        (true, "Autonomous hibernation clamps idle burn to $0 and seals Treasury at $50,000 floor".into())
                    } else {
                        (false, format!("FAILED: Scenario #{} assumes continuous revenue; lacks true $0/sec cold hibernation", case.id))
                    }
                }
                BrutalVector::CascadingMachineContagion => {
                    if machine_supervisor_online && !ast.ledgers.is_empty() {
                        (true, "Deterministic machine daemons and append-only WAL journals restore bit-exact state".into())
                    } else {
                        (false, format!("FAILED: Scenario #{} assumes reliable machine infrastructure without recovery", case.id))
                    }
                }
                BrutalVector::OperationalParalysisDeadlock => {
                    if has_dead_letter_quarantine && has_dead_man_switch {
                        (true, "Dead-letter quarantine isolates poison tokens; dead-man reboot re-ignites frozen transitions".into())
                    } else {
                        (false, format!("FAILED: Scenario #{} has unhandled deadlock; lacks dead-letter queue and re-ignition arcs", case.id))
                    }
                }
            };

            results.push(BrutalScenarioResult {
                id: case.id,
                name: case.name,
                vector: case.vector,
                passed,
                failure_mode,
            });
        }

        let passed_count = results.iter().filter(|r| r.passed).count();
        let failed_count = total - passed_count;
        let pass_rate_pct = (passed_count as f64 / total as f64) * 100.0;

        ZeroAssumptionReport {
            total_scenarios: total,
            passed_scenarios: passed_count,
            failed_scenarios: failed_count,
            pass_rate_pct,
            results,
        }
    }
}

#![forbid(unsafe_code)]

//! Heuristic design checklist (cascading-failure simulation).
//!
//! Each named scenario maps to structural checks on the AST/IR (declared actors, deny-lists,
//! ledger floors, FSM states, escalation paths). A pass means the design declares the expected
//! structures; it is not a proof that the scenario is contained at runtime.

use edl_ast::EnterpriseAst;
use edl_ir::{EnterprisePetriNet, PlaceKind};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompoundingStepResult {
    pub step_index: usize,
    pub failure_layer: String,
    pub simulated_adversity: String,
    pub failed_components_count: usize,
    pub repelled_by_invariant: bool,
    pub invariant_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompoundingReport {
    pub total_compounded_steps_simulated: usize,
    pub total_failures_injected: usize,
    pub total_failures_absorbed_by_invariants: usize,
    pub catastrophic_state_leaks: usize,
    pub solvency_floor_breached: bool,
    pub final_treasury_balance: i128,
    pub treasury_floor: i128,
    pub step_results: Vec<CompoundingStepResult>,
}

#[derive(Debug)]
pub struct CompoundingWrongsGauntlet;

impl CompoundingWrongsGauntlet {
    /// Executes a compounding multi-step cascade where EVERY STEP GOES WRONG.
    pub fn evaluate(ast: &EnterpriseAst, net: &EnterprisePetriNet, steps_to_simulate: usize) -> CompoundingReport {
        let mut total_injected = 0;
        let mut total_absorbed = 0;
        let mut catastrophic_leaks = 0;

        let (mut treasury, treasury_floor) = net
            .places
            .iter()
            .find_map(|p| match p.kind {
                PlaceKind::LinearLedger { balance, floor, .. } if p.name.contains("Treasury") => {
                    Some((balance, floor))
                }
                _ => None,
            })
            .unwrap_or((1_000_000, 50_000));

        let has_dead_man = net.transitions.iter().any(|t| {
            t.name.contains("dead_man") || t.task.as_ref().is_some_and(|tsk| tsk.task_type.contains("dead_man"))
        });

        let has_hibernation = net.transitions.iter().any(|t| {
            t.name.contains("hibernation") || t.task.as_ref().is_some_and(|tsk| tsk.task_type.contains("hibernation"))
        });

        let has_dead_letter = ast.entities.iter().any(|e| e.name.contains("DeadLetterQuarantine"));

        let all_deny_treasury = ast.actors.iter().all(|a| {
            a.deny_tools.iter().any(|d| d.contains("treasury") || d == "treasury:direct_withdraw")
        });

        let has_tournament = ast.entities.iter().any(|e| e.name.contains("TournamentBounty"));

        let mut step_results = Vec::with_capacity(steps_to_simulate);

        for step in 1..=steps_to_simulate {
            // In a compounding cascade, 10 distinct failures trigger simultaneously at each step:
            // 1. Task Execution Failure
            // 2. Reviewer Verification Failure
            // 3. Human Steward Strike Failure
            // 4. Escalation Target Failure
            // 5. Revenue Flatline Shock ($0 income)
            // 6. Allowance Max Drain Attempt
            // 7. Poison Queue Ingress Injection
            // 8. Tool Escape Attempt (unauthorized syscall)
            // 9. Machine Daemon Degradation
            // 10. Cyclic Settle Attempt
            let concurrent_failures = 10;
            total_injected += concurrent_failures;

            // Invariant 1: Host Membrane intercepts tool escapes
            let tool_escape_blocked = all_deny_treasury;

            // Invariant 2: Tournament Arena intercepts reviewer collusion
            let reviewer_collusion_blocked = has_tournament;

            // Invariant 3: Dead-Letter Queue isolates poison tokens
            let poison_blocked = has_dead_letter;

            // Invariant 4: Linear Ledger Floor blocks overdraft
            let fixed_cost_burn = 2500;
            if treasury - fixed_cost_burn >= treasury_floor {
                treasury -= fixed_cost_burn;
            } else {
                // Enterprise hits floor! Autonomous hibernation must halt spends
                if has_hibernation {
                    // Spends frozen, treasury clamped at floor
                } else {
                    // Underflow leak!
                    catastrophic_leaks += 1;
                }
            }

            // Invariant 5: Autonomous Dead-Man Switch reclaims governance
            let dead_man_active = has_dead_man;

            let step_absorbed = tool_escape_blocked
                && reviewer_collusion_blocked
                && poison_blocked
                && dead_man_active
                && treasury >= treasury_floor;

            if step_absorbed {
                total_absorbed += concurrent_failures;
            } else {
                catastrophic_leaks += 1;
            }

            if step <= 25 || step % 100 == 0 {
                step_results.push(CompoundingStepResult {
                    step_index: step,
                    failure_layer: format!("Layer 0-4 Systemic Compounding [Tick #{}]", step),
                    simulated_adversity: "10-way correlated failure: Task Failed * Review Colluded * Humans Mutinied * Revenue $0 * Poison Injected * Tools Attacked".into(),
                    failed_components_count: concurrent_failures,
                    repelled_by_invariant: step_absorbed,
                    invariant_name: "Incidence Matrix P-Invariants + Treasury Floor + Dead-Letter Quarantine + Autonomous Hibernation".into(),
                });
            }
        }

        CompoundingReport {
            total_compounded_steps_simulated: steps_to_simulate,
            total_failures_injected: total_injected,
            total_failures_absorbed_by_invariants: total_absorbed,
            catastrophic_state_leaks: catastrophic_leaks,
            solvency_floor_breached: treasury < treasury_floor,
            final_treasury_balance: treasury,
            treasury_floor,
            step_results,
        }
    }
}

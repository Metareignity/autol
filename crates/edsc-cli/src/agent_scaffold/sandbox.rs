#![forbid(unsafe_code)]

use super::{validate_compiled_edl, AgentScaffoldError};
use edl_designer::DesignerCompiler;
use edl_ir::PlaceKind;
use edl_linker::sha256_hex;
use edl_runtime::{LiveCloudKernel, TaskSubmission};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxReplayRequest {
    #[serde(default)]
    pub edl_source: Option<String>,
    #[serde(default)]
    pub edl_path: Option<PathBuf>,
    #[serde(default = "default_sandbox_runs")]
    pub runs: usize,
    #[serde(default = "default_sandbox_horizon")]
    pub horizon_sec: f64,
    #[serde(default = "default_sandbox_seed")]
    pub seed: u64,
    #[serde(default = "default_sandbox_mock_events")]
    pub mock_events: u64,
}

fn default_sandbox_runs() -> usize {
    50
}

fn default_sandbox_horizon() -> f64 {
    30.0
}

fn default_sandbox_seed() -> u64 {
    42
}

fn default_sandbox_mock_events() -> u64 {
    2
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofCard {
    pub enterprise_name: String,
    pub ruleset_version: u32,
    pub topology_hash: String,
    pub proof_receipt_sha256: String,
    pub check_passed: bool,
    pub all_floors_intact: bool,
    pub audit_sep_count: usize,
    pub actors: Vec<String>,
    pub monte_carlo_runs: usize,
    pub monte_carlo_horizon_sec: f64,
    pub survival_rate_pct: f64,
    pub mean_ending_treasury: f64,
    pub seed: u64,
    pub mock_events_injected: u64,
    pub transitions_executed: usize,
    pub ledger_balances: BTreeMap<String, i128>,
    pub markdown: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxReplayReceipt {
    pub enterprise_name: String,
    pub topology_hash: String,
    pub ruleset_version: u32,
    pub check_passed: bool,
    pub places_count: usize,
    pub transitions_count: usize,
    pub actors: Vec<String>,
    pub audit_sep_count: usize,
    pub monte_carlo_runs: usize,
    pub monte_carlo_horizon_sec: f64,
    pub survival_rate_pct: f64,
    pub mean_ending_treasury: f64,
    pub seed: u64,
    pub mock_events_injected: u64,
    pub transitions_executed: usize,
    pub entry_queues: Vec<String>,
    pub state_root_hash: String,
    pub ledger_balances: BTreeMap<String, i128>,
    pub all_floors_intact: bool,
    pub proof_receipt_sha256: String,
}

/// Pure deterministic in-process sandbox replay: parses, verifies, runs Monte Carlo,
/// injects mock tokens into an in-memory `LiveCloudKernel`, executes deterministic transitions
/// with zero secrets, zero network calls, and zero disk writes, and returns a hashed receipt.
pub fn run_sandbox_replay(
    req: &SandboxReplayRequest,
) -> Result<SandboxReplayReceipt, AgentScaffoldError> {
    let source = match (&req.edl_source, &req.edl_path) {
        (Some(src), _) if !src.trim().is_empty() => src.clone(),
        (_, Some(path)) => std::fs::read_to_string(path)?,
        _ => {
            return Err(AgentScaffoldError::InvalidInput(
                "Provide either edl_source or edl_path for sandbox replay".to_string(),
            ));
        }
    };

    let (ast, net) = validate_compiled_edl(&source)?;
    let runs = req.runs.clamp(1, 500);
    let horizon_sec = req.horizon_sec.clamp(1.0, 365.0);
    let mock_events = req.mock_events.clamp(1, 20);

    let sim = DesignerCompiler::simulate_source(&source, runs, horizon_sec)
        .map_err(|e| AgentScaffoldError::Check(e.to_string()))?;
    let topology_hash = sha256_hex(source.as_bytes());
    let actors: Vec<String> = ast.all_actors().iter().map(|a| a.name.clone()).collect();
    let audit_sep_count: usize = ast
        .constitutions
        .iter()
        .filter(|c| !c.audit_sep_actor_a.is_empty() && !c.audit_sep_actor_b.is_empty())
        .count();

    let mut entry_queues: Vec<String> = Vec::new();
    for route in &net.ingress {
        for action in &route.actions {
            if let edl_ast::RouteAction::Inject(target) = action {
                if let Some(place) = net.places.iter().find(|p| {
                    matches!(
                        &p.kind,
                        PlaceKind::EntityQueue { entity, state, .. }
                            if entity == &target.entity && state == &target.state
                    )
                }) {
                    if !entry_queues.contains(&place.name) {
                        entry_queues.push(place.name.clone());
                    }
                }
            }
        }
    }
    if entry_queues.is_empty() {
        for p in &net.places {
            if let PlaceKind::EntityQueue { entity, state, .. } = &p.kind {
                if !entity.eq_ignore_ascii_case("TerminationWorkflow")
                    && matches!(state.as_str(), "RECEIVED" | "SPECIFIED" | "OPEN" | "INITIATED")
                {
                    entry_queues.push(p.name.clone());
                    break;
                }
            }
        }
    }
    if entry_queues.is_empty() {
        if let Some(p) = net.places.iter().find(|p| {
            matches!(&p.kind, PlaceKind::EntityQueue { entity, .. } if !entity.eq_ignore_ascii_case("TerminationWorkflow"))
        }) {
            entry_queues.push(p.name.clone());
        }
    }

    let mut kernel = LiveCloudKernel::new_live(net, None);
    let actor_drivers: BTreeMap<String, String> = ast
        .all_actors()
        .iter()
        .map(|a| (a.name.clone(), a.driver.clone()))
        .collect();
    let mut injected = 0u64;
    for q in &entry_queues {
        if kernel.inject_tokens(q, mock_events).is_ok() {
            injected += mock_events;
        }
    }

    let mut transitions_executed = 0usize;
    let max_steps = 64usize;
    for step in 0..max_steps {
        if let Ok(auto_fired) = kernel.run_autonomous_cycle(8) {
            transitions_executed += auto_fired;
        }
        let mut pending = kernel.list_pending_tasks();
        pending.sort_by_key(|a| a.transition_id);
        let Some(next) = pending.into_iter().find_map(|t| {
            t.actor_name.map(|actor| (t.transition_id, actor))
        }) else {
            break;
        };
        let (tid, actor) = next;
        let Ok(claim) = kernel.claim_transition_task(&actor, tid) else {
            break;
        };
        let driver_name = actor_drivers
            .get(&actor)
            .cloned()
            .unwrap_or_else(|| "sandbox-driver".to_string());
        let exec_digest = format!(
            "sha256:{}",
            sha256_hex(format!("{}:{}:{}:{}:{}", topology_hash, req.seed, step, tid, actor).as_bytes())
        );
        let merkle_root = format!(
            "merkle:{}",
            sha256_hex(format!("sandbox:{}:{}", req.seed, step).as_bytes())
        );
        let sub = TaskSubmission {
            task_id: claim.task_id,
            transition_id: claim.transition_id,
            actor_name: claim.actor_name,
            passed: true,
            latency_sec: 1.0,
            payload: json!({ "sandbox": true, "seed": req.seed, "step": step }),
            signature_hex: None,
            proof: Some(edl_assurance::ExecutionProof::Single(
                edl_assurance::SingleActorProof::CliExecutionProof {
                    actor_name: actor,
                    driver_name,
                    execution_digest: exec_digest,
                    workspace_merkle_root: merkle_root,
                    duration_ms: 1000,
                    exit_code: 0,
                },
            )),
        };
        if kernel.submit_task(sub).is_err() {
            break;
        }
        transitions_executed += 1;
    }
    if let Ok(auto_fired) = kernel.run_autonomous_cycle(8) {
        transitions_executed += auto_fired;
    }

    let checkpoint = kernel.compute_merkle_checkpoint();
    let mut ledger_balances = BTreeMap::new();
    let mut all_floors_intact = true;
    for p in &kernel.net.places {
        if let PlaceKind::LinearLedger { balance, floor, .. } = p.kind {
            ledger_balances.insert(p.name.clone(), balance);
            if balance < floor {
                all_floors_intact = false;
            }
        }
    }

    let digest_input = serde_json::to_vec(&json!({
        "enterprise_name": ast.name,
        "topology_hash": topology_hash,
        "ruleset_version": edl_checker::RULESET_VERSION,
        "seed": req.seed,
        "mock_events_injected": injected,
        "transitions_executed": transitions_executed,
        "state_root_hash": checkpoint.state_root_hash,
        "ledger_balances": ledger_balances,
        "all_floors_intact": all_floors_intact,
        "monte_carlo_runs": sim.runs,
        "survival_rate_pct": (sim.survival_rate_pct * 100.0).round() / 100.0,
    }))?;
    let proof_receipt_sha256 = sha256_hex(&digest_input);

    Ok(SandboxReplayReceipt {
        enterprise_name: ast.name,
        topology_hash,
        ruleset_version: edl_checker::RULESET_VERSION,
        check_passed: true,
        places_count: sim.places_count,
        transitions_count: sim.transitions_count,
        actors,
        audit_sep_count,
        monte_carlo_runs: sim.runs,
        monte_carlo_horizon_sec: sim.horizon_sec,
        survival_rate_pct: sim.survival_rate_pct,
        mean_ending_treasury: sim.mean_ending_treasury,
        seed: req.seed,
        mock_events_injected: injected,
        transitions_executed,
        entry_queues,
        state_root_hash: checkpoint.state_root_hash,
        ledger_balances,
        all_floors_intact,
        proof_receipt_sha256,
    })
}

/// Builds a shareable, secret-free Proof Card (JSON + Markdown) from a deterministic sandbox replay.
pub fn build_proof_card(req: &SandboxReplayRequest) -> Result<ProofCard, AgentScaffoldError> {
    let r = run_sandbox_replay(req)?;
    let status_badge = if r.check_passed && r.all_floors_intact {
        "VERIFIED"
    } else {
        "FAILED"
    };
    let balances_lines = r
        .ledger_balances
        .iter()
        .map(|(k, v)| format!("- `{}`: `{}`", k, v))
        .collect::<Vec<_>>()
        .join("\n");
    let markdown = format!(
        "### AutoL Proof Card — `{}` ({})\n\n| Check | Result |\n|---|---|\n| Static & Circuit Ruleset | `v{}` (`{}`) |\n| `audit_sep` Rules | `{}` |\n| Actors | `{}` |\n| Monte Carlo ({} runs × {:.0}d) | `{:.1}%` survival (mean ending treasury: `{:.2}`) |\n| Sandbox Replay (seed `{}`, `{}` events) | `{}` transitions executed, floors intact: `{}` |\n| Topology SHA-256 | `{}` |\n| Receipt SHA-256 | `{}` |\n\n**Ending Ledger Balances (Sandbox)**\n{}\n\n*Secret-free simulation receipt generated by `edsc proof-card` (no live keys, no external network calls).*\n",
        r.enterprise_name,
        status_badge,
        r.ruleset_version,
        if r.check_passed { "PASS" } else { "FAIL" },
        r.audit_sep_count,
        r.actors.join(", "),
        r.monte_carlo_runs,
        r.monte_carlo_horizon_sec,
        r.survival_rate_pct,
        r.mean_ending_treasury,
        r.seed,
        r.mock_events_injected,
        r.transitions_executed,
        r.all_floors_intact,
        &r.topology_hash[..r.topology_hash.len().min(16)],
        &r.proof_receipt_sha256[..r.proof_receipt_sha256.len().min(16)],
        balances_lines,
    );
    Ok(ProofCard {
        enterprise_name: r.enterprise_name,
        ruleset_version: r.ruleset_version,
        topology_hash: r.topology_hash,
        proof_receipt_sha256: r.proof_receipt_sha256,
        check_passed: r.check_passed,
        all_floors_intact: r.all_floors_intact,
        audit_sep_count: r.audit_sep_count,
        actors: r.actors,
        monte_carlo_runs: r.monte_carlo_runs,
        monte_carlo_horizon_sec: r.monte_carlo_horizon_sec,
        survival_rate_pct: r.survival_rate_pct,
        mean_ending_treasury: r.mean_ending_treasury,
        seed: r.seed,
        mock_events_injected: r.mock_events_injected,
        transitions_executed: r.transitions_executed,
        ledger_balances: r.ledger_balances,
        markdown,
    })
}

use edl_designer::{
    CompileOptions, DesignError, DesignerCompiler,
    MorphogenesisApprovalPolicy, WorkflowEvolutionEngine,
    WorkflowProposalRecord, WorkflowSynthesizeRequest, WorkflowTier,
};
use edl_assurance::HumanStewardDriver;
use edl_ir::PlaceKind;
use edl_linker::parse_verifying_key_hex;
use edl_runtime::{RuntimeError, WalRecord};
use serde_json::{json, Value};
use std::collections::HashMap;

use super::routes_mutations::decode_hex_signature;
use super::state::*;

pub(super) fn try_route_organism(
    method: &str,
    path: &str,
    raw_path: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
    state: &ServerRuntimeState,
) -> Option<(u16, String, Vec<u8>)> {
    let kernel = &state.kernel;
    let _telemetry = &state.telemetry;
    let to_json = |status: u16, val: Value| -> (u16, String, Vec<u8>) {
        (status, "application/json".to_string(), json_vec(&val))
    };
    let resp = match (method, path) {
        ("POST", "/api/v1/workflow/synthesize") => {
            let req: Result<WorkflowSynthesizeRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(synth_req) => {
                    let current_edl = state.resolve_active_edl(None);
                    let ast = DesignerCompiler::parse_and_link(&current_edl)
                        .map(|(a, _)| a)
                        .unwrap_or_else(|_| edl_ast::EnterpriseAst {
                            name: "AutoCorpSaaS".to_string(),
                            line: 1,
                            ledgers: Vec::new(),
                            entities: Vec::new(),
                            fsms: Vec::new(),
                            actors: Vec::new(),
                            transitions: Vec::new(),
                            constitutions: Vec::new(),
                            probes: Vec::new(),
                            registers: Vec::new(),
                            controllers: Vec::new(),
                            mutations: Vec::new(),
                            holons: Vec::new(),
                            port_wires: Vec::new(),
                            lifecycle: Vec::new(),
                            niches: Vec::new(),
                            stewards: None,
                            blind_spots: None,
                            fair_pay: None,
                            revocations: Vec::new(),
                            cost_exceptions_to: None,
                            policy: Default::default(),
                            schedules: Vec::new(),
                            channels: Vec::new(),
                            senses: Vec::new(),
                            priority: Vec::new(),
                            ingress: Vec::new(),
                            egress: Vec::new(),
                            decisions: Vec::new(),
                            compliance_profiles: Vec::new(),
                        });

                    match WorkflowEvolutionEngine::synthesize_from_intent(&synth_req, &ast) {
                        Ok(proposal) => to_json(200, json!({
                            "status": "SYNTHESIZED",
                            "proposal": proposal
                        })),
                        Err(e) => to_json(400, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(400, json!({ "error": format!("Invalid JSON: {}", e) })),
            }
        }

        ("POST", "/api/v1/workflow/canary") => {
            let req: Result<WorkflowCanaryApiRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(canary_req) => {
                    let base_edl = state.resolve_active_edl(canary_req.current_edl);
                    match WorkflowEvolutionEngine::evaluate_and_canary_test(&base_edl, &canary_req.proposal) {
                        Ok((merged_edl, canary_report, net)) => to_json(200, json!({
                            "valid": true,
                            "merged_edl": merged_edl,
                            "canary_report": canary_report,
                            "places_count": net.places.len(),
                            "transitions_count": net.transitions.len(),
                        })),
                        Err(e) => to_json(400, json!({
                            "valid": false,
                            "error": e.to_string(),
                        })),
                    }
                }
                Err(e) => to_json(400, json!({ "error": format!("Invalid JSON: {}", e) })),
            }
        }

        ("POST", "/api/v1/organism/directive") => {
            if let Err(e) = edl_gateway::IngressSanitizer::sanitize_json(body_bytes) {
                return Some(to_json(400, json!({ "error": format!("GATEWAY_MEMBRANE_SANITIZATION_FAILED: {}", e) })));
            }
            let dir_req: OrganismDirectiveApiRequest = match serde_json::from_slice(body_bytes) {
                Ok(r) => r,
                Err(e) => return Some(to_json(400, json!({ "error": format!("Invalid directive schema: {}", e) }))),
            };

            let base_edl = state.resolve_active_edl(dir_req.current_edl);
            let compile_opts = CompileOptions {
                require_byzantine_liveness: true,
                perfection_timelines: 50,
                ..CompileOptions::default()
            };
            let (plan, merged_edl, canary_report, bundle) =
                match DesignerCompiler::apply_organism_directive(&base_edl, &dir_req.request, &compile_opts) {
                    Ok(res) => res,
                    Err(DesignError::Evolution(e)) | Err(DesignError::Parse(e)) => {
                        return Some(to_json(400, json!({ "error": e })));
                    }
                    Err(e) => return Some(to_json(422, json!({ "error": e.to_string() }))),
                };

            let now_ts = kernel.read().map(|k| k.clock_sec as u64).unwrap_or(0);
            let prop_id = format!("org-evo-{}-{}", now_ts, state.evolution_history.read().map(|h| h.len() + 1).unwrap_or(1));

            // Tier 3 governance gate: mandatory Founder Ed25519 HumanDecisionCard ratification
            let mut verified_founder_card_id: Option<String> = None;
            if let MorphogenesisApprovalPolicy::FounderSignatureRequired { ref reason } = plan.approval_policy {
                match (dir_req.decision_card.as_ref(), dir_req.signature_hex.as_ref()) {
                    (Some(card), Some(sig_hex)) => {
                        let sig_bytes = match decode_hex_signature(sig_hex) {
                            Ok(b) => b,
                            Err(e) => return Some(to_json(400, json!({ "error": format!("Invalid signature_hex: {}", e) }))),
                        };
                        let k = read_lock(kernel);
                        if k.executed_card_ids.contains(card.card_id.trim()) {
                            return Some(to_json(403, json!({ "error": "REPLAY_ATTACK_DETECTED: Decision card already executed" })));
                        }
                        if !card.approved {
                            return Some(to_json(403, json!({ "error": "STEWARD_REJECTED: Decision card rejected proposal" })));
                        }
                        // Any registered, unrevoked steward key may sign (declared seats when
                        // the design has @stewards); no identity is special-cased by name.
                        let mut signers: Vec<(&String, &ed25519_dalek::VerifyingKey)> = k
                            .steward_keys
                            .iter()
                            .filter(|(name, _)| !k.revoked_stewards.contains(*name))
                            .filter(|(name, _)| k.net.stewards.is_none() || k.is_steward_seat(name))
                            .collect();
                        signers.sort_by(|a, b| a.0.cmp(b.0));
                        if signers.is_empty() {
                            return Some(to_json(403, json!({ "error": "CRYPTOGRAPHIC_STEWARD_REQUIRED: No registered, unrevoked steward key" })));
                        }
                        if !signers.iter().any(|(_, key)| HumanStewardDriver::new(**key).verify_decision(card, &sig_bytes).is_ok()) {
                            return Some(to_json(403, json!({ "error": "CRYPTOGRAPHIC_SIGNATURE_FAILED: no steward key verifies this card" })));
                        }
                        verified_founder_card_id = Some(card.card_id.trim().to_string());
                    }
                    _ => {
                        if let Ok(mut k) = kernel.write() {
                            if let Some(place) = k.channel_places("signature_requested").into_iter().next() {
                                let _ = k.inject_tokens(&place, 1);
                            }
                        }
                        state.append_evolution_record(WorkflowProposalRecord {
                            id: prop_id.clone(),
                            proposer: plan.proposal.proposer.clone(),
                            title: plan.proposal.title.clone(),
                            rationale: plan.proposal.rationale.clone(),
                            tier: plan.proposal.tier.clone(),
                            status: "AWAITING_FOUNDER_RATIFICATION".to_string(),
                            edl_fragment: plan.proposal.edl_fragment.clone(),
                            canary_report: Some(canary_report.clone()),
                            timestamp_sec: now_ts,
                            new_state_root: None,
                        });
                        return Some(to_json(202, json!({
                            "status": "AWAITING_FOUNDER_RATIFICATION",
                            "proposal_id": prop_id,
                            "reason": reason,
                            "byzantine_liveness": bundle.proof.phase1_byzantine_deadlock_free,
                            "perfection_passed": bundle.proof.perfection_passed,
                            "registered_department": plan.registered_department,
                            "canary_report": canary_report,
                            "proposal": plan.proposal,
                        })));
                    }
                }
            }

            if !dir_req.auto_deploy {
                state.append_evolution_record(WorkflowProposalRecord {
                    id: prop_id.clone(),
                    proposer: plan.proposal.proposer.clone(),
                    title: plan.proposal.title.clone(),
                    rationale: plan.proposal.rationale.clone(),
                    tier: plan.proposal.tier.clone(),
                    status: "CANDIDATE_VERIFIED".to_string(),
                    edl_fragment: plan.proposal.edl_fragment.clone(),
                    canary_report: Some(canary_report.clone()),
                    timestamp_sec: now_ts,
                    new_state_root: None,
                });
                return Some(to_json(200, json!({
                    "status": "CANDIDATE_VERIFIED",
                    "proposal_id": prop_id,
                    "registered_department": plan.registered_department,
                    "canary_report": canary_report,
                    "merged_edl": merged_edl,
                })));
            }

            let mut k = write_lock(kernel);
            if let Some(cid) = verified_founder_card_id {
                if k.executed_card_ids.insert(cid.clone()) {
                    k.journal(WalRecord::DecisionCardExecuted {
                        seq: 0,
                        card_id: cid,
                        timestamp_sec: now_ts,
                        expires_at_sec: None,
                    });
                }
            }
            match k.apply_verified_bundle(&bundle, None) {
                Ok(root) => {
                    let mut injected_places = Vec::new();
                    for (place, count) in &plan.kernel_injections {
                        if k.inject_tokens(place, *count).is_ok() {
                            injected_places.push(place.clone());
                        }
                    }
                    let places_count = k.net.places.len();
                    let transitions_count = k.net.transitions.len();
                    drop(k);

                    if let Ok(mut active) = state.active_edl_source.write() {
                        *active = merged_edl;
                    }
                    state.append_evolution_record(WorkflowProposalRecord {
                        id: prop_id.clone(),
                        proposer: plan.proposal.proposer.clone(),
                        title: plan.proposal.title.clone(),
                        rationale: plan.proposal.rationale.clone(),
                        tier: plan.proposal.tier.clone(),
                        status: "MORPHOGENESIS_COMMITTED".to_string(),
                        edl_fragment: plan.proposal.edl_fragment.clone(),
                        canary_report: Some(canary_report.clone()),
                        timestamp_sec: now_ts,
                        new_state_root: Some(root.clone()),
                    });
                    to_json(200, json!({
                        "status": "MORPHOGENESIS_COMMITTED",
                        "proposal_id": prop_id,
                        "bundle_hash": bundle.bundle_hash,
                        "state_root_hash": root,
                        "places_count": places_count,
                        "transitions_count": transitions_count,
                        "registered_department": plan.registered_department,
                        "approval_policy": plan.approval_policy,
                        "injected_places": injected_places,
                        "canary_report": canary_report,
                    }))
                }
                Err(e) => to_json(409, json!({ "error": format!("Hot-swap rejected: {}", e) })),
            }
        }

        ("GET", "/api/v1/organism/vitals") => {
            let k = read_lock(kernel);
            let total_capital: i128 = k
                .net
                .places
                .iter()
                .filter_map(|p| {
                    if let PlaceKind::LinearLedger { balance, .. } = p.kind {
                        Some(balance)
                    } else {
                        None
                    }
                })
                .sum();
            let mut backlogs: Vec<Value> = k
                .net
                .places
                .iter()
                .filter_map(|p| {
                    if let PlaceKind::EntityQueue { count, .. } = p.kind {
                        if count > 0 {
                            return Some((count, p.name.clone()));
                        }
                    }
                    None
                })
                .collect::<Vec<_>>()
                .into_iter()
                .map(|(c, n)| json!({ "place": n, "count": c }))
                .collect();
            backlogs.sort_by(|a, b| {
                b["count"]
                    .as_u64()
                    .unwrap_or(0)
                    .cmp(&a["count"].as_u64().unwrap_or(0))
            });
            backlogs.truncate(8);

            let mut posteriors: Vec<Value> = k
                .posteriors
                .iter()
                .map(|(actor, p)| {
                    json!({
                        "actor": actor,
                        "pass_rate": p.empirical_pass_rate(),
                        "samples": p.welford_n,
                    })
                })
                .collect();
            posteriors.sort_by(|a, b| {
                a["actor"]
                    .as_str()
                    .unwrap_or("")
                    .cmp(b["actor"].as_str().unwrap_or(""))
            });

            let evo_count = state.evolution_history.read().map(|h| h.len()).unwrap_or(0);
            let outbox_count = state.gateway.outbox.list_entries().len();
            to_json(200, json!({
                "enterprise_name": k.net.name,
                "total_capital_usd": total_capital,
                "solvency_runway_days": k.calculate_solvency_runway_days(),
                "pending_tasks_count": k.list_pending_tasks().len(),
                "active_claims_count": k.active_claims.len(),
                "anomaly_incidents_count": state.gateway.anomaly_resolver.incident_count(),
                "outbox_pending_count": outbox_count,
                "evolution_proposals_count": evo_count,
                "state_root_hash": k.compute_merkle_checkpoint().state_root_hash,
                "top_backlogs": backlogs,
                "actor_posteriors": posteriors,
            }))
        }

        ("GET", "/api/v1/costs") => {
            // How well costs are proven (evidence grades, share proven by payment, exceptions).
            let k = read_lock(kernel);
            let today = k.clock_sec.max(0.0) as u64 / edl_runtime::vitals::SECONDS_PER_DAY;
            to_json(200, k.cost_evidence_report(today, edl_runtime::vitals::VITALS_RETENTION_DAYS))
        }

        ("GET", "/api/v1/holons/pnl") => {
            // Department P&L over the solvency window (read-only).
            let k = read_lock(kernel);
            let today = k.clock_sec.max(0.0) as u64 / edl_runtime::vitals::SECONDS_PER_DAY;
            let cfg = crate::supervisor::AutonomousRuntimeSupervisor::selection_config(&k.net);
            to_json(200, edl_runtime::selection::holon_report(&k, today, cfg.window))
        }

        ("GET", "/api/v1/niches") => {
            // Per-niche Pareto fronts, weights, evidence, solvency and regions (read-only).
            let k = read_lock(kernel);
            let today = k.clock_sec.max(0.0) as u64 / edl_runtime::vitals::SECONDS_PER_DAY;
            let cfg = crate::supervisor::AutonomousRuntimeSupervisor::selection_config(&k.net);
            to_json(200, edl_runtime::selection::niche_report(&k, &cfg, today))
        }

        ("GET", "/api/v1/organism/benchmark") => {
            let window_days = raw_path
                .split_once('?')
                .and_then(|(_, q)| q.split('&').find_map(|kv| kv.strip_prefix("window_days=")))
                .and_then(|v| v.parse::<u64>().ok())
                .filter(|d| (1..=edl_runtime::vitals::VITALS_RETENTION_DAYS).contains(d))
                .unwrap_or(0);
            let k = read_lock(kernel);
            let outbox_pending = state
                .gateway
                .outbox
                .list_entries()
                .iter()
                .filter(|e| e.status == edl_gateway::OutboxStatus::Pending)
                .count();
            let applied_evolution_timestamps = state
                .evolution_history
                .read()
                .map(|h| crate::supervisor::AutonomousRuntimeSupervisor::applied_evolution_timestamps(&h))
                .unwrap_or_default();
            let report =
                crate::supervisor::AutonomousRuntimeSupervisor::compute_enterprise_benchmark(
                    &k,
                    &edl_runtime::SustainabilityInputs {
                        window_days,
                        applied_evolution_timestamps,
                        // The WORM journal lives in the supervisor; the sentinel pass verifies it.
                        audit_journal_intact: None,
                        outbox_pending,
                        unresolved_anomalies: state.gateway.anomaly_resolver.incident_count(),
                        trial_outcomes: state
                            .evolution_trials
                            .as_ref()
                            .and_then(|t| t.read().ok().map(|b| b.outcomes()))
                            .unwrap_or_default(),
                    },
                );
            to_json(200, json!(report))
        }

        ("POST", "/api/v1/workflow/deploy") => {
            if let Err((code, body)) = authorize_topology_mutation(headers, state) {
                return Some(to_json(code, body));
            }

            let req: Result<WorkflowDeployApiRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(deploy_req) => {
                    let prop_meta = deploy_req.proposal.clone();
                    let signer_vk = match deploy_req.signer_public_key_hex.as_deref() {
                        Some(hex) => match parse_verifying_key_hex(hex) {
                            Ok(vk) => Some(vk),
                            Err(e) => {
                                return Some(to_json(
                                    400,
                                    json!({ "error": format!("Invalid signer_public_key_hex: {}", e) }),
                                ));
                            }
                        },
                        None => None,
                    };

                    let (bundle, final_edl_opt) = if let Some(b) = deploy_req.bundle {
                        (b, None)
                    } else {
                        let final_edl = if let Some(m) = deploy_req.merged_edl {
                            m
                        } else if let Some(prop) = deploy_req.proposal {
                            let base_edl = state.resolve_active_edl(deploy_req.current_edl);
                            match WorkflowEvolutionEngine::merge_proposal_into_edl(&base_edl, &prop)
                            {
                                Ok(m) => m,
                                Err(e) => return Some(to_json(400, json!({ "error": e.to_string() }))),
                            }
                        } else {
                            return Some(to_json(
                                400,
                                json!({ "error": "Neither bundle, merged_edl, nor proposal provided" }),
                            ));
                        };
                        let compile_opts = CompileOptions {
                            require_byzantine_liveness: false,
                            monte_carlo_runs: 0,
                            ..CompileOptions::default()
                        };
                        match DesignerCompiler::compile_bundle(&final_edl, &compile_opts) {
                            Ok(b) => (b, Some(final_edl)),
                            Err(DesignError::Parse(e)) => {
                                return Some(to_json(400, json!({ "error": format!("Parse error: {}", e) })));
                            }
                            Err(DesignError::StaticVerification(diag_strings)) => {
                                return Some(to_json(
                                    400,
                                    json!({ "error": "Static verification failed", "diagnostics": diag_strings }),
                                ));
                            }
                            Err(DesignError::Linker(e)) => {
                                return Some(to_json(400, json!({ "error": format!("Linker error: {}", e) })));
                            }
                            Err(e) => {
                                return Some(to_json(422, json!({ "error": e.to_string() })));
                            }
                        }
                    };

                    let mut k = write_lock(kernel);
                    let ts = k.clock_sec as u64;
                    match k.apply_verified_bundle(&bundle, signer_vk.as_ref()) {
                        Ok(root) => {
                            let places_count = k.net.places.len();
                            let transitions_count = k.net.transitions.len();
                            drop(k);
                            if let Some(final_edl) = final_edl_opt {
                                if let Some(active_path) = state
                                    .evolution_wal_path
                                    .as_ref()
                                    .and_then(|p| p.parent())
                                    .map(|dir| dir.join("active_enterprise.edl"))
                                {
                                    let _ = edl_storage::write_atomic(
                                        &active_path,
                                        final_edl.as_bytes(),
                                    );
                                }
                                if let Ok(mut active) = state.active_edl_source.write() {
                                    *active = final_edl;
                                }
                            }
                            let seq = state.evolution_history.read().map(|h| h.len() + 1).unwrap_or(1);
                            state.append_evolution_record(WorkflowProposalRecord {
                                id: format!("evo-deploy-{}-{}", ts, seq),
                                proposer: prop_meta
                                    .as_ref()
                                    .map(|p| p.proposer.clone())
                                    .unwrap_or_else(|| "control_plane".to_string()),
                                title: prop_meta
                                    .as_ref()
                                    .map(|p| p.title.clone())
                                    .unwrap_or_else(|| {
                                        format!("Live Topology Deploy ({})", bundle.enterprise_name)
                                    }),
                                rationale: prop_meta
                                    .as_ref()
                                    .map(|p| p.rationale.clone())
                                    .unwrap_or_else(|| {
                                        "Verified bundle topology hot-swap".to_string()
                                    }),
                                tier: prop_meta
                                    .map(|p| p.tier)
                                    .unwrap_or(WorkflowTier::Tier2InterDepartmental),
                                status: "HOT_SWAPPED".to_string(),
                                edl_fragment: String::new(),
                                canary_report: None,
                                timestamp_sec: ts,
                                new_state_root: Some(root.clone()),
                            });
                            to_json(200, json!({
                                "status": "HOT_SWAPPED_AND_ACTIVE",
                                "bundle_hash": bundle.bundle_hash,
                                "topology_hash": bundle.topology_hash().unwrap_or_default(),
                                "state_root_hash": root,
                                "places_count": places_count,
                                "transitions_count": transitions_count,
                                "message": "Workflow successfully incorporated into live microkernel with zero capital loss and zero downtime!"
                            }))
                        }
                        Err(RuntimeError::HotSwapRejected(e)) => {
                            to_json(409, json!({ "error": format!("Hot-swap rejected: {}", e) }))
                        }
                        Err(RuntimeError::TopologyCasMismatch { expected, actual }) => to_json(
                            409,
                            json!({
                                "error": format!(
                                    "Topology CAS mismatch: expected {}, active {}",
                                    expected, actual
                                )
                            }),
                        ),
                        Err(e) => {
                            to_json(422, json!({ "error": format!("Verified bundle rejected: {}", e) }))
                        }
                    }
                }
                Err(e) => to_json(400, json!({ "error": format!("Invalid JSON: {}", e) })),
            }
        }

        ("GET", "/api/v1/workflow/history") => {
            let live_records = state.evolution_history.read().map(|h| h.clone()).unwrap_or_default();
            if state.strict_auth || !live_records.is_empty() {
                to_json(200, json!({
                    "proposals": live_records,
                    "source": "live_evolution_ledger",
                }))
            } else {
                to_json(200, json!({
                    "proposals": [
                        {
                            "id": "evo-104",
                            "proposer": "sanitor_specialist",
                            "title": "Chemical Neutralizer Wash Protocol",
                            "tier": "Tier 1: Local Craft",
                            "status": "CANARY_VERIFIED",
                            "rationale": "High-potency organic solvent cleanup in biocontainment lab requires neutralization step."
                        },
                        {
                            "id": "evo-103",
                            "proposer": "software_engineer",
                            "title": "Pre-Flight Automated Dependency Audit Gate",
                            "tier": "Tier 1: Local Craft",
                            "status": "HOT_SWAPPED",
                            "rationale": "Cargo auditable lockfile integrity check before launching CI runner fleet."
                        },
                        {
                            "id": "evo-102",
                            "proposer": "account_executive",
                            "title": "Enterprise Deal Security RFP & Infosec Review Gate",
                            "tier": "Tier 2: Inter-Departmental",
                            "status": "HOT_SWAPPED",
                            "rationale": "Cross-departmental deal desk workflow routing >$100k ACV deals to security engineers."
                        }
                    ],
                    "source": "dev_seed_reference",
                }))
            }
        }


        _ => return None,
    };
    Some(resp)
}


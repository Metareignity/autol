use edl_auth::RbacGuard;
use edl_designer::{
    CompileOptions, DesignerCompiler, OrganismCapabilityRequest,
};
use edl_ir::PlaceKind;
use edl_linker::parse_verifying_key_hex;
use edl_runtime::TaskSubmission;
use serde_json::{json, Value};
use std::collections::HashMap;

use super::state::*;

pub(super) fn try_route_mutations_and_grpc(
    method: &str,
    path: &str,
    _raw_path: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
    state: &ServerRuntimeState,
) -> Option<(u16, String, Vec<u8>)> {
    let kernel = &state.kernel;
    let telemetry = &state.telemetry;
    let to_json = |status: u16, val: Value| -> (u16, String, Vec<u8>) {
        (status, "application/json".to_string(), json_vec(&val))
    };
    let resp = match (method, path) {
        ("POST", "/api/v1/tasks/claim") => {
            let req: Result<ClaimRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(claim_req) => {
                    let mut k = write_lock(kernel);
                    match k.claim_task(&claim_req.actor_name) {
                        Ok(claim) => to_json(200, json!({ "status": "CLAIMED", "claim": claim })),
                        Err(e) => to_json(409, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/api/v1/tasks/renew") => {
            let req: Result<RenewClaimRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(r) => {
                    let mut k = write_lock(kernel);
                    match k.renew_claim(r.task_id, &r.actor_name) {
                        Ok(claim) => to_json(
                            200,
                            json!({
                                "status": "RENEWED",
                                "claim": claim,
                                "max_renewals": edl_runtime::kernel::MAX_CLAIM_RENEWALS,
                            }),
                        ),
                        Err(e) => to_json(409, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(400, json!({ "error": format!("Invalid JSON request: {}", e) })),
            }
        }

        ("POST", "/api/v1/tasks/submit") => {
            let req: Result<TaskSubmission, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(submission) => {
                    let actor_name = submission.actor_name.clone();
                    let latency_sec = submission.latency_sec;
                    let mut k = write_lock(kernel);
                    match k.submit_task(submission) {
                        Ok(()) => {
                            let mut t = write_lock(telemetry);
                            t.record_task_completion(&actor_name, latency_sec, k.clock_sec);
                            to_json(200, json!({ "status": "COMMITTED" }))
                        }
                        Err(e) => to_json(422, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/api/v1/tasks/review") => {
            // Independent review of a pending deliverable; the kernel enforces independence.
            let req: Value = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => return Some(to_json(400, json!({ "error": format!("Invalid JSON: {e}") }))),
            };
            let (Some(task_id), Some(reviewer), Some(approve)) =
                (req["task_id"].as_u64(), req["reviewer"].as_str(), req["approve"].as_bool())
            else {
                return Some(to_json(400, json!({ "error": "task_id, reviewer and approve are required" })));
            };
            let mut k = write_lock(kernel);
            match k.review_task(task_id, reviewer, approve) {
                Ok(()) => to_json(200, json!({ "task_id": task_id, "approved": approve })),
                Err(e) => to_json(409, json!({ "error": e.to_string() })),
            }
        }

        ("POST", "/api/v1/governance/approve") => {
            // A steward seat's signed approval of a governed action (`recall:<actor>`,
            // `design:<source hash>`); the kernel verifies the seat, its key and the signature.
            let req: Value = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => return Some(to_json(400, json!({ "error": format!("Invalid JSON: {e}") }))),
            };
            let (Some(action), Some(seat), Some(sig_hex)) =
                (req["action"].as_str(), req["seat"].as_str(), req["signature_hex"].as_str())
            else {
                return Some(to_json(400, json!({ "error": "action, seat and signature_hex are required" })));
            };
            let sig = match decode_hex_signature(sig_hex) {
                Ok(s) => s,
                Err(e) => return Some(to_json(400, json!({ "error": e.to_string() }))),
            };
            let mut k = write_lock(kernel);
            match k.approve(action, seat, &sig) {
                Ok(n) => to_json(200, json!({ "action": action, "approvals": n, "quorum_reached": k.quorum_reached(action) })),
                Err(e) => to_json(403, json!({ "error": e.to_string() })),
            }
        }

        ("POST", "/api/v1/governance/recall") => {
            let req: Value = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => return Some(to_json(400, json!({ "error": format!("Invalid JSON: {e}") }))),
            };
            let Some(actor) = req["actor"].as_str() else {
                return Some(to_json(400, json!({ "error": "actor is required" })));
            };
            let mut k = write_lock(kernel);
            match k.recall(actor) {
                Ok(()) => to_json(200, json!({ "recalled": actor })),
                Err(e) => to_json(403, json!({ "error": e.to_string() })),
            }
        }

        ("GET", "/api/v1/workforce") => {
            // Same rules for every actor kind: conduct, proven blind-spot capabilities, reviews.
            let k = read_lock(kernel);
            let pending: Vec<Value> = k
                .pending_reviews
                .iter()
                .map(|(id, (claim, _, _))| json!({ "task_id": id, "maker": claim.actor_name, "transition_id": claim.transition_id }))
                .collect();
            to_json(200, json!({
                "conduct": k.conduct,
                "capability_proof": k.capability_proof,
                "pending_reviews": pending,
                "blind_spots": k.net.blind_spots,
            }))
        }

        ("GET", "/api/v1/governance") => {
            let k = read_lock(kernel);
            let mut revoked: Vec<&String> = k.revoked_stewards.iter().collect();
            revoked.sort();
            to_json(200, json!({
                "stewards": k.net.stewards,
                "approvals": k.quorum_approvals,
                "revoked": revoked,
            }))
        }

        ("POST", "/api/v1/decisions/sign") => {
            let req: Result<SignDecisionRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(sign_req) => {
                    let sig_bytes_res = decode_hex_signature(&sign_req.signature_hex);
                    match sig_bytes_res {
                        Ok(sig_bytes) => {
                            let mut k = write_lock(kernel);
                            let tid = edl_ir::TransitionId(sign_req.transition_id);
                            match k.try_lock_and_dispatch_signed(
                                tid,
                                Some(&sign_req.card),
                                Some(&sig_bytes),
                            ) {
                                Ok(receipt) => {
                                    match k.commit_transition_completion(
                                        &receipt,
                                        sign_req.card.approved,
                                        1.0,
                                    ) {
                                        Ok(()) => to_json(
                                            200,
                                            json!({
                                                "status": "RATIFIED_AND_COMMITTED",
                                                "transition_id": sign_req.transition_id,
                                                "card_id": sign_req.card.card_id,
                                            }),
                                        ),
                                        Err(e) => to_json(500, json!({ "error": e.to_string() })),
                                    }
                                }
                                Err(e) => to_json(403, json!({ "error": e.to_string() })),
                            }
                        }
                        Err(e) => to_json(400, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/api/v1/cycle/tick") => {
            let req: CycleTickRequest =
                serde_json::from_slice(body_bytes).unwrap_or(CycleTickRequest {
                    max_dispatches: 10,
                    partitioned: false,
                });
            let mut k = write_lock(kernel);
            let res = if req.partitioned {
                k.run_partitioned_concurrent_cycle(req.max_dispatches)
            } else {
                k.run_autonomous_cycle(req.max_dispatches)
            };
            match res {
                Ok(dispatched) => to_json(
                    200,
                    json!({
                        "status": "TICK_COMPLETED",
                        "dispatched_count": dispatched,
                        "partitioned": req.partitioned,
                        "clock_sec": k.clock_sec,
                    }),
                ),
                Err(e) => to_json(500, json!({ "error": e.to_string() })),
            }
        }

        ("POST", "/api/v1/tokens/inject") => {
            let is_authorized = check_internal_mesh_key(headers, state)
                || (state.strict_auth
                    && extract_and_validate_jwt_with_state(headers, state)
                        .ok()
                        .is_some_and(|c| RbacGuard::validate_topology_mutation(&c).is_ok()));
            if !is_authorized {
                return Some(to_json(
                    403,
                    json!({
                        "error": "FORBIDDEN: Public injection prohibited. External events must ingress via /gateway/v1/ingress/:tool"
                    }),
                ));
            }
            let req: Result<InjectTokensRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(r) => {
                    let mut k = write_lock(kernel);
                    if !check_internal_mesh_key(headers, state) {
                        // A human operator editing queues by hand: an unplanned intervention.
                        k.record_human_intervention("tokens_inject");
                    }
                    match k.inject_tokens(&r.place, r.count) {
                        Ok(new_count) => to_json(
                            200,
                            json!({
                                "status": "INJECTED",
                                "place": r.place,
                                "current_count": new_count,
                            }),
                        ),
                        Err(e) => to_json(422, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/api/v1/capital/deposit") => {
            let req: Result<DepositCapitalRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(r) => {
                    let has_bearer = headers.contains_key("authorization") || headers.contains_key("Authorization");
                    if has_bearer {
                        match extract_and_validate_jwt_with_state(headers, state) {
                            Ok(claims) => {
                                let spend_amount_cents = (r.amount.unsigned_abs() as u64) * 100;
                                if let Err(rbac_err) = RbacGuard::validate_spend_authorization(&claims, spend_amount_cents) {
                                    return Some(to_json(
                                        403,
                                        json!({
                                            "error": "FORBIDDEN",
                                            "message": format!("Insufficient RBAC role for spend authorization: {}", rbac_err)
                                        }),
                                    ));
                                }
                            }
                            Err(e) => {
                                return Some(to_json(
                                    401,
                                    json!({
                                        "error": "UNAUTHORIZED",
                                        "message": e.to_string()
                                    }),
                                ));
                            }
                        }
                    } else {
                        let is_authorized = check_internal_mesh_key(headers, state);
                        if !is_authorized {
                            return Some(to_json(
                                403,
                                json!({
                                    "error": "FORBIDDEN: Public capital deposit prohibited. Financial transactions must ingress via /gateway/v1/ingress/lago or provide Bearer token."
                                }),
                            ));
                        }
                    }

                    let mut k = write_lock(kernel);
                    // Manual deposits are owner funding, never revenue.
                    match k.deposit_capital_with_source(
                        &r.ledger,
                        r.amount,
                        edl_runtime::CapitalSource::OwnerInjection,
                    ) {
                        Ok(new_bal) => to_json(
                            200,
                            json!({
                                "status": "DEPOSITED",
                                "ledger": r.ledger,
                                "new_balance": new_bal,
                            }),
                        ),
                        Err(e) => to_json(422, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/api/v1/registers/set") => {
            let is_authorized = check_internal_mesh_key(headers, state)
                || (state.strict_auth
                    && extract_and_validate_jwt_with_state(headers, state)
                        .ok()
                        .is_some_and(|c| RbacGuard::validate_topology_mutation(&c).is_ok()));
            if !is_authorized {
                return Some(to_json(
                    403,
                    json!({
                        "error": "FORBIDDEN: Public register mutation prohibited. Cybernetic controllers govern register tuning."
                    }),
                ));
            }
            let req: Result<SetRegisterRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(r) => {
                    let mut k = write_lock(kernel);
                    if !check_internal_mesh_key(headers, state) {
                        k.record_human_intervention("register_override");
                    }
                    match k.set_register_value(&r.register, r.value) {
                        Ok(clamped) => to_json(
                            200,
                            json!({
                                "status": "UPDATED",
                                "register": r.register,
                                "clamped_value": clamped,
                            }),
                        ),
                        Err(e) => to_json(422, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", edl_proto::METHOD_VERIFY) => {
            handle_grpc_call::<edl_proto::VerifyEnterpriseRequest, edl_proto::VerifyEnterpriseResponse>(
                body_bytes,
                |req| {
                    match edl_parser::parse_edl(&req.edl_source) {
                        Ok(ast) => {
                            let mut errors = Vec::new();
                            if let Err(compile_errs) = edl_checker::check_ast(&ast) {
                                for e in compile_errs {
                                    errors.push(e.to_string());
                                }
                            }
                            let place_count = ast.all_holons_flattened().iter().map(|h| h.ledgers.len() + h.fsms.len()).sum::<usize>() + ast.ledgers.len() + ast.fsms.len();
                            let transition_count = ast.transitions.len() + ast.all_holons_flattened().iter().map(|h| h.transitions.len()).sum::<usize>();
                            let controller_count = ast.controllers.len() + ast.all_holons_flattened().iter().map(|h| h.controllers.len()).sum::<usize>();
                            let success = errors.is_empty();
                            Ok(edl_proto::VerifyEnterpriseResponse {
                                success,
                                errors,
                                enterprise_name: ast.name,
                                place_count: place_count as u32,
                                transition_count: transition_count as u32,
                                controller_count: controller_count as u32,
                            })
                        }
                        Err(e) => Ok(edl_proto::VerifyEnterpriseResponse {
                            success: false,
                            errors: vec![e.to_string()],
                            enterprise_name: String::new(),
                            place_count: 0,
                            transition_count: 0,
                            controller_count: 0,
                        }),
                    }
                },
            )
        }

        ("POST", edl_proto::METHOD_GET_STATE_ROOT) => {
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
            let root_hash = k.compute_merkle_checkpoint().state_root_hash;
            handle_grpc_call::<edl_proto::GetStateRootRequest, edl_proto::GetStateRootResponse>(
                body_bytes,
                |_req| {
                    Ok(edl_proto::GetStateRootResponse {
                        state_root_hash: root_hash,
                        wal_sequence: k.wal.next_seq,
                        clock_sec: k.clock_sec,
                        total_capital_usd: total_capital as i64,
                    })
                },
            )
        }

        ("POST", edl_proto::METHOD_QUERY_MARKING) => {
            let k = read_lock(kernel);
            let root_hash = k.compute_merkle_checkpoint().state_root_hash;
            handle_grpc_call::<edl_proto::QueryMarkingRequest, edl_proto::QueryMarkingResponse>(
                body_bytes,
                |req| {
                    let places: Vec<edl_proto::PlaceBalance> = k
                        .net
                        .places
                        .iter()
                        .filter(|p| {
                            if req.filter_places.is_empty() {
                                true
                            } else {
                                req.filter_places.contains(&p.name)
                            }
                        })
                        .map(|p| match p.kind {
                            PlaceKind::LinearLedger { balance, .. } => edl_proto::PlaceBalance {
                                place_id: p.id.0,
                                name: p.name.clone(),
                                kind: "LinearLedger".to_string(),
                                balance: balance as i64,
                                token_count: if balance > 0 { balance as u64 } else { 0 },
                            },
                            PlaceKind::EntityQueue { count, .. } => edl_proto::PlaceBalance {
                                place_id: p.id.0,
                                name: p.name.clone(),
                                kind: "EntityQueue".to_string(),
                                balance: 0,
                                token_count: count,
                            },
                        })
                        .collect();

                    let registers: Vec<edl_proto::RegisterValue> = k
                        .net
                        .registers
                        .iter()
                        .map(|r| edl_proto::RegisterValue {
                            register_id: r.id.0,
                            name: r.name.clone(),
                            unit: r.unit.clone(),
                            value: k.reg_values[r.id.0 as usize] as i64,
                        })
                        .collect();

                    Ok(edl_proto::QueryMarkingResponse {
                        state_root_hash: root_hash,
                        places,
                        registers,
                    })
                },
            )
        }

        ("POST", edl_proto::METHOD_SUBMIT_TASK) => {
            let mut k = write_lock(kernel);
            handle_grpc_call::<edl_proto::SubmitTaskRequest, edl_proto::SubmitTaskResponse>(
                body_bytes,
                |req| {
                    let task = TaskSubmission {
                        task_id: req.task_id,
                        transition_id: req.transition_id,
                        actor_name: req.actor_name,
                        passed: req.passed,
                        latency_sec: req.latency_sec,
                        payload: serde_json::from_str(&req.payload_json).unwrap_or(json!({})),
                        signature_hex: req.signature_hex,
                        proof: None,
                    };
                    match k.submit_task(task) {
                        Ok(()) => Ok(edl_proto::SubmitTaskResponse {
                            accepted: true,
                            sequence_number: k.wal.next_seq,
                            status: "COMMITTED".to_string(),
                            error_message: String::new(),
                        }),
                        Err(e) => Ok(edl_proto::SubmitTaskResponse {
                            accepted: false,
                            sequence_number: 0,
                            status: "REJECTED".to_string(),
                            error_message: e.to_string(),
                        }),
                    }
                },
            )
        }

        ("POST", edl_proto::METHOD_CLAIM_TASK) => {
            let mut k = write_lock(kernel);
            handle_grpc_call::<edl_proto::ClaimTaskRequest, edl_proto::ClaimTaskResponse>(
                body_bytes,
                |req| {
                    match k.claim_task_with_ttl(&req.actor_name, req.lease_seconds.max(60) as f64) {
                        Ok(claimed) => Ok(edl_proto::ClaimTaskResponse {
                            claimed: true,
                            task_id: claimed.task_id.to_string(),
                            target_place: format!("transition_{}", claimed.transition_id),
                            payload_json: format!("{{\"max_spend_usd\":{}}}", claimed.max_spend_usd),
                            lease_expires_at: (claimed.leased_at_sec + claimed.ttl_sec) as u64,
                        }),
                        Err(_e) => Ok(edl_proto::ClaimTaskResponse {
                            claimed: false,
                            task_id: String::new(),
                            target_place: String::new(),
                            payload_json: String::new(),
                            lease_expires_at: 0,
                        }),
                    }
                },
            )
        }

        ("POST", edl_proto::METHOD_DEPLOY_BUNDLE) => {
            handle_grpc_call::<
                edl_proto::DeployVerifiedEnterpriseRequest,
                edl_proto::DeployVerifiedEnterpriseResponse,
            >(body_bytes, |req| {
                let signer_vk = match req.signer_public_key_hex.as_deref() {
                    Some(hex) => match parse_verifying_key_hex(hex) {
                        Ok(vk) => Some(vk),
                        Err(e) => {
                            return Ok(edl_proto::DeployVerifiedEnterpriseResponse {
                                accepted: false,
                                enterprise_name: req.bundle.enterprise_name.clone(),
                                topology_hash: String::new(),
                                bundle_hash: req.bundle.bundle_hash.clone(),
                                state_root_hash: String::new(),
                                places_count: 0,
                                transitions_count: 0,
                                error_message: format!("Invalid signer key: {}", e),
                            });
                        }
                    },
                    None => None,
                };
                let mut k = write_lock(kernel);
                match k.apply_verified_bundle(&req.bundle, signer_vk.as_ref()) {
                    Ok(root) => Ok(edl_proto::DeployVerifiedEnterpriseResponse {
                        accepted: true,
                        enterprise_name: k.net.name.clone(),
                        topology_hash: k.topology_hash().unwrap_or_default(),
                        bundle_hash: req.bundle.bundle_hash.clone(),
                        state_root_hash: root,
                        places_count: k.net.places.len() as u32,
                        transitions_count: k.net.transitions.len() as u32,
                        error_message: String::new(),
                    }),
                    Err(e) => Ok(edl_proto::DeployVerifiedEnterpriseResponse {
                        accepted: false,
                        enterprise_name: req.bundle.enterprise_name.clone(),
                        topology_hash: String::new(),
                        bundle_hash: req.bundle.bundle_hash.clone(),
                        state_root_hash: String::new(),
                        places_count: 0,
                        transitions_count: 0,
                        error_message: e.to_string(),
                    }),
                }
            })
        }

        ("POST", edl_proto::METHOD_PROPOSE_EVOLUTION) => {
            handle_grpc_call::<
                edl_proto::ProposeDesignEvolutionRequest,
                edl_proto::ProposeDesignEvolutionResponse,
            >(body_bytes, |req| {
                let dir: OrganismCapabilityRequest = match serde_json::from_str(&req.directive_json)
                {
                    Ok(d) => d,
                    Err(e) => {
                        return Ok(edl_proto::ProposeDesignEvolutionResponse {
                            accepted: false,
                            merged_edl: String::new(),
                            bundle: None,
                            summary: String::new(),
                            error_message: format!("Invalid directive_json: {}", e),
                        });
                    }
                };
                let compile_opts = CompileOptions {
                    strict_full_perfection: req.strict_perfection,
                    ..CompileOptions::default()
                };
                match DesignerCompiler::apply_organism_directive(
                    &req.current_edl,
                    &dir,
                    &compile_opts,
                ) {
                    Ok((plan, merged_edl, _canary, bundle)) => {
                        Ok(edl_proto::ProposeDesignEvolutionResponse {
                            accepted: true,
                            merged_edl,
                            bundle: Some(bundle),
                            summary: format!(
                                "{} (dept: {})",
                                plan.proposal.title, plan.registered_department
                            ),
                            error_message: String::new(),
                        })
                    }
                    Err(e) => Ok(edl_proto::ProposeDesignEvolutionResponse {
                        accepted: false,
                        merged_edl: String::new(),
                        bundle: None,
                        summary: String::new(),
                        error_message: e.to_string(),
                    }),
                }
            })
        }


        _ => return None,
    };
    Some(resp)
}

fn handle_grpc_call<Req: serde::de::DeserializeOwned, Resp: serde::Serialize>(
    body_bytes: &[u8],
    handler: impl FnOnce(Req) -> Result<Resp, String>,
) -> (u16, String, Vec<u8>) {
    let (is_framed, payload) = if let Ok((_, decoded)) = edl_proto::decode_grpc_frame(body_bytes) {
        (true, decoded)
    } else {
        (false, body_bytes.to_vec())
    };

    let req: Req = match serde_json::from_slice(&payload) {
        Ok(r) => r,
        Err(e) => {
            let err_val = json!({ "error": format!("gRPC decode error: {}", e), "grpc_code": 3 });
            return (400, "application/json".to_string(), json_vec(&err_val));
        }
    };

    match handler(req) {
        Ok(resp) => {
            let resp_bytes = json_vec(&resp);
            if is_framed {
                let framed = edl_proto::encode_grpc_frame(&resp_bytes);
                (200, "application/grpc+json".to_string(), framed)
            } else {
                (200, "application/json".to_string(), resp_bytes)
            }
        }
        Err(err_msg) => {
            let err_val = json!({ "error": err_msg, "grpc_code": 13 });
            (500, "application/json".to_string(), json_vec(&err_val))
        }
    }
}

pub(super) fn decode_hex_signature(hex_str: &str) -> Result<[u8; 64], String> {
    let clean = hex_str.trim().trim_start_matches("0x");
    if clean.len() != 128 {
        return Err(format!(
            "Hex signature must be exactly 128 chars (64 bytes), got {}",
            clean.len()
        ));
    }
    let mut bytes = [0u8; 64];
    for i in 0..64 {
        let chunk = &clean[i * 2..i * 2 + 2];
        bytes[i] = u8::from_str_radix(chunk, 16)
            .map_err(|e| format!("Invalid hex character in signature: {}", e))?;
    }
    Ok(bytes)
}


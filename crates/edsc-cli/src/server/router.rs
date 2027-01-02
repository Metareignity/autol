use serde_json::json;
use std::collections::HashMap;

use super::routes_core::try_route_core;
use super::routes_gateway::try_route_gateway_with_claims;
use super::routes_model::try_route_model;
use super::routes_mutations::try_route_mutations_and_grpc;
use super::routes_organism::try_route_organism;
use super::state::*;

pub fn handle_request_with_state(
    method: &str,
    raw_path: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
    state: &ServerRuntimeState,
) -> (u16, String, Vec<u8>) {
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    if body_bytes.len() > MAX_HTTP_BODY_BYTES {
        return (
            413,
            "application/json".to_string(),
            json_vec(&json!({
                "error": "PAYLOAD_TOO_LARGE",
                "message": format!(
                    "HTTP request body ({} bytes) exceeds 2 MiB hard cap ({} bytes)",
                    body_bytes.len(),
                    MAX_HTTP_BODY_BYTES
                )
            })),
        );
    }

    if method == "OPTIONS" {
        return (204, "text/plain".to_string(), Vec::new());
    }

    if method == "POST" && !state.is_leader() {
        let snap = state.cluster_status();
        let leader_id = snap.as_ref().and_then(|s| s.leader_id.clone());
        let already_forwarded = headers
            .keys()
            .any(|k| k.eq_ignore_ascii_case("x-autol-forwarded"));
        if !already_forwarded {
            if let Some(ref lid) = leader_id {
                if let Some(leader_base) = state.peer_http_urls.get(lid) {
                    let target_url = format!("{}{}", leader_base.trim_end_matches('/'), raw_path);
                    let mut fwd_headers: Vec<(String, String)> = headers
                        .iter()
                        .filter(|(k, _)| {
                            !matches!(
                                k.to_ascii_lowercase().as_str(),
                                "host" | "content-length" | "connection" | "transfer-encoding"
                            )
                        })
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    fwd_headers.push(("x-autol-forwarded".to_string(), "1".to_string()));
                    match crate::http_client::request_text(
                        reqwest::Method::POST,
                        &target_url,
                        &fwd_headers,
                        Some(body_bytes.to_vec()),
                        std::time::Duration::from_secs(10),
                    ) {
                        Ok((status, resp_body)) => {
                            return (status, "application/json".to_string(), resp_body.into_bytes());
                        }
                        Err(err) => {
                            return (
                                503,
                                "application/json".to_string(),
                                json_vec(&json!({
                                    "error": "NOT_LEADER",
                                    "message": "Leader write-forwarding failed; retry against the elected leader.",
                                    "leader_id": leader_id,
                                    "proxy_error": err.to_string(),
                                    "raft_status": snap,
                                })),
                            );
                        }
                    }
                }
            }
        }
        return (
            503,
            "application/json".to_string(),
            json_vec(&json!({
                "error": "NOT_LEADER",
                "message": "This cluster node is a standby follower; direct mutating requests to the elected leader.",
                "leader_id": leader_id,
                "raft_status": snap,
            })),
        );
    }

    let mut authenticated_claims: Option<edl_auth::OidcClaims> = None;
    if state.strict_auth {
        let mutates_topology = method == "POST"
            && matches!(
                path,
                "/api/v1/workflow/deploy"
                    | "/api/v1/workflow/synthesize"
                    | "/api/v1/workflow/canary"
                    | "/api/v1/organism/directive"
                    | "/api/v1/model/save"
            );
        let requires_compliance_admin = method == "POST"
            && (path.starts_with("/api/v1/privacy/dsar/")
                || path.starts_with("/api/v1/ai/actors/")
                || path == "/api/v1/compliance/access-recertification"
                || path == "/api/v1/compliance/resilience-drill");
        let reads_sensitive_compliance = method == "GET"
            && matches!(
                path,
                "/api/v1/compliance/access-inventory"
                    | "/api/v1/compliance/dora-incident-report"
                    | "/api/v1/compliance/ai-metrics"
                    | "/api/v1/compliance/status"
                    | "/api/v1/compliance/oscal"
                    | "/api/v1/compliance/verify"
                    | "/api/v1/anomalies"
                    | "/api/v1/outbox"
                    | "/api/v1/connectors/vault"
                    | "/api/v1/connectors/onboarding-plan"
            );
        let mutates_control_plane = requires_compliance_admin
            || (method == "POST"
                && matches!(
                    path,
                    "/api/v1/tasks/claim"
                        | "/api/v1/tasks/renew"
                        | "/api/v1/tasks/submit"
                        | "/api/v1/tasks/review"
                        | "/api/v1/decisions/sign"
                        | "/api/v1/governance/approve"
                        | "/api/v1/governance/recall"
                        | "/api/v1/cycle/tick"
                        | "/api/v1/metrics/register"
                        | "/gateway/v1/egress/dispatch"
                        | "/gateway/v1/report"
                        | "/mcp"
                        | "/designer/mcp"
                ));
        if mutates_topology || mutates_control_plane || reads_sensitive_compliance {
            let claims = match require_strict_jwt(headers, state) {
                Ok(c) => c,
                Err(resp) => return resp,
            };
            if mutates_topology || requires_compliance_admin {
                if let Err(rbac_err) = edl_auth::RbacGuard::validate_topology_mutation(&claims) {
                    return (
                        403,
                        "application/json".to_string(),
                        json_vec(&json!({
                            "error": "FORBIDDEN",
                            "message": format!("Privileged mutation denied: {}", rbac_err)
                        })),
                    );
                }
            }
            authenticated_claims = Some(claims);
        }
    }

    if method == "POST" && path.starts_with("/api/v1/ai/actors/") {
        let rest = path.trim_start_matches("/api/v1/ai/actors/");
        let (actor_name, action) = match rest.rsplit_once('/') {
            Some((n, a)) if !n.is_empty() && !n.contains('/') => (n, a),
            _ => {
                return (
                    400,
                    "application/json".to_string(),
                    json_vec(&json!({ "error": "INVALID_ACTOR_ACTION_PATH" })),
                );
            }
        };
        let paused = match action {
            "pause" => {
                if let Ok(mut set) = state.paused_actors.write() {
                    set.insert(actor_name.to_string());
                }
                true
            }
            "resume" => {
                if let Ok(mut set) = state.paused_actors.write() {
                    set.remove(actor_name);
                }
                false
            }
            _ => {
                return (
                    400,
                    "application/json".to_string(),
                    json_vec(&json!({ "error": "INVALID_ACTION", "allowed": ["pause", "resume"] })),
                );
            }
        };
        if let Some(ref aj) = state.audit_journal {
            if let Ok(mut j) = aj.write() {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let ev = if paused { "ACTOR_SAFETY_PAUSED" } else { "ACTOR_SAFETY_RESUMED" };
                let payload = json!({ "actor": actor_name, "paused": paused, "rank_preserved": true }).to_string();
                j.append_scrubbed(
                    ts,
                    ev,
                    "ai_safety_control",
                    &payload,
                    &[],
                    actor_name,
                    state.audit_signing_key.as_deref(),
                );
            }
        }
        return (
            200,
            "application/json".to_string(),
            json_vec(&json!({
                "actor": actor_name,
                "paused": paused,
                "rank_preserved": true,
                "note": "Reversible safety pause (EU AI Act Art. 14(4)(e)); does not demote or remove actor rank."
            })),
        );
    }

    if method == "GET" && path == "/api/v1/compliance/access-inventory" {
        let src = state
            .active_edl_source
            .read()
            .map(|s| s.clone())
            .unwrap_or_default();
        let inventory: Vec<serde_json::Value> = edl_parser::parse_edl(&src)
            .map(|ast| {
                ast.all_actors()
                    .iter()
                    .map(|a| {
                        json!({
                            "name": a.name,
                            "kind": format!("{:?}", a.kind),
                            "driver": a.driver,
                            "headcount": a.headcount,
                            "scope": a.scope,
                            "allow_tools": a.allow_tools,
                            "deny_tools": a.deny_tools,
                            "spend_cap": a.spend_cap,
                            "skills": a.skills,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let inv_json = serde_json::to_string(&inventory).unwrap_or_else(|_| "[]".to_string());
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut hasher, inv_json.as_bytes());
        let inventory_sha256: String = sha2::Digest::finalize(hasher)
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        return (
            200,
            "application/json".to_string(),
            json_vec(&json!({
                "framework": "SOX404-ITGC-ACC-01",
                "actor_count": inventory.len(),
                "inventory_sha256": inventory_sha256,
                "actors": inventory,
            })),
        );
    }

    if method == "POST" && path == "/api/v1/compliance/access-recertification" {
        let req: serde_json::Value =
            serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
        // Bind reviewer strictly to authenticated JWT identity (cannot spoof via JSON body).
        let reviewer = if state.strict_auth {
            match require_strict_jwt(headers, state) {
                Ok(c) => c.sub,
                Err(resp) => return resp,
            }
        } else {
            require_strict_jwt(headers, state)
                .map(|c| c.sub)
                .unwrap_or_else(|_| "dev-local".to_string())
        };
        let quarter = req
            .get("quarter")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        if reviewer.is_empty() || quarter.is_empty() {
            return (
                400,
                "application/json".to_string(),
                json_vec(&json!({
                    "error": "INVALID_RECERTIFICATION_REQUEST",
                    "required": ["quarter"]
                })),
            );
        }
        let src = state
            .active_edl_source
            .read()
            .map(|s| s.clone())
            .unwrap_or_default();
        let actor_count = edl_parser::parse_edl(&src)
            .map(|ast| ast.all_actors().len())
            .unwrap_or(0);
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut hasher, src.as_bytes());
        let edl_sha256: String = sha2::Digest::finalize(hasher)
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        let worm_chain_intact = if let Some(ref aj) = state.audit_journal {
            if let Ok(mut j) = aj.write() {
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let payload = json!({
                    "quarter": quarter,
                    "reviewer": reviewer,
                    "actor_count": actor_count,
                    "edl_sha256": edl_sha256,
                })
                .to_string();
                j.append_scrubbed(
                    ts,
                    "SOX404_ACCESS_RECERTIFICATION",
                    &reviewer,
                    &payload,
                    &["email", "phone", "ssn", "password", "token"],
                    &reviewer,
                    state.audit_signing_key.as_deref(),
                );
                j.verify_integrity().is_ok()
            } else {
                false
            }
        } else {
            false
        };
        return (
            200,
            "application/json".to_string(),
            json_vec(&json!({
                "framework": "SOX404-ITGC-ACC-01",
                "quarter": quarter,
                "reviewer": reviewer,
                "actor_count": actor_count,
                "edl_sha256": edl_sha256,
                "worm_chain_intact": worm_chain_intact,
                "note": "Signed access recertification recorded in WORM journal. Not a CPA attestation."
            })),
        );
    }

    if method == "GET" && path == "/api/v1/compliance/dora-incident-report" {
        let incidents = state.gateway.anomaly_resolver.list_incidents();
        let (worm_intact, last_drill_unix) = state
            .audit_journal
            .as_ref()
            .and_then(|aj| {
                aj.read().ok().map(|j| {
                    let last_drill = j
                        .records()
                        .iter()
                        .filter(|r| r.event_type == "DORA_RESILIENCE_DRILL")
                        .map(|r| r.timestamp_sec)
                        .max();
                    (j.verify_integrity().is_ok(), last_drill)
                })
            })
            .unwrap_or((false, None));
        let cluster_mode = if state.cluster.is_some() {
            "multi-node-raft"
        } else {
            "single-node"
        };
        return (
            200,
            "application/json".to_string(),
            json_vec(&json!({
                "framework": "DORA (EU 2022/2554) Art. 11 / Art. 19 / Art. 25",
                "incident_count": incidents.len(),
                "incidents": incidents,
                "cluster_mode": cluster_mode,
                "worm_chain_intact": worm_intact,
                "last_resilience_drill_unix": last_drill_unix,
                "disclaimer": "Technical ICT incident export for regulatory reporting. Not a legal filing."
            })),
        );
    }

    if method == "POST" && path == "/api/v1/compliance/resilience-drill" {
        let req: serde_json::Value =
            serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
        let drill_type = req
            .get("drill_type")
            .and_then(|v| v.as_str())
            .unwrap_or("sim_world_recovery");
        let evidence_rel = req
            .get("drill_log_path")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let claimed_sha256 = req
            .get("evidence_sha256")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .unwrap_or("");
        let valid_sha_fmt =
            claimed_sha256.len() == 64 && claimed_sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if evidence_rel.is_empty()
            || evidence_rel.contains("..")
            || std::path::Path::new(evidence_rel).is_absolute()
            || !valid_sha_fmt
        {
            return (
                400,
                "application/json".to_string(),
                json_vec(&json!({
                    "error": "MISSING_DRILL_EVIDENCE",
                    "required": ["drill_log_path (relative inside data_dir)", "evidence_sha256 (64-hex SHA-256)"]
                })),
            );
        }
        let Some(ref data_dir) = state.data_dir else {
            return (
                400,
                "application/json".to_string(),
                json_vec(&json!({ "error": "DATA_DIR_NOT_CONFIGURED" })),
            );
        };
        let target = data_dir.join(evidence_rel);
        let bytes = match std::fs::read(&target) {
            Ok(b) => b,
            Err(e) => {
                return (
                    400,
                    "application/json".to_string(),
                    json_vec(&json!({ "error": "DRILL_EVIDENCE_UNREADABLE", "detail": e.to_string() })),
                );
            }
        };
        let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
        sha2::Digest::update(&mut hasher, &bytes);
        let actual_sha256: String = sha2::Digest::finalize(hasher)
            .iter()
            .map(|b| format!("{:02x}", b))
            .collect();
        if !actual_sha256.eq_ignore_ascii_case(claimed_sha256) {
            return (
                400,
                "application/json".to_string(),
                json_vec(&json!({
                    "error": "DRILL_EVIDENCE_HASH_MISMATCH",
                    "expected": claimed_sha256,
                    "actual": actual_sha256,
                })),
            );
        }
        let detail = req
            .get("detail")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let (worm_chain_intact, passed) = if let Some(ref aj) = state.audit_journal {
            if let Ok(mut j) = aj.write() {
                let intact_before = j.verify_integrity().is_ok();
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let payload = json!({
                    "drill_type": drill_type,
                    "passed": intact_before,
                    "evidence_path": evidence_rel,
                    "evidence_sha256": actual_sha256,
                    "detail": detail,
                })
                .to_string();
                j.append_scrubbed(
                    ts,
                    "DORA_RESILIENCE_DRILL",
                    "resilience_drill_api",
                    &payload,
                    &[],
                    "dora_drill",
                    state.audit_signing_key.as_deref(),
                );
                let intact_after = j.verify_integrity().is_ok();
                (intact_after, intact_before && intact_after)
            } else {
                (false, false)
            }
        } else {
            (false, false)
        };
        return (
            200,
            "application/json".to_string(),
            json_vec(&json!({
                "framework": "DORA-Art-25",
                "drill_type": drill_type,
                "passed": passed,
                "evidence_sha256": actual_sha256,
                "worm_chain_intact": worm_chain_intact,
            })),
        );
    }

    if method == "POST" && path == "/api/v1/decisions/sign" {
        let fda_active = state
            .active_edl_source
            .read()
            .ok()
            .and_then(|s| edl_parser::parse_edl(&s).ok())
            .is_some_and(|ast| {
                ast.compliance_profiles
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case("FDA_21CFR11"))
            });
        if fda_active {
            let req: serde_json::Value =
                serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
            let meaning = req
                .get("signature_meaning")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .unwrap_or("");
            let valid_meaning = matches!(
                meaning.to_ascii_lowercase().as_str(),
                "approval" | "review" | "responsibility" | "authorship" | "verification"
            );
            if !valid_meaning {
                return (
                    400,
                    "application/json".to_string(),
                    json_vec(&json!({
                        "error": "FDA_21CFR11_MISSING_SIGNATURE_MEANING",
                        "allowed": ["approval", "review", "responsibility", "authorship", "verification"]
                    })),
                );
            }
            if state.strict_auth {
                let claims = match require_strict_jwt(headers, state) {
                    Ok(c) => c,
                    Err(resp) => return resp,
                };
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let fresh = claims
                    .iat
                    .is_some_and(|iat| now_unix.saturating_sub(iat) <= 300);
                if !fresh {
                    return (
                        401,
                        "application/json".to_string(),
                        json_vec(&json!({
                            "error": "FDA_21CFR11_REAUTH_REQUIRED",
                            "message": "Electronic signature under 21 CFR Part 11 requires fresh JWT re-authentication (iat <= 300s)."
                        })),
                    );
                }
                if let Some(ref aj) = state.audit_journal {
                    if let Ok(mut j) = aj.write() {
                        let payload = json!({
                            "signer": claims.sub,
                            "signature_meaning": meaning,
                            "iat": claims.iat,
                        })
                        .to_string();
                        j.append_scrubbed(
                            now_unix,
                            "FDA_21CFR11_ESIGN",
                            &claims.sub,
                            &payload,
                            &[],
                            &claims.sub,
                            state.audit_signing_key.as_deref(),
                        );
                    }
                }
            }
        }
    }

    if method == "GET" && path == "/api/v1/compliance/ai-metrics" {
        let decision_metrics = state.gateway.decision_gate_metrics();
        let fairness = state.gateway.decision_cohort_fairness();
        let mut paused: Vec<String> = state
            .paused_actors
            .read()
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default();
        paused.sort();
        let any_drift = decision_metrics.values().any(|m| m.drift_alert);
        let any_fairness_alert = fairness.values().any(|f| f.fairness_alert);
        return (
            200,
            "application/json".to_string(),
            json_vec(&json!({
                "decision_gates": decision_metrics,
                "drift_alert": any_drift,
                "cohort_fairness": fairness,
                "fairness_alert": any_fairness_alert,
                "paused_actors": paused,
            })),
        );
    }

    if method == "POST" && path.starts_with("/api/v1/privacy/dsar/") {
        let subject_ref = path
            .trim_start_matches("/api/v1/privacy/dsar/")
            .trim_matches('/');
        if subject_ref.is_empty() || subject_ref.contains('/') {
            return (
                400,
                "application/json".to_string(),
                json_vec(&json!({ "error": "INVALID_SUBJECT_REF" })),
            );
        }
        let req: serde_json::Value = serde_json::from_slice(body_bytes).unwrap_or_else(|_| json!({}));
        let action = req
            .get("action")
            .and_then(|v| v.as_str())
            .unwrap_or("export")
            .to_ascii_lowercase();
        return match action.as_str() {
            "record" | "store" => {
                let Some(fields_obj) = req.get("fields").and_then(|v| v.as_object()) else {
                    return (
                        400,
                        "application/json".to_string(),
                        json_vec(&json!({ "error": "MISSING_FIELDS_OBJECT" })),
                    );
                };
                let mut encrypted_new = Vec::with_capacity(fields_obj.len());
                for (k, v) in fields_obj {
                    let pt = match v {
                        serde_json::Value::String(s) => s.as_bytes().to_vec(),
                        other => serde_json::to_vec(other).unwrap_or_default(),
                    };
                    match state.subject_vault.encrypt_field(subject_ref, k, &pt) {
                        Ok(enc) => encrypted_new.push(enc),
                        Err(e) => {
                            return (
                                409,
                                "application/json".to_string(),
                                json_vec(&json!({ "error": "SUBJECT_ENCRYPT_FAILED", "detail": e.to_string() })),
                            );
                        }
                    }
                }
                if let Ok(mut map) = state.subject_records.write() {
                    let entry = map.entry(subject_ref.to_string()).or_default();
                    for enc in encrypted_new {
                        entry.retain(|e| e.field_name != enc.field_name);
                        entry.push(enc);
                    }
                    if let Some(ref rec_path) = state.subject_records_path {
                        if let Ok(bytes) = serde_json::to_vec(&*map) {
                            let _ = edl_storage::write_atomic(rec_path, &bytes);
                        }
                    }
                }
                if let Some(ref vault_path) = state.subject_vault_path {
                    let _ = state.subject_vault.save_to_path(vault_path);
                }
                let raft_replicated = state.cluster.as_ref().map(|c| {
                    let v_ok = c.propose_subject_vault_snapshot(&state.subject_vault);
                    let r_ok = c.propose_subject_records_snapshot(&state.subject_records);
                    v_ok && r_ok
                });
                (
                    200,
                    "application/json".to_string(),
                    json_vec(&json!({
                        "action": "record",
                        "subject_ref": subject_ref,
                        "fields_encrypted": fields_obj.len(),
                        "raft_replicated": raft_replicated,
                    })),
                )
            }
            "erase" | "shred" | "delete" => {
                let key_existed = state.subject_vault.shred_subject(subject_ref);
                if let Ok(mut map) = state.subject_records.write() {
                    map.remove(subject_ref);
                    if let Some(ref rec_path) = state.subject_records_path {
                        if let Ok(bytes) = serde_json::to_vec(&*map) {
                            let _ = edl_storage::write_atomic(rec_path, &bytes);
                        }
                    }
                }
                if let Some(ref vault_path) = state.subject_vault_path {
                    if let Err(e) = state.subject_vault.save_to_path(vault_path) {
                        return (
                            500,
                            "application/json".to_string(),
                            json_vec(&json!({ "error": "VAULT_PERSIST_FAILED", "detail": e.to_string() })),
                        );
                    }
                }
                let raft_replicated = state.cluster.as_ref().map(|c| {
                    let v_ok = c.propose_subject_vault_snapshot(&state.subject_vault);
                    let r_ok = c.propose_subject_records_snapshot(&state.subject_records);
                    v_ok && r_ok
                });
                let worm_chain_intact = if let Some(ref aj) = state.audit_journal {
                    if let Ok(mut j) = aj.write() {
                        let ts = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let payload = json!({
                            "action": "erase",
                            "subject_ref": subject_ref,
                            "dek_removed": key_existed,
                        })
                        .to_string();
                        j.append_scrubbed(
                            ts,
                            "DSAR_ERASURE_COMPLETED",
                            "privacy_dsar_api",
                            &payload,
                            &["email", "phone", "ssn", "password", "token", "address"],
                            subject_ref,
                            state.audit_signing_key.as_deref(),
                        );
                        j.verify_integrity().is_ok()
                    } else {
                        false
                    }
                } else {
                    false
                };
                (
                    200,
                    "application/json".to_string(),
                    json_vec(&json!({
                        "action": "erase",
                        "subject_ref": subject_ref,
                        "shredded": true,
                        "dek_removed": key_existed,
                        "raft_replicated": raft_replicated,
                        "worm_chain_intact": worm_chain_intact,
                    })),
                )
            }
            "export" => {
                let shredded = state.subject_vault.is_shredded(subject_ref);
                let mut exported = serde_json::Map::new();
                if !shredded {
                    if let Ok(map) = state.subject_records.read() {
                        if let Some(fields) = map.get(subject_ref) {
                            for enc in fields {
                                if let Ok(pt) = state.subject_vault.decrypt_field(enc) {
                                    let val = serde_json::from_slice::<serde_json::Value>(&pt)
                                        .unwrap_or_else(|_| {
                                            serde_json::Value::String(
                                                String::from_utf8_lossy(&pt).to_string(),
                                            )
                                        });
                                    exported.insert(enc.field_name.clone(), val);
                                }
                            }
                        }
                    }
                }
                let worm_chain_intact = state
                    .audit_journal
                    .as_ref()
                    .and_then(|aj| aj.read().ok().map(|j| j.verify_integrity().is_ok()));
                (
                    200,
                    "application/json".to_string(),
                    json_vec(&json!({
                        "action": "export",
                        "subject_ref": subject_ref,
                        "shredded": shredded,
                        "records": exported,
                        "subject_vault_persisted": state.subject_vault_path.is_some(),
                        "worm_chain_intact": worm_chain_intact,
                        "storage_note": "Encrypted subject PII is stored outside WormAuditJournal under per-subject DEK."
                    })),
                )
            }
            _ => (
                400,
                "application/json".to_string(),
                json_vec(&json!({ "error": "INVALID_DSAR_ACTION", "allowed": ["record", "export", "erase"] })),
            ),
        };
    }

    if method == "GET" && path.starts_with("/api/v1/compliance/") {
        let controls = edl_compliance::canonical_control_graph();
        let wal_seq = state.kernel.read().map(|k| k.wal.next_seq).unwrap_or(0);
        let strict_auth = state.strict_auth;
        let enterprise = state
            .kernel
            .read()
            .map(|k| k.net.name.clone())
            .unwrap_or_default();
        return match path {
            "/api/v1/compliance/status" => (
                200,
                "application/json".to_string(),
                json_vec(&json!({
                    "enterprise": enterprise,
                    "ruleset_version": edl_checker::RULESET_VERSION,
                    "strict_auth": strict_auth,
                    "wal_seq": wal_seq,
                    "controls_count": controls.len(),
                    "frameworks": ["SOC2", "SOX404", "EU_AI_ACT", "ISO27001", "ISO42001", "GDPR", "PCI_SAQ_A", "DORA"],
                    "disclaimer": "Technical controls & evidence status only. Not a legal certification or CPA attestation."
                })),
            ),
            "/api/v1/compliance/oscal" => (
                200,
                "application/json".to_string(),
                json_vec(&json!({
                    "system-security-plan": {
                        "metadata": {
                            "title": format!("{enterprise} — AutoL Proof-Carrying Compliance SSP"),
                            "version": format!("ruleset-{}", edl_checker::RULESET_VERSION),
                        },
                        "controls": controls,
                        "wal_seq": wal_seq,
                    }
                })),
            ),
            "/api/v1/compliance/verify" => {
                let now_unix = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let (worm_intact, worm_records) = state
                    .audit_journal
                    .as_ref()
                    .and_then(|aj| {
                        aj.read()
                            .ok()
                            .map(|j| (j.verify_integrity().is_ok(), j.len()))
                    })
                    .unwrap_or((false, 0));
                let vendor_errors: Vec<String> = state
                    .gateway
                    .vendor_registry
                    .as_ref()
                    .map(|reg| {
                        let errs = if let Some(ref d) = state.data_dir {
                            reg.validate_all_entries_with_dir(now_unix, &d.join("vendor_evidence"))
                        } else {
                            reg.validate_all_entries(now_unix)
                        };
                        errs.into_iter().map(|e| e.to_string()).collect()
                    })
                    .unwrap_or_else(|| {
                        if strict_auth {
                            vec!["VENDOR_REGISTRY_MISSING_IN_STRICT_MODE".to_string()]
                        } else {
                            Vec::new()
                        }
                    });
                let expiring_soon = state
                    .gateway
                    .vendor_registry
                    .as_ref()
                    .map(|reg| reg.expiring_within(now_unix, 30 * 86_400))
                    .unwrap_or_default();
                let vendor_registry_ok = vendor_errors.is_empty();
                let verified = strict_auth && worm_intact && vendor_registry_ok;
                let status_code = if verified { 200 } else { 503 };
                (
                    status_code,
                    "application/json".to_string(),
                    json_vec(&json!({
                        "verified": verified,
                        "ruleset_version": edl_checker::RULESET_VERSION,
                        "wal_seq": wal_seq,
                        "strict_auth": strict_auth,
                        "worm_chain_intact": worm_intact,
                        "worm_records": worm_records,
                        "vendor_registry_ok": vendor_registry_ok,
                        "vendor_errors": vendor_errors,
                        "expiring_soon": expiring_soon,
                        "controls_checked": controls.len(),
                    })),
                )
            }
            _ => (
                404,
                "application/json".to_string(),
                json_vec(&json!({ "error": "COMPLIANCE_ENDPOINT_NOT_FOUND" })),
            ),
        };
    }

    if let Some(resp) = try_route_gateway_with_claims(
        method,
        path,
        raw_path,
        headers,
        body_bytes,
        state,
        authenticated_claims.as_ref(),
    ) {
        return resp;
    }

    for handler in [
        try_route_core,
        try_route_model,
        try_route_organism,
        try_route_mutations_and_grpc,
    ] {
        if let Some(resp) = handler(method, path, raw_path, headers, body_bytes, state) {
            return resp;
        }
    }

    (
        404,
        "application/json".to_string(),
        json_vec(&json!({ "error": "Not Found", "method": method, "path": path })),
    )
}

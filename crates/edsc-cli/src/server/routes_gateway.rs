use edl_designer::DesignerMcpServer;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;

use super::state::*;

fn percent_decode_query_component(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let h1 = (bytes[i + 1] as char).to_digit(16);
                let h2 = (bytes[i + 2] as char).to_digit(16);
                if let (Some(a), Some(b)) = (h1, h2) {
                    out.push(((a << 4) | b) as u8);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub(super) fn try_route_gateway_with_claims(
    method: &str,
    path: &str,
    _raw_path: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
    state: &ServerRuntimeState,
    claims: Option<&edl_auth::OidcClaims>,
) -> Option<(u16, String, Vec<u8>)> {
    let kernel = &state.kernel;
    let _telemetry = &state.telemetry;
    let to_json = |status: u16, val: Value| -> (u16, String, Vec<u8>) {
        (status, "application/json".to_string(), json_vec(&val))
    };
    let resp = match (method, path) {
        ("GET", "/api/v1/anomalies") => to_json(
            200,
            json!({
                "incident_count": state.gateway.anomaly_resolver.incident_count(),
                "playbook_count": state.gateway.anomaly_resolver.playbook_count(),
                "incidents": state.gateway.anomaly_resolver.list_incidents(),
            }),
        ),

        ("GET", "/api/v1/outbox") => to_json(
            200,
            json!({
                "entries": state.gateway.outbox.list_entries(),
            }),
        ),

        ("POST", p) if p.starts_with("/gateway/v1/ingress/") => {
            let tool = p.strip_prefix("/gateway/v1/ingress/").unwrap_or("");
            match state.gateway.handle_ingress_with_capture(tool, headers, body_bytes) {
                Ok(report) => to_json(200, json_val(&report)),
                Err(err) => {
                    let (status, msg) = match err {
                        edl_gateway::GatewayError::MissingSignature(s) => (401, s),
                        edl_gateway::GatewayError::InvalidSignature(s) => (403, s),
                        edl_gateway::GatewayError::DuplicateEvent(s) => (409, s),
                        edl_gateway::GatewayError::SanitizationFailed(s) => (400, s),
                        edl_gateway::GatewayError::KernelError(s) => (422, s),
                        edl_gateway::GatewayError::UnsupportedTool(s) => (404, s),
                        edl_gateway::GatewayError::RouteNotFound(s) => (404, s),
                        edl_gateway::GatewayError::General(s)
                        | edl_gateway::GatewayError::Domain(s) => (500, s),
                    };

                    to_json(status, json!({ "error": msg }))
                }
            }
        }

        ("POST", "/gateway/v1/egress/dispatch") => {
            let req_res: Result<edl_gateway::EgressDispatchRequest, _> =
                serde_json::from_slice(body_bytes);
            match req_res {
                Ok(req) => {
                    let now_sec = kernel.read().map(|k| k.clock_sec).unwrap_or(0.0);
                    match state.gateway.handle_egress_queued(&req, now_sec, 3) {
                        Ok(res) => to_json(200, json_val(&res)),
                        Err(e) => to_json(422, json!({ "error": e.to_string() })),
                    }
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/gateway/v1/report") => {
            let req_res: Result<edl_gateway::DepartmentReportSubmission, _> =
                serde_json::from_slice(body_bytes);
            match req_res {
                Ok(sub) => match state.gateway.file_department_report(&sub) {
                    Ok(receipt) => to_json(200, json_val(&receipt)),
                    Err(edl_gateway::GatewayError::SanitizationFailed(s)) => {
                        to_json(400, json!({ "error": s }))
                    }
                    Err(e) => to_json(422, json!({ "error": e.to_string() })),
                },
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/mcp") => {
            let ent_name = kernel
                .read()
                .map(|k| k.net.name.clone())
                .unwrap_or_else(|_| "enterprise".to_string());
            let mut mcp = edl_gateway::McpServer::new(kernel.clone(), &ent_name);
            if let Some(ref caps) = state.mcp_capabilities {
                mcp = mcp.with_shared_capabilities(Arc::clone(caps));
            }
            if let Some(ref solvency) = state.mcp_solvency {
                mcp = mcp.with_solvency(Arc::clone(solvency));
            }
            if let Some(ref mplex) = state.mcp_multiplexer {
                mcp = mcp.with_multiplexer(Arc::clone(mplex));
            }
            if let Some(ref vreg) = state.gateway.vendor_registry {
                mcp = mcp.with_vendor_registry(Arc::clone(vreg));
            }
            if state.strict_auth {
                mcp = mcp.with_strict_caller_binding(true);
                if let Some(c) = claims {
                    // Bind caller_actor strictly from verified JWT claims (sub or matching role in capability registry).
                    let bound = if let Some(ref caps_lock) = state.mcp_capabilities {
                        let caps = caps_lock.read().unwrap_or_else(|e| e.into_inner());
                        if caps.has_actor(&c.sub) {
                            Some(c.sub.clone())
                        } else {
                            c.roles.iter().find(|r| caps.has_actor(r)).cloned()
                        }
                    } else {
                        Some(c.sub.clone())
                    };
                    if let Some(act) = bound {
                        mcp.set_caller_actor(&act);
                    }
                }
            }
            match mcp.handle_request(body_bytes) {
                Ok(resp) => to_json(200, json_val(&resp)),
                Err(err) => to_json(
                    400,
                    json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": err.to_string() } }),
                ),
            }
        }

        ("POST", "/designer/mcp") => {
            let ent_name = kernel
                .read()
                .map(|k| k.net.name.clone())
                .unwrap_or_else(|_| "enterprise".to_string());
            let active_edl = state.resolve_active_edl(None);
            let designer_mcp = DesignerMcpServer::new(ent_name).with_default_edl(active_edl);
            match designer_mcp.handle_request(body_bytes) {
                Ok(resp) => to_json(200, json_val(&resp)),
                Err(err) => to_json(
                    400,
                    json!({ "jsonrpc": "2.0", "error": { "code": -32700, "message": err.to_string() } }),
                ),
            }
        }


        ("GET", "/api/v1/connectors/vault") => to_json(
            200,
            json!({
                "bindings": state.gateway.connector_vault.list_statuses(),
                "oauth_brokers": state.gateway.connector_vault.list_oauth_broker_statuses(),
            }),
        ),

        ("GET", "/api/v1/connectors/onboarding-plan") => {
            let qs = _raw_path.split_once('?').map(|x| x.1).unwrap_or("");
            let tool = qs
                .split('&')
                .filter_map(|p| p.split_once('='))
                .find(|(k, _)| *k == "tool" || *k == "tool_id")
                .map(|(_, v)| v.trim().to_string())
                .filter(|s| !s.is_empty());
            match tool {
                Some(t) => {
                    let prov = edl_gateway::AutonomousProvisioner::new(Arc::clone(
                        &state.gateway.connector_vault,
                    ));
                    to_json(200, json_val(&prov.plan_onboarding(&t)))
                }
                None => to_json(400, json!({ "error": "Missing query parameter 'tool'" })),
            }
        }

        ("POST", "/api/v1/connectors/connect") => {
            if let Err((code, body)) = authorize_topology_mutation(headers, state) {
                return Some(to_json(code, body));
            }
            let req_val: Value = match serde_json::from_slice(body_bytes) {
                Ok(v) => v,
                Err(e) => {
                    return Some(to_json(
                        400,
                        json!({ "error": format!("Invalid JSON request: {}", e) }),
                    ));
                }
            };
            let now_sec = kernel.read().map(|k| k.clock_sec.max(0.0) as u64).unwrap_or(0);
            match edl_gateway::dispatch_provision_json(
                Arc::clone(&state.gateway.connector_vault),
                &req_val,
                None,
                now_sec,
            ) {
                Ok(report) => to_json(200, json_val(&report)),
                Err(e) => to_json(422, json!({ "error": e.to_string() })),
            }
        }

        ("GET", "/api/v1/connectors/oauth/callback") => {
            let qs = _raw_path.split_once('?').map(|x| x.1).unwrap_or("");
            let mut state_param = String::new();
            let mut code_param = String::new();
            let mut error_param = Option::<String>::None;
            let mut error_desc = Option::<String>::None;
            for pair in qs.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    let decoded = percent_decode_query_component(v);
                    match k {
                        "state" => state_param = decoded,
                        "code" => code_param = decoded,
                        "error" => error_param = Some(decoded),
                        "error_description" => error_desc = Some(decoded),
                        _ => {}
                    }
                }
            }
            if let Some(err) = error_param {
                return Some(to_json(
                    400,
                    json!({
                        "error": err,
                        "error_description": error_desc.unwrap_or_default(),
                    }),
                ));
            }
            let now_sec = kernel.read().map(|k| k.clock_sec.max(0.0) as u64).unwrap_or(0);
            let prov = edl_gateway::AutonomousProvisioner::new(Arc::clone(&state.gateway.connector_vault));
            match prov.complete_oauth_pkce(&state_param, &code_param, now_sec) {
                Ok(report) => to_json(200, json_val(&report)),
                Err(e) => to_json(400, json!({ "error": e.to_string() })),
            }
        }

        _ => return None,
    };
    Some(resp)
}


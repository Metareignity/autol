use edl_designer::{
    CompileOptions, DesignError, DesignerCompiler,
};
use edl_runtime::RuntimeError;
use serde_json::{json, Value};
use std::collections::HashMap;

use super::state::*;

pub(super) fn try_route_model(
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
        ("POST", "/api/v1/compile") => {
            let req: Result<CompileRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(comp_req) => match DesignerCompiler::check_source(&comp_req.edl) {
                    Ok(rep) if rep.valid => to_json(
                        200,
                        json!({
                            "valid": true,
                            "model_name": rep.enterprise_name,
                            "places_count": rep.places_count,
                            "transitions_count": rep.transitions_count,
                            "controllers_count": rep.controllers_count,
                            "diagnostics": [],
                        }),
                    ),
                    Ok(rep) => to_json(
                        200,
                        json!({
                            "valid": false,
                            "diagnostics": rep.diagnostics,
                        }),
                    ),
                    Err(e) => to_json(
                        200,
                        json!({
                            "valid": false,
                            "diagnostics": [e.to_string()],
                        }),
                    ),
                },
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/api/v1/model/save") => {
            if let Err((code, body)) = authorize_topology_mutation(headers, state) {
                return Some(to_json(code, body));
            }
            let req: Result<SaveModelRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(save_req) => {
                    let compile_opts = CompileOptions {
                        require_byzantine_liveness: false,
                        monte_carlo_runs: 0,
                        ..CompileOptions::default()
                    };
                    match DesignerCompiler::compile_bundle(&save_req.edl, &compile_opts) {
                        Ok(bundle) => {
                            let target_path = save_req.path.clone().unwrap_or_else(|| {
                                format!("{}.edl", bundle.enterprise_name.to_lowercase())
                            });
                            if let Err(e) = validate_model_path(&target_path) {
                                return Some(to_json(
                                    403,
                                    json!({ "error": format!("PATH_TRAVERSAL_FORBIDDEN: {}", e) }),
                                ));
                            }
                            let apply_res = {
                                let mut k = write_lock(kernel);
                                k.apply_verified_bundle(&bundle, None)
                            };
                            match apply_res {
                                Ok(state_root_hash) => {
                                    if let Err(e) = std::fs::write(&target_path, &save_req.edl) {
                                        return Some(to_json(
                                            500,
                                            json!({ "error": format!("Failed to write file to disk: {}", e) }),
                                        ));
                                    }
                                    if let Ok(mut active) = state.active_edl_source.write() {
                                        *active = save_req.edl;
                                    }
                                    to_json(
                                        200,
                                        json!({
                                            "saved": true,
                                            "path": target_path,
                                            "model_name": bundle.enterprise_name,
                                            "places_count": bundle.net.places.len(),
                                            "transitions_count": bundle.net.transitions.len(),
                                            "controllers_count": bundle.net.controllers.len(),
                                            "bundle_hash": bundle.bundle_hash,
                                            "state_root_hash": state_root_hash,
                                        }),
                                    )
                                }
                                Err(RuntimeError::HotSwapRejected(e))
                                | Err(RuntimeError::TopologyCasMismatch { expected: e, .. }) => {
                                    to_json(409, json!({ "error": format!("Hot-swap rejected: {}", e) }))
                                }
                                Err(e) => to_json(
                                    422,
                                    json!({ "error": format!("Verified bundle rejected: {}", e) }),
                                ),
                            }
                        }
                        Err(DesignError::Parse(e)) => to_json(
                            400,
                            json!({
                                "valid": false,
                                "diagnostics": [format!("Parse error: {}", e)],
                            }),
                        ),
                        Err(DesignError::StaticVerification(diags)) => to_json(
                            422,
                            json!({
                                "valid": false,
                                "diagnostics": diags,
                            }),
                        ),
                        Err(DesignError::Linker(e)) => to_json(
                            422,
                            json!({
                                "valid": false,
                                "diagnostics": [format!("Linker error: {}", e)],
                            }),
                        ),
                        Err(e) => to_json(
                            422,
                            json!({
                                "valid": false,
                                "diagnostics": [e.to_string()],
                            }),
                        ),
                    }
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("POST", "/api/v1/model/unparse") => {
            let req: Result<CompileRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(comp_req) => match edl_parser::parse_edl(&comp_req.edl) {
                    Ok(ast) => {
                        let unparsed = ast.to_edl();
                        to_json(200, json!({ "edl": unparsed, "model_name": ast.name }))
                    }
                    Err(e) => to_json(400, json!({ "error": format!("Parse error: {}", e) })),
                },
                Err(e) => to_json(400, json!({ "error": format!("Invalid JSON request: {}", e) })),
            }
        }

        ("GET", "/api/v1/model/source") => {
            let query = raw_path.split('?').nth(1).unwrap_or("");
            let file_path = query
                .split('&')
                .find(|part| part.starts_with("path="))
                .and_then(|part| part.split('=').nth(1));

            if let Some(path) = file_path {
                let decoded_path = urlencoding_decode(path);
                // Without this check any caller could read arbitrary files (e.g. /proc/self/environ
                // holding EDSC_OIDC_SECRET) through this unauthenticated GET.
                if let Err(e) = validate_model_path(&decoded_path) {
                    return Some(to_json(403, json!({ "error": format!("PATH_TRAVERSAL_FORBIDDEN: {}", e) })));
                }
                match std::fs::read_to_string(&decoded_path) {
                    Ok(content) => to_json(200, json!({ "path": decoded_path, "edl": content })),
                    Err(e) => to_json(
                        404,
                        json!({ "error": format!("Could not read file {}: {}", decoded_path, e) }),
                    ),
                }
            } else {
                let k = read_lock(kernel);
                to_json(
                    200,
                    json!({
                        "model_name": k.net.name,
                        "places_count": k.net.places.len(),
                        "transitions_count": k.net.transitions.len(),
                    }),
                )
            }
        }


        _ => return None,
    };
    Some(resp)
}


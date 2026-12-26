#![forbid(unsafe_code)]

use edl_drivers::TargetResolver;
use edl_gateway::connectors::{
    is_placeholder_base_url, validate_arguments_against_schema, BuiltinConnectorTransport,
    ConnectorCatalog, ConnectorDef, ConnectorProtocol,
};
use edl_gateway::outbox::{EgressHttpTransport, OutboxHttpResponse};
use edl_gateway::{
    AutonomousProvisioner, ConnectorVault, RecordingProcessRunner, UpstreamTransport,
};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

type CapturedHttpCall = (String, String, Vec<(String, String)>);

#[derive(Debug, Default)]
struct CaptureHttpTransport {
    last: Mutex<Option<CapturedHttpCall>>,
}

impl CaptureHttpTransport {
    fn take_last(&self) -> Option<CapturedHttpCall> {
        self.last.lock().ok().and_then(|mut g| g.take())
    }
}

impl EgressHttpTransport for CaptureHttpTransport {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        _body: &[u8],
        _timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        if let Ok(mut g) = self.last.lock() {
            *g = Some((endpoint.to_string(), method.to_string(), headers.to_vec()));
        }
        Ok(OutboxHttpResponse {
            status_code: 200,
            body: "{\"ok\":true}".to_string(),
            pinned_ip: "127.0.0.1".to_string(),
        })
    }
}

fn synthesize_value(schema: &Value) -> Value {
    if let Some(en) = schema.get("enum").and_then(Value::as_array) {
        if let Some(first) = en
            .iter()
            .find(|x| !x.is_null() && x.as_str().is_none_or(|s| !s.is_empty()))
            .or_else(|| en.first())
        {
            if !first.is_null() {
                return first.clone();
            }
        }
    }
    let ty = schema
        .get("type")
        .and_then(|v| {
            v.as_str().or_else(|| {
                v.as_array()
                    .and_then(|a| a.iter().find_map(|x| x.as_str().filter(|s| *s != "null")))
            })
        })
        .unwrap_or("string");
    match ty {
        "integer" => json!(1),
        "number" => json!(1.5),
        "boolean" => json!(true),
        "array" => {
            if let Some(items) = schema.get("items") {
                Value::Array(vec![synthesize_value(items)])
            } else {
                json!(["val1"])
            }
        }
        "object" => {
            let mut m = Map::new();
            if let (Some(req), Some(props)) = (
                schema.get("required").and_then(Value::as_array),
                schema.get("properties").and_then(Value::as_object),
            ) {
                for r in req {
                    if let Some(k) = r.as_str() {
                        let sub = props.get(k).unwrap_or(&Value::Null);
                        m.insert(k.to_string(), synthesize_value(sub));
                    }
                }
            }
            Value::Object(m)
        }
        _ => json!("val1"),
    }
}

fn synthesize_args(def: &ConnectorDef, schema: &Value) -> Value {
    let mut obj = Map::new();
    let props = schema.get("properties").and_then(Value::as_object);
    if let Some(req) = schema.get("required").and_then(Value::as_array) {
        for r in req {
            if let Some(k) = r.as_str() {
                let prop_schema = props.and_then(|p| p.get(k)).unwrap_or(&Value::Null);
                let mut v = synthesize_value(prop_schema);
                // Ensure required string is non-empty for validator
                if v.as_str().is_some_and(str::is_empty) {
                    v = json!("val1");
                }
                obj.insert(k.to_string(), v);
            }
        }
    }
    if def.protocol == ConnectorProtocol::Kubernetes {
        obj.entry("manifest".to_string())
            .or_insert_with(|| json!({ "apiVersion": "v1", "kind": "ConfigMap" }));
        obj.entry("name".to_string()).or_insert_with(|| json!("demo"));
        obj.entry("namespace".to_string()).or_insert_with(|| json!("default"));
    }
    Value::Object(obj)
}

fn catalog_dir() -> PathBuf {
    if let Some(raw) = std::env::var_os("EDSC_CONNECTORS_CATALOG") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            if let Some(parent) = p.parent() {
                return parent.to_path_buf();
            }
        } else if p.is_dir() {
            return p;
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/catalog")
}

#[test]
fn all_curated_connectors_and_actions_execute_cleanly_offline() {
    let dir = catalog_dir();
    let manifest_path = dir.join("manifest.json");
    if !manifest_path.is_file() {
        eprintln!(
            "[SKIP] all_curated_connectors_and_actions_execute_cleanly_offline: external catalog not found at {}",
            manifest_path.display()
        );
        return;
    }
    let manifest: Value =
        serde_json::from_slice(&std::fs::read(&manifest_path).expect("manifest"))
            .expect("parse manifest");
    let shards = manifest["shards"].as_array().expect("shards");

    let cat = Arc::clone(ConnectorCatalog::global_arc());
    let has_resolver = TargetResolver::resolve_data_dir().is_some();
    let resolver = TargetResolver::global();
    let http = Arc::new(CaptureHttpTransport::default());
    let proc_runner = Arc::new(RecordingProcessRunner::ok("{\"ok\":true}"));
    let vault = Arc::new(ConnectorVault::in_memory());
    let prov = AutonomousProvisioner::new(Arc::clone(&vault)).with_catalog(Arc::clone(&cat));

    let mut tiers: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut failures: Vec<String> = Vec::new();
    let mut total_connectors = 0usize;
    let mut total_actions = 0usize;
    let mut http_executed = 0usize;
    let mut http_fail_closed_missing_url = 0usize;
    let mut http_fail_closed_placeholder = 0usize;
    let mut k8s_executed = 0usize;
    let mut mcp_executed = 0usize;
    let mut mcp_fail_closed = 0usize;
    let mut oauth_concrete = 0usize;
    let mut oauth_missing_token_url = 0usize;
    let mut pkg_executed = 0usize;
    let mut pkg_invalid = 0usize;
    let mut container_executed = 0usize;
    let mut cli_executed = 0usize;
    let mut mcp_placeholder = 0usize;

    // Confirm legacy camelCase fallback resolves standardized snake_case actions.
    assert!(
        cat.find_action("discord", "createRole").is_some(),
        "camelCase lookup fallback must resolve discord create_role"
    );

    for shard_val in shards {
        let sname = shard_val.as_str().expect("shard name");
        let file = File::open(dir.join(sname)).expect("open shard");
        for line_res in BufReader::new(file).lines() {
            let line = line_res.expect("line");
            if line.trim().is_empty() {
                continue;
            }
            let def: ConnectorDef = serde_json::from_str(&line).expect("ConnectorDef");
            total_connectors += 1;
            let resolved = if has_resolver {
                Some(resolver.resolve(&def.id).expect("resolver entry"))
            } else {
                None
            };
            let base_url_opt = resolved.as_ref().and_then(|r| r.base_url.as_deref());
            let token_url_opt = resolved.as_ref().and_then(|r| r.token_url.as_deref());
            let proto = def.effective_protocol();

            let ak = def
                .auth_spec
                .as_deref()
                .map(|a| a.kind.as_str())
                .unwrap_or("none");
            if matches!(ak, "oauth2_refresh" | "oauth2_client_credentials") {
                if token_url_opt.is_some() {
                    oauth_concrete += 1;
                } else {
                    oauth_missing_token_url += 1;
                }
                let _plan = prov.plan_onboarding(&def.id);
            }

            let tier = match proto {
                ConnectorProtocol::Http => {
                    let has_path = def.actions.iter().any(|a| a.path.is_some());
                    match base_url_opt {
                        None => "http_needs_base_url",
                        Some(u) if is_placeholder_base_url(u) => "http_needs_tenant_url",
                        Some(_) if has_path => "http_ready_url_and_path",
                        Some(_) => "http_ready_url_only",
                    }
                }
                ConnectorProtocol::Kubernetes => "k8s_ready_runner",
                ConnectorProtocol::Mcp => {
                    match base_url_opt {
                        None => "mcp_needs_target",
                        Some(u) if is_placeholder_base_url(u) => "mcp_needs_tenant_url",
                        Some(_) => "mcp_ready_http",
                    }
                }
                ConnectorProtocol::Container => "container_runner",
                ConnectorProtocol::Cli => "cli_runner",
                ConnectorProtocol::PackageRunner => "package_runner",
            };
            *tiers.entry(tier).or_insert(0) += 1;

            let transport = BuiltinConnectorTransport::new(def.id.clone())
                .with_catalog(Arc::clone(&cat))
                .with_vault(Arc::clone(&vault))
                .with_http_transport(http.clone())
                .with_process_runner(proc_runner.clone())
                .with_local_runners_enabled(true);

            let tools = match transport.list_tools() {
                Ok(t) => t,
                Err(e) => {
                    failures.push(format!("{}: list_tools failed: {}", def.id, e));
                    continue;
                }
            };
            if tools.len() != def.actions.len() {
                failures.push(format!(
                    "{}: list_tools len {} != actions {}",
                    def.id,
                    tools.len(),
                    def.actions.len()
                ));
                continue;
            }

            for (act, tool_def) in def.actions.iter().zip(tools.iter()) {
                total_actions += 1;
                if cat.find_action(&def.id, &act.name).is_none() {
                    failures.push(format!("{}.{}: find_action returned None", def.id, act.name));
                    continue;
                }
                let args = synthesize_args(&def, &tool_def.input_schema);
                if let Err(e) = validate_arguments_against_schema(&def.id, &act.name, &tool_def.input_schema, &args) {
                    failures.push(format!("{}.{}: synthesized args rejected: {}", def.id, act.name, e));
                    continue;
                }
                let res = transport.call_tool(&act.name, &args);
                match proto {
                    ConnectorProtocol::Http => {
                        match base_url_opt {
                            None => match res {
                                Err(e) if e.contains("MISSING_CONNECTOR_URL") => {
                                    http_fail_closed_missing_url += 1;
                                }
                                other => failures.push(format!(
                                    "{}.{}: expected MISSING_CONNECTOR_URL, got {:?}",
                                    def.id, act.name, other
                                )),
                            },
                            Some(u) if is_placeholder_base_url(u) => match res {
                                Err(e) if e.contains("MISSING_TENANT_URL") => {
                                    http_fail_closed_placeholder += 1;
                                }
                                other => failures.push(format!(
                                    "{}.{}: expected MISSING_TENANT_URL for '{}', got {:?}",
                                    def.id, act.name, u, other
                                )),
                            },
                            Some(_) => match res {
                                Ok(_) => {
                                    http_executed += 1;
                                    if let Some((called_url, called_method, _hdrs)) = http.take_last() {
                                        let before_query = called_url.split('?').next().unwrap_or(&called_url);
                                        if called_url.contains('{')
                                            || called_url.contains('}')
                                            || before_query.contains('[')
                                            || before_query.contains(']')
                                            || called_url.contains("${")
                                            || called_url.chars().any(char::is_whitespace)
                                        {
                                            failures.push(format!(
                                                "{}.{}: bad outbound URL '{}'",
                                                def.id, act.name, called_url
                                            ));
                                        }
                                        if !matches!(
                                            called_method.as_str(),
                                            "GET" | "POST" | "PUT" | "PATCH" | "DELETE"
                                        ) {
                                            failures.push(format!(
                                                "{}.{}: bad HTTP method '{}'",
                                                def.id, act.name, called_method
                                            ));
                                        }
                                    }
                                }
                                Err(e) => failures.push(format!(
                                    "{}.{}: HTTP execute failed: {}",
                                    def.id, act.name, e
                                )),
                            },
                        }
                    }
                    ConnectorProtocol::Kubernetes => match res {
                        Ok(_) => k8s_executed += 1,
                        Err(e) => failures.push(format!("{}.{}: k8s execute failed: {}", def.id, act.name, e)),
                    },
                    ConnectorProtocol::Mcp => {
                        match base_url_opt {
                            Some(u) if is_placeholder_base_url(u) => match res {
                                Err(e) if e.contains("MISSING_TENANT_URL") => mcp_placeholder += 1,
                                other => failures.push(format!(
                                    "{}.{}: expected MISSING_TENANT_URL for MCP '{}', got {:?}",
                                    def.id, act.name, u, other
                                )),
                            },
                            Some(_) => match res {
                                Ok(_) => mcp_executed += 1,
                                Err(e) => failures.push(format!("{}.{}: mcp execute failed: {}", def.id, act.name, e)),
                            },
                            None => match res {
                                Err(e) if e.contains("MISSING_MCP_TARGET") => mcp_fail_closed += 1,
                                other => failures.push(format!(
                                    "{}.{}: expected MISSING_MCP_TARGET, got {:?}",
                                    def.id, act.name, other
                                )),
                            },
                        }
                    }
                    ConnectorProtocol::Container => {
                        if has_resolver {
                            match res {
                                Ok(_) => container_executed += 1,
                                Err(e) => failures.push(format!("{}.{}: container execute failed: {}", def.id, act.name, e)),
                            }
                        } else {
                            match res {
                                Err(e) if e.contains("INVALID_CONTAINER_IMAGE") => container_executed += 1,
                                other => failures.push(format!(
                                    "{}.{}: expected INVALID_CONTAINER_IMAGE without resolver, got {:?}",
                                    def.id, act.name, other
                                )),
                            }
                        }
                    }
                    ConnectorProtocol::Cli => {
                        if has_resolver {
                            match res {
                                Ok(_) => cli_executed += 1,
                                Err(e) => failures.push(format!("{}.{}: cli execute failed: {}", def.id, act.name, e)),
                            }
                        } else {
                            match res {
                                Err(e) if e.contains("INVALID_CLI_BINARY") => cli_executed += 1,
                                other => failures.push(format!(
                                    "{}.{}: expected INVALID_CLI_BINARY without resolver, got {:?}",
                                    def.id, act.name, other
                                )),
                            }
                        }
                    }
                    ConnectorProtocol::PackageRunner => match res {
                        Ok(_) => pkg_executed += 1,
                        Err(e) if e.contains("INVALID_PACKAGE_NAME") => pkg_invalid += 1,
                        Err(e) => failures.push(format!(
                            "{}.{}: package_runner failed: {}",
                            def.id, act.name, e
                        )),
                    },
                }
            }
        }
    }

    println!(
        "MATRIX_SUMMARY connectors={} actions={} http_ok={} http_missing_url={} http_placeholder={} k8s_ok={} mcp_ok={} mcp_missing={} mcp_placeholder={} container_ok={} cli_ok={} pkg_ok={} pkg_invalid={} oauth_concrete={} oauth_missing_token_url={} tiers={:?}",
        total_connectors,
        total_actions,
        http_executed,
        http_fail_closed_missing_url,
        http_fail_closed_placeholder,
        k8s_executed,
        mcp_executed,
        mcp_fail_closed,
        mcp_placeholder,
        container_executed,
        cli_executed,
        pkg_executed,
        pkg_invalid,
        oauth_concrete,
        oauth_missing_token_url,
        tiers
    );
    assert!(
        failures.is_empty(),
        "full-matrix connector execution failed ({} failures, showing up to 40):\n{}",
        failures.len(),
        failures.iter().take(40).cloned().collect::<Vec<_>>().join("\n")
    );
    assert_eq!(total_connectors, cat.len());
    assert_eq!(total_actions, cat.total_actions_count());
}

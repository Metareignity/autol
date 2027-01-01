#![forbid(unsafe_code)]

use super::catalog::ConnectorCatalog;
use super::oauth::{env_trimmed, resolve_connector_base_url_override};
use super::process_runner::{
    is_secret_env_key, ConnectorProcessRunner, ProcessRunnerRequest, SandboxedProcessRunner,
};
use super::schema::{
    validate_arguments_against_schema, validate_outbound_url, ConnectorDef, ConnectorProtocol,
};
use super::PROXY_ENV_VAR;
use crate::multiplexer::{parse_mcp_jsonrpc_http_body, ToolDefinition, UpstreamTransport};
use crate::outbox::{
    execute_with_oauth_retry, resolve_auth_headers_for, DnsPinnedCurlTransport,
    EgressHttpTransport, HttpDispatchCtx,
};
use serde_json::{json, Value};
use std::sync::{Arc, OnceLock};

static SHARED_HTTP_TRANSPORT: OnceLock<Arc<dyn EgressHttpTransport>> = OnceLock::new();
static SHARED_PROCESS_RUNNER: OnceLock<Arc<dyn ConnectorProcessRunner>> = OnceLock::new();

fn default_http_transport() -> Arc<dyn EgressHttpTransport> {
    Arc::clone(SHARED_HTTP_TRANSPORT.get_or_init(|| Arc::new(DnsPinnedCurlTransport::new(false))))
}

fn default_process_runner() -> Arc<dyn ConnectorProcessRunner> {
    Arc::clone(SHARED_PROCESS_RUNNER.get_or_init(|| Arc::new(SandboxedProcessRunner)))
}

fn env_flag_enabled(var: &str) -> bool {
    env_trimmed(var).is_some_and(|v| matches!(v.to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
}

fn is_safe_identifier_token(raw: &str) -> bool {
    !raw.is_empty()
        && !raw.contains("..")
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/' | b':' | b'@')
        })
}

fn extract_string_args(arguments: &Value) -> Result<Vec<String>, String> {
    let Some(arr) = arguments.get("args").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        let Some(s) = item.as_str() else {
            return Err("INVALID_CONNECTOR_ARGS: 'args' elements must be strings".to_string());
        };
        if s.contains('\0') {
            return Err("INVALID_CONNECTOR_ARGS: NUL byte in 'args'".to_string());
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn extract_stdin_bytes(arguments: &Value) -> Vec<u8> {
    if let Some(s) = arguments.get("stdin").and_then(|v| v.as_str()) {
        return s.as_bytes().to_vec();
    }
    if let Some(inp) = arguments.get("input") {
        if !inp.is_null() {
            return serde_json::to_vec(inp).unwrap_or_default();
        }
    }
    Vec::new()
}

/// Native Rust transport bridging `McpMultiplexer` (`always_expose: false`, `mcp_tool_search`)
/// to any connector + action in [`ConnectorCatalog`] across HTTP, MCP JSON-RPC, sandboxed
/// container, CLI, Kubernetes CRD, and package-runner protocols.
#[derive(Debug)]
pub struct BuiltinConnectorTransport {
    pub connector_id: String,
    catalog: Option<Arc<ConnectorCatalog>>,
    vault: Option<Arc<crate::vault::ConnectorVault>>,
    transport: Arc<dyn EgressHttpTransport>,
    runner: Arc<dyn ConnectorProcessRunner>,
    local_runners_override: Option<bool>,
    epoch_override_sec: Option<u64>,
}

impl BuiltinConnectorTransport {
    pub fn new(connector_id: impl Into<String>) -> Self {
        Self {
            connector_id: connector_id.into(),
            catalog: None,
            vault: None,
            transport: default_http_transport(),
            runner: default_process_runner(),
            local_runners_override: None,
            epoch_override_sec: None,
        }
    }

    pub fn with_catalog(mut self, catalog: Arc<ConnectorCatalog>) -> Self {
        self.catalog = Some(catalog);
        self
    }

    pub fn with_vault(mut self, vault: Arc<crate::vault::ConnectorVault>) -> Self {
        self.vault = Some(vault);
        self
    }

    pub fn with_http_transport(mut self, transport: Arc<dyn EgressHttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_process_runner(mut self, runner: Arc<dyn ConnectorProcessRunner>) -> Self {
        self.runner = runner;
        self
    }

    pub fn with_local_runners_enabled(mut self, enabled: bool) -> Self {
        self.local_runners_override = Some(enabled);
        self
    }

    pub fn with_epoch_sec(mut self, epoch_sec: u64) -> Self {
        self.epoch_override_sec = Some(epoch_sec);
        self
    }

    fn catalog_ref(&self) -> &ConnectorCatalog {
        self.catalog
            .as_deref()
            .unwrap_or_else(|| ConnectorCatalog::global())
    }

    fn vault_ref(&self) -> Option<Arc<crate::vault::ConnectorVault>> {
        self.vault.clone().or_else(crate::vault::global_connector_vault)
    }

    fn current_epoch_sec(&self) -> u64 {
        self.epoch_override_sec.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0)
        })
    }

    fn resolve_auth_headers(&self, _def: &ConnectorDef) -> Vec<(String, String)> {
        let vault_arc = self.vault_ref();
        resolve_auth_headers_for(
            &self.connector_id,
            vault_arc.as_deref(),
            self.catalog_ref(),
            &*self.transport,
        )
    }

    fn local_runner_enabled(&self, env_var: &str) -> bool {
        self.local_runners_override
            .unwrap_or_else(|| env_flag_enabled(env_var) || env_flag_enabled("EDSC_ENABLE_LOCAL_RUNNERS"))
    }

    fn execute_http_target(
        &self,
        def: &ConnectorDef,
        url: &str,
        method: &str,
        arguments: &Value,
    ) -> Result<Value, String> {
        let base_headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        let body = if method == "GET" {
            Vec::new()
        } else if let Some(b) = arguments.get("body") {
            serde_json::to_vec(b).map_err(|e| e.to_string())?
        } else {
            serde_json::to_vec(arguments).map_err(|e| e.to_string())?
        };
        let vault_arc = self.vault_ref();
        let explicit_url = env_trimmed(&format!("EDSC_CONNECTOR_{}_URL", self.connector_id.to_ascii_uppercase())).is_some()
            || arguments.get("endpoint").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
            || arguments.get("base_url").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
            || vault_arc.as_ref().and_then(|v| v.get(&self.connector_id)).and_then(|b| b.base_url).is_some();
        validate_outbound_url(&self.connector_id, url, explicit_url)?;
        let is_proxy = env_trimmed(PROXY_ENV_VAR).is_some() && !explicit_url;
        let ctx = HttpDispatchCtx {
            tool_id: &self.connector_id,
            is_proxy,
            timeout_ms: 15_000,
            epoch_sec: self.current_epoch_sec(),
            vault: vault_arc.as_deref(),
            catalog: self.catalog_ref(),
            def: Some(def),
        };
        let resp = execute_with_oauth_retry(
            &*self.transport,
            &ctx,
            url,
            method,
            &base_headers,
            &body,
        )?;
        if !(200..300).contains(&resp.status_code) {
            if is_proxy {
                return Err(format!(
                    "CONNECTOR_HTTP_ERROR: '{}' -> HTTP {}",
                    self.connector_id, resp.status_code
                ));
            }
            return Err(format!(
                "CONNECTOR_HTTP_ERROR: {} {} -> HTTP {}: {}",
                method,
                url,
                resp.status_code,
                resp.body.chars().take(200).collect::<String>()
            ));
        }
        let parsed = serde_json::from_str::<Value>(&resp.body)
            .unwrap_or_else(|_| json!({ "raw_body": resp.body }));
        if is_proxy {
            return Ok(json!({
                "protocol": "http",
                "status_code": resp.status_code,
                "connector_id": self.connector_id,
                "method": method,
                "response": parsed,
            }));
        }
        Ok(json!({
            "protocol": "http",
            "status_code": resp.status_code,
            "endpoint": url,
            "method": method,
            "response": parsed,
        }))
    }

    fn execute_process(&self, protocol: &str, req: ProcessRunnerRequest) -> Result<Value, String> {
        let out = self.runner.run(&req)?;
        if out.exit_code != 0 {
            return Err(format!(
                "CONNECTOR_PROCESS_ERROR ({}): '{}' exited {}: {}",
                protocol,
                req.program,
                out.exit_code,
                out.stderr.chars().take(240).collect::<String>()
            ));
        }
        let parsed = serde_json::from_str::<Value>(&out.stdout)
            .unwrap_or_else(|_| json!({ "stdout": out.stdout }));
        Ok(json!({
            "protocol": protocol,
            "program": req.program,
            "args": req.args,
            "exit_code": out.exit_code,
            "response": parsed,
        }))
    }
}

impl UpstreamTransport for BuiltinConnectorTransport {
    fn list_tools(&self) -> Result<Vec<ToolDefinition>, String> {
        let Some(conn) = self.catalog_ref().get(&self.connector_id) else {
            return Ok(Vec::new());
        };
        let proto = conn.effective_protocol();
        Ok(conn
            .actions
            .iter()
            .map(|a| ToolDefinition {
                name: a.name.clone(),
                description: format!(
                    "[{}] {} ({} {})",
                    proto.as_str(),
                    a.description,
                    a.method,
                    a.path.as_deref().unwrap_or("/")
                ),
                input_schema: conn.effective_input_schema(a),
            })
            .collect())
    }

    fn call_tool(&self, original_tool_name: &str, arguments: &Value) -> Result<Value, String> {
        let cat = self.catalog_ref();
        let Some(conn) = cat.get(&self.connector_id) else {
            return Err(format!(
                "UNKNOWN_CONNECTOR: '{}' not found in ConnectorCatalog",
                self.connector_id
            ));
        };
        if let Some(action) = cat.find_action(&self.connector_id, original_tool_name) {
            let schema = conn.effective_input_schema(&action);
            validate_arguments_against_schema(&self.connector_id, original_tool_name, &schema, arguments)?;
        } else if !arguments.is_object() {
            return Err(format!(
                "INVALID_CONNECTOR_ARGS: {}.{} expects a JSON object argument",
                self.connector_id, original_tool_name
            ));
        }

        let upper = self.connector_id.to_ascii_uppercase();
        let vault_arc = self.vault_ref();
        let env_url = resolve_connector_base_url_override(&self.connector_id, vault_arc.as_deref());

        let proto = conn.effective_protocol();
        match proto {
            ConnectorProtocol::Http => {
                let (url, method) = cat
                    .resolve_request_target(
                        &self.connector_id,
                        original_tool_name,
                        arguments,
                        env_url.as_deref(),
                    )
                    .ok_or_else(|| {
                        format!(
                            "MISSING_CONNECTOR_URL: '{}' requires payload 'endpoint'/'base_url' or EDSC_CONNECTOR_{}_URL",
                            self.connector_id, upper
                        )
                    })?;
                self.execute_http_target(&conn, &url, &method, arguments)
            }
            ConnectorProtocol::Mcp => {
                if let Some((url, _)) = cat.resolve_request_target(
                    &self.connector_id,
                    original_tool_name,
                    arguments,
                    env_url.as_deref(),
                ) {
                    let explicit_mcp_url = env_url.is_some()
                        || arguments.get("endpoint").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
                        || arguments.get("base_url").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty());
                    validate_outbound_url(&self.connector_id, &url, explicit_mcp_url)?;
                    let rpc_args = arguments.get("arguments").unwrap_or(arguments);
                    let rpc = json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": original_tool_name,
                            "arguments": rpc_args,
                        }
                    });
                    let mut headers = vec![
                        ("Content-Type".to_string(), "application/json".to_string()),
                        ("Accept".to_string(), "application/json, text/event-stream".to_string()),
                    ];
                    headers.extend(self.resolve_auth_headers(&conn));
                    let body = serde_json::to_vec(&rpc).map_err(|e| e.to_string())?;
                    let resp = self.transport.execute(&url, "POST", &headers, &body, 15_000)?;
                    if !(200..300).contains(&resp.status_code) {
                        if env_trimmed(PROXY_ENV_VAR).is_some() {
                            return Err(format!(
                                "MCP_HTTP_ERROR: '{}' -> HTTP {}",
                                self.connector_id, resp.status_code
                            ));
                        }
                        return Err(format!(
                            "MCP_HTTP_ERROR: {} -> HTTP {}: {}",
                            url,
                            resp.status_code,
                            resp.body.chars().take(200).collect::<String>()
                        ));
                    }
                    let parsed = parse_mcp_jsonrpc_http_body(&resp.body).unwrap_or_else(|_| {
                        serde_json::from_str::<Value>(&resp.body)
                            .unwrap_or_else(|_| json!({ "raw_body": resp.body }))
                    });
                    Ok(json!({
                        "protocol": "mcp",
                        "endpoint": url,
                        "response": parsed,
                    }))
                } else {
                    let cmd_prog = env_trimmed(&format!("EDSC_CONNECTOR_{}_CMD", upper)).ok_or_else(|| {
                        format!(
                            "MISSING_MCP_TARGET: '{}' requires EDSC_CONNECTOR_{}_URL, payload 'endpoint', or EDSC_CONNECTOR_{}_CMD",
                            self.connector_id, upper, upper
                        )
                    })?;
                    if !self.local_runner_enabled("EDSC_ENABLE_CLI_RUNNER") {
                        return Err(format!(
                            "RUNNER_DISABLED: local stdio MCP '{}' requires EDSC_ENABLE_CLI_RUNNER=1",
                            self.connector_id
                        ));
                    }
                    let args = extract_string_args(arguments)?;
                    let stdin = serde_json::to_vec(&json!({
                        "jsonrpc": "2.0",
                        "id": 1,
                        "method": "tools/call",
                        "params": {
                            "name": original_tool_name,
                            "arguments": arguments.get("arguments").unwrap_or(arguments),
                        }
                    }))
                    .unwrap_or_default();
                    self.execute_process(
                        "mcp_stdio",
                        ProcessRunnerRequest {
                            program: cmd_prog,
                            args,
                            stdin,
                            timeout_ms: 15_000,
                        },
                    )
                }
            }
            ConnectorProtocol::Container => {
                if let Some((url, method)) = cat.resolve_request_target(
                    &self.connector_id,
                    original_tool_name,
                    arguments,
                    env_url.as_deref(),
                ) {
                    return self.execute_http_target(&conn, &url, &method, arguments);
                }
                if !self.local_runner_enabled("EDSC_ENABLE_CONTAINER_RUNNER") {
                    return Err(format!(
                        "RUNNER_DISABLED: container connector '{}' requires EDSC_ENABLE_CONTAINER_RUNNER=1 (or HTTP bridge EDSC_CONNECTOR_{}_URL)",
                        self.connector_id, upper
                    ));
                }
                let target_ref = conn.resolve_target_ref();
                let image = env_trimmed(&format!("EDSC_CONNECTOR_{}_IMAGE", upper))
                    .or_else(|| {
                        target_ref
                            .strip_prefix("docker:")
                            .map(str::trim)
                            .map(str::to_string)
                    })
                    .filter(|img| is_safe_identifier_token(img))
                    .ok_or_else(|| {
                        format!("INVALID_CONTAINER_IMAGE: '{}'", self.connector_id)
                    })?;
                let mut args = vec![
                    "run".to_string(),
                    "--rm".to_string(),
                    "-i".to_string(),
                    "--read-only".to_string(),
                    "--cap-drop=ALL".to_string(),
                    "--security-opt=no-new-privileges".to_string(),
                ];
                let network = env_trimmed("EDSC_DOCKER_NETWORK").unwrap_or_else(|| "none".to_string());
                args.push("--network".to_string());
                args.push(network);
                if let Some(env_map) = arguments.get("env").and_then(|v| v.as_object()) {
                    for (k, v) in env_map {
                        if is_safe_identifier_token(k) && !is_secret_env_key(k) {
                            if let Some(s) = v.as_str() {
                                args.push("-e".to_string());
                                args.push(format!("{}={}", k, s));
                            }
                        }
                    }
                }
                args.push(image);
                args.extend(extract_string_args(arguments)?);
                self.execute_process(
                    "container",
                    ProcessRunnerRequest {
                        program: "docker".to_string(),
                        args,
                        stdin: extract_stdin_bytes(arguments),
                        timeout_ms: 30_000,
                    },
                )
            }
            ConnectorProtocol::Cli => {
                let explicit_http_bridge = env_url.is_some()
                    || arguments.get("endpoint").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty())
                    || arguments.get("base_url").and_then(|v| v.as_str()).is_some_and(|s| !s.trim().is_empty());
                if explicit_http_bridge {
                    if let Some((url, method)) = cat.resolve_request_target(
                        &self.connector_id,
                        original_tool_name,
                        arguments,
                        env_url.as_deref(),
                    ) {
                        return self.execute_http_target(&conn, &url, &method, arguments);
                    }
                }
                if !self.local_runner_enabled("EDSC_ENABLE_CLI_RUNNER") {
                    return Err(format!(
                        "RUNNER_DISABLED: CLI connector '{}' requires EDSC_ENABLE_CLI_RUNNER=1",
                        self.connector_id
                    ));
                }
                let target_ref = conn.resolve_target_ref();
                let binary = env_trimmed(&format!("EDSC_CONNECTOR_{}_CMD", upper))
                    .or_else(|| {
                        target_ref
                            .strip_prefix("bin:")
                            .or_else(|| target_ref.strip_prefix("cli:"))
                            .map(str::trim)
                            .map(str::to_string)
                    })
                    .filter(|b| is_safe_identifier_token(b) && !b.contains('/') && !b.contains('\\'))
                    .ok_or_else(|| {
                        format!(
                            "INVALID_CLI_BINARY: '{}' requires safe binary basename or EDSC_CONNECTOR_{}_CMD",
                            self.connector_id, upper
                        )
                    })?;
                if let Some(allow_csv) = env_trimmed("EDSC_CLI_RUNNER_ALLOWLIST") {
                    let allowed = allow_csv
                        .split(',')
                        .map(str::trim)
                        .any(|entry| entry == binary || entry == self.connector_id);
                    if !allowed {
                        return Err(format!(
                            "RUNNER_ALLOWLIST_DENIED: CLI '{}' is not listed in EDSC_CLI_RUNNER_ALLOWLIST",
                            binary
                        ));
                    }
                }
                let args = extract_string_args(arguments)?;
                self.execute_process(
                    "cli",
                    ProcessRunnerRequest {
                        program: binary,
                        args,
                        stdin: extract_stdin_bytes(arguments),
                        timeout_ms: 20_000,
                    },
                )
            }
            ConnectorProtocol::Kubernetes => {
                if let Some((url, method)) = cat.resolve_request_target(
                    &self.connector_id,
                    original_tool_name,
                    arguments,
                    env_url.as_deref(),
                ) {
                    return self.execute_http_target(&conn, &url, &method, arguments);
                }
                if !self.local_runner_enabled("EDSC_ENABLE_K8S_RUNNER") {
                    return Err(format!(
                        "RUNNER_DISABLED: Kubernetes connector '{}' requires EDSC_ENABLE_K8S_RUNNER=1 (or API bridge EDSC_CONNECTOR_{}_URL)",
                        self.connector_id, upper
                    ));
                }
                let mut args = Vec::new();
                let action_low = original_tool_name.to_ascii_lowercase();
                let mut stdin = Vec::new();
                if action_low.starts_with("apply")
                    || action_low.starts_with("create")
                    || (action_low == "execute" && arguments.get("manifest").is_some())
                {
                    let manifest = arguments.get("manifest").ok_or_else(|| {
                        format!(
                            "INVALID_CONNECTOR_ARGS: {}.{} requires 'manifest' JSON object",
                            self.connector_id, original_tool_name
                        )
                    })?;
                    args.extend(["apply".to_string(), "-f".to_string(), "-".to_string()]);
                    stdin = serde_json::to_vec(manifest).unwrap_or_default();
                } else if action_low.starts_with("delete") {
                    args.push("delete".to_string());
                } else {
                    args.push("get".to_string());
                }
                let target_ref = conn.resolve_target_ref();
                let kind_part = target_ref
                    .strip_prefix("crd:")
                    .and_then(|s| s.split('/').nth(1))
                    .unwrap_or(&target_ref);
                if stdin.is_empty() && is_safe_identifier_token(kind_part) {
                    args.push(kind_part.to_string());
                    if let Some(name) = arguments.get("name").and_then(|v| v.as_str()) {
                        if is_safe_identifier_token(name) {
                            args.push(name.to_string());
                        }
                    }
                }
                if let Some(ns) = arguments.get("namespace").and_then(|v| v.as_str()) {
                    if is_safe_identifier_token(ns) {
                        args.push("-n".to_string());
                        args.push(ns.to_string());
                    }
                }
                args.extend(["-o".to_string(), "json".to_string()]);
                self.execute_process(
                    "kubernetes",
                    ProcessRunnerRequest {
                        program: "kubectl".to_string(),
                        args,
                        stdin,
                        timeout_ms: 20_000,
                    },
                )
            }
            ConnectorProtocol::PackageRunner => {
                if let Some((url, method)) = cat.resolve_request_target(
                    &self.connector_id,
                    original_tool_name,
                    arguments,
                    env_url.as_deref(),
                ) {
                    return self.execute_http_target(&conn, &url, &method, arguments);
                }
                if !self.local_runner_enabled("EDSC_ENABLE_PACKAGE_RUNNER") {
                    return Err(format!(
                        "RUNNER_DISABLED: package connector '{}' requires EDSC_ENABLE_PACKAGE_RUNNER=1 (or HTTP bridge EDSC_CONNECTOR_{}_URL)",
                        self.connector_id, upper
                    ));
                }
                let piece_owned = conn.resolve_target_ref();
                let piece = piece_owned.as_str();
                let (program, mut args) = if let Some(pkg) = piece.strip_prefix("python:") {
                    ("uvx".to_string(), vec![pkg.to_string()])
                } else if let Some(pkg) = piece.strip_prefix("rust:") {
                    ("cargo".to_string(), vec![pkg.to_string()])
                } else if let Some(pkg) = piece.strip_prefix("dotnet:") {
                    ("dotnet".to_string(), vec![pkg.to_string()])
                } else if let Some(pkg) = piece.strip_prefix("php:") {
                    ("composer".to_string(), vec!["show".to_string(), "--format=json".to_string(), pkg.to_string()])
                } else {
                    let pkg = piece.strip_prefix("node:").unwrap_or(piece);
                    ("npx".to_string(), vec!["--yes".to_string(), "--".to_string(), pkg.to_string()])
                };
                if let Some(last) = args.last() {
                    if !is_safe_identifier_token(last) {
                        return Err(format!("INVALID_PACKAGE_NAME: '{}'", last));
                    }
                }
                args.extend(extract_string_args(arguments)?);
                self.execute_process(
                    "package_runner",
                    ProcessRunnerRequest {
                        program,
                        args,
                        stdin: extract_stdin_bytes(arguments),
                        timeout_ms: 30_000,
                    },
                )
            }
        }
    }
}

use crate::connectors::is_secret_env_key;
use crate::outbox::{DnsPinnedCurlTransport, EgressHttpTransport};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::time::Duration;

/// Configuration for an upstream MCP server
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpUpstreamConfig {
    pub name: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub env: Option<HashMap<String, String>>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub headers: Option<HashMap<String, String>>,
    #[serde(default)]
    pub always_expose: AlwaysExpose,
    #[serde(default)]
    pub cost_ledger: Option<String>,
    #[serde(default)]
    pub cost_per_call: Option<i128>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum AlwaysExpose {
    Bool(bool),
    List(Vec<String>),
}

impl Default for AlwaysExpose {
    fn default() -> Self {
        AlwaysExpose::Bool(false)
    }
}

/// A standard Model Context Protocol tool definition schema
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    #[serde(default, rename = "inputSchema")]
    pub input_schema: Value,
}

/// Abstract transport to an upstream MCP server
pub trait UpstreamTransport: std::fmt::Debug + Send + Sync {
    fn list_tools(&self) -> Result<Vec<ToolDefinition>, String>;
    fn call_tool(&self, original_tool_name: &str, arguments: &Value) -> Result<Value, String>;
}

pub type MockToolHandler = Box<dyn Fn(&Value) -> Result<Value, String> + Send + Sync>;

/// In-memory mock transport for deterministic testing and native high-speed tools
pub struct MockTransport {
    tools: Vec<ToolDefinition>,
    handlers: HashMap<String, MockToolHandler>,
}

impl std::fmt::Debug for MockTransport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MockTransport")
            .field("tools", &self.tools)
            .field("handler_keys", &self.handlers.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl MockTransport {
    pub fn new(tools: Vec<ToolDefinition>) -> Self {
        Self {
            tools,
            handlers: HashMap::new(),
        }
    }

    pub fn with_handler<F>(mut self, tool_name: &str, handler: F) -> Self
    where
        F: Fn(&Value) -> Result<Value, String> + Send + Sync + 'static,
    {
        self.handlers.insert(tool_name.to_string(), Box::new(handler));
        self
    }
}

impl UpstreamTransport for MockTransport {
    fn list_tools(&self) -> Result<Vec<ToolDefinition>, String> {
        Ok(self.tools.clone())
    }

    fn call_tool(&self, original_tool_name: &str, arguments: &Value) -> Result<Value, String> {
        if let Some(handler) = self.handlers.get(original_tool_name) {
            handler(arguments)
        } else {
            Ok(json!({
                "content": [{
                    "type": "text",
                    "text": format!("Mock executed {} successfully", original_tool_name)
                }],
                "echo_arguments": arguments
            }))
        }
    }
}

/// Live stdio process transport communicating JSON-RPC 2.0 with a local child process.
/// Strips control-plane secrets from inherited env, performs an MCP `initialize` handshake,
/// and enforces bounded per-request read timeouts.
#[derive(Debug)]
pub struct StdioProcessTransport {
    pub command: String,
    pub args: Vec<String>,
    pub env: HashMap<String, String>,
    pub timeout_ms: u64,
    process: Mutex<Option<ChildHandle>>,
}

#[derive(Debug)]
struct ChildHandle {
    child: Child,
    stdin: ChildStdin,
    resp_rx: mpsc::Receiver<Result<String, String>>,
    request_counter: u64,
    initialized: bool,
}

impl Drop for ChildHandle {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl StdioProcessTransport {
    pub fn new(command: String, args: Vec<String>, env: HashMap<String, String>) -> Self {
        Self {
            command,
            args,
            env,
            timeout_ms: 15_000,
            process: Mutex::new(None),
        }
    }

    pub fn with_timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = timeout_ms.clamp(100, 120_000);
        self
    }

    fn ensure_process(lock: &mut Option<ChildHandle>, command: &str, args: &[String], env: &HashMap<String, String>) -> Result<(), String> {
        if lock.is_none() {
            let mut cmd = Command::new(command);
            cmd.args(args);
            for (k, _) in std::env::vars() {
                if is_secret_env_key(&k) {
                    cmd.env_remove(&k);
                }
            }
            for (k, v) in env {
                cmd.env(k, interpolate_env_placeholders(v));
            }
            cmd.stdin(Stdio::piped());
            cmd.stdout(Stdio::piped());
            cmd.stderr(Stdio::null());

            let mut child = cmd.spawn().map_err(|e| {
                format!("Failed to spawn upstream MCP process '{}': {}", command, e)
            })?;
            let stdin = child.stdin.take().ok_or("Failed to capture child stdin")?;
            let stdout = child.stdout.take().ok_or("Failed to capture child stdout")?;
            let (tx, rx) = mpsc::channel();
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                let mut buf = String::new();
                loop {
                    buf.clear();
                    match reader.read_line(&mut buf) {
                        Ok(0) => {
                            let _ = tx.send(Err("Upstream MCP stdout closed (EOF)".to_string()));
                            break;
                        }
                        Ok(_) => {
                            if tx.send(Ok(buf.clone())).is_err() {
                                break;
                            }
                        }
                        Err(e) => {
                            let _ = tx.send(Err(format!("Upstream MCP stdout read error: {}", e)));
                            break;
                        }
                    }
                }
            });
            *lock = Some(ChildHandle {
                child,
                stdin,
                resp_rx: rx,
                request_counter: 1,
                initialized: false,
            });
        }
        Ok(())
    }

    fn send_rpc_locked(
        handle: &mut ChildHandle,
        method: &str,
        params: Value,
        timeout_ms: u64,
    ) -> Result<Result<Value, Value>, String> {
        handle.request_counter += 1;
        let req_id = handle.request_counter;
        let req = json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        });
        let mut line = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        line.push('\n');

        handle.stdin.write_all(line.as_bytes()).map_err(|e| e.to_string())?;
        handle.stdin.flush().map_err(|e| e.to_string())?;

        let timeout = Duration::from_millis(timeout_ms.clamp(100, 120_000));
        let resp_line = handle
            .resp_rx
            .recv_timeout(timeout)
            .map_err(|_| format!("Upstream stdio MCP timed out after {}ms on '{}'", timeout.as_millis(), method))??;
        let resp: Value = serde_json::from_str(&resp_line).map_err(|e| {
            format!("Failed to parse upstream response '{}': {}", resp_line.trim(), e)
        })?;
        if let Some(err) = resp.get("error") {
            return Ok(Err(err.clone()));
        }
        Ok(Ok(resp.get("result").cloned().unwrap_or(Value::Null)))
    }

    fn roundtrip(&self, method: &str, params: Value) -> Result<Value, String> {
        let mut lock = self.process.lock().map_err(|e| e.to_string())?;
        Self::ensure_process(&mut lock, &self.command, &self.args, &self.env)?;
        let handle = lock.as_mut().ok_or("Upstream process not available")?;
        if !handle.initialized {
            match Self::send_rpc_locked(
                handle,
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "edl-gateway", "version": "1.0.0" }
                }),
                self.timeout_ms,
            ) {
                Ok(Ok(_)) => {
                    let notif = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\",\"params\":{}}\n";
                    let _ = handle.stdin.write_all(notif.as_bytes());
                    let _ = handle.stdin.flush();
                    handle.initialized = true;
                }
                Ok(Err(err)) if err.get("code").and_then(|c| c.as_i64()) == Some(-32601) => {
                    // Minimal stdio servers that do not implement `initialize` can still answer tools/*.
                    handle.initialized = true;
                }
                Ok(Err(err)) => {
                    *lock = None;
                    return Err(format!("Upstream stdio MCP initialize failed: {}", err));
                }
                Err(e) => {
                    *lock = None;
                    return Err(e);
                }
            }
        }
        match Self::send_rpc_locked(handle, method, params, self.timeout_ms) {
            Ok(Ok(val)) => Ok(val),
            Ok(Err(err)) => Err(format!("Upstream MCP error: {}", err)),
            Err(e) => {
                *lock = None;
                Err(e)
            }
        }
    }
}

impl UpstreamTransport for StdioProcessTransport {
    fn list_tools(&self) -> Result<Vec<ToolDefinition>, String> {
        let res = self.roundtrip("tools/list", json!({}))?;
        let tools_val = res.get("tools").and_then(|v| v.as_array()).ok_or("Missing 'tools' array in response")?;
        let mut tools = Vec::new();
        for t in tools_val {
            let def: ToolDefinition = serde_json::from_value(t.clone())
                .map_err(|e| format!("Invalid ToolDefinition from upstream: {}", e))?;
            tools.push(def);
        }
        Ok(tools)
    }

    fn call_tool(&self, original_tool_name: &str, arguments: &Value) -> Result<Value, String> {
        self.roundtrip(
            "tools/call",
            json!({
                "name": original_tool_name,
                "arguments": arguments,
            }),
        )
    }
}

/// Interpolates `${ENV_VAR}` placeholders in configured upstream headers/env maps at request time
/// so raw credentials stay in process env rather than `mcp_upstreams.json`.
pub fn interpolate_env_placeholders(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after_brace = &rest[start + 2..];
        if let Some(end) = after_brace.find('}') {
            let var_name = after_brace[..end].trim();
            if !var_name.is_empty() {
                if let Ok(val) = std::env::var(var_name) {
                    out.push_str(val.trim());
                }
            }
            rest = &after_brace[end + 1..];
        } else {
            out.push_str(&rest[start..]);
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

/// Parses an HTTP JSON-RPC MCP response (`application/json` or Streamable-HTTP `text/event-stream`).
pub fn parse_mcp_jsonrpc_http_body(body: &str) -> Result<Value, crate::GatewayError> {
    parse_mcp_jsonrpc_http_body_inner(body).map_err(crate::GatewayError::Domain)
}

fn parse_mcp_jsonrpc_http_body_inner(body: &str) -> Result<Value, String> {
    let trimmed = body.trim();
    if trimmed.is_empty() {
        return Err("Empty HTTP response body from upstream MCP server".to_string());
    }
    if let Ok(val) = serde_json::from_str::<Value>(trimmed) {
        return Ok(val);
    }
    // Streamable-HTTP SSE framing (`event: message\ndata: {...}`).
    let mut last_json: Option<Value> = None;
    for line in trimmed.lines() {
        let l = line.trim();
        if let Some(data) = l.strip_prefix("data:") {
            let payload = data.trim();
            if !payload.is_empty() && payload != "[DONE]" {
                if let Ok(v) = serde_json::from_str::<Value>(payload) {
                    last_json = Some(v);
                }
            }
        }
    }
    last_json.ok_or_else(|| {
        let preview: String = trimmed.chars().take(160).collect();
        format!("Upstream MCP returned non-JSON/SSE payload: {}", preview)
    })
}

/// Remote HTTP / Streamable-HTTP JSON-RPC 2.0 MCP transport enforcing SSRF & DNS-pinning via
/// `DnsPinnedCurlTransport` and interpolating `${ENV_VAR}` header tokens at request time.
#[derive(Debug)]
pub struct HttpMcpTransport {
    pub url: String,
    pub headers: HashMap<String, String>,
    pub timeout_ms: u64,
    transport: DnsPinnedCurlTransport,
    request_counter: AtomicU64,
    initialized: AtomicBool,
    init_lock: Mutex<()>,
    session_id: RwLock<Option<String>>,
}

impl HttpMcpTransport {
    pub fn new(url: String, headers: HashMap<String, String>) -> Self {
        Self {
            url,
            headers,
            timeout_ms: 15_000,
            transport: DnsPinnedCurlTransport::new(false),
            request_counter: AtomicU64::new(1),
            initialized: AtomicBool::new(false),
            init_lock: Mutex::new(()),
            session_id: RwLock::new(None),
        }
    }

    pub fn with_trusted_endpoints(mut self, endpoints: Vec<String>) -> Self {
        self.transport = self.transport.with_trusted_endpoints(endpoints);
        self
    }

    fn build_headers(&self) -> Vec<(String, String)> {
        let mut hdrs = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            (
                "Accept".to_string(),
                "application/json, text/event-stream".to_string(),
            ),
        ];
        if let Ok(guard) = self.session_id.read() {
            if let Some(ref sid) = *guard {
                if !sid.is_empty() {
                    hdrs.push(("Mcp-Session-Id".to_string(), sid.clone()));
                }
            }
        }
        for (k, v) in &self.headers {
            let resolved = interpolate_env_placeholders(v);
            if !resolved.trim().is_empty() {
                hdrs.push((k.clone(), resolved));
            }
        }
        hdrs
    }

    fn roundtrip(&self, method: &str, params: Value) -> Result<Value, String> {
        let req_id = self.request_counter.fetch_add(1, Ordering::Relaxed);
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        }))
        .map_err(|e| e.to_string())?;
        let hdrs = self.build_headers();
        let (resp, resp_headers) = self
            .transport
            .execute_with_headers(&self.url, "POST", &hdrs, &body, self.timeout_ms)?;
        for (k, v) in resp_headers {
            if k.eq_ignore_ascii_case("mcp-session-id") {
                let clean = v.trim();
                if !clean.is_empty() && !clean.contains(['\r', '\n']) {
                    if let Ok(mut sid_guard) = self.session_id.write() {
                        *sid_guard = Some(clean.to_string());
                    }
                }
            }
        }
        if !(200..300).contains(&resp.status_code) {
            let preview: String = resp.body.chars().take(180).collect();
            return Err(format!(
                "Upstream HTTP MCP {} returned HTTP {}: {}",
                self.url, resp.status_code, preview
            ));
        }
        let parsed = parse_mcp_jsonrpc_http_body(&resp.body)?;
        if let Some(err) = parsed.get("error") {
            return Err(format!("Upstream HTTP MCP error: {}", err));
        }
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    }

    fn ensure_initialized(&self) {
        if self.initialized.load(Ordering::Acquire) {
            return;
        }
        let Ok(_guard) = self.init_lock.lock() else {
            return;
        };
        if self.initialized.load(Ordering::Acquire) {
            return;
        }
        // Latch initialized only on a successful handshake so transient failures retry.
        if self
            .roundtrip(
                "initialize",
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": { "name": "edl-gateway", "version": "1.0.0" }
                }),
            )
            .is_ok()
        {
            self.initialized.store(true, Ordering::Release);
        }
    }
}

impl UpstreamTransport for HttpMcpTransport {
    fn list_tools(&self) -> Result<Vec<ToolDefinition>, String> {
        self.ensure_initialized();
        let res = self.roundtrip("tools/list", json!({}))?;
        let tools_val = res
            .get("tools")
            .and_then(|v| v.as_array())
            .ok_or("Missing 'tools' array in remote HTTP MCP response")?;
        let mut tools = Vec::with_capacity(tools_val.len());
        for t in tools_val {
            let def: ToolDefinition = serde_json::from_value(t.clone())
                .map_err(|e| format!("Invalid ToolDefinition from HTTP MCP: {}", e))?;
            tools.push(def);
        }
        Ok(tools)
    }

    fn call_tool(&self, original_tool_name: &str, arguments: &Value) -> Result<Value, String> {
        self.ensure_initialized();
        self.roundtrip(
            "tools/call",
            json!({
                "name": original_tool_name,
                "arguments": arguments,
            }),
        )
    }
}

/// Metadata stored for an aggregated upstream tool
#[derive(Debug, Clone)]
pub struct NamespacedTool {
    pub upstream_name: String,
    pub original_tool_name: String,
    pub definition: ToolDefinition,
    pub cost_ledger: Option<String>,
    pub cost_per_call: Option<i128>,
}

/// Resolved lazy tool descriptor returned by a [`LazyCatalogProvider`] on demand.
#[derive(Debug, Clone)]
pub struct LazyResolvedTool {
    pub upstream_name: String,
    pub original_tool_name: String,
    pub config: McpUpstreamConfig,
    pub transport: Arc<dyn UpstreamTransport>,
    pub definition: ToolDefinition,
}

/// On-demand catalog provider backing [`McpMultiplexer`] so hundreds of thousands of connectors
/// stay out of RAM until matched by `mcp_tool_search` or called directly.
pub trait LazyCatalogProvider: Send + Sync + std::fmt::Debug {
    fn total_tools_count(&self) -> usize;
    fn search_tools(&self, query: &str, limit: usize) -> Vec<LazyResolvedTool>;
    fn resolve_tool(&self, upstream_name: &str, original_tool_name: &str) -> Option<LazyResolvedTool>;
}

/// Enterprise MCP Multiplexer
///
/// Aggregates tens of thousands of upstream MCP tools under clean namespaces,
/// enforces lazy-loading to keep agent context tokens below 3,000,
/// and delegates execution to upstream stdio, HTTP, or on-disk catalog transports.
#[derive(Debug)]
pub struct McpMultiplexer {
    pub namespace_separator: String,
    upstreams: RwLock<HashMap<String, Arc<dyn UpstreamTransport>>>,
    upstream_configs: RwLock<HashMap<String, McpUpstreamConfig>>,
    catalog: RwLock<HashMap<String, NamespacedTool>>,
    promoted_tools: RwLock<HashSet<String>>,
    lazy_catalog: RwLock<Option<Arc<dyn LazyCatalogProvider>>>,
    lazy_promoted_count: AtomicUsize,
}

impl Default for McpMultiplexer {
    fn default() -> Self {
        Self::new("__")
    }
}

impl McpMultiplexer {
    pub fn new(separator: &str) -> Self {
        Self {
            namespace_separator: separator.to_string(),
            upstreams: RwLock::new(HashMap::new()),
            upstream_configs: RwLock::new(HashMap::new()),
            catalog: RwLock::new(HashMap::new()),
            promoted_tools: RwLock::new(HashSet::new()),
            lazy_catalog: RwLock::new(None),
            lazy_promoted_count: AtomicUsize::new(0),
        }
    }

    /// Attaches a lazy on-disk/on-demand catalog provider in O(1) time without pre-allocating
    /// tool definitions in RAM, returning the indexed action count.
    pub fn set_lazy_catalog(&self, provider: Arc<dyn LazyCatalogProvider>) -> usize {
        let count = provider.total_tools_count();
        if let Ok(mut guard) = self.lazy_catalog.write() {
            *guard = Some(provider);
        }
        count
    }

    /// Registers an upstream MCP server with its config and transport
    pub fn register_upstream(
        &self,
        config: McpUpstreamConfig,
        transport: Arc<dyn UpstreamTransport>,
    ) -> Result<usize, crate::GatewayError> {
        self.register_upstreams_batch(std::iter::once((config, transport)))
    }

    /// Registers one or more upstream MCP servers in one lock acquisition pass.
    pub fn register_upstreams_batch<I>(&self, entries: I) -> Result<usize, crate::GatewayError>
    where
        I: IntoIterator<Item = (McpUpstreamConfig, Arc<dyn UpstreamTransport>)>,
    {
        self.register_upstreams_batch_inner(entries).map_err(crate::GatewayError::Domain)
    }

    fn register_upstreams_batch_inner<I>(&self, entries: I) -> Result<usize, String>
    where
        I: IntoIterator<Item = (McpUpstreamConfig, Arc<dyn UpstreamTransport>)>,
    {
        let mut collected = Vec::new();
        let mut total_hint = 0usize;
        for (config, transport) in entries {
            let tools = transport.list_tools()?;
            total_hint += tools.len();
            collected.push((config, transport, tools));
        }

        let mut catalog_lock = self.catalog.write().map_err(|e| e.to_string())?;
        let mut promoted_lock = self.promoted_tools.write().map_err(|e| e.to_string())?;
        let mut upstreams_lock = self.upstreams.write().map_err(|e| e.to_string())?;
        let mut configs_lock = self.upstream_configs.write().map_err(|e| e.to_string())?;
        catalog_lock.reserve(total_hint);
        upstreams_lock.reserve(collected.len());
        configs_lock.reserve(collected.len());

        let mut total = 0usize;
        for (config, transport, tools) in collected {
            let upstream_name = config.name.clone();
            for tool in tools {
                let namespaced_name =
                    format!("{}{}{}", upstream_name, self.namespace_separator, tool.name);
                let is_pre_exposed = match &config.always_expose {
                    AlwaysExpose::Bool(b) => *b,
                    AlwaysExpose::List(list) => list.contains(&tool.name),
                };
                if is_pre_exposed {
                    promoted_lock.insert(namespaced_name.clone());
                }
                catalog_lock.insert(
                    namespaced_name.clone(),
                    NamespacedTool {
                        upstream_name: upstream_name.clone(),
                        original_tool_name: tool.name.clone(),
                        definition: ToolDefinition {
                            name: namespaced_name,
                            description: format!("[{}] {}", upstream_name, tool.description),
                            input_schema: tool.input_schema,
                        },
                        cost_ledger: config.cost_ledger.clone(),
                        cost_per_call: config.cost_per_call,
                    },
                );
                total += 1;
            }
            upstreams_lock.insert(upstream_name.clone(), transport);
            configs_lock.insert(upstream_name, config);
        }
        Ok(total)
    }

    /// Returns the meta-tool `mcp_tool_search` definition
    pub fn tool_search_meta_definition(&self) -> ToolDefinition {
        ToolDefinition {
            name: "mcp_tool_search".to_string(),
            description: "Discovers and lazily exposes downstream MCP tools matching keywords from the aggregated enterprise catalog without filling LLM context.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "query": {
                        "type": "string",
                        "description": "Keywords, tool names, or service name (e.g. 'stripe charge', 'github pr', 'slack message')"
                    },
                    "limit": {
                        "type": "integer",
                        "description": "Maximum number of tools to promote (default: 5)"
                    }
                },
                "required": ["query"]
            }),
        }
    }

    /// Lists currently exposed (promoted) tools for the session
    pub fn list_exposed_tools(&self) -> Vec<ToolDefinition> {
        let catalog_lock = self.catalog.read().unwrap_or_else(|e| e.into_inner());
        let promoted_lock = self.promoted_tools.read().unwrap_or_else(|e| e.into_inner());

        let mut out = Vec::new();
        // Always include the tool search meta-tool
        out.push(self.tool_search_meta_definition());

        for name in promoted_lock.iter() {
            if let Some(tool) = catalog_lock.get(name) {
                out.push(tool.definition.clone());
            }
        }
        out
    }

    /// Lists currently exposed (promoted) tools, plus any session-local promoted names.
    pub fn list_exposed_tools_with_session(&self, extra_promoted: &HashSet<String>) -> Vec<ToolDefinition> {
        let catalog_lock = self.catalog.read().unwrap_or_else(|e| e.into_inner());
        let promoted_lock = self.promoted_tools.read().unwrap_or_else(|e| e.into_inner());

        let mut out = Vec::new();
        out.push(self.tool_search_meta_definition());
        let mut seen = HashSet::new();
        for name in promoted_lock.iter().chain(extra_promoted.iter()) {
            if seen.insert(name) {
                if let Some(tool) = catalog_lock.get(name) {
                    out.push(tool.definition.clone());
                }
            }
        }
        out
    }

    /// Searches the full catalog without mutating the global `promoted_tools` set (caches lazy
    /// tool definitions in `catalog` so callers can isolate promotion per session/actor).
    pub fn search_only(&self, query: &str, limit: Option<usize>) -> Vec<ToolDefinition> {
        self.search_internal(query, limit, false)
    }

    /// Searches the full catalog for tools matching query keywords, promoting them into active exposure
    pub fn search_and_promote(&self, query: &str, limit: Option<usize>) -> Vec<ToolDefinition> {
        self.search_internal(query, limit, true)
    }

    fn search_internal(&self, query: &str, limit: Option<usize>, promote_globally: bool) -> Vec<ToolDefinition> {
        let max_results = limit.unwrap_or(5).max(1);
        let q_tokens: Vec<String> = query
            .to_lowercase()
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();

        let mut matches = Vec::new();
        {
            let catalog_lock = self.catalog.read().unwrap_or_else(|e| e.into_inner());
            let mut local_hits: Vec<(usize, &String, &NamespacedTool)> = Vec::new();

            for (namespaced_name, tool) in catalog_lock.iter() {
                let haystack = format!(
                    "{} {} {}",
                    namespaced_name, tool.upstream_name, tool.definition.description
                )
                .to_lowercase();

                let match_count = q_tokens.iter().filter(|tok| haystack.contains(tok.as_str())).count();
                if q_tokens.is_empty() || match_count > 0 {
                    local_hits.push((match_count, namespaced_name, tool));
                }
            }
            local_hits.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)));
            let mut promoted_names = Vec::new();
            for (_, namespaced_name, tool) in local_hits.into_iter().take(max_results) {
                if promote_globally {
                    promoted_names.push(namespaced_name.clone());
                }
                matches.push(tool.definition.clone());
            }
            if !promoted_names.is_empty() {
                let mut promoted_lock = self.promoted_tools.write().unwrap_or_else(|e| e.into_inner());
                for name in promoted_names {
                    promoted_lock.insert(name);
                }
            }
        }

        if matches.len() < max_results {
            let provider = self
                .lazy_catalog
                .read()
                .ok()
                .and_then(|g| g.as_ref().cloned());
            if let Some(lazy) = provider {
                let remaining = max_results - matches.len();
                let lazy_hits = lazy.search_tools(query, remaining);
                if !lazy_hits.is_empty() {
                    let mut catalog_lock = self.catalog.write().unwrap_or_else(|e| e.into_inner());
                    let mut promoted_lock = self.promoted_tools.write().unwrap_or_else(|e| e.into_inner());
                    let mut upstreams_lock = self.upstreams.write().unwrap_or_else(|e| e.into_inner());
                    let mut configs_lock = self.upstream_configs.write().unwrap_or_else(|e| e.into_inner());
                    for item in lazy_hits {
                        if matches.len() >= max_results {
                            break;
                        }
                        let namespaced_name = format!(
                            "{}{}{}",
                            item.upstream_name, self.namespace_separator, item.original_tool_name
                        );
                        let def = ToolDefinition {
                            name: namespaced_name.clone(),
                            description: format!(
                                "[{}] {}",
                                item.upstream_name, item.definition.description
                            ),
                            input_schema: item.definition.input_schema,
                        };
                        if !catalog_lock.contains_key(&namespaced_name) {
                            catalog_lock.insert(
                                namespaced_name.clone(),
                                NamespacedTool {
                                    upstream_name: item.upstream_name.clone(),
                                    original_tool_name: item.original_tool_name,
                                    definition: def.clone(),
                                    cost_ledger: item.config.cost_ledger.clone(),
                                    cost_per_call: item.config.cost_per_call,
                                },
                            );
                            self.lazy_promoted_count.fetch_add(1, Ordering::Relaxed);
                        }
                        upstreams_lock.entry(item.upstream_name.clone()).or_insert(item.transport);
                        configs_lock.entry(item.upstream_name).or_insert(item.config);
                        if promote_globally {
                            promoted_lock.insert(namespaced_name);
                        }
                        if !matches.iter().any(|m| m.name == def.name) {
                            matches.push(def);
                        }
                    }
                }
            }
        }

        matches
    }

    /// Resolves the upstream server/connector name for a namespaced tool (in-memory or lazy).
    pub fn resolve_upstream_name(&self, namespaced_name: &str) -> Option<String> {
        if let Ok(catalog_lock) = self.catalog.read() {
            let tool = catalog_lock.get(namespaced_name).or_else(|| {
                let normalized = namespaced_name.replace(':', &self.namespace_separator);
                catalog_lock.get(&normalized)
            });
            if let Some(t) = tool {
                return Some(t.upstream_name.clone());
            }
        }
        self.resolve_lazy_by_namespaced(namespaced_name)
            .map(|l| l.upstream_name)
    }

    /// Lists names of all eagerly registered upstream servers.
    pub fn registered_upstream_names(&self) -> Vec<String> {
        self.upstream_configs
            .read()
            .map(|m| m.keys().cloned().collect())
            .unwrap_or_default()
    }

    fn resolve_lazy_by_namespaced(&self, namespaced_name: &str) -> Option<LazyResolvedTool> {
        let provider = self
            .lazy_catalog
            .read()
            .ok()
            .and_then(|g| g.as_ref().cloned())?;
        let normalized = namespaced_name.replace(':', &self.namespace_separator);
        let candidate = if namespaced_name.contains(&self.namespace_separator) {
            namespaced_name
        } else {
            &normalized
        };
        let (upstream, orig) = candidate.split_once(&self.namespace_separator)?;
        provider.resolve_tool(upstream, orig)
    }

    /// Dispatches a tool call to the matching upstream transport
    pub fn call_tool(&self, namespaced_name: &str, arguments: &Value) -> Result<Value, crate::GatewayError> {
        self.call_tool_inner(namespaced_name, arguments).map_err(crate::GatewayError::Domain)
    }

    fn call_tool_inner(&self, namespaced_name: &str, arguments: &Value) -> Result<Value, String> {
        if let Ok(catalog_lock) = self.catalog.read() {
            let tool = catalog_lock.get(namespaced_name).or_else(|| {
                let normalized = namespaced_name.replace(':', &self.namespace_separator);
                catalog_lock.get(&normalized)
            });
            if let Some(tool) = tool {
                let upstreams_lock = self.upstreams.read().map_err(|e| e.to_string())?;
                let transport = upstreams_lock
                    .get(&tool.upstream_name)
                    .ok_or_else(|| format!("Upstream transport '{}' not available", tool.upstream_name))?;
                return transport.call_tool(&tool.original_tool_name, arguments);
            }
        }

        if let Some(lazy_item) = self.resolve_lazy_by_namespaced(namespaced_name) {
            return lazy_item
                .transport
                .call_tool(&lazy_item.original_tool_name, arguments);
        }

        Err(format!("Tool '{}' not found in aggregated MCP catalog", namespaced_name))
    }

    /// Returns the declared financial cost for a tool call if configured
    pub fn get_tool_cost(&self, namespaced_name: &str) -> Option<(String, i128)> {
        let catalog_lock = self.catalog.read().ok()?;
        let tool = catalog_lock.get(namespaced_name).or_else(|| {
            let normalized = namespaced_name.replace(':', &self.namespace_separator);
            catalog_lock.get(&normalized)
        })?;

        match (&tool.cost_ledger, tool.cost_per_call) {
            (Some(ledger), Some(amount)) => Some((ledger.clone(), amount)),
            _ => None,
        }
    }

    /// Returns true when the catalog contains `namespaced_name` (exact or `:`-normalized).
    pub fn has_tool(&self, namespaced_name: &str) -> bool {
        let in_mem = self
            .catalog
            .read()
            .ok()
            .is_some_and(|cat| {
                cat.contains_key(namespaced_name)
                    || cat.contains_key(&namespaced_name.replace(':', &self.namespace_separator))
            });
        in_mem || self.resolve_lazy_by_namespaced(namespaced_name).is_some()
    }

    /// Loads stdio and remote HTTP MCP upstreams from `mcp_upstreams.json` content.
    /// Per-server registration failures are collected as warnings so healthy hubs stay online.
    pub fn from_upstreams_json(raw_json: &str) -> Result<(Self, Vec<String>), crate::GatewayError> {
        Self::from_upstreams_json_inner(raw_json).map_err(crate::GatewayError::Domain)
    }

    fn from_upstreams_json_inner(raw_json: &str) -> Result<(Self, Vec<String>), String> {
        let v: Value = serde_json::from_str(raw_json)
            .map_err(|e| format!("Failed to parse upstreams JSON: {}", e))?;
        let sep = v
            .get("namespace_separator")
            .and_then(|s| s.as_str())
            .unwrap_or("__");
        let multiplexer = Self::new(sep);
        let mut warnings = Vec::new();
        if let Some(servers) = v.get("servers").and_then(|s| s.as_array()) {
            for s in servers {
                let config: McpUpstreamConfig = match serde_json::from_value(s.clone()) {
                    Ok(c) => c,
                    Err(e) => {
                        warnings.push(format!("Invalid MCP upstream entry skipped: {}", e));
                        continue;
                    }
                };
                if let Some(ref cmd) = config.command {
                    let args = config.args.clone().unwrap_or_default();
                    let env = config.env.clone().unwrap_or_default();
                    let transport = Arc::new(StdioProcessTransport::new(cmd.clone(), args, env));
                    if let Err(e) = multiplexer.register_upstream(config.clone(), transport) {
                        warnings.push(format!("stdio MCP '{}' skipped: {}", config.name, e));
                    }
                } else if let Some(ref url) = config.url {
                    let headers = config.headers.clone().unwrap_or_default();
                    let transport = Arc::new(HttpMcpTransport::new(url.clone(), headers));
                    if let Err(e) = multiplexer.register_upstream(config.clone(), transport) {
                        warnings.push(format!("http MCP '{}' skipped: {}", config.name, e));
                    }
                } else {
                    warnings.push(format!(
                        "MCP upstream '{}' missing both 'command' and 'url'",
                        config.name
                    ));
                }
            }
        }
        Ok((multiplexer, warnings))
    }

    /// Total number of tools registered in the aggregated catalog (eager + lazy on-disk)
    pub fn total_tools_count(&self) -> usize {
        let eager = self.catalog.read().map(|c| c.len()).unwrap_or(0);
        let lazy = self
            .lazy_catalog
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|p| p.total_tools_count()))
            .unwrap_or(0);
        eager + lazy.saturating_sub(self.lazy_promoted_count.load(Ordering::Relaxed))
    }

    /// Number of tools currently exposed/promoted in the agent context
    pub fn promoted_tools_count(&self) -> usize {
        self.promoted_tools.read().map(|p| p.len()).unwrap_or(0)
    }
}

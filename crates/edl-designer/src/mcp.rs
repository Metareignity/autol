use crate::compiler::{CompileOptions, DesignerCompiler};
use crate::evolution::WorkflowSynthesizeRequest;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignerJsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignerJsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<DesignerJsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DesignerJsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Dedicated MCP JSON-RPC 2.0 server exposing **Designer-only** tools
/// (`.edl` checking, Monte Carlo simulation, formal proof verification, bundle compilation,
/// and evolution synthesis).
///
/// Strictly separated from the Runtime worker MCP server (`edl-gateway::McpServer`):
/// this server never mutates live kernel balances or claims live tasks.
#[derive(Debug, Clone, Default)]
pub struct DesignerMcpServer {
    pub workspace_name: String,
    pub default_edl_source: Option<String>,
    pub signing_key_id: Option<String>,
    pub signing_key: Option<SigningKey>,
}

impl DesignerMcpServer {
    pub fn new(workspace_name: impl Into<String>) -> Self {
        Self {
            workspace_name: workspace_name.into(),
            default_edl_source: None,
            signing_key_id: None,
            signing_key: None,
        }
    }

    pub fn with_default_edl(mut self, edl_source: impl Into<String>) -> Self {
        self.default_edl_source = Some(edl_source.into());
        self
    }

    pub fn with_signing_key(
        mut self,
        key_id: impl Into<String>,
        signing_key: SigningKey,
    ) -> Self {
        self.signing_key_id = Some(key_id.into());
        self.signing_key = Some(signing_key);
        self
    }

    pub fn list_tool_names() -> [&'static str; 5] {
        [
            "designer_check_edl",
            "designer_simulate_edl",
            "designer_prove_enterprise",
            "designer_compile_bundle",
            "designer_propose_evolution",
        ]
    }

    pub fn handle_request(&self, raw_json: &[u8]) -> Result<DesignerJsonRpcResponse, crate::DesignError> {
        let req: DesignerJsonRpcRequest = serde_json::from_slice(raw_json)
            .map_err(|e| crate::DesignError::InvalidInput(format!("Invalid MCP JSON-RPC payload: {}", e)))?;
        let id = req.id.clone().unwrap_or(Value::Null);

        match req.method.as_str() {
            "initialize" => Ok(Self::ok_response(
                id,
                json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": {
                        "tools": { "listChanged": false }
                    },
                    "serverInfo": {
                        "name": format!("autol-designer-mcp ({})", self.workspace_name),
                        "version": "1.0.0",
                        "boundary": "designer-only"
                    }
                }),
            )),
            "notifications/initialized" | "ping" => Ok(Self::ok_response(id, json!({}))),
            "tools/list" => Ok(Self::ok_response(id, json!({ "tools": Self::tool_definitions() }))),
            "tools/call" => {
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let args = req.params.get("arguments").cloned().unwrap_or_else(|| json!({}));
                self.dispatch_tool(id, tool_name, &args)
                    .map_err(crate::DesignError::InvalidInput)
            }
            other => Ok(Self::err_response(
                id,
                -32601,
                format!("Method not found on Designer MCP server: {}", other),
                None,
            )),
        }
    }

    fn dispatch_tool(
        &self,
        id: Value,
        tool_name: &str,
        args: &Value,
    ) -> Result<DesignerJsonRpcResponse, String> {
        match tool_name {
            "designer_check_edl" => {
                let source = match self.resolve_edl_arg(args, "edl_source") {
                    Ok(s) => s,
                    Err(resp_err) => return Ok(Self::err_response(id, -32602, resp_err, None)),
                };
                match DesignerCompiler::check_source(&source) {
                    Ok(rep) => Ok(Self::tool_ok(id, serde_json::to_value(rep).unwrap_or(Value::Null))),
                    Err(e) => Ok(Self::err_response(id, -32000, e.to_string(), None)),
                }
            }
            "designer_simulate_edl" => {
                let source = match self.resolve_edl_arg(args, "edl_source") {
                    Ok(s) => s,
                    Err(resp_err) => return Ok(Self::err_response(id, -32602, resp_err, None)),
                };
                let runs = args.get("runs").and_then(|v| v.as_u64()).unwrap_or(100) as usize;
                let horizon = args
                    .get("horizon_sec")
                    .and_then(|v| v.as_f64())
                    .unwrap_or(30.0);
                match DesignerCompiler::simulate_source(&source, runs, horizon) {
                    Ok(rep) => Ok(Self::tool_ok(id, serde_json::to_value(rep).unwrap_or(Value::Null))),
                    Err(e) => Ok(Self::err_response(id, -32000, e.to_string(), None)),
                }
            }
            "designer_prove_enterprise" => {
                let source = match self.resolve_edl_arg(args, "edl_source") {
                    Ok(s) => s,
                    Err(resp_err) => return Ok(Self::err_response(id, -32602, resp_err, None)),
                };
                let opts = CompileOptions {
                    strict_full_perfection: args
                        .get("strict_perfection")
                        .and_then(|v| v.as_bool())
                        .unwrap_or(false),
                    perfection_timelines: args
                        .get("timelines")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(50),
                    monte_carlo_runs: 0,
                    ..CompileOptions::default()
                };
                match DesignerCompiler::compile_bundle(&source, &opts) {
                    Ok(bundle) => Ok(Self::tool_ok(
                        id,
                        json!({
                            "enterprise_name": bundle.enterprise_name,
                            "bundle_hash": bundle.bundle_hash,
                            "topology_hash": bundle.topology_hash().unwrap_or_default(),
                            "proof": bundle.proof,
                        }),
                    )),
                    Err(e) => Ok(Self::err_response(id, -32000, e.to_string(), None)),
                }
            }
            "designer_compile_bundle" => {
                let source = match self.resolve_edl_arg(args, "edl_source") {
                    Ok(s) => s,
                    Err(resp_err) => return Ok(Self::err_response(id, -32602, resp_err, None)),
                };
                let opts = Self::parse_compile_options(args);
                let bundle_res = if let (Some(kid), Some(sk)) =
                    (self.signing_key_id.as_deref(), self.signing_key.as_ref())
                {
                    DesignerCompiler::compile_signed_bundle(&source, &opts, kid, sk)
                } else {
                    DesignerCompiler::compile_bundle(&source, &opts)
                };
                match bundle_res {
                    Ok(bundle) => Ok(Self::tool_ok(
                        id,
                        serde_json::to_value(bundle).unwrap_or(Value::Null),
                    )),
                    Err(e) => Ok(Self::err_response(id, -32000, e.to_string(), None)),
                }
            }
            "designer_propose_evolution" => {
                let current_edl = match self.resolve_edl_arg(args, "current_edl") {
                    Ok(s) => s,
                    Err(resp_err) => return Ok(Self::err_response(id, -32602, resp_err, None)),
                };
                let Some(actor_id) = args.get("actor_id").and_then(|v| v.as_str()) else {
                    return Ok(Self::err_response(
                        id,
                        -32602,
                        "Missing required parameter 'actor_id'".to_string(),
                        None,
                    ));
                };
                let Some(intent) = args.get("intent").and_then(|v| v.as_str()) else {
                    return Ok(Self::err_response(
                        id,
                        -32602,
                        "Missing required parameter 'intent'".to_string(),
                        None,
                    ));
                };
                let req = WorkflowSynthesizeRequest {
                    actor_id: actor_id.to_string(),
                    intent: intent.to_string(),
                    department: args
                        .get("department")
                        .and_then(|v| v.as_str())
                        .map(|s| s.to_string()),
                    edl_fragment: args.get("edl_fragment").and_then(|v| v.as_str()).map(str::to_string),
                    entity: args.get("entity").and_then(|v| v.as_str()).map(str::to_string),
                    new_states: args
                        .get("new_states")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                        .unwrap_or_default(),
                    new_ends: args
                        .get("new_ends")
                        .and_then(|v| v.as_array())
                        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
                        .unwrap_or_default(),
                };
                let opts = Self::parse_compile_options(args);
                match DesignerCompiler::propose_evolution(&current_edl, &req, &opts) {
                    Ok((proposal, merged_edl, canary, mut bundle)) => {
                        if let (Some(kid), Some(sk)) =
                            (self.signing_key_id.as_deref(), self.signing_key.as_ref())
                        {
                            if let Err(e) = bundle.sign_with_key(kid, sk) {
                                return Ok(Self::err_response(id, -32000, e.to_string(), None));
                            }
                        }
                        Ok(Self::tool_ok(
                            id,
                            json!({
                                "proposal": proposal,
                                "merged_edl": merged_edl,
                                "canary_report": canary,
                                "bundle": bundle,
                            }),
                        ))
                    }
                    Err(e) => Ok(Self::err_response(id, -32000, e.to_string(), None)),
                }
            }
            other => Ok(Self::err_response(
                id,
                -32601,
                format!("Unknown Designer MCP tool '{}'. Worker runtime tools are isolated on /mcp.", other),
                None,
            )),
        }
    }

    fn resolve_edl_arg(&self, args: &Value, field: &str) -> Result<String, String> {
        if let Some(s) = args.get(field).and_then(|v| v.as_str()) {
            if !s.trim().is_empty() {
                return Ok(s.to_string());
            }
        }
        if let Some(ref default_src) = self.default_edl_source {
            return Ok(default_src.clone());
        }
        Err(format!("Missing required EDL source parameter '{}'", field))
    }

    fn parse_compile_options(args: &Value) -> CompileOptions {
        CompileOptions {
            base_topology_hash: args
                .get("base_topology_hash")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
            created_at_sec: args
                .get("created_at_sec")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
            require_byzantine_liveness: args
                .get("require_byzantine_liveness")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            strict_full_perfection: args
                .get("strict_perfection")
                .and_then(|v| v.as_bool())
                .unwrap_or(false),
            perfection_timelines: args
                .get("timelines")
                .and_then(|v| v.as_u64())
                .unwrap_or(50),
            monte_carlo_runs: args
                .get("monte_carlo_runs")
                .and_then(|v| v.as_u64())
                .unwrap_or(100) as usize,
            ..CompileOptions::default()
        }
    }

    fn tool_definitions() -> Value {
        json!([
            {
                "name": "designer_check_edl",
                "description": "Parse, statically verify (5 passes), and link an .edl enterprise design.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_source": { "type": "string" }
                    },
                    "required": ["edl_source"]
                }
            },
            {
                "name": "designer_simulate_edl",
                "description": "Execute off-line Monte Carlo stochastic simulations of an .edl design.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_source": { "type": "string" },
                        "runs": { "type": "integer", "minimum": 1 },
                        "horizon_sec": { "type": "number" }
                    },
                    "required": ["edl_source"]
                }
            },
            {
                "name": "designer_prove_enterprise",
                "description": "Run algebraic P-invariant, BFS state-space, Byzantine liveness, and Perfection Gauntlet proofs.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_source": { "type": "string" },
                        "strict_perfection": { "type": "boolean" },
                        "timelines": { "type": "integer" }
                    },
                    "required": ["edl_source"]
                }
            },
            {
                "name": "designer_compile_bundle",
                "description": "Compile and seal a hash-addressed, proof-attested VerifiedEnterpriseBundle for runtime deployment.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_source": { "type": "string" },
                        "base_topology_hash": { "type": "string" },
                        "strict_perfection": { "type": "boolean" },
                        "created_at_sec": { "type": "integer" }
                    },
                    "required": ["edl_source"]
                }
            },
            {
                "name": "designer_propose_evolution",
                "description": "Graft the caller's EDL declarations into the design (typed, proven), canary-test it, and emit a VerifiedEnterpriseBundle. The intent is recorded as the rationale.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "current_edl": { "type": "string" },
                        "actor_id": { "type": "string" },
                        "intent": { "type": "string" },
                        "department": { "type": "string" },
                        "edl_fragment": { "type": "string" },
                        "entity": { "type": "string" },
                        "new_states": { "type": "array", "items": { "type": "string" } },
                        "base_topology_hash": { "type": "string" }
                    },
                    "required": ["current_edl", "actor_id", "intent", "edl_fragment"]
                }
            }
        ])
    }

    fn ok_response(id: Value, result: Value) -> DesignerJsonRpcResponse {
        DesignerJsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    fn tool_ok(id: Value, payload: Value) -> DesignerJsonRpcResponse {
        let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
        Self::ok_response(
            id,
            json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": payload
            }),
        )
    }

    fn err_response(
        id: Value,
        code: i32,
        message: String,
        data: Option<Value>,
    ) -> DesignerJsonRpcResponse {
        DesignerJsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(DesignerJsonRpcError {
                code,
                message,
                data,
            }),
        }
    }
}

use crate::capability::ActorCapabilityRegistry;
use crate::membrane::IngressSanitizer;
use crate::multiplexer::McpMultiplexer;
use crate::solvency::SolvencyGuard;
use edl_assurance::proof::{ExecutionProof, SingleActorProof};
use edl_ir::PlaceKind;
use edl_runtime::kernel::{LiveCloudKernel, TaskSubmission};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, RwLock};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct McpServer {
    pub kernel: Arc<RwLock<LiveCloudKernel>>,
    pub enterprise_name: String,
    pub multiplexer: Option<Arc<McpMultiplexer>>,
    pub capability_registry: Option<Arc<RwLock<ActorCapabilityRegistry>>>,
    pub solvency_guard: Option<Arc<SolvencyGuard>>,
    pub vendor_registry: Option<Arc<edl_compliance::VendorComplianceRegistry>>,
    pub caller_actor: Arc<RwLock<Option<String>>>,
    pub strict_caller_binding: bool,
    session_promoted_tools: Arc<RwLock<HashSet<String>>>,
}

impl McpServer {
    pub fn new(kernel: Arc<RwLock<LiveCloudKernel>>, enterprise_name: &str) -> Self {
        Self {
            kernel,
            enterprise_name: enterprise_name.to_string(),
            multiplexer: None,
            capability_registry: None,
            solvency_guard: None,
            vendor_registry: None,
            caller_actor: Arc::new(RwLock::new(None)),
            strict_caller_binding: false,
            session_promoted_tools: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    pub fn with_multiplexer(mut self, multiplexer: Arc<McpMultiplexer>) -> Self {
        self.multiplexer = Some(multiplexer);
        self
    }

    pub fn with_capabilities(mut self, registry: Arc<ActorCapabilityRegistry>) -> Self {
        self.capability_registry = Some(Arc::new(RwLock::new((*registry).clone())));
        self
    }

    pub fn with_shared_capabilities(mut self, registry: Arc<RwLock<ActorCapabilityRegistry>>) -> Self {
        self.capability_registry = Some(registry);
        self
    }

    pub fn with_solvency(mut self, guard: Arc<SolvencyGuard>) -> Self {
        self.solvency_guard = Some(guard);
        self
    }

    pub fn with_vendor_registry(
        mut self,
        registry: Arc<edl_compliance::VendorComplianceRegistry>,
    ) -> Self {
        self.vendor_registry = Some(registry);
        self
    }

    /// When enabled (production HTTP `/mcp`), `caller_actor` must be bound by authenticated JWT
    /// context and cannot be overridden or omitted via JSON-RPC `arguments.actor_name`.
    pub fn with_strict_caller_binding(mut self, strict: bool) -> Self {
        self.strict_caller_binding = strict;
        self
    }

    pub fn set_caller_actor(&self, actor_name: &str) {
        if let Ok(mut lock) = self.caller_actor.write() {
            *lock = Some(actor_name.to_string());
        }
    }

    /// Handles incoming MCP JSON-RPC 2.0 requests
    pub fn handle_request(&self, req_bytes: &[u8]) -> Result<JsonRpcResponse, crate::GatewayError> {
        self.handle_request_inner(req_bytes).map_err(crate::GatewayError::Domain)
    }

    fn handle_request_inner(&self, req_bytes: &[u8]) -> Result<JsonRpcResponse, String> {
        let req: JsonRpcRequest = serde_json::from_slice(req_bytes)
            .map_err(|e| format!("MCP_INVALID_JSONRPC_PAYLOAD: {}", e))?;

        let id = req.id.clone().unwrap_or(Value::Null);

        let result = match req.method.as_str() {
            "initialize" => self.handle_initialize(&req.params),
            "notifications/initialized" => Ok(json!({})),
            "ping" => Ok(json!({ "status": "pong" })),
            "tools/list" => self.handle_tools_list(),
            "tools/call" => self.handle_tools_call(&req.params),
            "resources/list" => self.handle_resources_list(),
            "resources/read" => self.handle_resources_read(&req.params),
            "prompts/list" => self.handle_prompts_list(),
            "prompts/get" => self.handle_prompts_get(&req.params),
            other => Err(JsonRpcError {
                code: -32601,
                message: format!("Method '{}' not found", other),
                data: None,
            }),
        };

        match result {
            Ok(res_val) => Ok(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: Some(res_val),
                error: None,
            }),
            Err(err) => Ok(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: None,
                error: Some(err),
            }),
        }
    }

    fn handle_initialize(&self, _params: &Value) -> Result<Value, JsonRpcError> {
        Ok(json!({
            "protocolVersion": "2024-11-05",
            "capabilities": {
                "tools": { "listChanged": false },
                "resources": { "subscribe": false, "listChanged": false },
                "prompts": { "listChanged": false }
            },
            "serverInfo": {
                "name": format!("autol-mcp-gateway-{}", self.enterprise_name),
                "version": "0.1.0"
            }
        }))
    }

    fn handle_tools_list(&self) -> Result<Value, JsonRpcError> {
        let mut tools = vec![
            json!({
                "name": "autol_claim_task",
                "description": "Claims the next available task from the enterprise Petri net queue matching the agent's role (e.g. software_engineer, security_engineer). Reserves it with a TTL lease lock.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "actor_name": { "type": "string", "description": "The declared EDL role (e.g. 'software_engineer', 'customer_success_rep')" },
                        "ttl_sec": { "type": "number", "description": "Optional task lease duration in seconds (default: 300s)" }
                    },
                    "required": ["actor_name"]
                }
            }),
            json!({
                "name": "autol_submit_task",
                "description": "Submits completed task output and execution proof back to the enterprise kernel, advancing the Petri net typestate and releasing the lease.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": { "type": "integer", "description": "The active lease task_id returned by autol_claim_task" },
                        "transition_id": { "type": "integer", "description": "The transition_id associated with the claim" },
                        "actor_name": { "type": "string", "description": "The role submitting the task" },
                        "passed": { "type": "boolean", "description": "True if task succeeded, false if error/escalation" },
                        "latency_sec": { "type": "number", "description": "Execution latency in seconds" },
                        "payload": { "type": "object", "description": "Structured output (diff, PR url, resolved ticket body)" },
                        "proof": { "type": "object", "description": "Optional cryptographic execution proof (GitCiProof, Passkey, DualControl)" }
                    },
                    "required": ["task_id", "transition_id", "actor_name", "passed", "payload"]
                }
            }),
            json!({
                "name": "autol_query_state",
                "description": "Queries real-time enterprise ledgers ($Treasury, $CloudInfra), queue depths (#Feature<BACKLOG>), and active task claims.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string", "enum": ["ledgers", "places", "registers", "pending_tasks", "all"] }
                    }
                }
            }),
            json!({
                "name": "autol_meter_fuel",
                "description": "Reports LLM token usage for this task session. Deducts the micro-cent API inference cost from $CloudInfra according to constitutional invariants.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "prompt_tokens": { "type": "integer", "description": "Number of input prompt tokens used" },
                        "completion_tokens": { "type": "integer", "description": "Number of output completion tokens used" },
                        "model_name": { "type": "string", "description": "Model identifier (e.g. 'claude-3-5-sonnet', 'gemini-1.5-pro')" }
                    },
                    "required": ["prompt_tokens", "completion_tokens", "model_name"]
                }
            }),
            json!({
                "name": "autol_request_dual_control",
                "description": "Submits a Maker task output to an adversarial Checker agent with opposing KPIs (e.g. Software Engineer -> Security Auditor).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "task_id": { "type": "integer" },
                        "checker_actor": { "type": "string" },
                        "maker_proof": { "type": "object" }
                    },
                    "required": ["task_id", "checker_actor", "maker_proof"]
                }
            }),
        ];

        // Apply caller actor capability filtering; under strict binding hide upstream tools when unbound.
        let current_caller = self.caller_actor.read().ok().and_then(|c| c.clone());
        // If upstream multiplexer is configured, append exposed + session-promoted upstream tools
        if let Some(ref mplex) = self.multiplexer {
            if !self.strict_caller_binding || current_caller.is_some() {
                let extra = self
                    .session_promoted_tools
                    .read()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                let upstream_tools = mplex.list_exposed_tools_with_session(&extra);
                for ut in upstream_tools {
                    tools.push(json!({
                        "name": ut.name,
                        "description": ut.description,
                        "inputSchema": ut.input_schema,
                    }));
                }
            }
        }

        let filtered_tools = if let (Some(ref reg_lock), Some(ref caller)) = (&self.capability_registry, current_caller) {
            let reg = reg_lock.read().unwrap_or_else(|e| e.into_inner());
            tools
                .into_iter()
                .filter(|t| {
                    let name = t.get("name").and_then(|v| v.as_str()).unwrap_or("");
                    reg.is_tool_allowed_for(caller, name)
                })
                .collect()
        } else {
            tools
        };

        Ok(json!({ "tools": filtered_tools }))
    }

    fn handle_tools_call(&self, params: &Value) -> Result<Value, JsonRpcError> {
        let tool_name = params.get("name").and_then(|v| v.as_str()).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing tool 'name' parameter".to_string(),
            data: None,
        })?;

        let args = params.get("arguments").cloned().unwrap_or(json!({}));

        let bound_actor = self.caller_actor.read().ok().and_then(|c| c.clone());
        let arg_actor = args
            .get("actor_name")
            .and_then(|v| v.as_str())
            .map(|s| s.trim_start_matches('*').to_string());

        // Determine acting actor: under strict caller binding, clients cannot spoof or override JWT actor.
        let actor = if self.strict_caller_binding {
            if let (Some(ref bound), Some(ref claimed)) = (&bound_actor, &arg_actor) {
                if claimed != bound {
                    return Err(JsonRpcError {
                        code: -32600,
                        message: format!(
                            "ACCESS_DENIED: actor_name '{}' does not match authenticated caller '{}'",
                            claimed, bound
                        ),
                        data: None,
                    });
                }
            }
            bound_actor
        } else {
            arg_actor.or(bound_actor)
        };

        // 1. Fail-closed RBAC Capability Check
        if let Some(ref reg_lock) = self.capability_registry {
            let is_local_bootstrap = !self.strict_caller_binding
                && matches!(tool_name, "autol_claim_task" | "mcp_tool_search");
            match &actor {
                Some(act) => {
                    let allowed = reg_lock
                        .read()
                        .unwrap_or_else(|e| e.into_inner())
                        .is_tool_allowed_for(act, tool_name);
                    if !allowed {
                        return Err(JsonRpcError {
                            code: -32600,
                            message: format!(
                                "ACCESS_DENIED: Tool '{}' is unauthorized for actor role '{}'",
                                tool_name, act
                            ),
                            data: None,
                        });
                    }
                }
                None if !is_local_bootstrap => {
                    return Err(JsonRpcError {
                        code: -32600,
                        message: format!(
                            "ACCESS_DENIED: Authenticated actor_name is required to invoke tool '{}'",
                            tool_name
                        ),
                        data: None,
                    });
                }
                None => {}
            }
        }

        // 2. Meta-tool: mcp_tool_search (session-scoped promotion; does not mutate global promoted_tools)
        if tool_name == "mcp_tool_search" {
            let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
            let limit = args.get("limit").and_then(|v| v.as_u64()).map(|u| u as usize);
            if let Some(ref mplex) = self.multiplexer {
                let found = mplex.search_only(query, limit);
                if let Ok(mut session_set) = self.session_promoted_tools.write() {
                    for t in &found {
                        session_set.insert(t.name.clone());
                    }
                }
                let text_lines: Vec<String> = found
                    .iter()
                    .map(|t| format!("- `{}`: {}", t.name, t.description))
                    .collect();
                let summary = if text_lines.is_empty() {
                    format!("No tools found in catalog matching query '{}'.", query)
                } else {
                    format!(
                        "Discovered and promoted {} tools into active session:\n{}",
                        found.len(),
                        text_lines.join("\n")
                    )
                };
                return Ok(json!({
                    "content": [{
                        "type": "text",
                        "text": summary
                    }],
                    "promoted_tools": found
                }));
            } else {
                return Err(JsonRpcError {
                    code: -32601,
                    message: "No upstream MCP multiplexer configured on this gateway".to_string(),
                    data: None,
                });
            }
        }

        // 3. Core Autol Orchestration Tools
        match tool_name {
            "autol_claim_task" => {
                if !self.strict_caller_binding {
                    if let Some(act) = args.get("actor_name").and_then(|v| v.as_str()) {
                        self.set_caller_actor(act.trim_start_matches('*'));
                    }
                }
                self.call_claim_task(&args)
            }
            "autol_submit_task" => self.call_submit_task(&args),
            "autol_query_state" => self.call_query_state(&args),
            "autol_meter_fuel" => self.call_meter_fuel(&args),
            "autol_request_dual_control" => self.call_request_dual_control(&args),
            other => {
                // 4. Multiplexed Upstream Tool Call
                if let Some(ref mplex) = self.multiplexer {
                    if let Some(ref vreg) = self.vendor_registry {
                        let upstream = mplex
                            .resolve_upstream_name(other)
                            .unwrap_or_else(|| other.to_string());
                        let now_unix = self
                            .kernel
                            .read()
                            .map(|k| k.clock_sec.max(0.0) as u64)
                            .unwrap_or(0);
                        vreg.check_egress(&upstream, &[], false, now_unix)
                            .map_err(|e| JsonRpcError {
                                code: -32600,
                                message: format!("VENDOR_COMPLIANCE_BLOCKED: {}", e),
                                data: None,
                            })?;
                    }
                    // Check solvency before dispatching
                    if let Some(ref solvency) = self.solvency_guard {
                        let tool_cost = mplex.get_tool_cost(other);
                        let spend_cap = actor.as_deref().and_then(|a| {
                            self.capability_registry.as_ref().and_then(|r| {
                                r.read().ok().and_then(|g| g.get_spend_cap(a).cloned())
                            })
                        });
                        let caller_name = actor.as_deref().unwrap_or("anonymous");
                        solvency
                            .check_and_deduct_tool_spend(
                                caller_name,
                                spend_cap.as_ref(),
                                tool_cost.as_ref(),
                                &self.kernel,
                            )
                            .map_err(|e| JsonRpcError {
                                code: -32002,
                                message: format!("SOLVENCY_VIOLATION: {}", e),
                                data: None,
                            })?;
                    }

                    // Forward to upstream transport
                    mplex.call_tool(other, &args).map_err(|e| JsonRpcError {
                        code: -32603,
                        message: format!("Upstream tool execution error on '{}': {}", other, e),
                        data: None,
                    })
                } else {
                    Err(JsonRpcError {
                        code: -32601,
                        message: format!("Unknown tool '{}'", other),
                        data: None,
                    })
                }
            }
        }
    }

    fn call_claim_task(&self, args: &Value) -> Result<Value, JsonRpcError> {
        let actor_name = args.get("actor_name").and_then(|v| v.as_str()).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing required argument 'actor_name'".to_string(),
            data: None,
        })?;

        let ttl = args.get("ttl_sec").and_then(|v| v.as_f64()).unwrap_or(300.0);

        let mut kernel = self.kernel.write().map_err(|e| JsonRpcError {
            code: -32000,
            message: format!("Kernel lock poisoned: {}", e),
            data: None,
        })?;

        let clean_actor = actor_name.trim_start_matches('*');

        match kernel.claim_task_with_ttl(clean_actor, ttl) {
            Ok(claim) => {
                let text_res = format!(
                    "TASK CLAIMED: Task #{} (Transition ID: {}) reserved for actor '{}'. Max spend USD: ${:.2}. Lease TTL: {}s.",
                    claim.task_id, claim.transition_id, claim.actor_name, claim.max_spend_usd, claim.ttl_sec
                );
                Ok(json!({
                    "content": [
                        { "type": "text", "text": text_res }
                    ],
                    "claim": claim
                }))
            }
            Err(e) => Ok(json!({
                "isError": true,
                "content": [
                    { "type": "text", "text": format!("TASK_CLAIM_UNAVAILABLE: {}", e) }
                ]
            })),
        }
    }

    fn call_submit_task(&self, args: &Value) -> Result<Value, JsonRpcError> {
        let task_id = args.get("task_id").and_then(|v| v.as_u64()).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing 'task_id'".to_string(),
            data: None,
        })?;
        let transition_id = args.get("transition_id").and_then(|v| v.as_u64()).map(|u| u as u32).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing 'transition_id'".to_string(),
            data: None,
        })?;
        let actor_name = args.get("actor_name").and_then(|v| v.as_str()).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing 'actor_name'".to_string(),
            data: None,
        })?;
        let passed = args.get("passed").and_then(|v| v.as_bool()).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing 'passed'".to_string(),
            data: None,
        })?;
        let latency_sec = args.get("latency_sec").and_then(|v| v.as_f64()).unwrap_or(1.0);
        let raw_payload = args.get("payload").cloned().unwrap_or(json!({}));

        // Ingress hygiene sanitization
        let sanitized_payload = IngressSanitizer::sanitize_json(&serde_json::to_vec(&raw_payload).unwrap_or_default())
            .map_err(|e| JsonRpcError {
                code: -32001,
                message: format!("Payload sanitization rejected: {}", e),
                data: None,
            })?;

        let proof: Option<ExecutionProof> = args
            .get("proof")
            .and_then(|p| serde_json::from_value(p.clone()).ok());

        let clean_actor = actor_name.trim_start_matches('*');

        let submission = TaskSubmission {
            task_id,
            transition_id,
            actor_name: clean_actor.to_string(),
            passed,
            latency_sec,
            payload: sanitized_payload,
            signature_hex: None,
            proof,
        };

        let mut kernel = self.kernel.write().map_err(|e| JsonRpcError {
            code: -32000,
            message: format!("Kernel lock poisoned: {}", e),
            data: None,
        })?;

        match kernel.submit_task(submission) {
            Ok(_) => {
                let checkpoint = kernel.compute_merkle_checkpoint();
                Ok(json!({
                    "content": [
                        {
                            "type": "text",
                            "text": format!(
                                "TASK SUBMITTED SUCCESSFULLY: Task #{} committed. Merkle State Root: {}.",
                                task_id, checkpoint.state_root_hash
                            )
                        }
                    ],
                    "state_root": checkpoint.state_root_hash,
                    "task_id": task_id
                }))
            }
            Err(e) => Ok(json!({
                "isError": true,
                "content": [
                    { "type": "text", "text": format!("TASK_SUBMISSION_REJECTED: {}", e) }
                ]
            })),
        }
    }

    fn call_query_state(&self, args: &Value) -> Result<Value, JsonRpcError> {
        let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("all");

        let kernel = self.kernel.read().map_err(|e| JsonRpcError {
            code: -32000,
            message: format!("Kernel lock poisoned: {}", e),
            data: None,
        })?;

        let mut ledgers = HashMap::new();
        let mut places = HashMap::new();

        for p in &kernel.net.places {
            match p.kind {
                PlaceKind::LinearLedger { balance, floor, .. } => {
                    ledgers.insert(p.name.clone(), json!({ "balance": balance, "floor": floor }));
                }
                PlaceKind::EntityQueue { count, .. } => {
                    places.insert(p.name.clone(), count);
                }
            }
        }

        let pending_tasks = kernel.list_pending_tasks();

        let state_val = match query {
            "ledgers" => json!({ "ledgers": ledgers }),
            "places" => json!({ "places": places }),
            "pending_tasks" => json!({ "pending_tasks": pending_tasks }),
            _ => json!({
                "ledgers": ledgers,
                "places": places,
                "pending_tasks_count": pending_tasks.len(),
                "pending_tasks": pending_tasks,
                "clock_sec": kernel.clock_sec,
                "total_capital": kernel.total_system_capital(),
            }),
        };

        Ok(json!({
            "content": [
                {
                    "type": "text",
                    "text": serde_json::to_string_pretty(&state_val).unwrap_or_default()
                }
            ],
            "state": state_val
        }))
    }

    fn call_meter_fuel(&self, args: &Value) -> Result<Value, JsonRpcError> {
        let prompt_tokens = args.get("prompt_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let completion_tokens = args.get("completion_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
        let model_name = args.get("model_name").and_then(|v| v.as_str()).unwrap_or("generic");

        // Token prices are declared (`@policy { token_usd_per_m_prompt, token_usd_per_m_completion }`),
        // never hard-coded: without them the estimate is 0 and the provider's invoice (cost
        // evidence) carries the real cost.
        let (rate_in, rate_out) = self
            .kernel
            .read()
            .map(|k| {
                (
                    k.net.policy_num("token_usd_per_m_prompt").unwrap_or(0.0),
                    k.net.policy_num("token_usd_per_m_completion").unwrap_or(0.0),
                )
            })
            .unwrap_or((0.0, 0.0));

        let cost_usd = (prompt_tokens as f64 * (rate_in / 1_000_000.0))
            + (completion_tokens as f64 * (rate_out / 1_000_000.0));

        let cost_cents = (cost_usd * 100.0).ceil() as i128;

        let mut kernel = self.kernel.write().map_err(|e| JsonRpcError {
            code: -32000,
            message: format!("Kernel lock poisoned: {}", e),
            data: None,
        })?;

        // Charged to the declared operating ledger (`role: operating`), if any.
        let mut deducted = false;
        let mut remaining_balance = 0;

        let cost_dollars = if cost_usd > 0.0 {
            cost_usd.ceil() as i128
        } else {
            0
        };
        let operating = kernel.net.ledger_with_role(edl_ast::LedgerRole::Operating);
        let ledger = kernel
            .net
            .places
            .iter()
            .find(|p| Some(&p.name) == operating.as_ref())
            .and_then(|p| match p.kind {
                PlaceKind::LinearLedger { balance, floor, .. } => Some((p.name.clone(), balance, floor)),
                PlaceKind::EntityQueue { .. } => None,
            });
        if let Some((name, balance, floor)) = ledger {
            if cost_dollars == 0 {
                remaining_balance = balance;
            } else {
                if (balance - cost_dollars) < floor {
                    return Ok(json!({
                        "isError": true,
                        "content": [
                            {
                                "type": "text",
                                "text": format!(
                                    "CONSTITUTIONAL_FUEL_EXHAUSTION: $CloudInfra balance (${}) cannot cover API cost (${:.4}) without breaching solvency floor (${})",
                                    balance, cost_usd, floor
                                )
                            }
                        ]
                    }));
                }
                // Journaled deduction (replayable, counted as operating burn in vitals).
                // Attributed to the variant the metered work serves: by task lease, else by actor.
                let attribution = args
                    .get("task_id")
                    .and_then(|v| v.as_u64())
                    .and_then(|id| kernel.attribution_for_task(id))
                    .or_else(|| args.get("actor_name").and_then(|v| v.as_str()).and_then(|a| kernel.attribution_for_actor(a)));
                remaining_balance = kernel
                    .charge_operating_cost_attributed(&name, cost_dollars, "llm_tokens", attribution.as_deref())
                    .map_err(|e| JsonRpcError { code: -32000, message: e.to_string(), data: None })?;
                deducted = true;
            }
        }

        let summary = format!(
            "FUEL METERED: {} prompt + {} completion tokens on model '{}'. Calculated cost: ${:.4}. Deducted from $CloudInfra: {}. Remaining: ${}.",
            prompt_tokens, completion_tokens, model_name, cost_usd, deducted, remaining_balance
        );

        Ok(json!({
            "content": [
                { "type": "text", "text": summary }
            ],
            "cost_usd": cost_usd,
            "cost_cents": cost_cents,
            "cloud_infra_remaining": remaining_balance,
            "deducted": deducted
        }))
    }

    fn call_request_dual_control(&self, args: &Value) -> Result<Value, JsonRpcError> {
        let task_id = args.get("task_id").and_then(|v| v.as_u64()).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing 'task_id'".to_string(),
            data: None,
        })?;
        let maker_actor = args
            .get("maker_actor")
            .and_then(|v| v.as_str())
            .map(|s| s.trim_start_matches('*').to_string())
            .or_else(|| self.caller_actor.read().ok().and_then(|c| c.clone()))
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Missing required 'maker_actor' (cannot fabricate maker identity)".to_string(),
                data: None,
            })?;
        let checker_actor = args
            .get("checker_actor")
            .and_then(|v| v.as_str())
            .map(|s| s.trim_start_matches('*').to_string())
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| JsonRpcError {
                code: -32602,
                message: "Missing 'checker_actor'".to_string(),
                data: None,
            })?;
        if maker_actor.eq_ignore_ascii_case(&checker_actor) {
            return Err(JsonRpcError {
                code: -32600,
                message: format!(
                    "SEPARATION_OF_DUTY_VIOLATION: maker_actor and checker_actor cannot both be '{}'",
                    maker_actor
                ),
                data: None,
            });
        }
        let maker_proof_val = args.get("maker_proof").cloned().ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing required 'maker_proof'".to_string(),
            data: None,
        })?;
        let maker_proof: SingleActorProof = serde_json::from_value(maker_proof_val).map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("Invalid maker_proof format: {}", e),
            data: None,
        })?;
        let checker_proof_val = args.get("checker_proof").cloned().ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing required 'checker_proof' (checker evidence is required; proofs are never fabricated)".to_string(),
            data: None,
        })?;
        let checker_proof: SingleActorProof = serde_json::from_value(checker_proof_val).map_err(|e| JsonRpcError {
            code: -32602,
            message: format!("Invalid checker_proof format: {}", e),
            data: None,
        })?;

        let dual_proof = ExecutionProof::AdversarialDualControl {
            maker_actor: maker_actor.clone(),
            maker_proof,
            checker_actor: checker_actor.clone(),
            checker_proof,
            opposing_kpi_pair: ("Velocity".to_string(), "Defect_Elimination".to_string()),
        };

        Ok(json!({
            "content": [
                {
                    "type": "text",
                    "text": format!(
                        "ADVERSARIAL DUAL-CONTROL PROOF BOUND: Task #{} Maker '{}' and Checker '{}' verified.",
                        task_id, maker_actor, checker_actor
                    )
                }
            ],
            "proof": dual_proof
        }))
    }

    fn handle_resources_list(&self) -> Result<Value, JsonRpcError> {
        let kernel = self.kernel.read().map_err(|e| JsonRpcError {
            code: -32000,
            message: format!("Kernel lock poisoned: {}", e),
            data: None,
        })?;

        let mut resources = Vec::new();
        for p in &kernel.net.places {
            let uri = match p.kind {
                PlaceKind::LinearLedger { .. } => format!("edl://ledgers/{}", p.name.trim_start_matches('$')),
                PlaceKind::EntityQueue { .. } => format!("edl://places/{}", p.name.replace('#', "").replace(['<', '>'], "/")),
            };
            resources.push(json!({
                "uri": uri,
                "name": p.name.clone(),
                "mimeType": "application/json"
            }));
        }

        resources.push(json!({
            "uri": "edl://constitution",
            "name": "Enterprise Constitution & Invariants",
            "mimeType": "text/markdown"
        }));

        Ok(json!({ "resources": resources }))
    }

    fn handle_resources_read(&self, params: &Value) -> Result<Value, JsonRpcError> {
        let uri = params.get("uri").and_then(|v| v.as_str()).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing 'uri' parameter".to_string(),
            data: None,
        })?;

        let kernel = self.kernel.read().map_err(|e| JsonRpcError {
            code: -32000,
            message: format!("Kernel lock poisoned: {}", e),
            data: None,
        })?;

        if uri == "edl://constitution" {
            let desc = format!(
                "# Constitution for {}\n- Treasury Minimum Floor Active: Daml Linear Resource Invariant.\n- Adversarial Dual Control Mandated for all Spends > $1,000.\n- SRE Outages & Critical CVEs physically trip Inhibitor Arcs freezing production deploys.",
                self.enterprise_name
            );
            return Ok(json!({
                "contents": [
                    { "uri": uri, "mimeType": "text/markdown", "text": desc }
                ]
            }));
        }

        for p in &kernel.net.places {
            let place_uri = match p.kind {
                PlaceKind::LinearLedger { .. } => format!("edl://ledgers/{}", p.name.trim_start_matches('$')),
                PlaceKind::EntityQueue { .. } => format!("edl://places/{}", p.name.replace('#', "").replace(['<', '>'], "/")),
            };
            if place_uri == uri {
                let data = match p.kind {
                    PlaceKind::LinearLedger { balance, floor, burn_rate_daily, .. } => json!({
                        "name": p.name,
                        "balance_usd": balance,
                        "solvency_floor": floor,
                        "burn_rate_daily": burn_rate_daily
                    }),
                    PlaceKind::EntityQueue { count, .. } => json!({
                        "name": p.name,
                        "token_count": count
                    }),
                };
                return Ok(json!({
                    "contents": [
                        { "uri": uri, "mimeType": "application/json", "text": serde_json::to_string(&data).unwrap_or_default() }
                    ]
                }));
            }
        }

        Err(JsonRpcError {
            code: -32002,
            message: format!("Resource '{}' not found", uri),
            data: None,
        })
    }

    fn handle_prompts_list(&self) -> Result<Value, JsonRpcError> {
        Ok(json!({
            "prompts": [
                {
                    "name": "software_engineer",
                    "description": "System role prompt for AI Coder. Primary KPI: Feature velocity, clean test passes.",
                    "arguments": [{ "name": "task_id", "description": "Task context ID", "required": false }]
                },
                {
                    "name": "security_engineer",
                    "description": "System role prompt for AI Security Auditor. Primary KPI: Zero CVEs, defect elimination, adversarial scrutiny.",
                    "arguments": [{ "name": "task_id", "description": "Task context ID", "required": false }]
                },
                {
                    "name": "customer_success_rep",
                    "description": "System role prompt for AI Support Representative. Primary KPI: High first-contact resolution, empathetic communication.",
                    "arguments": [{ "name": "ticket_id", "description": "Ticket ID", "required": false }]
                }
            ]
        }))
    }

    fn handle_prompts_get(&self, params: &Value) -> Result<Value, JsonRpcError> {
        let name = params.get("name").and_then(|v| v.as_str()).ok_or_else(|| JsonRpcError {
            code: -32602,
            message: "Missing prompt 'name'".to_string(),
            data: None,
        })?;

        let prompt_text = match name {
            "software_engineer" => "You are an autonomous Software Engineer at AutoCorpSaaS. Your primary KPI is Feature Velocity and test correctness. You write high-quality Rust/TypeScript, ensure unit tests pass, and submit code with reproducible Git CI hashes.",
            "security_engineer" => "You are the Chief Security Auditor at AutoCorpSaaS. You hold opposing KPIs to the Software Engineer. Your sole mission is Defect Elimination, CVE identification, and catching edge-case vulnerabilities. Never rubber-stamp approvals.",
            "customer_success_rep" => "You are an autonomous Customer Support Lead at AutoCorpSaaS. Your goal is rapid resolution of customer issues, searching product documentation, and escalating genuine platform bugs directly into the engineering backlog.",
            other => return Err(JsonRpcError {
                code: -32602,
                message: format!("Prompt '{}' not found", other),
                data: None,
            }),
        };

        Ok(json!({
            "description": format!("Constitutional prompt for {}", name),
            "messages": [
                {
                    "role": "system",
                    "content": { "type": "text", "text": prompt_text }
                }
            ]
        }))
    }
}

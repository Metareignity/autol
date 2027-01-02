#![forbid(unsafe_code)]

use super::blueprints::collect_connector_env_vars;
use super::{
    build_proof_card, company_brain_template, connect_external_tools, connector_to_edl,
    list_blueprints, list_mcp_presets, run_sandbox_replay, scaffold_enterprise,
    write_autol_workspace, write_scaffold_dir, EgressConnectorSpec, EnterpriseScaffoldSpec,
    IngressConnectorSpec, SandboxReplayRequest, UpstreamServerSpec,
};
use crate::bootstrap::{bootstrap_live_enterprise, parse_env_pairs};
use crate::world_sim::{run_high_fidelity_world_sim, WorldSimConfig};
use edl_designer::{DesignerJsonRpcRequest, DesignerJsonRpcResponse, DesignerMcpServer};
use edl_gateway::{
    dispatch_provision_json, global_connector_vault, set_global_connector_vault,
    AutonomousProvisioner, ConnectorCatalog, ConnectorVault, JsonRpcError, JsonRpcResponse,
};
use edl_parser::parse_edl;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// Unified Agent Control & Design MCP Server (`edsc agent-mcp`).
///
/// In `pure_designer` mode (recommended default for untrusted chat sessions), exposes strictly
/// pure design/verification tools (`designer_*`, grammar guide, blueprints, scaffold, connect,
/// MCP presets, and deterministic in-process `agent_sandbox_replay`) — never spawns daemons,
/// never writes signing keys, and never touches live connector vaults.
///
/// Catalog-dependent tools are dynamically hidden when `ConnectorCatalog::global()` is empty.
#[derive(Debug, Clone)]
pub struct AgentMcpServer {
    pub designer: DesignerMcpServer,
    pub edsc_binary: PathBuf,
    pub pure_designer: bool,
}

impl AgentMcpServer {
    pub fn new(workspace_name: impl Into<String>, edsc_binary: PathBuf) -> Self {
        Self {
            designer: DesignerMcpServer::new(workspace_name),
            edsc_binary,
            pure_designer: false,
        }
    }

    pub fn pure_designer(workspace_name: impl Into<String>, edsc_binary: PathBuf) -> Self {
        Self {
            designer: DesignerMcpServer::new(workspace_name),
            edsc_binary,
            pure_designer: true,
        }
    }

    pub fn with_pure_designer(mut self, pure_designer: bool) -> Self {
        self.pure_designer = pure_designer;
        self
    }

    pub fn with_designer(mut self, designer: DesignerMcpServer) -> Self {
        self.designer = designer;
        self
    }

    pub fn handle_request(&self, raw_json: &[u8]) -> Result<JsonRpcResponse, super::AgentScaffoldError> {
        self.handle_request_inner(raw_json)
            .map_err(super::AgentScaffoldError::InvalidInput)
    }

    fn handle_request_inner(&self, raw_json: &[u8]) -> Result<JsonRpcResponse, String> {
        let req: DesignerJsonRpcRequest = serde_json::from_slice(raw_json)
            .map_err(|e| format!("Invalid MCP JSON-RPC payload: {}", e))?;
        let id = req.id.clone().unwrap_or(Value::Null);

        match req.method.as_str() {
            "initialize" => Ok(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: Some(json!({
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": {
                        "name": "autol-agent-mcp",
                        "version": "1.0.0"
                    }
                })),
                error: None,
            }),
            "notifications/initialized" | "ping" => Ok(JsonRpcResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: Some(json!({})),
                error: None,
            }),
            "tools/list" => self.handle_tools_list(id),
            "tools/call" => {
                let tool_name = req
                    .params
                    .get("name")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                if tool_name.starts_with("designer_") {
                    return self.forward_designer(raw_json);
                }
                Ok(self.dispatch_agent_tool(id, tool_name, &args))
            }
            other => Ok(Self::err(
                id,
                -32601,
                format!("Method not found on Agent MCP server: {}", other),
            )),
        }
    }

    fn forward_designer(&self, raw_json: &[u8]) -> Result<JsonRpcResponse, String> {
        let resp: DesignerJsonRpcResponse = self.designer.handle_request(raw_json)?;
        Ok(JsonRpcResponse {
            jsonrpc: resp.jsonrpc,
            id: resp.id,
            result: resp.result,
            error: resp.error.map(|e| JsonRpcError {
                code: e.code,
                message: e.message,
                data: e.data,
            }),
        })
    }

    fn handle_tools_list(&self, id: Value) -> Result<JsonRpcResponse, String> {
        let list_req = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/list",
            "params": {}
        }))
        .map_err(|e| e.to_string())?;
        let d_resp = self.designer.handle_request(&list_req)?;
        let mut tools = d_resp
            .result
            .as_ref()
            .and_then(|r| r.get("tools"))
            .and_then(|t| t.as_array())
            .cloned()
            .unwrap_or_default();

        let extra: Vec<Value> = serde_json::from_value(Self::agent_tool_definitions(
            self.pure_designer,
            !ConnectorCatalog::global().is_empty(),
        ))
        .unwrap_or_default();
        tools.extend(extra);

        Ok(JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(json!({ "tools": tools })),
            error: None,
        })
    }

    fn dispatch_agent_tool(&self, id: Value, tool_name: &str, args: &Value) -> JsonRpcResponse {
        if self.pure_designer
            && matches!(
                tool_name,
                "agent_sim_world" | "agent_bootstrap_preflight" | "agent_provision_connector"
            )
        {
            return Self::err(
                id,
                -32601,
                format!(
                    "Tool '{}' is disabled in pure-designer mode (no subprocesses, key generation, or vault mutations allowed in untrusted chat MCP)",
                    tool_name
                ),
            );
        }
        match tool_name {
            "agent_grammar_guide" => Self::ok_tool(
                id,
                json!({
                    "syntax": "@enterprise Name { $ledger Vault<USD> { init: 25000, floor: 5000, burn_rate_daily: 100, role: operating } #entity Job { id: string } ~fsm #Job: [RECEIVED -> COMPLETED | ESCALATED | FAILED] end: [COMPLETED, FAILED] *ai Bot { driver: \"claude-3-7-sonnet\" allow_tools: [\"shopify:fulfill\"] ~dist { latency: LogNormal(1.0,0.2), pass: Beta(9.5,0.5), cost: Gamma(5.0,1.0) } } #Job<RECEIVED> -> *Bot spend: $Vault => 10 ok: -> #Job<COMPLETED> err: ?escalate -> #Job<ESCALATED> }",
                    "workspace_layout": "Use workspace_root to write isolated files under .autol/ (never overwrites root AGENTS.md, CLAUDE.md, or .mcp.json).",
                    "connectors": {
                        "ingress": "@ingress <any_lowercase_tool> \"<event>\" -> #<Entity><STATE> (HMAC from EDSC_WEBHOOK_SECRET_<TOOL>)",
                        "egress": "@egress #<Entity><STATE> -> <any_lowercase_tool> \"<action>\" { task_id: task_id } (endpoint from EDSC_CONNECTOR_<TOOL>_URL, auth from EDSC_CONNECTOR_<TOOL>_TOKEN)",
                        "mcp_1000_tools": "Add servers from agent_mcp_presets to .autol/mcp_upstreams.json with always_expose: false; run `edsc mcp <file.edl> --upstreams .autol/mcp_upstreams.json` so only `mcp_tool_search` occupies context."
                    },
                    "circuit_laws": [
                        "Every non-terminal state must exit or be listed in end: [...]",
                        "Every actor reaching an @egress state via ok:/err: must allow tool:action (E1703)",
                        "Any ledger with burn_rate_daily > 0 needs settle inflow or role: operating"
                    ]
                }),
            ),
            "agent_company_brain_template" => {
                let ent_name = args
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or("MyEnterprise");
                Self::ok_tool(
                    id,
                    json!({
                        "path": ".autol/company.md",
                        "content": company_brain_template(ent_name),
                    }),
                )
            }
            "agent_list_blueprints" => Self::ok_tool(
                id,
                json!({
                    "blueprints": list_blueprints()
                }),
            ),
            "agent_mcp_presets" => Self::ok_tool(
                id,
                json!({
                    "always_expose_default": false,
                    "presets": list_mcp_presets()
                }),
            ),
            "agent_sandbox_replay" => {
                let req: SandboxReplayRequest = match serde_json::from_value(args.clone()) {
                    Ok(r) => r,
                    Err(e) => return Self::err(id, -32602, format!("Invalid sandbox replay args: {}", e)),
                };
                match run_sandbox_replay(&req) {
                    Ok(receipt) => Self::ok_tool(id, serde_json::to_value(receipt).unwrap_or(Value::Null)),
                    Err(e) => Self::err(id, -32000, e.to_string()),
                }
            }
            "agent_export_proof_card" => {
                let req: SandboxReplayRequest = match serde_json::from_value(args.clone()) {
                    Ok(r) => r,
                    Err(e) => return Self::err(id, -32602, format!("Invalid proof-card args: {}", e)),
                };
                match build_proof_card(&req) {
                    Ok(card) => {
                        let mut payload = serde_json::to_value(&card).unwrap_or(Value::Null);
                        if let Some(root) = args.get("workspace_root").and_then(|v| v.as_str()) {
                            let proof_dir = Path::new(root).join(".autol").join("proof");
                            if let Err(e) = std::fs::create_dir_all(&proof_dir) {
                                return Self::err(id, -32000, e.to_string());
                            }
                            let md_path = proof_dir.join("proof_card.md");
                            let json_path = proof_dir.join("proof_card.json");
                            let json_bytes = serde_json::to_string_pretty(&card).unwrap_or_default();
                            if let Err(e) = std::fs::write(&md_path, &card.markdown)
                                .and_then(|()| std::fs::write(&json_path, json_bytes))
                            {
                                return Self::err(id, -32000, e.to_string());
                            }
                            if let Some(obj) = payload.as_object_mut() {
                                obj.insert("markdown_path".to_string(), json!(md_path));
                                obj.insert("json_path".to_string(), json!(json_path));
                            }
                        }
                        Self::ok_tool(id, payload)
                    }
                    Err(e) => Self::err(id, -32000, e.to_string()),
                }
            }
            "agent_scaffold_enterprise" => {
                let spec: EnterpriseScaffoldSpec = match serde_json::from_value(args.clone()) {
                    Ok(s) => s,
                    Err(e) => return Self::err(id, -32602, format!("Invalid scaffold spec: {}", e)),
                };
                match scaffold_enterprise(&spec) {
                    Ok(bundle) => {
                        let mut payload = serde_json::to_value(&bundle).unwrap_or(Value::Null);
                        if let Some(root) = args.get("workspace_root").and_then(|v| v.as_str()) {
                            match write_autol_workspace(Path::new(root), &bundle) {
                                Ok(paths) => {
                                    if let Some(obj) = payload.as_object_mut() {
                                        obj.insert(
                                            "workspace_paths".to_string(),
                                            serde_json::to_value(paths).unwrap_or(Value::Null),
                                        );
                                    }
                                }
                                Err(e) => return Self::err(id, -32000, e.to_string()),
                            }
                        } else if let Some(dir) = args.get("output_dir").and_then(|v| v.as_str()) {
                            let out = Path::new(dir);
                            if let Err(e) = write_scaffold_dir(out, &bundle) {
                                return Self::err(id, -32000, e.to_string());
                            }
                        }
                        Self::ok_tool(id, payload)
                    }
                    Err(e) => Self::err(id, -32000, e.to_string()),
                }
            }
            "agent_connect_tools" => {
                let edl = match args.get("edl_source").and_then(|v| v.as_str()) {
                    Some(s) => s,
                    None => return Self::err(id, -32602, "Missing edl_source".to_string()),
                };
                let upstreams_raw = args.get("mcp_upstreams_json").and_then(|v| v.as_str());
                let ingress: Vec<IngressConnectorSpec> = args
                    .get("add_ingress")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let egress: Vec<EgressConnectorSpec> = args
                    .get("add_egress")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                let upstreams: Vec<UpstreamServerSpec> = args
                    .get("add_upstreams")
                    .and_then(|v| serde_json::from_value(v.clone()).ok())
                    .unwrap_or_default();
                match connect_external_tools(edl, upstreams_raw, &ingress, &egress, &upstreams) {
                    Ok((updated_edl, updated_upstreams, env_vars)) => Self::ok_tool(
                        id,
                        json!({
                            "edl_source": updated_edl,
                            "mcp_upstreams_json": updated_upstreams,
                            "required_env_vars": env_vars,
                        }),
                    ),
                    Err(e) => Self::err(id, -32000, e.to_string()),
                }
            }
            "agent_sim_world" => {
                let Some(edl_path) = args.get("edl_path").and_then(|v| v.as_str()) else {
                    return Self::err(id, -32602, "Missing edl_path".to_string());
                };
                let seed = args.get("seed").and_then(|v| v.as_u64()).unwrap_or(42);
                let work_root = args
                    .get("work_root")
                    .and_then(|v| v.as_str())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| std::env::temp_dir().join(format!("edsc-agent-sim-{}", seed)));
                let _ = std::fs::remove_dir_all(&work_root);
                let mut cfg =
                    WorldSimConfig::new(PathBuf::from(edl_path), self.edsc_binary.clone(), work_root.clone());
                cfg.seed = seed;
                if let Some(c) = args.get("customers").and_then(|v| v.as_u64()) {
                    cfg.customers = c as u32;
                }
                if let Some(n) = args.get("events_per_route").and_then(|v| v.as_u64()) {
                    cfg.events_per_route = n as u32;
                }
                cfg.crash_and_recover = args
                    .get("crash_and_recover")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(true);

                match run_high_fidelity_world_sim(cfg) {
                    Ok(report) => {
                        let _ = std::fs::remove_dir_all(&work_root);
                        Self::ok_tool(id, serde_json::to_value(report).unwrap_or(Value::Null))
                    }
                    Err(e) => {
                        let _ = std::fs::remove_dir_all(&work_root);
                        Self::err(id, -32000, e.to_string())
                    }
                }
            }
            "agent_bootstrap_preflight" => {
                let Some(edl_path) = args.get("edl_path").and_then(|v| v.as_str()) else {
                    return Self::err(id, -32602, "Missing edl_path".to_string());
                };
                let data_dir = args
                    .get("data_dir")
                    .and_then(|v| v.as_str())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("data/live"));
                let founder_sub = args
                    .get("founder_sub")
                    .and_then(|v| v.as_str())
                    .unwrap_or("founder-steward");
                let force = args.get("force").and_then(|v| v.as_bool()).unwrap_or(false);
                match bootstrap_live_enterprise(Path::new(edl_path), &data_dir, founder_sub, force) {
                    Ok(art) => {
                        let env_text = std::fs::read_to_string(&art.env_file_path).unwrap_or_default();
                        let parsed_env: BTreeMap<String, String> = parse_env_pairs(&env_text)
                            .unwrap_or_default()
                            .into_iter()
                            .collect();
                        let src = std::fs::read_to_string(edl_path).unwrap_or_default();
                        let missing_connectors = parse_edl(&src)
                            .ok()
                            .map(|ast| {
                                let ing: Vec<_> = ast
                                    .ingress
                                    .iter()
                                    .map(|r| IngressConnectorSpec {
                                        tool: r.tool.clone(),
                                        event: r.event.clone(),
                                        entity: "X".to_string(),
                                        state: "Y".to_string(),
                                    })
                                    .collect();
                                let eg: Vec<_> = ast
                                    .egress
                                    .iter()
                                    .map(|e| EgressConnectorSpec {
                                        entity: e.state.entity.clone(),
                                        state: e.state.state.clone(),
                                        tool: e.tool.clone(),
                                        action: e.action.clone(),
                                    })
                                    .collect();
                                collect_connector_env_vars(&ing, &eg, &[])
                                    .into_iter()
                                    .filter(|k| {
                                        !parsed_env.contains_key(k)
                                            && std::env::var(k).ok().is_none_or(|v| v.trim().is_empty())
                                    })
                                    .collect::<Vec<_>>()
                            })
                            .unwrap_or_default();
                        Self::ok_tool(
                            id,
                            json!({
                                "enterprise_name": art.enterprise_name,
                                "data_dir": art.data_dir,
                                "env_file": art.env_file_path,
                                "founder_pub_hex": art.founder_verifying_key_hex,
                                "missing_connector_env_vars": missing_connectors,
                            }),
                        )
                    }
                    Err(e) => Self::err(id, -32000, e.to_string()),
                }
            }
            "agent_search_connectors" => {
                let cat = ConnectorCatalog::global();
                if cat.is_empty() {
                    return Self::err(
                        id,
                        -32000,
                        "No external connector catalog is mounted (EDSC_CONNECTORS_CATALOG unset). Use agent_mcp_presets for open MCP servers.".to_string(),
                    );
                }
                if let Some(tool_id) = args.get("tool").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    match cat.get(tool_id) {
                        Some(conn) => Self::ok_tool(id, serde_json::to_value(conn.as_ref()).unwrap_or(Value::Null)),
                        None => Self::err(id, -32000, format!("Connector '{}' not found in catalog", tool_id)),
                    }
                } else {
                    let query = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
                    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(15) as usize;
                    let hits = cat.search(query, limit);
                    Self::ok_tool(
                        id,
                        json!({
                            "total_connectors": cat.len(),
                            "total_actions": cat.total_actions_count(),
                            "total_triggers": cat.total_triggers_count(),
                            "hits": hits,
                        }),
                    )
                }
            }
            "agent_export_connector_edl" => {
                let Some(tool_id) = args.get("tool").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) else {
                    return Self::err(id, -32602, "Missing tool parameter".to_string());
                };
                let Some(conn) = ConnectorCatalog::global().get(tool_id) else {
                    return Self::err(id, -32000, format!("Connector '{}' not found in catalog", tool_id));
                };
                match connector_to_edl(conn.as_ref()) {
                    Ok(edl_source) => Self::ok_tool(
                        id,
                        json!({
                            "connector_id": conn.id,
                            "display_name": conn.display_name,
                            "edl_source": edl_source,
                        }),
                    ),
                    Err(e) => Self::err(id, -32000, e.to_string()),
                }
            }
            "agent_onboarding_plan" => {
                let Some(tool_id) = args
                    .get("tool_id")
                    .or_else(|| args.get("tool"))
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Self::err(id, -32602, "Missing tool_id parameter".to_string());
                };
                let vault = match Self::resolve_vault(args, false) {
                    Ok(v) => v,
                    Err(e) => return Self::err(id, -32000, e),
                };
                let prov = AutonomousProvisioner::new(vault);
                let plan = prov.plan_onboarding(tool_id);
                Self::ok_tool(id, serde_json::to_value(&plan).unwrap_or(Value::Null))
            }
            "agent_provision_connector" => {
                let vault = match Self::resolve_vault(args, true) {
                    Ok(v) => v,
                    Err(e) => return Self::err(id, -32000, e),
                };
                match dispatch_provision_json(vault, args, None, 0) {
                    Ok(report) => Self::ok_tool(id, serde_json::to_value(&report).unwrap_or(Value::Null)),
                    Err(e) => Self::err(id, -32000, e.to_string()),
                }
            }
            unknown => Self::err(id, -32601, format!("Unknown Agent MCP tool: {}", unknown)),
        }
    }

    fn agent_tool_definitions(pure_designer: bool, has_catalog: bool) -> Value {
        let mut defs = vec![
            json!({
                "name": "agent_grammar_guide",
                "description": "Returns a compact EDL + unlimited @ingress/@egress + lazy MCP cheat-sheet (~2KB) without reading large example files.",
                "inputSchema": { "type": "object", "properties": {} }
            }),
            json!({
                "name": "agent_company_brain_template",
                "description": "Returns the universal .autol/company.md Company Brain template (offer, ICP, pricing, voice, hard bans, validation gate, lessons).",
                "inputSchema": {
                    "type": "object",
                    "properties": { "name": { "type": "string" } }
                }
            }),
            json!({
                "name": "agent_list_blueprints",
                "description": "Lists built-in multi-role autonomous company blueprints (support_pod, lead_agency, micro_saas, content_desk) and starter presets.",
                "inputSchema": { "type": "object", "properties": {} }
            }),
            json!({
                "name": "agent_mcp_presets",
                "description": "Returns standard open MCP server templates (filesystem, github, stripe, slack, postgres, linear, email_smtp) with always_expose: false.",
                "inputSchema": { "type": "object", "properties": {} }
            }),
            json!({
                "name": "agent_sandbox_replay",
                "description": "Runs zero-secret, zero-network deterministic sandbox replay (parse, check, Monte Carlo, in-memory LiveCloudKernel transitions) and returns a SHA-256 receipt.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_source": { "type": "string" },
                        "edl_path": { "type": "string" },
                        "runs": { "type": "integer" },
                        "horizon_sec": { "type": "number" },
                        "seed": { "type": "integer" },
                        "mock_events": { "type": "integer" }
                    }
                }
            }),
            json!({
                "name": "agent_export_proof_card",
                "description": "Generates a shareable, secret-free Proof Card (JSON + Markdown) from deterministic sandbox replay; optionally writes to .autol/proof/.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_source": { "type": "string" },
                        "edl_path": { "type": "string" },
                        "workspace_root": { "type": "string" },
                        "runs": { "type": "integer" },
                        "horizon_sec": { "type": "number" },
                        "seed": { "type": "integer" },
                        "mock_events": { "type": "integer" }
                    }
                }
            }),
            json!({
                "name": "agent_scaffold_enterprise",
                "description": "Scaffolds a compiled, circuit-safe .edl, lazy mcp_upstreams.json (always_expose: false), and required env checklist. Prefer workspace_root to isolate inside .autol/.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "preset": {
                            "type": "string",
                            "enum": ["foundry_funnel", "universal_coldstart", "support_pod", "lead_agency", "micro_saas", "content_desk", "saas", "ecommerce", "agency", "custom"]
                        },
                        "currency": { "type": "string" },
                        "initial_capital": { "type": "integer" },
                        "floor": { "type": "integer" },
                        "burn_rate_daily": { "type": "integer" },
                        "workspace_root": { "type": "string" },
                        "output_dir": { "type": "string" },
                        "ingress": { "type": "array" },
                        "egress": { "type": "array" },
                        "upstreams": { "type": "array" }
                    },
                    "required": ["name"]
                }
            }),
            json!({
                "name": "agent_connect_tools",
                "description": "Attaches arbitrary @ingress webhooks, arbitrary @egress connectors (+ allow_tools permissions), and lazy MCP upstreams (mcp_tool_search).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_source": { "type": "string" },
                        "mcp_upstreams_json": { "type": "string" },
                        "add_ingress": { "type": "array" },
                        "add_egress": { "type": "array" },
                        "add_upstreams": { "type": "array" }
                    },
                    "required": ["edl_source"]
                }
            }),
        ];

        if !pure_designer {
            defs.push(json!({
                "name": "agent_sim_world",
                "description": "Runs end-to-end black-box simulation against a real --production daemon with fault-injected SaaS mocks and SIGKILL WAL recovery.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_path": { "type": "string" },
                        "customers": { "type": "integer" },
                        "events_per_route": { "type": "integer" },
                        "crash_and_recover": { "type": "boolean" },
                        "seed": { "type": "integer" }
                    },
                    "required": ["edl_path"]
                }
            }));
            defs.push(json!({
                "name": "agent_bootstrap_preflight",
                "description": "Generates Ed25519/OIDC/webhook secrets (edsc bootstrap) and lists any missing connector URLs/tokens.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "edl_path": { "type": "string" },
                        "data_dir": { "type": "string" },
                        "founder_sub": { "type": "string" },
                        "force": { "type": "boolean" }
                    },
                    "required": ["edl_path"]
                }
            }));
        }

        if has_catalog {
            defs.push(json!({
                "name": "agent_search_connectors",
                "description": "Searches the mounted external connector catalog (EDSC_CONNECTORS_CATALOG) in O(1) context (or inspects a single tool ID).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "query": { "type": "string" },
                        "tool": { "type": "string" },
                        "limit": { "type": "integer" }
                    }
                }
            }));
            defs.push(json!({
                "name": "agent_export_connector_edl",
                "description": "Converts any connector from ConnectorCatalog into a verified, circuit-safe standalone .edl workflow.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool": { "type": "string" }
                    },
                    "required": ["tool"]
                }
            }));
            defs.push(json!({
                "name": "agent_onboarding_plan",
                "description": "Inspects the optimal 0/1/2-click onboarding path for any connector in ConnectorCatalog (local runtime, RFC 7591 DCR, OAuth Broker PKCE, AWS STS SigV4, or Supervised Browser Co-Pilot).",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool_id": { "type": "string" },
                        "vault_dir": { "type": "string" }
                    },
                    "required": ["tool_id"]
                }
            }));
            if !pure_designer {
                defs.push(json!({
                    "name": "agent_provision_connector",
                    "description": "Zero-human & 1-click connector onboarding into KMS-encrypted ConnectorVault. Supports connect_auto, dcr_rfc7591, webhook_auto, root_anchor, self_hosted, register_oauth_broker, oauth_pkce_start, oauth_pkce_complete, aws_sts_assume_role, browser_copilot_start, browser_copilot_complete, and credentials.",
                    "inputSchema": {
                        "type": "object",
                        "properties": {
                            "mode": { "type": "string", "enum": ["connect_auto", "dcr_rfc7591", "webhook_auto", "root_anchor", "self_hosted", "register_oauth_broker", "oauth_pkce_start", "oauth_pkce_complete", "aws_sts_assume_role", "browser_copilot_start", "browser_copilot_complete", "credentials"] },
                            "tool_id": { "type": "string" },
                            "base_url": { "type": "string" },
                            "vault_dir": { "type": "string" },
                            "allow_trusted_internal": { "type": "boolean" }
                        },
                        "required": ["mode"]
                    }
                }));
            }
        }

        Value::Array(defs)
    }

    fn resolve_vault(args: &Value, register_global: bool) -> Result<std::sync::Arc<ConnectorVault>, String> {
        if let Some(vdir) = args
            .get("vault_dir")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
        {
            if register_global {
                return crate::mcp_runner::open_and_register_connector_vault(Path::new(vdir), false)
                    .map_err(|e| e.to_string());
            }
            return ConnectorVault::open_for_data_dir(Path::new(vdir), false)
                .map(std::sync::Arc::new)
                .map_err(|e| e.to_string());
        }
        if let Some(v) = global_connector_vault() {
            return Ok(v);
        }
        let arc = std::sync::Arc::new(ConnectorVault::in_memory());
        if register_global {
            set_global_connector_vault(Some(std::sync::Arc::clone(&arc)));
        }
        Ok(arc)
    }

    fn ok_tool(id: Value, payload: Value) -> JsonRpcResponse {
        let text = serde_json::to_string_pretty(&payload).unwrap_or_else(|_| payload.to_string());
        JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(json!({
                "content": [{ "type": "text", "text": text }],
                "structuredContent": payload
            })),
            error: None,
        }
    }

    fn err(id: Value, code: i32, message: String) -> JsonRpcResponse {
        JsonRpcResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message,
                data: None,
            }),
        }
    }
}

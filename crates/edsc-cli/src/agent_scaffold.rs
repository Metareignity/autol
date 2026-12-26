#![forbid(unsafe_code)]

use crate::bootstrap::{bootstrap_live_enterprise, parse_env_pairs};
use crate::world_sim::{run_high_fidelity_world_sim, WorldSimConfig};
use edl_ast::EnterpriseAst;
use edl_checker::check_ast;
use edl_designer::{DesignerJsonRpcRequest, DesignerJsonRpcResponse, DesignerMcpServer};
use edl_gateway::{
    dispatch_provision_json, global_connector_vault, set_global_connector_vault, AlwaysExpose,
    AutonomousProvisioner, ConnectorCatalog, ConnectorDef, ConnectorVault, JsonRpcError,
    JsonRpcResponse, McpUpstreamConfig,
};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum AgentScaffoldError {
    #[error("AGENT_SCAFFOLD_INVALID_INPUT: {0}")]
    InvalidInput(String),
    #[error("AGENT_SCAFFOLD_PARSE_ERROR: {0}")]
    Parse(String),
    #[error("AGENT_SCAFFOLD_CHECK_ERROR: {0}")]
    Check(String),
    #[error("AGENT_SCAFFOLD_IO_ERROR: {0}")]
    Io(#[from] std::io::Error),
    #[error("AGENT_SCAFFOLD_JSON_ERROR: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IngressConnectorSpec {
    pub tool: String,
    pub event: String,
    pub entity: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EgressConnectorSpec {
    pub entity: String,
    pub state: String,
    pub tool: String,
    pub action: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpstreamServerSpec {
    pub name: String,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Option<Vec<String>>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub cost_ledger: Option<String>,
    #[serde(default)]
    pub cost_per_call: Option<i128>,
    #[serde(default)]
    pub env_keys: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterpriseScaffoldSpec {
    pub name: String,
    #[serde(default = "default_preset")]
    pub preset: String,
    #[serde(default = "default_currency")]
    pub currency: String,
    #[serde(default = "default_initial_capital")]
    pub initial_capital: i64,
    #[serde(default = "default_floor")]
    pub floor: i64,
    #[serde(default = "default_burn")]
    pub burn_rate_daily: u32,
    #[serde(default)]
    pub actor_driver: Option<String>,
    #[serde(default)]
    pub ingress: Vec<IngressConnectorSpec>,
    #[serde(default)]
    pub egress: Vec<EgressConnectorSpec>,
    #[serde(default)]
    pub upstreams: Vec<UpstreamServerSpec>,
}

fn default_preset() -> String {
    "saas".to_string()
}

fn default_currency() -> String {
    "USD".to_string()
}

fn default_initial_capital() -> i64 {
    25_000
}

fn default_floor() -> i64 {
    5_000
}

fn default_burn() -> u32 {
    100
}

impl EnterpriseScaffoldSpec {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            preset: default_preset(),
            currency: default_currency(),
            initial_capital: default_initial_capital(),
            floor: default_floor(),
            burn_rate_daily: default_burn(),
            actor_driver: None,
            ingress: Vec::new(),
            egress: Vec::new(),
            upstreams: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScaffoldBundle {
    pub enterprise_name: String,
    pub edl_source: String,
    pub mcp_upstreams_json: String,
    pub required_env_vars: Vec<String>,
    pub places_count: usize,
    pub transitions_count: usize,
    pub ingress_count: usize,
    pub egress_count: usize,
    pub upstreams_count: usize,
}

fn is_valid_pascal_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    s.len() <= 64
        && first.is_ascii_uppercase()
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_valid_lower_ident(s: &str) -> bool {
    edl_checker::is_valid_egress_tool_name(s)
}

fn validate_compiled_edl(src: &str) -> Result<(EnterpriseAst, CyberneticPetriNet), AgentScaffoldError> {
    let ast = parse_edl(src).map_err(|e| AgentScaffoldError::Parse(e.to_string()))?;
    check_ast(&ast).map_err(|errs| {
        let joined = errs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        AgentScaffoldError::Check(joined)
    })?;
    let net = CyberneticPetriNet::link(&ast)
        .map_err(|e| AgentScaffoldError::Check(e.to_string()))?;
    Ok((ast, net))
}

fn preset_defaults(
    preset: &str,
) -> (
    &'static str,
    Vec<IngressConnectorSpec>,
    Vec<EgressConnectorSpec>,
) {
    match preset.trim().to_ascii_lowercase().as_str() {
        "ecommerce" => (
            "Order",
            vec![IngressConnectorSpec {
                tool: "shopify".to_string(),
                event: "order.paid".to_string(),
                entity: "Order".to_string(),
                state: "RECEIVED".to_string(),
            }],
            vec![EgressConnectorSpec {
                entity: "Order".to_string(),
                state: "COMPLETED".to_string(),
                tool: "shopify".to_string(),
                action: "fulfill_order".to_string(),
            }],
        ),
        "agency" => (
            "ClientProject",
            vec![IngressConnectorSpec {
                tool: "linear".to_string(),
                event: "issue.created".to_string(),
                entity: "ClientProject".to_string(),
                state: "RECEIVED".to_string(),
            }],
            vec![EgressConnectorSpec {
                entity: "ClientProject".to_string(),
                state: "COMPLETED".to_string(),
                tool: "slack".to_string(),
                action: "post_update".to_string(),
            }],
        ),
        "custom" => ("WorkItem", Vec::new(), Vec::new()),
        _ => (
            "CustomerRequest",
            vec![
                IngressConnectorSpec {
                    tool: "hubspot".to_string(),
                    event: "lead.created".to_string(),
                    entity: "CustomerRequest".to_string(),
                    state: "RECEIVED".to_string(),
                },
                IngressConnectorSpec {
                    tool: "chatwoot".to_string(),
                    event: "conversation_created".to_string(),
                    entity: "CustomerRequest".to_string(),
                    state: "RECEIVED".to_string(),
                },
            ],
            vec![EgressConnectorSpec {
                entity: "CustomerRequest".to_string(),
                state: "COMPLETED".to_string(),
                tool: "email".to_string(),
                action: "send_summary".to_string(),
            }],
        ),
    }
}

/// Generates a compiled, circuit-safe `.edl` enterprise spec plus lazy `mcp_upstreams.json`
/// (`always_expose: false` so 1,000+ external tools stay behind `mcp_tool_search`).
pub fn scaffold_enterprise(spec: &EnterpriseScaffoldSpec) -> Result<ScaffoldBundle, AgentScaffoldError> {
    if !is_valid_pascal_ident(&spec.name) {
        return Err(AgentScaffoldError::InvalidInput(format!(
            "Enterprise name '{}' must be PascalCase alphanumeric (e.g. AcmeAutonomousCorp)",
            spec.name
        )));
    }
    if spec.initial_capital <= spec.floor {
        return Err(AgentScaffoldError::InvalidInput(format!(
            "initial_capital ({}) must exceed floor ({})",
            spec.initial_capital, spec.floor
        )));
    }

    let (default_entity, default_ingress, default_egress) = preset_defaults(&spec.preset);
    let ingress = if spec.ingress.is_empty() {
        default_ingress
    } else {
        spec.ingress.clone()
    };
    let egress = if spec.egress.is_empty() {
        default_egress
    } else {
        spec.egress.clone()
    };

    let mut entity_states: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let primary_entity = ingress
        .first()
        .map(|i| i.entity.clone())
        .or_else(|| egress.first().map(|e| e.entity.clone()))
        .unwrap_or_else(|| default_entity.to_string());
    if !is_valid_pascal_ident(&primary_entity) {
        return Err(AgentScaffoldError::InvalidInput(format!(
            "Entity name '{}' must be PascalCase alphanumeric",
            primary_entity
        )));
    }
    entity_states.entry(primary_entity.clone()).or_default();

    for r in &ingress {
        if !is_valid_lower_ident(&r.tool) {
            return Err(AgentScaffoldError::InvalidInput(format!(
                "Invalid ingress tool identifier '{}'",
                r.tool
            )));
        }
        if !is_valid_pascal_ident(&r.entity) {
            return Err(AgentScaffoldError::InvalidInput(format!(
                "Invalid entity '{}'",
                r.entity
            )));
        }
        entity_states
            .entry(r.entity.clone())
            .or_default()
            .insert(r.state.to_ascii_uppercase());
    }
    for e in &egress {
        if !is_valid_lower_ident(&e.tool) {
            return Err(AgentScaffoldError::InvalidInput(format!(
                "Invalid egress tool identifier '{}'",
                e.tool
            )));
        }
        if !is_valid_pascal_ident(&e.entity) {
            return Err(AgentScaffoldError::InvalidInput(format!(
                "Invalid entity '{}'",
                e.entity
            )));
        }
        entity_states
            .entry(e.entity.clone())
            .or_default()
            .insert(e.state.to_ascii_uppercase());
    }

    let mut allow_tools = vec![
        "filesystem:*".to_string(),
        "mcp:*".to_string(),
    ];
    for e in &egress {
        let perm = format!("{}:{}", e.tool, e.action);
        if !allow_tools.contains(&perm) {
            allow_tools.push(perm);
        }
    }
    let allow_quoted = allow_tools
        .iter()
        .map(|p| format!("\"{}\"", p))
        .collect::<Vec<_>>()
        .join(", ");

    let driver = spec
        .actor_driver
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("claude-3-7-sonnet");

    let mut edl = String::new();
    edl.push_str(&format!("@enterprise {} {{\n", spec.name));
    edl.push_str(&format!(
        "    $ledger Treasury<{}> {{ init: {}, floor: {}, burn_rate_daily: {}, role: operating }}\n\n",
        spec.currency, spec.initial_capital, spec.floor, spec.burn_rate_daily
    ));

    for entity in entity_states.keys() {
        edl.push_str(&format!("    #entity {} {{ id: string }}\n", entity));
        edl.push_str(&format!(
            "    ~fsm #{}: [RECEIVED -> COMPLETED | ESCALATED | FAILED] end: [COMPLETED, FAILED]\n",
            entity
        ));
    }
    edl.push('\n');

    edl.push_str(&format!(
        "    *ai OperatorSwarm {{\n        driver: \"{}\"\n        allow_tools: [{}]\n        deny_tools: [\"treasury:withdraw\"]\n        ~dist {{ latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(5.0, 1.0) }}\n    }}\n\n",
        driver, allow_quoted
    ));
    edl.push_str(&format!(
        "    *human PrincipalSteward {{\n        driver: \"human-steward-chief\"\n        allow_tools: [{}]\n        ~dist {{ latency: LogNormal(2.0, 0.4), pass: Beta(19.0, 1.0), cost: Gamma(10.0, 2.0) }}\n    }}\n\n",
        allow_quoted
    ));

    for entity in entity_states.keys() {
        edl.push_str(&format!(
            "    #{}<RECEIVED> -> *OperatorSwarm\n        spend: $Treasury => 15\n        ok: -> #{}<COMPLETED>\n        err: ?escalate -> #{}<ESCALATED>\n\n",
            entity, entity, entity
        ));
        edl.push_str(&format!(
            "    #{}<ESCALATED> -> *PrincipalSteward\n        spend: $Treasury => 25\n        ok: -> #{}<COMPLETED>\n        err: ?escalate -> #{}<FAILED>\n\n",
            entity, entity, entity
        ));
    }

    edl.push_str("    #entity TerminationWorkflow { id: string }\n");
    edl.push_str("    ~fsm #TerminationWorkflow: [INITIATED -> CREDS_REVOKED] end: [CREDS_REVOKED]\n");
    edl.push_str("    #TerminationWorkflow<INITIATED> -> *PrincipalSteward\n");
    edl.push_str("        task: \"revoke_terminated_actor\" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }\n");
    edl.push_str("        ok: -> #TerminationWorkflow<CREDS_REVOKED>\n");
    edl.push_str("        err: ?escalate -> #TerminationWorkflow<INITIATED>\n");
    edl.push_str("    !revoke_on #TerminationWorkflow<CREDS_REVOKED> performer\n\n");

    for r in &ingress {
        edl.push_str(&format!(
            "    @ingress {} \"{}\" -> #{}<{}>\n",
            r.tool,
            r.event,
            r.entity,
            r.state.to_ascii_uppercase()
        ));
    }
    for e in &egress {
        edl.push_str(&format!(
            "    @egress #{}<{}> -> {} \"{}\" {{ task_id: task_id, transition: transition, actor: actor }}\n",
            e.entity,
            e.state.to_ascii_uppercase(),
            e.tool,
            e.action
        ));
    }
    edl.push_str("}\n");

    let (_, net) = validate_compiled_edl(&edl)?;
    let (upstreams_json, env_vars) = build_upstreams_and_env(&ingress, &egress, &spec.upstreams)?;

    Ok(ScaffoldBundle {
        enterprise_name: spec.name.clone(),
        edl_source: edl,
        mcp_upstreams_json: upstreams_json,
        required_env_vars: env_vars,
        places_count: net.places.len(),
        transitions_count: net.transitions.len(),
        ingress_count: net.ingress.len(),
        egress_count: net.egress.len(),
        upstreams_count: spec.upstreams.len(),
    })
}

fn build_upstreams_and_env(
    ingress: &[IngressConnectorSpec],
    egress: &[EgressConnectorSpec],
    upstreams: &[UpstreamServerSpec],
) -> Result<(String, Vec<String>), AgentScaffoldError> {
    let servers: Vec<McpUpstreamConfig> = upstreams
        .iter()
        .map(|u| {
            let env = if u.env_keys.is_empty() {
                None
            } else {
                Some(
                    u.env_keys
                        .iter()
                        .map(|k| (k.clone(), format!("${{{}}}", k)))
                        .collect(),
                )
            };
            McpUpstreamConfig {
                name: u.name.clone(),
                command: u.command.clone(),
                args: u.args.clone(),
                env,
                url: u.url.clone(),
                headers: None,
                // Keep all tools lazily discoverable via `mcp_tool_search` so 1,000+ tools
                // consume O(1) tokens in LLM context.
                always_expose: AlwaysExpose::Bool(false),
                cost_ledger: u.cost_ledger.clone(),
                cost_per_call: u.cost_per_call,
            }
        })
        .collect();

    let upstreams_json = serde_json::to_string_pretty(&json!({
        "version": 1,
        "namespace_separator": "__",
        "servers": servers,
    }))?;

    let env_vars = collect_connector_env_vars(ingress, egress, upstreams);
    Ok((upstreams_json, env_vars))
}

fn collect_connector_env_vars(
    ingress: &[IngressConnectorSpec],
    egress: &[EgressConnectorSpec],
    upstreams: &[UpstreamServerSpec],
) -> Vec<String> {
    let mut vars = BTreeSet::new();
    for r in ingress {
        vars.insert(format!("EDSC_WEBHOOK_SECRET_{}", r.tool.to_ascii_uppercase()));
    }
    for e in egress {
        let upper = e.tool.to_ascii_uppercase();
        match e.tool.as_str() {
            "email" => {
                vars.insert("EDSC_EMAIL_API_URL".to_string());
                vars.insert("EDSC_EMAIL_API_KEY".to_string());
                vars.insert("EDSC_EMAIL_DEFAULT_TO".to_string());
                vars.insert("EDSC_UNSUBSCRIBE_URL".to_string());
            }
            "stripe" => {
                vars.insert("EDSC_STRIPE_API_URL".to_string());
                vars.insert("EDSC_STRIPE_API_KEY".to_string());
            }
            "chatwoot" => {
                vars.insert("EDSC_CHATWOOT_API_URL".to_string());
                vars.insert("EDSC_CHATWOOT_API_TOKEN".to_string());
                vars.insert("EDSC_CHATWOOT_ACCOUNT_ID".to_string());
            }
            "coolify" => {
                vars.insert("EDSC_COOLIFY_DEPLOY_URL".to_string());
                vars.insert("EDSC_COOLIFY_API_TOKEN".to_string());
                vars.insert("EDSC_COOLIFY_APP_UUID".to_string());
            }
            "treasury" => {
                vars.insert("EDSC_TREASURY_PAYOUT_URL".to_string());
                vars.insert("EDSC_TREASURY_API_KEY".to_string());
                vars.insert("EDSC_DEFAULT_PAYOUT_RECIPIENT".to_string());
            }
            _ => {
                vars.insert(format!("EDSC_CONNECTOR_{}_URL", upper));
                vars.insert(format!("EDSC_CONNECTOR_{}_TOKEN", upper));
            }
        }
    }
    for u in upstreams {
        for k in &u.env_keys {
            vars.insert(k.clone());
        }
    }
    vars.into_iter().collect()
}

/// Connects additional `@ingress` webhooks, custom `@egress` actions (automatically granting
/// `allow_tools` on performers whose `ok:`/`err:` transitions reach the egress state), and
/// lazy MCP upstreams (`always_expose: false`) into an existing EDL design and verifies it.
pub fn connect_external_tools(
    edl_source: &str,
    existing_upstreams_json: Option<&str>,
    add_ingress: &[IngressConnectorSpec],
    add_egress: &[EgressConnectorSpec],
    add_upstreams: &[UpstreamServerSpec],
) -> Result<(String, String, Vec<String>), AgentScaffoldError> {
    let mut ast = parse_edl(edl_source).map_err(|e| AgentScaffoldError::Parse(e.to_string()))?;

    for r in add_ingress {
        if !is_valid_lower_ident(&r.tool) {
            return Err(AgentScaffoldError::InvalidInput(format!(
                "Invalid ingress tool identifier '{}'",
                r.tool
            )));
        }
        let target = edl_ast::StateRef {
            entity: r.entity.clone(),
            state: r.state.to_ascii_uppercase(),
        };
        let already = ast
            .ingress
            .iter()
            .any(|x| x.tool == r.tool && x.event == r.event);
        if !already {
            ast.ingress.push(edl_ast::IngressRoute {
                tool: r.tool.clone(),
                event: r.event.clone(),
                actions: vec![edl_ast::RouteAction::Inject(target)],
                line: 0,
            });
        }
    }

    for e in add_egress {
        if !is_valid_lower_ident(&e.tool) {
            return Err(AgentScaffoldError::InvalidInput(format!(
                "Invalid egress tool identifier '{}'",
                e.tool
            )));
        }
        let target_state = edl_ast::StateRef {
            entity: e.entity.clone(),
            state: e.state.to_ascii_uppercase(),
        };
        let perm = format!("{}:{}", e.tool, e.action);
        let reaching_actors: BTreeSet<String> = ast
            .transitions
            .iter()
            .filter(|t| {
                t.ok_target.as_ref() == Some(&target_state)
                    || t.err_target.as_ref() == Some(&target_state)
            })
            .filter_map(|t| match &t.target {
                edl_ast::TransitionTarget::Actor(a) => Some(a.clone()),
                _ => None,
            })
            .collect();

        for actor in &mut ast.actors {
            if reaching_actors.contains(&actor.name)
                && !edl_ast::permissions::tool_action_permitted(
                    &actor.allow_tools,
                    &actor.deny_tools,
                    &e.tool,
                    &e.action,
                )
            {
                actor.allow_tools.push(perm.clone());
            }
        }

        let already = ast
            .egress
            .iter()
            .any(|x| x.state == target_state && x.tool == e.tool && x.action == e.action);
        if !already {
            ast.egress.push(edl_ast::EgressDecl {
                state: target_state,
                tool: e.tool.clone(),
                action: e.action.clone(),
                fields: vec![
                    (
                        "task_id".to_string(),
                        edl_ast::EgressValue::Ref("task_id".to_string()),
                    ),
                    (
                        "transition".to_string(),
                        edl_ast::EgressValue::Ref("transition".to_string()),
                    ),
                ],
                line: 0,
            });
        }
    }

    let updated_edl = edl_ast::format_enterprise(&ast);
    validate_compiled_edl(&updated_edl)?;

    let mut merged_servers: Vec<McpUpstreamConfig> = if let Some(raw) = existing_upstreams_json {
        let v: Value = serde_json::from_str(raw)?;
        v.get("servers")
            .and_then(|s| s.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| serde_json::from_value::<McpUpstreamConfig>(item.clone()).ok())
                    .collect()
            })
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    for u in add_upstreams {
        if !merged_servers.iter().any(|s| s.name == u.name) {
            let env = if u.env_keys.is_empty() {
                None
            } else {
                Some(
                    u.env_keys
                        .iter()
                        .map(|k| (k.clone(), format!("${{{}}}", k)))
                        .collect(),
                )
            };
            merged_servers.push(McpUpstreamConfig {
                name: u.name.clone(),
                command: u.command.clone(),
                args: u.args.clone(),
                env,
                url: u.url.clone(),
                headers: None,
                always_expose: AlwaysExpose::Bool(false),
                cost_ledger: u.cost_ledger.clone(),
                cost_per_call: u.cost_per_call,
            });
        }
    }

    let updated_upstreams = serde_json::to_string_pretty(&json!({
        "version": 1,
        "namespace_separator": "__",
        "servers": merged_servers,
    }))?;
    let required_env = collect_connector_env_vars(add_ingress, add_egress, add_upstreams);
    Ok((updated_edl, updated_upstreams, required_env))
}

/// Unified Agent Control & Design MCP Server (`edsc agent-mcp`).
/// Combines Pure Designer tools (`designer_*`) with compact Layer-4 scaffolding, open-ended
/// connector wiring (`@ingress`, `@egress`, lazy `mcp_upstreams.json`), black-box `sim-world`,
/// and preflight readiness checks.
#[derive(Debug, Clone)]
pub struct AgentMcpServer {
    pub designer: DesignerMcpServer,
    pub edsc_binary: PathBuf,
}

impl AgentMcpServer {
    pub fn new(workspace_name: impl Into<String>, edsc_binary: PathBuf) -> Self {
        Self {
            designer: DesignerMcpServer::new(workspace_name),
            edsc_binary,
        }
    }

    pub fn with_designer(mut self, designer: DesignerMcpServer) -> Self {
        self.designer = designer;
        self
    }

    pub fn handle_request(&self, raw_json: &[u8]) -> Result<JsonRpcResponse, String> {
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

        let extra: Vec<Value> = serde_json::from_value(Self::agent_tool_definitions())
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
        match tool_name {
            "agent_grammar_guide" => Self::ok_tool(
                id,
                json!({
                    "syntax": "@enterprise Name { $ledger Vault<USD> { init: 25000, floor: 5000, burn_rate_daily: 100, role: operating } #entity Job { id: string } ~fsm #Job: [RECEIVED -> COMPLETED | ESCALATED | FAILED] end: [COMPLETED, FAILED] *ai Bot { driver: \"claude-3-7-sonnet\" allow_tools: [\"shopify:fulfill\"] ~dist { latency: LogNormal(1.0,0.2), pass: Beta(9.5,0.5), cost: Gamma(5.0,1.0) } } #Job<RECEIVED> -> *Bot spend: $Vault => 10 ok: -> #Job<COMPLETED> err: ?escalate -> #Job<ESCALATED> }",
                    "connectors": {
                        "ingress": "@ingress <any_lowercase_tool> \"<event>\" -> #<Entity><STATE> (HMAC from EDSC_WEBHOOK_SECRET_<TOOL>)",
                        "egress": "@egress #<Entity><STATE> -> <any_lowercase_tool> \"<action>\" { task_id: task_id } (endpoint from EDSC_CONNECTOR_<TOOL>_URL, auth from EDSC_CONNECTOR_<TOOL>_TOKEN)",
                        "mcp_1000_tools": "Add servers to mcp_upstreams.json with always_expose: false; run `edsc mcp <file.edl> --upstreams mcp_upstreams.json` so only `mcp_tool_search` occupies context."
                    },
                    "circuit_laws": [
                        "Every non-terminal state must exit or be listed in end: [...]",
                        "Every actor reaching an @egress state via ok:/err: must allow tool:action (E1703)",
                        "Any ledger with burn_rate_daily > 0 needs settle inflow or role: operating"
                    ]
                }),
            ),
            "agent_scaffold_enterprise" => {
                let spec: EnterpriseScaffoldSpec = match serde_json::from_value(args.clone()) {
                    Ok(s) => s,
                    Err(e) => return Self::err(id, -32602, format!("Invalid scaffold spec: {}", e)),
                };
                match scaffold_enterprise(&spec) {
                    Ok(bundle) => {
                        if let Some(dir) = args.get("output_dir").and_then(|v| v.as_str()) {
                            let out = Path::new(dir);
                            if let Err(e) = write_scaffold_dir(out, &bundle) {
                                return Self::err(id, -32000, e.to_string());
                            }
                        }
                        Self::ok_tool(id, serde_json::to_value(bundle).unwrap_or(Value::Null))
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

    fn agent_tool_definitions() -> Value {
        json!([
            {
                "name": "agent_grammar_guide",
                "description": "Returns a compact EDL + unlimited @ingress/@egress + lazy MCP cheat-sheet (~2KB) without reading large example files.",
                "inputSchema": { "type": "object", "properties": {} }
            },
            {
                "name": "agent_scaffold_enterprise",
                "description": "Scaffolds a compiled, circuit-safe .edl, lazy mcp_upstreams.json (always_expose: false), and required env checklist.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "preset": { "type": "string", "enum": ["saas", "ecommerce", "agency", "custom"] },
                        "currency": { "type": "string" },
                        "initial_capital": { "type": "integer" },
                        "floor": { "type": "integer" },
                        "burn_rate_daily": { "type": "integer" },
                        "output_dir": { "type": "string" },
                        "ingress": { "type": "array" },
                        "egress": { "type": "array" },
                        "upstreams": { "type": "array" }
                    },
                    "required": ["name"]
                }
            },
            {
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
            },
            {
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
            },
            {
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
            },
            {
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
            },
            {
                "name": "agent_export_connector_edl",
                "description": "Converts any connector from ConnectorCatalog into a verified, circuit-safe standalone .edl workflow.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "tool": { "type": "string" }
                    },
                    "required": ["tool"]
                }
            },
            {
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
            },
            {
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
            }
        ])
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

/// Writes a generated `.edl`, `mcp_upstreams.json`, and `.env.connectors.example` to `output_dir`.
pub fn write_scaffold_dir(
    output_dir: &Path,
    bundle: &ScaffoldBundle,
) -> Result<(PathBuf, PathBuf, PathBuf), AgentScaffoldError> {
    std::fs::create_dir_all(output_dir)?;
    let slug = bundle.enterprise_name.to_ascii_lowercase();
    let edl_path = output_dir.join(format!("{}.edl", slug));
    let mcp_path = output_dir.join("mcp_upstreams.json");
    let env_path = output_dir.join(".env.connectors.example");

    std::fs::write(&edl_path, &bundle.edl_source)?;
    std::fs::write(&mcp_path, &bundle.mcp_upstreams_json)?;

    let mut env_body = String::from("# Connector & Upstream Credentials (fill values; never commit real secrets)\n");
    for k in &bundle.required_env_vars {
        env_body.push_str(&format!("{}=\n", k));
    }
    std::fs::write(&env_path, env_body)?;

    Ok((edl_path, mcp_path, env_path))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorEdlExportSummary {
    pub output_dir: PathBuf,
    pub total_connectors: usize,
    pub exported: usize,
}

fn to_pascal_ident(raw: &str) -> String {
    let mut out = String::new();
    for seg in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if seg.is_empty() {
            continue;
        }
        let mut chars = seg.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for c in chars {
                out.push(c.to_ascii_lowercase());
            }
        }
    }
    if out.is_empty() || !out.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        format!("C{}", out)
    } else {
        out
    }
}

fn escape_edl_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\t' => out.push(' '),
            c if !c.is_control() => out.push(c),
            _ => {}
        }
    }
    out
}

/// Converts any catalog connector into a verified, circuit-safe `.edl` enterprise module
/// including its triggers (`@ingress`), primary action (`@egress`), least-privilege
/// permissions (`allow_tools`), and steward fallback.
pub fn connector_to_edl(def: &ConnectorDef) -> Result<String, AgentScaffoldError> {
    if !is_valid_lower_ident(&def.id) {
        return Err(AgentScaffoldError::InvalidInput(format!(
            "Connector id '{}' is not a valid lowercase EDL tool identifier",
            def.id
        )));
    }
    let stem = to_pascal_ident(&def.id);
    let ent_name = format!("{}ConnectorEnterprise", stem);
    let entity_name = format!("{}Event", stem);
    let upper = def.id.to_ascii_uppercase();

    let mut edl = String::new();
    edl.push_str(&format!(
        "// Connector: {} ({})\n",
        escape_edl_string(&def.display_name),
        def.id
    ));
    edl.push_str(&format!(
        "// Protocol: {} | Endpoint Configured: {} | Auth: {} {}<token>\n",
        def.effective_protocol().as_str(),
        def.configured_endpoint(),
        escape_edl_string(&def.auth_header),
        escape_edl_string(&def.auth_prefix)
    ));
    edl.push_str(&format!(
        "// Env Wiring: EDSC_WEBHOOK_SECRET_{}, EDSC_CONNECTOR_{}_URL, EDSC_CONNECTOR_{}_TOKEN\n",
        upper, upper, upper
    ));
    for a in def.actions.iter().take(12) {
        edl.push_str(&format!(
            "// Action: {} [{} {}]\n",
            escape_edl_string(&a.name),
            a.method,
            escape_edl_string(a.path.as_deref().unwrap_or("/"))
        ));
    }

    edl.push_str(&format!("@enterprise {} {{\n", ent_name));
    edl.push_str("    $ledger Vault<USD> { init: 25000, floor: 5000, burn_rate_daily: 100, role: operating }\n");
    edl.push_str(&format!("    #entity {} {{ id: string }}\n", entity_name));
    edl.push_str(&format!(
        "    ~fsm #{}: [RECEIVED -> EXECUTED | ESCALATED | FAILED] end: [EXECUTED, FAILED]\n",
        entity_name
    ));
    let worker_allow = if def.id == "treasury" {
        "[\"mcp:*\", \"filesystem:*\"]".to_string()
    } else {
        format!("[\"{}:*\", \"mcp:*\", \"filesystem:*\"]", def.id)
    };
    edl.push_str(&format!(
        "    *ai ConnectorWorker {{\n        driver: \"claude-3-7-sonnet\"\n        allow_tools: {}\n        deny_tools: [\"treasury:*\"]\n        ~dist {{ latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(5.0, 1.0) }}\n    }}\n",
        worker_allow
    ));
    edl.push_str(&format!(
        "    *human ConnectorSteward {{\n        driver: \"human-steward-chief\"\n        allow_tools: [\"{}:*\", \"treasury:*\"]\n        ~dist {{ latency: LogNormal(2.0, 0.4), pass: Beta(19.0, 1.0), cost: Gamma(10.0, 2.0) }}\n    }}\n",
        def.id
    ));
    let worker_ok_state = if def.id == "treasury" {
        "ESCALATED"
    } else {
        "EXECUTED"
    };
    let worker_err_state = if def.id == "treasury" {
        "FAILED"
    } else {
        "ESCALATED"
    };
    edl.push_str(&format!(
        "    #{}<RECEIVED> -> *ConnectorWorker\n        spend: $Vault => 10\n        ok: -> #{}<{}>\n        err: ?escalate -> #{}<{}>\n",
        entity_name, entity_name, worker_ok_state, entity_name, worker_err_state
    ));
    edl.push_str(&format!(
        "    #{}<ESCALATED> -> *ConnectorSteward\n        spend: $Vault => 25\n        ok: -> #{}<EXECUTED>\n        err: ?escalate -> #{}<FAILED>\n",
        entity_name, entity_name, entity_name
    ));

    let mut seen_triggers = BTreeSet::new();
    for tr in &def.triggers {
        let clean = escape_edl_string(&tr.name);
        if !clean.is_empty() && seen_triggers.insert(clean.clone()) {
            edl.push_str(&format!(
                "    @ingress {} \"{}\" -> #{}<RECEIVED>\n",
                def.id, clean, entity_name
            ));
        }
    }

    if let Some(primary) = def.actions.first() {
        let act = escape_edl_string(&primary.name);
        if !act.is_empty() {
            edl.push_str(&format!(
                "    @egress #{}<EXECUTED> -> {} \"{}\" {{ task_id: task_id, transition: transition, actor: actor }}\n",
                entity_name, def.id, act
            ));
        }
    }

    edl.push_str("    #entity TerminationWorkflow { id: string }\n");
    edl.push_str("    ~fsm #TerminationWorkflow: [INITIATED -> CREDS_REVOKED] end: [CREDS_REVOKED]\n");
    edl.push_str("    #TerminationWorkflow<INITIATED> -> *ConnectorSteward\n");
    edl.push_str("        task: \"revoke_terminated_actor\" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }\n");
    edl.push_str("        ok: -> #TerminationWorkflow<CREDS_REVOKED>\n");
    edl.push_str("        err: ?escalate -> #TerminationWorkflow<INITIATED>\n");
    edl.push_str("    !revoke_on #TerminationWorkflow<CREDS_REVOKED> performer\n");
    edl.push_str("}\n");
    validate_compiled_edl(&edl)?;
    Ok(edl)
}

/// Converts and compiles every connector in [`ConnectorCatalog`] into `<output_dir>/<id>.edl`.
pub fn export_all_connectors_edl(
    output_dir: &Path,
) -> Result<ConnectorEdlExportSummary, AgentScaffoldError> {
    use rayon::prelude::*;
    use std::io::{BufRead, BufReader};
    std::fs::create_dir_all(output_dir)?;
    let cat = ConnectorCatalog::global();
    if let Some(shards) = cat.shard_paths() {
        shards.par_iter().try_for_each(|shard_path| {
            let sf = std::fs::File::open(shard_path)?;
            for line_res in BufReader::new(sf).lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let conn: ConnectorDef = serde_json::from_str(trimmed)?;
                let edl = connector_to_edl(&conn)?;
                let out_file = output_dir.join(format!("{}.edl", conn.id));
                std::fs::write(out_file, edl)?;
            }
            Ok::<(), AgentScaffoldError>(())
        })?;
    } else if let Some(conns) = cat.in_memory_connectors() {
        conns.par_iter().try_for_each(|conn| {
            let edl = connector_to_edl(conn)?;
            let out_file = output_dir.join(format!("{}.edl", conn.id));
            std::fs::write(out_file, edl)?;
            Ok::<(), AgentScaffoldError>(())
        })?;
    }
    Ok(ConnectorEdlExportSummary {
        output_dir: output_dir.to_path_buf(),
        total_connectors: cat.len(),
        exported: cat.len(),
    })
}

/// Validates and compiles every connector's `.edl` in memory by streaming shards in parallel.
pub fn verify_all_connectors_compile_in_memory() -> Result<usize, AgentScaffoldError> {
    use rayon::prelude::*;
    use std::io::{BufRead, BufReader};
    let cat = ConnectorCatalog::global();
    if let Some(shards) = cat.shard_paths() {
        shards.par_iter().try_for_each(|shard_path| {
            let sf = std::fs::File::open(shard_path)?;
            for line_res in BufReader::new(sf).lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let conn: ConnectorDef = serde_json::from_str(trimmed)?;
                connector_to_edl(&conn)?;
            }
            Ok::<(), AgentScaffoldError>(())
        })?;
    } else if let Some(conns) = cat.in_memory_connectors() {
        conns
            .par_iter()
            .try_for_each(|conn| connector_to_edl(conn).map(|_| ()))?;
    }
    Ok(cat.len())
}

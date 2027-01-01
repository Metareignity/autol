#![forbid(unsafe_code)]

mod agent_mcp;
mod blueprints;
mod catalog_export;
mod company_brain;
mod sandbox;
mod workspace;

pub use agent_mcp::AgentMcpServer;
pub use blueprints::{
    connect_external_tools, list_blueprints, list_mcp_presets, preset_default_target,
    scaffold_enterprise, BlueprintSummary, McpPresetEntry,
};
pub use catalog_export::{
    connector_to_edl, export_all_connectors_edl, verify_all_connectors_compile_in_memory,
    ConnectorEdlExportSummary,
};
pub use company_brain::{
    check_draft_against_company_brain, company_brain_template, parse_company_hard_bans,
    DraftComplianceCheck,
};
pub use sandbox::{
    build_proof_card, run_sandbox_replay, ProofCard, SandboxReplayReceipt, SandboxReplayRequest,
};
pub use workspace::{write_autol_workspace, write_scaffold_dir, AutolWorkspacePaths};

use edl_ast::EnterpriseAst;
use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use serde::{Deserialize, Serialize};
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

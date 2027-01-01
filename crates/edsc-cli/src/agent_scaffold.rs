#![forbid(unsafe_code)]

use crate::bootstrap::{bootstrap_live_enterprise, parse_env_pairs};
use crate::world_sim::{run_high_fidelity_world_sim, WorldSimConfig};
use edl_ast::EnterpriseAst;
use edl_checker::check_ast;
use edl_designer::{
    DesignerCompiler, DesignerJsonRpcRequest, DesignerJsonRpcResponse, DesignerMcpServer,
};
use edl_gateway::{
    dispatch_provision_json, global_connector_vault, set_global_connector_vault, AlwaysExpose,
    AutonomousProvisioner, ConnectorCatalog, ConnectorDef, ConnectorVault, JsonRpcError,
    JsonRpcResponse, McpUpstreamConfig,
};
use edl_ir::PlaceKind;
use edl_linker::{sha256_hex, CyberneticPetriNet};
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, TaskSubmission};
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlueprintSummary {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub entity: String,
    pub multi_role: bool,
    pub audit_sep: bool,
    pub revenue_loop: bool,
    pub actors: Vec<String>,
    pub default_ingress: Vec<String>,
    pub default_egress: Vec<String>,
    pub recommended_mcp_presets: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct McpPresetEntry {
    pub name: String,
    pub description: String,
    pub command: String,
    pub args: Vec<String>,
    pub env_keys: Vec<String>,
    pub always_expose: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutolWorkspacePaths {
    pub autol_dir: PathBuf,
    pub edl_path: PathBuf,
    pub company_brain_path: PathBuf,
    pub mcp_upstreams_path: PathBuf,
    pub env_example_path: PathBuf,
    pub state_dir: PathBuf,
    pub proof_dir: PathBuf,
    pub gitignore_path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DraftComplianceCheck {
    pub allowed: bool,
    pub matched_bans: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxReplayRequest {
    #[serde(default)]
    pub edl_source: Option<String>,
    #[serde(default)]
    pub edl_path: Option<PathBuf>,
    #[serde(default = "default_sandbox_runs")]
    pub runs: usize,
    #[serde(default = "default_sandbox_horizon")]
    pub horizon_sec: f64,
    #[serde(default = "default_sandbox_seed")]
    pub seed: u64,
    #[serde(default = "default_sandbox_mock_events")]
    pub mock_events: u64,
}

fn default_sandbox_runs() -> usize {
    50
}

fn default_sandbox_horizon() -> f64 {
    30.0
}

fn default_sandbox_seed() -> u64 {
    42
}

fn default_sandbox_mock_events() -> u64 {
    2
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofCard {
    pub enterprise_name: String,
    pub ruleset_version: u32,
    pub topology_hash: String,
    pub proof_receipt_sha256: String,
    pub check_passed: bool,
    pub all_floors_intact: bool,
    pub audit_sep_count: usize,
    pub actors: Vec<String>,
    pub monte_carlo_runs: usize,
    pub monte_carlo_horizon_sec: f64,
    pub survival_rate_pct: f64,
    pub mean_ending_treasury: f64,
    pub seed: u64,
    pub mock_events_injected: u64,
    pub transitions_executed: usize,
    pub ledger_balances: BTreeMap<String, i128>,
    pub markdown: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SandboxReplayReceipt {
    pub enterprise_name: String,
    pub topology_hash: String,
    pub ruleset_version: u32,
    pub check_passed: bool,
    pub places_count: usize,
    pub transitions_count: usize,
    pub actors: Vec<String>,
    pub audit_sep_count: usize,
    pub monte_carlo_runs: usize,
    pub monte_carlo_horizon_sec: f64,
    pub survival_rate_pct: f64,
    pub mean_ending_treasury: f64,
    pub seed: u64,
    pub mock_events_injected: u64,
    pub transitions_executed: usize,
    pub entry_queues: Vec<String>,
    pub state_root_hash: String,
    pub ledger_balances: BTreeMap<String, i128>,
    pub all_floors_intact: bool,
    pub proof_receipt_sha256: String,
}

struct MultiRoleBlueprint {
    id: &'static str,
    title: &'static str,
    summary: &'static str,
    entity: &'static str,
    worker_name: &'static str,
    verifier_name: &'static str,
    verifier_driver: &'static str,
    drafted_state: &'static str,
    verified_state: &'static str,
    worker_spend: i64,
    verifier_spend: i64,
    revenue_settle: i64,
    ingress_tool: &'static str,
    ingress_event: &'static str,
    egress_tool: &'static str,
    egress_action: &'static str,
    mcp_presets: &'static [&'static str],
}

const MULTI_ROLE_BLUEPRINTS: &[MultiRoleBlueprint] = &[
    MultiRoleBlueprint {
        id: "support_pod",
        title: "Autonomous Support Pod",
        summary: "AI triages and resolves tickets, independent machine verifier checks policy compliance, human steward handles escalations, revenue settles to Treasury.",
        entity: "Ticket",
        worker_name: "TriageBot",
        verifier_name: "PolicyVerifier",
        verifier_driver: "policy-check-machine",
        drafted_state: "TRIAGED",
        verified_state: "VERIFIED",
        worker_spend: 10,
        verifier_spend: 5,
        revenue_settle: 120,
        ingress_tool: "helpdesk",
        ingress_event: "ticket.created",
        egress_tool: "helpdesk",
        egress_action: "send_reply",
        mcp_presets: &["slack", "linear", "postgres", "email_smtp"],
    },
    MultiRoleBlueprint {
        id: "lead_agency",
        title: "Lead-to-Invoice Agency",
        summary: "AI drafts proposals and deliverables, independent QA machine validates before client delivery and invoicing, partner steward resolves exceptions.",
        entity: "ClientBrief",
        worker_name: "DeliveryBot",
        verifier_name: "QaAuditor",
        verifier_driver: "qa-contract-auditor",
        drafted_state: "DRAFTED",
        verified_state: "QA_PASSED",
        worker_spend: 20,
        verifier_spend: 5,
        revenue_settle: 500,
        ingress_tool: "crm",
        ingress_event: "lead.qualified",
        egress_tool: "email",
        egress_action: "send_invoice",
        mcp_presets: &["stripe", "linear", "slack", "email_smtp"],
    },
    MultiRoleBlueprint {
        id: "micro_saas",
        title: "Micro-SaaS Ops",
        summary: "AI builds patches from paid ops events, independent test runner verifies invariants (audit_sep), founder steward approves escalations, subscription revenue settles.",
        entity: "OpsEvent",
        worker_name: "BuilderBot",
        verifier_name: "TestVerifier",
        verifier_driver: "ci-test-verifier",
        drafted_state: "PATCHED",
        verified_state: "VERIFIED",
        worker_spend: 15,
        verifier_spend: 5,
        revenue_settle: 250,
        ingress_tool: "stripe",
        ingress_event: "invoice.paid",
        egress_tool: "github",
        egress_action: "open_release_note",
        mcp_presets: &["stripe", "github", "postgres", "slack"],
    },
    MultiRoleBlueprint {
        id: "content_desk",
        title: "Content & Sponsor Desk",
        summary: "AI drafts sponsored content from briefs, independent fact-checker machine verifies claims (audit_sep), editor steward handles escalations, sponsor fees settle.",
        entity: "ContentPiece",
        worker_name: "WriterBot",
        verifier_name: "FactChecker",
        verifier_driver: "fact-check-verifier",
        drafted_state: "DRAFTED",
        verified_state: "FACT_CHECKED",
        worker_spend: 12,
        verifier_spend: 4,
        revenue_settle: 300,
        ingress_tool: "cms",
        ingress_event: "brief.created",
        egress_tool: "cms",
        egress_action: "publish_post",
        mcp_presets: &["github", "slack", "stripe", "filesystem"],
    },
];

fn normalize_preset_id(raw: &str) -> String {
    raw.trim().to_ascii_lowercase().replace('-', "_")
}

fn find_multi_role_blueprint(preset: &str) -> Option<&'static MultiRoleBlueprint> {
    let norm = normalize_preset_id(preset);
    MULTI_ROLE_BLUEPRINTS.iter().find(|bp| bp.id == norm)
}

/// Lists all built-in starter blueprints (`universal_coldstart` + 4 multi-role + 3 legacy presets).
pub fn list_blueprints() -> Vec<BlueprintSummary> {
    let mut out = vec![
        BlueprintSummary {
            id: "foundry_funnel".to_string(),
            title: "Startup Foundry Funnel (Bulk Ideas -> Kill/Promote)".to_string(),
            summary: "Shared $FoundryPool + $ValidationEscrow funnel (#StartupIdea: DISCOVERED -> SCORED -> SMOKE_TEST -> LIVE_TRIAL -> VALIDATED -> PROMOTED | KILLED) with dual audit_sep gates and 75/25 $FoundryPool/$TaxReserve sweep.".to_string(),
            entity: "StartupIdea".to_string(),
            multi_role: true,
            audit_sep: true,
            revenue_loop: true,
            actors: vec![
                "SignalMiner".to_string(),
                "ScoringGate".to_string(),
                "OfferBuilder".to_string(),
                "DemandGate".to_string(),
                "PrincipalSteward".to_string(),
            ],
            default_ingress: vec![
                "signal:signal.discovered".to_string(),
                "payment:payment.settled".to_string(),
            ],
            default_egress: vec![
                "deploy:promote".to_string(),
                "notifier:send_alert".to_string(),
            ],
            recommended_mcp_presets: vec![
                "stripe".to_string(),
                "github".to_string(),
                "postgres".to_string(),
                "slack".to_string(),
            ],
        },
        BlueprintSummary {
            id: "universal_coldstart".to_string(),
        title: "Universal Cold-Start Enterprise (Any Company / Any Idea)".to_string(),
        summary: "Demand loop (#Lead -> ComplianceGate with audit_sep) + $ValidationBudget cap + Fulfillment (#WorkItem -> QualityVerifier with audit_sep) + 75/25 $Treasury/$TaxReserve split, grounded in .autol/company.md.".to_string(),
        entity: "WorkItem".to_string(),
        multi_role: true,
        audit_sep: true,
        revenue_loop: true,
        actors: vec![
            "OutreachWriter".to_string(),
            "ComplianceGate".to_string(),
            "ChannelDispatcher".to_string(),
            "OperatorBot".to_string(),
            "QualityVerifier".to_string(),
            "PrincipalSteward".to_string(),
        ],
        default_ingress: vec![
            "payment:payment.settled".to_string(),
            "lead:lead.discovered".to_string(),
        ],
        default_egress: vec![
            "notifier:send_update".to_string(),
            "outreach:send_message".to_string(),
        ],
        recommended_mcp_presets: vec![
            "stripe".to_string(),
            "slack".to_string(),
            "email_smtp".to_string(),
            "postgres".to_string(),
            "github".to_string(),
        ],
    }];
    out.extend(MULTI_ROLE_BLUEPRINTS.iter().map(|bp| BlueprintSummary {
            id: bp.id.to_string(),
            title: bp.title.to_string(),
            summary: bp.summary.to_string(),
            entity: bp.entity.to_string(),
            multi_role: true,
            audit_sep: true,
            revenue_loop: true,
            actors: vec![
                bp.worker_name.to_string(),
                bp.verifier_name.to_string(),
                "PrincipalSteward".to_string(),
            ],
            default_ingress: vec![format!("{}:{}", bp.ingress_tool, bp.ingress_event)],
            default_egress: vec![format!("{}:{}", bp.egress_tool, bp.egress_action)],
            recommended_mcp_presets: bp.mcp_presets.iter().map(|s| (*s).to_string()).collect(),
        }));
    for (id, title, entity, summary, ing, eg) in [
        (
            "saas",
            "Starter SaaS (Single-Worker)",
            "CustomerRequest",
            "Minimal single-worker SaaS loop with steward escalation.",
            vec!["hubspot:lead.created", "chatwoot:conversation_created"],
            vec!["email:send_summary"],
        ),
        (
            "ecommerce",
            "Starter E-Commerce (Single-Worker)",
            "Order",
            "Minimal paid-order fulfillment loop with steward escalation.",
            vec!["shopify:order.paid"],
            vec!["shopify:fulfill_order"],
        ),
        (
            "agency",
            "Starter Agency (Single-Worker)",
            "ClientProject",
            "Minimal single-worker agency delivery loop with steward escalation.",
            vec!["linear:issue.created"],
            vec!["slack:post_update"],
        ),
    ] {
        out.push(BlueprintSummary {
            id: id.to_string(),
            title: title.to_string(),
            summary: summary.to_string(),
            entity: entity.to_string(),
            multi_role: false,
            audit_sep: false,
            revenue_loop: false,
            actors: vec!["OperatorSwarm".to_string(), "PrincipalSteward".to_string()],
            default_ingress: ing.into_iter().map(str::to_string).collect(),
            default_egress: eg.into_iter().map(str::to_string).collect(),
            recommended_mcp_presets: vec!["filesystem".to_string(), "github".to_string()],
        });
    }
    out
}

/// Standard open MCP server presets with `always_expose: false` so tools stay lazy behind `mcp_tool_search`.
pub fn list_mcp_presets() -> Vec<McpPresetEntry> {
    vec![
        McpPresetEntry {
            name: "filesystem".to_string(),
            description: "Scoped local workspace file access via official stdio MCP server.".to_string(),
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "@modelcontextprotocol/server-filesystem".to_string(), "./.autol/state".to_string()],
            env_keys: Vec::new(),
            always_expose: false,
        },
        McpPresetEntry {
            name: "github".to_string(),
            description: "GitHub repositories, issues, PRs, and release notes over MCP.".to_string(),
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "@modelcontextprotocol/server-github".to_string()],
            env_keys: vec!["GITHUB_PERSONAL_ACCESS_TOKEN".to_string()],
            always_expose: false,
        },
        McpPresetEntry {
            name: "stripe".to_string(),
            description: "Stripe customers, invoices, and billing lookups (scope keys to least privilege).".to_string(),
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "@stripe/mcp".to_string()],
            env_keys: vec!["STRIPE_SECRET_KEY".to_string()],
            always_expose: false,
        },
        McpPresetEntry {
            name: "slack".to_string(),
            description: "Slack channels, escalations, and notifications over MCP.".to_string(),
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "@modelcontextprotocol/server-slack".to_string()],
            env_keys: vec!["SLACK_BOT_TOKEN".to_string(), "SLACK_TEAM_ID".to_string()],
            always_expose: false,
        },
        McpPresetEntry {
            name: "postgres".to_string(),
            description: "Read-only Postgres inspection for analytics and support workflows.".to_string(),
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "@modelcontextprotocol/server-postgres".to_string()],
            env_keys: vec!["POSTGRES_CONNECTION_STRING".to_string()],
            always_expose: false,
        },
        McpPresetEntry {
            name: "linear".to_string(),
            description: "Linear issue triage, sprint tracking, and delivery workflows.".to_string(),
            command: "npx".to_string(),
            args: vec!["-y".to_string(), "mcp-remote".to_string(), "https://mcp.linear.app/sse".to_string()],
            env_keys: vec!["LINEAR_API_KEY".to_string()],
            always_expose: false,
        },
        McpPresetEntry {
            name: "email_smtp".to_string(),
            description: "Outbound transactional email via AutoL @egress HTTP bridge environment wiring.".to_string(),
            command: "edsc".to_string(),
            args: vec!["connectors".to_string()],
            env_keys: vec![
                "EDSC_EMAIL_API_URL".to_string(),
                "EDSC_EMAIL_API_KEY".to_string(),
                "EDSC_EMAIL_DEFAULT_TO".to_string(),
            ],
            always_expose: false,
        },
    ]
}

fn is_foundry_funnel(preset: &str) -> bool {
    matches!(
        normalize_preset_id(preset).as_str(),
        "foundry_funnel" | "foundry" | "funnel" | "portfolio"
    )
}

fn is_universal_coldstart(preset: &str) -> bool {
    matches!(
        normalize_preset_id(preset).as_str(),
        "universal_coldstart" | "universal" | "coldstart" | "cold_start"
    )
}

/// Renders the universal `.autol/company.md` Company Brain template for any company or idea.
pub fn company_brain_template(enterprise_name: &str) -> String {
    format!(
        r#"# Company Brain — {enterprise_name}

> Universal grounding file for every `*ai`, `*machine`, and `*human` actor in `.autol/`.
> Edit freely; `edsc` never overwrites an existing `company.md`.

## 1. One-Line Idea & Business Model
- **Name:** {enterprise_name}
- **Model:** (SaaS | Productized Agency | E-Commerce | Media/Newsletter | Marketplace | Consulting | Local Service | ML Lab | Custom)
- **Idea:** Describe in one sentence what you sell and the painful problem it eliminates.

## 2. Ideal Customer Profile (ICP)
- **Who buys:** (Role, company size, niche, or consumer segment)
- **Trigger moment:** When do they urgently look for this?
- **Where to reach them:** (Search, X/LinkedIn, GitHub, Reddit, partnerships, cold email, referrals)

## 3. Offer & Pricing
- **Core offer:** What exact outcome is delivered?
- **Price & billing:** (One-time | Monthly | Usage | Retainer | Merchant of Record recommended for global tax)
- **Guarantee / refund policy:** Plain-language terms.

## 4. Brand Voice & Positioning
- **Tone:** Direct, honest, concrete, zero hype.
- **Proof points:** Link only real verified outcomes (never invent testimonials or revenue).

## 5. Hard Bans (Enforced by ComplianceGate)
<!-- One banned phrase or claim per bullet. Used by ComplianceGate to block unsafe drafts. -->
- guaranteed ROI
- fake testimonial
- 100% risk-free
- unverified revenue claim

## 6. Fulfillment & Quality Bar (Checked by QualityVerifier)
- **Acceptance criteria:** What must be true before delivery or `@egress` fires?
- **Escalation rule:** Any spend above threshold, refund dispute, legal question, or missing context escalates to `*human PrincipalSteward`.

## 7. Validation Gate ($ValidationBudget)
- **Budget cap:** `$ValidationBudget` (default 100 units)
- **Kill / pivot criteria:** If budget hits floor or 14 days pass with 0 live external payments, pause outreach and escalate `KILL_OR_PIVOT`.

## 8. FAQ & Common Objections
- **Objection 1:** ...
- **Objection 2:** ...

## 9. Rolling Lessons (Updated From Escalations & Evolution Trials)
- (Append concise lessons learned from real customer replies, failed tasks, and kept evolution trials.)
"#
    )
}

/// Parses bullet items under `## 5. Hard Bans` from `.autol/company.md`.
pub fn parse_company_hard_bans(company_md: &str) -> Vec<String> {
    let mut in_bans = false;
    let mut bans = Vec::new();
    for raw in company_md.lines() {
        let line = raw.trim();
        if line.starts_with("## ") {
            in_bans = line.to_ascii_lowercase().contains("hard bans");
            continue;
        }
        if !in_bans || line.starts_with("<!--") || line.is_empty() {
            continue;
        }
        if let Some(item) = line.strip_prefix("- ").or_else(|| line.strip_prefix("* ")) {
            let clean = item.trim();
            if !clean.is_empty() {
                bans.push(clean.to_string());
            }
        }
    }
    bans
}

/// Checks an outbound draft against the hard-ban phrases declared in `.autol/company.md`.
pub fn check_draft_against_company_brain(company_md: &str, draft: &str) -> DraftComplianceCheck {
    let lower_draft = draft.to_ascii_lowercase();
    let matched_bans: Vec<String> = parse_company_hard_bans(company_md)
        .into_iter()
        .filter(|ban| lower_draft.contains(&ban.to_ascii_lowercase()))
        .collect();
    DraftComplianceCheck {
        allowed: matched_bans.is_empty(),
        matched_bans,
    }
}

fn preset_defaults(
    preset: &str,
) -> (
    &'static str,
    Vec<IngressConnectorSpec>,
    Vec<EgressConnectorSpec>,
) {
    if is_foundry_funnel(preset) {
        return (
            "StartupIdea",
            vec![
                IngressConnectorSpec {
                    tool: "signal".to_string(),
                    event: "signal.discovered".to_string(),
                    entity: "StartupIdea".to_string(),
                    state: "DISCOVERED".to_string(),
                },
                IngressConnectorSpec {
                    tool: "payment".to_string(),
                    event: "payment.settled".to_string(),
                    entity: "StartupIdea".to_string(),
                    state: "LIVE_TRIAL".to_string(),
                },
            ],
            vec![
                EgressConnectorSpec {
                    entity: "StartupIdea".to_string(),
                    state: "VALIDATED".to_string(),
                    tool: "deploy".to_string(),
                    action: "promote".to_string(),
                },
                EgressConnectorSpec {
                    entity: "StartupIdea".to_string(),
                    state: "KILLED".to_string(),
                    tool: "notifier".to_string(),
                    action: "send_alert".to_string(),
                },
            ],
        );
    }
    if is_universal_coldstart(preset) {
        return (
            "WorkItem",
            vec![
                IngressConnectorSpec {
                    tool: "payment".to_string(),
                    event: "payment.settled".to_string(),
                    entity: "WorkItem".to_string(),
                    state: "RECEIVED".to_string(),
                },
                IngressConnectorSpec {
                    tool: "lead".to_string(),
                    event: "lead.discovered".to_string(),
                    entity: "Lead".to_string(),
                    state: "DISCOVERED".to_string(),
                },
            ],
            vec![
                EgressConnectorSpec {
                    entity: "WorkItem".to_string(),
                    state: "VERIFIED".to_string(),
                    tool: "notifier".to_string(),
                    action: "send_update".to_string(),
                },
                EgressConnectorSpec {
                    entity: "Lead".to_string(),
                    state: "COMPLIANCE_CHECKED".to_string(),
                    tool: "outreach".to_string(),
                    action: "send_message".to_string(),
                },
            ],
        );
    }
    if let Some(bp) = find_multi_role_blueprint(preset) {
        return (
            bp.entity,
            vec![IngressConnectorSpec {
                tool: bp.ingress_tool.to_string(),
                event: bp.ingress_event.to_string(),
                entity: bp.entity.to_string(),
                state: "RECEIVED".to_string(),
            }],
            vec![EgressConnectorSpec {
                entity: bp.entity.to_string(),
                state: bp.verified_state.to_string(),
                tool: bp.egress_tool.to_string(),
                action: bp.egress_action.to_string(),
            }],
        );
    }
    match normalize_preset_id(preset).as_str() {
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
    if is_foundry_funnel(&spec.preset) {
        edl.push_str(&format!("@enterprise {} {{\n", spec.name));
        edl.push_str(&format!(
            "    $ledger FoundryPool<{}> {{ init: {}, floor: {}, burn_rate_daily: {}, role: operating }}\n",
            spec.currency,
            spec.initial_capital.max(50_000),
            spec.floor.max(5_000),
            spec.burn_rate_daily
        ));
        edl.push_str(&format!(
            "    $ledger ValidationEscrow<{}> {{ init: 2500, floor: 0, role: escrow }}\n",
            spec.currency
        ));
        edl.push_str(&format!(
            "    $ledger TaxReserve<{}> {{ init: 0, floor: 0, role: tax }}\n",
            spec.currency
        ));
        edl.push_str(&format!(
            "    $ledger CustomerCash<{}> {{ init: 500000, floor: 0 }}\n\n",
            spec.currency
        ));
        edl.push_str("    #entity StartupIdea { id: string }\n");
        edl.push_str("    ~fsm #StartupIdea: [DISCOVERED -> SCORED -> SMOKE_TEST -> LIVE_TRIAL -> VALIDATED -> PROMOTED | ESCALATED | KILLED] end: [PROMOTED, KILLED]\n\n");
        edl.push_str(&format!(
            "    *ai SignalMiner {{\n        driver: \"{}\"\n        allow_tools: [\"filesystem:*\", \"mcp:*\", \"notifier:send_alert\"]\n        deny_tools: [\"treasury:*\", \"deploy:*\", \"outreach:*\"]\n        ~dist {{ latency: LogNormal(1.0, 0.2), pass: Beta(8.0, 2.0), cost: Gamma(3.0, 1.0) }}\n    }}\n\n",
            driver
        ));
        edl.push_str(
            "    *machine ScoringGate {\n        driver: \"scoring-gate-machine\"\n        allow_tools: [\"filesystem:*\", \"mcp:*\", \"notifier:send_alert\"]\n        deny_tools: [\"treasury:*\", \"deploy:*\"]\n        ~dist { latency: LogNormal(0.4, 0.1), pass: Beta(14.0, 6.0), cost: Gamma(1.0, 0.2) }\n    }\n\n",
        );
        edl.push_str(&format!(
            "    *ai OfferBuilder {{\n        driver: \"{}\"\n        allow_tools: [\"filesystem:*\", \"mcp:*\"]\n        deny_tools: [\"treasury:*\", \"outreach:*\"]\n        ~dist {{ latency: LogNormal(1.5, 0.3), pass: Beta(9.0, 1.0), cost: Gamma(8.0, 1.5) }}\n    }}\n\n",
            driver
        ));
        edl.push_str(
            "    *machine DemandGate {\n        driver: \"demand-eval-machine\"\n        allow_tools: [\"filesystem:*\", \"mcp:*\", \"notifier:send_alert\", \"deploy:promote\"]\n        deny_tools: [\"treasury:*\"]\n        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(8.0, 12.0), cost: Gamma(2.0, 0.5) }\n    }\n\n",
        );
        edl.push_str(
            "    *human PrincipalSteward {\n        driver: \"human-steward-chief\"\n        allow_tools: [\"filesystem:*\", \"mcp:*\", \"notifier:send_alert\", \"deploy:promote\", \"treasury:*\"]\n        ~dist { latency: LogNormal(2.0, 0.4), pass: Beta(19.0, 1.0), cost: Gamma(10.0, 2.0) }\n    }\n\n",
        );
        edl.push_str(&format!(
            "    !constitution SignalAuditLock {{\n        invariant: $FoundryPool >= {}\n        audit_sep: *SignalMiner.driver != *ScoringGate.driver\n    }}\n\n",
            spec.floor.max(5_000)
        ));
        edl.push_str(
            "    !constitution DemandEvalLock {\n        invariant: $ValidationEscrow >= 0\n        audit_sep: *OfferBuilder.driver != *DemandGate.driver\n    }\n\n",
        );
        edl.push_str("    #StartupIdea<DISCOVERED> -> *SignalMiner\n        spend: $FoundryPool => 5\n        ok: -> #StartupIdea<SCORED>\n        err: ?escalate -> #StartupIdea<KILLED>\n\n");
        edl.push_str("    #StartupIdea<SCORED> -> *ScoringGate\n        spend: $FoundryPool => 2\n        guard: !SignalAuditLock.invariant\n        ok: -> #StartupIdea<SMOKE_TEST>\n        err: ?escalate -> #StartupIdea<KILLED>\n\n");
        edl.push_str("    #StartupIdea<SMOKE_TEST> -> *OfferBuilder\n        spend: $ValidationEscrow => 50\n        ok: -> #StartupIdea<LIVE_TRIAL>\n        err: ?escalate -> #StartupIdea<ESCALATED>\n\n");
        edl.push_str("    #StartupIdea<LIVE_TRIAL> -> *DemandGate\n        spend: $ValidationEscrow => 10\n        guard: !DemandEvalLock.invariant\n        ok: -> #StartupIdea<VALIDATED>\n        err: ?escalate -> #StartupIdea<KILLED>\n\n");
        edl.push_str("    #StartupIdea<VALIDATED> -> #StartupIdea<PROMOTED>\n        settle: $CustomerCash => $FoundryPool(750)\n        settle: $CustomerCash => $TaxReserve(250)\n\n");
        edl.push_str("    #StartupIdea<ESCALATED> -> *PrincipalSteward\n        spend: $FoundryPool => 25\n        ok: -> #StartupIdea<LIVE_TRIAL>\n        err: ?escalate -> #StartupIdea<KILLED>\n\n");
    } else if is_universal_coldstart(&spec.preset) {
        let mut dispatch_allow = vec!["filesystem:*".to_string(), "mcp:*".to_string()];
        let mut quality_allow = vec!["filesystem:*".to_string(), "mcp:*".to_string()];
        let mut steward_allow = vec!["filesystem:*".to_string(), "mcp:*".to_string()];
        for e in &egress {
            let perm = format!("{}:{}", e.tool, e.action);
            if !steward_allow.contains(&perm) {
                steward_allow.push(perm.clone());
            }
            if e.entity == "Lead" && !dispatch_allow.contains(&perm) {
                dispatch_allow.push(perm.clone());
            }
            if e.entity != "Lead" && !quality_allow.contains(&perm) {
                quality_allow.push(perm);
            }
        }
        let quote_list = |xs: &[String]| {
            xs.iter()
                .map(|p| format!("\"{}\"", p))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let treasury_settle = 150i64;
        let tax_settle = 50i64;

        edl.push_str(&format!("@enterprise {} {{\n", spec.name));
        edl.push_str(&format!(
            "    $ledger Treasury<{}> {{ init: {}, floor: {}, burn_rate_daily: {}, role: operating }}\n",
            spec.currency, spec.initial_capital, spec.floor, spec.burn_rate_daily
        ));
        edl.push_str(&format!(
            "    $ledger TaxReserve<{}> {{ init: 0, floor: 0, role: tax }}\n",
            spec.currency
        ));
        edl.push_str(&format!(
            "    $ledger ValidationBudget<{}> {{ init: 100, floor: 0 }}\n",
            spec.currency
        ));
        edl.push_str(&format!(
            "    $ledger CustomerCash<{}> {{ init: 500000, floor: 0 }}\n\n",
            spec.currency
        ));

        edl.push_str("    #entity Lead { id: string }\n");
        edl.push_str("    ~fsm #Lead: [DISCOVERED -> DRAFTED -> COMPLIANCE_CHECKED -> SENT | SUPPRESSED | FAILED] end: [SENT, SUPPRESSED, FAILED]\n");
        edl.push_str("    #entity WorkItem { id: string }\n");
        edl.push_str("    ~fsm #WorkItem: [RECEIVED -> PRODUCED -> VERIFIED -> COMPLETED | ESCALATED | FAILED] end: [COMPLETED, FAILED]\n\n");

        // Demand-side actors: OutreachWriter drafts only (no send permission!); ComplianceGate enforces audit_sep.
        edl.push_str(&format!(
            "    *ai OutreachWriter {{\n        driver: \"{}\"\n        allow_tools: [\"filesystem:*\", \"mcp:*\"]\n        deny_tools: [\"treasury:*\", \"outreach:*\"]\n        ~dist {{ latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(2.0, 0.5) }}\n    }}\n\n",
            driver
        ));
        edl.push_str(&format!(
            "    *machine ComplianceGate {{\n        driver: \"compliance-gate-machine\"\n        allow_tools: [{}]\n        deny_tools: [\"treasury:*\"]\n        ~dist {{ latency: LogNormal(0.3, 0.1), pass: Beta(19.0, 1.0), cost: Gamma(1.0, 0.2) }}\n    }}\n\n",
            quote_list(&dispatch_allow)
        ));
        edl.push_str(&format!(
            "    *machine ChannelDispatcher {{\n        driver: \"channel-dispatch-machine\"\n        allow_tools: [{}]\n        deny_tools: [\"treasury:*\"]\n        ~dist {{ latency: LogNormal(0.5, 0.1), pass: Beta(19.0, 1.0), cost: Gamma(1.0, 0.2) }}\n    }}\n\n",
            quote_list(&dispatch_allow)
        ));

        // Fulfillment-side actors: OperatorBot produces; independent QualityVerifier gates delivery (audit_sep).
        edl.push_str(&format!(
            "    *ai OperatorBot {{\n        driver: \"{}\"\n        allow_tools: [\"filesystem:*\", \"mcp:*\"]\n        deny_tools: [\"treasury:*\"]\n        ~dist {{ latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(5.0, 1.0) }}\n    }}\n\n",
            driver
        ));
        edl.push_str(&format!(
            "    *machine QualityVerifier {{\n        driver: \"quality-verifier-machine\"\n        allow_tools: [{}]\n        deny_tools: [\"treasury:*\"]\n        ~dist {{ latency: LogNormal(0.5, 0.1), pass: Beta(19.0, 1.0), cost: Gamma(1.0, 0.2) }}\n    }}\n\n",
            quote_list(&quality_allow)
        ));
        edl.push_str(&format!(
            "    *human PrincipalSteward {{\n        driver: \"human-steward-chief\"\n        allow_tools: [{}]\n        ~dist {{ latency: LogNormal(2.0, 0.4), pass: Beta(19.0, 1.0), cost: Gamma(10.0, 2.0) }}\n    }}\n\n",
            quote_list(&steward_allow)
        ));

        edl.push_str(&format!(
            "    !constitution SolvencyLock {{\n        invariant: $Treasury >= {}\n        audit_sep: *OperatorBot.driver != *QualityVerifier.driver\n    }}\n\n",
            spec.floor
        ));
        edl.push_str(
            "    !constitution DemandComplianceLock {\n        invariant: $ValidationBudget >= 0\n        audit_sep: *OutreachWriter.driver != *ComplianceGate.driver\n    }\n\n",
        );

        // Demand loop (#Lead)
        edl.push_str("    #Lead<DISCOVERED> -> *OutreachWriter\n        spend: $ValidationBudget => 2\n        ok: -> #Lead<DRAFTED>\n        err: ?escalate -> #Lead<SUPPRESSED>\n\n");
        edl.push_str("    #Lead<DRAFTED> -> *ComplianceGate\n        spend: $ValidationBudget => 1\n        guard: !DemandComplianceLock.invariant\n        ok: -> #Lead<COMPLIANCE_CHECKED>\n        err: ?escalate -> #Lead<SUPPRESSED>\n\n");
        edl.push_str("    #Lead<COMPLIANCE_CHECKED> -> *ChannelDispatcher\n        spend: $ValidationBudget => 1\n        ok: -> #Lead<SENT>\n        err: ?escalate -> #Lead<FAILED>\n\n");

        // Fulfillment loop (#WorkItem) with 75% $Treasury / 25% $TaxReserve sweep
        edl.push_str("    #WorkItem<RECEIVED> -> *OperatorBot\n        spend: $Treasury => 15\n        ok: -> #WorkItem<PRODUCED>\n        err: ?escalate -> #WorkItem<ESCALATED>\n\n");
        edl.push_str("    #WorkItem<PRODUCED> -> *QualityVerifier\n        spend: $Treasury => 5\n        guard: !SolvencyLock.invariant\n        ok: -> #WorkItem<VERIFIED>\n        err: ?escalate -> #WorkItem<ESCALATED>\n\n");
        edl.push_str(&format!(
            "    #WorkItem<VERIFIED> -> #WorkItem<COMPLETED>\n        settle: $CustomerCash => $Treasury({})\n        settle: $CustomerCash => $TaxReserve({})\n\n",
            treasury_settle, tax_settle
        ));
        edl.push_str("    #WorkItem<ESCALATED> -> *PrincipalSteward\n        spend: $Treasury => 25\n        ok: -> #WorkItem<VERIFIED>\n        err: ?escalate -> #WorkItem<FAILED>\n\n");
    } else if let Some(bp) = find_multi_role_blueprint(&spec.preset) {
        let mut verifier_allow = vec!["filesystem:*".to_string(), "mcp:*".to_string()];
        for e in &egress {
            let perm = format!("{}:{}", e.tool, e.action);
            if !verifier_allow.contains(&perm) {
                verifier_allow.push(perm);
            }
        }
        let verifier_allow_quoted = verifier_allow
            .iter()
            .map(|p| format!("\"{}\"", p))
            .collect::<Vec<_>>()
            .join(", ");
        let mut worker_allow = vec!["filesystem:*".to_string(), "mcp:*".to_string()];
        for e in &egress {
            let perm = format!("{}:{}", e.tool, e.action);
            if e.tool != "treasury" && !worker_allow.contains(&perm) {
                worker_allow.push(perm);
            }
        }
        let worker_allow_quoted = worker_allow
            .iter()
            .map(|p| format!("\"{}\"", p))
            .collect::<Vec<_>>()
            .join(", ");

        edl.push_str(&format!("@enterprise {} {{\n", spec.name));
        edl.push_str(&format!(
            "    $ledger Treasury<{}> {{ init: {}, floor: {}, burn_rate_daily: {}, role: operating }}\n",
            spec.currency, spec.initial_capital, spec.floor, spec.burn_rate_daily
        ));
        edl.push_str(&format!(
            "    $ledger CustomerCash<{}> {{ init: 500000, floor: 0 }}\n\n",
            spec.currency
        ));

        for entity in entity_states.keys() {
            edl.push_str(&format!("    #entity {} {{ id: string }}\n", entity));
            edl.push_str(&format!(
                "    ~fsm #{}: [RECEIVED -> {} -> {} -> COMPLETED | ESCALATED | FAILED] end: [COMPLETED, FAILED]\n",
                entity, bp.drafted_state, bp.verified_state
            ));
        }
        edl.push('\n');

        edl.push_str(&format!(
            "    *ai {} {{\n        driver: \"{}\"\n        allow_tools: [{}]\n        deny_tools: [\"treasury:*\"]\n        ~dist {{ latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(5.0, 1.0) }}\n    }}\n\n",
            bp.worker_name, driver, worker_allow_quoted
        ));
        edl.push_str(&format!(
            "    *machine {} {{\n        driver: \"{}\"\n        allow_tools: [{}]\n        deny_tools: [\"treasury:*\"]\n        ~dist {{ latency: LogNormal(0.5, 0.1), pass: Beta(19.0, 1.0), cost: Gamma(1.0, 0.2) }}\n    }}\n\n",
            bp.verifier_name, bp.verifier_driver, verifier_allow_quoted
        ));
        edl.push_str(&format!(
            "    *human PrincipalSteward {{\n        driver: \"human-steward-chief\"\n        allow_tools: [{}]\n        ~dist {{ latency: LogNormal(2.0, 0.4), pass: Beta(19.0, 1.0), cost: Gamma(10.0, 2.0) }}\n    }}\n\n",
            verifier_allow_quoted
        ));

        edl.push_str(&format!(
            "    !constitution SolvencyLock {{\n        invariant: $Treasury >= {}\n        audit_sep: *{}.driver != *{}.driver\n    }}\n\n",
            spec.floor, bp.worker_name, bp.verifier_name
        ));

        for entity in entity_states.keys() {
            edl.push_str(&format!(
                "    #{}<RECEIVED> -> *{}\n        spend: $Treasury => {}\n        ok: -> #{}<{}>\n        err: ?escalate -> #{}<ESCALATED>\n\n",
                entity, bp.worker_name, bp.worker_spend, entity, bp.drafted_state, entity
            ));
            edl.push_str(&format!(
                "    #{}<{}> -> *{}\n        spend: $Treasury => {}\n        guard: !SolvencyLock.invariant\n        ok: -> #{}<{}>\n        err: ?escalate -> #{}<ESCALATED>\n\n",
                entity, bp.drafted_state, bp.verifier_name, bp.verifier_spend, entity, bp.verified_state, entity
            ));
            edl.push_str(&format!(
                "    #{}<{}> -> #{}<COMPLETED>\n        settle: $CustomerCash => $Treasury({})\n\n",
                entity, bp.verified_state, entity, bp.revenue_settle
            ));
            edl.push_str(&format!(
                "    #{}<ESCALATED> -> *PrincipalSteward\n        spend: $Treasury => 25\n        ok: -> #{}<{}>\n        err: ?escalate -> #{}<FAILED>\n\n",
                entity, entity, bp.verified_state, entity
            ));
        }
    } else {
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

/// Pure deterministic in-process sandbox replay: parses, verifies, runs Monte Carlo,
/// injects mock tokens into an in-memory `LiveCloudKernel`, executes deterministic transitions
/// with zero secrets, zero network calls, and zero disk writes, and returns a hashed receipt.
pub fn run_sandbox_replay(
    req: &SandboxReplayRequest,
) -> Result<SandboxReplayReceipt, AgentScaffoldError> {
    let source = match (&req.edl_source, &req.edl_path) {
        (Some(src), _) if !src.trim().is_empty() => src.clone(),
        (_, Some(path)) => std::fs::read_to_string(path)?,
        _ => {
            return Err(AgentScaffoldError::InvalidInput(
                "Provide either edl_source or edl_path for sandbox replay".to_string(),
            ));
        }
    };

    let (ast, net) = validate_compiled_edl(&source)?;
    let runs = req.runs.clamp(1, 500);
    let horizon_sec = req.horizon_sec.clamp(1.0, 365.0);
    let mock_events = req.mock_events.clamp(1, 20);

    let sim = DesignerCompiler::simulate_source(&source, runs, horizon_sec)
        .map_err(|e| AgentScaffoldError::Check(e.to_string()))?;
    let topology_hash = sha256_hex(source.as_bytes());
    let actors: Vec<String> = ast.all_actors().iter().map(|a| a.name.clone()).collect();
    let audit_sep_count: usize = ast
        .constitutions
        .iter()
        .filter(|c| !c.audit_sep_actor_a.is_empty() && !c.audit_sep_actor_b.is_empty())
        .count();

    let mut entry_queues: Vec<String> = Vec::new();
    for route in &net.ingress {
        for action in &route.actions {
            if let edl_ast::RouteAction::Inject(target) = action {
                if let Some(place) = net.places.iter().find(|p| {
                    matches!(
                        &p.kind,
                        PlaceKind::EntityQueue { entity, state, .. }
                            if entity == &target.entity && state == &target.state
                    )
                }) {
                    if !entry_queues.contains(&place.name) {
                        entry_queues.push(place.name.clone());
                    }
                }
            }
        }
    }
    if entry_queues.is_empty() {
        for p in &net.places {
            if let PlaceKind::EntityQueue { entity, state, .. } = &p.kind {
                if !entity.eq_ignore_ascii_case("TerminationWorkflow")
                    && matches!(state.as_str(), "RECEIVED" | "SPECIFIED" | "OPEN" | "INITIATED")
                {
                    entry_queues.push(p.name.clone());
                    break;
                }
            }
        }
    }
    if entry_queues.is_empty() {
        if let Some(p) = net.places.iter().find(|p| {
            matches!(&p.kind, PlaceKind::EntityQueue { entity, .. } if !entity.eq_ignore_ascii_case("TerminationWorkflow"))
        }) {
            entry_queues.push(p.name.clone());
        }
    }

    let mut kernel = LiveCloudKernel::new_live(net, None);
    let actor_drivers: BTreeMap<String, String> = ast
        .all_actors()
        .iter()
        .map(|a| (a.name.clone(), a.driver.clone()))
        .collect();
    let mut injected = 0u64;
    for q in &entry_queues {
        if kernel.inject_tokens(q, mock_events).is_ok() {
            injected += mock_events;
        }
    }

    let mut transitions_executed = 0usize;
    let max_steps = 64usize;
    for step in 0..max_steps {
        if let Ok(auto_fired) = kernel.run_autonomous_cycle(8) {
            transitions_executed += auto_fired;
        }
        let mut pending = kernel.list_pending_tasks();
        pending.sort_by_key(|a| a.transition_id);
        let Some(next) = pending.into_iter().find_map(|t| {
            t.actor_name.map(|actor| (t.transition_id, actor))
        }) else {
            break;
        };
        let (tid, actor) = next;
        let Ok(claim) = kernel.claim_transition_task(&actor, tid) else {
            break;
        };
        let driver_name = actor_drivers
            .get(&actor)
            .cloned()
            .unwrap_or_else(|| "sandbox-driver".to_string());
        let exec_digest = format!(
            "sha256:{}",
            sha256_hex(format!("{}:{}:{}:{}:{}", topology_hash, req.seed, step, tid, actor).as_bytes())
        );
        let merkle_root = format!(
            "merkle:{}",
            sha256_hex(format!("sandbox:{}:{}", req.seed, step).as_bytes())
        );
        let sub = TaskSubmission {
            task_id: claim.task_id,
            transition_id: claim.transition_id,
            actor_name: claim.actor_name,
            passed: true,
            latency_sec: 1.0,
            payload: json!({ "sandbox": true, "seed": req.seed, "step": step }),
            signature_hex: None,
            proof: Some(edl_drivers::ExecutionProof::Single(
                edl_drivers::SingleActorProof::CliExecutionProof {
                    actor_name: actor,
                    driver_name,
                    execution_digest: exec_digest,
                    workspace_merkle_root: merkle_root,
                    duration_ms: 1000,
                    exit_code: 0,
                },
            )),
        };
        if kernel.submit_task(sub).is_err() {
            break;
        }
        transitions_executed += 1;
    }
    if let Ok(auto_fired) = kernel.run_autonomous_cycle(8) {
        transitions_executed += auto_fired;
    }

    let checkpoint = kernel.compute_merkle_checkpoint();
    let mut ledger_balances = BTreeMap::new();
    let mut all_floors_intact = true;
    for p in &kernel.net.places {
        if let PlaceKind::LinearLedger { balance, floor, .. } = p.kind {
            ledger_balances.insert(p.name.clone(), balance);
            if balance < floor {
                all_floors_intact = false;
            }
        }
    }

    let digest_input = serde_json::to_vec(&json!({
        "enterprise_name": ast.name,
        "topology_hash": topology_hash,
        "ruleset_version": edl_checker::RULESET_VERSION,
        "seed": req.seed,
        "mock_events_injected": injected,
        "transitions_executed": transitions_executed,
        "state_root_hash": checkpoint.state_root_hash,
        "ledger_balances": ledger_balances,
        "all_floors_intact": all_floors_intact,
        "monte_carlo_runs": sim.runs,
        "survival_rate_pct": (sim.survival_rate_pct * 100.0).round() / 100.0,
    }))?;
    let proof_receipt_sha256 = sha256_hex(&digest_input);

    Ok(SandboxReplayReceipt {
        enterprise_name: ast.name,
        topology_hash,
        ruleset_version: edl_checker::RULESET_VERSION,
        check_passed: true,
        places_count: sim.places_count,
        transitions_count: sim.transitions_count,
        actors,
        audit_sep_count,
        monte_carlo_runs: sim.runs,
        monte_carlo_horizon_sec: sim.horizon_sec,
        survival_rate_pct: sim.survival_rate_pct,
        mean_ending_treasury: sim.mean_ending_treasury,
        seed: req.seed,
        mock_events_injected: injected,
        transitions_executed,
        entry_queues,
        state_root_hash: checkpoint.state_root_hash,
        ledger_balances,
        all_floors_intact,
        proof_receipt_sha256,
    })
}

/// Builds a shareable, secret-free Proof Card (JSON + Markdown) from a deterministic sandbox replay.
pub fn build_proof_card(req: &SandboxReplayRequest) -> Result<ProofCard, AgentScaffoldError> {
    let r = run_sandbox_replay(req)?;
    let status_badge = if r.check_passed && r.all_floors_intact {
        "VERIFIED"
    } else {
        "FAILED"
    };
    let balances_lines = r
        .ledger_balances
        .iter()
        .map(|(k, v)| format!("- `{}`: `{}`", k, v))
        .collect::<Vec<_>>()
        .join("\n");
    let markdown = format!(
        "### AutoL Proof Card — `{}` ({})\n\n| Check | Result |\n|---|---|\n| Static & Circuit Ruleset | `v{}` (`{}`) |\n| `audit_sep` Rules | `{}` |\n| Actors | `{}` |\n| Monte Carlo ({} runs × {:.0}d) | `{:.1}%` survival (mean ending treasury: `{:.2}`) |\n| Sandbox Replay (seed `{}`, `{}` events) | `{}` transitions executed, floors intact: `{}` |\n| Topology SHA-256 | `{}` |\n| Receipt SHA-256 | `{}` |\n\n**Ending Ledger Balances (Sandbox)**\n{}\n\n*Secret-free simulation receipt generated by `edsc proof-card` (no live keys, no external network calls).*\n",
        r.enterprise_name,
        status_badge,
        r.ruleset_version,
        if r.check_passed { "PASS" } else { "FAIL" },
        r.audit_sep_count,
        r.actors.join(", "),
        r.monte_carlo_runs,
        r.monte_carlo_horizon_sec,
        r.survival_rate_pct,
        r.mean_ending_treasury,
        r.seed,
        r.mock_events_injected,
        r.transitions_executed,
        r.all_floors_intact,
        &r.topology_hash[..r.topology_hash.len().min(16)],
        &r.proof_receipt_sha256[..r.proof_receipt_sha256.len().min(16)],
        balances_lines,
    );
    Ok(ProofCard {
        enterprise_name: r.enterprise_name,
        ruleset_version: r.ruleset_version,
        topology_hash: r.topology_hash,
        proof_receipt_sha256: r.proof_receipt_sha256,
        check_passed: r.check_passed,
        all_floors_intact: r.all_floors_intact,
        audit_sep_count: r.audit_sep_count,
        actors: r.actors,
        monte_carlo_runs: r.monte_carlo_runs,
        monte_carlo_horizon_sec: r.monte_carlo_horizon_sec,
        survival_rate_pct: r.survival_rate_pct,
        mean_ending_treasury: r.mean_ending_treasury,
        seed: r.seed,
        mock_events_injected: r.mock_events_injected,
        transitions_executed: r.transitions_executed,
        ledger_balances: r.ledger_balances,
        markdown,
    })
}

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

/// Writes a generated `.edl`, `mcp_upstreams.json`, and `.env.connectors.example` strictly
/// inside `<project_root>/.autol/`, creating `state/`, `proof/`, and a safe `.autol/.gitignore`.
/// Never touches or overwrites root `AGENTS.md`, `CLAUDE.md`, or `.mcp.json`.
pub fn write_autol_workspace(
    project_root: &Path,
    bundle: &ScaffoldBundle,
) -> Result<AutolWorkspacePaths, AgentScaffoldError> {
    let autol_dir = project_root.join(".autol");
    let state_dir = autol_dir.join("state");
    let proof_dir = autol_dir.join("proof");
    std::fs::create_dir_all(&state_dir)?;
    std::fs::create_dir_all(&proof_dir)?;

    let edl_path = autol_dir.join("enterprise.edl");
    let company_brain_path = autol_dir.join("company.md");
    let mcp_upstreams_path = autol_dir.join("mcp_upstreams.json");
    let env_example_path = autol_dir.join(".env.connectors.example");
    let gitignore_path = autol_dir.join(".gitignore");

    std::fs::write(&edl_path, &bundle.edl_source)?;
    if !company_brain_path.exists() {
        std::fs::write(
            &company_brain_path,
            company_brain_template(&bundle.enterprise_name),
        )?;
    }
    std::fs::write(&mcp_upstreams_path, &bundle.mcp_upstreams_json)?;

    let mut env_body = String::from("# Connector & Upstream Credentials (fill values; never commit real secrets)\n");
    for k in &bundle.required_env_vars {
        env_body.push_str(&format!("{}=\n", k));
    }
    std::fs::write(&env_example_path, env_body)?;

    if !gitignore_path.exists() {
        std::fs::write(
            &gitignore_path,
            "state/\n*.key\n*.jwt\nlive.env\n.env\n.env.*\n!.env.connectors.example\n",
        )?;
    }

    Ok(AutolWorkspacePaths {
        autol_dir,
        edl_path,
        company_brain_path,
        mcp_upstreams_path,
        env_example_path,
        state_dir,
        proof_dir,
        gitignore_path,
    })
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

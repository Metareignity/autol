#![forbid(unsafe_code)]

use super::{
    is_valid_lower_ident, is_valid_pascal_ident, validate_compiled_edl, AgentScaffoldError,
    EgressConnectorSpec, EnterpriseScaffoldSpec, IngressConnectorSpec, ScaffoldBundle,
    UpstreamServerSpec,
};
use edl_gateway::{AlwaysExpose, McpUpstreamConfig};
use edl_parser::parse_edl;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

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

/// Returns the default `(entity, egress_state)` target pair for a given blueprint/preset ID.
pub fn preset_default_target(preset: &str) -> (&'static str, &'static str) {
    if is_foundry_funnel(preset) {
        return ("StartupIdea", "VALIDATED");
    }
    if is_universal_coldstart(preset) {
        return ("WorkItem", "VERIFIED");
    }
    if let Some(bp) = find_multi_role_blueprint(preset) {
        return (bp.entity, bp.verified_state);
    }
    match normalize_preset_id(preset).as_str() {
        "ecommerce" => ("Order", "COMPLETED"),
        "agency" => ("ClientProject", "COMPLETED"),
        "custom" => ("WorkItem", "COMPLETED"),
        _ => ("CustomerRequest", "COMPLETED"),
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

pub(super) fn collect_connector_env_vars(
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

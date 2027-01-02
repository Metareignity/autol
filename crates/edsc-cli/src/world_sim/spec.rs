#![forbid(unsafe_code)]

use edl_ast::{ActorKind, LedgerRole, RouteAction};
use edl_checker::check_ast;
use edl_ir::{PlaceId, PlaceKind, TransitionTargetKind};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WorldSimError {
    #[error("WORLD_SIM_IO_ERROR: {0}")]
    Io(#[from] std::io::Error),
    #[error("WORLD_SIM_BOOTSTRAP_ERROR: {0}")]
    Bootstrap(#[from] crate::bootstrap::BootstrapError),
    #[error("WORLD_SIM_HTTP_ERROR: {0}")]
    Http(#[from] reqwest::Error),
    #[error("WORLD_SIM_DAEMON_EXITED: {0}")]
    DaemonExited(String),
    #[error("WORLD_SIM_TIMEOUT: {0}")]
    Timeout(String),
    #[error("WORLD_SIM_PROTOCOL_ERROR: {0}")]
    Protocol(String),
    #[error("WORLD_SIM_SPEC_ERROR: {0}")]
    Spec(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorldSimConfig {
    pub edl_path: PathBuf,
    pub edsc_binary: PathBuf,
    pub work_root: PathBuf,
    pub customers: u32,
    pub billing_cycles: u32,
    pub leads: u32,
    pub support_tickets: u32,
    pub code_issues: u32,
    pub alerts: u32,
    /// Every N-th outbound SaaS HTTP call returns 503 once to test transactional outbox retry.
    pub saas_chaos_every_n: u32,
    /// Every N-th worker CLI run fails with exit 1 to test failure capture & triage (0 = never).
    pub cli_fail_every_n: u32,
    /// Kill the daemon OS process mid-run (`SIGKILL`) and restart on the same data directory.
    pub crash_and_recover: bool,
    pub seed: u64,
    /// When true, omits the synthetic worker shim so configured live headless CLIs run instead.
    pub use_live_cli: bool,
    /// Events generated for arbitrary declared intake `@ingress` routes or unrouted entry queues.
    pub events_per_route: u32,
    /// When true, omits static connector/webhook secrets from env and provisions them live via
    /// `/api/v1/connectors/connect` into KMS-encrypted `ConnectorVault` (tested across SIGKILL).
    pub use_kms_vault_onboarding: bool,
}

impl WorldSimConfig {
    pub fn new(edl_path: PathBuf, edsc_binary: PathBuf, work_root: PathBuf) -> Self {
        Self {
            edl_path,
            edsc_binary,
            work_root,
            customers: 4,
            billing_cycles: 1,
            leads: 3,
            support_tickets: 3,
            code_issues: 2,
            alerts: 2,
            saas_chaos_every_n: 3,
            cli_fail_every_n: 5,
            crash_and_recover: true,
            seed: 42,
            use_live_cli: false,
            events_per_route: 2,
            use_kms_vault_onboarding: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaasDeliveryRecord {
    pub method: String,
    pub path: String,
    pub status_code: u16,
    pub body_preview: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WorldSimReport {
    pub enterprise_name: String,
    pub seed: u64,
    pub ingress_accepted: usize,
    pub ingress_rejected: usize,
    pub ingress_errors: Vec<String>,
    pub ingress_duplicates_rejected: usize,
    pub invalid_hmac_rejected: bool,
    pub unauthorized_post_rejected: bool,
    pub saas_requests_delivered: usize,
    pub saas_chaos_errors_injected: usize,
    pub crash_recovery_passed: bool,
    pub pre_crash_wal_seq: u64,
    pub post_recovery_wal_seq: u64,
    pub founder_decisions_signed: usize,
    pub benchmark_self_sustaining: bool,
    pub benchmark_total_score: u32,
    pub simulated_revenue: i128,
    pub tasks_passed: u64,
    pub tasks_failed: u64,
    pub outbox_pending: usize,
    pub ledger_floors_intact: bool,
    pub declared_ingress_routes: usize,
    pub declared_egress_count: usize,
    pub seeded_entry_queues: Vec<String>,
    pub anomaly_messages: Vec<String>,
    pub benchmark_blockers: Vec<String>,
    pub benchmark_factors: Vec<Value>,
    pub saas_paths_hit: HashMap<String, usize>,
    pub vault_bindings_count: usize,
    pub sigv4_headers_observed: usize,
}

#[derive(Debug, Clone)]
pub(super) struct IngressSpec {
    pub(super) tool: String,
    pub(super) event: String,
    pub(super) is_intake: bool,
}

#[derive(Debug, Clone)]
pub(super) struct EdlWorldSpec {
    pub(super) steward_seats: Vec<String>,
    pub(super) has_operating: bool,
    pub(super) has_escrow: bool,
    pub(super) ingress_routes: Vec<IngressSpec>,
    pub(super) declared_egress_count: usize,
    pub(super) egress_tools: Vec<String>,
    pub(super) entry_queues: Vec<String>,
}

/// Inspects any compiled EDL design to discover stewards, ledger roles, ingress routes,
/// egress declarations, and entry queues without hardcoding enterprise-specific names.
pub(super) fn introspect_edl(path: &Path) -> Result<EdlWorldSpec, WorldSimError> {
    let source = std::fs::read_to_string(path)?;
    let ast = parse_edl(&source).map_err(|e| WorldSimError::Spec(format!("Parse error: {}", e)))?;
    check_ast(&ast).map_err(|errs| {
        let joined = errs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        WorldSimError::Spec(format!("Checker error: {}", joined))
    })?;
    let net = CyberneticPetriNet::link(&ast)
        .map_err(|e| WorldSimError::Spec(format!("Linker error: {}", e)))?;

    let mut seats = BTreeSet::new();
    seats.insert("founder".to_string());
    for actor in ast.all_actors() {
        if actor.kind == ActorKind::Human {
            seats.insert(actor.name.clone());
        }
    }
    if let Some(ref st) = net.stewards {
        for seat in &st.seats {
            seats.insert(seat.clone());
        }
    }

    let has_operating = net.ledger_with_role(LedgerRole::Operating).is_some();
    let has_escrow = net.ledger_with_role(LedgerRole::Escrow).is_some();

    let mut seen_routes = HashSet::new();
    let mut ingress_routes = Vec::new();
    for route in &net.ingress {
        let key = (route.tool.clone(), route.event.clone());
        if seen_routes.insert(key) {
            let is_intake = matches!(route.actions.first(), Some(RouteAction::Inject(_)));
            ingress_routes.push(IngressSpec {
                tool: route.tool.clone(),
                event: route.event.clone(),
                is_intake,
            });
        }
    }

    let entry_queues = if net.live_marking.is_empty() && !ingress_routes.iter().any(|r| r.is_intake) {
        discover_entry_queues(&net)
    } else {
        Vec::new()
    };

    let egress_tools: Vec<String> = net
        .egress
        .iter()
        .map(|e| e.tool.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    Ok(EdlWorldSpec {
        steward_seats: seats.into_iter().collect(),
        has_operating,
        has_escrow,
        ingress_routes,
        declared_egress_count: net.egress.len(),
        egress_tools,
        entry_queues,
    })
}

fn discover_entry_queues(net: &CyberneticPetriNet) -> Vec<String> {
    let mut target_places: HashSet<PlaceId> = HashSet::new();
    for t in &net.transitions {
        let mut outs: Vec<PlaceId> = t.ok_place.into_iter().chain(t.err_place).collect();
        if let TransitionTargetKind::DirectState(pid) = t.target {
            outs.push(pid);
        }
        outs.extend(t.when_branches.iter().map(|w| w.target_place));
        for pid in outs {
            if pid != t.source_place {
                target_places.insert(pid);
            }
        }
    }

    let mut roots = Vec::new();
    let mut seen = HashSet::new();
    for t in &net.transitions {
        if target_places.contains(&t.source_place) {
            continue;
        }
        if let Some(place) = net.places.get(t.source_place.0 as usize) {
            if matches!(place.kind, PlaceKind::EntityQueue { .. }) && seen.insert(place.name.clone()) {
                roots.push(place.name.clone());
            }
        }
    }
    if !roots.is_empty() {
        return roots;
    }

    // Fallback for cyclic workflows where every transition source is also a transition target.
    for t in &net.transitions {
        if let Some(place) = net.places.get(t.source_place.0 as usize) {
            if matches!(place.kind, PlaceKind::EntityQueue { .. }) && seen.insert(place.name.clone()) {
                roots.push(place.name.clone());
            }
        }
    }
    if !roots.is_empty() {
        return roots;
    }

    net.places
        .iter()
        .find(|p| matches!(p.kind, PlaceKind::EntityQueue { .. }))
        .map(|p| vec![p.name.clone()])
        .unwrap_or_default()
}

pub(super) fn route_event_count(cfg: &WorldSimConfig, spec: &EdlWorldSpec, route: &IngressSpec) -> u32 {
    if !route.is_intake {
        return 0;
    }
    if spec.has_operating
        && route.tool == "stripe"
        && matches!(
            route.event.as_str(),
            "invoice.paid" | "invoice.payment_failed" | "charge.dispute.created" | "invoice.disputed"
        )
    {
        return 0;
    }
    match (route.tool.as_str(), route.event.as_str()) {
        ("hubspot" | "gtm", "lead.created") => cfg.leads,
        ("chatwoot", "conversation_created") => cfg.support_tickets,
        ("gitea" | "github", "issues.opened") => cfg.code_issues,
        ("keep", "alert.firing") => cfg.alerts,
        _ => cfg.events_per_route,
    }
}

pub(super) fn synthesize_webhook_payload(tool: &str, event: &str, seed: u64, seq: u32, now_ts: u64) -> Value {
    let eid = format!("evt_sim_{}_{}_{}_{}", tool, seed, seq, event.replace('.', "_"));
    match (tool, event) {
        ("hubspot" | "gtm", "lead.created") => json!({
            "id": eid,
            "type": "lead.created",
            "lead_id": format!("lead_{}_{}", seed, seq),
            "email": format!("buyer{}_{}@sim-customer.com", seed, seq),
            "tier": "pro"
        }),
        ("chatwoot", "conversation_created") => json!({
            "id": eid,
            "event": "conversation_created",
            "conversation_id": 100 + seq,
            "content": format!("Customer inquiry #{}: verify webhook onboarding.", seq),
            "urgency": 2
        }),
        ("chatwoot", "conversation.resolved") => json!({
            "id": eid,
            "event": "conversation_status_changed",
            "status": "resolved",
            "conversation_id": 100 + seq
        }),
        ("gitea" | "github", "issues.opened") => json!({
            "id": eid,
            "event": "issues.opened",
            "issue": { "id": seq + 1, "title": format!("Simulated issue {}", seq) },
            "priority": 2
        }),
        ("gitea" | "github", "pull_request.merged") => json!({
            "id": eid,
            "event": "pull_request.closed",
            "pull_request": { "merged": true, "number": seq + 1 }
        }),
        ("gitea" | "github", "ci.failed.code") => json!({
            "id": eid,
            "event": "workflow_run.completed",
            "workflow_run": { "conclusion": "failure" },
            "repository": { "full_name": "sim/core" }
        }),
        ("gitea" | "github", "ci.failed.design") => json!({
            "id": eid,
            "event": "workflow_run.completed",
            "workflow_run": { "conclusion": "failure" },
            "repository": { "full_name": "sim/enterprise-design" }
        }),
        ("stripe" | "lago", _) => json!({
            "id": eid,
            "type": event,
            "livemode": false,
            "created": now_ts,
            "data": {
                "object": {
                    "id": format!("obj_{}_{}", seed, seq),
                    "customer": format!("cus_sim_{}", seq),
                    "amount_paid": 4900,
                    "currency": "usd"
                }
            }
        }),
        _ => json!({
            "id": eid,
            "event": event,
            "type": event,
            "source": tool,
            "seq": seq,
            "timestamp": now_ts,
            "summary": format!("Simulated {} {}", tool, event)
        }),
    }
}


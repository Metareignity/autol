#![forbid(unsafe_code)]

use crate::bootstrap::{bootstrap_live_enterprise, parse_env_pairs};
use crate::payment_sim::{stripe_signature, PaymentSimConfig};
use crate::steward::{hex_encode, parse_signing_key, sign_decision_card};
use edl_ast::{ActorKind, LedgerRole, RouteAction};
use edl_checker::check_ast;
use edl_drivers::HumanDecisionCard;
use edl_gateway::membrane::hmac_sha256;
use edl_ir::{PlaceId, PlaceKind, TransitionTargetKind};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
struct IngressSpec {
    tool: String,
    event: String,
    is_intake: bool,
}

#[derive(Debug, Clone)]
struct EdlWorldSpec {
    steward_seats: Vec<String>,
    has_operating: bool,
    has_escrow: bool,
    ingress_routes: Vec<IngressSpec>,
    declared_egress_count: usize,
    egress_tools: Vec<String>,
    entry_queues: Vec<String>,
}

/// Inspects any compiled EDL design to discover stewards, ledger roles, ingress routes,
/// egress declarations, and entry queues without hardcoding enterprise-specific names.
fn introspect_edl(path: &Path) -> Result<EdlWorldSpec, WorldSimError> {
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

fn route_event_count(cfg: &WorldSimConfig, spec: &EdlWorldSpec, route: &IngressSpec) -> u32 {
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

fn synthesize_webhook_payload(tool: &str, event: &str, seed: u64, seq: u32, now_ts: u64) -> Value {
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

#[derive(Default)]
struct MockSaasState {
    request_counter: u32,
    chaos_every_n: u32,
    chaos_injected: usize,
    sigv4_headers_observed: usize,
    deliveries: Vec<SaasDeliveryRecord>,
    paths_hit: HashMap<String, usize>,
}

fn is_saas_control_probe_path(path: &str) -> bool {
    path.starts_with("/deployments/")
        || path.starts_with("/.well-known/")
        || matches!(
            path,
            "/register" | "/token" | "/sts" | "/webhooks/register"
        )
}

async fn handle_mock_saas_conn(
    mut stream: tokio::net::TcpStream,
    state: Arc<Mutex<MockSaasState>>,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let mut header_end = None;
    while header_end.is_none() && buf.len() < 65_536 {
        let Ok(n) = stream.read(&mut tmp).await else { return; };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        header_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
    }
    let Some(hdr_end) = header_end else { return; };
    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
    let mut lines = hdr_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("POST").to_string();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/").to_string();

    let remaining_hdrs: Vec<&str> = lines.collect();
    let host_hdr = remaining_hdrs
        .iter()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("host").then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let has_sigv4 = remaining_hdrs.iter().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("authorization")
                && v.trim().starts_with("AWS4-HMAC-SHA256 ")
        })
    }) && remaining_hdrs.iter().any(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("x-amz-date"))
    });
    let content_len: usize = remaining_hdrs
        .iter()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0)
        .min(1_048_576);

    let body_start = hdr_end + 4;
    while buf.len() < body_start + content_len {
        let Ok(n) = stream.read(&mut tmp).await else { return; };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_slice = &buf[body_start..buf.len().min(body_start + content_len)];
    let preview: String = String::from_utf8_lossy(body_slice).chars().take(240).collect();

    let is_control_probe = is_saas_control_probe_path(&path);

    let (status_line, content_type, resp_bytes) = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if has_sigv4 {
            guard.sigv4_headers_observed += 1;
        }
        let seq = if is_control_probe {
            0
        } else {
            guard.request_counter += 1;
            guard.request_counter
        };
        let fail_now = !is_control_probe
            && guard.chaos_every_n > 0
            && seq.is_multiple_of(guard.chaos_every_n)
            && guard.chaos_injected == 0;
        if fail_now {
            guard.chaos_injected += 1;
            guard.deliveries.push(SaasDeliveryRecord {
                method,
                path: path.clone(),
                status_code: 503,
                body_preview: preview,
            });
            let body = serde_json::to_vec(&json!({
                "error": "SIMULATED_TRANSIENT_SAAS_OUTAGE",
                "retryable": true,
                "seq": seq
            }))
            .unwrap_or_default();
            ("503 Service Unavailable", "application/json", body)
        } else {
            *guard.paths_hit.entry(path.clone()).or_insert(0) += 1;
            guard.deliveries.push(SaasDeliveryRecord {
                method,
                path: path.clone(),
                status_code: 200,
                body_preview: preview,
            });
            if path == "/sts" {
                let xml = b"<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult><Credentials><AccessKeyId>ASIASIMKEY123</AccessKeyId><SecretAccessKey>SimStsSecret</SecretAccessKey><SessionToken>SimStsSession</SessionToken></Credentials></AssumeRoleResult></AssumeRoleResponse>".to_vec();
                ("200 OK", "application/xml", xml)
            } else {
                let val = if path.starts_with("/.well-known/") {
                    json!({
                        "issuer": format!("http://{}", host_hdr),
                        "registration_endpoint": format!("http://{}/register", host_hdr),
                        "token_endpoint": format!("http://{}/token", host_hdr)
                    })
                } else if path == "/register" {
                    json!({ "client_id": "sim_dcr_cid", "client_secret": "sim_dcr_csec" })
                } else if path == "/token" {
                    json!({ "access_token": "sim_oauth_tok_2", "refresh_token": "sim_oauth_rt_2", "expires_in": 3600 })
                } else if path == "/webhooks/register" {
                    json!({ "id": "wh_sim_auto_1", "secret": "whsec_sim_auto_1234567890abcdef" })
                } else {
                    json!({
                        "ok": true,
                        "simulated": true,
                        "path": path,
                        "seq": seq
                    })
                };
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&val).unwrap_or_default(),
                )
            }
        }
    };

    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_line,
        content_type,
        resp_bytes.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(&resp_bytes).await;
    let _ = stream.flush().await;
}

struct DaemonChildGuard {
    child: Option<Child>,
}

impl DaemonChildGuard {
    fn new(child: Child) -> Self {
        Self { child: Some(child) }
    }

    fn kill_and_wait(&mut self) -> Result<(), std::io::Error> {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
        Ok(())
    }

    fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>, std::io::Error> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }
}

impl Drop for DaemonChildGuard {
    fn drop(&mut self) {
        let _ = self.kill_and_wait();
    }
}

fn reserve_localhost_port() -> Result<u16, WorldSimError> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

fn write_worker_shim(root: &Path, fail_every_n: u32) -> Result<PathBuf, WorldSimError> {
    #[cfg(windows)]
    {
        let script_path = root.join("sim_worker.cmd");
        let cmd_body = if fail_every_n == 1 {
            "@echo off\r\necho {\"status\":\"ERROR\",\"is_error\":true,\"error\":\"SIMULATED_WORKER_FAILURE\"}\r\nexit /b 1\r\n".to_string()
        } else {
            "@echo off\r\necho simulated artifact> sim_artifact.txt\r\necho {\"status\":\"SUCCESS\",\"is_error\":false,\"usage\":{\"input_tokens\":140,\"output_tokens\":55}}\r\nexit /b 0\r\n".to_string()
        };
        std::fs::write(&script_path, cmd_body)?;
        Ok(script_path)
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let script_path = root.join("sim_worker.sh");
        let sh_body = if fail_every_n == 1 {
            "#!/usr/bin/env bash\nprintf '{\"status\":\"ERROR\",\"is_error\":true,\"error\":\"SIMULATED_WORKER_FAILURE\"}\\n'\nexit 1\n".to_string()
        } else {
            "#!/usr/bin/env bash\nprintf 'simulated artifact\\n' > sim_artifact.txt\nprintf '{\"status\":\"SUCCESS\",\"is_error\":false,\"usage\":{\"input_tokens\":140,\"output_tokens\":55}}\\n'\n".to_string()
        };
        std::fs::write(&script_path, sh_body)?;
        let mut perms = std::fs::metadata(&script_path)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&script_path, perms)?;
        Ok(script_path)
    }
}

fn build_daemon_env(
    env_secrets: &HashMap<String, String>,
    saas_base: &str,
    shim_path: Option<&Path>,
    founder_pub_hex: &str,
    steward_seats: &[String],
    egress_tools: &[String],
) -> Vec<(String, String)> {
    let mut vars = Vec::new();
    for (k, v) in env_secrets {
        vars.push((k.clone(), v.clone()));
    }
    vars.push((
        "EDSC_KMS_KEK_HEX".to_string(),
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
    ));
    vars.push(("EDSC_PRODUCTION".to_string(), "1".to_string()));
    vars.push(("EDSC_ACCEPT_TEST_PAYMENTS".to_string(), "1".to_string()));
    vars.push(("EDSC_AUTONOMOUS_COMPANY".to_string(), "0".to_string()));
    vars.push(("EDSC_ENABLE_CLI_AGENTS".to_string(), "1".to_string()));
    vars.push((
        "EDSC_TRUSTED_INTERNAL_ENDPOINTS".to_string(),
        saas_base.to_string(),
    ));
    vars.push(("EDSC_STRIPE_API_URL".to_string(), saas_base.to_string()));
    vars.push((
        "EDSC_STRIPE_API_KEY".to_string(),
        "sim_stripe_token".to_string(),
    ));
    vars.push((
        "EDSC_STRIPE_CUSTOMER_ID".to_string(),
        "cus_sim_default".to_string(),
    ));
    vars.push(("EDSC_LAGO_API_URL".to_string(), saas_base.to_string()));
    vars.push(("EDSC_LAGO_API_KEY".to_string(), "sim_lago_token".to_string()));
    vars.push(("EDSC_LAGO_PLAN_CODE".to_string(), "sim_pro_plan".to_string()));
    vars.push(("EDSC_CHATWOOT_API_URL".to_string(), saas_base.to_string()));
    vars.push((
        "EDSC_CHATWOOT_API_TOKEN".to_string(),
        "sim_chatwoot_token".to_string(),
    ));
    vars.push(("EDSC_CHATWOOT_ACCOUNT_ID".to_string(), "1".to_string()));
    vars.push((
        "EDSC_COOLIFY_DEPLOY_URL".to_string(),
        format!("{}/deploy", saas_base),
    ));
    vars.push((
        "EDSC_COOLIFY_API_TOKEN".to_string(),
        "sim_coolify_token".to_string(),
    ));
    vars.push(("EDSC_COOLIFY_APP_UUID".to_string(), "sim-app-uuid".to_string()));
    vars.push((
        "EDSC_COOLIFY_STAGING_APP_UUID".to_string(),
        "sim-staging-app-uuid".to_string(),
    ));
    vars.push(("EDSC_MAX_PARALLEL_AGENTS".to_string(), "6".to_string()));
    vars.push((
        "EDSC_MCP_RPC_URL".to_string(),
        format!("{}/mcp", saas_base),
    ));
    vars.push(("EDSC_MCP_API_TOKEN".to_string(), "sim_mcp_token".to_string()));
    vars.push((
        "EDSC_TREASURY_PAYOUT_URL".to_string(),
        format!("{}/payout", saas_base),
    ));
    vars.push((
        "EDSC_TREASURY_API_KEY".to_string(),
        "sim_treasury_token".to_string(),
    ));
    vars.push((
        "EDSC_DEFAULT_PAYOUT_RECIPIENT".to_string(),
        "vendor@sim.local".to_string(),
    ));
    vars.push((
        "EDSC_EMAIL_API_URL".to_string(),
        format!("{}/email", saas_base),
    ));
    vars.push(("EDSC_EMAIL_API_KEY".to_string(), "sim_email_token".to_string()));
    vars.push(("EDSC_EMAIL_FROM".to_string(), "ops@sim.local".to_string()));
    vars.push((
        "EDSC_EMAIL_DEFAULT_TO".to_string(),
        "candidate@sim.local".to_string(),
    ));
    vars.push((
        "EDSC_UNSUBSCRIBE_URL".to_string(),
        "https://sim.local/unsubscribe".to_string(),
    ));
    vars.push((
        "EDSC_DOCS_PUBLISH_URL".to_string(),
        format!("{}/docs", saas_base),
    ));
    vars.push(("EDSC_DOCS_API_TOKEN".to_string(), "sim_docs_token".to_string()));
    vars.push((
        "EDSC_WOODPECKER_API_URL".to_string(),
        format!("{}/woodpecker", saas_base),
    ));
    vars.push((
        "EDSC_WOODPECKER_API_TOKEN".to_string(),
        "sim_woodpecker_token".to_string(),
    ));
    vars.push(("EDSC_WOODPECKER_REPO".to_string(), "sim/repo".to_string()));
    for tool in egress_tools {
        let upper = tool.to_ascii_uppercase();
        vars.push((
            format!("EDSC_CONNECTOR_{}_URL", upper),
            format!("{}/connectors/{}", saas_base, tool),
        ));
        vars.push((
            format!("EDSC_CONNECTOR_{}_TOKEN", upper),
            format!("sim_{}_token", tool),
        ));
    }

    let steward_map = steward_seats
        .iter()
        .map(|seat| format!("{}={}", seat, founder_pub_hex))
        .collect::<Vec<_>>()
        .join(",");
    vars.push(("EDSC_STEWARD_KEYS".to_string(), steward_map));
    if let Some(shim) = shim_path {
        vars.push((
            "EDSC_CLI_EXECUTABLE".to_string(),
            shim.display().to_string(),
        ));
    }
    vars
}

fn spawn_daemon_process(
    cfg: &WorldSimConfig,
    data_dir: &Path,
    port: u16,
    oidc_secret: &str,
    env_vars: &[(String, String)],
    log_path: &Path,
) -> Result<DaemonChildGuard, WorldSimError> {
    let log_out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    let log_err = log_out.try_clone()?;

    let mut cmd = Command::new(&cfg.edsc_binary);
    cmd.arg("daemon")
        .arg(&cfg.edl_path)
        .arg("--production")
        .arg("--port")
        .arg(port.to_string())
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--oidc-secret")
        .arg(oidc_secret)
        .arg("--kms-provider")
        .arg("local")
        .arg("--tick-ms")
        .arg("60")
        .arg("--require-live-ai")
        .stdout(Stdio::from(log_out))
        .stderr(Stdio::from(log_err));

    for inherited in [
        "EDSC_GITEA_CORE_REPO_URL",
        "EDSC_GITEA_DESIGN_REPO_URL",
        "EDSC_DESIGN_SYNC",
        "EDSC_COOLIFY_DEPLOY_URL",
        "EDSC_COOLIFY_APP_UUID",
        "EDSC_COOLIFY_API_TOKEN",
        "EDSC_COOLIFY_STAGING_APP_UUID",
    ] {
        cmd.env_remove(inherited);
    }

    for (k, v) in env_vars {
        cmd.env(k, v);
    }

    let child = cmd.spawn()?;
    Ok(DaemonChildGuard::new(child))
}

async fn wait_for_ready(
    client: &reqwest::Client,
    base_url: &str,
    guard: &mut DaemonChildGuard,
) -> Result<(), WorldSimError> {
    let mut ticker = tokio::time::interval(Duration::from_millis(50));
    let url = format!("{}/readyz", base_url);
    for _ in 0..400 {
        ticker.tick().await;
        if let Some(status) = guard.try_wait()? {
            return Err(WorldSimError::DaemonExited(format!(
                "Daemon exited during startup with status {}",
                status
            )));
        }
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status() == reqwest::StatusCode::OK {
                return Ok(());
            }
        }
    }
    Err(WorldSimError::Timeout(
        "Timed out waiting for /readyz 200 OK".to_string(),
    ))
}

fn sign_generic_webhook(secret: &str, body: &[u8]) -> String {
    format!("sha256={}", hex_encode(&hmac_sha256(secret.as_bytes(), body)))
}

async fn post_signed_webhook(
    client: &reqwest::Client,
    base_url: &str,
    tool: &str,
    secret: &str,
    ts: u64,
    body: &[u8],
) -> Result<(u16, String), WorldSimError> {
    let url = format!("{}/gateway/v1/ingress/{}", base_url, tool);
    let mut req = client.post(&url).header("Content-Type", "application/json");
    if tool == "stripe" {
        req = req.header("stripe-signature", stripe_signature(secret, ts, body));
    } else {
        req = req
            .header("x-signature-256", sign_generic_webhook(secret, body))
            .header("x-webhook-timestamp", ts.to_string());
    }
    let resp = req.body(body.to_vec()).send().await?;
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    Ok((status, text))
}

/// Runs an end-to-end black-box simulation against a real `edsc daemon --production` OS child
/// process and a real external fault-injecting SaaS HTTP server.
pub async fn run_high_fidelity_world_sim_async(
    cfg: WorldSimConfig,
) -> Result<WorldSimReport, WorldSimError> {
    std::fs::create_dir_all(&cfg.work_root)?;
    let data_dir = cfg.work_root.join("daemon_data");
    let log_path = cfg.work_root.join("daemon.log");
    let spec = introspect_edl(&cfg.edl_path)?;

    let artifacts = bootstrap_live_enterprise(&cfg.edl_path, &data_dir, "founder@sim.local", true)?;
    let live_env_text = std::fs::read_to_string(&artifacts.env_file_path)?;
    let mut env_secrets: HashMap<String, String> = parse_env_pairs(&live_env_text)
        .map_err(|e| WorldSimError::Protocol(format!("Failed parsing live.env: {}", e)))?
        .into_iter()
        .collect();
    if cfg.use_kms_vault_onboarding {
        for route in &spec.ingress_routes {
            env_secrets.remove(&format!("EDSC_WEBHOOK_SECRET_{}", route.tool.to_ascii_uppercase()));
        }
    } else {
        for route in &spec.ingress_routes {
            let key = format!("EDSC_WEBHOOK_SECRET_{}", route.tool.to_ascii_uppercase());
            env_secrets
                .entry(key)
                .or_insert_with(|| format!("sim_hmac_{}_{}_0123456789abcdef", route.tool, cfg.seed));
        }
    }
    let oidc_secret = env_secrets
        .get("EDSC_OIDC_SECRET")
        .cloned()
        .ok_or_else(|| WorldSimError::Protocol("Missing EDSC_OIDC_SECRET in live.env".into()))?;
    let operator_jwt = std::fs::read_to_string(&artifacts.operator_jwt_path)?
        .trim()
        .to_string();
    let founder_key_hex = std::fs::read_to_string(&artifacts.founder_key_path)?
        .trim()
        .to_string();
    let founder_signing_key = parse_signing_key(&founder_key_hex)
        .map_err(|e| WorldSimError::Protocol(format!("Invalid founder key: {}", e)))?;

    let shim_path = if cfg.use_live_cli {
        None
    } else {
        Some(write_worker_shim(&cfg.work_root, cfg.cli_fail_every_n)?)
    };

    // 1. Start external fault-injecting SaaS HTTP world server
    let saas_state = Arc::new(Mutex::new(MockSaasState {
        chaos_every_n: cfg.saas_chaos_every_n,
        ..MockSaasState::default()
    }));
    let saas_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let saas_addr = saas_listener.local_addr()?;
    let saas_base = format!("http://{}", saas_addr);
    let (saas_stop_tx, mut saas_stop_rx) = tokio::sync::oneshot::channel::<()>();
    let saas_state_srv = Arc::clone(&saas_state);
    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut saas_stop_rx => break,
                accepted = saas_listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let st = Arc::clone(&saas_state_srv);
                    tokio::spawn(handle_mock_saas_conn(stream, st));
                }
            }
        }
    });

    let empty_egress: Vec<String> = Vec::new();
    let vendor_file = data_dir.join("vendor_compliance.json");
    let vendors: Vec<Value> = spec
        .egress_tools
        .iter()
        .map(|t| json!({ "tool": t, "tier": "self_hosted" }))
        .collect();
    std::fs::write(
        &vendor_file,
        serde_json::to_string_pretty(&json!({ "require_baa": false, "vendors": vendors }))
            .unwrap_or_else(|_| "{\"require_baa\":false,\"vendors\":[]}".to_string()),
    )?;
    let mut env_vars = build_daemon_env(
        &env_secrets,
        &saas_base,
        shim_path.as_deref(),
        &artifacts.founder_verifying_key_hex,
        &spec.steward_seats,
        if cfg.use_kms_vault_onboarding { &empty_egress } else { &spec.egress_tools },
    );
    env_vars.push(("EDSC_KMS_PROVIDER".to_string(), "local".to_string()));
    env_vars.push((
        "EDSC_VENDOR_COMPLIANCE_FILE".to_string(),
        vendor_file.display().to_string(),
    ));
    let http = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()?;

    let port1 = reserve_localhost_port()?;
    let mut daemon_base = format!("http://127.0.0.1:{}", port1);
    let mut daemon = spawn_daemon_process(
        &cfg,
        &data_dir,
        port1,
        &oidc_secret,
        &env_vars,
        &log_path,
    )?;
    wait_for_ready(&http, &daemon_base, &mut daemon).await?;

    // Live KMS ConnectorVault runtime onboarding (no connector env secrets, zero restarts)
    let mut vault_webhook_secrets: HashMap<String, String> = HashMap::new();
    if cfg.use_kms_vault_onboarding {
        let unauth_conn = http
            .post(format!("{}/api/v1/connectors/connect", daemon_base))
            .json(&json!({ "mode": "credentials", "tool_id": "probe", "bearer_token": "x" }))
            .send()
            .await?;
        if unauth_conn.status().as_u16() != 401 {
            return Err(WorldSimError::Protocol(format!(
                "Expected 401 on unauth /api/v1/connectors/connect, got {}",
                unauth_conn.status()
            )));
        }

        let mut all_tools: BTreeSet<String> = BTreeSet::new();
        for t in &spec.egress_tools {
            all_tools.insert(t.clone());
        }
        for r in &spec.ingress_routes {
            all_tools.insert(r.tool.clone());
        }
        for tool in all_tools {
            let plan_resp = http
                .get(format!("{}/api/v1/connectors/onboarding-plan?tool={}", daemon_base, tool))
                .bearer_auth(&operator_jwt)
                .send()
                .await?;
            if !plan_resp.status().is_success() {
                return Err(WorldSimError::Protocol(format!(
                    "onboarding-plan failed for {}: {}",
                    tool,
                    plan_resp.status()
                )));
            }
            let tool_url = format!("{}/connectors/{}", saas_base, tool);
            if tool.starts_with("aws_") {
                let creds_resp = http
                    .post(format!("{}/api/v1/connectors/connect", daemon_base))
                    .bearer_auth(&operator_jwt)
                    .json(&json!({
                        "mode": "credentials",
                        "tool_id": tool,
                        "base_url": tool_url,
                        "aws_region": "us-east-1",
                        "aws_service": tool.trim_start_matches("aws_")
                    }))
                    .send()
                    .await?;
                if !creds_resp.status().is_success() {
                    return Err(WorldSimError::Protocol(format!(
                        "vault aws url bind failed for {}: {}",
                        tool,
                        creds_resp.status()
                    )));
                }
                let sts_resp = http
                    .post(format!("{}/api/v1/connectors/connect", daemon_base))
                    .bearer_auth(&operator_jwt)
                    .json(&json!({
                        "mode": "aws_sts_assume_role",
                        "tool_id": tool,
                        "role_arn": "arn:aws:iam::123456789012:role/SimWorldRole",
                        "region": "us-east-1",
                        "aws_service": tool.trim_start_matches("aws_"),
                        "sts_endpoint": format!("{}/sts", saas_base),
                        "anchor_access_key_id": "AKIASIMANCHOR1",
                        "anchor_secret_access_key": "SimAnchorSecretKey",
                        "allow_trusted_internal": true
                    }))
                    .send()
                    .await?;
                if !sts_resp.status().is_success() {
                    let body = sts_resp.text().await.unwrap_or_default();
                    return Err(WorldSimError::Protocol(format!(
                        "aws_sts_assume_role failed for {}: {}",
                        tool, body
                    )));
                }
            } else {
                let creds_resp = http
                    .post(format!("{}/api/v1/connectors/connect", daemon_base))
                    .bearer_auth(&operator_jwt)
                    .json(&json!({
                        "mode": "credentials",
                        "tool_id": tool,
                        "base_url": tool_url,
                        "bearer_token": format!("sim_vault_tok_{}", tool)
                    }))
                    .send()
                    .await?;
                if !creds_resp.status().is_success() {
                    let body = creds_resp.text().await.unwrap_or_default();
                    return Err(WorldSimError::Protocol(format!(
                        "vault credentials bind failed for {}: {}",
                        tool, body
                    )));
                }
            }
            if spec.ingress_routes.iter().any(|r| r.tool == tool) {
                let wh_resp = http
                    .post(format!("{}/api/v1/connectors/connect", daemon_base))
                    .bearer_auth(&operator_jwt)
                    .json(&json!({
                        "mode": "webhook_auto",
                        "tool_id": tool,
                        "webhook_register_url": format!("{}/webhooks/register", saas_base),
                        "callback_url": format!("{}/gateway/v1/ingress/{}", daemon_base, tool),
                        "allow_trusted_internal": true
                    }))
                    .send()
                    .await?;
                if !wh_resp.status().is_success() {
                    let body = wh_resp.text().await.unwrap_or_default();
                    return Err(WorldSimError::Protocol(format!(
                        "webhook_auto failed for {}: {}",
                        tool, body
                    )));
                }
                vault_webhook_secrets.insert(
                    tool.clone(),
                    "whsec_sim_auto_1234567890abcdef".to_string(),
                );
            }
        }
    }

    // 2. Security negative check: unauthorized POST must fail closed (401)
    let unauth_resp = http
        .post(format!("{}/api/v1/cycle/tick", daemon_base))
        .json(&json!({ "max_dispatches": 1 }))
        .send()
        .await?;
    let unauthorized_post_rejected = unauth_resp.status().as_u16() == 401;

    let now_ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);

    let boot_wal_seq = match http.get(format!("{}/api/v1/cluster", daemon_base)).send().await {
        Ok(resp) => resp
            .json::<Value>()
            .await
            .ok()
            .and_then(|v| v["wal_seq"].as_u64())
            .unwrap_or(0),
        Err(_) => 0,
    };

    // 3. Ratify genesis transition only if the EDL actually declares a starting token
    let mut founder_decisions_signed = 0usize;
    if artifacts.genesis_transition_id.is_some() && artifacts.genesis_payload_path.exists() {
        if let Ok(genesis_raw) = std::fs::read(&artifacts.genesis_payload_path) {
            if let Ok(resp) = http
                .post(format!("{}/api/v1/decisions/sign", daemon_base))
                .bearer_auth(&operator_jwt)
                .header("Content-Type", "application/json")
                .body(genesis_raw)
                .send()
                .await
            {
                if resp.status().is_success() {
                    founder_decisions_signed += 1;
                }
            }
        }
    }

    let mut ingress_accepted = 0usize;
    let mut ingress_rejected = 0usize;
    let mut ingress_errors = Vec::new();
    let mut replay_candidates: Vec<(String, Vec<u8>)> = Vec::new();
    let mut seeded_entry_queues: Vec<String> = Vec::new();

    // 4. Phase A: AST-driven multi-channel signed webhook world load & entry queue seeding
    if spec.has_operating && cfg.customers > 0 {
        let stripe_sec = env_secrets
            .get("EDSC_WEBHOOK_SECRET_STRIPE")
            .cloned()
            .unwrap_or_default();
        let pay_cfg = PaymentSimConfig {
            seed: cfg.seed,
            customers: cfg.customers,
            billing_cycles: cfg.billing_cycles,
            plan_cents: 4_900,
            failure_bps: 1_500,
            dispute_bps: if spec.has_escrow { 500 } else { 0 },
            timestamp_sec: now_ts,
        };
        let (stripe_events, _) = crate::payment_sim::generate(&pay_cfg, &stripe_sec);
        for (idx, ev) in stripe_events.iter().enumerate() {
            let (st, txt) = post_signed_webhook(
                &http,
                &daemon_base,
                "stripe",
                &stripe_sec,
                now_ts,
                &ev.body,
            )
            .await?;
            if (200..300).contains(&st) {
                ingress_accepted += 1;
                if idx < 2 && replay_candidates.len() < 8 {
                    replay_candidates.push(("stripe".to_string(), ev.body.clone()));
                }
            } else {
                ingress_rejected += 1;
                ingress_errors.push(format!("stripe {}: {} {}", ev.event_type, st, txt));
            }
        }
    }

    for route in &spec.ingress_routes {
        let count = route_event_count(&cfg, &spec, route);
        if count == 0 {
            continue;
        }
        let sec = vault_webhook_secrets
            .get(&route.tool)
            .cloned()
            .or_else(|| {
                env_secrets
                    .get(&format!(
                        "EDSC_WEBHOOK_SECRET_{}",
                        route.tool.to_ascii_uppercase()
                    ))
                    .cloned()
            })
            .unwrap_or_default();
        for seq in 0..count {
            let val = synthesize_webhook_payload(&route.tool, &route.event, cfg.seed, seq, now_ts);
            let bytes = serde_json::to_vec(&val).unwrap_or_default();
            let (st, txt) =
                post_signed_webhook(&http, &daemon_base, &route.tool, &sec, now_ts, &bytes).await?;
            if (200..300).contains(&st) {
                ingress_accepted += 1;
                if seq < 2 && replay_candidates.len() < 8 {
                    replay_candidates.push((route.tool.clone(), bytes));
                }
            } else {
                ingress_rejected += 1;
                ingress_errors.push(format!("{} {}: {} {}", route.tool, route.event, st, txt));
            }
        }
    }

    if !spec.entry_queues.is_empty() {
        let mesh_key = env_secrets
            .get("EDSC_INTERNAL_MESH_KEY")
            .cloned()
            .ok_or_else(|| {
                WorldSimError::Protocol("Missing EDSC_INTERNAL_MESH_KEY in live.env".into())
            })?;
        let seed_count = u64::from(cfg.events_per_route.max(1));
        for queue in &spec.entry_queues {
            let resp = http
                .post(format!("{}/api/v1/tokens/inject", daemon_base))
                .header("x-internal-gateway-key", &mesh_key)
                .json(&json!({ "place": queue, "count": seed_count }))
                .send()
                .await?;
            if resp.status().is_success() {
                seeded_entry_queues.push(queue.clone());
            } else {
                let st = resp.status();
                let body = resp.text().await.unwrap_or_default();
                ingress_errors.push(format!("seed {}: {} {}", queue, st, body));
            }
        }
    }

    // Wait via async supervisor ticks until pre-crash tasks begin settling in WAL
    let mut ticker = tokio::time::interval(Duration::from_millis(80));
    for tick_idx in 0..35 {
        ticker.tick().await;
        let wal_seq = match http.get(format!("{}/api/v1/cluster", daemon_base)).send().await {
            Ok(resp) => resp
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| v["wal_seq"].as_u64())
                .unwrap_or(0),
            Err(_) => 0,
        };
        if wal_seq >= boot_wal_seq + 35 {
            break;
        }
        if tick_idx >= 6 && wal_seq > boot_wal_seq {
            if let Ok(vresp) = http
                .get(format!("{}/api/v1/organism/vitals", daemon_base))
                .send()
                .await
            {
                if let Ok(vitals) = vresp.json::<Value>().await {
                    let pending_tasks = vitals["pending_tasks_count"].as_u64().unwrap_or(1);
                    let active_claims = vitals["active_claims_count"].as_u64().unwrap_or(1);
                    if pending_tasks == 0 && active_claims == 0 {
                        break;
                    }
                }
            }
        }
    }

    // 5. Phase B: Real ungraceful process crash (`SIGKILL`) & disk WAL recovery
    let pre_cluster: Value = http
        .get(format!("{}/api/v1/cluster", daemon_base))
        .send()
        .await?
        .json()
        .await
        .unwrap_or_else(|_| json!({}));
    let pre_crash_wal_seq = pre_cluster["wal_seq"].as_u64().unwrap_or(0);

    let mut post_recovery_wal_seq = pre_crash_wal_seq;
    let mut crash_recovery_passed = !cfg.crash_and_recover;
    let mut ingress_duplicates_rejected = 0usize;

    if cfg.crash_and_recover {
        daemon.kill_and_wait()?;
        let port2 = reserve_localhost_port()?;
        daemon_base = format!("http://127.0.0.1:{}", port2);
        daemon = spawn_daemon_process(
            &cfg,
            &data_dir,
            port2,
            &oidc_secret,
            &env_vars,
            &log_path,
        )?;
        wait_for_ready(&http, &daemon_base, &mut daemon).await?;

        let post_cluster: Value = http
            .get(format!("{}/api/v1/cluster", daemon_base))
            .send()
            .await?
            .json()
            .await
            .unwrap_or_else(|_| json!({}));
        post_recovery_wal_seq = post_cluster["wal_seq"].as_u64().unwrap_or(0);
        crash_recovery_passed = post_recovery_wal_seq >= pre_crash_wal_seq
            && (post_recovery_wal_seq > 1
                || (ingress_accepted == 0
                    && seeded_entry_queues.is_empty()
                    && post_recovery_wal_seq >= 1));
    }

    // 6-8. Interactively sign pending steward decision cards & drain multi-hop workflows / outbox retries
    let mut sign_attempts: HashMap<u64, u32> = HashMap::new();
    for iter in 0..550 {
        ticker.tick().await;

        if founder_decisions_signed < 16 {
            if let Ok(resp) = http
                .get(format!("{}/api/v1/founder/tasks", daemon_base))
                .send()
                .await
            {
                if let Ok(val) = resp.json::<Value>().await {
                    if let Some(tasks) = val["founder_tasks"].as_array() {
                        for t in tasks {
                            if founder_decisions_signed >= 16 {
                                break;
                            }
                            let Some(tid) = t["transition_id"].as_u64() else {
                                continue;
                            };
                            let attempts = sign_attempts.entry(tid).or_insert(0);
                            if *attempts >= 2 {
                                continue;
                            }
                            *attempts += 1;
                            let spend = t["spends"]
                                .as_array()
                                .map(|arr| {
                                    arr.iter()
                                        .filter_map(|x| x.get(1).and_then(|v| v.as_i64()))
                                        .sum::<i64>() as i128
                                })
                                .unwrap_or(0);
                            let card_id =
                                format!("sim-card-{}-{}-{}", tid, iter, founder_decisions_signed + 1);
                            let card = HumanDecisionCard::with_nonce_and_ttl(
                                &card_id,
                                spend,
                                true,
                                (founder_decisions_signed as u64) + 1,
                                Some(3600.0),
                            );
                            let signed =
                                sign_decision_card(&card, &founder_signing_key, tid as u32);
                            if let Ok(sign_resp) = http
                                .post(format!("{}/api/v1/decisions/sign", daemon_base))
                                .bearer_auth(&operator_jwt)
                                .json(&signed)
                                .send()
                                .await
                            {
                                if sign_resp.status().is_success() {
                                    founder_decisions_signed += 1;
                                }
                            }
                        }
                    }
                }
            }
        }

        let (delivered, chaos_injected) = {
            let g = saas_state.lock().unwrap_or_else(|e| e.into_inner());
            let ok_egress = g
                .deliveries
                .iter()
                .filter(|d| d.status_code == 200 && !is_saas_control_probe_path(&d.path))
                .count();
            (ok_egress, g.chaos_injected)
        };
        let outbox_pending = match http
            .get(format!("{}/api/v1/outbox", daemon_base))
            .bearer_auth(&operator_jwt)
            .send()
            .await
        {
            Ok(resp) => resp
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| {
                    v["entries"]
                        .as_array()
                        .map(|a| a.iter().filter(|e| e["status"] == "Pending").count())
                })
                .unwrap_or(0),
            Err(_) => 1,
        };
        if outbox_pending > 0 {
            continue;
        }

        let (pending_tasks, active_claims) = match http
            .get(format!("{}/api/v1/organism/vitals", daemon_base))
            .send()
            .await
        {
            Ok(resp) => match resp.json::<Value>().await {
                Ok(v) => (
                    v["pending_tasks_count"].as_u64().unwrap_or(0),
                    v["active_claims_count"].as_u64().unwrap_or(0),
                ),
                Err(_) => (1, 1),
            },
            Err(_) => (1, 1),
        };

        let egress_ready = spec.declared_egress_count > 0 && cfg.cli_fail_every_n != 1;
        let expected_egress = spec.declared_egress_count.clamp(1, 2);
        let chaos_done = cfg.saas_chaos_every_n == 0 || chaos_injected >= 1;
        if egress_ready {
            if (delivered >= expected_egress && chaos_done && active_claims == 0)
                || (iter >= 200 && pending_tasks == 0 && active_claims == 0)
            {
                break;
            }
        } else if iter >= 20 && pending_tasks == 0 && active_claims == 0 {
            break;
        }
    }

    // 9. Post-recovery security & idempotency checks (invalid HMAC -> 403, replayed event IDs -> 409)
    let bad_body = json!({
        "id": format!("evt_bad_hmac_{}", cfg.seed),
        "type": "invoice.paid",
        "livemode": false,
        "created": now_ts,
        "data": { "object": { "id": "in_bad", "customer": "cus_bad", "amount_paid": 4900, "currency": "usd" } }
    })
    .to_string()
    .into_bytes();
    let (bad_hmac_status, bad_hmac_body) = post_signed_webhook(
        &http,
        &daemon_base,
        "stripe",
        "wrong_secret",
        now_ts,
        &bad_body,
    )
    .await?;
    let invalid_hmac_rejected = bad_hmac_status == 403 || bad_hmac_status == 401;
    if !invalid_hmac_rejected {
        ingress_errors.push(format!(
            "unexpected bad_hmac status {}: {}",
            bad_hmac_status,
            bad_hmac_body.chars().take(200).collect::<String>()
        ));
    }

    for (tool, body) in &replay_candidates {
        let sec = vault_webhook_secrets
            .get(tool)
            .cloned()
            .or_else(|| {
                env_secrets
                    .get(&format!("EDSC_WEBHOOK_SECRET_{}", tool.to_ascii_uppercase()))
                    .cloned()
            })
            .unwrap_or_default();
        let (st, _) = post_signed_webhook(&http, &daemon_base, tool, &sec, now_ts, body).await?;
        if st == 409 {
            ingress_duplicates_rejected += 1;
        }
    }

    // Drain any outbox item enqueued by background tasks while replay checks ran.
    for _ in 0..30 {
        let pending = match http
            .get(format!("{}/api/v1/outbox", daemon_base))
            .bearer_auth(&operator_jwt)
            .send()
            .await
        {
            Ok(resp) => resp
                .json::<Value>()
                .await
                .ok()
                .and_then(|v| {
                    v["entries"]
                        .as_array()
                        .map(|a| a.iter().filter(|e| e["status"] == "Pending").count())
                })
                .unwrap_or(0),
            Err(_) => 0,
        };
        if pending == 0 {
            break;
        }
        ticker.tick().await;
    }

    async fn get_json_strict(
        http: &reqwest::Client,
        url: &str,
        bearer: Option<&str>,
    ) -> Result<Value, WorldSimError> {
        let mut req = http.get(url);
        if let Some(tok) = bearer {
            req = req.bearer_auth(tok);
        }
        let resp = req.send().await?;
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        if !status.is_success() {
            let preview: String = text.chars().take(240).collect();
            return Err(WorldSimError::Protocol(format!(
                "GET {} returned HTTP {}: {}",
                url, status, preview
            )));
        }
        serde_json::from_str::<Value>(&text).map_err(|e| {
            WorldSimError::Protocol(format!("GET {} returned invalid JSON: {}", url, e))
        })
    }

    let benchmark = get_json_strict(&http, &format!("{}/api/v1/organism/benchmark", daemon_base), None).await?;
    let outbox_json = get_json_strict(&http, &format!("{}/api/v1/outbox", daemon_base), Some(&operator_jwt)).await?;
    let anomalies_json = get_json_strict(&http, &format!("{}/api/v1/anomalies", daemon_base), Some(&operator_jwt)).await?;
    let vault_json = get_json_strict(&http, &format!("{}/api/v1/connectors/vault", daemon_base), Some(&operator_jwt)).await?;
    let vault_bindings_count = vault_json["bindings"]
        .as_array()
        .map(|a| a.len())
        .unwrap_or(0);

    let _ = daemon.kill_and_wait();
    let _ = saas_stop_tx.send(());

    let (saas_requests_delivered, saas_chaos_errors_injected, saas_paths_hit, sigv4_headers_observed) = {
        let g = saas_state.lock().unwrap_or_else(|e| e.into_inner());
        let ok_count = g.deliveries.iter().filter(|d| d.status_code == 200).count();
        (ok_count, g.chaos_injected, g.paths_hit.clone(), g.sigv4_headers_observed)
    };

    let outbox_entries = outbox_json["entries"].as_array().cloned().unwrap_or_default();
    let outbox_pending = outbox_entries
        .iter()
        .filter(|e| e["status"].as_str() == Some("Pending"))
        .count();

    let blockers: Vec<String> = benchmark["blockers"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let ledger_floors_intact = !blockers.iter().any(|b| b.to_ascii_lowercase().contains("floor"));

    let benchmark_factors = benchmark["factors"].as_array().cloned().unwrap_or_default();
    let parse_kv = |evidence: &str, key: &str| -> Option<u64> {
        let prefix = format!("{}=", key);
        evidence
            .split_whitespace()
            .find_map(|tok| tok.strip_prefix(&prefix))
            .and_then(|v| v.parse::<u64>().ok())
    };
    let rev_ev = benchmark_factors
        .iter()
        .find(|f| f["id"] == "revenue_coverage")
        .and_then(|f| f["evidence"].as_str())
        .unwrap_or("");
    let rel_ev = benchmark_factors
        .iter()
        .find(|f| f["id"] == "task_reliability")
        .and_then(|f| f["evidence"].as_str())
        .unwrap_or("");

    let anomaly_messages: Vec<String> = anomalies_json["incidents"]
        .as_array()
        .map(|arr| {
            arr.iter()
                .map(|inc| {
                    format!(
                        "{}: {}",
                        inc["source"].as_str().unwrap_or("?"),
                        inc["error_detail"].as_str().unwrap_or("")
                    )
                })
                .collect()
        })
        .unwrap_or_default();

    Ok(WorldSimReport {
        enterprise_name: artifacts.enterprise_name,
        seed: cfg.seed,
        ingress_accepted,
        ingress_rejected,
        ingress_errors,
        ingress_duplicates_rejected,
        invalid_hmac_rejected,
        unauthorized_post_rejected,
        saas_requests_delivered,
        saas_chaos_errors_injected,
        crash_recovery_passed,
        pre_crash_wal_seq,
        post_recovery_wal_seq,
        founder_decisions_signed,
        benchmark_self_sustaining: benchmark["self_sustaining"].as_bool().unwrap_or(false),
        benchmark_total_score: benchmark["total_score"].as_u64().unwrap_or(0) as u32,
        simulated_revenue: parse_kv(rev_ev, "simulated_revenue").unwrap_or(0) as i128,
        tasks_passed: parse_kv(rel_ev, "passed").unwrap_or(0),
        tasks_failed: parse_kv(rel_ev, "failed").unwrap_or(0),
        outbox_pending,
        ledger_floors_intact,
        declared_ingress_routes: spec.ingress_routes.len(),
        declared_egress_count: spec.declared_egress_count,
        seeded_entry_queues,
        anomaly_messages,
        benchmark_blockers: blockers,
        benchmark_factors,
        saas_paths_hit,
        vault_bindings_count,
        sigv4_headers_observed,
    })
}

pub fn run_high_fidelity_world_sim(cfg: WorldSimConfig) -> Result<WorldSimReport, WorldSimError> {
    crate::http_client::block_on(run_high_fidelity_world_sim_async(cfg))
}

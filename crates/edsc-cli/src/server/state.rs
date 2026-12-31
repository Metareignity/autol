use edl_auth::{JwksKey, JwksKeySet, OidcClaims};
use edl_designer::{
    OrganismCapabilityRequest, WorkflowProposalRecord, WorkflowProposalRequest,
};
use edl_ir::PlaceKind;
use edl_runtime::LiveCloudKernel;
use edl_telemetry::{MetricFormula, TelemetryEngine};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender, TrySendError};
use std::sync::{Arc, OnceLock, RwLock};
use std::thread;
use std::time::Duration;

static GLOBAL_JWKS: OnceLock<RwLock<JwksKeySet>> = OnceLock::new();

pub fn get_global_jwks() -> &'static RwLock<JwksKeySet> {
    GLOBAL_JWKS.get_or_init(|| {
        let mut set = JwksKeySet::new();
        // Use operator-supplied dev secret if set; otherwise mint an ephemeral CSPRNG key per process.
        let secret = std::env::var("EDSC_DEV_JWT_SECRET")
            .ok()
            .filter(|s| !s.is_empty())
            .map(String::into_bytes)
            .unwrap_or_else(|| {
                let mut key = [0u8; 32];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut key);
                key.to_vec()
            });
        set.insert_key(JwksKey::new_hmac("edsc-dev-key", &secret, 1000));
        RwLock::new(set)
    })
}

fn empty_jwks() -> &'static RwLock<JwksKeySet> {
    static EMPTY_JWKS: OnceLock<RwLock<JwksKeySet>> = OnceLock::new();
    EMPTY_JWKS.get_or_init(|| RwLock::new(JwksKeySet::new()))
}

pub fn extract_and_validate_jwt_with_state(
    headers: &HashMap<String, String>,
    state: &ServerRuntimeState,
) -> Result<OidcClaims, String> {
    extract_and_validate_jwt_from_jwks(headers, state.active_jwks())
}

pub(super) fn extract_and_validate_jwt_from_jwks(
    headers: &HashMap<String, String>,
    jwks_lock: &RwLock<JwksKeySet>,
) -> Result<OidcClaims, String> {
    let auth_header = headers
        .get("authorization")
        .or_else(|| headers.get("Authorization"))
        .ok_or_else(|| "Missing Authorization header".to_string())?;

    let token_str = if auth_header.to_lowercase().starts_with("bearer ") {
        auth_header[7..].trim()
    } else {
        return Err("Authorization header must use 'Bearer <token>' scheme".to_string());
    };

    let jwks = jwks_lock.read().map_err(|e| e.to_string())?;
    let current_time = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    jwks.validate_token(token_str, current_time, None)
        .map_err(|e| format!("JWT validation failed: {}", e))
}

#[derive(Debug, Serialize, Deserialize)]
pub struct ClaimRequest {
    pub actor_name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RenewClaimRequest {
    pub task_id: u64,
    pub actor_name: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SignDecisionRequest {
    pub transition_id: u32,
    pub card: edl_drivers::HumanDecisionCard,
    pub signature_hex: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CycleTickRequest {
    #[serde(default = "default_dispatches")]
    pub max_dispatches: usize,
    #[serde(default)]
    pub partitioned: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterMetricRequest {
    pub name: String,
    pub formula: MetricFormula,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct InjectTokensRequest {
    pub place: String,
    pub count: u64,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DepositCapitalRequest {
    pub ledger: String,
    pub amount: i128,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SetRegisterRequest {
    pub register: String,
    pub value: i128,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CompileRequest {
    pub edl: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SaveModelRequest {
    pub path: Option<String>,
    pub edl: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WorkflowCanaryApiRequest {
    pub current_edl: Option<String>,
    pub proposal: WorkflowProposalRequest,
}

fn default_true_flag() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize)]
pub struct OrganismDirectiveApiRequest {
    pub request: OrganismCapabilityRequest,
    #[serde(default)]
    pub decision_card: Option<edl_drivers::HumanDecisionCard>,
    #[serde(default)]
    pub signature_hex: Option<String>,
    #[serde(default)]
    pub current_edl: Option<String>,
    #[serde(default = "default_true_flag")]
    pub auto_deploy: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct WorkflowDeployApiRequest {
    pub current_edl: Option<String>,
    pub proposal: Option<WorkflowProposalRequest>,
    pub merged_edl: Option<String>,
    #[serde(default)]
    pub bundle: Option<edl_linker::VerifiedEnterpriseBundle>,
    #[serde(default)]
    pub signer_public_key_hex: Option<String>,
}

pub fn resolve_template_edl(custom: Option<String>) -> String {
    if let Some(s) = custom {
        if !s.trim().is_empty() {
            return s;
        }
    }
    if let Ok(content) = std::fs::read_to_string("templates/saas_company.edl") {
        return content;
    }
    if let Ok(content) = std::fs::read_to_string("../../templates/saas_company.edl") {
        return content;
    }
    let manifest_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("templates").join("saas_company.edl"));
    if let Some(p) = manifest_path {
        if let Ok(content) = std::fs::read_to_string(&p) {
            return content;
        }
    }
    // Canonical compile-time embedded template (Single Source of Truth)
    const EMBEDDED_SAAS_COMPANY_EDL: &str = include_str!("../../../../templates/saas_company.edl");
    EMBEDDED_SAAS_COMPANY_EDL.to_string()
}

pub(super) fn urlencoding_decode(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '%' {
            let h1 = chars.next().unwrap_or('0');
            let h2 = chars.next().unwrap_or('0');
            let hex = format!("{}{}", h1, h2);
            if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                out.push(byte as char);
            }
        } else if c == '+' {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

pub(super) fn format_role_display_name(raw: &str) -> String {
    raw.split('_')
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                None => String::new(),
                Some(f) => f.to_uppercase().collect::<String>() + chars.as_str(),
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

pub(super) fn default_dispatches() -> usize {
    10
}

/// Automatically populates Ring 1 supervisory telemetry formulas for all
/// ledgers, queues, registers, probes, and actors defined in the enterprise Petri Net.
pub fn seed_standard_telemetry(kernel: &LiveCloudKernel, telemetry: &mut TelemetryEngine) {
    for p in &kernel.net.places {
        match &p.kind {
            PlaceKind::LinearLedger { .. } => {
                let clean_name = p.name.trim_start_matches('$');
                telemetry.register_metric(
                    &format!("balance_{}", clean_name),
                    MetricFormula::LedgerBalance(p.name.clone()),
                );
                telemetry.register_metric(
                    &format!("burn_daily_{}", clean_name),
                    MetricFormula::BurnRate {
                        ledger: p.name.clone(),
                        window_sec: 86400.0,
                    },
                );
                telemetry.register_metric(
                    &format!("runway_months_{}", clean_name),
                    MetricFormula::RunwayMonths {
                        ledger: p.name.clone(),
                        window_sec: 86400.0,
                    },
                );
            }
            PlaceKind::EntityQueue { .. } => {
                let clean_name = p
                    .name
                    .replace(|c: char| !c.is_alphanumeric() && c != '_', "_");
                telemetry.register_metric(
                    &format!("queue_depth_{}", clean_name),
                    MetricFormula::QueueDepth(p.name.clone()),
                );
            }
        }
    }
    for r in &kernel.net.registers {
        telemetry.register_metric(
            &format!("reg_{}", r.name),
            MetricFormula::RegisterValue(r.name.clone()),
        );
    }
    for probe in &kernel.net.probes {
        telemetry.register_metric(
            &format!("probe_{}", probe.name),
            MetricFormula::RawProbe(probe.name.clone()),
        );
    }
    for t in &kernel.net.transitions {
        if let edl_ir::TransitionTargetKind::Actor(ref a) = t.target {
            telemetry.register_metric(
                &format!("actor_{}_p95_latency", a.name),
                MetricFormula::LatencyQuantile {
                    actor: a.name.clone(),
                    quantile: 0.95,
                    window_sec: 3600.0,
                },
            );
            telemetry.register_metric(
                &format!("actor_{}_throughput", a.name),
                MetricFormula::Throughput {
                    actor: a.name.clone(),
                    window_sec: 3600.0,
                },
            );
        }
    }
}

/// Bounded high-concurrency worker pool protecting against OS thread exhaustion.
#[derive(Debug)]
pub struct BoundedWorkerPool {
    sender: SyncSender<Box<dyn FnOnce() + Send + 'static>>,
}

impl BoundedWorkerPool {
    pub fn new(workers: usize, queue_size: usize) -> Self {
        let (sender, receiver) = sync_channel::<Box<dyn FnOnce() + Send + 'static>>(queue_size);
        let receiver = Arc::new(std::sync::Mutex::new(receiver));

        for _ in 0..workers {
            let rx = receiver.clone();
            thread::spawn(move || {
                loop {
                    let task = {
                        match rx.lock() {
                            Ok(guard) => match guard.recv() {
                                Ok(t) => t,
                                Err(_) => break, // Channel disconnected
                            },
                            Err(_) => break, // Mutex poisoned
                        }
                    };
                    task();
                }
            });
        }

        Self { sender }
    }

    pub fn execute<F>(&self, f: F) -> Result<(), TrySendError<Box<dyn FnOnce() + Send + 'static>>>
    where
        F: FnOnce() + Send + 'static,
    {
        self.sender.try_send(Box::new(f))
    }
}

pub const MAX_HTTP_BODY_BYTES: usize = 2 * 1024 * 1024; // 2 MiB hard TCP ingress cap

#[derive(Debug)]
pub struct ServerRuntimeState {
    pub kernel: Arc<RwLock<LiveCloudKernel>>,
    pub telemetry: Arc<RwLock<TelemetryEngine>>,
    pub gateway: Arc<edl_gateway::Gateway>,
    pub strict_auth: bool,
    pub internal_mesh_key: Option<String>,
    pub active_edl_source: Arc<RwLock<String>>,
    pub evolution_history: Arc<RwLock<Vec<WorkflowProposalRecord>>>,
    pub evolution_wal_path: Option<PathBuf>,
    pub jwks: Option<Arc<RwLock<JwksKeySet>>>,
    /// Shared keep-or-revert trial book (from the supervisor) for the benchmark route.
    pub evolution_trials: Option<Arc<RwLock<crate::supervisor::TrialBook>>>,
    /// Shared active async agent count exposed on `/readyz` and `/metrics`.
    pub in_flight_counter: Option<Arc<AtomicUsize>>,
    /// Set to `true` on SIGTERM/SIGINT so `/readyz` immediately reports 503 during drain.
    pub draining: Arc<AtomicBool>,
    /// Multi-node Raft cluster driver (`None` in single-node mode).
    pub cluster: Option<Arc<crate::raft_transport::AsyncRaftCluster>>,
    /// Peer HTTP base URLs (`node_id -> http://host:port`) enabling standby follower write forwarding.
    /// Configured via `EDSC_PEER_HTTP_URLS=node-0@http://...,node-1@http://...`.
    pub peer_http_urls: HashMap<String, String>,
    /// Lazy-indexed upstream MCP multiplexer (`mcp_tool_search`) shared by `/mcp`.
    pub mcp_multiplexer: Option<Arc<edl_gateway::McpMultiplexer>>,
    pub mcp_capabilities: Option<Arc<RwLock<edl_gateway::ActorCapabilityRegistry>>>,
    pub mcp_solvency: Option<Arc<edl_gateway::SolvencyGuard>>,
    /// Persistent per-subject DEK vault powering GDPR/CCPA DSAR crypto-shredding.
    pub subject_vault: Arc<edl_kms::SubjectVault>,
    pub subject_vault_path: Option<PathBuf>,
    /// Encrypted per-subject field records (ciphertext only; zero plaintext stored).
    pub subject_records: Arc<RwLock<std::collections::HashMap<String, Vec<edl_kms::EncryptedSubjectField>>>>,
    pub subject_records_path: Option<PathBuf>,
    /// Persistent data directory for confining evidence-backed compliance drill file lookups.
    pub data_dir: Option<PathBuf>,
    /// Shared tamper-evident WORM audit journal (persisted & Raft-replicated in daemon mode).
    pub audit_journal: Option<Arc<RwLock<edl_compliance::WormAuditJournal>>>,
    pub audit_signing_key: Option<Arc<ed25519_dalek::SigningKey>>,
    /// Reversible safety pause set (EU AI Act Art. 14(4)(e)): pauses intake for an actor without
    /// demoting or stripping its rank.
    pub paused_actors: Arc<RwLock<std::collections::HashSet<String>>>,
}

fn parse_peer_http_urls_env() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(raw) = std::env::var("EDSC_PEER_HTTP_URLS") else {
        return map;
    };
    for entry in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Some((node_id, url)) = entry.split_once('@').or_else(|| entry.split_once('=')) {
            let id = node_id.trim();
            let u = url.trim().trim_end_matches('/');
            if !id.is_empty() && (u.starts_with("http://") || u.starts_with("https://")) {
                map.insert(id.to_string(), u.to_string());
            }
        }
    }
    map
}

fn default_subject_vault() -> Arc<edl_kms::SubjectVault> {
    let kms = edl_kms::LocalKekProvider::new();
    let kek_id = if let Ok(hex) = std::env::var("EDSC_KMS_KEK_HEX") {
        if let Ok(p) = edl_kms::LocalKekProvider::from_hex("dsar-kek", &hex) {
            return Arc::new(edl_kms::SubjectVault::new(Arc::new(p), "dsar-kek"));
        }
        kms.provision_random_kek("dsar-kek")
    } else {
        kms.provision_random_kek("dsar-kek")
    };
    Arc::new(edl_kms::SubjectVault::new(Arc::new(kms), kek_id))
}

impl ServerRuntimeState {
    fn from_parts(
        kernel: Arc<RwLock<LiveCloudKernel>>,
        telemetry: Arc<RwLock<TelemetryEngine>>,
        gateway: Arc<edl_gateway::Gateway>,
        strict_auth: bool,
        internal_mesh_key: Option<String>,
    ) -> Self {
        Self {
            kernel,
            telemetry,
            gateway,
            strict_auth,
            internal_mesh_key,
            active_edl_source: Arc::new(RwLock::new(String::new())),
            evolution_history: Arc::new(RwLock::new(Vec::new())),
            evolution_wal_path: None,
            jwks: None,
            evolution_trials: None,
            in_flight_counter: None,
            draining: Arc::new(AtomicBool::new(false)),
            cluster: None,
            peer_http_urls: parse_peer_http_urls_env(),
            mcp_multiplexer: None,
            mcp_capabilities: None,
            mcp_solvency: None,
            subject_vault: default_subject_vault(),
            subject_vault_path: None,
            subject_records: Arc::new(RwLock::new(std::collections::HashMap::new())),
            subject_records_path: None,
            data_dir: None,
            audit_journal: None,
            audit_signing_key: None,
            paused_actors: Arc::new(RwLock::new(std::collections::HashSet::new())),
        }
    }

    pub fn new(
        kernel: Arc<RwLock<LiveCloudKernel>>,
        telemetry: Arc<RwLock<TelemetryEngine>>,
    ) -> Self {
        let gateway = Arc::new(edl_gateway::Gateway::new(kernel.clone()));
        let mesh_key = std::env::var("EDSC_INTERNAL_MESH_KEY")
            .ok()
            .filter(|s| !s.is_empty());
        Self::from_parts(kernel, telemetry, gateway, false, mesh_key)
    }

    pub fn production(
        kernel: Arc<RwLock<LiveCloudKernel>>,
        telemetry: Arc<RwLock<TelemetryEngine>>,
        gateway: Arc<edl_gateway::Gateway>,
        internal_mesh_key: Option<String>,
    ) -> Self {
        Self::from_parts(kernel, telemetry, gateway, true, internal_mesh_key)
    }

    pub fn with_in_flight_counter(mut self, counter: Arc<AtomicUsize>) -> Self {
        self.in_flight_counter = Some(counter);
        self
    }

    pub fn with_mcp_context(
        mut self,
        multiplexer: Option<Arc<edl_gateway::McpMultiplexer>>,
        capabilities: Option<Arc<RwLock<edl_gateway::ActorCapabilityRegistry>>>,
        solvency: Option<Arc<edl_gateway::SolvencyGuard>>,
    ) -> Self {
        self.mcp_multiplexer = multiplexer;
        self.mcp_capabilities = capabilities;
        self.mcp_solvency = solvency;
        self
    }

    pub fn mark_draining(&self) {
        self.draining.store(true, Ordering::Release);
    }

    pub fn is_ready(&self) -> bool {
        !self.draining.load(Ordering::Acquire)
    }

    pub fn in_flight_tasks(&self) -> usize {
        self.in_flight_counter
            .as_ref()
            .map(|c| c.load(Ordering::Relaxed))
            .unwrap_or(0)
    }

    pub fn with_cluster(mut self, cluster: Arc<crate::raft_transport::AsyncRaftCluster>) -> Self {
        self.cluster = Some(cluster);
        self
    }

    pub fn with_peer_http_urls(mut self, urls: HashMap<String, String>) -> Self {
        self.peer_http_urls = urls;
        self
    }

    pub fn is_leader(&self) -> bool {
        self.cluster.as_ref().is_none_or(|c| c.is_leader())
    }

    pub fn cluster_status(&self) -> Option<crate::raft_transport::ClusterStatusSnapshot> {
        self.cluster.as_ref().map(|c| c.status())
    }

    pub fn with_evolution_trials(mut self, trials: Arc<RwLock<crate::supervisor::TrialBook>>) -> Self {
        self.evolution_trials = Some(trials);
        self
    }

    /// Configures an isolated JWKS keyset (excluding default dev keys) for production deployments.
    pub fn with_isolated_jwks(mut self, jwks: JwksKeySet) -> Self {
        self.jwks = Some(Arc::new(RwLock::new(jwks)));
        self
    }

    /// Key set used to validate bearer tokens. Strict (production) state never falls back to the
    /// global dev key set, whose HMAC secret is public; without an isolated key set it rejects all tokens.
    pub fn active_jwks(&self) -> &RwLock<JwksKeySet> {
        match self.jwks {
            Some(ref j) => j.as_ref(),
            None if self.strict_auth => empty_jwks(),
            None => get_global_jwks(),
        }
    }

    pub fn with_evolution_state(
        mut self,
        active_edl_source: Arc<RwLock<String>>,
        evolution_history: Arc<RwLock<Vec<WorkflowProposalRecord>>>,
        evolution_wal_path: Option<PathBuf>,
    ) -> Self {
        if let Some(ref wal) = evolution_wal_path {
            if wal.exists() {
                if let Ok(content) = std::fs::read_to_string(wal) {
                    if let Ok(mut hist) = evolution_history.write() {
                        if hist.is_empty() {
                            for line in content.lines().filter(|l| !l.trim().is_empty()) {
                                if let Ok(rec) = serde_json::from_str::<WorkflowProposalRecord>(line)
                                {
                                    hist.push(rec);
                                }
                            }
                        }
                    }
                }
            }
        }
        self.active_edl_source = active_edl_source;
        self.evolution_history = evolution_history;
        self.evolution_wal_path = evolution_wal_path;
        self
    }

    pub(super) fn append_evolution_record(&self, rec: WorkflowProposalRecord) {
        if let Some(ref wal) = self.evolution_wal_path {
            if let Ok(line) = serde_json::to_string(&rec) {
                if let Some(parent) = wal.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if let Ok(mut f) = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(wal)
                {
                    let _ = writeln!(f, "{}", line);
                }
            }
        }
        if let Ok(mut hist) = self.evolution_history.write() {
            hist.push(rec);
        }
    }

    pub(super) fn resolve_active_edl(&self, override_edl: Option<String>) -> String {
        if let Some(s) = override_edl {
            if !s.trim().is_empty() {
                return s;
            }
        }
        if let Ok(guard) = self.active_edl_source.read() {
            if !guard.trim().is_empty() {
                return guard.clone();
            }
        }
        resolve_template_edl(None)
    }
}

/// Handle for the running asynchronous Axum/Hyper control-plane server.
/// Dropping the handle or calling [`Self::shutdown`] triggers graceful connection draining.
#[derive(Debug)]
pub struct AsyncServerHandle {
    local_addr: SocketAddr,
    state: Arc<ServerRuntimeState>,
    shutdown_tx: Option<tokio::sync::watch::Sender<bool>>,
}

impl AsyncServerHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn state(&self) -> &Arc<ServerRuntimeState> {
        &self.state
    }

    /// Marks `/readyz` as draining (`503`) and stops accepting new connections while letting
    /// active HTTP requests finish cleanly.
    pub fn shutdown(&mut self) {
        self.state.mark_draining();
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
    }
}

impl Drop for AsyncServerHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug)]
struct RateWindowState {
    window_start: std::time::Instant,
    curr: HashMap<String, u64>,
    prev: HashMap<String, u64>,
}

/// Per-peer fixed-window rate limiter modeled after Pingora's `pingora-limits` two-slot counter.
#[derive(Debug)]
struct SlidingRateLimiter {
    limit_per_window: u64,
    window: Duration,
    state: std::sync::Mutex<RateWindowState>,
}

impl SlidingRateLimiter {
    fn new(limit_per_sec: u64) -> Self {
        Self {
            limit_per_window: limit_per_sec,
            window: Duration::from_secs(1),
            state: std::sync::Mutex::new(RateWindowState {
                window_start: std::time::Instant::now(),
                curr: HashMap::new(),
                prev: HashMap::new(),
            }),
        }
    }

    fn allow(&self, key: &str) -> bool {
        if self.limit_per_window == 0 {
            return true;
        }
        let now = std::time::Instant::now();
        let Ok(mut guard) = self.state.lock() else {
            return true;
        };
        let elapsed = now.duration_since(guard.window_start);
        if elapsed >= self.window * 2 {
            guard.prev.clear();
            guard.curr.clear();
            guard.window_start = now;
        } else if elapsed >= self.window {
            let prev = std::mem::take(&mut guard.curr);
            guard.prev = prev;
            guard.window_start = now;
        }
        // Bound map cardinality to prevent memory exhaustion under spoofed keys.
        if guard.curr.len() >= 16_384 && !guard.curr.contains_key(key) {
            return false;
        }
        let elapsed_frac = now
            .duration_since(guard.window_start)
            .as_secs_f64()
            .min(1.0);
        let prev_count = guard.prev.get(key).copied().unwrap_or(0) as f64;
        let curr_entry = guard.curr.entry(key.to_string()).or_insert(0);
        let estimated = prev_count * (1.0 - elapsed_frac) + (*curr_entry as f64) + 1.0;
        if estimated > self.limit_per_window as f64 {
            return false;
        }
        *curr_entry = curr_entry.saturating_add(1);
        true
    }
}

#[derive(Clone, Debug)]
struct AxumAppState {
    runtime: Arc<ServerRuntimeState>,
    concurrency: Arc<tokio::sync::Semaphore>,
    rate_limiter: Arc<SlidingRateLimiter>,
    request_timeout: Duration,
}

fn allowed_cors_origin(req_origin: Option<&str>) -> Option<String> {
    let origin = req_origin?.trim();
    if origin.is_empty() {
        return None;
    }
    let allowlist = std::env::var("EDSC_ALLOWED_ORIGINS").ok()?;
    allowlist
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty() && *entry != "*")
        .find(|entry| *entry == origin)
        .map(str::to_string)
}

fn apply_cors_headers(
    mut builder: axum::http::response::Builder,
    req_origin: Option<&str>,
) -> axum::http::response::Builder {
    if let Some(matched) = allowed_cors_origin(req_origin) {
        builder = builder
            .header(axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN, matched)
            .header(axum::http::header::VARY, "Origin")
            .header(
                axum::http::header::ACCESS_CONTROL_ALLOW_METHODS,
                "GET, POST, OPTIONS",
            )
            .header(
                axum::http::header::ACCESS_CONTROL_ALLOW_HEADERS,
                "Content-Type, Authorization, X-Internal-Gateway-Key",
            );
    }
    builder
}

fn build_axum_response(status_code: u16, content_type: &str, body: Vec<u8>) -> axum::response::Response {
    build_axum_response_with_path(status_code, content_type, body, "", None, None)
}

fn build_axum_response_with_path(
    status_code: u16,
    content_type: &str,
    body: Vec<u8>,
    path: &str,
    retry_after_sec: Option<u64>,
    req_origin: Option<&str>,
) -> axum::response::Response {
    let status = axum::http::StatusCode::from_u16(status_code)
        .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    let mut builder = axum::response::Response::builder()
        .status(status)
        .header(axum::http::header::CONTENT_TYPE, content_type)
        .header(axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff");
    builder = apply_cors_headers(builder, req_origin);
    if path.starts_with("/api/") || path.starts_with("/gateway/") {
        builder = builder.header(axum::http::header::CACHE_CONTROL, "no-store");
    }
    if let Some(secs) = retry_after_sec {
        builder = builder.header(axum::http::header::RETRY_AFTER, secs.to_string());
    }
    builder.body(axum::body::Body::from(body)).unwrap_or_else(|_| {
        axum::response::Response::new(axum::body::Body::from("Internal Response Error"))
    })
}

fn build_sse_snapshot(state: &ServerRuntimeState) -> ((u64, usize, u64, bool), String) {
    let ready = state.is_ready();
    let k = read_lock(&state.kernel);
    let wal_seq = k.wal.next_seq.saturating_sub(1);
    let pending_tasks = k.list_pending_tasks().len();
    let clock_sec = k.clock_sec as u64;
    let mut ledger_balances = std::collections::BTreeMap::new();
    let mut all_floors_intact = true;
    for p in &k.net.places {
        if let PlaceKind::LinearLedger { balance, floor, .. } = p.kind {
            ledger_balances.insert(p.name.clone(), balance);
            if balance < floor {
                all_floors_intact = false;
            }
        }
    }
    let payload = json!({
        "enterprise": k.net.name,
        "wal_seq": wal_seq,
        "clock_sec": k.clock_sec,
        "pending_tasks": pending_tasks,
        "ledger_balances": ledger_balances,
        "all_floors_intact": all_floors_intact,
        "ready": ready,
    });
    let frame = format!(
        "event: snapshot\nid: {}\ndata: {}\n\n",
        wal_seq,
        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".to_string())
    );
    ((wal_seq, pending_tasks, clock_sec, ready), frame)
}

struct SseSnapshotStream {
    state: Arc<ServerRuntimeState>,
    sent_header: bool,
    last_key: Option<(u64, usize, u64, bool)>,
    interval: tokio::time::Interval,
}

impl SseSnapshotStream {
    fn new(state: Arc<ServerRuntimeState>, period: Duration) -> Self {
        let mut interval = tokio::time::interval(period);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        Self {
            state,
            sent_header: false,
            last_key: None,
            interval,
        }
    }
}

impl futures_core::Stream for SseSnapshotStream {
    type Item = Result<axum::body::Bytes, std::convert::Infallible>;

    fn poll_next(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        if !self.sent_header {
            self.sent_header = true;
            let (key, frame) = build_sse_snapshot(&self.state);
            self.last_key = Some(key);
            let initial = format!("retry: 2000\n\n{}", frame);
            return std::task::Poll::Ready(Some(Ok(axum::body::Bytes::from(initial))));
        }
        match std::pin::Pin::new(&mut self.interval).poll_tick(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(_) => {
                let (key, frame) = build_sse_snapshot(&self.state);
                if self.last_key == Some(key) {
                    std::task::Poll::Ready(Some(Ok(axum::body::Bytes::from_static(
                        b": keepalive\n\n",
                    ))))
                } else {
                    self.last_key = Some(key);
                    std::task::Poll::Ready(Some(Ok(axum::body::Bytes::from(frame))))
                }
            }
        }
    }
}

fn query_has_flag(raw_path: &str, flag: &str) -> bool {
    raw_path
        .split_once('?')
        .map(|(_, q)| q.split('&').any(|pair| pair == flag))
        .unwrap_or(false)
}

async fn axum_dispatch_handler(
    axum::extract::State(app): axum::extract::State<AxumAppState>,
    req: axum::extract::Request,
) -> axum::response::Response {
    let method = req.method().as_str().to_string();
    let raw_path = req
        .uri()
        .path_and_query()
        .map(|pq| pq.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let path = req.uri().path().to_string();
    let req_origin = req
        .headers()
        .get(axum::http::header::ORIGIN)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    if method == "OPTIONS" {
        return build_axum_response_with_path(
            204,
            "text/plain",
            Vec::new(),
            &path,
            None,
            req_origin.as_deref(),
        );
    }

    // Lock-free Kubernetes/Coolify liveness and readiness fast-path on the async reactor.
    if method == "GET" && path == "/healthz" {
        let body = json_vec(&json!({
            "status": "ALIVE",
            "draining": !app.runtime.is_ready(),
        }));
        return build_axum_response(200, "application/json", body);
    }
    if method == "GET" && path == "/readyz" {
        let (code, body) = if app.runtime.is_ready() {
            (
                200,
                json_vec(&json!({
                    "status": "READY",
                    "in_flight_tasks": app.runtime.in_flight_tasks(),
                })),
            )
        } else {
            (
                503,
                json_vec(&json!({
                    "status": "DRAINING",
                    "ready": false,
                })),
            )
        };
        return build_axum_response(code, "application/json", body);
    }

    let peer_key = req
        .extensions()
        .get::<axum::extract::ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().to_string())
        .unwrap_or_else(|| "unknown".to_string());
    if !app.rate_limiter.allow(&peer_key) {
        return build_axum_response_with_path(
            429,
            "application/json",
            json_vec(&json!({
                "error": "TOO_MANY_REQUESTS",
                "message": "Per-client rate limit exceeded; retry shortly"
            })),
            &path,
            Some(1),
            req_origin.as_deref(),
        );
    }

    let mut headers = HashMap::with_capacity(req.headers().len());
    for (k, v) in req.headers() {
        if let Ok(val_str) = v.to_str() {
            headers.insert(k.as_str().to_ascii_lowercase(), val_str.to_string());
        }
    }

    if method == "GET" && path == "/api/v1/events" {
        if app.runtime.strict_auth {
            if let Err((code, ct, body)) = require_strict_jwt(&headers, &app.runtime) {
                return build_axum_response_with_path(
                    code,
                    &ct,
                    body,
                    &path,
                    None,
                    req_origin.as_deref(),
                );
            }
        }
        let mut builder = axum::response::Response::builder()
            .status(axum::http::StatusCode::OK)
            .header(axum::http::header::CONTENT_TYPE, "text/event-stream")
            .header(axum::http::header::CACHE_CONTROL, "no-cache")
            .header(axum::http::header::X_CONTENT_TYPE_OPTIONS, "nosniff")
            .header("x-accel-buffering", "no");
        builder = apply_cors_headers(builder, req_origin.as_deref());
        let body = if query_has_flag(&raw_path, "once=1") {
            let (_, frame) = build_sse_snapshot(&app.runtime);
            axum::body::Body::from(format!("retry: 2000\n\n{}", frame))
        } else {
            axum::body::Body::from_stream(SseSnapshotStream::new(
                app.runtime.clone(),
                Duration::from_secs(2),
            ))
        };
        return builder.body(body).unwrap_or_else(|_| {
            axum::response::Response::new(axum::body::Body::from("Internal Response Error"))
        });
    }

    let body_bytes = match axum::body::to_bytes(req.into_body(), MAX_HTTP_BODY_BYTES + 1).await {
        Ok(b) if b.len() <= MAX_HTTP_BODY_BYTES => b.to_vec(),
        Ok(b) => {
            return build_axum_response(
                413,
                "application/json",
                json_vec(&json!({
                    "error": "PAYLOAD_TOO_LARGE",
                    "max_bytes": MAX_HTTP_BODY_BYTES,
                    "received_bytes": b.len(),
                })),
            );
        }
        Err(_) => {
            return build_axum_response(
                413,
                "application/json",
                json_vec(&json!({
                    "error": "PAYLOAD_TOO_LARGE",
                    "max_bytes": MAX_HTTP_BODY_BYTES,
                })),
            );
        }
    };

    let _permit = match tokio::time::timeout(
        Duration::from_millis(250),
        app.concurrency.clone().acquire_owned(),
    )
    .await
    {
        Ok(Ok(p)) => p,
        _ => {
            return build_axum_response_with_path(
                503,
                "application/json",
                json_vec(&json!({
                    "error": "SERVER_BUSY",
                    "message": "Control plane concurrency limit reached; retry shortly"
                })),
                &path,
                Some(1),
                req_origin.as_deref(),
            );
        }
    };

    let runtime_state = app.runtime.clone();
    let resp_path = path.clone();
    match tokio::time::timeout(
        app.request_timeout,
        tokio::task::spawn_blocking(move || {
            handle_request_with_state(&method, &raw_path, &headers, &body_bytes, &runtime_state)
        }),
    )
    .await
    {
        Ok(Ok((code, content_type, body))) => build_axum_response_with_path(
            code,
            &content_type,
            body,
            &resp_path,
            None,
            req_origin.as_deref(),
        ),
        Ok(Err(e)) => build_axum_response_with_path(
            500,
            "application/json",
            json_vec(&json!({ "error": "INTERNAL_ERROR", "message": e.to_string() })),
            &resp_path,
            None,
            req_origin.as_deref(),
        ),
        Err(_) => build_axum_response_with_path(
            504,
            "application/json",
            json_vec(&json!({
                "error": "GATEWAY_TIMEOUT",
                "message": "Control plane request exceeded configured timeout"
            })),
            &resp_path,
            Some(1),
            req_origin.as_deref(),
        ),
    }
}

pub fn start_enterprise_server(
    addr: &str,
    kernel: Arc<RwLock<LiveCloudKernel>>,
    telemetry: Arc<RwLock<TelemetryEngine>>,
) -> Result<AsyncServerHandle, std::io::Error> {
    start_enterprise_server_with_pool(addr, kernel, telemetry, 64, 1024)
}

pub fn start_enterprise_server_with_pool(
    addr: &str,
    kernel: Arc<RwLock<LiveCloudKernel>>,
    telemetry: Arc<RwLock<TelemetryEngine>>,
    workers: usize,
    queue_size: usize,
) -> Result<AsyncServerHandle, std::io::Error> {
    let state = Arc::new(ServerRuntimeState::new(kernel, telemetry));
    start_production_server(addr, state, workers, queue_size)
}

pub fn start_production_server(
    addr: &str,
    state: Arc<ServerRuntimeState>,
    workers: usize,
    queue_size: usize,
) -> Result<AsyncServerHandle, std::io::Error> {
    let max_concurrency = workers.max(queue_size.min(512)).max(32);
    let addr_owned = addr.to_string();
    let rt = crate::http_client::shared_runtime();
    let listener = crate::http_client::block_on(tokio::net::TcpListener::bind(&addr_owned))?;
    let local_addr = listener.local_addr()?;

    let rate_limit_rps = std::env::var("EDSC_HTTP_RATE_LIMIT_RPS")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .unwrap_or(200);
    let timeout_sec = std::env::var("EDSC_HTTP_REQUEST_TIMEOUT_SEC")
        .ok()
        .and_then(|v| v.trim().parse::<u64>().ok())
        .filter(|&s| s > 0)
        .unwrap_or(30);

    let (shutdown_tx, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let app_state = AxumAppState {
        runtime: state.clone(),
        concurrency: Arc::new(tokio::sync::Semaphore::new(max_concurrency)),
        rate_limiter: Arc::new(SlidingRateLimiter::new(rate_limit_rps)),
        request_timeout: Duration::from_secs(timeout_sec),
    };
    let app = axum::Router::new()
        .fallback(axum_dispatch_handler)
        .layer(axum::extract::DefaultBodyLimit::max(MAX_HTTP_BODY_BYTES + 1024))
        .with_state(app_state);

    rt.spawn(async move {
        let server = axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .with_graceful_shutdown(async move {
            while !*shutdown_rx.borrow() {
                if shutdown_rx.changed().await.is_err() {
                    break;
                }
            }
        });
        if let Err(e) = server.await {
            eprintln!("[HTTP SERVER ERROR] {}", e);
        }
    });

    Ok(AsyncServerHandle {
        local_addr,
        state,
        shutdown_tx: Some(shutdown_tx),
    })
}

#[allow(dead_code)]
pub fn handle_request(
    method: &str,
    path: &str,
    body_bytes: &[u8],
    kernel: Arc<RwLock<LiveCloudKernel>>,
) -> (u16, Value) {
    let headers = HashMap::new();
    handle_request_with_headers(method, path, &headers, body_bytes, kernel)
}

#[allow(dead_code)]
pub fn handle_request_with_headers(
    method: &str,
    path: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
    kernel: Arc<RwLock<LiveCloudKernel>>,
) -> (u16, Value) {
    let mut tel_engine = TelemetryEngine::new();
    {
        let k = read_lock(&kernel);
        seed_standard_telemetry(&k, &mut tel_engine);
    }
    let telemetry = Arc::new(RwLock::new(tel_engine));
    let (code, content_type, bytes) =
        handle_request_full(method, path, headers, body_bytes, kernel, telemetry);
    if content_type.starts_with("application/grpc") {
        let (_, payload) = edl_proto::decode_grpc_frame(&bytes).unwrap_or((false, bytes.clone()));
        let val: Value = serde_json::from_slice(&payload)
            .unwrap_or(json!({ "raw": String::from_utf8_lossy(&payload) }));
        (code, val)
    } else if content_type.starts_with("application/json") {
        let val: Value = serde_json::from_slice(&bytes)
            .unwrap_or(json!({ "raw": String::from_utf8_lossy(&bytes) }));
        (code, val)
    } else {
        let text = String::from_utf8_lossy(&bytes).to_string();
        (code, json!({ "content": text }))
    }
}

use super::router::handle_request_with_state;

pub fn handle_request_full(
    method: &str,
    raw_path: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
    kernel: Arc<RwLock<LiveCloudKernel>>,
    telemetry: Arc<RwLock<TelemetryEngine>>,
) -> (u16, String, Vec<u8>) {
    let state = ServerRuntimeState::new(kernel, telemetry);
    handle_request_with_state(method, raw_path, headers, body_bytes, &state)
}

pub(super) fn check_internal_mesh_key(headers: &HashMap<String, String>, state: &ServerRuntimeState) -> bool {
    let provided = headers
        .get("x-internal-gateway-key")
        .or_else(|| headers.get("X-Internal-Gateway-Key"));
    match (&state.internal_mesh_key, provided) {
        (Some(expected), Some(actual)) => {
            !expected.is_empty() && bool::from(subtle::ConstantTimeEq::ct_eq(actual.as_bytes(), expected.as_bytes()))
        }
        _ => false,
    }
}

/// Fail-closed gate for topology mutations (hot-swaps, model saves) in every server mode:
/// the caller must present the internal mesh key or a JWT whose roles permit topology mutation.
pub(super) fn authorize_topology_mutation(
    headers: &HashMap<String, String>,
    state: &ServerRuntimeState,
) -> Result<(), (u16, Value)> {
    if check_internal_mesh_key(headers, state) {
        return Ok(());
    }
    let claims = extract_and_validate_jwt_with_state(headers, state)
        .map_err(|e| (401, json!({ "error": "UNAUTHORIZED", "message": e })))?;
    edl_auth::RbacGuard::validate_topology_mutation(&claims).map_err(|e| {
        (
            403,
            json!({ "error": "FORBIDDEN", "message": format!("Topology mutation denied: {}", e) }),
        )
    })
}

/// Accepts only relative `.edl` paths made of normal components (no `..`, root, or drive prefix).
/// Used for both reading and writing model files over HTTP.
pub(super) fn validate_model_path(path: &str) -> Result<(), String> {
    let p = std::path::Path::new(path);
    let only_normal = p
        .components()
        .all(|c| matches!(c, std::path::Component::Normal(_)));
    if path.is_empty() || !only_normal {
        return Err("model path must be relative and must not contain '..', a root, or a drive prefix".to_string());
    }
    if p.extension().and_then(|e| e.to_str()) != Some("edl") {
        return Err("model path must end in .edl".to_string());
    }
    Ok(())
}

pub(super) fn require_strict_jwt(
    headers: &HashMap<String, String>,
    state: &ServerRuntimeState,
) -> Result<OidcClaims, (u16, String, Vec<u8>)> {
    extract_and_validate_jwt_with_state(headers, state).map_err(|e| {
        (
            401,
            "application/json".to_string(),
            json_vec(&json!({ "error": "UNAUTHORIZED", "message": e })),
        )
    })
}

pub(super) fn read_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn write_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

pub(super) fn json_vec<T: Serialize>(val: &T) -> Vec<u8> {
    serde_json::to_vec(val)
        .unwrap_or_else(|e| format!(r#"{{"error":"SERIALIZATION_ERROR","message":"{}"}}"#, e).into_bytes())
}

pub(super) fn json_val<T: Serialize>(val: &T) -> Value {
    serde_json::to_value(val)
        .unwrap_or_else(|e| json!({ "error": "SERIALIZATION_ERROR", "message": e.to_string() }))
}


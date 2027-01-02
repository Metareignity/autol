use crate::egress::{EgressDispatchRequest, EgressDispatchResult, EgressDispatcher};
use crate::ingress::{IngressActionReport, IngressDispatcher, IngressWebhookEvent};
use crate::manifest::{SensorAuthKind, SubstrateManifest};
use crate::membrane::{
    verify_hmac_hex, verify_hmac_hex_rotated, verify_webhook_timestamp_window, IdempotencyLedger,
    IngressSanitizer,
};
use edl_runtime::kernel::LiveCloudKernel;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use thiserror::Error;

#[derive(Error, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum GatewayError {
    #[error("GATEWAY_AUTH_MISSING_SIGNATURE: {0}")]
    MissingSignature(String),
    #[error("GATEWAY_AUTH_INVALID_SIGNATURE: {0}")]
    InvalidSignature(String),
    #[error("GATEWAY_IDEMPOTENCY_DUPLICATE: {0}")]
    DuplicateEvent(String),
    #[error("GATEWAY_MEMBRANE_SANITIZATION_FAILED: {0}")]
    SanitizationFailed(String),
    #[error("GATEWAY_KERNEL_REJECTION: {0}")]
    KernelError(String),
    #[error("GATEWAY_UNSUPPORTED_TOOL: {0}")]
    UnsupportedTool(String),
    #[error("GATEWAY_ROUTE_NOT_FOUND: {0}")]
    RouteNotFound(String),
    #[error("GATEWAY_ERROR: {0}")]
    General(String),
    #[error("{0}")]
    Domain(String),
}

impl From<String> for GatewayError {
    fn from(s: String) -> Self {
        GatewayError::General(s)
    }
}

impl From<&str> for GatewayError {
    fn from(s: &str) -> Self {
        GatewayError::General(s.to_string())
    }
}

impl From<GatewayError> for String {
    fn from(e: GatewayError) -> Self {
        e.to_string()
    }
}

impl From<edl_runtime::RuntimeError> for GatewayError {
    fn from(e: edl_runtime::RuntimeError) -> Self {
        GatewayError::Domain(e.to_string())
    }
}


#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DepartmentReportChannel {
    OperationalIssue,
    DesignAmendment,
    AutoLCodeBug,
    IncidentAlert,
    EthicsHrAudit,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepartmentReportSubmission {
    pub source_dept: String,
    pub reporter_actor: String,
    pub channel: DepartmentReportChannel,
    pub summary: String,
    #[serde(default)]
    pub target_crate_or_entity: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DepartmentReportReceipt {
    pub report_id: String,
    pub routed_place: String,
    pub anomaly_fingerprint: Option<String>,
    pub accepted_at_sec: f64,
}

/// Runtime decision gate rule compiled from an EDL `@decision` declaration.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionPolicyRule {
    pub state_key: String,
    pub driver: String,
    pub escalate_band: Option<(f64, f64)>,
    pub has_on_reject: bool,
}

/// Deterministic outcome of evaluating an inline `@decision` policy gate.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DecisionGateOutcome {
    Allow,
    Escalate { state_key: String, confidence: f64, band: (f64, f64) },
    Reject { state_key: String, confidence: f64 },
}

/// Live outcome and drift counters for an inline `@decision` policy gate (EU AI Act Art. 9/12).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DecisionGateMetrics {
    pub allowed: u64,
    pub escalated: u64,
    pub rejected: u64,
    pub escalation_rate: f64,
    pub drift_alert: bool,
}

/// Per-cohort outcome breakdown for EU AI Act Art. 10 fairness/bias disparity tracking.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CohortOutcomeMetrics {
    pub cohort: String,
    pub allowed: u64,
    pub escalated: u64,
    pub rejected: u64,
    pub allow_rate: f64,
    pub escalation_rate: f64,
}

/// Aggregated Art. 10 disparity report across all observed cohorts for one `@decision` gate.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct CohortFairnessReport {
    pub cohorts: Vec<CohortOutcomeMetrics>,
    pub max_allow_rate_disparity: f64,
    pub fairness_alert: bool,
}

type DecisionCohortCounts = HashMap<(String, String), (u64, u64, u64)>;

#[derive(Debug)]
pub struct Gateway {

    pub kernel: Arc<RwLock<LiveCloudKernel>>,
    pub webhook_secrets: HashMap<String, String>,
    pub rotated_webhook_secrets: HashMap<String, Vec<String>>,
    pub max_timestamp_skew_sec: Option<i64>,
    pub idempotency: IdempotencyLedger,
    pub strict_signature_mode: bool,
    /// Whether test-mode payment events (`livemode: false`) may move ledger balances. Production
    /// disables this so simulated cash never enters a real treasury.
    pub accept_test_payments: bool,
    pub require_webhook_timestamp: bool,
    pub manifest: Option<SubstrateManifest>,
    pub mcp_multiplexer: Option<Arc<crate::multiplexer::McpMultiplexer>>,
    pub capability_registry: Option<Arc<RwLock<crate::capability::ActorCapabilityRegistry>>>,
    pub solvency_guard: Option<Arc<crate::solvency::SolvencyGuard>>,
    pub anomaly_resolver: crate::anomaly::DynamicFailureResolver,
    pub outbox: crate::outbox::TransactionalOutbox,
    pub connector_vault: Arc<crate::vault::ConnectorVault>,
    pub decision_policies: HashMap<String, DecisionPolicyRule>,
    pub decision_metrics: RwLock<HashMap<String, (u64, u64, u64)>>,
    pub decision_cohort_metrics: RwLock<DecisionCohortCounts>,
    /// Strict default-deny vendor compliance registry enforced on every outbound egress call.
    pub vendor_registry: Option<Arc<edl_compliance::VendorComplianceRegistry>>,
}

impl Gateway {
    pub fn new(kernel: Arc<RwLock<LiveCloudKernel>>) -> Self {
        let mut secrets = HashMap::new();
        secrets.insert("lago".to_string(), "sec_lago_test_secret_1234".to_string());
        secrets.insert("gitea".to_string(), "sec_gitea_test_secret_5678".to_string());
        secrets.insert("chatwoot".to_string(), "sec_chatwoot_test_secret_9999".to_string());
        secrets.insert("keep".to_string(), "sec_keep_test_secret_sre".to_string());
        secrets.insert("defectdojo".to_string(), "sec_defectdojo_test_secret_cve".to_string());
        secrets.insert("field".to_string(), "sec_field_pwa_key_ops".to_string());
        secrets.insert("mcp".to_string(), "sec_mcp_ai_agent_token".to_string());
        secrets.insert("hubspot".to_string(), "sec_hubspot_gtm_secret".to_string());

        Self {
            kernel,
            webhook_secrets: secrets,
            rotated_webhook_secrets: HashMap::new(),
            max_timestamp_skew_sec: Some(300),
            idempotency: IdempotencyLedger::new(),
            strict_signature_mode: false,
            accept_test_payments: true,
            require_webhook_timestamp: false,
            manifest: None,
            mcp_multiplexer: None,
            capability_registry: None,
            solvency_guard: None,
            anomaly_resolver: crate::anomaly::DynamicFailureResolver::new(),
            outbox: crate::outbox::TransactionalOutbox::new(),
            connector_vault: Arc::new(crate::vault::ConnectorVault::in_memory()),
            decision_policies: HashMap::new(),
            decision_metrics: RwLock::new(HashMap::new()),
            decision_cohort_metrics: RwLock::new(HashMap::new()),
            vendor_registry: None,
        }
    }

    /// Installs a strict default-deny [`edl_compliance::VendorComplianceRegistry`] enforced on
    /// every outbound egress dispatch.
    pub fn with_vendor_registry(
        mut self,
        registry: Arc<edl_compliance::VendorComplianceRegistry>,
    ) -> Self {
        self.vendor_registry = Some(registry);
        self
    }

    /// Loads compiled `@decision` declarations so inline escalation/rejection bands are enforced
    /// deterministically at runtime.
    pub fn with_decision_policies(mut self, rules: Vec<DecisionPolicyRule>) -> Self {
        self.decision_policies = rules
            .into_iter()
            .map(|r| (r.state_key.clone(), r))
            .collect();
        self
    }

    /// Evaluates an inline `@decision` policy for `state_key` at the observed `confidence` score.
    /// Returns `Escalate` when confidence falls inside `escalate_band`, `Reject` when below the
    /// band floor with an `on_reject` target, and `Allow` otherwise. Records live outcome counters.
    pub fn evaluate_decision_gate(&self, state_key: &str, confidence: f64) -> DecisionGateOutcome {
        self.evaluate_decision_gate_for_cohort(state_key, confidence, None)
    }

    /// Same as [`Self::evaluate_decision_gate`], optionally attributing the decision to a
    /// `cohort` tag for EU AI Act Art. 10 fairness/bias disparity monitoring.
    pub fn evaluate_decision_gate_for_cohort(
        &self,
        state_key: &str,
        confidence: f64,
        cohort: Option<&str>,
    ) -> DecisionGateOutcome {
        let Some(rule) = self.decision_policies.get(state_key) else {
            return DecisionGateOutcome::Allow;
        };
        let outcome = if let Some((low, high)) = rule.escalate_band {
            if confidence >= low && confidence <= high {
                DecisionGateOutcome::Escalate {
                    state_key: state_key.to_string(),
                    confidence,
                    band: (low, high),
                }
            } else if confidence < low && rule.has_on_reject {
                DecisionGateOutcome::Reject {
                    state_key: state_key.to_string(),
                    confidence,
                }
            } else {
                DecisionGateOutcome::Allow
            }
        } else {
            DecisionGateOutcome::Allow
        };
        if let Ok(mut m) = self.decision_metrics.write() {
            let entry = m.entry(state_key.to_string()).or_insert((0, 0, 0));
            match outcome {
                DecisionGateOutcome::Allow => entry.0 += 1,
                DecisionGateOutcome::Escalate { .. } => entry.1 += 1,
                DecisionGateOutcome::Reject { .. } => entry.2 += 1,
            }
        }
        if let Some(c) = cohort.map(str::trim).filter(|s| !s.is_empty()) {
            if let Ok(mut cm) = self.decision_cohort_metrics.write() {
                let entry = cm
                    .entry((state_key.to_string(), c.to_string()))
                    .or_insert((0, 0, 0));
                match outcome {
                    DecisionGateOutcome::Allow => entry.0 += 1,
                    DecisionGateOutcome::Escalate { .. } => entry.1 += 1,
                    DecisionGateOutcome::Reject { .. } => entry.2 += 1,
                }
            }
        }
        outcome
    }

    /// Computes per-gate cohort fairness/disparity reports (EU AI Act Art. 10). Flags
    /// `fairness_alert: true` when two cohorts with >= 10 samples diverge in allow rate by > 0.20.
    pub fn decision_cohort_fairness(&self) -> HashMap<String, CohortFairnessReport> {
        let Ok(cm) = self.decision_cohort_metrics.read() else {
            return HashMap::new();
        };
        let mut grouped: HashMap<String, Vec<CohortOutcomeMetrics>> = HashMap::new();
        for ((state_key, cohort), &(allowed, escalated, rejected)) in cm.iter() {
            let total = allowed + escalated + rejected;
            let allow_rate = if total == 0 {
                0.0
            } else {
                allowed as f64 / total as f64
            };
            let escalation_rate = if total == 0 {
                0.0
            } else {
                (escalated + rejected) as f64 / total as f64
            };
            grouped
                .entry(state_key.clone())
                .or_default()
                .push(CohortOutcomeMetrics {
                    cohort: cohort.clone(),
                    allowed,
                    escalated,
                    rejected,
                    allow_rate,
                    escalation_rate,
                });
        }
        grouped
            .into_iter()
            .map(|(gate, mut cohorts)| {
                cohorts.sort_by(|a, b| a.cohort.cmp(&b.cohort));
                let eligible: Vec<f64> = cohorts
                    .iter()
                    .filter(|c| c.allowed + c.escalated + c.rejected >= 10)
                    .map(|c| c.allow_rate)
                    .collect();
                let max_allow_rate_disparity = if eligible.len() >= 2 {
                    let min_r = eligible.iter().copied().fold(f64::INFINITY, f64::min);
                    let max_r = eligible.iter().copied().fold(f64::NEG_INFINITY, f64::max);
                    (max_r - min_r).max(0.0)
                } else {
                    0.0
                };
                let fairness_alert = max_allow_rate_disparity > 0.20;
                (
                    gate,
                    CohortFairnessReport {
                        cohorts,
                        max_allow_rate_disparity,
                        fairness_alert,
                    },
                )
            })
            .collect()
    }

    /// Returns live decision-outcome and drift metrics per `@decision` gate.
    pub fn decision_gate_metrics(&self) -> HashMap<String, DecisionGateMetrics> {
        let Ok(m) = self.decision_metrics.read() else {
            return HashMap::new();
        };
        m.iter()
            .map(|(k, &(allowed, escalated, rejected))| {
                let total = allowed + escalated + rejected;
                let escalation_rate = if total == 0 {
                    0.0
                } else {
                    (escalated + rejected) as f64 / total as f64
                };
                let drift_alert = total >= 10 && escalation_rate > 0.35;
                (
                    k.clone(),
                    DecisionGateMetrics {
                        allowed,
                        escalated,
                        rejected,
                        escalation_rate,
                        drift_alert,
                    },
                )
            })
            .collect()
    }

    pub fn with_connector_vault(mut self, vault: Arc<crate::vault::ConnectorVault>) -> Self {
        crate::vault::set_global_connector_vault(Some(Arc::clone(&vault)));
        self.connector_vault = vault;
        self
    }

    pub fn with_wal_persistence<P: AsRef<std::path::Path>>(mut self, path: P) -> Self {
        if let Ok(ledger) = IdempotencyLedger::with_persistence(path) {
            self.idempotency = ledger;
        }
        self
    }

    pub fn with_wal_persistence_ttl<P: AsRef<std::path::Path>>(
        mut self,
        path: P,
        max_age_sec: u64,
    ) -> Self {
        if let Ok(ledger) = IdempotencyLedger::with_persistence(path) {
            self.idempotency = ledger.with_retention_sec(max_age_sec);
        }
        self
    }

    pub fn with_anomaly_wal<P: AsRef<std::path::Path>>(mut self, path: P) -> Self {
        if let Ok(resolver) = crate::anomaly::DynamicFailureResolver::with_persistence(path) {
            self.anomaly_resolver = resolver;
        }
        self
    }

    pub fn with_outbox_wal<P: AsRef<std::path::Path>>(mut self, path: P) -> Self {
        if let Ok(ob) = crate::outbox::TransactionalOutbox::with_persistence(path) {
            self.outbox = ob;
        }
        self
    }

    /// Loads production webhook secrets from any `EDSC_WEBHOOK_SECRET_<TOOL>` environment variable.
    pub fn load_secrets_from_env(&mut self) {
        for (env_key, val) in std::env::vars() {
            if let Some(suffix) = env_key.strip_prefix("EDSC_WEBHOOK_SECRET_") {
                if !suffix.is_empty() && !suffix.contains("_ROTATED") && !val.trim().is_empty() {
                    self.webhook_secrets
                        .insert(suffix.to_ascii_lowercase(), val);
                }
            }
        }
    }

    pub fn with_manifest(mut self, manifest: SubstrateManifest) -> Self {
        for sensor in &manifest.sensors {
            if let Some(ref env_name) = sensor.secret_env {
                if let Ok(val) = std::env::var(env_name) {
                    self.webhook_secrets.insert(sensor.name.clone(), val);
                }
            }
        }
        self.manifest = Some(manifest);
        self
    }

    pub fn with_mcp_multiplexer(mut self, multiplexer: Arc<crate::multiplexer::McpMultiplexer>) -> Self {
        self.mcp_multiplexer = Some(multiplexer);
        self
    }

    pub fn with_capability_registry(
        mut self,
        registry: Arc<RwLock<crate::capability::ActorCapabilityRegistry>>,
    ) -> Self {
        self.capability_registry = Some(registry);
        self
    }

    pub fn with_solvency_guard(mut self, guard: Arc<crate::solvency::SolvencyGuard>) -> Self {
        self.solvency_guard = Some(guard);
        self
    }

    pub fn with_accept_test_payments(mut self, accept: bool) -> Self {
        self.accept_test_payments = accept;
        self
    }

    pub fn with_strict_signatures(mut self, strict: bool) -> Self {
        self.strict_signature_mode = strict;
        self
    }

    pub fn with_require_timestamp(mut self, require: bool) -> Self {
        self.require_webhook_timestamp = require;
        self
    }

    /// Execute `handle_ingress` and automatically detect/capture any unknown tool or
    /// unhandled runtime failure into `DynamicFailureResolver` + `#UnknownFailureTriage<CAPTURED>`.
    pub fn handle_ingress_with_capture(
        &self,
        tool: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Result<IngressActionReport, GatewayError> {
        match self.handle_ingress(tool, headers, body) {
            Ok(report) => Ok(report),
            Err(err) => {
                let err_str = err.to_string();
                let category = match &err {
                    GatewayError::UnsupportedTool(_) | GatewayError::RouteNotFound(_) => {
                        crate::anomaly::FailureCategory::UnknownWebhookTool
                    }
                    GatewayError::KernelError(_)
                        if err_str.contains("UNKNOWN_WEBHOOK_TOOL")
                            || err_str.contains("Unsupported webhook") =>
                    {
                        crate::anomaly::FailureCategory::UnknownWebhookTool
                    }
                    GatewayError::KernelError(_) => {
                        crate::anomaly::FailureCategory::KernelTransitionRejection
                    }
                    GatewayError::SanitizationFailed(_) => {
                        crate::anomaly::FailureCategory::UnhandledPayloadSchema
                    }
                    _ => crate::anomaly::FailureCategory::NovelRuntimeAnomaly,
                };
                // Redact any accidental Luhn-valid PANs before capturing anomaly diagnostics.
                let safe_err = edl_compliance::redact_luhn_pans(&err_str);
                let _ = self.anomaly_resolver.detect_and_capture(
                    &self.kernel,
                    category,
                    tool,
                    &safe_err,
                );
                Err(err)
            }
        }
    }

    pub fn set_secret(&mut self, tool: &str, secret: &str) {
        self.webhook_secrets.insert(tool.to_string(), secret.to_string());
    }

    pub fn set_rotated_secrets(&mut self, tool: &str, secrets: Vec<String>) {
        self.rotated_webhook_secrets.insert(tool.to_string(), secrets);
    }

    pub fn handle_ingress(
        &self,
        tool: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Result<IngressActionReport, GatewayError> {
        const MAX_WEBHOOK_BYTES: usize = 1_048_576;
        if body.len() > MAX_WEBHOOK_BYTES {
            return Err(GatewayError::SanitizationFailed(format!(
                "PAYLOAD_TOO_LARGE: Webhook payload {} bytes exceeds {} byte limit",
                body.len(),
                MAX_WEBHOOK_BYTES
            )));
        }

        // 0. PCI DSS SAQ-A membrane guard: reject raw payment card PANs before parsing or storage.
        if let Ok(raw_text) = std::str::from_utf8(body) {
            if edl_compliance::contains_payment_card_pan(raw_text) {
                return Err(GatewayError::SanitizationFailed(
                    "PCI_RAW_PAN_REJECTED: Inbound webhook contains a raw payment card number (PAN); use hosted payment tokens instead".to_string(),
                ));
            }
        }

        let parsed_stripe_sig = headers
            .get("stripe-signature")
            .map(|raw| Self::parse_stripe_signature(raw));

        // 0. Timestamp Replay Window Verification (supports x-webhook-timestamp, x-timestamp,
        // Stripe `t=` inside stripe-signature, or signed Git forge delivery UUID deduplicated via WAL)
        if let Some(max_skew) = self.max_timestamp_skew_sec {
            let explicit_ts = headers
                .get("x-webhook-timestamp")
                .or_else(|| headers.get("x-timestamp"))
                .map(|s| s.trim());
            let stripe_ts = parsed_stripe_sig
                .as_ref()
                .and_then(|res| res.as_ref().map(|(ts, _)| *ts));
            let forge_delivery_present = matches!(tool, "gitea" | "github")
                && headers
                    .get("x-gitea-delivery")
                    .or_else(|| headers.get("x-github-delivery"))
                    .map(|s| !s.trim().is_empty())
                    .unwrap_or(false);
            if let Some(ts_str) = explicit_ts.or(stripe_ts) {
                let ts_val: i64 = ts_str.parse().map_err(|_| {
                    GatewayError::InvalidSignature("Malformed webhook timestamp header".to_string())
                })?;
                let now_sec = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as i64)
                    .unwrap_or(0);
                verify_webhook_timestamp_window(ts_val, now_sec, max_skew)
                    .map_err(|e| GatewayError::InvalidSignature(e.to_string()))?;
            } else if self.require_webhook_timestamp && !forge_delivery_present {
                return Err(GatewayError::InvalidSignature(
                    "MISSING_WEBHOOK_TIMESTAMP: x-webhook-timestamp header is required".to_string(),
                ));
            }
        }

        // 1. HMAC Signature Verification (supports active + rotated + dynamic KMS ConnectorVault keys, plus Stripe v1 `<ts>.<body>`)
        let rotated = self.rotated_webhook_secrets.get(tool);
        let primary = self.webhook_secrets.get(tool);
        let vault_secret = self.connector_vault.get(tool).and_then(|b| b.webhook_secret);
        if rotated.is_some() || primary.is_some() || vault_secret.is_some() {
            let mut keys: Vec<&[u8]> = Vec::new();
            if let Some(p) = primary {
                keys.push(p.as_bytes());
            }
            if let Some(ref vs) = vault_secret {
                keys.push(vs.as_bytes());
            }
            if let Some(rot_list) = rotated {
                for s in rot_list {
                    keys.push(s.as_bytes());
                }
            }

            if let Some(stripe_parsed) = parsed_stripe_sig {
                let (ts_str, v1_sigs) = stripe_parsed.ok_or_else(|| {
                    GatewayError::InvalidSignature("Malformed stripe-signature header".to_string())
                })?;
                let mut signed_payload = format!("{}.", ts_str).into_bytes();
                signed_payload.extend_from_slice(body);
                let any_valid = v1_sigs
                    .into_iter()
                    .any(|sig| verify_hmac_hex_rotated(&keys, &signed_payload, sig));
                if !any_valid {
                    return Err(GatewayError::InvalidSignature(format!(
                        "Stripe HMAC verification failed for tool '{}'",
                        tool
                    )));
                }
            } else {
                let sig_header = headers
                    .get("x-signature-256")
                    .or_else(|| headers.get("x-hub-signature-256"))
                    .or_else(|| headers.get("x-gitea-signature"))
                    .or_else(|| headers.get("x-lago-signature"))
                    .or_else(|| headers.get("x-webhook-signature"));

                if let Some(sig) = sig_header {
                    let clean_sig = sig.strip_prefix("sha256=").unwrap_or(sig);
                    if !verify_hmac_hex_rotated(&keys, body, clean_sig) {
                        return Err(GatewayError::InvalidSignature(format!(
                            "HMAC verification failed for tool '{}'",
                            tool
                        )));
                    }
                } else if self.strict_signature_mode {
                    return Err(GatewayError::MissingSignature(format!(
                        "Strict mode requires HMAC signature header for tool '{}'",
                        tool
                    )));
                }
            }
        }

        self.dispatch_sanitized_ingress(tool, headers, body)
    }

    /// Handles ingress dynamically based on SubstrateManifest route matching
    pub fn handle_manifest_ingress(
        &self,
        route: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Result<IngressActionReport, GatewayError> {
        let manifest = self.manifest.as_ref().ok_or_else(|| {
            GatewayError::RouteNotFound("No SubstrateManifest configured in Gateway".to_string())
        })?;

        let sensor = manifest.find_sensor_by_route(route).ok_or_else(|| {
            GatewayError::RouteNotFound(format!("No sensor binding found for route '{}'", route))
        })?;

        // 1. Auth check
        if sensor.auth_kind == SensorAuthKind::HmacSha256 {
            let secret = sensor
                .secret_env
                .as_ref()
                .and_then(|env| std::env::var(env).ok())
                .or_else(|| self.webhook_secrets.get(&sensor.name).cloned())
                .or_else(|| self.webhook_secrets.get(sensor.name.split('_').next().unwrap_or(&sensor.name)).cloned());

            if let Some(sec) = secret {
                let sig_header = headers
                    .get("x-signature-256")
                    .or_else(|| headers.get("x-hub-signature-256"))
                    .or_else(|| headers.get("x-gitea-signature"))
                    .or_else(|| headers.get("x-lago-signature"))
                    .or_else(|| headers.get("x-webhook-signature"));

                if let Some(sig) = sig_header {
                    let clean_sig = sig.strip_prefix("sha256=").unwrap_or(sig);
                    if !verify_hmac_hex(sec.as_bytes(), body, clean_sig) {
                        return Err(GatewayError::InvalidSignature(format!(
                            "HMAC verification failed for sensor '{}'",
                            sensor.name
                        )));
                    }
                } else if self.strict_signature_mode {
                    return Err(GatewayError::MissingSignature(format!(
                        "Strict mode requires HMAC signature header for sensor '{}'",
                        sensor.name
                    )));
                }
            }
        }

        let tool_key = if sensor.name.contains("gitea") {
            "gitea"
        } else if sensor.name.contains("lago") {
            "lago"
        } else if sensor.name.contains("chatwoot") {
            "chatwoot"
        } else if sensor.name.contains("keep") {
            "keep"
        } else if sensor.name.contains("defectdojo") {
            "defectdojo"
        } else {
            &sensor.name
        };

        self.dispatch_sanitized_ingress(tool_key, headers, body)
    }

    /// Parses `Stripe-Signature: t=<unix_sec>,v1=<hex>,...` into `(ts, [v1_hex...])`.
    fn parse_stripe_signature(header_val: &str) -> Option<(&str, Vec<&str>)> {
        let mut ts: Option<&str> = None;
        let mut v1_sigs = Vec::new();
        for part in header_val.split(',') {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                let k_trim = k.trim();
                let v_trim = v.trim();
                if k_trim == "t" && !v_trim.is_empty() {
                    ts = Some(v_trim);
                } else if k_trim == "v1" && !v_trim.is_empty() {
                    v1_sigs.push(v_trim);
                }
            }
        }
        let timestamp = ts?;
        if v1_sigs.is_empty() {
            return None;
        }
        Some((timestamp, v1_sigs))
    }

    fn dispatch_sanitized_ingress(
        &self,
        tool: &str,
        headers: &HashMap<String, String>,
        body: &[u8],
    ) -> Result<IngressActionReport, GatewayError> {
        // 2. Membrane Sanitization
        let sanitized: Value = IngressSanitizer::sanitize_json(body)
            .map_err(|e| GatewayError::SanitizationFailed(e.to_string()))?;

        // 3. Idempotency Key Extraction & Checking
        let event_id = sanitized
            .get("event_id")
            .or_else(|| sanitized.get("id"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| headers.get("x-event-id").cloned())
            .or_else(|| headers.get("x-gitea-delivery").cloned())
            .or_else(|| headers.get("x-github-delivery").cloned())
            .unwrap_or_else(|| format!("{}_{:x}", tool, crate::membrane::hmac_sha256(b"idemp", body)[0]));

        if matches!(
            tool,
            "stripe" | "lago" | "polar" | "nowpayments" | "btcpay" | "paddle"
        ) && !self.accept_test_payments
            && !IngressDispatcher::is_live_payment(&sanitized)
        {
            return Err(GatewayError::General(format!(
                "TEST_PAYMENT_REJECTED: event '{}' has livemode=false; set EDSC_ACCEPT_TEST_PAYMENTS=1 to allow simulated payments",
                event_id
            )));
        }

        self.idempotency
            .check_and_record(&event_id)
            .map_err(|e| GatewayError::DuplicateEvent(e.to_string()))?;

        // 4. Resolve Event Type (supports explicit event_type/type as well as Gitea/GitHub `<event>.<action>`)
        let event_type = sanitized
            .get("event_type")
            .or_else(|| sanitized.get("event"))
            .or_else(|| sanitized.get("type"))
            .and_then(|v| v.as_str())
            .map(|s| s.to_string())
            .or_else(|| {
                let gh_evt = headers
                    .get("x-gitea-event")
                    .or_else(|| headers.get("x-github-event"))
                    .map(|s| s.trim())
                    .filter(|s| !s.is_empty())?;
                if let Some(action) = sanitized.get("action").and_then(|v| v.as_str()).filter(|s| !s.trim().is_empty()) {
                    Some(format!("{}.{}", gh_evt, action.trim()))
                } else {
                    Some(gh_evt.to_string())
                }
            })
            .or_else(|| {
                sanitized
                    .get("payment_status")
                    .and_then(|v| v.as_str())
                    .map(|s| format!("payment.{}", s.trim().to_ascii_lowercase()))
            })
            .or_else(|| {
                sanitized
                    .get("action")
                    .and_then(|v| v.as_str())
                    .map(|s| s.to_string())
            })
            .unwrap_or_else(|| "generic.event".to_string());

        let event = IngressWebhookEvent {
            tool: tool.to_string(),
            event_type,
            event_id,
            payload: sanitized,
        };

        // 5. Atomic Microkernel Ingress Dispatch
        let mut k = self.kernel.write().unwrap_or_else(|e| e.into_inner());
        IngressDispatcher::process_event(&mut k, &event)
            .map_err(|e| GatewayError::KernelError(e.to_string()))
    }

    pub fn handle_egress(
        &self,
        req: &EgressDispatchRequest,
    ) -> Result<EgressDispatchResult, GatewayError> {
        if let Some(ref reg) = self.vendor_registry {
            let now_unix = self
                .kernel
                .read()
                .map(|k| k.clock_sec.max(0.0) as u64)
                .unwrap_or(0);
            reg.check_egress(&req.target_tool, &[], false, now_unix)
                .map_err(|e| GatewayError::General(e.to_string()))?;
        }
        EgressDispatcher::dispatch(req).map_err(|e| GatewayError::KernelError(e.to_string()))
    }

    /// Validates, formats, and atomically records an outbound dispatch into the crash-safe outbox,
    /// routing `mcp` upstream tools and non-HTTP catalog protocols (`mcp`, `container`, `cli`,
    /// `kubernetes`, `package_runner`) through their real transports with WAL audit receipts.
    pub fn handle_egress_queued(
        &self,
        req: &EgressDispatchRequest,
        now_sec: f64,
        max_attempts: u32,
    ) -> Result<EgressDispatchResult, GatewayError> {
        use crate::connectors::{BuiltinConnectorTransport, ConnectorCatalog, ConnectorProtocol};
        use crate::multiplexer::UpstreamTransport;

        let now_unix = now_sec.max(0.0) as u64;
        if req.target_tool == "mcp" {
            if let Some(ref mplex) = self.mcp_multiplexer {
                if mplex.has_tool(&req.action) {
                    let upstream = mplex
                        .resolve_upstream_name(&req.action)
                        .unwrap_or_else(|| "mcp".to_string());
                    if let Some(ref reg) = self.vendor_registry {
                        reg.check_egress(&upstream, &[], false, now_unix)
                            .map_err(|e| GatewayError::General(e.to_string()))?;
                    }
                    let tool_cost = mplex.get_tool_cost(&req.action);
                    if let Some((ref ledger, cost)) = tool_cost {
                        if let Some(cap) = req.max_spend_usd {
                            if cost > cap {
                                return Err(GatewayError::General(format!(
                                    "SOLVENCY_SPEND_CAP_EXCEEDED: MCP tool '{}' costs {} from {}, cap {}",
                                    req.action, cost, ledger, cap
                                )));
                            }
                        }
                    }
                    if let Some(ref solvency) = self.solvency_guard {
                        let caller = req.actor_name.as_deref().unwrap_or("anonymous");
                        let spend_cap = self.capability_registry.as_ref().and_then(|r| {
                            r.read()
                                .ok()
                                .and_then(|g| g.get_spend_cap(caller).cloned())
                        });
                        solvency
                            .check_and_deduct_tool_spend(
                                caller,
                                spend_cap.as_ref(),
                                tool_cost.as_ref(),
                                &self.kernel,
                            )
                            .map_err(|e| GatewayError::General(format!("SOLVENCY_VIOLATION: {}", e)))?;
                    } else if let Some((ref ledger, cost)) = tool_cost {
                        if cost > 0 {
                            let clean_ledger = ledger.trim_start_matches('$');
                            let mut k = self.kernel.write().map_err(|e| GatewayError::General(e.to_string()))?;
                            let attr = req
                                .actor_name
                                .as_deref()
                                .and_then(|a| k.attribution_for_actor(a));
                            k.charge_operating_cost_attributed(
                                clean_ledger,
                                cost,
                                "mcp_tool_execution",
                                attr.as_deref(),
                            )
                            .map_err(|e| GatewayError::General(e.to_string()))?;
                        }
                    }
                    match mplex.call_tool(&req.action, &req.payload) {
                        Ok(result) => {
                            let _ = self.outbox.record_execution_receipt(
                                req.transition_id,
                                &upstream,
                                &req.action,
                                "mcp",
                                &result,
                                now_sec,
                                None,
                            );
                            return Ok(EgressDispatchResult {
                                transition_id: req.transition_id,
                                target_tool: "mcp".to_string(),
                                action: req.action.clone(),
                                status: "MCP_UPSTREAM_TOOL_EXECUTED".to_string(),
                                outbound_payload: result,
                            });
                        }
                        Err(e) => {
                            let _ = self.outbox.record_execution_receipt(
                                req.transition_id,
                                &upstream,
                                &req.action,
                                "mcp",
                                &req.payload,
                                now_sec,
                                Some(&e.to_string()),
                            );
                            return Err(GatewayError::General(e.to_string()));
                        }
                    }
                }
            }
        }

        if let Some(ref reg) = self.vendor_registry {
            reg.check_egress(&req.target_tool, &[], false, now_unix)
                .map_err(|e| GatewayError::General(e.to_string()))?;
        }

        // Route non-HTTP catalog protocols through BuiltinConnectorTransport instead of plain HTTP POST,
        // without shadowing AutoL's built-in `EgressDispatcher` handlers.
        let is_builtin_egress = matches!(
            req.target_tool.as_str(),
            "coolify"
                | "mcp"
                | "woodpecker"
                | "lago"
                | "stripe"
                | "treasury"
                | "chatwoot"
                | "steward_passkey"
                | "email"
                | "docs"
        );
        if !is_builtin_egress {
            if let Some(def) = ConnectorCatalog::global().get(&req.target_tool) {
                let proto = def.effective_protocol();
                if proto != ConnectorProtocol::Http {
                    let transport = BuiltinConnectorTransport::new(req.target_tool.clone())
                        .with_vault(Arc::clone(&self.connector_vault));
                    return match transport.call_tool(&req.action, &req.payload) {
                        Ok(result) => {
                            let _ = self.outbox.record_execution_receipt(
                                req.transition_id,
                                &req.target_tool,
                                &req.action,
                                proto.as_str(),
                                &result,
                                now_sec,
                                None,
                            );
                            Ok(EgressDispatchResult {
                                transition_id: req.transition_id,
                                target_tool: req.target_tool.clone(),
                                action: req.action.clone(),
                                status: format!("{}_TOOL_EXECUTED", proto.as_str().to_ascii_uppercase()),
                                outbound_payload: result,
                            })
                        }
                        Err(e) => {
                            let _ = self.outbox.record_execution_receipt(
                                req.transition_id,
                                &req.target_tool,
                                &req.action,
                                proto.as_str(),
                                &req.payload,
                                now_sec,
                                Some(&e),
                            );
                            Err(GatewayError::General(e))
                        }
                    };
                }
            }
        }

        let res = EgressDispatcher::dispatch(req).map_err(|e| GatewayError::KernelError(e.to_string()))?;
        self.outbox
            .enqueue_dispatch(&res, now_sec, max_attempts)
            .map_err(|e| GatewayError::General(e.to_string()))?;
        Ok(res)
    }

    /// Unified Cross-Department Reporting & Escalation Channel:
    /// Sanitizes any internal/external department report and routes it into `#DepartmentReport`
    /// (`DESIGN_ESCALATED`, `AUTOL_CODE_ESCALATED`, `FILED`), `#CloudIncident`, or `#HRCase`.
    pub fn file_department_report(
        &self,
        submission: &DepartmentReportSubmission,
    ) -> Result<DepartmentReportReceipt, GatewayError> {
        if submission.source_dept.trim().is_empty()
            || submission.reporter_actor.trim().is_empty()
            || submission.summary.trim().is_empty()
        {
            return Err(GatewayError::SanitizationFailed(
                "EMPTY_REPORT_FIELD: source_dept, reporter_actor, and summary are required".to_string(),
            ));
        }

        let raw = serde_json::to_vec(submission)
            .map_err(|e| GatewayError::SanitizationFailed(e.to_string()))?;
        let _sanitized = IngressSanitizer::sanitize_json(&raw)
            .map_err(|e| GatewayError::SanitizationFailed(e.to_string()))?;

        // Report kinds are channels; the design maps them to states.
        let channel = match submission.channel {
            DepartmentReportChannel::OperationalIssue => "report_filed",
            DepartmentReportChannel::DesignAmendment => "design_escalated",
            DepartmentReportChannel::AutoLCodeBug => "code_escalated",
            DepartmentReportChannel::IncidentAlert => "incident",
            DepartmentReportChannel::EthicsHrAudit => "hr_case",
        };
        let routed = self
            .kernel
            .read()
            .map_err(|e| GatewayError::General(e.to_string()))?
            .channel_places(channel)
            .into_iter()
            .next()
            .ok_or_else(|| GatewayError::SanitizationFailed(format!("UNROUTED_REPORT_CHANNEL: the design maps no state to '{channel}'")))?;
        let routed_place = routed.as_str();

        let (now_sec, report_id) = {
            let mut k = self
                .kernel
                .write()
                .map_err(|e| GatewayError::General(e.to_string()))?;
            let count = k
                .inject_tokens(routed_place, 1)
                .map_err(|e| GatewayError::KernelError(e.to_string()))?;
            let id = format!(
                "rep-{}-{}",
                submission.source_dept.trim().to_ascii_lowercase(),
                k.wal.next_seq.saturating_add(count)
            );
            (k.clock_sec, id)
        };

        let anomaly_fingerprint = match submission.channel {
            DepartmentReportChannel::DesignAmendment => self
                .anomaly_resolver
                .detect_and_capture(
                    &self.kernel,
                    crate::anomaly::FailureCategory::UnhandledPayloadSchema,
                    &submission.source_dept,
                    &submission.summary,
                )
                .ok()
                .map(|inc| inc.fingerprint),
            DepartmentReportChannel::AutoLCodeBug => self
                .anomaly_resolver
                .detect_and_capture(
                    &self.kernel,
                    crate::anomaly::FailureCategory::KernelTransitionRejection,
                    submission
                        .target_crate_or_entity
                        .as_deref()
                        .unwrap_or(&submission.source_dept),
                    &submission.summary,
                )
                .ok()
                .map(|inc| inc.fingerprint),
            _ => None,
        };

        Ok(DepartmentReportReceipt {
            report_id,
            routed_place: routed_place.to_string(),
            anomaly_fingerprint,
            accepted_at_sec: now_sec,
        })
    }

    /// Automatically triggers any actuator bound in SubstrateManifest for a committed transition
    pub fn handle_transition_actuators(
        &self,
        transition_repr: &str,
        transition_id: u32,
        context: Value,
    ) -> Result<Option<EgressDispatchResult>, GatewayError> {
        if let Some(ref manifest) = self.manifest {
            if let Some(actuator) = manifest.find_actuator_for_transition(transition_repr) {
                let res = EgressDispatcher::dispatch_actuator(actuator, transition_id, context)
                    .map_err(|e| GatewayError::KernelError(e.to_string()))?;
                return Ok(Some(res));
            }
        }
        Ok(None)
    }
}

#[cfg(test)]
mod decision_gate_tests {
    use super::*;

    #[test]
    fn decision_gate_enforces_escalate_band_and_reject() {
        let ast = edl_parser::parse_edl(
            r#"@enterprise DecGateTest {
                $ledger Cash<USD> { init: 1000, floor: 0, burn_rate_daily: 10, role: operating }
                #entity Ticket { id: string }
                ~fsm #Ticket: [NEW -> DONE] end: [DONE]
                #entity Offboard { id: string }
                ~fsm #Offboard: [OPEN -> REVOKED] end: [REVOKED]
                *human steward { headcount: 1 shifts: 1 wage_daily: 100 allow_tools: ["hr:revoke"] ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) } }
                #Offboard<OPEN> -> *steward ok: -> #Offboard<REVOKED> err: ?escalate -> #Offboard<OPEN>
                !revoke_on #Offboard<REVOKED> performer
                #Ticket<NEW> -> *steward ok: -> #Ticket<DONE> err: ?escalate -> #Ticket<NEW>
            }"#,
        )
        .unwrap();
        let net = edl_linker::CyberneticPetriNet::link(&ast).unwrap();
        let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)));
        let gw = Gateway::new(kernel).with_decision_policies(vec![DecisionPolicyRule {
            state_key: "#Ticket<NEW>".to_string(),
            driver: "jev".to_string(),
            escalate_band: Some((0.4, 0.8)),
            has_on_reject: true,
        }]);
        assert!(matches!(gw.evaluate_decision_gate("#Ticket<NEW>", 0.9), DecisionGateOutcome::Allow));
        assert!(matches!(gw.evaluate_decision_gate("#Ticket<NEW>", 0.6), DecisionGateOutcome::Escalate { .. }));
        assert!(matches!(gw.evaluate_decision_gate("#Ticket<NEW>", 0.2), DecisionGateOutcome::Reject { .. }));
        assert!(matches!(gw.evaluate_decision_gate("#Other<X>", 0.1), DecisionGateOutcome::Allow));
        let metrics = gw.decision_gate_metrics();
        let m = &metrics["#Ticket<NEW>"];
        assert_eq!(m.allowed, 1);
        assert_eq!(m.escalated, 1);
        assert_eq!(m.rejected, 1);
        assert!(!m.drift_alert);
    }

    #[test]
    fn cohort_fairness_flags_disparity_above_20_pct() {
        let ast = edl_parser::parse_edl(
            r#"@enterprise FairnessTest {
                $ledger Cash<USD> { init: 1000, floor: 0, burn_rate_daily: 10, role: operating }
                #entity Ticket { id: string }
                ~fsm #Ticket: [NEW -> DONE] end: [DONE]
                #entity Offboard { id: string }
                ~fsm #Offboard: [OPEN -> REVOKED] end: [REVOKED]
                *human steward { headcount: 1 shifts: 1 wage_daily: 100 allow_tools: ["hr:revoke"] ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) } }
                #Offboard<OPEN> -> *steward ok: -> #Offboard<REVOKED> err: ?escalate -> #Offboard<OPEN>
                !revoke_on #Offboard<REVOKED> performer
                #Ticket<NEW> -> *steward ok: -> #Ticket<DONE> err: ?escalate -> #Ticket<NEW>
            }"#,
        )
        .unwrap();
        let net = edl_linker::CyberneticPetriNet::link(&ast).unwrap();
        let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)));
        let gw = Gateway::new(kernel).with_decision_policies(vec![DecisionPolicyRule {
            state_key: "#Ticket<NEW>".to_string(),
            driver: "jev".to_string(),
            escalate_band: Some((0.4, 0.8)),
            has_on_reject: true,
        }]);
        for _ in 0..10 {
            gw.evaluate_decision_gate_for_cohort("#Ticket<NEW>", 0.9, Some("group_a"));
            gw.evaluate_decision_gate_for_cohort("#Ticket<NEW>", 0.2, Some("group_b"));
        }
        let report = gw.decision_cohort_fairness();
        let r = &report["#Ticket<NEW>"];
        assert!(r.fairness_alert);
        assert!((r.max_allow_rate_disparity - 1.0).abs() < 1e-6);
    }

    #[test]
    fn default_deny_vendor_registry_blocks_unapproved_egress() {
        let ast = edl_parser::parse_edl(
            r#"@enterprise VendorGateTest {
                $ledger Cash<USD> { init: 1000, floor: 0, burn_rate_daily: 10, role: operating }
                #entity Ticket { id: string }
                ~fsm #Ticket: [NEW -> DONE] end: [DONE]
                #entity Offboard { id: string }
                ~fsm #Offboard: [OPEN -> REVOKED] end: [REVOKED]
                *human steward { headcount: 1 shifts: 1 wage_daily: 100 allow_tools: ["hr:revoke"] ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) } }
                #Offboard<OPEN> -> *steward ok: -> #Offboard<REVOKED> err: ?escalate -> #Offboard<OPEN>
                !revoke_on #Offboard<REVOKED> performer
                #Ticket<NEW> -> *steward ok: -> #Ticket<DONE> err: ?escalate -> #Ticket<NEW>
            }"#,
        )
        .unwrap();
        let net = edl_linker::CyberneticPetriNet::link(&ast).unwrap();
        let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)));
        let reg = Arc::new(edl_compliance::VendorComplianceRegistry::new());
        let gw = Gateway::new(kernel).with_vendor_registry(reg);
        let req = EgressDispatchRequest {
            transition_id: 1,
            actor_name: Some("steward".to_string()),
            target_tool: "unapproved_saas".to_string(),
            action: "send_data".to_string(),
            payload: serde_json::json!({ "k": "v" }),
            max_spend_usd: None,
        };
        let err = gw.handle_egress_queued(&req, 100.0, 3).unwrap_err();
        assert!(err.to_string().contains("VENDOR_COMPLIANCE_BLOCKED"));
    }

    #[test]
    fn pci_ingress_guard_rejects_raw_pan_and_allows_timestamps() {
        let ast = edl_parser::parse_edl(
            r#"@enterprise PciIngressTest {
                $ledger Cash<USD> { init: 1000, floor: 0, burn_rate_daily: 10, role: operating }
                #entity Ticket { id: string }
                ~fsm #Ticket: [NEW -> DONE] end: [DONE]
                #entity Offboard { id: string }
                ~fsm #Offboard: [OPEN -> REVOKED] end: [REVOKED]
                *human steward { headcount: 1 shifts: 1 wage_daily: 100 allow_tools: ["hr:revoke"] ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) } }
                #Offboard<OPEN> -> *steward ok: -> #Offboard<REVOKED> err: ?escalate -> #Offboard<OPEN>
                !revoke_on #Offboard<REVOKED> performer
                #Ticket<NEW> -> *steward ok: -> #Ticket<DONE> err: ?escalate -> #Ticket<NEW>
            }"#,
        )
        .unwrap();
        let net = edl_linker::CyberneticPetriNet::link(&ast).unwrap();
        let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(net, None)));
        let gw = Gateway::new(kernel);
        let headers = HashMap::new();

        // Raw formatted Visa PAN must be rejected at the membrane before parsing/storage.
        let pan_body = br#"{"card":"4532-0151-1283-0366"}"#;
        let err = gw.handle_ingress("lago", &headers, pan_body).unwrap_err();
        assert!(err.to_string().contains("PCI_RAW_PAN_REJECTED"));

        // 13-digit Unix ms timestamp must NOT trigger a false positive.
        assert!(!edl_compliance::contains_payment_card_pan(r#"{"ts":1700000000000}"#));
        assert!(edl_compliance::contains_payment_card_pan("4532015112830366"));
    }
}

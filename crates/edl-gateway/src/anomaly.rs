#![forbid(unsafe_code)]

use crate::membrane::{hex_encode, hmac_sha256};
use edl_assurance::HumanDecisionCard;
use edl_ir::TransitionId;
use edl_runtime::LiveCloudKernel;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use thiserror::Error;

const MAX_INCIDENTS: usize = 4096;
const MAX_PLAYBOOKS: usize = 4096;
/// Number of repeated occurrences after which an active playbook no longer masks
/// a failure as `VerifiedResolved` and instead re-escalates to human review.
pub const CHRONIC_RECURRENCE_INTERVAL: u64 = 25;

#[derive(Error, Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnomalyError {
    #[error("ANOMALY_KERNEL_LOCK_FAILED: {0}")]
    LockFailed(String),
    #[error("ANOMALY_NOT_FOUND: No captured incident for fingerprint '{0}'")]
    NotFound(String),
    #[error("ANOMALY_TRANSITION_MISSING: Missing transition {0} -> {1}")]
    MissingTransition(String, String),
    #[error("ANOMALY_KERNEL_ERROR: {0}")]
    KernelError(String),
    #[error("ANOMALY_HUMAN_ESCALATION_REQUIRED: Incident '{0}' escalated (channel anomaly_escalated)")]
    HumanEscalationRequired(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum FailureCategory {
    UnknownWebhookTool,
    UnhandledPayloadSchema,
    EgressViolationOrTimeout,
    KernelTransitionRejection,
    BudgetExhaustion,
    NovelRuntimeAnomaly,
}

impl FailureCategory {
    fn as_tag(self) -> &'static str {
        match self {
            Self::UnknownWebhookTool => "unknown_webhook_tool",
            Self::UnhandledPayloadSchema => "unhandled_payload_schema",
            Self::EgressViolationOrTimeout => "egress_violation_or_timeout",
            Self::KernelTransitionRejection => "kernel_transition_rejection",
            Self::BudgetExhaustion => "budget_exhaustion",
            Self::NovelRuntimeAnomaly => "novel_runtime_anomaly",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ResolutionStatus {
    Captured,
    Diagnosed,
    RemediationSynthesized,
    VerifiedResolved,
    HumanEscalated,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CapturedFailureIncident {
    pub fingerprint: String,
    pub category: FailureCategory,
    pub source: String,
    pub error_detail: String,
    pub captured_at_sec: f64,
    pub occurrence_count: u64,
    pub status: ResolutionStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum MitigationPolicy {
    #[default]
    ManualRunbook,
    QuarantineTool(String),
    ThrottleActor(String),
    TripCircuitBreaker,
    EdlHotfixCandidate(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicPlaybook {
    pub fingerprint: String,
    pub category: FailureCategory,
    pub source: String,
    pub mitigation_action: String,
    #[serde(default)]
    pub policy: MitigationPolicy,
    pub verified_by: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
enum AnomalyWalRecord {
    Incident(CapturedFailureIncident),
    Playbook(DynamicPlaybook),
}

/// Autonomous Closed-Loop Anomaly Detector, Capturer & Dynamic Failure Resolver.
///
/// Any unknown or unhandled failure hitting the enterprise is normalized and fingerprinted
/// deterministically (preventing cardinality floods), bounded via FIFO eviction, persisted to
/// optional WAL storage, injected into `#UnknownFailureTriage<CAPTURED>` in `LiveCloudKernel`,
/// and driven through SRE diagnosis -> Staff Architect remediation synthesis -> Chaos Verifier
/// verification (or Founder escalation).
#[derive(Debug, Default)]
pub struct DynamicFailureResolver {
    incidents: RwLock<HashMap<String, CapturedFailureIncident>>,
    incident_order: RwLock<VecDeque<String>>,
    playbooks: RwLock<HashMap<String, DynamicPlaybook>>,
    playbook_order: RwLock<VecDeque<String>>,
    wal_path: RwLock<Option<PathBuf>>,
}

impl DynamicFailureResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_persistence<P: AsRef<Path>>(path: P) -> Result<Self, AnomalyError> {
        let p = path.as_ref().to_path_buf();
        let mut inc_map = HashMap::new();
        let mut inc_ord = VecDeque::new();
        let mut pb_map = HashMap::new();
        let mut pb_ord = VecDeque::new();

        if p.exists() {
            let file = std::fs::File::open(&p)
                .map_err(|e| AnomalyError::KernelError(format!("Failed to open anomaly WAL: {}", e)))?;
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(rec) = serde_json::from_str::<AnomalyWalRecord>(trimmed) {
                    match rec {
                        AnomalyWalRecord::Incident(inc) => {
                            if !inc_map.contains_key(&inc.fingerprint) {
                                inc_ord.push_back(inc.fingerprint.clone());
                            }
                            inc_map.insert(inc.fingerprint.clone(), inc);
                        }
                        AnomalyWalRecord::Playbook(pb) => {
                            if !pb_map.contains_key(&pb.fingerprint) {
                                pb_ord.push_back(pb.fingerprint.clone());
                            }
                            pb_map.insert(pb.fingerprint.clone(), pb);
                        }
                    }
                }
            }
        }

        Ok(Self {
            incidents: RwLock::new(inc_map),
            incident_order: RwLock::new(inc_ord),
            playbooks: RwLock::new(pb_map),
            playbook_order: RwLock::new(pb_ord),
            wal_path: RwLock::new(Some(p)),
        })
    }

    /// Normalizes volatile numbers/UUIDs/hex strings out of error messages so noisy attackers
    /// cannot blow up triage queues with unique dynamic values.
    pub fn normalize_error_signature(error_detail: &str) -> String {
        let mut out = String::with_capacity(error_detail.len().min(256));
        let mut chars = error_detail.trim().chars().peekable();
        while let Some(c) = chars.next() {
            if out.len() >= 256 {
                break;
            }
            if c.is_ascii_digit() {
                while chars.peek().is_some_and(|n| n.is_ascii_digit() || *n == '.') {
                    chars.next();
                }
                out.push_str("{N}");
            } else {
                out.push(c);
            }
        }
        out
    }

    pub fn fingerprint_for(category: FailureCategory, source: &str, error_detail: &str) -> String {
        let normalized_err = Self::normalize_error_signature(error_detail);
        let canonical = format!(
            "{}|{}|{}",
            category.as_tag(),
            source.trim().to_ascii_lowercase(),
            normalized_err
        );
        hex_encode(&hmac_sha256(b"autol-anomaly-v1", canonical.as_bytes()))
    }

    /// Detect and capture an unknown/unhandled failure.
    /// If a verified `DynamicPlaybook` already exists for its fingerprint, applies the playbook
    /// immediately without re-injecting a triage token.
    pub fn detect_and_capture(
        &self,
        kernel: &Arc<RwLock<LiveCloudKernel>>,
        category: FailureCategory,
        source: &str,
        error_detail: &str,
    ) -> Result<CapturedFailureIncident, AnomalyError> {
        let fp = Self::fingerprint_for(category, source, error_detail);
        let has_playbook = self
            .playbooks
            .read()
            .map_err(|e| AnomalyError::LockFailed(e.to_string()))?
            .contains_key(&fp);

        let now_sec = {
            let mut k = kernel
                .write()
                .map_err(|e| AnomalyError::LockFailed(e.to_string()))?;
            let already_captured = self
                .incidents
                .read()
                .map_err(|e| AnomalyError::LockFailed(e.to_string()))?
                .contains_key(&fp);
            // Into the design's `anomaly` channel; without one the incident is only recorded here.
            if let (false, false, Some(place)) = (has_playbook, already_captured, k.channel_places("anomaly").into_iter().next()) {
                k.inject_tokens(&place, 1).map_err(|e| AnomalyError::KernelError(e.to_string()))?;
            }
            k.clock_sec
        };

        let mut status_changed = false;
        let saved_entry = {
            let mut map = self
                .incidents
                .write()
                .map_err(|e| AnomalyError::LockFailed(e.to_string()))?;
            let is_new = !map.contains_key(&fp);
            let entry = map.entry(fp.clone()).or_insert_with(|| CapturedFailureIncident {
                fingerprint: fp.clone(),
                category,
                source: source.to_string(),
                error_detail: error_detail.to_string(),
                captured_at_sec: now_sec,
                occurrence_count: 0,
                status: if has_playbook {
                    ResolutionStatus::VerifiedResolved
                } else {
                    ResolutionStatus::Captured
                },
            });
            entry.occurrence_count += 1;
            let chronic_breach = has_playbook
                && entry.occurrence_count >= CHRONIC_RECURRENCE_INTERVAL
                && entry.occurrence_count % CHRONIC_RECURRENCE_INTERVAL == 0;
            if chronic_breach {
                if entry.status != ResolutionStatus::HumanEscalated {
                    status_changed = true;
                }
                entry.status = ResolutionStatus::HumanEscalated;
            } else if has_playbook && entry.status != ResolutionStatus::HumanEscalated {
                entry.status = ResolutionStatus::VerifiedResolved;
            }
            let clone = entry.clone();
            drop(map);
            if is_new {
                self.track_incident_eviction(&fp);
            }
            if chronic_breach {
                if let Ok(mut k) = kernel.write() {
                    let target = k.channel_places("anomaly_escalated").into_iter().next().or_else(|| k.channel_places("anomaly").into_iter().next());
                    if let Some(target) = target {
                        let _ = k.inject_tokens(&target, 1);
                    }
                }
            }
            (clone, is_new)
        };
        if saved_entry.1
            || status_changed
            || saved_entry.0.occurrence_count <= 5
            || saved_entry.0.occurrence_count % CHRONIC_RECURRENCE_INTERVAL == 0
        {
            let _ = self.append_wal(&AnomalyWalRecord::Incident(saved_entry.0.clone()));
        }
        Ok(saved_entry.0)
    }

    /// Dynamically drive a captured incident through SRE diagnosis, Staff Architect remediation
    /// synthesis, and Chaos Verifier sandbox verification. If `can_auto_solve` is false (or any
    /// autonomous step fails), escalates to `#UnknownFailureTriage<HUMAN_ESCALATED>` and
    /// optionally ratifies via a signed `HumanDecisionCard`.
    pub fn resolve_dynamically(
        &self,
        kernel: &Arc<RwLock<LiveCloudKernel>>,
        fingerprint: &str,
        mitigation_action: &str,
        can_auto_solve: bool,
        founder_ratification: Option<(&HumanDecisionCard, &[u8; 64])>,
    ) -> Result<CapturedFailureIncident, AnomalyError> {
        let mut incident = {
            let map = self
                .incidents
                .read()
                .map_err(|e| AnomalyError::LockFailed(e.to_string()))?;
            map.get(fingerprint)
                .cloned()
                .ok_or_else(|| AnomalyError::NotFound(fingerprint.to_string()))?
        };

        if incident.status == ResolutionStatus::VerifiedResolved {
            return Ok(incident);
        }

        let mut k = kernel
            .write()
            .map_err(|e| AnomalyError::LockFailed(e.to_string()))?;

        // The design's triage workflow: from the `anomaly` channel state along its declared `ok`
        // transitions. Every hop but the last is a working step; the last is verification, which
        // passes only when the fix was proven (`can_auto_solve`).
        let start = k
            .net
            .channels
            .iter()
            .find(|(n, _)| n == "anomaly")
            .map(|(_, p)| *p)
            .ok_or_else(|| AnomalyError::MissingTransition("channel anomaly".into(), "(undeclared)".into()))?;
        let chain = k.ok_chain(start);
        if chain.is_empty() {
            return Err(AnomalyError::MissingTransition("channel anomaly".into(), "(no declared transition)".into()));
        }
        let last = chain.len() - 1;
        for (i, tid) in chain.iter().enumerate() {
            let pass = if i == last { can_auto_solve } else { true };
            if !Self::run_step(&mut k, *tid, pass)? {
                break;
            }
            incident.status = match (i == last, i) {
                (true, _) => ResolutionStatus::VerifiedResolved,
                (false, 0) => ResolutionStatus::Diagnosed,
                _ => ResolutionStatus::RemediationSynthesized,
            };
        }
        if incident.status == ResolutionStatus::VerifiedResolved {
            self.save_incident(&incident)?;
            let policy = match incident.category {
                FailureCategory::UnknownWebhookTool => {
                    MitigationPolicy::QuarantineTool(incident.source.clone())
                }
                FailureCategory::BudgetExhaustion => MitigationPolicy::TripCircuitBreaker,
                _ => MitigationPolicy::ManualRunbook,
            };
            self.save_playbook(DynamicPlaybook {
                fingerprint: fingerprint.to_string(),
                category: incident.category,
                source: incident.source.clone(),
                mitigation_action: mitigation_action.to_string(),
                policy,
                verified_by: "verification_step".to_string(),
            })?;
            return Ok(incident);
        }

        // Escalated: a signed steward decision fires the first declared transition out of the
        // `anomaly_escalated` channel state.
        incident.status = ResolutionStatus::HumanEscalated;
        if let Some((card, sig)) = founder_ratification {
            let esc = k
                .net
                .channels
                .iter()
                .find(|(n, _)| n == "anomaly_escalated")
                .map(|(_, p)| *p)
                .ok_or_else(|| AnomalyError::MissingTransition("channel anomaly_escalated".into(), "(undeclared)".into()))?;
            let esc_tid = k
                .ok_chain(esc)
                .first()
                .copied()
                .ok_or_else(|| AnomalyError::MissingTransition("channel anomaly_escalated".into(), "(no declared transition)".into()))?;
            let receipt = k
                .try_lock_and_dispatch_signed(esc_tid, Some(card), Some(sig))
                .map_err(|e| AnomalyError::KernelError(e.to_string()))?;
            k.commit_transition_completion(&receipt, true, 0.1)
                .map_err(|e| AnomalyError::KernelError(e.to_string()))?;
            incident.status = ResolutionStatus::VerifiedResolved;
            self.save_incident(&incident)?;
            self.save_playbook(DynamicPlaybook {
                fingerprint: fingerprint.to_string(),
                category: incident.category,
                source: incident.source.clone(),
                mitigation_action: mitigation_action.to_string(),
                policy: MitigationPolicy::ManualRunbook,
                verified_by: "steward".to_string(),
            })?;
            return Ok(incident);
        }

        self.save_incident(&incident)?;
        Err(AnomalyError::HumanEscalationRequired(fingerprint.to_string()))
    }

    pub fn get_incident(&self, fingerprint: &str) -> Option<CapturedFailureIncident> {
        self.incidents.read().ok()?.get(fingerprint).cloned()
    }

    pub fn list_incidents(&self) -> Vec<CapturedFailureIncident> {
        self.incidents
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn get_playbook(&self, fingerprint: &str) -> Option<DynamicPlaybook> {
        self.playbooks.read().ok()?.get(fingerprint).cloned()
    }

    pub fn incident_count(&self) -> usize {
        self.incidents.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn playbook_count(&self) -> usize {
        self.playbooks.read().map(|m| m.len()).unwrap_or(0)
    }

    pub fn save_incident(&self, incident: &CapturedFailureIncident) -> Result<(), AnomalyError> {
        self.incidents
            .write()
            .map_err(|e| AnomalyError::LockFailed(e.to_string()))?
            .insert(incident.fingerprint.clone(), incident.clone());
        let _ = self.append_wal(&AnomalyWalRecord::Incident(incident.clone()));
        Ok(())
    }

    pub fn save_playbook(&self, playbook: DynamicPlaybook) -> Result<(), AnomalyError> {
        let fp = playbook.fingerprint.clone();
        let is_new = {
            let mut map = self
                .playbooks
                .write()
                .map_err(|e| AnomalyError::LockFailed(e.to_string()))?;
            let is_new = !map.contains_key(&fp);
            map.insert(fp.clone(), playbook.clone());
            is_new
        };
        if is_new {
            if let Ok(mut ord) = self.playbook_order.write() {
                ord.push_back(fp);
                while ord.len() > MAX_PLAYBOOKS {
                    if let Some(evicted) = ord.pop_front() {
                        if let Ok(mut map) = self.playbooks.write() {
                            map.remove(&evicted);
                        }
                    }
                }
            }
        }
        let _ = self.append_wal(&AnomalyWalRecord::Playbook(playbook));
        Ok(())
    }

    fn track_incident_eviction(&self, fp: &str) {
        if let Ok(mut ord) = self.incident_order.write() {
            ord.push_back(fp.to_string());
            while ord.len() > MAX_INCIDENTS {
                if let Some(evicted) = ord.pop_front() {
                    if let Ok(mut map) = self.incidents.write() {
                        map.remove(&evicted);
                    }
                }
            }
        }
    }

    fn append_wal(&self, record: &AnomalyWalRecord) -> Result<(), AnomalyError> {
        if let Ok(guard) = self.wal_path.read() {
            if let Some(ref p) = *guard {
                if let Some(parent) = p.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = std::fs::create_dir_all(parent);
                    }
                }
                let mut file = OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(p)
                    .map_err(|e| AnomalyError::KernelError(format!("Anomaly WAL error: {}", e)))?;
                let line = serde_json::to_string(record)
                    .map_err(|e| AnomalyError::KernelError(e.to_string()))?;
                writeln!(file, "{}", line)
                    .map_err(|e| AnomalyError::KernelError(format!("Anomaly WAL write error: {}", e)))?;
                file.sync_data()
                    .map_err(|e| AnomalyError::KernelError(format!("Anomaly WAL fsync error: {}", e)))?;
            }
        }
        Ok(())
    }

    pub fn wal_path(&self) -> Option<PathBuf> {
        self.wal_path.read().ok().and_then(|g| g.clone())
    }

    /// Idempotently applies a replicated anomaly WAL line received from Raft consensus.
    pub fn apply_replicated_line(&self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Ok(rec) = serde_json::from_str::<AnomalyWalRecord>(trimmed) else {
            return false;
        };
        match &rec {
            AnomalyWalRecord::Incident(inc) => {
                if let Ok(mut map) = self.incidents.write() {
                    if !map.contains_key(&inc.fingerprint) {
                        if let Ok(mut ord) = self.incident_order.write() {
                            ord.push_back(inc.fingerprint.clone());
                        }
                    }
                    map.insert(inc.fingerprint.clone(), inc.clone());
                }
            }
            AnomalyWalRecord::Playbook(pb) => {
                if let Ok(mut map) = self.playbooks.write() {
                    if !map.contains_key(&pb.fingerprint) {
                        if let Ok(mut ord) = self.playbook_order.write() {
                            ord.push_back(pb.fingerprint.clone());
                        }
                    }
                    map.insert(pb.fingerprint.clone(), pb.clone());
                }
            }
        }
        let _ = self.append_wal(&rec);
        true
    }

    fn run_step(
        kernel: &mut LiveCloudKernel,
        tid: TransitionId,
        passed: bool,
    ) -> Result<bool, AnomalyError> {
        let receipt = kernel
            .try_lock_and_dispatch(tid)
            .map_err(|e| AnomalyError::KernelError(e.to_string()))?;
        kernel
            .commit_transition_completion(&receipt, passed, 0.1)
            .map_err(|e| AnomalyError::KernelError(e.to_string()))?;
        Ok(passed)
    }
}

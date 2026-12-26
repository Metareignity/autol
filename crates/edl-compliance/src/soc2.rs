use crate::worm::WormAuditJournal;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Individual Trust Services Criterion audit finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CriteriaEvaluation {
    pub criterion_id: String,
    pub title: String,
    pub status: String, // "COMPLIANT"
    pub evidence: String,
    pub verified_controls: Vec<String>,
}

/// SOC 2 evidence summary assembled from the WORM journal and the controls implemented in code.
///
/// This is auditor input, not an attestation: a SOC 2 Type I/II report can only be issued by an
/// independent CPA firm after examining control design and operating effectiveness.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Soc2Report {
    pub report_id: String,
    pub generated_at_sec: u64,
    pub enterprise_name: String,
    pub overall_status: String,
    pub disclaimer: String,
    pub merkle_state_root: String,
    pub worm_journal_head_hash: String,
    pub total_worm_audit_records: usize,
    pub criteria: HashMap<String, CriteriaEvaluation>,
}

/// Overall status when the journal is non-empty and its hash chain and signatures verify.
pub const STATUS_EVIDENCE_READY: &str = "EVIDENCE_READY_FOR_AUDITOR";
/// Overall status when the journal holds no records.
pub const STATUS_NO_EVIDENCE: &str = "INSUFFICIENT_EVIDENCE";
/// Overall status when the journal's hash chain or signatures fail verification.
pub const STATUS_INTEGRITY_FAILURE: &str = "EVIDENCE_INTEGRITY_FAILURE";

/// Per-criterion status: a control exists in code; operating effectiveness is not assessed here.
const CONTROL_IMPLEMENTED: &str = "CONTROL_IMPLEMENTED_EFFECTIVENESS_UNVERIFIED";
/// Per-criterion status: the control depends on deployment configuration.
const CONTROL_CONDITIONAL: &str = "CONDITIONAL_ON_DEPLOYMENT_CONFIG";

/// Assembles SOC 2 evidence summaries.
#[derive(Debug, Clone, Copy, Default)]
pub struct Soc2Reporter;

impl Soc2Reporter {
    /// Build an evidence summary. The overall status reflects only what can be checked
    /// mechanically: presence of journal records and integrity of their hash chain/signatures.
    pub fn generate_report(
        enterprise_name: &str,
        journal: &WormAuditJournal,
        state_root_hash: &str,
        timestamp_sec: u64,
    ) -> Soc2Report {
        let mut criteria = HashMap::new();
        let mut add = |id: &str, title: &str, status: &str, evidence: &str, controls: &[&str]| {
            criteria.insert(
                id.to_string(),
                CriteriaEvaluation {
                    criterion_id: id.to_string(),
                    title: title.to_string(),
                    status: status.to_string(),
                    evidence: evidence.to_string(),
                    verified_controls: controls.iter().map(|c| c.to_string()).collect(),
                },
            );
        };

        add(
            "CC6.1",
            "Logical Access Controls",
            CONTROL_CONDITIONAL,
            "Production daemon (--production) requires JWT bearer auth (HS256/EdDSA/RS256) with RBAC role checks on mutating routes (edl-auth). Dev mode binds loopback only.",
            &["JWT bearer validation", "RBAC role gates on topology and spend mutations", "Ed25519 steward decision signatures"],
        );
        add(
            "CC6.6",
            "Boundary Protection",
            CONTROL_IMPLEMENTED,
            "External webhooks enter through the Untrusted<T> membrane in edl-gateway with HMAC-SHA256 signature checks and an append-only idempotency ledger.",
            &["Constant-time HMAC-SHA256 webhook validation", "Idempotency WAL against replay"],
        );
        add(
            "CC6.8",
            "Data Protection at Rest",
            CONTROL_IMPLEMENTED,
            "Production mode requires --kms-provider local (EDSC_KMS_KEK_HEX) or --kms-provider vault (HashiCorp Vault Transit via VAULT_ADDR/VAULT_TOKEN). LSM storage and SubjectVault are sealed with ChaCha20-Poly1305 envelope encryption.",
            &["Mandatory KMS in production mode", "ChaCha20-Poly1305 AEAD with per-payload DEKs", "LocalKekProvider or external VaultTransitKmsProvider"],
        );
        add(
            "A1.2",
            "System Availability",
            CONTROL_IMPLEMENTED,
            "Multi-node clusters replicate kernel WAL, Merkle snapshots, gateway side-WALs (idempotency.wal, anomalies.wal, outbox.wal), and the WORM audit journal (worm_audit.jsonl) via AsyncRaftCluster (edl-raft). Consumer OAuth CLI logins remain node-local on single-host setups.",
            &["AsyncRaftCluster kernel, side-WAL, and WORM journal replication", "Health-gated rollout with automatic rollback"],
        );
        add(
            "PI1.1",
            "Processing Integrity",
            CONTROL_IMPLEMENTED,
            "Linear ledgers use fixed-point arithmetic with floor/conservation checks; the kernel WAL supports deterministic replay to an identical state root.",
            &["Ledger floor and conservation checks", "Deterministic WAL replay"],
        );

        let overall_status = if journal.verify_integrity().is_err() {
            STATUS_INTEGRITY_FAILURE
        } else if journal.is_empty() {
            STATUS_NO_EVIDENCE
        } else {
            STATUS_EVIDENCE_READY
        };

        let head_hash = journal.head_hash();
        let head_hash_hex = head_hash.iter().map(|b| format!("{:02x}", b)).collect::<String>();

        Soc2Report {
            report_id: format!("SOC2-EVIDENCE-{}-{}", enterprise_name, timestamp_sec),
            generated_at_sec: timestamp_sec,
            enterprise_name: enterprise_name.to_string(),
            overall_status: overall_status.to_string(),
            disclaimer: "Evidence summary for an independent auditor. Not a SOC 2 report or attestation.".to_string(),
            merkle_state_root: state_root_hash.to_string(),
            worm_journal_head_hash: head_hash_hex,
            total_worm_audit_records: journal.len(),
            criteria,
        }
    }
}

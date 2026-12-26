#![forbid(unsafe_code)]

//! Strict default-deny vendor compliance registry for external connectors and sub-processors.
//!
//! Every connector defaults to [`VendorComplianceTier::Blocked`]. In production mode, an `@egress`
//! connector can only boot or dispatch if explicitly listed in `vendor_compliance.json` as either
//! [`VendorComplianceTier::SelfHosted`] (inheriting host hardening) or
//! [`VendorComplianceTier::ApprovedWithEvidence`] (carrying one or more typed
//! [`VendorEvidenceArtifact`] files confined to `<data-dir>/vendor_evidence/`, each with its own
//! 64-hex SHA-256 digest, expiry date, optional audit window + automatic bridge-letter gap check,
//! and optional four-eyes maker-checker review).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};
use thiserror::Error;

/// Deterministic compliance tier for an external connector/vendor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VendorComplianceTier {
    /// Default for all unreviewed connectors: refused at boot and egress dispatch.
    #[default]
    Blocked,
    /// Self-hosted inside the operator's hardened infrastructure boundary.
    SelfHosted,
    /// External vendor with verified, non-expired compliance artifacts on disk.
    ApprovedWithEvidence,
}

/// Typed classification for an individual vendor compliance document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    Soc2Type2,
    Soc2BridgeLetter,
    Soc1Type2,
    Soc1BridgeLetter,
    PciAoc,
    PciResponsibilityMatrix,
    Iso27001,
    Dpa,
    Baa,
    PrivacyInfoPack,
    PentestReport,
    BusinessContinuity,
    IncidentResponsePlan,
    Other,
}

impl EvidenceKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Soc2Type2 => "soc2_type2",
            Self::Soc2BridgeLetter => "soc2_bridge_letter",
            Self::Soc1Type2 => "soc1_type2",
            Self::Soc1BridgeLetter => "soc1_bridge_letter",
            Self::PciAoc => "pci_aoc",
            Self::PciResponsibilityMatrix => "pci_responsibility_matrix",
            Self::Iso27001 => "iso27001",
            Self::Dpa => "dpa",
            Self::Baa => "baa",
            Self::PrivacyInfoPack => "privacy_info_pack",
            Self::PentestReport => "pentest_report",
            Self::BusinessContinuity => "business_continuity",
            Self::IncidentResponsePlan => "incident_response_plan",
            Self::Other => "other",
        }
    }

    fn required_bridge_kind(self) -> Option<Self> {
        match self {
            Self::Soc2Type2 => Some(Self::Soc2BridgeLetter),
            Self::Soc1Type2 => Some(Self::Soc1BridgeLetter),
            _ => None,
        }
    }
}

/// Individual compliance evidence file attached to an [`ApprovedWithEvidence`] vendor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorEvidenceArtifact {
    pub kind: EvidenceKind,
    /// Relative path inside `<data-dir>/vendor_evidence/` (e.g. `"stripe/pci-aoc-2026-2027.pdf"`).
    /// Absolute paths, `..` traversal, backslashes, and escaping symlinks are rejected.
    pub path: String,
    /// 64-character hex SHA-256 of the artifact file bytes.
    pub sha256: String,
    /// Optional monotonic revision number for tracking refreshed reports.
    #[serde(default)]
    pub version: Option<u32>,
    /// Optional start of the audit coverage period (Unix epoch seconds).
    #[serde(default)]
    pub period_start_unix: Option<u64>,
    /// Optional end of the audit coverage period (Unix epoch seconds).
    /// For `soc2_type2` / `soc1_type2`, if this timestamp is in the past, a non-expired matching
    /// `*_bridge_letter` artifact is required on the same vendor.
    #[serde(default)]
    pub period_end_unix: Option<u64>,
    /// Unix epoch seconds after which this specific artifact expires and fails closed.
    pub expires_at_unix: u64,
    /// Compliance frameworks supported by this artifact (e.g. `["SOC2", "PCI_SAQ_A"]`).
    #[serde(default)]
    pub frameworks: Vec<String>,
    /// Optional maker identity who uploaded the artifact (checked under `require_four_eyes`).
    #[serde(default)]
    pub uploaded_by: Option<String>,
    /// Optional independent checker identity (must differ from `uploaded_by` under `require_four_eyes`).
    #[serde(default)]
    pub reviewed_by: Option<String>,
    #[serde(default)]
    pub reviewed_at_unix: Option<u64>,
}

/// Warning-only summary for an artifact approaching expiration (never blocks boot by itself).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExpiringArtifact {
    pub tool: String,
    pub kind: EvidenceKind,
    pub path: String,
    pub expires_at_unix: u64,
    pub days_remaining: u64,
}

/// Enterprise-supplied vendor approval record in `vendor_compliance.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorApproval {
    pub tool: String,
    pub tier: VendorComplianceTier,
    #[serde(default)]
    pub has_dpa: bool,
    #[serde(default)]
    pub has_baa: bool,
    /// Allowed data classification tags (e.g. `["public", "confidential", "pii", "phi", "cui"]`).
    #[serde(default)]
    pub allowed_data_classes: Vec<String>,
    /// One or more verified compliance artifacts stored under `<data-dir>/vendor_evidence/`.
    /// Required (non-empty) when `tier` is `approved_with_evidence`.
    #[serde(default)]
    pub artifacts: Vec<VendorEvidenceArtifact>,
}

/// Typed fail-closed rejection returned when a connector fails vendor compliance checks.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum VendorCheckError {
    #[error("VENDOR_COMPLIANCE_BLOCKED: tool '{tool}' is not approved in vendor_compliance.json (default-deny)")]
    Blocked { tool: String },
    #[error("VENDOR_COMPLIANCE_MISSING_ARTIFACTS: tool '{tool}' requires at least one entry in artifacts[]")]
    MissingEvidenceArtifacts { tool: String },
    #[error("VENDOR_COMPLIANCE_MISSING_EVIDENCE: tool '{tool}' artifact '{path}' requires a 64-hex-char sha256")]
    MissingEvidenceDigest { tool: String, path: String },
    #[error("VENDOR_COMPLIANCE_MISSING_EVIDENCE_PATH: tool '{tool}' artifact requires a non-empty path inside vendor_evidence/")]
    MissingEvidencePath { tool: String },
    #[error("VENDOR_COMPLIANCE_UNSAFE_EVIDENCE_PATH: tool '{tool}' artifact path '{path}' must be a relative path confined to vendor_evidence/")]
    UnsafeEvidencePath { tool: String, path: String },
    #[error("VENDOR_COMPLIANCE_EVIDENCE_FILE_MISSING: tool '{tool}' artifact '{path}' could not be read: {detail}")]
    EvidenceFileMissing {
        tool: String,
        path: String,
        detail: String,
    },
    #[error("VENDOR_COMPLIANCE_EVIDENCE_HASH_MISMATCH: tool '{tool}' artifact '{path}' SHA-256 mismatch (expected {expected}, got {actual})")]
    EvidenceHashMismatch {
        tool: String,
        path: String,
        expected: String,
        actual: String,
    },
    #[error("VENDOR_COMPLIANCE_ARTIFACT_EXPIRED: tool '{tool}' artifact '{kind}' ('{path}') expired at unix {expires_at_unix} (now {now_unix})")]
    ArtifactExpired {
        tool: String,
        kind: String,
        path: String,
        expires_at_unix: u64,
        now_unix: u64,
    },
    #[error("VENDOR_COMPLIANCE_MISSING_BRIDGE_LETTER: tool '{tool}' {report_kind} ('{path}') period ended at unix {period_end_unix} (now {now_unix}) without a non-expired {required_bridge}")]
    MissingBridgeLetter {
        tool: String,
        report_kind: String,
        path: String,
        required_bridge: String,
        period_end_unix: u64,
        now_unix: u64,
    },
    #[error("VENDOR_COMPLIANCE_FOUR_EYES_VIOLATION: tool '{tool}' artifact '{path}' requires an independent reviewer distinct from uploader ('{actor}')")]
    FourEyesViolation {
        tool: String,
        path: String,
        actor: String,
    },
    #[error("VENDOR_COMPLIANCE_MISSING_DPA: tool '{tool}' requires has_dpa: true")]
    MissingDpa { tool: String },
    #[error("VENDOR_COMPLIANCE_MISSING_BAA: tool '{tool}' requires has_baa: true under HIPAA")]
    MissingBaa { tool: String },
    #[error("VENDOR_COMPLIANCE_DATA_CLASS_DENIED: tool '{tool}' is not approved for data class '{class}'")]
    DisallowedDataClass { tool: String, class: String },
    #[error("VENDOR_COMPLIANCE_REGISTRY_ERROR: {0}")]
    RegistryError(String),
}

/// Default-deny registry mapping lowercase connector/tool names to [`VendorApproval`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct VendorComplianceRegistry {
    #[serde(default)]
    pub require_baa: bool,
    /// When `true`, every artifact must carry distinct `uploaded_by` and `reviewed_by` identities.
    #[serde(default)]
    pub require_four_eyes: bool,
    #[serde(default)]
    vendors: HashMap<String, VendorApproval>,
}

impl VendorComplianceRegistry {
    /// Creates an empty registry (100% default-deny: every connector is `Blocked`).
    pub fn new() -> Self {
        Self::default()
    }

    /// Parses a JSON registry file into a [`VendorComplianceRegistry`].
    pub fn from_json_str(raw: &str) -> Result<Self, VendorCheckError> {
        #[derive(Deserialize)]
        struct RawRegistry {
            #[serde(default)]
            require_baa: bool,
            #[serde(default)]
            require_four_eyes: bool,
            #[serde(default)]
            vendors: Vec<VendorApproval>,
        }
        let parsed: RawRegistry = serde_json::from_str(raw)
            .map_err(|e| VendorCheckError::RegistryError(format!("Invalid JSON: {}", e)))?;
        let mut reg = Self {
            require_baa: parsed.require_baa,
            require_four_eyes: parsed.require_four_eyes,
            vendors: HashMap::new(),
        };
        for entry in parsed.vendors {
            reg.approve(entry);
        }
        Ok(reg)
    }

    /// Loads a registry from disk; missing or corrupt files return a typed error (fail-closed).
    pub fn from_json_file<P: AsRef<Path>>(path: P) -> Result<Self, VendorCheckError> {
        let p = path.as_ref();
        let raw = std::fs::read_to_string(p).map_err(|e| {
            VendorCheckError::RegistryError(format!("Failed reading {}: {}", p.display(), e))
        })?;
        Self::from_json_str(&raw)
    }

    /// Registers or replaces an approval entry keyed by normalized lowercase tool name.
    pub fn approve(&mut self, mut entry: VendorApproval) {
        entry.tool = entry.tool.trim().to_ascii_lowercase();
        entry.allowed_data_classes = entry
            .allowed_data_classes
            .into_iter()
            .map(|c| c.trim().to_ascii_lowercase())
            .collect();
        self.vendors.insert(entry.tool.clone(), entry);
    }

    pub fn len(&self) -> usize {
        self.vendors.len()
    }

    pub fn is_empty(&self) -> bool {
        self.vendors.is_empty()
    }

    /// Returns the deterministic compliance tier for `tool` (defaults to `Blocked`).
    pub fn tier_for(&self, tool: &str) -> VendorComplianceTier {
        let key = tool.trim().to_ascii_lowercase();
        self.vendors
            .get(&key)
            .map(|v| v.tier)
            .unwrap_or(VendorComplianceTier::Blocked)
    }

    /// Checks that `rel` is a safe relative path (forward slashes, no traversal, no root/prefix).
    fn validate_relative_evidence_path(tool: &str, rel: &str) -> Result<String, VendorCheckError> {
        let trimmed = rel.trim();
        if trimmed.is_empty() {
            return Err(VendorCheckError::MissingEvidencePath {
                tool: tool.to_string(),
            });
        }
        if trimmed.starts_with('/') || trimmed.starts_with('\\') || trimmed.contains('\\') {
            return Err(VendorCheckError::UnsafeEvidencePath {
                tool: tool.to_string(),
                path: trimmed.to_string(),
            });
        }
        let p = Path::new(trimmed);
        if p.is_absolute() {
            return Err(VendorCheckError::UnsafeEvidencePath {
                tool: tool.to_string(),
                path: trimmed.to_string(),
            });
        }
        let mut parts = Vec::new();
        for comp in p.components() {
            match comp {
                Component::Normal(s) => {
                    let seg = s.to_str().ok_or_else(|| VendorCheckError::UnsafeEvidencePath {
                        tool: tool.to_string(),
                        path: trimmed.to_string(),
                    })?;
                    parts.push(seg);
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(VendorCheckError::UnsafeEvidencePath {
                        tool: tool.to_string(),
                        path: trimmed.to_string(),
                    });
                }
            }
        }
        if parts.is_empty() {
            return Err(VendorCheckError::MissingEvidencePath {
                tool: tool.to_string(),
            });
        }
        Ok(parts.join("/"))
    }

    fn is_valid_sha256(s: &str) -> bool {
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
    }

    /// Resolves and confines an artifact under `evidence_dir`, rejecting missing files and
    /// symlinks that escape `evidence_dir`.
    fn resolve_and_hash_artifact(
        tool: &str,
        artifact: &VendorEvidenceArtifact,
        evidence_dir: &Path,
    ) -> Result<(String, PathBuf), VendorCheckError> {
        let normalized = Self::validate_relative_evidence_path(tool, &artifact.path)?;
        if !Self::is_valid_sha256(&artifact.sha256) {
            return Err(VendorCheckError::MissingEvidenceDigest {
                tool: tool.to_string(),
                path: normalized,
            });
        }
        let canon_dir = evidence_dir.canonicalize().map_err(|e| {
            VendorCheckError::EvidenceFileMissing {
                tool: tool.to_string(),
                path: normalized.clone(),
                detail: format!(
                    "evidence directory '{}' unavailable: {}",
                    evidence_dir.display(),
                    e
                ),
            }
        })?;
        let candidate = evidence_dir.join(&normalized);
        let canon_file = candidate.canonicalize().map_err(|e| {
            VendorCheckError::EvidenceFileMissing {
                tool: tool.to_string(),
                path: normalized.clone(),
                detail: e.to_string(),
            }
        })?;
        if !canon_file.starts_with(&canon_dir) {
            return Err(VendorCheckError::UnsafeEvidencePath {
                tool: tool.to_string(),
                path: normalized,
            });
        }
        let meta = std::fs::metadata(&canon_file).map_err(|e| {
            VendorCheckError::EvidenceFileMissing {
                tool: tool.to_string(),
                path: normalized.clone(),
                detail: e.to_string(),
            }
        })?;
        if !meta.is_file() {
            return Err(VendorCheckError::EvidenceFileMissing {
                tool: tool.to_string(),
                path: normalized,
                detail: "path is not a regular file".to_string(),
            });
        }
        let bytes = std::fs::read(&canon_file).map_err(|e| {
            VendorCheckError::EvidenceFileMissing {
                tool: tool.to_string(),
                path: normalized.clone(),
                detail: e.to_string(),
            }
        })?;
        let actual = format!("{:x}", Sha256::digest(&bytes));
        if !actual.eq_ignore_ascii_case(&artifact.sha256) {
            return Err(VendorCheckError::EvidenceHashMismatch {
                tool: tool.to_string(),
                path: normalized,
                expected: artifact.sha256.to_ascii_lowercase(),
                actual,
            });
        }
        Ok((normalized, canon_file))
    }

    fn validate_entry_metadata(
        &self,
        entry: &VendorApproval,
        tool_label: &str,
        required_classes: &[&str],
        require_baa: bool,
        now_unix: u64,
    ) -> Result<(), VendorCheckError> {
        if entry.artifacts.is_empty() {
            return Err(VendorCheckError::MissingEvidenceArtifacts {
                tool: tool_label.to_string(),
            });
        }

        for art in &entry.artifacts {
            let norm_path = Self::validate_relative_evidence_path(tool_label, &art.path)?;
            if !Self::is_valid_sha256(&art.sha256) {
                return Err(VendorCheckError::MissingEvidenceDigest {
                    tool: tool_label.to_string(),
                    path: norm_path,
                });
            }
            if art.expires_at_unix <= now_unix {
                return Err(VendorCheckError::ArtifactExpired {
                    tool: tool_label.to_string(),
                    kind: art.kind.as_str().to_string(),
                    path: norm_path,
                    expires_at_unix: art.expires_at_unix,
                    now_unix,
                });
            }
            if self.require_four_eyes {
                let uploader = art.uploaded_by.as_deref().map(str::trim).unwrap_or("");
                let reviewer = art.reviewed_by.as_deref().map(str::trim).unwrap_or("");
                if uploader.is_empty()
                    || reviewer.is_empty()
                    || uploader.eq_ignore_ascii_case(reviewer)
                {
                    let actor = if !reviewer.is_empty() {
                        reviewer
                    } else if !uploader.is_empty() {
                        uploader
                    } else {
                        "missing"
                    };
                    return Err(VendorCheckError::FourEyesViolation {
                        tool: tool_label.to_string(),
                        path: norm_path,
                        actor: actor.to_string(),
                    });
                }
            }
        }

        // Real-time audit-window gap check: if a SOC 2 / SOC 1 Type II report's coverage period
        // has ended, require a non-expired matching bridge letter on the same vendor.
        for art in &entry.artifacts {
            let Some(bridge_kind) = art.kind.required_bridge_kind() else {
                continue;
            };
            let Some(period_end) = art.period_end_unix else {
                continue;
            };
            if period_end < now_unix {
                let has_valid_bridge = entry
                    .artifacts
                    .iter()
                    .any(|b| b.kind == bridge_kind && b.expires_at_unix > now_unix);
                if !has_valid_bridge {
                    return Err(VendorCheckError::MissingBridgeLetter {
                        tool: tool_label.to_string(),
                        report_kind: art.kind.as_str().to_string(),
                        path: art.path.clone(),
                        required_bridge: bridge_kind.as_str().to_string(),
                        period_end_unix: period_end,
                        now_unix,
                    });
                }
            }
        }

        if !entry.has_dpa {
            return Err(VendorCheckError::MissingDpa {
                tool: tool_label.to_string(),
            });
        }
        if (require_baa || self.require_baa) && !entry.has_baa {
            return Err(VendorCheckError::MissingBaa {
                tool: tool_label.to_string(),
            });
        }
        for cls in required_classes {
            let norm = cls.trim().to_ascii_lowercase();
            if !entry.allowed_data_classes.iter().any(|c| c == &norm) {
                return Err(VendorCheckError::DisallowedDataClass {
                    tool: tool_label.to_string(),
                    class: norm,
                });
            }
        }
        Ok(())
    }

    /// Enforces strict default-deny compliance checks for a single outbound connector/tool.
    pub fn check_egress(
        &self,
        tool: &str,
        required_classes: &[&str],
        require_baa: bool,
        now_unix: u64,
    ) -> Result<(), VendorCheckError> {
        let key = tool.trim().to_ascii_lowercase();
        let Some(entry) = self.vendors.get(&key) else {
            return Err(VendorCheckError::Blocked {
                tool: tool.to_string(),
            });
        };
        match entry.tier {
            VendorComplianceTier::Blocked => Err(VendorCheckError::Blocked {
                tool: tool.to_string(),
            }),
            VendorComplianceTier::SelfHosted => Ok(()),
            VendorComplianceTier::ApprovedWithEvidence => {
                self.validate_entry_metadata(entry, tool, required_classes, require_baa, now_unix)
            }
        }
    }

    /// Checks every tool in `tools` and returns all violations (never short-circuits silently).
    pub fn check_all_egress(
        &self,
        tools: &[String],
        required_classes: &[&str],
        require_baa: bool,
        now_unix: u64,
    ) -> Vec<VendorCheckError> {
        let mut errors = Vec::new();
        for tool in tools {
            if let Err(e) = self.check_egress(tool, required_classes, require_baa, now_unix) {
                errors.push(e);
            }
        }
        errors
    }

    /// Validates every registered entry in the vendor registry (per-artifact hash format, path
    /// safety, expiry, bridge letters, four-eyes, DPA, and optional BAA).
    pub fn validate_all_entries(&self, now_unix: u64) -> Vec<VendorCheckError> {
        let mut errors = Vec::new();
        let mut keys: Vec<&String> = self.vendors.keys().collect();
        keys.sort();
        for key in keys {
            if let Err(e) = self.check_egress(key, &[], self.require_baa, now_unix) {
                errors.push(e);
            }
        }
        errors
    }

    /// Validates all registered entries AND verifies every artifact file exists inside
    /// `evidence_dir` with a matching SHA-256 digest.
    pub fn validate_all_entries_with_dir(
        &self,
        now_unix: u64,
        evidence_dir: &Path,
    ) -> Vec<VendorCheckError> {
        let mut errors = self.validate_all_entries(now_unix);
        if let Err(mut file_errs) = self.verified_evidence_files(evidence_dir) {
            for e in file_errs.drain(..) {
                if !errors.contains(&e) {
                    errors.push(e);
                }
            }
        }
        errors
    }

    /// Checks a specific set of egress tools AND verifies the on-disk SHA-256 hash of every
    /// artifact for every `approved_with_evidence` tool among them.
    pub fn check_all_egress_with_dir(
        &self,
        tools: &[String],
        required_classes: &[&str],
        require_baa: bool,
        now_unix: u64,
        evidence_dir: &Path,
    ) -> Vec<VendorCheckError> {
        let mut errors = self.check_all_egress(tools, required_classes, require_baa, now_unix);
        for tool in tools {
            let key = tool.trim().to_ascii_lowercase();
            let Some(entry) = self.vendors.get(&key) else {
                continue;
            };
            if entry.tier != VendorComplianceTier::ApprovedWithEvidence {
                continue;
            }
            for art in &entry.artifacts {
                if let Err(e) = Self::resolve_and_hash_artifact(tool, art, evidence_dir) {
                    if !errors.contains(&e) {
                        errors.push(e);
                    }
                }
            }
        }
        errors
    }

    /// Verifies and returns `(normalized_relative_path, canonical_abs_path)` for every artifact
    /// across all `approved_with_evidence` entries so `edsc compliance-pack` bundles every single
    /// PDF into `<out>/vendor_evidence/`.
    pub fn verified_evidence_files(
        &self,
        evidence_dir: &Path,
    ) -> Result<Vec<(String, PathBuf)>, Vec<VendorCheckError>> {
        let mut keys: Vec<&String> = self.vendors.keys().collect();
        keys.sort();
        let mut verified = Vec::new();
        let mut errors = Vec::new();
        for key in keys {
            let entry = &self.vendors[key];
            if entry.tier != VendorComplianceTier::ApprovedWithEvidence {
                continue;
            }
            if entry.artifacts.is_empty() {
                errors.push(VendorCheckError::MissingEvidenceArtifacts {
                    tool: entry.tool.clone(),
                });
                continue;
            }
            for art in &entry.artifacts {
                match Self::resolve_and_hash_artifact(&entry.tool, art, evidence_dir) {
                    Ok(pair) => verified.push(pair),
                    Err(e) => errors.push(e),
                }
            }
        }
        if errors.is_empty() {
            Ok(verified)
        } else {
            Err(errors)
        }
    }

    /// Lists non-expired artifacts expiring within `window_sec` of `now_unix`, sorted soonest first.
    /// Warning-only helper for `edsc host-audit` and `/api/v1/compliance/verify`.
    pub fn expiring_within(&self, now_unix: u64, window_sec: u64) -> Vec<ExpiringArtifact> {
        let cutoff = now_unix.saturating_add(window_sec);
        let mut out = Vec::new();
        for entry in self.vendors.values() {
            if entry.tier != VendorComplianceTier::ApprovedWithEvidence {
                continue;
            }
            for art in &entry.artifacts {
                if art.expires_at_unix > now_unix && art.expires_at_unix <= cutoff {
                    out.push(ExpiringArtifact {
                        tool: entry.tool.clone(),
                        kind: art.kind,
                        path: art.path.clone(),
                        expires_at_unix: art.expires_at_unix,
                        days_remaining: art.expires_at_unix.saturating_sub(now_unix) / 86_400,
                    });
                }
            }
        }
        out.sort_by(|a, b| {
            a.expires_at_unix
                .cmp(&b.expires_at_unix)
                .then_with(|| a.tool.cmp(&b.tool))
                .then_with(|| a.path.cmp(&b.path))
        });
        out
    }
}

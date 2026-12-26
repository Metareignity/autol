#![forbid(unsafe_code)]

//! Hash-chained, signed WORM audit journal and SOC 2 evidence summaries for AutoL.

pub mod control_graph;
pub mod error;
pub mod pii;
pub mod soc2;
pub mod vendor;
pub mod worm;

pub use control_graph::{
    attach_evidence_files_to_pack_dir, canonical_control_graph, render_compliance_pack,
    render_compliance_pack_signed, verify_compliance_pack_dir, CanonicalControl,
    CompliancePackInput, PackVerificationReport,
};
pub use error::ComplianceError;
pub use pii::{
    contains_payment_card_pan, is_luhn_pan, is_payment_card_pan, redact_common_secrets,
    redact_luhn_pans, scrub_sensitive_payload,
};
pub use soc2::{CriteriaEvaluation, Soc2Report, Soc2Reporter};
pub use vendor::{
    EvidenceKind, ExpiringArtifact, VendorApproval, VendorCheckError, VendorComplianceRegistry,
    VendorComplianceTier, VendorEvidenceArtifact,
};
pub use worm::{WormAuditJournal, WormRecord};

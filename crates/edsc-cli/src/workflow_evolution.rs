//! Re-export of Pure Designer Workflow Evolution Engine from `edl-designer`.
//!
//! Architectural Note:
//! Self-synthesis, canary digital-twin verification, formal proving, and bundle compilation
//! live strictly in `edl-designer` rather than inside `edl-runtime`.

pub use edl_designer::{
    AnomalyDiagnosticInput, DiagnosticEdlGenerator, MorphogenesisApprovalPolicy,
    MorphogenesisPlan, OrganismCapabilityRequest, PatchSynthesisBackend, WorkflowCanaryReport,
    WorkflowEvolutionEngine, WorkflowProposalRecord, WorkflowProposalRequest,
    WorkflowSynthesizeRequest, WorkflowTier,
};

/// Converts a linked `CyberneticPetriNet` into a flat `EnterprisePetriNet` for `edl-proof`.
pub fn build_flat_petri_net(new_net: &edl_linker::CyberneticPetriNet) -> edl_ir::EnterprisePetriNet {
    new_net.to_flat_petri_net()
}

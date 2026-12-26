#![forbid(unsafe_code)]

//! Pure Enterprise Designer crate (`edl-designer`).
//!
//! Owns EDL parsing/type-checking coordination, cybernetic simulation, formal proof generation,
//! workflow evolution synthesis, dedicated Designer MCP tooling, and emission of
//! [`edl_linker::VerifiedEnterpriseBundle`] deployment artifacts.
//!
//! Strictly decoupled from live execution (`edl-runtime`) and enterprise gateways (`edl-gateway`).

pub mod compiler;
pub mod error;
pub mod evolution;
pub mod mcp;
pub mod mutation;

pub use compiler::{CheckReport, CompileOptions, DesignerCompiler, SimulationReport};
pub use error::DesignError;
pub use evolution::{
    AnomalyDiagnosticInput, DiagnosticEdlGenerator, MorphogenesisApprovalPolicy,
    MorphogenesisPlan, OrganismCapabilityRequest, PatchSynthesisBackend, WorkflowCanaryReport,
    WorkflowEvolutionEngine, WorkflowProposalRecord, WorkflowProposalRequest,
    WorkflowSynthesizeRequest, WorkflowTier,
};
pub use mutation::{graft, prove, Behaviour, Elite, EliteArchive, Mutation, MutationError, MutationOperator, PlannerStrategy, Proven};
pub use mcp::{
    DesignerJsonRpcError, DesignerJsonRpcRequest, DesignerJsonRpcResponse, DesignerMcpServer,
};

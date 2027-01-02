#![forbid(unsafe_code)]

//! Pure Layer 1 assurance primitives, quarantine membrane types, steward signature
//! verification, execution proof types, and static source quality gates.
//!
//! Zero networking, zero filesystem I/O, zero process spawning, zero wall-clock reads.

pub mod elegance;
pub mod error;
pub mod membrane;
pub mod mutation;
pub mod proof;
pub mod steward;

pub use elegance::{CodeEleganceReport, CodeEleganceSieve};
pub use error::AssuranceError;
pub use membrane::{Untrusted, VerifiedToken};
pub use mutation::{MutationReport, MutationSieveEngine, SourceMutant};
pub use proof::{ExecutionProof, SingleActorProof};
pub use steward::{HumanDecisionCard, HumanStewardDriver, MultiSigHumanStewardDriver};

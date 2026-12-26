#![forbid(unsafe_code)]

//! Model checking for AutoL: TLA+ specification generation (`tla`) and a bounded BFS invariant
//! checker (`checker`). Heuristic design scoring lives in `edl-judges`, outside the compile path.

pub mod checker;
pub mod error;
pub mod tla;

pub use checker::{AlgebraicProofCertificate, IncidenceMatrix, ProofCertificate, StateSpaceModelChecker};
pub use error::ProofError;
pub use tla::TlaGenerator;

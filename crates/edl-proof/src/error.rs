use thiserror::Error;

/// Domain error types for formal proofs and state space model checking in AutoL.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum ProofError {
    #[error("Gödel Lock Conservation violation in transition '{transition}': net balance delta is {delta} (expected 0)")]
    ConservationViolation {
        transition: String,
        delta: i128,
    },

    #[error("Floor invariant violation in place '{place}': current balance {balance} below floor {floor}")]
    FloorViolation {
        place: String,
        balance: i128,
        floor: i128,
    },

    #[error("Deadlock detected at state root {state_root_hash}: 0 enabled transitions while {pending_tokens} tokens remain unconsumed")]
    DeadlockDetected {
        state_root_hash: String,
        pending_tokens: u64,
    },

    #[error("Capacity overflow in place '{place}': token count {tokens} exceeds bound {capacity}")]
    CapacityOverflow {
        place: String,
        tokens: u64,
        capacity: u64,
    },

    #[error("Algebraic conservation violation in transition '{transition}': net dot product is {delta} (expected 0)")]
    AlgebraicConservationViolation {
        transition: String,
        delta: i128,
    },

    #[error("Model checking execution error: {0}")]
    ExecutionError(String),
}

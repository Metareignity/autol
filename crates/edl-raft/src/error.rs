use thiserror::Error;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum RaftError {
    #[error("Not leader: current node is {role:?}, leader is {leader_id:?}")]
    NotLeader {
        role: String,
        leader_id: Option<String>,
    },

    #[error("Quorum not reached: needed {needed} votes, but only received {received}")]
    QuorumNotReached { needed: usize, received: usize },

    #[error("Stale fencing token: rejected term {rejected_term}, current term is {current_term}")]
    StaleFencingToken {
        rejected_term: u64,
        current_term: u64,
    },

    #[error("Log consistency violation at index {index}: expected term {expected_term}, found {actual_term:?}")]
    LogMismatch {
        index: u64,
        expected_term: u64,
        actual_term: Option<u64>,
    },

    #[error("Internal consensus error: {0}")]
    General(String),
}

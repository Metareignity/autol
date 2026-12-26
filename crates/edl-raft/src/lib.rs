#![forbid(unsafe_code)]

pub mod error;
pub mod msg;
pub mod node;

pub use error::RaftError;
pub use msg::{
    AppendEntriesArgs, AppendEntriesReply, InstallSnapshotArgs, InstallSnapshotReply, LogEntry,
    NodeId, RaftRpc, RequestVoteArgs, RequestVoteReply,
};
pub use node::{RaftNode, RaftPersistedState, Role};

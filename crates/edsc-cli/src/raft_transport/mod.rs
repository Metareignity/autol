#![forbid(unsafe_code)]

mod cluster;
mod config;
mod state_store;
mod tcp_transport;

pub use cluster::{ClusterStatusSnapshot, AsyncRaftCluster};
pub use config::{parse_peer_specs, AsyncRaftConfig, ReplicationCommand, SideWalKind};
pub use tcp_transport::RaftTcpTransport;

pub(super) const MAX_RAFT_FRAME_BYTES: usize = 16 * 1024 * 1024;

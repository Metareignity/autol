#![forbid(unsafe_code)]

pub mod agent_scaffold;
pub mod ai_act;
pub mod bootstrap;
pub mod daemon_ctl;
pub mod error;
pub mod feature_spec;
pub mod host_audit;
pub mod http_client;
pub mod ide_connect;
pub mod instance_lock;
pub mod k8s_client;
pub mod kms_sealer;
pub mod lsp;
pub mod mcp_runner;
pub mod payment_sim;
pub mod raft_transport;
pub mod sdk_transpiler;
pub mod server;
pub mod steward;
pub mod supervisor;
pub mod telemetry_export;
pub mod workflow_evolution;
pub mod world_sim;
pub mod worm_mirror;

pub use agent_scaffold::{
    build_proof_card, check_draft_against_company_brain, company_brain_template,
    connect_external_tools, connector_to_edl, export_all_connectors_edl, list_blueprints,
    list_mcp_presets, parse_company_hard_bans, preset_default_target, run_sandbox_replay,
    scaffold_enterprise,
    verify_all_connectors_compile_in_memory, write_autol_workspace, write_scaffold_dir,
    AgentMcpServer, AgentScaffoldError, AutolWorkspacePaths, BlueprintSummary,
    ConnectorEdlExportSummary, DraftComplianceCheck, EgressConnectorSpec, EnterpriseScaffoldSpec,
    IngressConnectorSpec, McpPresetEntry, ProofCard, SandboxReplayReceipt, SandboxReplayRequest,
    ScaffoldBundle, UpstreamServerSpec,
};
pub use daemon_ctl::{
    inspect_daemon_status, start_detached_daemon, stop_detached_daemon, DaemonCtlError,
    DaemonMetadata, DaemonStartOptions, DaemonStatusReport, DAEMON_LOG_FILENAME,
    DAEMON_META_FILENAME,
};
pub use error::CliError;
pub use ide_connect::{
    connect_ide_targets, IdeConnectEntryReport, IdeConnectError, IdeConnectReport, IdeTarget,
};
pub use instance_lock::{
    acquire_data_dir_lock, DataDirLock, InstanceLockError, InstanceLockInfo,
    INSTANCE_LOCK_FILENAME,
};
pub use edl_raft as raft;
pub use edl_storage as storage;
pub use mcp_runner::{
    build_designer_mcp_server, build_mcp_multiplexer, open_and_register_connector_vault,
    recover_or_init_kernel, run_agent_mcp_stdio, run_designer_mcp_stdio, run_mcp_stdio,
};
pub use raft_transport::{
    AsyncRaftCluster, AsyncRaftConfig, RaftTcpTransport, ReplicationCommand, SideWalKind,
};
pub use sdk_transpiler::SdkTranspiler;
pub use steward::{
    hex_decode, hex_encode, parse_signing_key, sign_decision_card, verify_decision_signature,
    StewardSignaturePayload,
};
pub use telemetry_export::{generate_grafana_dashboard, generate_k8s_manifest_bundle};

/// Acquires a read guard, recovering from a poisoned lock instead of panicking.
pub fn read_lock<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

/// Acquires a write guard, recovering from a poisoned lock instead of panicking.
pub fn write_lock<T>(lock: &std::sync::RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

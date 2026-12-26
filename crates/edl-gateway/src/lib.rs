#![forbid(unsafe_code)]

pub mod anomaly;
pub mod capability;
pub mod connectors;
pub mod egress;
pub mod gitea_sync;
pub mod ingress;
pub mod manifest;
pub mod mcp_server;
pub mod membrane;
pub mod multiplexer;
pub mod outbox;
pub mod preflight;
pub mod provisioner;
pub mod router;
pub mod sigv4;
pub mod solvency;
pub mod validator;
pub mod vault;
pub mod workforce;

pub use anomaly::{
    AnomalyError, CapturedFailureIncident, DynamicFailureResolver, DynamicPlaybook,
    FailureCategory, MitigationPolicy, ResolutionStatus,
};
pub use outbox::{
    compute_retry_backoff_sec, is_retryable_status, parse_retry_after_secs,
    resolve_auth_headers_for, resolve_egress_auth_headers, DnsPinnedCurlTransport,
    EgressHttpTransport, OutboxDrainReport, OutboxEntry, OutboxHttpResponse, OutboxStatus,
    RecordingOutboxTransport, TransactionalOutbox,
};
pub use capability::{glob_match, ActorCapabilityRegistry, CapabilityMatrix};
pub use connectors::{
    clear_oauth2_token_cache, register_builtin_connectors_lazily,
    resolve_connector_base_url_override, resolve_oauth2_access_token_in_catalog,
    resolve_oauth2_access_token_with_transport, validate_arguments_against_schema, BuiltinConnectorTransport, ConnectorActionDef,
    ConnectorAuthSpec, ConnectorCatalog, ConnectorDef, ConnectorProcessRunner, ConnectorProtocol,
    ConnectorSearchHit, ConnectorTriggerDef, ProcessRunnerOutput, ProcessRunnerRequest,
    RecordingProcessRunner, SandboxedProcessRunner,
};
pub use egress::{EgressDispatchRequest, EgressDispatchResult, EgressDispatcher};
pub use gitea_sync::{
    GiteaMembershipSpec, GiteaOrgSpec, GiteaSyncEngine, GiteaSyncPlan, GiteaSyncSummary,
    GiteaTeamSpec, GiteaUserSpec,
};
pub use ingress::{IngressActionReport, IngressDispatcher, IngressWebhookEvent};
pub use manifest::{ActuatorBinding, AgentBinding, SensorAuthKind, SensorBinding, SubstrateManifest};
pub use mcp_server::{JsonRpcError, JsonRpcRequest, JsonRpcResponse, McpServer};
pub use membrane::{
    hex_encode, hmac_sha256, verify_hmac_hex, verify_hmac_hex_rotated,
    verify_webhook_timestamp_window, IdempotencyLedger, IngressSanitizer,
};
pub use multiplexer::{
    interpolate_env_placeholders, parse_mcp_jsonrpc_http_body, AlwaysExpose, HttpMcpTransport,
    LazyCatalogProvider, LazyResolvedTool, McpMultiplexer, McpUpstreamConfig, MockTransport,
    NamespacedTool, StdioProcessTransport, ToolDefinition, UpstreamTransport,
};
pub use preflight::{PreflightEngine, PreflightError, PreflightReport};
pub use provisioner::{
    dispatch_provision_json, AutonomousProvisioner, AwsStsAssumeRoleRequest,
    BrowserCopilotCaptured, BrowserCopilotCompleteRequest, BrowserCopilotDriver,
    BrowserCopilotOutcome, BrowserCopilotStartRequest, McpDcrRequest, OAuthBrokerRegisterRequest,
    OAuthPkceStartRequest, OnboardingPlan, OnboardingTier, ProvisionError, ProvisionReport,
    RootAnchorProvisionRequest, SelfHostedBootstrapRequest, SubprocessBrowserCopilotDriver,
    WebhookAutoRequest,
};
pub use sigv4::{
    format_amz_timestamps, infer_aws_service_region, sign_aws_sigv4,
    try_sign_aws_sigv4_for_tool, AwsCredentials, SigV4Error,
};
pub use router::{
    CohortFairnessReport, CohortOutcomeMetrics, DecisionGateMetrics, DecisionGateOutcome,
    DecisionPolicyRule, DepartmentReportChannel, DepartmentReportReceipt,
    DepartmentReportSubmission, Gateway, GatewayError,
};
pub use solvency::SolvencyGuard;
pub use validator::{SubstrateValidationError, SubstrateValidator};
pub use vault::{
    global_connector_vault, set_global_connector_vault, ConnectorBinding, ConnectorBindingStatus,
    ConnectorVault, OAuthBrokerApp, OAuthBrokerAppStatus, PendingBrowserCopilotSession,
    PendingOAuthPkce, VaultError,
};

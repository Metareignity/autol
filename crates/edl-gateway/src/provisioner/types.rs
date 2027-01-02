#![forbid(unsafe_code)]

use super::browser_copilot::{BrowserCopilotDriver, SubprocessBrowserCopilotDriver};
use crate::connectors::ConnectorCatalog;
use crate::outbox::{DnsPinnedCurlTransport, EgressHttpTransport};
use crate::vault::{ConnectorBindingStatus, ConnectorVault, VaultError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ProvisionError {
    #[error("PROVISION_VAULT_ERROR: {0}")]
    Vault(#[from] VaultError),
    #[error("PROVISION_INVALID_INPUT: {0}")]
    InvalidInput(String),
    #[error("PROVISION_HTTP_ERROR: {0}")]
    Http(String),
    #[error("PROVISION_OAUTH_ERROR: {0}")]
    OAuth(String),
    #[error("PROVISION_AWS_STS_ERROR: {0}")]
    AwsSts(String),
    #[error("PROVISION_BROWSER_COPILOT_ERROR: {0}")]
    BrowserCopilot(String),
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OnboardingTier {
    AlreadyConnected,
    Tier0LocalRuntime,
    Tier0ZeroHumanDcr,
    Tier1OAuthBrokerPkce,
    Tier1AwsStsSigV4,
    Tier2BrowserCopilot,
    Tier3ManualCredentials,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OnboardingPlan {
    pub tool_id: String,
    pub display_name: String,
    pub protocol: String,
    pub auth_kind: String,
    pub base_url: Option<String>,
    pub tier: OnboardingTier,
    pub recommended_mode: String,
    pub requires_human_clicks: usize,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvisionReport {
    pub tool_id: String,
    pub mode: String,
    pub status: ConnectorBindingStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pkce_state: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub registration_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub onboarding_plan: Option<OnboardingPlan>,
    #[serde(default)]
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct McpDcrRequest {
    pub tool_id: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub registration_url: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub client_name: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub webhook_register_url: Option<String>,
    #[serde(default)]
    pub public_webhook_callback_url: Option<String>,
    #[serde(default)]
    pub webhook_events: Vec<String>,
    #[serde(default)]
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WebhookAutoRequest {
    pub tool_id: String,
    pub webhook_register_url: String,
    pub callback_url: String,
    #[serde(default)]
    pub style: Option<String>,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub extra_payload: Option<Value>,
    #[serde(default)]
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RootAnchorProvisionRequest {
    pub anchor_tool_id: String,
    pub target_tool_id: String,
    pub provision_url: String,
    #[serde(default)]
    pub target_base_url: Option<String>,
    #[serde(default)]
    pub provision_payload: Option<Value>,
    #[serde(default)]
    pub token_json_path: Option<String>,
    #[serde(default)]
    pub base_url_json_path: Option<String>,
    #[serde(default)]
    pub webhook_register_url: Option<String>,
    #[serde(default)]
    pub callback_url: Option<String>,
    #[serde(default)]
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SelfHostedBootstrapRequest {
    pub tool_id: String,
    pub base_url: String,
    #[serde(default)]
    pub health_path: Option<String>,
    #[serde(default)]
    pub bootstrap_url: Option<String>,
    #[serde(default)]
    pub bootstrap_payload: Option<Value>,
    #[serde(default)]
    pub token_json_path: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OAuthPkceStartRequest {
    pub tool_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub authorize_url: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub webhook_register_url: Option<String>,
    #[serde(default)]
    pub public_webhook_callback_url: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct OAuthBrokerRegisterRequest {
    pub tool_id: String,
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub authorize_url: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub webhook_register_url: Option<String>,
    #[serde(default)]
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AwsStsAssumeRoleRequest {
    pub tool_id: String,
    pub role_arn: String,
    #[serde(default)]
    pub role_session_name: Option<String>,
    #[serde(default)]
    pub external_id: Option<String>,
    #[serde(default)]
    pub region: Option<String>,
    #[serde(default)]
    pub aws_service: Option<String>,
    #[serde(default)]
    pub sts_endpoint: Option<String>,
    #[serde(default)]
    pub duration_seconds: Option<u32>,
    #[serde(default)]
    pub anchor_tool_id: Option<String>,
    #[serde(default)]
    pub anchor_access_key_id: Option<String>,
    #[serde(default)]
    pub anchor_secret_access_key: Option<String>,
    #[serde(default)]
    pub web_identity_token: Option<String>,
    #[serde(default)]
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserCopilotStartRequest {
    pub tool_id: String,
    #[serde(default)]
    pub portal_url: Option<String>,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub webhook_register_url: Option<String>,
    #[serde(default)]
    pub public_webhook_callback_url: Option<String>,
    #[serde(default)]
    pub hints: Option<Value>,
    #[serde(default)]
    pub timestamp_sec: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct BrowserCopilotCompleteRequest {
    pub session_id: String,
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub webhook_id: Option<String>,
    #[serde(default)]
    pub timestamp_sec: u64,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct BrowserCopilotCaptured {
    #[serde(default)]
    pub base_url: Option<String>,
    #[serde(default)]
    pub auth_header: Option<String>,
    #[serde(default)]
    pub auth_prefix: Option<String>,
    #[serde(default)]
    pub bearer_token: Option<String>,
    #[serde(default)]
    pub client_id: Option<String>,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default)]
    pub refresh_token: Option<String>,
    #[serde(default)]
    pub token_url: Option<String>,
    #[serde(default)]
    pub webhook_secret: Option<String>,
    #[serde(default)]
    pub webhook_id: Option<String>,
    #[serde(default)]
    pub notes: Vec<String>,
}

impl std::fmt::Debug for BrowserCopilotCaptured {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserCopilotCaptured")
            .field("base_url", &self.base_url)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("has_client_secret", &self.client_secret.is_some())
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("has_webhook_secret", &self.webhook_secret.is_some())
            .field("webhook_id", &self.webhook_id)
            .field("notes", &self.notes)
            .finish()
    }
}

/// Result of a supervised browser co-pilot session. Never bypasses CAPTCHA/2FA/KYC; pauses
/// cleanly at `NeedsHumanGate` when vendor authentication or verification requires human interaction.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "outcome", rename_all = "snake_case")]
pub enum BrowserCopilotOutcome {
    Captured(Box<BrowserCopilotCaptured>),
    NeedsHumanGate {
        human_action_required: String,
        checkpoint_url: String,
    },
}


pub(super) fn origin_of(url: &str) -> Result<String, ProvisionError> {
    let trimmed = url.trim().trim_end_matches('/');
    let after_scheme = trimmed
        .strip_prefix("https://")
        .map(|s| ("https://", s))
        .or_else(|| trimmed.strip_prefix("http://").map(|s| ("http://", s)))
        .ok_or_else(|| ProvisionError::InvalidInput(format!("Unsupported URL scheme: '{}'", url)))?;
    let host_port = after_scheme.1.split('/').next().unwrap_or("");
    if host_port.is_empty() {
        return Err(ProvisionError::InvalidInput(format!("Missing host in URL: '{}'", url)));
    }
    Ok(format!("{}{}", after_scheme.0, host_port))
}

pub(super) fn extract_json_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a str> {
    let mut cur = val;
    for seg in path.split('.').map(str::trim).filter(|s| !s.is_empty()) {
        cur = cur.get(seg)?;
    }
    cur.as_str().map(str::trim).filter(|s| !s.is_empty())
}

pub(super) fn extract_first_non_empty_str(val: &Value, candidate_paths: &[&str]) -> Option<String> {
    candidate_paths
        .iter()
        .find_map(|p| extract_json_dot_path(val, p))
        .map(str::to_string)
}

/// Zero-human & 1-click autonomous connector onboarding engine backed by [`ConnectorVault`]
/// and any [`EgressHttpTransport`] (production uses DNS-pinned curl; tests use in-process stubs).
#[derive(Debug, Clone)]
pub struct AutonomousProvisioner {
    pub(super) vault: Arc<ConnectorVault>,
    pub(super) catalog: Arc<ConnectorCatalog>,
    pub(super) transport: Arc<dyn EgressHttpTransport>,
    pub(super) browser_copilot: Arc<dyn BrowserCopilotDriver>,
}

impl AutonomousProvisioner {
    pub fn new(vault: Arc<ConnectorVault>) -> Self {
        Self {
            vault,
            catalog: Arc::clone(ConnectorCatalog::global_arc()),
            transport: Arc::new(DnsPinnedCurlTransport::new(false)),
            browser_copilot: Arc::new(SubprocessBrowserCopilotDriver),
        }
    }

    pub fn with_catalog(mut self, catalog: Arc<ConnectorCatalog>) -> Self {
        self.catalog = catalog;
        self
    }

    pub fn with_transport(mut self, transport: Arc<dyn EgressHttpTransport>) -> Self {
        self.transport = transport;
        self
    }

    pub fn with_browser_copilot(mut self, driver: Arc<dyn BrowserCopilotDriver>) -> Self {
        self.browser_copilot = driver;
        self
    }

}

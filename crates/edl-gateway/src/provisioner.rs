#![forbid(unsafe_code)]

use crate::connectors::ConnectorCatalog;
use crate::membrane::encode_form_pairs as url_encode_form;
use crate::outbox::{resolve_auth_headers_for, DnsPinnedCurlTransport, EgressHttpTransport};
use crate::sigv4::{sign_aws_sigv4, AwsCredentials};
use crate::vault::{
    ConnectorBinding, ConnectorBindingStatus, ConnectorVault, OAuthBrokerApp,
    PendingBrowserCopilotSession, PendingOAuthPkce, VaultError,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};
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

/// Pluggable supervised browser automation driver (Chrome DevTools / Playwright sidecar or test stub).
pub trait BrowserCopilotDriver: std::fmt::Debug + Send + Sync {
    fn run_session(
        &self,
        tool_id: &str,
        portal_url: &str,
        session_id: &str,
        hints: Option<&Value>,
    ) -> Result<BrowserCopilotOutcome, String>;
}

/// Launches an operator-configured Playwright / Chrome DevTools co-pilot script (`EDSC_BROWSER_COPILOT_CMD`)
/// via stdin JSON with zero shell interpolation. When unconfigured, cleanly hands off to the visible portal URL.
#[derive(Debug, Default)]
pub struct SubprocessBrowserCopilotDriver;

impl BrowserCopilotDriver for SubprocessBrowserCopilotDriver {
    fn run_session(
        &self,
        tool_id: &str,
        portal_url: &str,
        session_id: &str,
        hints: Option<&Value>,
    ) -> Result<BrowserCopilotOutcome, String> {
        let Some(cmd_raw) = std::env::var("EDSC_BROWSER_COPILOT_CMD")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
        else {
            return Ok(BrowserCopilotOutcome::NeedsHumanGate {
                human_action_required: format!(
                    "Open '{}', authenticate/pass any 2FA or CAPTCHA, then generate an API key/OAuth token and submit it via browser_copilot_complete or mode=credentials (or set EDSC_BROWSER_COPILOT_CMD=\"node scripts/browser_copilot.mjs\" for Playwright co-pilot)",
                    portal_url
                ),
                checkpoint_url: portal_url.to_string(),
            });
        };
        let parts: Vec<&str> = cmd_raw.split_whitespace().collect();
        let (prog, extra_args) = parts
            .split_first()
            .ok_or_else(|| "Empty EDSC_BROWSER_COPILOT_CMD".to_string())?;
        let payload = json!({
            "tool_id": tool_id,
            "portal_url": portal_url,
            "session_id": session_id,
            "hints": hints,
        });
        let mut child = Command::new(prog)
            .args(extra_args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("Failed launching EDSC_BROWSER_COPILOT_CMD '{}': {}", cmd_raw, e))?;
        if let Some(mut stdin) = child.stdin.take() {
            let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
            stdin.write_all(&bytes).map_err(|e| e.to_string())?;
        }
        let out = child.wait_with_output().map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "Browser copilot exited {}: {}",
                out.status.code().unwrap_or(-1),
                String::from_utf8_lossy(&out.stderr).chars().take(240).collect::<String>()
            ));
        }
        serde_json::from_slice::<BrowserCopilotOutcome>(&out.stdout).map_err(|e| {
            format!(
                "Invalid browser copilot JSON outcome: {} ({})",
                e,
                String::from_utf8_lossy(&out.stdout).chars().take(160).collect::<String>()
            )
        })
    }
}

fn origin_of(url: &str) -> Result<String, ProvisionError> {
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

fn extract_json_dot_path<'a>(val: &'a Value, path: &str) -> Option<&'a str> {
    let mut cur = val;
    for seg in path.split('.').map(str::trim).filter(|s| !s.is_empty()) {
        cur = cur.get(seg)?;
    }
    cur.as_str().map(str::trim).filter(|s| !s.is_empty())
}

fn extract_first_non_empty_str(val: &Value, candidate_paths: &[&str]) -> Option<String> {
    candidate_paths
        .iter()
        .find_map(|p| extract_json_dot_path(val, p))
        .map(str::to_string)
}

/// Zero-human & 1-click autonomous connector onboarding engine backed by [`ConnectorVault`]
/// and any [`EgressHttpTransport`] (production uses DNS-pinned curl; tests use in-process stubs).
#[derive(Debug, Clone)]
pub struct AutonomousProvisioner {
    vault: Arc<ConnectorVault>,
    catalog: Arc<ConnectorCatalog>,
    transport: Arc<dyn EgressHttpTransport>,
    browser_copilot: Arc<dyn BrowserCopilotDriver>,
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

    /// **Option 3 (Zero-Human): RFC 7591 OAuth 2.0 Dynamic Client Registration**
    /// Discovers OAuth registration & token endpoints from `/.well-known/oauth-authorization-server`
    /// (or explicit URLs), registers an autonomous AutoL OAuth client via HTTPS POST, exchanges a
    /// live `client_credentials` token, stores everything KMS-encrypted in [`ConnectorVault`], and
    /// optionally auto-provisions an inbound webhook in the same step.
    pub fn provision_mcp_dcr(&self, req: &McpDcrRequest) -> Result<ProvisionReport, ProvisionError> {
        let base_url = req
            .base_url
            .clone()
            .or_else(|| self.catalog.get(&req.tool_id).and_then(|c| c.resolve_base_url()))
            .ok_or_else(|| {
                ProvisionError::InvalidInput(format!(
                    "Missing base_url for MCP/OAuth DCR tool '{}'",
                    req.tool_id
                ))
            })?;
        let origin = origin_of(&base_url)?;
        let mut notes = Vec::new();

        // 1. Discover registration_endpoint & token_endpoint if not supplied
        let mut reg_url = req.registration_url.clone();
        let mut tok_url = req.token_url.clone();
        if reg_url.is_none() || tok_url.is_none() {
            for wk in [
                format!("{}/.well-known/oauth-authorization-server", origin),
                format!("{}/.well-known/openid-configuration", origin),
            ] {
                let hdrs = vec![("Accept".to_string(), "application/json".to_string())];
                if let Ok(resp) = self.transport.execute(&wk, "GET", &hdrs, &[], 8_000) {
                    if (200..300).contains(&resp.status_code) {
                        if let Ok(meta) = serde_json::from_str::<Value>(&resp.body) {
                            if reg_url.is_none() {
                                reg_url = meta
                                    .get("registration_endpoint")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                            if tok_url.is_none() {
                                tok_url = meta
                                    .get("token_endpoint")
                                    .and_then(|v| v.as_str())
                                    .map(str::to_string);
                            }
                            notes.push(format!("Discovered OAuth metadata at {}", wk));
                            break;
                        }
                    }
                }
            }
        }

        let final_reg_url = reg_url.unwrap_or_else(|| format!("{}/register", origin));
        let final_tok_url = tok_url.or_else(|| {
            self.catalog
                .get(&req.tool_id)
                .and_then(|c| c.auth_spec.as_deref().and_then(|a| a.token_url.clone()))
        });

        // 2. Register client via RFC 7591 POST (supports client_credentials and authorization_code DCR)
        let grant_types = if !req.grant_types.is_empty() {
            req.grant_types.clone()
        } else if !req.redirect_uris.is_empty() {
            vec!["authorization_code".to_string(), "refresh_token".to_string()]
        } else {
            vec!["client_credentials".to_string()]
        };
        let response_types: Vec<&str> = if grant_types.iter().any(|g| g == "authorization_code") {
            vec!["code"]
        } else {
            Vec::new()
        };
        let mut reg_payload = json!({
            "client_name": req.client_name.as_deref().unwrap_or("AutoL Autonomous Enterprise"),
            "grant_types": grant_types,
            "response_types": response_types,
            "token_endpoint_auth_method": "client_secret_post",
            "scope": req.scopes.join(" "),
        });
        if !req.redirect_uris.is_empty() {
            reg_payload["redirect_uris"] = json!(req.redirect_uris);
        }
        let reg_body = serde_json::to_vec(&reg_payload)
            .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
        let hdrs = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        let reg_resp = self
            .transport
            .execute(&final_reg_url, "POST", &hdrs, &reg_body, 12_000)
            .map_err(ProvisionError::Http)?;
        if !(200..300).contains(&reg_resp.status_code) {
            return Err(ProvisionError::Http(format!(
                "RFC7591 DCR failed at {} -> HTTP {}: {}",
                final_reg_url,
                reg_resp.status_code,
                reg_resp.body.chars().take(200).collect::<String>()
            )));
        }
        let reg_json: Value = serde_json::from_str(&reg_resp.body).map_err(|e| {
            ProvisionError::OAuth(format!("Invalid RFC7591 JSON response: {}", e))
        })?;
        let client_id = reg_json
            .get("client_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProvisionError::OAuth("RFC7591 response missing client_id".to_string()))?
            .to_string();
        let client_secret = reg_json
            .get("client_secret")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        // 3. Exchange client_credentials immediately when token_endpoint is known
        let mut bearer_token = None;
        if let (Some(ref turl), Some(ref csec)) = (&final_tok_url, &client_secret) {
            let scope_joined = req.scopes.join(" ");
            let mut form = vec![
                ("grant_type", "client_credentials"),
                ("client_id", client_id.as_str()),
                ("client_secret", csec.as_str()),
            ];
            if !scope_joined.is_empty() {
                form.push(("scope", scope_joined.as_str()));
            }
            let form_body = url_encode_form(&form);
            let form_hdrs = vec![
                ("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string()),
                ("Accept".to_string(), "application/json".to_string()),
            ];
            if let Ok(tresp) = self.transport.execute(turl, "POST", &form_hdrs, &form_body, 10_000) {
                if (200..300).contains(&tresp.status_code) {
                    if let Ok(tj) = serde_json::from_str::<Value>(&tresp.body) {
                        bearer_token = tj
                            .get("access_token")
                            .and_then(|v| v.as_str())
                            .filter(|s| !s.is_empty())
                            .map(str::to_string);
                        if bearer_token.is_some() {
                            notes.push("Exchanged client_credentials access token".to_string());
                        }
                    }
                }
            }
        }

        let mut status = self.vault.upsert_merge(ConnectorBinding {
            tool_id: req.tool_id.clone(),
            base_url: Some(base_url),
            bearer_token,
            client_id: Some(client_id),
            client_secret,
            token_url: final_tok_url,
            scopes: req.scopes.clone(),
            provisioned_via: "mcp_dcr_rfc7591".to_string(),
            updated_at_epoch_sec: req.timestamp_sec,
            ..Default::default()
        })?;

        if let (Some(ref wh_reg), Some(ref cb_url)) =
            (&req.webhook_register_url, &req.public_webhook_callback_url)
        {
            let wh_report = self.provision_webhook_auto(&WebhookAutoRequest {
                tool_id: req.tool_id.clone(),
                webhook_register_url: wh_reg.clone(),
                callback_url: cb_url.clone(),
                style: None,
                events: req.webhook_events.clone(),
                extra_payload: None,
                timestamp_sec: req.timestamp_sec,
            })?;
            status = wh_report.status;
            notes.extend(wh_report.notes);
        }

        Ok(ProvisionReport {
            tool_id: status.tool_id.clone(),
            mode: "dcr_rfc7591".to_string(),
            status,
            authorize_url: None,
            pkce_state: None,
            registration_endpoint: Some(final_reg_url),
            onboarding_plan: None,
            notes,
        })
    }

    fn auth_headers_for_tool(&self, tool_id: &str) -> Vec<(String, String)> {
        resolve_auth_headers_for(tool_id, Some(&self.vault), &self.catalog, &*self.transport)
    }

    /// **Autonomous Webhook Provisioning:** Calls the vendor's Webhook API with a fresh
    /// CSPRNG HMAC signing secret, stores `webhook_secret` + `webhook_id` encrypted in
    /// [`ConnectorVault`] so `Gateway` accepts signed webhooks immediately with zero restarts.
    pub fn provision_webhook_auto(
        &self,
        req: &WebhookAutoRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        let auth_hdrs = self.auth_headers_for_tool(&req.tool_id);
        if auth_hdrs.is_empty() {
            return Err(ProvisionError::InvalidInput(format!(
                "No bearer/OAuth credentials available for '{}' to register webhook",
                req.tool_id
            )));
        }
        let generated_secret = self.vault.generate_random_hex_secret()?;
        let events = if req.events.is_empty() {
            vec!["*".to_string()]
        } else {
            req.events.clone()
        };
        let style = req.style.as_deref().unwrap_or("generic").to_ascii_lowercase();
        let (content_type, body_bytes) = match style.as_str() {
            "gitea" | "github" => {
                let payload = json!({
                    "type": "gitea",
                    "active": true,
                    "events": events,
                    "config": {
                        "url": req.callback_url,
                        "content_type": "json",
                        "secret": generated_secret,
                    }
                });
                ("application/json", serde_json::to_vec(&payload).unwrap_or_default())
            }
            "stripe" => {
                let mut pairs: Vec<(&str, &str)> = vec![("url", req.callback_url.as_str())];
                for ev in &events {
                    pairs.push(("enabled_events[]", ev.as_str()));
                }
                ("application/x-www-form-urlencoded", url_encode_form(&pairs))
            }
            "shopify" => {
                let topic = events.first().map(String::as_str).unwrap_or("orders/create");
                let payload = json!({
                    "webhook": {
                        "topic": topic,
                        "address": req.callback_url,
                        "format": "json"
                    }
                });
                ("application/json", serde_json::to_vec(&payload).unwrap_or_default())
            }
            _ => {
                let mut payload = json!({
                    "url": req.callback_url,
                    "events": events,
                    "secret": generated_secret,
                    "active": true
                });
                if let (Some(base), Some(extra)) =
                    (payload.as_object_mut(), req.extra_payload.as_ref().and_then(|v| v.as_object()))
                {
                    for (k, v) in extra {
                        base.insert(k.clone(), v.clone());
                    }
                }
                ("application/json", serde_json::to_vec(&payload).unwrap_or_default())
            }
        };

        let mut headers = vec![
            ("Content-Type".to_string(), content_type.to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        headers.extend(auth_hdrs);

        let resp = self
            .transport
            .execute(&req.webhook_register_url, "POST", &headers, &body_bytes, 12_000)
            .map_err(ProvisionError::Http)?;
        if !(200..300).contains(&resp.status_code) {
            return Err(ProvisionError::Http(format!(
                "Webhook registration failed at {} -> HTTP {}: {}",
                req.webhook_register_url,
                resp.status_code,
                resp.body.chars().take(200).collect::<String>()
            )));
        }

        let resp_json: Value = serde_json::from_str(&resp.body).unwrap_or(Value::Null);
        let webhook_id = resp_json
            .get("id")
            .or_else(|| resp_json.get("webhook").and_then(|w| w.get("id")))
            .and_then(|v| {
                v.as_str()
                    .map(str::to_string)
                    .or_else(|| v.as_i64().map(|n| n.to_string()))
                    .or_else(|| v.as_u64().map(|n| n.to_string()))
            });
        let effective_secret = extract_first_non_empty_str(
            &resp_json,
            &["secret", "signing_secret", "webhook.secret", "data.secret"],
        )
        .unwrap_or(generated_secret);

        let status = self.vault.upsert_merge(ConnectorBinding {
            tool_id: req.tool_id.clone(),
            webhook_secret: Some(effective_secret),
            webhook_id,
            provisioned_via: format!("webhook_auto:{}", style),
            updated_at_epoch_sec: req.timestamp_sec,
            ..Default::default()
        })?;

        Ok(ProvisionReport {
            tool_id: status.tool_id.clone(),
            mode: "webhook_auto".to_string(),
            status,
            authorize_url: None,
            pkce_state: None,
            registration_endpoint: None,
            onboarding_plan: None,
            notes: vec![format!("Registered webhook at {}", req.webhook_register_url)],
        })
    }

    /// **Option 4 (Root Anchor Delegation):** Uses a single root anchor token (e.g. cloud org,
    /// DNS/proxy admin, managed DB controller, or Coolify/Gitea control key) to mint a new
    /// downstream API credential via HTTP POST and save it encrypted into [`ConnectorVault`].
    pub fn provision_from_root_anchor(
        &self,
        req: &RootAnchorProvisionRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        let mut anchor_hdrs = self.auth_headers_for_tool(&req.anchor_tool_id);
        if anchor_hdrs.is_empty() {
            let up = req.anchor_tool_id.to_ascii_uppercase();
            if let Ok(tok) = std::env::var(format!("EDSC_ANCHOR_{}_TOKEN", up)) {
                if !tok.trim().is_empty() {
                    anchor_hdrs.push(("Authorization".to_string(), format!("Bearer {}", tok.trim())));
                }
            }
        }
        if anchor_hdrs.is_empty() {
            return Err(ProvisionError::InvalidInput(format!(
                "Missing root anchor credentials for '{}' in ConnectorVault or EDSC_ANCHOR_{}_TOKEN",
                req.anchor_tool_id,
                req.anchor_tool_id.to_ascii_uppercase()
            )));
        }

        let payload = req
            .provision_payload
            .clone()
            .unwrap_or_else(|| json!({ "name": format!("autol-{}", req.target_tool_id) }));
        let body = serde_json::to_vec(&payload)
            .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
        let mut headers = vec![
            ("Content-Type".to_string(), "application/json".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        headers.extend(anchor_hdrs);

        let resp = self
            .transport
            .execute(&req.provision_url, "POST", &headers, &body, 15_000)
            .map_err(ProvisionError::Http)?;
        if !(200..300).contains(&resp.status_code) {
            return Err(ProvisionError::Http(format!(
                "Anchor provisioning failed at {} -> HTTP {}: {}",
                req.provision_url,
                resp.status_code,
                resp.body.chars().take(200).collect::<String>()
            )));
        }
        let json_resp: Value = serde_json::from_str(&resp.body).map_err(|e| {
            ProvisionError::InvalidInput(format!("Anchor response was not JSON: {}", e))
        })?;
        let token_paths: Vec<&str> = match req.token_json_path {
            Some(ref p) => vec![p.as_str(), "token", "api_key", "access_token", "result.value"],
            None => vec![
                "token",
                "api_key",
                "access_token",
                "key",
                "secret",
                "result.value",
                "data.token",
                "sha1",
            ],
        };
        let minted_token = extract_first_non_empty_str(&json_resp, &token_paths).ok_or_else(|| {
            ProvisionError::InvalidInput(
                "Anchor provision response did not contain a recognizable token/api_key field"
                    .to_string(),
            )
        })?;
        let base_url = req.target_base_url.clone().or_else(|| {
            req.base_url_json_path
                .as_deref()
                .and_then(|p| extract_json_dot_path(&json_resp, p).map(str::to_string))
                .or_else(|| {
                    extract_first_non_empty_str(&json_resp, &["base_url", "endpoint", "url"])
                })
        });

        let mut status = self.vault.upsert_merge(ConnectorBinding {
            tool_id: req.target_tool_id.clone(),
            base_url,
            bearer_token: Some(minted_token),
            provisioned_via: format!("root_anchor:{}", req.anchor_tool_id),
            updated_at_epoch_sec: req.timestamp_sec,
            ..Default::default()
        })?;

        let mut notes = vec![format!(
            "Provisioned '{}' via root anchor '{}'",
            req.target_tool_id, req.anchor_tool_id
        )];
        if let (Some(ref wh_reg), Some(ref cb_url)) = (&req.webhook_register_url, &req.callback_url)
        {
            let wh = self.provision_webhook_auto(&WebhookAutoRequest {
                tool_id: req.target_tool_id.clone(),
                webhook_register_url: wh_reg.clone(),
                callback_url: cb_url.clone(),
                style: None,
                events: Vec::new(),
                extra_payload: None,
                timestamp_sec: req.timestamp_sec,
            })?;
            status = wh.status;
            notes.extend(wh.notes);
        }

        Ok(ProvisionReport {
            tool_id: status.tool_id.clone(),
            mode: "root_anchor".to_string(),
            status,
            authorize_url: None,
            pkce_state: None,
            registration_endpoint: None,
            onboarding_plan: None,
            notes,
        })
    }

    /// **Option 2 (Self-Hosted Stack Bootstrap):** Probes a self-hosted container/K8s service
    /// health endpoint, optionally invokes its token bootstrap endpoint, and binds its URL and
    /// credentials into [`ConnectorVault`].
    pub fn provision_self_hosted(
        &self,
        req: &SelfHostedBootstrapRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        let clean_base = req.base_url.trim().trim_end_matches('/').to_string();
        if clean_base.is_empty() {
            return Err(ProvisionError::InvalidInput("Missing base_url".to_string()));
        }
        let mut notes = Vec::new();
        if let Some(ref hp) = req.health_path {
            let health_url = if hp.starts_with("http") {
                hp.clone()
            } else {
                format!("{}/{}", clean_base, hp.trim_start_matches('/'))
            };
            let hdrs = vec![("Accept".to_string(), "application/json".to_string())];
            let resp = self
                .transport
                .execute(&health_url, "GET", &hdrs, &[], 8_000)
                .map_err(ProvisionError::Http)?;
            if !(200..300).contains(&resp.status_code) {
                return Err(ProvisionError::Http(format!(
                    "Self-hosted health check failed {} -> HTTP {}",
                    health_url, resp.status_code
                )));
            }
            notes.push(format!("Health check OK: {}", health_url));
        }

        let mut token = req.bearer_token.clone();
        if token.is_none() {
            if let Some(ref b_url) = req.bootstrap_url {
                let payload = req.bootstrap_payload.clone().unwrap_or_else(|| json!({}));
                let body = serde_json::to_vec(&payload)
                    .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
                let hdrs = vec![
                    ("Content-Type".to_string(), "application/json".to_string()),
                    ("Accept".to_string(), "application/json".to_string()),
                ];
                let resp = self
                    .transport
                    .execute(b_url, "POST", &hdrs, &body, 10_000)
                    .map_err(ProvisionError::Http)?;
                if !(200..300).contains(&resp.status_code) {
                    return Err(ProvisionError::Http(format!(
                        "Self-hosted bootstrap failed {} -> HTTP {}",
                        b_url, resp.status_code
                    )));
                }
                if let Ok(jv) = serde_json::from_str::<Value>(&resp.body) {
                    let paths: Vec<&str> = match req.token_json_path {
                        Some(ref p) => vec![p.as_str(), "token", "api_key", "access_token", "sha1"],
                        None => vec!["token", "api_key", "access_token", "sha1"],
                    };
                    token = extract_first_non_empty_str(&jv, &paths);
                }
                notes.push(format!("Bootstrapped token via {}", b_url));
            }
        }

        let status = self.vault.upsert_merge(ConnectorBinding {
            tool_id: req.tool_id.clone(),
            base_url: Some(clean_base),
            bearer_token: token,
            webhook_secret: req.webhook_secret.clone(),
            provisioned_via: "self_hosted_bootstrap".to_string(),
            updated_at_epoch_sec: req.timestamp_sec,
            ..Default::default()
        })?;

        Ok(ProvisionReport {
            tool_id: status.tool_id.clone(),
            mode: "self_hosted".to_string(),
            status,
            authorize_url: None,
            pkce_state: None,
            registration_endpoint: None,
            onboarding_plan: None,
            notes,
        })
    }

    /// **1-Click OAuth2 PKCE Start:** Builds the PKCE S256 authorization URL from
    /// [`ConnectorCatalog`] `auth_spec` metadata and saves pending state in [`ConnectorVault`].
    pub fn start_oauth_pkce(
        &self,
        req: &OAuthPkceStartRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        let broker = self.vault.resolve_oauth_broker(&req.tool_id);
        let client_id = if !req.client_id.trim().is_empty() {
            req.client_id.trim().to_string()
        } else if let Some(cid) = broker.as_ref().map(|b| b.client_id.trim().to_string()).filter(|s| !s.is_empty()) {
            cid
        } else {
            return Err(ProvisionError::InvalidInput(format!(
                "Missing client_id for '{}' and no OAuth broker app is registered (register via mode 'register_oauth_broker' or EDSC_OAUTH_{}_CLIENT_ID)",
                req.tool_id,
                req.tool_id.to_ascii_uppercase()
            )));
        };
        let client_secret = req
            .client_secret
            .clone()
            .or_else(|| broker.as_ref().and_then(|b| b.client_secret.clone()));

        let def = self.catalog.get(&req.tool_id);
        let auth_spec = def.as_deref().and_then(|d| d.auth_spec.as_deref());
        let authorize_url = req
            .authorize_url
            .clone()
            .or_else(|| broker.as_ref().and_then(|b| b.authorize_url.clone()))
            .or_else(|| def.as_deref().and_then(|d| d.resolve_authorize_url()))
            .ok_or_else(|| {
                ProvisionError::InvalidInput(format!(
                    "Missing authorize_url for '{}' (neither supplied, brokered, nor in catalog auth_spec)",
                    req.tool_id
                ))
            })?;
        let token_url = req
            .token_url
            .clone()
            .or_else(|| broker.as_ref().and_then(|b| b.token_url.clone()))
            .or_else(|| def.as_deref().and_then(|d| d.resolve_token_url()))
            .ok_or_else(|| {
                ProvisionError::InvalidInput(format!(
                    "Missing token_url for '{}' (neither supplied, brokered, nor in catalog auth_spec)",
                    req.tool_id
                ))
            })?;
        let scopes = if !req.scopes.is_empty() {
            req.scopes.clone()
        } else if let Some(bs) = broker.as_ref().filter(|b| !b.scopes.is_empty()) {
            bs.scopes.clone()
        } else {
            auth_spec.map(|a| a.scopes.clone()).unwrap_or_default()
        };
        let webhook_register_url = req
            .webhook_register_url
            .clone()
            .or_else(|| broker.as_ref().and_then(|b| b.webhook_register_url.clone()));

        let (verifier, challenge, state) = self.vault.generate_pkce_pair()?;
        let scope_str = scopes.join(" ");
        let mut qs = vec![
            ("response_type", "code"),
            ("client_id", client_id.as_str()),
            ("redirect_uri", req.redirect_uri.as_str()),
            ("state", state.as_str()),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if !scope_str.is_empty() {
            qs.push(("scope", scope_str.as_str()));
        }
        let encoded_qs = String::from_utf8(url_encode_form(&qs)).unwrap_or_default();
        let sep = if authorize_url.contains('?') { '&' } else { '?' };
        let full_auth_url = format!("{}{}{}", authorize_url, sep, encoded_qs);

        self.vault.store_pending_pkce(
            state.clone(),
            PendingOAuthPkce {
                tool_id: req.tool_id.clone(),
                redirect_uri: req.redirect_uri.clone(),
                code_verifier: verifier,
                token_url,
                client_id,
                client_secret,
                scopes,
                webhook_register_url,
                public_webhook_callback_url: req.public_webhook_callback_url.clone(),
            },
        );

        let status = self
            .vault
            .get(&req.tool_id)
            .map(|b| b.to_status())
            .unwrap_or(ConnectorBindingStatus {
                tool_id: req.tool_id.clone(),
                base_url: def.and_then(|d| d.resolve_base_url()),
                has_token: false,
                has_oauth_client: false,
                has_refresh_token: false,
                token_url: None,
                has_webhook_secret: false,
                webhook_id: None,
                has_aws_credentials: false,
                aws_region: None,
                provisioned_via: "oauth_pkce_pending".to_string(),
                updated_at_epoch_sec: 0,
            });

        Ok(ProvisionReport {
            tool_id: req.tool_id.clone(),
            mode: "oauth_pkce_start".to_string(),
            status,
            authorize_url: Some(full_auth_url),
            pkce_state: Some(state),
            registration_endpoint: None,
            onboarding_plan: None,
            notes: vec!["Open authorize_url once to grant consent and store encrypted refresh token".to_string()],
        })
    }

    /// **1-Click OAuth2 PKCE Callback:** Exchanges `authorization_code` + PKCE `code_verifier`,
    /// encrypts `refresh_token` & `bearer_token` inside [`ConnectorVault`], and auto-registers
    /// a webhook if requested during start.
    pub fn complete_oauth_pkce(
        &self,
        state: &str,
        code: &str,
        timestamp_sec: u64,
    ) -> Result<ProvisionReport, ProvisionError> {
        let pending = self.vault.take_pending_pkce(state).ok_or_else(|| {
            ProvisionError::OAuth("Invalid or expired OAuth2 PKCE state".to_string())
        })?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", pending.redirect_uri.as_str()),
            ("client_id", pending.client_id.as_str()),
            ("code_verifier", pending.code_verifier.as_str()),
        ];
        if let Some(ref cs) = pending.client_secret {
            if !cs.is_empty() {
                form.push(("client_secret", cs.as_str()));
            }
        }
        let body = url_encode_form(&form);
        let hdrs = vec![
            ("Content-Type".to_string(), "application/x-www-form-urlencoded".to_string()),
            ("Accept".to_string(), "application/json".to_string()),
        ];
        let resp = self
            .transport
            .execute(&pending.token_url, "POST", &hdrs, &body, 12_000)
            .map_err(ProvisionError::Http)?;
        if !(200..300).contains(&resp.status_code) {
            return Err(ProvisionError::OAuth(format!(
                "PKCE token exchange failed at {} -> HTTP {}: {}",
                pending.token_url,
                resp.status_code,
                resp.body.chars().take(200).collect::<String>()
            )));
        }
        let tok_json: Value = serde_json::from_str(&resp.body)
            .map_err(|e| ProvisionError::OAuth(format!("Invalid token JSON: {}", e)))?;
        let access_token = tok_json
            .get("access_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .ok_or_else(|| ProvisionError::OAuth("Token response missing access_token".to_string()))?;
        let refresh_token = tok_json
            .get("refresh_token")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string);

        let mut status = self.vault.upsert_merge(ConnectorBinding {
            tool_id: pending.tool_id.clone(),
            bearer_token: Some(access_token),
            client_id: Some(pending.client_id),
            client_secret: pending.client_secret,
            refresh_token,
            token_url: Some(pending.token_url),
            scopes: pending.scopes,
            provisioned_via: "oauth_pkce".to_string(),
            updated_at_epoch_sec: timestamp_sec,
            ..Default::default()
        })?;

        let mut notes = vec!["Completed OAuth2 PKCE token exchange into KMS vault".to_string()];
        if let (Some(wh_reg), Some(cb_url)) = (
            pending.webhook_register_url,
            pending.public_webhook_callback_url,
        ) {
            let wh = self.provision_webhook_auto(&WebhookAutoRequest {
                tool_id: pending.tool_id.clone(),
                webhook_register_url: wh_reg,
                callback_url: cb_url,
                style: None,
                events: Vec::new(),
                extra_payload: None,
                timestamp_sec,
            })?;
            status = wh.status;
            notes.extend(wh.notes);
        }

        Ok(ProvisionReport {
            tool_id: status.tool_id.clone(),
            mode: "oauth_pkce".to_string(),
            status,
            authorize_url: None,
            pkce_state: None,
            registration_endpoint: None,
            onboarding_plan: None,
            notes,
        })
    }

    /// Computes the optimal 0/1/2/3-click onboarding path for any connector in [`ConnectorCatalog`].
    pub fn plan_onboarding(&self, tool_id: &str) -> OnboardingPlan {
        let key = tool_id.trim().to_ascii_lowercase();
        let binding = self.vault.get(&key);
        let def = self.catalog.get(tool_id).or_else(|| self.catalog.get(&key));
        let display_name = def
            .as_deref()
            .map(|d| d.display_name.clone())
            .unwrap_or_else(|| key.clone());
        let protocol = def
            .as_deref()
            .map(|d| d.effective_protocol().as_str().to_string())
            .unwrap_or_else(|| "http".to_string());
        let auth_spec = def.as_deref().and_then(|d| d.auth_spec.as_deref());
        let auth_kind = auth_spec
            .map(|a| a.kind.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "none_or_header".to_string());
        let base_url = binding
            .as_ref()
            .and_then(|b| b.base_url.clone())
            .or_else(|| def.as_deref().and_then(|d| d.resolve_base_url()));

        if let Some(ref b) = binding {
            let st = b.to_status();
            if st.has_token || st.has_oauth_client || st.has_refresh_token || st.has_aws_credentials {
                return OnboardingPlan {
                    tool_id: key,
                    display_name,
                    protocol,
                    auth_kind,
                    base_url,
                    tier: OnboardingTier::AlreadyConnected,
                    recommended_mode: "already_connected".to_string(),
                    requires_human_clicks: 0,
                    reason: format!("Connector already bound in KMS ConnectorVault via {}", b.provisioned_via),
                    missing_fields: Vec::new(),
                };
            }
        }

        if matches!(
            protocol.as_str(),
            "package_runner" | "cli" | "container" | "kubernetes"
        ) {
            return OnboardingPlan {
                tool_id: key,
                display_name,
                protocol: protocol.clone(),
                auth_kind,
                base_url,
                tier: OnboardingTier::Tier0LocalRuntime,
                recommended_mode: "connect_auto".to_string(),
                requires_human_clicks: 0,
                reason: format!("Local/infra '{}' protocol requires no SaaS OAuth login", protocol),
                missing_fields: Vec::new(),
            };
        }

        if auth_kind.eq_ignore_ascii_case("aws_sigv4") {
            return OnboardingPlan {
                tool_id: key,
                display_name,
                protocol,
                auth_kind,
                base_url,
                tier: OnboardingTier::Tier1AwsStsSigV4,
                recommended_mode: "aws_sts_assume_role".to_string(),
                requires_human_clicks: 0,
                reason: "Uses AWS IAM Role STS AssumeRole + pure-Rust SigV4 signing".to_string(),
                missing_fields: vec!["role_arn".to_string()],
            };
        }

        let broker = self.vault.resolve_oauth_broker(&key);
        let has_oauth_urls = def.as_deref().is_some_and(|d| {
            d.oauth_endpoints_configured
                || (d.resolve_authorize_url().is_some() && d.resolve_token_url().is_some())
        }) || broker
            .as_ref()
            .is_some_and(|b| b.authorize_url.is_some() && b.token_url.is_some());
        if (auth_kind.eq_ignore_ascii_case("oauth2_refresh") || broker.is_some()) && has_oauth_urls {
            if broker.is_some() {
                return OnboardingPlan {
                    tool_id: key,
                    display_name,
                    protocol,
                    auth_kind,
                    base_url,
                    tier: OnboardingTier::Tier1OAuthBrokerPkce,
                    recommended_mode: "oauth_pkce_start".to_string(),
                    requires_human_clicks: 1,
                    reason: "Pre-registered OAuth broker app + PKCE S256 enables 1-click consent".to_string(),
                    missing_fields: vec!["redirect_uri".to_string()],
                };
            }
            return OnboardingPlan {
                tool_id: key,
                display_name,
                protocol,
                auth_kind,
                base_url,
                tier: OnboardingTier::Tier2BrowserCopilot,
                recommended_mode: "browser_copilot_start".to_string(),
                requires_human_clicks: 1,
                reason: "OAuth endpoints known but no OAuth broker client is registered; browser co-pilot or client registration needed".to_string(),
                missing_fields: vec!["client_id_or_broker".to_string()],
            };
        }

        if protocol == "mcp" && base_url.is_some() {
            return OnboardingPlan {
                tool_id: key,
                display_name,
                protocol,
                auth_kind,
                base_url,
                tier: OnboardingTier::Tier0ZeroHumanDcr,
                recommended_mode: "dcr_rfc7591".to_string(),
                requires_human_clicks: 0,
                reason: "Remote MCP server with base_url supports RFC 7591 zero-human DCR".to_string(),
                missing_fields: Vec::new(),
            };
        }

        if let Some(ref url) = base_url {
            return OnboardingPlan {
                tool_id: key,
                display_name,
                protocol,
                auth_kind,
                base_url: Some(url.clone()),
                tier: OnboardingTier::Tier2BrowserCopilot,
                recommended_mode: "browser_copilot_start".to_string(),
                requires_human_clicks: 1,
                reason: "Supervised browser co-pilot can navigate portal once human passes any login/2FA/CAPTCHA".to_string(),
                missing_fields: Vec::new(),
            };
        }

        OnboardingPlan {
            tool_id: key,
            display_name,
            protocol,
            auth_kind,
            base_url,
            tier: OnboardingTier::Tier3ManualCredentials,
            recommended_mode: "credentials".to_string(),
            requires_human_clicks: 1,
            reason: "Tenant-specific base_url or credentials required before autonomous connection".to_string(),
            missing_fields: vec!["base_url".to_string(), "bearer_token".to_string()],
        }
    }

    /// Registers a central OAuth broker app inside the KMS vault so end users can connect in 1 click.
    pub fn register_oauth_broker(
        &self,
        req: &OAuthBrokerRegisterRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        let b_status = self.vault.register_oauth_broker(OAuthBrokerApp {
            tool_id: req.tool_id.clone(),
            client_id: req.client_id.clone(),
            client_secret: req.client_secret.clone(),
            authorize_url: req.authorize_url.clone(),
            token_url: req.token_url.clone(),
            scopes: req.scopes.clone(),
            webhook_register_url: req.webhook_register_url.clone(),
            updated_at_epoch_sec: req.timestamp_sec,
        })?;
        let status = self.vault.get(&req.tool_id).map(|b| b.to_status()).unwrap_or(
            ConnectorBindingStatus {
                tool_id: b_status.tool_id.clone(),
                base_url: None,
                has_token: false,
                has_oauth_client: b_status.has_client_secret,
                has_refresh_token: false,
                token_url: b_status.token_url.clone(),
                has_webhook_secret: false,
                webhook_id: None,
                has_aws_credentials: false,
                aws_region: None,
                provisioned_via: "oauth_broker_registered".to_string(),
                updated_at_epoch_sec: b_status.updated_at_epoch_sec,
            },
        );
        Ok(ProvisionReport {
            tool_id: b_status.tool_id,
            mode: "register_oauth_broker".to_string(),
            status,
            authorize_url: b_status.authorize_url,
            pkce_state: None,
            registration_endpoint: None,
            onboarding_plan: None,
            notes: vec!["Registered KMS-encrypted OAuth broker app for 1-click user consent".to_string()],
        })
    }

    /// Exchanges an anchor AWS IAM identity (or OIDC web identity token) for short-lived AWS STS
    /// credentials via `AssumeRole` / `AssumeRoleWithWebIdentity` and stores them in KMS `ConnectorVault`.
    pub fn provision_aws_sts(
        &self,
        req: &AwsStsAssumeRoleRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        if req.role_arn.trim().is_empty() {
            return Err(ProvisionError::InvalidInput("Missing 'role_arn'".to_string()));
        }
        let region = req
            .region
            .clone()
            .or_else(|| std::env::var("AWS_REGION").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "us-east-1".to_string());
        let sts_url = req
            .sts_endpoint
            .clone()
            .unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", region));
        let session_name = req
            .role_session_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("autol-{}", req.tool_id));
        let duration_str = req.duration_seconds.unwrap_or(3600).to_string();

        let (body, mut headers) = if let Some(ref oidc) = req.web_identity_token {
            let pairs = vec![
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", req.role_arn.trim()),
                ("RoleSessionName", session_name.as_str()),
                ("WebIdentityToken", oidc.trim()),
                ("DurationSeconds", duration_str.as_str()),
            ];
            (
                url_encode_form(&pairs),
                vec![(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )],
            )
        } else {
            let anchor_binding = req
                .anchor_tool_id
                .as_deref()
                .and_then(|id| self.vault.get(id));
            let ak = req
                .anchor_access_key_id
                .clone()
                .or_else(|| anchor_binding.as_ref().and_then(|b| b.aws_access_key_id.clone()))
                .or_else(|| std::env::var("EDSC_AWS_ACCESS_KEY_ID").ok())
                .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ProvisionError::AwsSts(
                        "Missing anchor AWS AccessKeyId (set anchor_access_key_id, anchor_tool_id, or AWS_ACCESS_KEY_ID)".to_string(),
                    )
                })?;
            let sk = req
                .anchor_secret_access_key
                .clone()
                .or_else(|| anchor_binding.as_ref().and_then(|b| b.aws_secret_access_key.clone()))
                .or_else(|| std::env::var("EDSC_AWS_SECRET_ACCESS_KEY").ok())
                .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ProvisionError::AwsSts(
                        "Missing anchor AWS SecretAccessKey (set anchor_secret_access_key, anchor_tool_id, or AWS_SECRET_ACCESS_KEY)".to_string(),
                    )
                })?;
            let st = anchor_binding.and_then(|b| b.aws_session_token);
            let mut pairs = vec![
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", req.role_arn.trim()),
                ("RoleSessionName", session_name.as_str()),
                ("DurationSeconds", duration_str.as_str()),
            ];
            if let Some(ref ext) = req.external_id {
                if !ext.trim().is_empty() {
                    pairs.push(("ExternalId", ext.trim()));
                }
            }
            let body = url_encode_form(&pairs);
            let mut hdrs = vec![(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )];
            let sig = sign_aws_sigv4(
                "POST",
                &sts_url,
                &hdrs,
                &body,
                &AwsCredentials {
                    access_key_id: ak,
                    secret_access_key: sk,
                    session_token: st,
                    region: region.clone(),
                    service: "sts".to_string(),
                },
                req.timestamp_sec,
                false,
            )
            .map_err(|e| ProvisionError::AwsSts(e.to_string()))?;
            hdrs.extend(sig);
            (body, hdrs)
        };
        headers.push(("Accept".to_string(), "application/xml".to_string()));
        let resp = self
            .transport
            .execute(&sts_url, "POST", &headers, &body, 12_000)
            .map_err(ProvisionError::Http)?;
        if !(200..300).contains(&resp.status_code) {
            return Err(ProvisionError::AwsSts(format!(
                "STS {} failed -> HTTP {}: {}",
                sts_url,
                resp.status_code,
                resp.body.chars().take(240).collect::<String>()
            )));
        }

        let access_key = extract_xml_tag(&resp.body, "AccessKeyId").ok_or_else(|| {
            ProvisionError::AwsSts("STS XML response missing <AccessKeyId>".to_string())
        })?;
        let secret_key = extract_xml_tag(&resp.body, "SecretAccessKey").ok_or_else(|| {
            ProvisionError::AwsSts("STS XML response missing <SecretAccessKey>".to_string())
        })?;
        let session_tok = extract_xml_tag(&resp.body, "SessionToken");
        let service = req
            .aws_service
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                self.catalog
                    .get(&req.tool_id)
                    .and_then(|d| d.resolve_base_url().map(|u| crate::sigv4::infer_aws_service_region(&u).0))
            })
            .unwrap_or_else(|| "sts".to_string());

        let status = self.vault.upsert_merge(ConnectorBinding {
            tool_id: req.tool_id.clone(),
            aws_access_key_id: Some(access_key),
            aws_secret_access_key: Some(secret_key),
            aws_session_token: session_tok,
            aws_region: Some(region),
            aws_service: Some(service),
            aws_role_arn: Some(req.role_arn.clone()),
            provisioned_via: "aws_sts_assume_role".to_string(),
            updated_at_epoch_sec: req.timestamp_sec,
            ..Default::default()
        })?;

        Ok(ProvisionReport {
            tool_id: status.tool_id.clone(),
            mode: "aws_sts_assume_role".to_string(),
            status,
            authorize_url: None,
            pkce_state: None,
            registration_endpoint: Some(sts_url),
            onboarding_plan: None,
            notes: vec![format!("Assumed AWS IAM role {} into KMS ConnectorVault", req.role_arn)],
        })
    }

    /// Launches a supervised Playwright/CDP browser co-pilot session (`BrowserCopilotDriver`).
    /// Never bypasses CAPTCHAs or 2FA: pauses at `NeedsHumanGate` whenever human auth is required.
    pub fn start_browser_copilot(
        &self,
        req: &BrowserCopilotStartRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        let portal_url = req
            .portal_url
            .clone()
            .or_else(|| req.base_url.clone())
            .or_else(|| self.catalog.get(&req.tool_id).and_then(|c| c.resolve_base_url()))
            .ok_or_else(|| {
                ProvisionError::InvalidInput(format!(
                    "Missing portal_url or base_url for browser co-pilot on '{}'",
                    req.tool_id
                ))
            })?;
        let session_id = self.vault.generate_random_hex_secret()?;
        let outcome = self
            .browser_copilot
            .run_session(&req.tool_id, &portal_url, &session_id, req.hints.as_ref())
            .map_err(ProvisionError::BrowserCopilot)?;

        match outcome {
            BrowserCopilotOutcome::Captured(cap) => {
                let BrowserCopilotCaptured {
                    base_url,
                    auth_header,
                    auth_prefix,
                    bearer_token,
                    client_id,
                    client_secret,
                    refresh_token,
                    token_url,
                    webhook_secret,
                    webhook_id,
                    mut notes,
                } = *cap;
                let mut status = self.vault.upsert_merge(ConnectorBinding {
                    tool_id: req.tool_id.clone(),
                    base_url: base_url.or_else(|| req.base_url.clone()),
                    auth_header,
                    auth_prefix,
                    bearer_token,
                    client_id,
                    client_secret,
                    refresh_token,
                    token_url,
                    webhook_secret,
                    webhook_id,
                    provisioned_via: "browser_copilot".to_string(),
                    updated_at_epoch_sec: req.timestamp_sec,
                    ..Default::default()
                })?;
                if notes.is_empty() {
                    notes.push("Browser co-pilot captured credentials directly into KMS ConnectorVault".to_string());
                }
                if let (Some(wh_reg), Some(cb_url)) = (
                    req.webhook_register_url.clone(),
                    req.public_webhook_callback_url.clone(),
                ) {
                    let wh = self.provision_webhook_auto(&WebhookAutoRequest {
                        tool_id: req.tool_id.clone(),
                        webhook_register_url: wh_reg,
                        callback_url: cb_url,
                        style: None,
                        events: Vec::new(),
                        extra_payload: None,
                        timestamp_sec: req.timestamp_sec,
                    })?;
                    status = wh.status;
                    notes.extend(wh.notes);
                }
                Ok(ProvisionReport {
                    tool_id: status.tool_id.clone(),
                    mode: "browser_copilot".to_string(),
                    status,
                    authorize_url: None,
                    pkce_state: None,
                    registration_endpoint: Some(portal_url),
                    onboarding_plan: None,
                    notes,
                })
            }
            BrowserCopilotOutcome::NeedsHumanGate {
                human_action_required,
                checkpoint_url,
            } => {
                self.vault.upsert_pending_copilot(PendingBrowserCopilotSession {
                    session_id: session_id.clone(),
                    tool_id: req.tool_id.clone(),
                    portal_url: checkpoint_url.clone(),
                    status: "AWAITING_HUMAN_GATE".to_string(),
                    human_action_required: Some(human_action_required.clone()),
                    webhook_register_url: req.webhook_register_url.clone(),
                    public_webhook_callback_url: req.public_webhook_callback_url.clone(),
                    updated_at_epoch_sec: req.timestamp_sec,
                });
                let status = self.vault.get(&req.tool_id).map(|b| b.to_status()).unwrap_or(
                    ConnectorBindingStatus {
                        tool_id: req.tool_id.clone(),
                        base_url: Some(portal_url),
                        has_token: false,
                        has_oauth_client: false,
                        has_refresh_token: false,
                        token_url: None,
                        has_webhook_secret: false,
                        webhook_id: None,
                        has_aws_credentials: false,
                        aws_region: None,
                        provisioned_via: "browser_copilot_pending".to_string(),
                        updated_at_epoch_sec: req.timestamp_sec,
                    },
                );
                Ok(ProvisionReport {
                    tool_id: req.tool_id.clone(),
                    mode: "browser_copilot_needs_human".to_string(),
                    status,
                    authorize_url: Some(checkpoint_url),
                    pkce_state: Some(session_id),
                    registration_endpoint: None,
                    onboarding_plan: None,
                    notes: vec![human_action_required],
                })
            }
        }
    }

    /// Completes a paused supervised browser co-pilot session after human auth/2FA/approval.
    pub fn complete_browser_copilot(
        &self,
        req: &BrowserCopilotCompleteRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        let sess = self.vault.take_pending_copilot(&req.session_id).ok_or_else(|| {
            ProvisionError::BrowserCopilot("Invalid or expired browser co-pilot session_id".to_string())
        })?;
        let mut status = self.vault.upsert_merge(ConnectorBinding {
            tool_id: sess.tool_id.clone(),
            base_url: req.base_url.clone().or(Some(sess.portal_url)),
            bearer_token: req.bearer_token.clone(),
            client_id: req.client_id.clone(),
            client_secret: req.client_secret.clone(),
            refresh_token: req.refresh_token.clone(),
            token_url: req.token_url.clone(),
            webhook_secret: req.webhook_secret.clone(),
            webhook_id: req.webhook_id.clone(),
            provisioned_via: "browser_copilot".to_string(),
            updated_at_epoch_sec: req.timestamp_sec,
            ..Default::default()
        })?;
        let mut notes = vec!["Completed supervised browser co-pilot onboarding into KMS vault".to_string()];
        if let (Some(wh_reg), Some(cb_url)) = (
            sess.webhook_register_url,
            sess.public_webhook_callback_url,
        ) {
            let wh = self.provision_webhook_auto(&WebhookAutoRequest {
                tool_id: sess.tool_id,
                webhook_register_url: wh_reg,
                callback_url: cb_url,
                style: None,
                events: Vec::new(),
                extra_payload: None,
                timestamp_sec: req.timestamp_sec,
            })?;
            status = wh.status;
            notes.extend(wh.notes);
        }
        Ok(ProvisionReport {
            tool_id: status.tool_id.clone(),
            mode: "browser_copilot".to_string(),
            status,
            authorize_url: None,
            pkce_state: None,
            registration_endpoint: None,
            onboarding_plan: None,
            notes,
        })
    }

    /// **Unified 0/1-Click Auto-Connect:** Plans the shortest onboarding tier for `tool_id` and
    /// executes it directly (local -> RFC7591 DCR -> OAuth Broker PKCE -> AWS STS -> Browser Co-Pilot).
    pub fn provision_connect_auto(
        &self,
        req: &Value,
        now_sec: u64,
    ) -> Result<ProvisionReport, ProvisionError> {
        let tool_id = req
            .get("tool_id")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| ProvisionError::InvalidInput("Missing 'tool_id'".to_string()))?;
        let plan = self.plan_onboarding(tool_id);
        let mut report = match plan.tier {
            OnboardingTier::AlreadyConnected => {
                let status = self
                    .vault
                    .get(tool_id)
                    .map(|b| b.to_status())
                    .ok_or_else(|| ProvisionError::InvalidInput("Missing vault binding".to_string()))?;
                ProvisionReport {
                    tool_id: status.tool_id.clone(),
                    mode: "connect_auto".to_string(),
                    status,
                    authorize_url: None,
                    pkce_state: None,
                    registration_endpoint: None,
                    onboarding_plan: None,
                    notes: vec!["Connector already active in KMS vault".to_string()],
                }
            }
            OnboardingTier::Tier0LocalRuntime => {
                let status = self.vault.upsert_merge(ConnectorBinding {
                    tool_id: tool_id.to_string(),
                    provisioned_via: "tier0_local_runtime".to_string(),
                    updated_at_epoch_sec: now_sec,
                    ..Default::default()
                })?;
                ProvisionReport {
                    tool_id: status.tool_id.clone(),
                    mode: "connect_auto".to_string(),
                    status,
                    authorize_url: None,
                    pkce_state: None,
                    registration_endpoint: None,
                    onboarding_plan: None,
                    notes: vec!["Activated local/infra connector with 0 clicks".to_string()],
                }
            }
            OnboardingTier::Tier0ZeroHumanDcr => {
                let dcr_req: McpDcrRequest = serde_json::from_value(req.clone())
                    .unwrap_or_else(|_| McpDcrRequest {
                        tool_id: tool_id.to_string(),
                        timestamp_sec: now_sec,
                        ..Default::default()
                    });
                self.provision_mcp_dcr(&dcr_req)?
            }
            OnboardingTier::Tier1OAuthBrokerPkce => {
                let mut pkce_req: OAuthPkceStartRequest = serde_json::from_value(req.clone())
                    .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
                if pkce_req.redirect_uri.trim().is_empty() {
                    pkce_req.redirect_uri =
                        "http://127.0.0.1:8080/api/v1/connectors/oauth/callback".to_string();
                }
                self.start_oauth_pkce(&pkce_req)?
            }
            OnboardingTier::Tier1AwsStsSigV4 => {
                let mut sts_req: AwsStsAssumeRoleRequest = serde_json::from_value(req.clone())
                    .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
                if sts_req.timestamp_sec == 0 {
                    sts_req.timestamp_sec = now_sec;
                }
                self.provision_aws_sts(&sts_req)?
            }
            OnboardingTier::Tier2BrowserCopilot => {
                let mut cop_req: BrowserCopilotStartRequest = serde_json::from_value(req.clone())
                    .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
                if cop_req.timestamp_sec == 0 {
                    cop_req.timestamp_sec = now_sec;
                }
                self.start_browser_copilot(&cop_req)?
            }
            OnboardingTier::Tier3ManualCredentials => {
                return Err(ProvisionError::InvalidInput(format!(
                    "Connector '{}' requires explicit base_url/credentials (mode='credentials' or 'browser_copilot_start' with portal_url)",
                    tool_id
                )));
            }
        };
        if report.onboarding_plan.is_none() {
            report.onboarding_plan = Some(plan);
        }
        Ok(report)
    }
}

fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
    let open = format!("<{}>", tag);
    let close = format!("</{}>", tag);
    let start = xml.find(&open)? + open.len();
    let end = xml[start..].find(&close)? + start;
    let val = xml[start..end].trim();
    (!val.is_empty()).then(|| val.to_string())
}

/// Shared JSON provisioning dispatcher reused across HTTP Control Plane, Agent MCP, and CLI
/// so zero-human connector onboarding has a single typed entrypoint.
pub fn dispatch_provision_json(
    vault: Arc<ConnectorVault>,
    req: &Value,
    transport_override: Option<Arc<dyn EgressHttpTransport>>,
    now_sec: u64,
) -> Result<ProvisionReport, ProvisionError> {
    let mode = req
        .get("mode")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            ProvisionError::InvalidInput(
                "Missing 'mode' (expected connect_auto, dcr_rfc7591, webhook_auto, root_anchor, self_hosted, register_oauth_broker, oauth_pkce_start, oauth_pkce_complete, aws_sts_assume_role, browser_copilot_start, browser_copilot_complete, or credentials)".to_string(),
            )
        })?;
    let allow_internal_env = std::env::var("EDSC_ALLOW_PROVISION_INTERNAL_HTTP")
        .is_ok_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let allow_trusted = allow_internal_env
        && req
            .get("allow_trusted_internal")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
    let transport = transport_override
        .unwrap_or_else(|| Arc::new(DnsPinnedCurlTransport::new(allow_trusted)));
    let prov = AutonomousProvisioner::new(Arc::clone(&vault)).with_transport(transport);

    match mode {
        "dcr_rfc7591" => {
            let mut r: McpDcrRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            if r.timestamp_sec == 0 {
                r.timestamp_sec = now_sec;
            }
            prov.provision_mcp_dcr(&r)
        }
        "webhook_auto" => {
            let mut r: WebhookAutoRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            if r.timestamp_sec == 0 {
                r.timestamp_sec = now_sec;
            }
            prov.provision_webhook_auto(&r)
        }
        "root_anchor" => {
            let mut r: RootAnchorProvisionRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            if r.timestamp_sec == 0 {
                r.timestamp_sec = now_sec;
            }
            prov.provision_from_root_anchor(&r)
        }
        "self_hosted" => {
            let mut r: SelfHostedBootstrapRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            if r.timestamp_sec == 0 {
                r.timestamp_sec = now_sec;
            }
            prov.provision_self_hosted(&r)
        }
        "oauth_pkce_start" => {
            let r: OAuthPkceStartRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            prov.start_oauth_pkce(&r)
        }
        "oauth_pkce_complete" => {
            let state = req
                .get("state")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ProvisionError::InvalidInput("Missing 'state'".to_string()))?;
            let code = req
                .get("code")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ProvisionError::InvalidInput("Missing 'code'".to_string()))?;
            prov.complete_oauth_pkce(state, code, now_sec)
        }
        "oauth_broker_register" | "register_oauth_broker" => {
            let mut r: OAuthBrokerRegisterRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            if r.timestamp_sec == 0 {
                r.timestamp_sec = now_sec;
            }
            prov.register_oauth_broker(&r)
        }
        "aws_sts_assume_role" => {
            let mut r: AwsStsAssumeRoleRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            if r.timestamp_sec == 0 {
                r.timestamp_sec = now_sec;
            }
            prov.provision_aws_sts(&r)
        }
        "browser_copilot_start" => {
            let mut r: BrowserCopilotStartRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            if r.timestamp_sec == 0 {
                r.timestamp_sec = now_sec;
            }
            prov.start_browser_copilot(&r)
        }
        "browser_copilot_complete" => {
            let mut r: BrowserCopilotCompleteRequest = serde_json::from_value(req.clone())
                .map_err(|e| ProvisionError::InvalidInput(e.to_string()))?;
            if r.timestamp_sec == 0 {
                r.timestamp_sec = now_sec;
            }
            prov.complete_browser_copilot(&r)
        }
        "connect_auto" => prov.provision_connect_auto(req, now_sec),
        "credentials" => {
            let tool_id = req
                .get("tool_id")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ProvisionError::InvalidInput("Missing 'tool_id'".to_string()))?;
            let scopes = req
                .get("scopes")
                .and_then(|v| v.as_array())
                .map(|arr| {
                    arr.iter()
                        .filter_map(|x| x.as_str().map(str::to_string))
                        .collect()
                })
                .unwrap_or_default();
            let status = vault.upsert_merge(ConnectorBinding {
                tool_id: tool_id.to_string(),
                base_url: req.get("base_url").and_then(|v| v.as_str()).map(str::to_string),
                auth_header: req.get("auth_header").and_then(|v| v.as_str()).map(str::to_string),
                auth_prefix: req.get("auth_prefix").and_then(|v| v.as_str()).map(str::to_string),
                bearer_token: req.get("bearer_token").and_then(|v| v.as_str()).map(str::to_string),
                client_id: req.get("client_id").and_then(|v| v.as_str()).map(str::to_string),
                client_secret: req.get("client_secret").and_then(|v| v.as_str()).map(str::to_string),
                refresh_token: req.get("refresh_token").and_then(|v| v.as_str()).map(str::to_string),
                token_url: req.get("token_url").and_then(|v| v.as_str()).map(str::to_string),
                scopes,
                webhook_secret: req.get("webhook_secret").and_then(|v| v.as_str()).map(str::to_string),
                webhook_id: req.get("webhook_id").and_then(|v| v.as_str()).map(str::to_string),
                aws_access_key_id: req.get("aws_access_key_id").and_then(|v| v.as_str()).map(str::to_string),
                aws_secret_access_key: req.get("aws_secret_access_key").and_then(|v| v.as_str()).map(str::to_string),
                aws_session_token: req.get("aws_session_token").and_then(|v| v.as_str()).map(str::to_string),
                aws_region: req.get("aws_region").and_then(|v| v.as_str()).map(str::to_string),
                aws_service: req.get("aws_service").and_then(|v| v.as_str()).map(str::to_string),
                aws_role_arn: req.get("aws_role_arn").and_then(|v| v.as_str()).map(str::to_string),
                provisioned_via: "credentials".to_string(),
                updated_at_epoch_sec: now_sec,
            })?;
            Ok(ProvisionReport {
                tool_id: status.tool_id.clone(),
                mode: "credentials".to_string(),
                status,
                authorize_url: None,
                pkce_state: None,
                registration_endpoint: None,
                onboarding_plan: None,
                notes: vec!["Saved KMS-encrypted connector credentials".to_string()],
            })
        }
        other => Err(ProvisionError::InvalidInput(format!(
            "Unknown provisioning mode '{}'",
            other
        ))),
    }
}

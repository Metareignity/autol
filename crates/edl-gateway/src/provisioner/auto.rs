#![forbid(unsafe_code)]

use super::types::{
    AutonomousProvisioner, AwsStsAssumeRoleRequest, BrowserCopilotCompleteRequest,
    BrowserCopilotStartRequest, McpDcrRequest, OAuthBrokerRegisterRequest, OAuthPkceStartRequest,
    OnboardingTier, ProvisionError, ProvisionReport, RootAnchorProvisionRequest,
    SelfHostedBootstrapRequest, WebhookAutoRequest,
};
use crate::outbox::{DnsPinnedCurlTransport, EgressHttpTransport};
use crate::vault::{ConnectorBinding, ConnectorVault};
use serde_json::Value;
use std::sync::Arc;

impl AutonomousProvisioner {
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

pub(super) fn extract_xml_tag(xml: &str, tag: &str) -> Option<String> {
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

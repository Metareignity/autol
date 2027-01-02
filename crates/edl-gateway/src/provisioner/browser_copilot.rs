#![forbid(unsafe_code)]

use super::types::{
    AutonomousProvisioner, BrowserCopilotCaptured, BrowserCopilotCompleteRequest,
    BrowserCopilotOutcome, BrowserCopilotStartRequest, ProvisionError, ProvisionReport,
    WebhookAutoRequest,
};
use crate::vault::{ConnectorBinding, ConnectorBindingStatus, PendingBrowserCopilotSession};
use serde_json::{json, Value};
use std::io::Write;
use std::process::{Command, Stdio};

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


impl AutonomousProvisioner {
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

}

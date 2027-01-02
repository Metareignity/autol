#![forbid(unsafe_code)]

use super::types::{
    extract_first_non_empty_str, extract_json_dot_path, AutonomousProvisioner, ProvisionError,
    ProvisionReport, RootAnchorProvisionRequest, SelfHostedBootstrapRequest, WebhookAutoRequest,
};
use crate::vault::ConnectorBinding;
use serde_json::{json, Value};

impl AutonomousProvisioner {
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

}

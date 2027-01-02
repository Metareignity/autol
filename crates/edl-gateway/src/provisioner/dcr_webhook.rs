#![forbid(unsafe_code)]

use super::types::{
    extract_first_non_empty_str, origin_of, AutonomousProvisioner, McpDcrRequest, ProvisionError,
    ProvisionReport, WebhookAutoRequest,
};
use crate::membrane::encode_form_pairs as url_encode_form;
use crate::outbox::resolve_auth_headers_for;
use crate::vault::ConnectorBinding;
use serde_json::{json, Value};

impl AutonomousProvisioner {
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

    pub(super) fn auth_headers_for_tool(&self, tool_id: &str) -> Vec<(String, String)> {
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

}

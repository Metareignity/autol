#![forbid(unsafe_code)]

use super::types::{
    AutonomousProvisioner, OAuthBrokerRegisterRequest, OAuthPkceStartRequest, OnboardingPlan,
    OnboardingTier, ProvisionError, ProvisionReport, WebhookAutoRequest,
};
use crate::membrane::encode_form_pairs as url_encode_form;
use crate::vault::{ConnectorBinding, ConnectorBindingStatus, OAuthBrokerApp, PendingOAuthPkce};
use serde_json::Value;

impl AutonomousProvisioner {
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

}

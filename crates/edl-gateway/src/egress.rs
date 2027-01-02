use crate::manifest::ActuatorBinding;
use edl_assurance::{HumanDecisionCard};
use edl_drivers::{McpAgentDriver};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressDispatchRequest {
    pub transition_id: u32,
    pub target_tool: String,
    pub action: String,
    pub payload: Value,
    pub max_spend_usd: Option<i128>,
    pub actor_name: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressDispatchResult {
    pub transition_id: u32,
    pub target_tool: String,
    pub action: String,
    pub status: String,
    pub outbound_payload: Value,
}

#[derive(Debug, Clone, Copy, Default)]
pub struct EgressDispatcher;


impl EgressDispatcher {
    pub fn dispatch(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, crate::GatewayError> {
        Self::dispatch_inner(req).map_err(crate::GatewayError::Domain)
    }

    fn dispatch_inner(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        match req.target_tool.as_str() {
            "coolify" => Self::dispatch_coolify(req),
            "mcp" => Self::dispatch_mcp(req),
            "woodpecker" => Self::dispatch_woodpecker(req),
            "lago" => Self::dispatch_lago(req),
            "stripe" => Self::dispatch_stripe(req),
            "treasury" => Self::dispatch_treasury(req),
            "chatwoot" => Self::dispatch_chatwoot(req),
            "steward_passkey" => Self::dispatch_steward_passkey(req),
            "email" => Self::dispatch_gtm_email(req),
            "docs" => Self::dispatch_docs_publish(req),
            other => Self::dispatch_generic_connector(req, other),
        }
    }

    /// A required field: the declared payload value, else operator wiring from `env`, else a
    /// refusal. Transports never invent recipients, apps or customers.
    fn required(req: &EgressDispatchRequest, key: &str, env: Option<&str>) -> Result<String, String> {
        req.payload
            .get(key)
            .and_then(|v| v.as_str().map(str::to_string).or_else(|| v.as_u64().map(|n| n.to_string())))
            .filter(|s| !s.trim().is_empty())
            .or_else(|| env.and_then(|e| std::env::var(e).ok()).filter(|s| !s.trim().is_empty()))
            .ok_or_else(|| match env {
                Some(e) => format!("MISSING_EGRESS_FIELD: {} '{key}' needs a declared value or {e}", req.target_tool),
                None => format!("MISSING_EGRESS_FIELD: {} '{key}' needs a declared value", req.target_tool),
            })
    }

    fn validate_https_endpoint(endpoint: &str, allow_internal_coolify: bool) -> Result<(), String> {
        let (_scheme, parsed_host, _port) = crate::outbox::parse_endpoint_origin(endpoint)
            .map_err(|_| format!("SSRF_OR_INSECURE_ENDPOINT_BLOCKED: Endpoint '{}' rejected", endpoint))?;
        if crate::outbox::is_cloud_metadata_or_unspecified_host(&parsed_host)
            || parsed_host == "0.0.0.0"
            || parsed_host == "::"
        {
            return Err(format!(
                "SSRF_OR_INSECURE_ENDPOINT_BLOCKED: Endpoint '{}' rejected",
                endpoint
            ));
        }
        if crate::outbox::is_env_trusted_internal_endpoint(endpoint) {
            return Ok(());
        }

        let lower_ep = endpoint.trim().to_ascii_lowercase();
        let is_safe_scheme = lower_ep.starts_with("https://")
            || (allow_internal_coolify && lower_ep.starts_with("http://coolify.internal"));
        let is_ssrf_target = lower_ep.contains("169.254.")
            || lower_ep.contains("metadata.google.internal")
            || lower_ep.contains("100.100.100.200")
            || lower_ep.contains("0.0.0.0")
            || lower_ep.contains("127.0.0.1")
            || lower_ep.contains("localhost")
            || lower_ep.contains("[::1]")
            || lower_ep.contains("[::]")
            || lower_ep.contains("://10.")
            || lower_ep.contains("://192.168.")
            || (16..=31).any(|o| lower_ep.contains(&format!("://172.{}.", o)))
            || lower_ep.contains("://fc00:")
            || lower_ep.contains("://fd00:")
            || lower_ep.contains("://fe80:");
        if !is_safe_scheme || is_ssrf_target {
            return Err(format!(
                "SSRF_OR_INSECURE_ENDPOINT_BLOCKED: Endpoint '{}' rejected",
                endpoint
            ));
        }
        Ok(())
    }

    fn max_single_payout_usd() -> i128 {
        std::env::var("EDSC_MAX_SINGLE_PAYOUT_USD")
            .ok()
            .and_then(|v| v.trim().parse::<i128>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(100)
    }

    fn resolve_payout_amount_usd(req: &EgressDispatchRequest) -> Result<(i128, i128), String> {
        let cents_opt = req.payload.get("amount_cents").and_then(|v| v.as_i64());
        let usd_opt = req.payload.get("amount_usd").and_then(|v| v.as_i64());

        let (amount_cents, whole_usd) = if let Some(cents) = cents_opt {
            if cents <= 0 {
                return Err(format!("INVALID_PAYOUT_AMOUNT: amount_cents must be positive, got {}", cents));
            }
            let c = cents as i128;
            (c, (c + 99) / 100)
        } else if let Some(usd) = usd_opt {
            if usd <= 0 {
                return Err(format!("INVALID_PAYOUT_AMOUNT: amount_usd must be positive, got {}", usd));
            }
            let u = usd as i128;
            (u * 100, u)
        } else {
            return Err("MISSING_PAYOUT_AMOUNT: Payload must provide positive integer amount_cents or amount_usd".to_string());
        };

        Self::cap_outflow(req, whole_usd)?;
        Ok((amount_cents, whole_usd))
    }

    /// Money leaving the enterprise is bounded by the claim's authorized spend and the
    /// operator's hard ceiling. Charging a customer is income and is not.
    fn cap_outflow(req: &EgressDispatchRequest, whole_usd: i128) -> Result<(), String> {
        if let Some(actor_cap) = req.max_spend_usd {
            if whole_usd > actor_cap {
                return Err(format!(
                    "SPEND_CAP_EXCEEDED: Payout ${} exceeds authorized claim spend ${}",
                    whole_usd, actor_cap
                ));
            }
        }
        let hard_cap = Self::max_single_payout_usd();
        if whole_usd > hard_cap {
            return Err(format!(
                "HARD_PAYOUT_CEILING_EXCEEDED: Payout ${} exceeds EDSC_MAX_SINGLE_PAYOUT_USD (${})",
                whole_usd, hard_cap
            ));
        }
        Ok(())
    }

    /// The amount of a charge to a customer (validated, not capped as spend).
    fn resolve_charge_amount_usd(req: &EgressDispatchRequest) -> Result<(i128, i128), String> {
        let cents = req.payload.get("amount_cents").and_then(|v| v.as_i64());
        let usd = req.payload.get("amount_usd").and_then(|v| v.as_i64());
        match (cents, usd) {
            (Some(c), _) if c > 0 => Ok((c as i128, (c as i128 + 99) / 100)),
            (None, Some(u)) if u > 0 => Ok((u as i128 * 100, u as i128)),
            _ => Err("MISSING_CHARGE_AMOUNT: Payload must provide positive integer amount_cents or amount_usd".to_string()),
        }
    }

    /// Dispatches an actuator based on a declarative ActuatorBinding from SubstrateManifest
    pub fn dispatch_actuator(
        actuator: &ActuatorBinding,
        transition_id: u32,
        context_payload: Value,
    ) -> Result<EgressDispatchResult, crate::GatewayError> {
        Self::dispatch_actuator_inner(actuator, transition_id, context_payload)
            .map_err(crate::GatewayError::Domain)
    }

    fn dispatch_actuator_inner(
        actuator: &ActuatorBinding,
        transition_id: u32,
        context_payload: Value,
    ) -> Result<EgressDispatchResult, String> {
        let auth_token = actuator.auth_token_env.as_ref().and_then(|env| std::env::var(env).ok());

        let payload = serde_json::json!({
            "actuator_name": actuator.name,
            "on_transition": actuator.on_transition,
            "endpoint": actuator.endpoint,
            "method": actuator.method,
            "has_auth_token": auth_token.is_some(),
            "timeout_ms": actuator.timeout_ms,
            "body_template": actuator.body_template,
            "context": context_payload,
            "transition_id": transition_id,
        });

        let target_tool = if actuator.endpoint.contains("coolify") || actuator.name.contains("coolify") {
            "coolify"
        } else if actuator.endpoint.contains("lago") || actuator.name.contains("lago") {
            "lago"
        } else if actuator.endpoint.contains("chatwoot") || actuator.name.contains("chatwoot") {
            "chatwoot"
        } else {
            "generic_rest"
        };

        Ok(EgressDispatchResult {
            transition_id,
            target_tool: target_tool.to_string(),
            action: format!("DISPATCH_{}", actuator.name.to_uppercase()),
            status: "ACTUATOR_DISPATCHED".to_string(),
            outbound_payload: payload,
        })
    }

    fn dispatch_coolify(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let app_uuid = req
            .payload
            .get("app_uuid")
            .and_then(|v| v.as_str())
            .or_else(|| req.payload.get("application_uuid").and_then(|v| v.as_str()))
            .or_else(|| req.payload.get("uuid").and_then(|v| v.as_str()))
            .map(str::to_string)
            .or_else(|| {
                let staging = req.payload.get("environment").and_then(|v| v.as_str()) == Some("staging");
                let key = if staging { "EDSC_COOLIFY_STAGING_APP_UUID" } else { "EDSC_COOLIFY_APP_UUID" };
                std::env::var(key).ok().filter(|s| !s.trim().is_empty())
            })
            .ok_or("MISSING_EGRESS_FIELD: coolify 'app_uuid' needs a declared value or EDSC_COOLIFY_APP_UUID / EDSC_COOLIFY_STAGING_APP_UUID")?;
        if app_uuid.trim().is_empty() {
            return Err("INVALID_APP_UUID: Coolify application UUID cannot be empty".to_string());
        }

        let force_rebuild = req
            .payload
            .get("force_rebuild")
            .or_else(|| req.payload.get("force"))
            .and_then(|v| v.as_bool())
            .unwrap_or(true);
        let endpoint = req
            .payload
            .get("endpoint")
            .or_else(|| req.payload.get("url"))
            .or_else(|| req.payload.get("target_url"))
            .or_else(|| req.payload.get("webhook_url"))
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("EDSC_COOLIFY_DEPLOY_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
            .ok_or("MISSING_EGRESS_FIELD: coolify 'endpoint' needs a declared value or EDSC_COOLIFY_DEPLOY_URL")?;

        Self::validate_https_endpoint(&endpoint, true)?;

        let outbound = serde_json::json!({
            "endpoint": endpoint,
            "method": "POST",
            "uuid": app_uuid,
            "force": force_rebuild,
            "application_uuid": app_uuid,
            "force_rebuild": force_rebuild,
            "trigger": "edl_kernel_fsm_transition",
            "transition_id": req.transition_id,
            "status": "DEPLOYMENT_DISPATCHED",
        });

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "coolify".to_string(),
            action: "DEPLOY_APPLICATION".to_string(),
            status: "COOLIFY_DEPLOYMENT_TRIGGERED".to_string(),
            outbound_payload: outbound,
        })
    }

    fn dispatch_mcp(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let agent_id = req.actor_name.as_deref().unwrap_or("autonomous_agent");
        let spend = req.max_spend_usd.unwrap_or(100);
        let driver = McpAgentDriver::new(agent_id, spend);

        let mut rpc_payload = driver.build_tool_call_payload(&req.action, req.payload.clone());
        if let Some(ep) = req
            .payload
            .get("endpoint")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("EDSC_MCP_RPC_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
        {
            Self::validate_https_endpoint(&ep, false)?;
            if let Some(obj) = rpc_payload.as_object_mut() {
                obj.insert("endpoint".to_string(), Value::String(ep));
                obj.insert("method".to_string(), Value::String("POST".to_string()));
            }
        }

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "mcp".to_string(),
            action: req.action.clone(),
            status: "MCP_TOOL_CALL_DISPATCHED".to_string(),
            outbound_payload: rpc_payload,
        })
    }

    fn resolve_service_endpoint(
        payload: &Value,
        env_key: &str,
        path_suffix: &str,
        default_endpoint: String,
    ) -> Result<String, String> {
        if let Some(ep) = payload.get("endpoint").and_then(|v| v.as_str()) {
            let trimmed = ep.trim();
            if trimmed.starts_with("https://") || trimmed.starts_with("http://") {
                Self::validate_https_endpoint(trimmed, false)?;
                return Ok(trimmed.to_string());
            }
        }
        if let Ok(base) = std::env::var(env_key) {
            let clean_base = base.trim().trim_end_matches('/');
            if !clean_base.is_empty() {
                let full = format!("{}{}", clean_base, path_suffix);
                Self::validate_https_endpoint(&full, false)?;
                return Ok(full);
            }
        }
        Ok(default_endpoint)
    }

    fn dispatch_woodpecker(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let repo = Self::required(req, "repo", Some("EDSC_WOODPECKER_REPO"))?;
        let branch = req.payload.get("branch").and_then(|v| v.as_str()).unwrap_or("staging");
        let endpoint = Self::resolve_service_endpoint(
            &req.payload,
            "EDSC_WOODPECKER_API_URL",
            &format!("/api/repos/{}/pipelines", repo),
            format!("POST /api/repos/{}/pipelines", repo),
        )?;

        let outbound = serde_json::json!({
            "endpoint": endpoint,
            "method": "POST",
            "branch": branch,
            "trigger": "edl_kernel_fsm_transition",
            "transition_id": req.transition_id,
        });

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "woodpecker".to_string(),
            action: "TRIGGER_PIPELINE".to_string(),
            status: "PIPELINE_TRIGGERED".to_string(),
            outbound_payload: outbound,
        })
    }

    fn dispatch_lago(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let customer_id = Self::required(req, "customer_id", None)?;
        let plan_code = Self::required(req, "plan_code", Some("EDSC_LAGO_PLAN_CODE"))?;
        let endpoint = Self::resolve_service_endpoint(
            &req.payload,
            "EDSC_LAGO_API_URL",
            "/api/v1/subscriptions",
            "POST /api/v1/subscriptions".to_string(),
        )?;

        let outbound = serde_json::json!({
            "endpoint": endpoint,
            "method": "POST",
            "customer_id": customer_id,
            "plan_code": plan_code,
            "billing_time": "anniversary",
            "transition_id": req.transition_id,
        });

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "lago".to_string(),
            action: "CREATE_SUBSCRIPTION".to_string(),
            status: "SUBSCRIPTION_PROVISIONED".to_string(),
            outbound_payload: outbound,
        })
    }

    fn dispatch_stripe(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        // Payouts and refunds send money out (capped); invoices and payment intents charge a
        // customer (income).
        let (amount_cents, whole_usd) = match req.action.as_str() {
            "payout" | "create_payout" | "refund" => Self::resolve_payout_amount_usd(req)?,
            _ => Self::resolve_charge_amount_usd(req)?,
        };
        let currency = req
            .payload
            .get("currency")
            .and_then(|v| v.as_str())
            .unwrap_or("usd")
            .to_ascii_lowercase();
        if currency.trim().is_empty() || currency.contains(['\r', '\n']) {
            return Err("INVALID_CURRENCY: Stripe currency cannot be empty".to_string());
        }
        let description = req
            .payload
            .get("description")
            .and_then(|v| v.as_str())
            .unwrap_or("Autonomous billing transition settlement");
        Self::scan_outbound_for_secrets_and_pii(description, "Stripe payload")?;

        let path_suffix = match req.action.as_str() {
            "payout" | "create_payout" => "/v1/payouts",
            "refund" => "/v1/refunds",
            "invoice" | "create_invoice" => "/v1/invoices",
            "checkout" | "checkout_session" | "create_checkout_session" => "/v1/checkout/sessions",
            "payment_link" | "create_payment_link" => "/v1/payment_links",
            _ => "/v1/payment_intents",
        };
        let endpoint = Self::resolve_service_endpoint(
            &req.payload,
            "EDSC_STRIPE_API_URL",
            path_suffix,
            format!("https://api.stripe.com{}", path_suffix),
        )?;
        Self::validate_https_endpoint(&endpoint, false)?;

        let mut outbound = serde_json::json!({
            "endpoint": endpoint,
            "method": "POST",
            "amount_cents": amount_cents,
            "amount_usd": whole_usd,
            "currency": currency,
            "description": description,
            "transition_id": req.transition_id,
        });
        if let Some(cust) = req
            .payload
            .get("customer")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("EDSC_STRIPE_CUSTOMER_ID")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
        {
            outbound["customer"] = Value::String(cust);
        }
        if path_suffix == "/v1/checkout/sessions" {
            let public_base = std::env::var("EDSC_PRODUCT_PUBLIC_URL")
                .ok()
                .map(|s| s.trim().trim_end_matches('/').to_string())
                .filter(|s| !s.is_empty());
            let success_url = req
                .payload
                .get("success_url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    std::env::var("EDSC_STRIPE_SUCCESS_URL")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| public_base.as_ref().map(|b| format!("{b}/?paid=1")));
            if let Some(url) = success_url {
                outbound["success_url"] = Value::String(url);
            }
            let cancel_url = req
                .payload
                .get("cancel_url")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .or_else(|| {
                    std::env::var("EDSC_STRIPE_CANCEL_URL")
                        .ok()
                        .map(|s| s.trim().to_string())
                        .filter(|s| !s.is_empty())
                })
                .or_else(|| public_base.as_ref().map(|b| format!("{b}/?canceled=1")));
            if let Some(url) = cancel_url {
                outbound["cancel_url"] = Value::String(url);
            }
        }

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "stripe".to_string(),
            action: req.action.to_ascii_uppercase(),
            status: "STRIPE_DISPATCH_QUEUED".to_string(),
            outbound_payload: outbound,
        })
    }

    fn dispatch_treasury(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let (amount_cents, whole_usd) = Self::resolve_payout_amount_usd(req)?;
        let recipient = Self::required(req, "recipient", Some("EDSC_DEFAULT_PAYOUT_RECIPIENT")).unwrap_or_default();
        let recipient = recipient.trim();
        if recipient.is_empty() || recipient.contains(['\r', '\n']) {
            return Err("INVALID_PAYOUT_RECIPIENT: Treasury disbursement requires non-empty recipient".to_string());
        }
        let purpose = req
            .payload
            .get("purpose")
            .and_then(|v| v.as_str())
            .unwrap_or("Ratified disbursement");
        Self::scan_outbound_for_secrets_and_pii(purpose, "Treasury disbursement")?;

        let endpoint = req
            .payload
            .get("endpoint")
            .and_then(|v| v.as_str())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                std::env::var("EDSC_TREASURY_PAYOUT_URL")
                    .ok()
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
            })
            .ok_or_else(|| {
                "MISSING_TREASURY_PAYOUT_URL: Real treasury disbursements require EDSC_TREASURY_PAYOUT_URL or https:// endpoint".to_string()
            })?;
        Self::validate_https_endpoint(&endpoint, false)?;

        let outbound = serde_json::json!({
            "endpoint": endpoint,
            "method": "POST",
            "recipient": recipient,
            "purpose": purpose,
            "amount_cents": amount_cents,
            "amount_usd": whole_usd,
            "transition_id": req.transition_id,
            "status": "TREASURY_PAYOUT_QUEUED",
        });

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "treasury".to_string(),
            action: "DISBURSE_CAPPED_PAYOUT".to_string(),
            status: "TREASURY_PAYOUT_QUEUED".to_string(),
            outbound_payload: outbound,
        })
    }

    fn dispatch_chatwoot(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let conversation_id: u64 = Self::required(req, "conversation_id", None)?
            .parse()
            .map_err(|_| "INVALID_CONVERSATION_ID: Chatwoot conversation_id must be a number".to_string())?;
        if conversation_id == 0 {
            return Err("INVALID_CONVERSATION_ID: Chatwoot conversation_id must be > 0".to_string());
        }
        let message = req
            .payload
            .get("message")
            .or_else(|| req.payload.get("content"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if message.trim().is_empty() {
            return Err("EMPTY_OUTBOUND_MESSAGE: Chatwoot message cannot be empty".to_string());
        }

        Self::scan_outbound_for_secrets_and_pii(message, "Chatwoot message")?;
        let account_id = std::env::var("EDSC_CHATWOOT_ACCOUNT_ID")
            .ok()
            .filter(|s| !s.trim().is_empty())
            .ok_or("MISSING_EGRESS_FIELD: chatwoot needs EDSC_CHATWOOT_ACCOUNT_ID")?;
        let suffix = format!(
            "/api/v1/accounts/{}/conversations/{}/messages",
            account_id.trim(),
            conversation_id
        );
        let endpoint = Self::resolve_service_endpoint(
            &req.payload,
            "EDSC_CHATWOOT_API_URL",
            &suffix,
            format!("POST {}", suffix),
        )?;

        let outbound = serde_json::json!({
            "endpoint": endpoint,
            "method": "POST",
            "content": message,
            "message_type": "outgoing",
            "transition_id": req.transition_id,
        });

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "chatwoot".to_string(),
            action: "SEND_MESSAGE".to_string(),
            status: "MESSAGE_POSTED".to_string(),
            outbound_payload: outbound,
        })
    }

    fn dispatch_steward_passkey(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let card_id = format!("steward-esc-{}", req.transition_id);
        let spend = req.max_spend_usd.unwrap_or(0);
        let card = HumanDecisionCard::with_nonce_and_ttl(&card_id, spend, false, 1, Some(3600.0));

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "steward_passkey".to_string(),
            action: "REQUEST_DUAL_CONTROL_SIGNATURE".to_string(),
            status: "PASSKEY_DECISION_CARD_EMITTED".to_string(),
            outbound_payload: serde_json::to_value(&card).unwrap_or_default(),
        })
    }

    fn dispatch_gtm_email(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let to = Self::required(req, "to", Some("EDSC_EMAIL_DEFAULT_TO")).unwrap_or_default();
        let to = to.as_str();
        if to.contains('\r') || to.contains('\n') || !to.contains('@') || to.trim().is_empty() {
            return Err("INVALID_RECIPIENT_EMAIL: Outbound email requires valid recipient".to_string());
        }
        let unsub = Self::required(req, "unsubscribe_url", Some("EDSC_UNSUBSCRIBE_URL")).unwrap_or_default();
        let unsub = unsub.as_str();
        if unsub.trim().is_empty() || !unsub.starts_with("https://") {
            return Err("CAN_SPAM_VIOLATION: Outbound GTM campaign must include https:// unsubscribe_url".to_string());
        }
        let body = req
            .payload
            .get("body")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if body.trim().is_empty() {
            return Err("EMPTY_CAMPAIGN_BODY: Outbound email body cannot be empty".to_string());
        }
        Self::scan_outbound_for_secrets_and_pii(body, "Campaign body")?;

        let mut outbound = serde_json::json!({
            "to": to,
            "unsubscribe_url": unsub,
            "body": body,
            "transition_id": req.transition_id,
        });
        if let Some(ep) = req
            .payload
            .get("endpoint")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("EDSC_EMAIL_API_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
        {
            Self::validate_https_endpoint(&ep, false)?;
            outbound["endpoint"] = Value::String(ep);
            outbound["method"] = Value::String("POST".to_string());
        }
        if let Ok(from_addr) = std::env::var("EDSC_EMAIL_FROM") {
            if !from_addr.trim().is_empty() {
                outbound["from"] = Value::String(from_addr);
            }
        }

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "email".to_string(),
            action: "SEND_GTM_CAMPAIGN".to_string(),
            status: "CAMPAIGN_DISPATCHED".to_string(),
            outbound_payload: outbound,
        })
    }

    fn dispatch_docs_publish(req: &EgressDispatchRequest) -> Result<EgressDispatchResult, String> {
        let slug = req
            .payload
            .get("slug")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if slug.contains('\r') || slug.contains('\n') || slug.trim().is_empty() {
            return Err("INVALID_DOCS_SLUG: Public docs slug cannot be empty or contain newlines".to_string());
        }
        let markdown = req
            .payload
            .get("content")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        if markdown.trim().is_empty() {
            return Err("EMPTY_DOCS_CONTENT: Public docs content cannot be empty".to_string());
        }
        Self::scan_outbound_for_secrets_and_pii(markdown, "Public docs")?;

        let mut outbound = serde_json::json!({
            "slug": slug,
            "content": markdown,
            "transition_id": req.transition_id,
        });
        if let Some(ep) = req
            .payload
            .get("endpoint")
            .and_then(|v| v.as_str())
            .map(str::to_string)
            .or_else(|| {
                std::env::var("EDSC_DOCS_PUBLISH_URL")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
            })
        {
            Self::validate_https_endpoint(&ep, false)?;
            outbound["endpoint"] = Value::String(ep);
            outbound["method"] = Value::String("POST".to_string());
        }

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: "docs".to_string(),
            action: "PUBLISH_PUBLIC_DOCS".to_string(),
            status: "DOCS_PUBLISHED".to_string(),
            outbound_payload: outbound,
        })
    }

    /// Dispatches any custom `@egress #S<X> -> <tool> "<action>" { ... }` without hardcoding the
    /// tool in Rust: endpoint comes from payload (`endpoint`/`url`/`webhook_url`) or environment
    /// (`EDSC_CONNECTOR_<TOOL>_URL`, `EDSC_<TOOL>_API_URL`, `EDSC_<TOOL>_WEBHOOK_URL`), subject to
    /// SSRF and secret-exfiltration guards.
    fn dispatch_generic_connector(
        req: &EgressDispatchRequest,
        tool: &str,
    ) -> Result<EgressDispatchResult, String> {
        let valid_tool = !tool.is_empty()
            && tool.len() <= 64
            && tool
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !valid_tool {
            return Err(format!("UNSUPPORTED_EGRESS_TOOL: '{}'", tool));
        }

        let upper = tool.to_ascii_uppercase();
        let vault_arc = crate::vault::global_connector_vault();
        let effective_override_owned =
            crate::connectors::resolve_connector_base_url_override(tool, vault_arc.as_deref());
        let effective_override = effective_override_owned.as_deref();
        let explicit_endpoint = ["endpoint", "url", "webhook_url"]
            .iter()
            .find_map(|k| req.payload.get(*k).and_then(|v| v.as_str()))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let (endpoint, catalog_method) = if let Some(ref ep) = explicit_endpoint {
            (ep.clone(), None)
        } else if let Some((url, meth)) = crate::connectors::ConnectorCatalog::global()
            .resolve_request_target(tool, &req.action, &req.payload, effective_override)
        {
            (url, Some(meth))
        } else if let Some(ep) = effective_override {
            (ep.to_string(), None)
        } else {
            return Err(format!(
                "MISSING_CONNECTOR_URL: @egress '{}' requires payload 'endpoint'/'url' or EDSC_CONNECTOR_{}_URL / EDSC_{}_API_URL / ConnectorVault binding",
                tool, upper, upper
            ));
        };

        let is_explicit_override = explicit_endpoint.is_some() || effective_override.is_some();
        crate::connectors::validate_outbound_url(tool, &endpoint, is_explicit_override)?;
        Self::validate_https_endpoint(&endpoint, false)?;

        fn scan_value_strings(v: &Value, ch: &str) -> Result<(), String> {
            match v {
                Value::String(s) => EgressDispatcher::scan_outbound_for_secrets_and_pii(s, ch),
                Value::Array(arr) => arr.iter().try_for_each(|x| scan_value_strings(x, ch)),
                Value::Object(map) => map.values().try_for_each(|x| scan_value_strings(x, ch)),
                _ => Ok(()),
            }
        }
        let channel = format!("connector:{}", tool);
        scan_value_strings(&req.payload, &channel)?;

        let method = req
            .payload
            .get("method")
            .and_then(|v| v.as_str())
            .map(|m| m.trim().to_ascii_uppercase())
            .filter(|m| matches!(m.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE"))
            .or(catalog_method)
            .unwrap_or_else(|| "POST".to_string());

        let mut outbound = serde_json::Map::new();
        outbound.insert("endpoint".to_string(), Value::String(endpoint));
        outbound.insert("method".to_string(), Value::String(method));
        outbound.insert("tool".to_string(), Value::String(tool.to_string()));
        outbound.insert("action".to_string(), Value::String(req.action.clone()));
        outbound.insert(
            "transition_id".to_string(),
            Value::Number(serde_json::Number::from(req.transition_id)),
        );
        if let Some(ref actor) = req.actor_name {
            outbound.insert("actor".to_string(), Value::String(actor.clone()));
        }
        if let Some(obj) = req.payload.as_object() {
            for (k, v) in obj {
                if !matches!(k.as_str(), "endpoint" | "url" | "webhook_url" | "method") {
                    outbound.insert(k.clone(), v.clone());
                }
            }
        }

        Ok(EgressDispatchResult {
            transition_id: req.transition_id,
            target_tool: tool.to_string(),
            action: req.action.to_ascii_uppercase(),
            status: "CONNECTOR_DISPATCH_QUEUED".to_string(),
            outbound_payload: Value::Object(outbound),
        })
    }

    fn scan_outbound_for_secrets_and_pii(text: &str, channel: &str) -> Result<(), String> {
        let stripped: String = text
            .chars()
            .filter(|c| !matches!(c, '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{FEFF}'))
            .collect();
        let markers = [
            "sk_live_",
            "sk_test_",
            "ghp_",
            "glpat-",
            "AKIA",
            "xoxb-",
            "eyJhbGciOi",
            "-----BEGIN PRIVATE KEY-----",
            "-----BEGIN RSA PRIVATE KEY-----",
            "SSN ",
            "ssn:",
            // Base64-encoded prefixes for sk_live_, ghp_, AKIA, -----BEGIN
            "c2tfbGl2ZV8",
            "Z2hwXw",
            "QUtJQQ",
            "LS0tLS1CRUdJTi",
        ];
        for marker in markers {
            if text.contains(marker) || stripped.contains(marker) {
                return Err(format!(
                    "OUTBOUND_SECRET_EXFILTRATION_BLOCKED: {} contains forbidden secret/PII marker '{}'",
                    channel, marker
                ));
            }
        }
        Ok(())
    }
}

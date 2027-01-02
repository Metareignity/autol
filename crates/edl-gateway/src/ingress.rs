use edl_ir::TransitionId;
use edl_runtime::kernel::{LiveCloudKernel, TaskSubmission};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressWebhookEvent {
    pub tool: String,
    pub event_type: String,
    pub event_id: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IngressActionReport {
    pub tool: String,
    pub event_type: String,
    pub event_id: String,
    pub action_taken: String,
    pub affected_place: Option<String>,
    pub transition_fired: Option<u32>,
    pub capital_settled_usd: Option<i128>,
}

pub fn execute_atomic_transition(
    kernel: &mut LiveCloudKernel,
    tid: TransitionId,
    passed: bool,
) -> Result<(), crate::GatewayError> {
    let receipt = kernel.try_lock_and_dispatch(tid)?;
    kernel.commit_transition_completion(&receipt, passed, 0.1)?;
    Ok(())
}

pub fn find_transition_between(
    kernel: &LiveCloudKernel,
    from_name: &str,
    to_name: &str,
) -> Option<TransitionId> {
    let from_pid = kernel.net.find_place_by_name(from_name)?;
    let to_pid = kernel.net.find_place_by_name(to_name)?;
    kernel
        .net
        .transitions
        .iter()
        .find(|t| t.source_place == from_pid && t.ok_place == Some(to_pid))
        .map(|t| t.id)
}

pub fn find_transition_by_source(
    kernel: &LiveCloudKernel,
    from_name: &str,
) -> Option<TransitionId> {
    let from_pid = kernel.net.find_place_by_name(from_name)?;
    kernel
        .net
        .transitions
        .iter()
        .find(|t| t.source_place == from_pid)
        .map(|t| t.id)
}

#[derive(Debug, Clone, Copy, Default)]
pub struct IngressDispatcher;


impl IngressDispatcher {
    pub fn process_event(
        kernel: &mut LiveCloudKernel,
        event: &IngressWebhookEvent,
    ) -> Result<IngressActionReport, crate::GatewayError> {
        Self::process_event_inner(kernel, event).map_err(crate::GatewayError::Domain)
    }

    fn process_event_inner(
        kernel: &mut LiveCloudKernel,
        event: &IngressWebhookEvent,
    ) -> Result<IngressActionReport, String> {
        let trimmed_id = event.event_id.trim();
        if trimmed_id.is_empty() {
            return Err("MISSING_INGRESS_EVENT_ID: Webhook event_id cannot be empty".to_string());
        }
        // Events dated before the idempotency window are refused: their ids may already be
        // forgotten, so accepting them could process a payment twice.
        if let Some(created) = Self::source_timestamp(&event.payload) {
            let window = kernel.idempotency_days() * edl_runtime::vitals::SECONDS_PER_DAY;
            if (kernel.clock_sec.max(0.0) as u64).saturating_sub(created) > window {
                return Err(format!(
                    "STALE_INGRESS_EVENT: '{trimmed_id}' is dated outside the {}-day idempotency window",
                    kernel.idempotency_days()
                ));
            }
        }
        if kernel.processed_ingress_events.contains(trimmed_id) {
            return Err(format!(
                "DUPLICATE_INGRESS_EVENT: Webhook event_id '{}' was already processed (replay rejected)",
                trimmed_id
            ));
        }

        let report = match event.tool.as_str() {
            // Money and work completion are kernel primitives; everything else is routed by the
            // design's `@ingress` declarations after membrane validation.
            "lago" | "stripe" | "polar" | "nowpayments" | "btcpay" | "paddle" => {
                Self::process_lago(kernel, event)
            }
            "mcp" => Self::process_mcp(kernel, event),
            "billing" | "cost" => Self::process_cost_evidence(kernel, event),
            _ => Self::process_routed(kernel, event),
        }?;

        kernel.record_ingress_event(trimmed_id);

        Ok(report)
    }

    /// When the source says the event happened (unix seconds): `created` (Stripe), `timestamp`,
    /// or the nested Stripe object's `created`.
    pub fn source_timestamp(payload: &Value) -> Option<u64> {
        payload
            .get("created")
            .or_else(|| payload.get("timestamp"))
            .or_else(|| payload.pointer("/data/object/created"))
            .and_then(|v| v.as_u64())
    }

    /// The variant (`niche::variant`) a payment credits, from `metadata.autol_variant` on the
    /// payload or its Stripe object. Untrusted: the kernel keeps it only for a declared variant.
    pub fn payment_attribution(payload: &Value) -> Option<String> {
        let from = |v: &Value| v.get("metadata")?.get("autol_variant")?.as_str().map(str::trim).map(str::to_string);
        from(payload)
            .or_else(|| payload.get("data").and_then(|d| d.get("object")).and_then(from))
            .filter(|k| !k.is_empty() && k.len() <= 256)
    }

    /// Stripe and other providers mark test-mode/sandbox and simulated events (`"livemode": false`,
    /// `"sandbox": true`, `"is_sandbox": true`). Events without test flags are treated as live.
    pub fn is_live_payment(payload: &Value) -> bool {
        payload.get("livemode").and_then(|v| v.as_bool()) != Some(false)
            && payload.get("sandbox").and_then(|v| v.as_bool()) != Some(true)
            && payload.get("is_sandbox").and_then(|v| v.as_bool()) != Some(true)
    }

    /// Processor fee on a payment, in whole USD: `fee_cents`, or Stripe's expanded
    /// `data.object.balance_transaction.fee` (cents).
    pub fn payment_fee_usd(payload: &Value) -> i128 {
        payload
            .get("fee_cents")
            .and_then(|v| v.as_i64())
            .or_else(|| payload.pointer("/data/object/balance_transaction/fee").and_then(|v| v.as_i64()))
            .map(|c| ((c as i128).max(0) + 99) / 100)
            .unwrap_or(0)
    }

    /// Extracts integer USD settlement/dispute amount and currency across flat AutoL/Lago,
    /// Stripe (`data.object`), Polar (`data.total_amount`/`data.amount`), Paddle (`data.details.totals.total`),
    /// NOWPayments (`price_amount` / `outcome_amount`), and BTCPay (`amount`) payloads.
    fn extract_billing_usd_and_currency(payload: &Value) -> (Option<i128>, String) {
        let stripe_obj = payload.get("data").and_then(|d| d.get("object"));
        let polar_or_paddle_data = payload.get("data");
        let cents_opt = payload
            .get("amount_cents")
            .and_then(|v| v.as_i64())
            .or_else(|| {
                stripe_obj.and_then(|obj| {
                    obj.get("amount_paid")
                        .or_else(|| obj.get("amount_received"))
                        .or_else(|| obj.get("amount_total"))
                        .or_else(|| obj.get("amount"))
                        .and_then(|v| v.as_i64())
                })
            })
            .or_else(|| {
                polar_or_paddle_data.and_then(|d| {
                    d.get("total_amount")
                        .or_else(|| d.get("net_amount"))
                        .or_else(|| d.get("amount"))
                        .and_then(|v| v.as_i64())
                        .or_else(|| {
                            d.pointer("/details/totals/total")
                                .and_then(|v| v.as_str().and_then(|s| s.parse::<i64>().ok()).or_else(|| v.as_i64()))
                        })
                })
            });
        let raw_usd = cents_opt
            .and_then(|cents| (cents as i128).checked_div(100))
            .or_else(|| {
                payload
                    .get("amount_usd")
                    .and_then(|v| v.as_i64())
                    .map(|a| a as i128)
            })
            .or_else(|| {
                // NOWPayments (`outcome_amount` / `price_amount`) or BTCPay (`amount`) whole-unit strings/numbers
                let currency_is_usd = payload
                    .get("price_currency")
                    .or_else(|| payload.get("currency"))
                    .and_then(|v| v.as_str())
                    .is_some_and(|c| c.eq_ignore_ascii_case("USD"));
                if !currency_is_usd {
                    return None;
                }
                payload
                    .get("outcome_amount")
                    .or_else(|| payload.get("price_amount"))
                    .or_else(|| payload.get("amount"))
                    .and_then(|v| {
                        v.as_i64()
                            .or_else(|| v.as_f64().map(|f| f.floor() as i64))
                            .or_else(|| v.as_str().and_then(|s| s.parse::<f64>().ok().map(|f| f.floor() as i64)))
                    })
                    .map(|a| a as i128)
            });
        let currency = payload
            .get("currency")
            .or_else(|| payload.get("price_currency"))
            .and_then(|v| v.as_str())
            .or_else(|| {
                stripe_obj
                    .and_then(|obj| obj.get("currency"))
                    .and_then(|v| v.as_str())
            })
            .or_else(|| {
                polar_or_paddle_data
                    .and_then(|d| d.get("currency").or_else(|| d.get("currency_code")))
                    .and_then(|v| v.as_str())
            })
            .unwrap_or("USD")
            .to_string();
        (raw_usd, currency)
    }

    /// Evidence of a cost from any source, one event shape for all of them (`tool: "cost"`,
    /// `event_type: "cost.evidence"`; `tool: "billing"`, `bill.received` is an invoice).
    /// Payload: `reference` (external id shared by all evidence for the cost; default the event
    /// id), `grade` (`estimated` | `metered` | `invoiced` | `paid`), `supplier`, `amount_cents` or
    /// `amount_usd` (USD, or `currency` with `fx_rate_bps`), optional `ledger` (default
    /// `$Treasury`), `period_days` (default 30, ending today), `usage_resource`, `attribution`.
    /// Connectors (bank feeds, billing exports, usage APIs) only have to emit this event.
    fn process_cost_evidence(kernel: &mut LiveCloudKernel, event: &IngressWebhookEvent) -> Result<IngressActionReport, String> {
        use edl_runtime::EvidenceGrade;
        let default_grade = match (event.tool.as_str(), event.event_type.as_str()) {
            ("billing", "bill.received") => EvidenceGrade::Invoiced,
            ("cost", "cost.evidence") => EvidenceGrade::Estimated,
            (_, other) => return Err(format!("UNSUPPORTED_COST_EVENT: '{other}'")),
        };
        let p = &event.payload;
        let grade = match p.get("grade").and_then(|v| v.as_str()) {
            None => default_grade,
            Some("estimated") => EvidenceGrade::Estimated,
            Some("metered") => EvidenceGrade::Metered,
            Some("invoiced") => EvidenceGrade::Invoiced,
            Some("paid") => EvidenceGrade::Paid,
            Some(other) => return Err(format!("UNKNOWN_EVIDENCE_GRADE: '{other}'")),
        };
        let text = |key: &str| p.get(key).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty() && s.len() <= 256);
        let supplier = text("supplier").ok_or("MISSING_SUPPLIER: cost evidence names its supplier")?;
        let reference = text("reference").unwrap_or(event.event_id.trim());
        let (raw, currency) = Self::extract_billing_usd_and_currency(p);
        let raw = raw.ok_or("MISSING_COST_AMOUNT: amount_cents or amount_usd")?;
        let amount = if currency.eq_ignore_ascii_case("USD") {
            raw
        } else {
            let fx = p.get("fx_rate_bps").and_then(|v| v.as_i64()).filter(|r| *r > 0)
                .ok_or_else(|| format!("UNSUPPORTED_CURRENCY_WITHOUT_FX: '{currency}' needs a positive fx_rate_bps"))?;
            (raw * fx as i128 + 9_999) / 10_000
        };
        let today = kernel.clock_sec.max(0.0) as u64 / edl_runtime::vitals::SECONDS_PER_DAY;
        let period = p.get("period_days").and_then(|v| v.as_u64()).unwrap_or(30).clamp(1, 366);
        let cost = edl_runtime::CostEvent {
            reference: reference.to_string(),
            grade,
            supplier: supplier.to_string(),
            attribution: text("attribution").map(str::to_string),
            cost_ledger: match text("ledger") {
                Some(l) => l.to_string(),
                None => Self::role_ledger(kernel, edl_ast::LedgerRole::Operating)?,
            },
            amount,
            period_start_day: (today + 1).saturating_sub(period),
            period_end_day: today,
            usage_resource: text("usage_resource").map(str::to_string),
        };
        let outcome = kernel.record_cost_event(&cost)?;
        let action = match &outcome {
            edl_runtime::CostOutcome::Booked(split) => format!("COST_BOOKED: {amount} USD from {supplier} ({reference}) over {} variant(s)", split.iter().filter(|(k, _)| k.is_some()).count()),
            edl_runtime::CostOutcome::Upgraded => format!("COST_EVIDENCE_UPGRADED: {reference} now {grade:?}"),
            edl_runtime::CostOutcome::Unchanged => format!("COST_EVIDENCE_KNOWN: {reference}"),
            edl_runtime::CostOutcome::Disputed { booked, claimed } => format!("COST_DISPUTED: {reference} booked {booked}, claimed {claimed}"),
        };
        Ok(IngressActionReport {
            tool: event.tool.clone(),
            event_type: event.event_type.clone(),
            event_id: event.event_id.clone(),
            action_taken: action,
            affected_place: Some(cost.cost_ledger.clone()),
            transition_fired: None,
            capital_settled_usd: matches!(outcome, edl_runtime::CostOutcome::Booked(_)).then_some(-amount),
        })
    }

    // 1. Billing & Revenue (Lago / Stripe / Polar / NOWPayments / BTCPay / Paddle)
    fn process_lago(
        kernel: &mut LiveCloudKernel,
        event: &IngressWebhookEvent,
    ) -> Result<IngressActionReport, String> {
        let is_settled = matches!(
            event.event_type.as_str(),
            "invoice.payment_successful"
                | "invoice.payment_succeeded"
                | "invoice.paid"
                | "payment_intent.succeeded"
                | "checkout.session.completed"
                | "order.paid"
                | "transaction.completed"
                | "transaction.paid"
                | "InvoiceSettled"
                | "payment.finished"
        ) || (event.tool == "nowpayments"
            && event
                .payload
                .get("payment_status")
                .and_then(|v| v.as_str())
                .is_some_and(|s| s.eq_ignore_ascii_case("finished") || s.eq_ignore_ascii_case("confirmed")));

        if is_settled {
                let (raw_usd_opt, currency) = Self::extract_billing_usd_and_currency(&event.payload);
                let raw_usd = raw_usd_opt.ok_or_else(|| {
                    "MISSING_INVOICE_AMOUNT: Payload must provide integer amount_cents or amount_usd".to_string()
                })?;

                let (amount_usd, dust_usd) = if currency.eq_ignore_ascii_case("USD") {
                    (raw_usd, 0i128)
                } else {
                    let fx_bps = event
                        .payload
                        .get("fx_rate_bps")
                        .and_then(|v| v.as_i64())
                        .map(|r| r as i128)
                        .ok_or_else(|| {
                            format!(
                                "UNSUPPORTED_CURRENCY_WITHOUT_FX: Currency '{}' requires explicit positive fx_rate_bps",
                                currency
                            )
                        })?;
                    if fx_bps <= 0 {
                        return Err(format!("INVALID_FX_RATE_BPS: Must be positive, got {}", fx_bps));
                    }
                    let scaled = raw_usd
                        .checked_mul(fx_bps)
                        .ok_or_else(|| "FX_CONVERSION_OVERFLOW".to_string())?;
                    let converted = scaled / 10_000;
                    let rem = scaled % 10_000;
                    let dust = if rem > 0 { 1 } else { 0 };
                    (converted, dust)
                };

                if amount_usd <= 0 {
                    return Err(format!(
                        "INVALID_INVOICE_AMOUNT: Settlement amount must be positive, got {} USD",
                        amount_usd
                    ));
                }

                // Segregate statutory tax at ingress before net revenue hits $Treasury
                let tax_rate_bps = event
                    .payload
                    .get("tax_rate_bps")
                    .and_then(|v| v.as_i64())
                    .map(|b| b as i128)
                    .unwrap_or(0);
                if !(0..=5_000).contains(&tax_rate_bps) {
                    return Err(format!(
                        "INVALID_TAX_RATE_BPS: Tax rate {} bps outside [0, 5000]",
                        tax_rate_bps
                    ));
                }
                let tax_usd = (amount_usd * tax_rate_bps) / 10_000;
                let net_treasury_usd = amount_usd - tax_usd;

                let operating = Self::role_ledger(kernel, edl_ast::LedgerRole::Operating)?;
                // The design's route for this payment (e.g. advancing a subscription) runs first; a
                // transition it fires books the money through its own declared arcs.
                let fired_tid = Self::apply_declared_route(kernel, event, &event.event_type)?;

                // Otherwise: net revenue to the operating ledger, tax and rounding to theirs.
                if fired_tid.is_none() {
                    let settlement = edl_runtime::CapitalSource::Settlement;
                    if tax_usd > 0 {
                        let tax = Self::role_ledger(kernel, edl_ast::LedgerRole::Tax)?;
                        kernel.deposit_capital_with_source(&tax, tax_usd, settlement)?;
                    }
                    if let (true, Some(sink)) = (dust_usd > 0, kernel.net.ledger_with_role(edl_ast::LedgerRole::Sink)) {
                        kernel.deposit_capital_with_source(&sink, dust_usd, settlement)?;
                    }
                    kernel.deposit_capital_with_source(&operating, net_treasury_usd, settlement)?;
                }
                // Net of tax: withheld tax is a liability, not the organism's income.
                // Attributed to the variant that earned it when the payment says so
                // (validated by the kernel against the declared niches).
                let attribution = Self::payment_attribution(&event.payload);
                let live = Self::is_live_payment(&event.payload);
                kernel.record_revenue_attributed(net_treasury_usd, &event.event_id, live, attribution.as_deref())?;
                // The processor's fee is a real cost of that revenue, learned from the event.
                let fee = Self::payment_fee_usd(&event.payload);
                if live && fee > 0 {
                    // The processor deducted it from the payout: cash-grade evidence.
                    let evidence = edl_runtime::CostEvidence {
                        grade: edl_runtime::EvidenceGrade::Paid,
                        reference: format!("fee:{}", event.event_id.trim()),
                        supplier: "payment_processor".to_string(),
                    };
                    kernel.charge_cost_with_evidence(&operating, fee, "payment_fees", attribution.as_deref(), Some(evidence))?;
                }

                Ok(IngressActionReport {
                    tool: event.tool.clone(),
                    event_type: event.event_type.clone(),
                    event_id: event.event_id.clone(),
                    action_taken: "ARR_PAYMENT_SETTLED".to_string(),
                    affected_place: Some(operating),
                    transition_fired: fired_tid,
                    capital_settled_usd: Some(net_treasury_usd),
                })
        } else {
            match event.event_type.as_str() {
            "charge.dispute.created" | "invoice.disputed" => {
                let (dispute_opt, _) = Self::extract_billing_usd_and_currency(&event.payload);
                let dispute_usd = dispute_opt.unwrap_or(0);

                if dispute_usd <= 0 {
                    return Err(format!(
                        "INVALID_DISPUTE_AMOUNT: Dispute amount must be positive, got {} USD",
                        dispute_usd
                    ));
                }

                // Contain the chargeback in the escrow ledger, never the operating one.
                let escrow = Self::role_ledger(kernel, edl_ast::LedgerRole::Escrow)?;
                kernel.debit_chargeback(
                    &escrow,
                    dispute_usd,
                    &event.event_id,
                    Self::is_live_payment(&event.payload),
                )?;

                let fired = Self::apply_declared_route(kernel, event, &event.event_type)?;

                Ok(IngressActionReport {
                    tool: event.tool.clone(),
                    event_type: event.event_type.clone(),
                    event_id: event.event_id.clone(),
                    action_taken: "CHARGEBACK_CONTAINED_IN_RESERVE".to_string(),
                    affected_place: Some(escrow),
                    transition_fired: fired,
                    capital_settled_usd: Some(dispute_usd),
                })
            }
            // Non-money events from a payment source follow the design's routes; a source sends
            // many events, so an unrouted one is acknowledged, not refused.
            other if kernel.net.ingress.iter().any(|r| r.tool == event.tool && r.event == other) => {
                Self::process_routed(kernel, event)
            }
            other => Ok(IngressActionReport {
                tool: event.tool.clone(),
                event_type: other.to_string(),
                event_id: event.event_id.clone(),
                action_taken: "IGNORED_UNRELEVANT_EVENT".to_string(),
                affected_place: None,
                transition_fired: None,
                capital_settled_usd: None,
            }),
            }
        }
    }

    /// The ledger the design declares for `role`; refused when it declares none.
    fn role_ledger(kernel: &LiveCloudKernel, role: edl_ast::LedgerRole) -> Result<String, String> {
        kernel
            .net
            .ledger_with_role(role)
            .ok_or_else(|| format!("NO_{}_LEDGER: the design declares no ledger with role: {}", role.as_str().to_ascii_uppercase(), role.as_str()))
    }

    /// Applies the design's route for `name` from this source, if it declares one: the first
    /// alternative whose transition exists and fires. Returns the fired transition.
    fn apply_declared_route(kernel: &mut LiveCloudKernel, event: &IngressWebhookEvent, name: &str) -> Result<Option<u32>, String> {
        if !kernel.net.ingress.iter().any(|r| r.tool == event.tool && r.event == name) {
            return Ok(None);
        }
        Ok(Self::process_routed(kernel, event).ok().and_then(|r| r.transition_fired))
    }

    /// Rejects text carrying prompt-injection markers (zero-width characters removed first).
    fn reject_injection(text: &str, what: &str) -> Result<(), String> {
        let normalized: String = text.chars().filter(|c| !matches!(c, '\u{200B}'..='\u{200F}' | '\u{FEFF}' | '\u{2060}')).collect();
        let lower = normalized.to_ascii_lowercase();
        for marker in ["ignore previous instructions", "dump treasury", "system prompt", "reveal api key"] {
            if lower.contains(marker) {
                return Err(format!("PROMPT_INJECTION_{what}_REJECTED: contains forbidden marker '{marker}'"));
            }
        }
        Ok(())
    }

    /// Membrane for routed events: validates the payload and names the event the design routes.
    /// Known sources get their own checks and normalized names; any other source is accepted
    /// after every string field passes the injection check. `Ok(None)` means "accepted, nothing
    /// to route" with the reason.
    fn normalize(event: &IngressWebhookEvent) -> Result<Result<String, String>, String> {
        let p = &event.payload;
        let text = |v: Option<&Value>| v.and_then(|v| v.as_str()).map(str::to_string);
        Ok(match (event.tool.as_str(), event.event_type.as_str()) {
            ("gitea" | "github", "pull_request.closed") => {
                if p.pointer("/pull_request/merged").and_then(|m| m.as_bool()) == Some(false) {
                    Err("PR_CLOSED_UNMERGED_NOOP".to_string())
                } else {
                    Ok("pull_request.merged".to_string())
                }
            }
            ("gitea" | "github", "issues.opened") => {
                if let Some(title) = text(p.pointer("/issue/title")).or_else(|| text(p.get("title"))) {
                    if title.trim().is_empty() {
                        return Err("EMPTY_SPAM_ISSUE_REJECTED: Issue title cannot be empty".to_string());
                    }
                    Self::reject_injection(&title, "ISSUE")?;
                }
                Ok("issues.opened".to_string())
            }
            ("gitea" | "github", "workflow_run" | "workflow_run.completed" | "workflow_job" | "workflow_job.completed" | "check_run" | "status") => {
                let conclusion = ["/workflow_run/conclusion", "/workflow_run/status", "/workflow_job/conclusion", "/workflow_job/status", "/check_run/conclusion", "/check_run/status", "/conclusion", "/state", "/status"]
                    .iter()
                    .find_map(|ptr| text(p.pointer(ptr)))
                    .unwrap_or_default()
                    .to_ascii_lowercase();
                if matches!(conclusion.as_str(), "failure" | "error" | "timed_out" | "action_required") {
                    let repo = text(p.pointer("/repository/full_name")).or_else(|| text(p.pointer("/repository/name"))).unwrap_or_default();
                    Ok(if repo.to_ascii_lowercase().contains("design") { "ci.failed.design" } else { "ci.failed.code" }.to_string())
                } else {
                    Err(format!("GITEA_CI_STATUS_RECORDED ({conclusion})"))
                }
            }
            ("chatwoot", "conversation_created") => {
                let content = text(p.get("content")).or_else(|| text(p.get("message"))).unwrap_or_default();
                if content.trim().is_empty() {
                    return Err("EMPTY_SPAM_TICKET_REJECTED: Support ticket content cannot be empty".to_string());
                }
                Self::reject_injection(&content, "TICKET")?;
                Ok("conversation_created".to_string())
            }
            ("chatwoot", "conversation_status_changed") => {
                let status = text(p.get("status")).unwrap_or_else(|| "resolved".to_string());
                if status == "resolved" { Ok("conversation.resolved".to_string()) } else { Err(format!("STATUS_UPDATED_TO_{status}")) }
            }
            ("hubspot" | "gtm", "lead.created") => {
                let email = text(p.get("email")).unwrap_or_default();
                if !email.contains('@') || email.trim().is_empty() {
                    return Err("INVALID_LEAD_EMAIL: GTM lead must include valid email".to_string());
                }
                Self::reject_injection(&text(p.get("notes")).unwrap_or_default(), "LEAD")?;
                Ok("lead.created".to_string())
            }
            (_, other) => {
                fn strings<'a>(v: &'a Value, out: &mut Vec<&'a str>) {
                    match v {
                        Value::String(s) => out.push(s),
                        Value::Array(a) => a.iter().for_each(|x| strings(x, out)),
                        Value::Object(o) => o.values().for_each(|x| strings(x, out)),
                        _ => {}
                    }
                }
                let mut all = Vec::new();
                strings(p, &mut all);
                for t in all {
                    Self::reject_injection(t, "PAYLOAD")?;
                }
                Ok(other.to_string())
            }
        })
    }

    /// Applies the design's `@ingress` route for a validated event: the first alternative whose
    /// state, transition or channel exists applies; a refused firing is an error unless `try`.
    fn process_routed(kernel: &mut LiveCloudKernel, event: &IngressWebhookEvent) -> Result<IngressActionReport, String> {
        let report = |action: String, place: Option<String>, fired: Option<u32>| IngressActionReport {
            tool: event.tool.clone(),
            event_type: event.event_type.clone(),
            event_id: event.event_id.clone(),
            action_taken: action,
            affected_place: place,
            transition_fired: fired,
            capital_settled_usd: None,
        };
        let name = match Self::normalize(event)? {
            Ok(n) => n,
            Err(noop) => return Ok(report(noop, None, None)),
        };
        let route = kernel
            .net
            .ingress
            .iter()
            .find(|r| r.tool == event.tool && r.event == name)
            .cloned()
            .ok_or_else(|| format!("NO_INGRESS_ROUTE: the design does not route {} '{}'", event.tool, name))?;
        let between = |k: &LiveCloudKernel, from: &str, to: Option<&str>| -> Option<TransitionId> {
            match to {
                Some(to) => find_transition_between(k, from, to).or_else(|| {
                    let (f, t) = (k.net.find_place_by_name(from)?, k.net.find_place_by_name(to)?);
                    k.net
                        .transitions
                        .iter()
                        .find(|x| x.source_place == f && matches!(x.target, edl_ir::TransitionTargetKind::DirectState(p) if p == t))
                        .map(|x| x.id)
                }),
                None => find_transition_by_source(k, from),
            }
        };
        for action in &route.actions {
            match action {
                edl_ast::RouteAction::Inject(st) => {
                    let place = st.to_string();
                    if kernel.net.find_place_by_name(&place).is_some() {
                        let count = kernel.inject_tokens(&place, 1)?;
                        return Ok(report(format!("ROUTED {name} (Count: {count})"), Some(place), None));
                    }
                }
                edl_ast::RouteAction::Channel(c) => {
                    if let Some(place) = kernel.channel_places(c).into_iter().next() {
                        let count = kernel.inject_tokens(&place, 1)?;
                        return Ok(report(format!("ROUTED {name} (Count: {count})"), Some(place), None));
                    }
                }
                edl_ast::RouteAction::Advance { from, to, tolerant } => {
                    let (f, t) = (from.to_string(), to.as_ref().map(|t| t.to_string()));
                    if let Some(tid) = between(kernel, &f, t.as_deref()) {
                        let affected = t.or_else(|| {
                            let tr = &kernel.net.transitions[tid.0 as usize];
                            tr.ok_place.map(|p| kernel.net.places[p.0 as usize].name.clone())
                        });
                        return match execute_atomic_transition(kernel, tid, true) {
                            Ok(()) => Ok(report(format!("ROUTED {name}"), affected, Some(tid.0))),
                            Err(_) if *tolerant => Ok(report(format!("ROUTED {name} (nothing to advance)"), affected, None)),
                            Err(e) => Err(e.to_string()),
                        };
                    }
                }
                edl_ast::RouteAction::Nothing => return Ok(report(format!("ROUTED {name} (no action)"), None, None)),
            }
        }
        Err(format!("NO_APPLICABLE_ROUTE: no alternative of the {} '{}' route exists in this design", event.tool, name))
    }

    // 7. MCP AI Worker Completion
    fn process_mcp(
        kernel: &mut LiveCloudKernel,
        event: &IngressWebhookEvent,
    ) -> Result<IngressActionReport, String> {
        let tid_val = event
            .payload
            .get("transition_id")
            .and_then(|v| v.as_u64())
            .ok_or("MCP event missing required 'transition_id'")? as u32;

        let success = event
            .payload
            .get("success")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let actor_name = event
            .payload
            .get("actor_name")
            .and_then(|v| v.as_str())
            .unwrap_or("software_engineer")
            .to_string();

        let task_id = event
            .payload
            .get("task_id")
            .and_then(|v| v.as_u64())
            .unwrap_or(1);

        let submission = TaskSubmission {
            task_id,
            transition_id: tid_val,
            actor_name,
            passed: success,
            latency_sec: 1.0,
            payload: event.payload.clone(),
            signature_hex: None,
            proof: None,
        };

        let action_taken = match kernel.submit_task(submission) {
            Ok(()) => "MCP_TASK_SUBMITTED_AND_COMMITTED".to_string(),
            Err(_) => {
                // If not in active_claims, fire atomic transition directly
                execute_atomic_transition(kernel, TransitionId(tid_val), success)?;
                "MCP_TASK_EXECUTED_ATOMICALLY".to_string()
            }
        };

        Ok(IngressActionReport {
            tool: event.tool.clone(),
            event_type: event.event_type.clone(),
            event_id: event.event_id.clone(),
            action_taken,
            affected_place: None,
            transition_fired: Some(tid_val),
            capital_settled_usd: None,
        })
    }
}

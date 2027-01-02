#![forbid(unsafe_code)]

use super::dns_curl::{
    compute_retry_backoff_sec, is_retryable_status, CIRCUIT_COOLDOWN_SEC,
    CIRCUIT_FAILURE_THRESHOLD,
};
use super::transport::{
    execute_with_oauth_retry, is_proxy_endpoint, EgressHttpTransport, HttpDispatchCtx,
    OutboxStatus,
};
use crate::egress::EgressDispatchResult;
use crate::membrane::hex_encode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, RwLock};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OutboxEntry {
    pub entry_id: String,
    pub transition_id: u32,
    pub target_tool: String,
    pub endpoint: String,
    pub method: String,
    pub body: Value,
    pub attempts: u32,
    pub max_attempts: u32,
    pub next_retry_at_sec: f64,
    pub status: OutboxStatus,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutboxDrainReport {
    pub attempted: usize,
    pub succeeded: usize,
    pub rescheduled: usize,
    pub dead_lettered: usize,
    #[serde(default)]
    pub skipped_circuit_open: usize,
}

#[derive(Debug, Clone, Default)]
struct CircuitState {
    consecutive_failures: u32,
    open_until_sec: f64,
}

/// Crash-safe, WAL-backed transactional outbox for external SaaS side effects with per-tool
/// circuit breaking, deterministic jittered backoff, and permanent-4xx dead-lettering.
#[derive(Debug, Default)]
pub struct TransactionalOutbox {
    entries: RwLock<HashMap<String, OutboxEntry>>,
    order: RwLock<VecDeque<String>>,
    wal_path: RwLock<Option<PathBuf>>,
    wal_file: Mutex<Option<std::fs::File>>,
    circuits: RwLock<HashMap<String, CircuitState>>,
}

fn percent_encode_form(input: &str) -> String {
    crate::membrane::percent_encode_rfc3986(input, true, true)
}

fn format_outbox_entry_id(
    transition_id: u32,
    target_tool: &str,
    action: &str,
    scrubbed_payload: &str,
    nonce_bits: Option<u64>,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(transition_id.to_le_bytes());
    hasher.update(b"|");
    hasher.update(target_tool.as_bytes());
    hasher.update(b"|");
    hasher.update(action.as_bytes());
    hasher.update(b"|");
    if let Some(bits) = nonce_bits {
        hasher.update(bits.to_le_bytes());
        hasher.update(b"|");
    }
    hasher.update(scrubbed_payload.as_bytes());
    format!(
        "outbox-{}-{}-{}-{}",
        transition_id,
        target_tool,
        action,
        &hex_encode(&hasher.finalize())[..16]
    )
}

fn prepare_outbox_wire_request(entry: &OutboxEntry) -> (&'static str, Vec<u8>) {
    let ep_lower = entry.endpoint.to_ascii_lowercase();
    if entry.target_tool.eq_ignore_ascii_case("stripe") && ep_lower.contains("api.stripe.com/v1/")
    {
        let mut pairs = Vec::new();
        let is_checkout = ep_lower.ends_with("/v1/checkout/sessions");
        if is_checkout {
            pairs.push("mode=payment".to_string());
            if let Some(currency) = entry.body.get("currency").and_then(|v| v.as_str()) {
                pairs.push(format!(
                    "line_items%5B0%5D%5Bprice_data%5D%5Bcurrency%5D={}",
                    percent_encode_form(currency)
                ));
            }
            if let Some(cents) = entry.body.get("amount_cents").and_then(|v| v.as_i64()) {
                pairs.push(format!(
                    "line_items%5B0%5D%5Bprice_data%5D%5Bunit_amount%5D={}",
                    cents
                ));
            }
            let product_name = entry
                .body
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("AutoL Subscription");
            pairs.push(format!(
                "line_items%5B0%5D%5Bprice_data%5D%5Bproduct_data%5D%5Bname%5D={}",
                percent_encode_form(product_name)
            ));
            pairs.push("line_items%5B0%5D%5Bquantity%5D=1".to_string());
            if let Some(cust) = entry.body.get("customer").and_then(|v| v.as_str()) {
                pairs.push(format!("customer={}", percent_encode_form(cust)));
            }
            if let Some(s_url) = entry.body.get("success_url").and_then(|v| v.as_str()) {
                pairs.push(format!("success_url={}", percent_encode_form(s_url)));
            }
            if let Some(c_url) = entry.body.get("cancel_url").and_then(|v| v.as_str()) {
                pairs.push(format!("cancel_url={}", percent_encode_form(c_url)));
            }
            if let Some(tid) = entry.body.get("transition_id").and_then(|v| v.as_u64()) {
                pairs.push(format!("metadata%5Btransition_id%5D={}", tid));
            }
            return (
                "application/x-www-form-urlencoded",
                pairs.join("&").into_bytes(),
            );
        }
        let is_invoices = ep_lower.ends_with("/v1/invoices");
        if !is_invoices {
            if let Some(cents) = entry.body.get("amount_cents").and_then(|v| v.as_i64()) {
                pairs.push(format!("amount={}", cents));
            }
        }
        if !ep_lower.ends_with("/v1/refunds") {
            if let Some(currency) = entry.body.get("currency").and_then(|v| v.as_str()) {
                pairs.push(format!("currency={}", percent_encode_form(currency)));
            }
        }
        if let Some(cust) = entry.body.get("customer").and_then(|v| v.as_str()) {
            pairs.push(format!("customer={}", percent_encode_form(cust)));
        }
        if let Some(desc) = entry.body.get("description").and_then(|v| v.as_str()) {
            pairs.push(format!("description={}", percent_encode_form(desc)));
        }
        if let Some(tid) = entry.body.get("transition_id").and_then(|v| v.as_u64()) {
            pairs.push(format!("metadata%5Btransition_id%5D={}", tid));
        }
        return (
            "application/x-www-form-urlencoded",
            pairs.join("&").into_bytes(),
        );
    }

    if entry.target_tool.eq_ignore_ascii_case("email") {
        let to = entry.body.get("to").and_then(|v| v.as_str()).unwrap_or("");
        let from = entry
            .body
            .get("from")
            .and_then(|v| v.as_str())
            .unwrap_or("autol@localhost");
        let text = entry
            .body
            .get("body")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let unsub = entry
            .body
            .get("unsubscribe_url")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let subject = format!("AutoL Notification (Transition #{})", entry.transition_id);

        if ep_lower.ends_with("/api/v1/send") {
            let mailpit_body = serde_json::json!({
                "From": { "Email": from },
                "To": [{ "Email": to }],
                "Subject": subject,
                "Text": text,
                "Headers": { "List-Unsubscribe": unsub }
            });
            return (
                "application/json",
                serde_json::to_vec(&mailpit_body).unwrap_or_default(),
            );
        }
        if ep_lower.contains("api.resend.com/emails") {
            let resend_body = serde_json::json!({
                "from": from,
                "to": [to],
                "subject": subject,
                "text": text,
                "headers": { "List-Unsubscribe": unsub }
            });
            return (
                "application/json",
                serde_json::to_vec(&resend_body).unwrap_or_default(),
            );
        }
    }

    let mut clean_body = entry.body.clone();
    if let Some(obj) = clean_body.as_object_mut() {
        obj.remove("endpoint");
        obj.remove("method");
    }
    let bytes = serde_json::to_vec(&clean_body).unwrap_or_default();
    ("application/json", bytes)
}

impl TransactionalOutbox {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_persistence<P: AsRef<Path>>(path: P) -> Result<Self, String> {
        let p = path.as_ref().to_path_buf();
        let mut map = HashMap::new();
        let mut ord = VecDeque::new();
        if p.exists() {
            let file = std::fs::File::open(&p)
                .map_err(|e| format!("Failed to open outbox WAL: {}", e))?;
            for line in BufReader::new(file).lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(entry) = serde_json::from_str::<OutboxEntry>(trimmed) {
                    if !map.contains_key(&entry.entry_id) {
                        ord.push_back(entry.entry_id.clone());
                    }
                    map.insert(entry.entry_id.clone(), entry);
                }
            }
        }
        if let Some(parent) = p.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let fh = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&p)
            .map_err(|e| format!("Failed to open outbox WAL for append: {}", e))?;
        Ok(Self {
            entries: RwLock::new(map),
            order: RwLock::new(ord),
            wal_path: RwLock::new(Some(p)),
            wal_file: Mutex::new(Some(fh)),
            circuits: RwLock::new(HashMap::new()),
        })
    }

    pub fn enqueue_dispatch(
        &self,
        res: &EgressDispatchResult,
        now_sec: f64,
        max_attempts: u32,
    ) -> Result<OutboxEntry, crate::GatewayError> {
        self.enqueue_dispatch_inner(res, now_sec, max_attempts).map_err(crate::GatewayError::Domain)
    }

    fn enqueue_dispatch_inner(
        &self,
        res: &EgressDispatchResult,
        now_sec: f64,
        max_attempts: u32,
    ) -> Result<OutboxEntry, String> {
        let scrubbed_body_str = edl_compliance::redact_luhn_pans(&res.outbound_payload.to_string());
        let safe_body: Value = serde_json::from_str(&scrubbed_body_str)
            .unwrap_or_else(|_| res.outbound_payload.clone());
        let entry_id = format_outbox_entry_id(
            res.transition_id,
            &res.target_tool,
            &res.action,
            &scrubbed_body_str,
            None,
        );
        let mut map = self.entries.write().map_err(|e| e.to_string())?;
        if let Some(existing) = map.get(&entry_id) {
            return Ok(existing.clone());
        }

        let endpoint = res
            .outbound_payload
            .get("endpoint")
            .and_then(|v| v.as_str())
            .filter(|s| s.starts_with("https://") || s.starts_with("http://"))
            .unwrap_or("https://api.enterprise.internal/v1/dispatch")
            .to_string();
        let method = res
            .outbound_payload
            .get("method")
            .and_then(|v| v.as_str())
            .unwrap_or("POST")
            .to_string();

        let entry = OutboxEntry {
            entry_id: entry_id.clone(),
            transition_id: res.transition_id,
            target_tool: res.target_tool.clone(),
            endpoint,
            method,
            body: safe_body,
            attempts: 0,
            max_attempts: max_attempts.max(1),
            next_retry_at_sec: now_sec,
            status: OutboxStatus::Pending,
            last_error: None,
        };

        self.append_wal(&entry)?;
        map.insert(entry_id.clone(), entry.clone());
        if let Ok(mut ord) = self.order.write() {
            ord.push_back(entry_id);
        }
        Ok(entry)
    }

    /// Records an append-only WAL receipt for synchronous non-HTTP egress executions
    /// (`McpMultiplexer` tools, container, CLI, Kubernetes, package runner) so every outbound
    /// action stays visible and durable in `outbox.wal`.
    #[allow(clippy::too_many_arguments)]
    pub fn record_execution_receipt(
        &self,
        transition_id: u32,
        target_tool: &str,
        action: &str,
        protocol: &str,
        payload: &Value,
        now_sec: f64,
        error: Option<&str>,
    ) -> Result<OutboxEntry, crate::GatewayError> {
        self.record_execution_receipt_inner(transition_id, target_tool, action, protocol, payload, now_sec, error)
            .map_err(crate::GatewayError::Domain)
    }

    #[allow(clippy::too_many_arguments)]
    fn record_execution_receipt_inner(
        &self,
        transition_id: u32,
        target_tool: &str,
        action: &str,
        protocol: &str,
        payload: &Value,
        now_sec: f64,
        error: Option<&str>,
    ) -> Result<OutboxEntry, String> {
        let scrubbed_str = edl_compliance::redact_luhn_pans(&payload.to_string());
        let safe_body: Value = serde_json::from_str(&scrubbed_str).unwrap_or_else(|_| payload.clone());
        let entry_id = format_outbox_entry_id(
            transition_id,
            target_tool,
            action,
            &scrubbed_str,
            Some(now_sec.to_bits()),
        );
        let entry = OutboxEntry {
            entry_id: entry_id.clone(),
            transition_id,
            target_tool: target_tool.to_string(),
            endpoint: format!("{}://{}", protocol, target_tool),
            method: action.to_string(),
            body: safe_body,
            attempts: 1,
            max_attempts: 1,
            next_retry_at_sec: now_sec,
            status: if error.is_some() {
                OutboxStatus::DeadLettered
            } else {
                OutboxStatus::Dispatched
            },
            last_error: error.map(str::to_string),
        };
        self.append_wal(&entry)?;
        let mut map = self.entries.write().map_err(|e| e.to_string())?;
        if !map.contains_key(&entry_id) {
            if let Ok(mut ord) = self.order.write() {
                ord.push_back(entry_id.clone());
            }
        }
        map.insert(entry_id, entry.clone());
        Ok(entry)
    }

    pub fn drain_ready(
        &self,
        transport: &dyn EgressHttpTransport,
        now_sec: f64,
    ) -> Result<OutboxDrainReport, crate::GatewayError> {
        self.drain_ready_inner(transport, now_sec).map_err(crate::GatewayError::Domain)
    }

    fn drain_ready_inner(
        &self,
        transport: &dyn EgressHttpTransport,
        now_sec: f64,
    ) -> Result<OutboxDrainReport, String> {
        let ready_ids: Vec<String> = {
            let map = self.entries.read().map_err(|e| e.to_string())?;
            let ord = self.order.read().map_err(|e| e.to_string())?;
            ord.iter()
                .filter(|id| {
                    map.get(*id)
                        .map(|e| e.status == OutboxStatus::Pending && now_sec >= e.next_retry_at_sec)
                        .unwrap_or(false)
                })
                .cloned()
                .collect()
        };

        let mut report = OutboxDrainReport::default();
        for id in ready_ids {
            let mut entry = {
                let map = self.entries.read().map_err(|e| e.to_string())?;
                match map.get(&id) {
                    Some(e) => e.clone(),
                    None => continue,
                }
            };
            // Per-endpoint circuit breaker (deterministic clock): skip while open.
            let tool_key = entry.target_tool.to_ascii_lowercase();
            let circuit_open = self
                .circuits
                .read()
                .ok()
                .and_then(|c| c.get(&tool_key).map(|s| now_sec < s.open_until_sec))
                .unwrap_or(false);
            if circuit_open {
                report.skipped_circuit_open += 1;
                continue;
            }
            report.attempted += 1;
            if entry.endpoint == "https://api.enterprise.internal/v1/dispatch" {
                entry.attempts += 1;
                entry.status = OutboxStatus::DeadLettered;
                entry.last_error = Some("MISSING_EGRESS_ENDPOINT".to_string());
                report.dead_lettered += 1;
                self.append_wal(&entry)?;
                if let Ok(mut map) = self.entries.write() {
                    map.insert(entry.entry_id.clone(), entry);
                }
                continue;
            }
            let (content_type, body_bytes) = prepare_outbox_wire_request(&entry);
            let base_headers = vec![
                ("Content-Type".to_string(), content_type.to_string()),
                ("Idempotency-Key".to_string(), entry.entry_id.clone()),
            ];
            let sig_epoch = if now_sec >= 1_000_000_000.0 {
                now_sec as u64
            } else {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0)
            };
            let vault_arc = crate::vault::global_connector_vault();
            let catalog = crate::connectors::ConnectorCatalog::global();
            let catalog_def = catalog.get(&entry.target_tool);
            let ctx = HttpDispatchCtx {
                tool_id: &entry.target_tool,
                is_proxy: is_proxy_endpoint(&entry.endpoint),
                timeout_ms: 5_000,
                epoch_sec: sig_epoch,
                vault: vault_arc.as_deref(),
                catalog,
                def: catalog_def.as_deref(),
            };
            let exec_res = execute_with_oauth_retry(
                transport,
                &ctx,
                &entry.endpoint,
                &entry.method,
                &base_headers,
                &body_bytes,
            );

            match exec_res {
                Ok(resp) if (200..300).contains(&resp.status_code) => {
                    entry.attempts += 1;
                    entry.status = OutboxStatus::Dispatched;
                    entry.last_error = None;
                    report.succeeded += 1;
                    if let Ok(mut circuits) = self.circuits.write() {
                        circuits.remove(&tool_key);
                    }
                }
                Ok(resp) => {
                    entry.attempts += 1;
                    entry.last_error = Some(format!("HTTP_{}", resp.status_code));
                    if !is_retryable_status(resp.status_code) || entry.attempts >= entry.max_attempts
                    {
                        entry.status = OutboxStatus::DeadLettered;
                        report.dead_lettered += 1;
                    } else {
                        let backoff = compute_retry_backoff_sec(&entry.entry_id, entry.attempts);
                        entry.next_retry_at_sec = now_sec + backoff;
                        report.rescheduled += 1;
                    }
                    if is_retryable_status(resp.status_code) {
                        if let Ok(mut circuits) = self.circuits.write() {
                            let state = circuits.entry(tool_key.clone()).or_default();
                            state.consecutive_failures += 1;
                            if state.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD {
                                state.open_until_sec = now_sec + CIRCUIT_COOLDOWN_SEC;
                            }
                        }
                    }
                }
                Err(e) => {
                    entry.attempts += 1;
                    entry.last_error = Some(e);
                    if entry.attempts >= entry.max_attempts {
                        entry.status = OutboxStatus::DeadLettered;
                        report.dead_lettered += 1;
                    } else {
                        let backoff = compute_retry_backoff_sec(&entry.entry_id, entry.attempts);
                        entry.next_retry_at_sec = now_sec + backoff;
                        report.rescheduled += 1;
                    }
                    if let Ok(mut circuits) = self.circuits.write() {
                        let state = circuits.entry(tool_key.clone()).or_default();
                        state.consecutive_failures += 1;
                        if state.consecutive_failures >= CIRCUIT_FAILURE_THRESHOLD {
                            state.open_until_sec = now_sec + CIRCUIT_COOLDOWN_SEC;
                        }
                    }
                }
            }

            self.append_wal(&entry)?;
            if let Ok(mut map) = self.entries.write() {
                map.insert(entry.entry_id.clone(), entry);
            }
        }

        Ok(report)
    }

    pub fn list_entries(&self) -> Vec<OutboxEntry> {
        self.entries
            .read()
            .map(|m| m.values().cloned().collect())
            .unwrap_or_default()
    }

    pub fn wal_path(&self) -> Option<PathBuf> {
        self.wal_path.read().ok().and_then(|g| g.clone())
    }

    /// Idempotently applies a replicated outbox WAL line received from Raft consensus.
    pub fn apply_replicated_line(&self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        let Ok(entry) = serde_json::from_str::<OutboxEntry>(trimmed) else {
            return false;
        };
        if let Ok(mut map) = self.entries.write() {
            if !map.contains_key(&entry.entry_id) {
                if let Ok(mut ord) = self.order.write() {
                    ord.push_back(entry.entry_id.clone());
                }
            }
            map.insert(entry.entry_id.clone(), entry.clone());
        }
        let _ = self.append_wal(&entry);
        true
    }

    fn append_wal(&self, entry: &OutboxEntry) -> Result<(), String> {
        let mut fh_guard = self
            .wal_file
            .lock()
            .map_err(|e| format!("OUTBOX_WAL_LOCK_FAILED: {}", e))?;
        if fh_guard.is_none() {
            if let Ok(path_guard) = self.wal_path.read() {
                if let Some(ref p) = *path_guard {
                    if let Some(parent) = p.parent() {
                        if !parent.as_os_str().is_empty() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                    }
                    let file = OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(p)
                        .map_err(|e| format!("OUTBOX_WAL_WRITE_FAILED: {}", e))?;
                    *fh_guard = Some(file);
                }
            }
        }
        if let Some(ref mut file) = *fh_guard {
            let line = serde_json::to_string(entry).map_err(|e| e.to_string())?;
            writeln!(file, "{}", line).map_err(|e| e.to_string())?;
            file.sync_data()
                .map_err(|e| format!("OUTBOX_WAL_FSYNC_FAILED: {}", e))?;
        }
        Ok(())
    }
}


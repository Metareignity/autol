use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static SPAN_COUNTER: AtomicU64 = AtomicU64::new(1);

fn next_nonzero_id() -> u64 {
    loop {
        let id = SPAN_COUNTER.fetch_add(1, Ordering::Relaxed);
        if id != 0 {
            return id;
        }
    }
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_all_zero(s: &str) -> bool {
    s.bytes().all(|b| b == b'0')
}

/// W3C Distributed Trace Context representation (`traceparent`).
/// Format: `version(00)-trace_id(32 lowercase hex)-parent_id(16 lowercase hex)-trace_flags(02 lowercase hex)`
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct W3cTraceContext {
    pub version: String,
    pub trace_id: String,
    pub parent_id: String,
    pub trace_flags: String,
}

impl W3cTraceContext {
    /// Generates a new root trace context using counter and wall-clock timestamp.
    pub fn new_root(seed: u64) -> Self {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let count = next_nonzero_id();
        let trace_id = format!("{:016x}{:016x}", seed.wrapping_add(ts), count);
        let parent_id = format!("{:016x}", count);

        Self {
            version: "00".to_string(),
            trace_id,
            parent_id,
            trace_flags: "01".to_string(), // sampled
        }
    }

    /// Parses an incoming W3C `traceparent` HTTP / RPC header strictly per W3C Trace Context Level 1.
    ///
    /// Rejects non-lowercase hex, version `ff`, all-zero `trace-id`, all-zero `parent-id`,
    /// malformed field lengths, and extra fields on version `00`.
    pub fn parse(header: &str) -> Option<Self> {
        let trimmed = header.trim();
        let parts: Vec<&str> = trimmed.split('-').collect();
        if parts.len() < 4 {
            return None;
        }
        let version = parts[0];
        let trace_id = parts[1];
        let parent_id = parts[2];
        let trace_flags = parts[3];

        if version.len() != 2 || !is_lower_hex(version) || version == "ff" {
            return None;
        }
        // Version 00 forbids trailing extra fields (W3C Trace Context Section 3.2.2).
        if version == "00" && parts.len() != 4 {
            return None;
        }
        if trace_id.len() != 32 || !is_lower_hex(trace_id) || is_all_zero(trace_id) {
            return None;
        }
        if parent_id.len() != 16 || !is_lower_hex(parent_id) || is_all_zero(parent_id) {
            return None;
        }
        if trace_flags.len() != 2 || !is_lower_hex(trace_flags) {
            return None;
        }

        Some(Self {
            version: version.to_string(),
            trace_id: trace_id.to_string(),
            parent_id: parent_id.to_string(),
            trace_flags: trace_flags.to_string(),
        })
    }

    /// Returns `true` if the `sampled` bit (`0x01`) is set in `trace_flags`.
    pub fn is_sampled(&self) -> bool {
        u8::from_str_radix(&self.trace_flags, 16)
            .map(|b| (b & 0x01) != 0)
            .unwrap_or(false)
    }

    /// Formats as the canonical W3C `traceparent` header string.
    pub fn to_traceparent(&self) -> String {
        format!(
            "{}-{}-{}-{}",
            self.version, self.trace_id, self.parent_id, self.trace_flags
        )
    }

    /// Spawns a child trace context with a newly allocated non-zero span ID.
    pub fn create_child_context(&self) -> Self {
        let next_id = next_nonzero_id();
        Self {
            version: self.version.clone(),
            trace_id: self.trace_id.clone(),
            parent_id: format!("{:016x}", next_id),
            trace_flags: self.trace_flags.clone(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SpanStatus {
    Ok,
    Error,
}

/// An OpenTelemetry (OTel) Distributed Trace Span.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Span {
    pub name: String,
    pub trace_id: String,
    pub span_id: String,
    pub parent_span_id: Option<String>,
    pub start_time_unix_nano: u64,
    pub end_time_unix_nano: Option<u64>,
    pub attributes: BTreeMap<String, String>,
    pub status: SpanStatus,
}

impl Span {
    /// Starts a new Span from a W3C trace context.
    pub fn start(name: &str, ctx: &W3cTraceContext, parent_span: Option<&str>) -> Self {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);

        Self {
            name: name.to_string(),
            trace_id: ctx.trace_id.clone(),
            span_id: ctx.parent_id.clone(),
            parent_span_id: parent_span.map(|s| s.to_string()),
            start_time_unix_nano: now_ns,
            end_time_unix_nano: None,
            attributes: BTreeMap::new(),
            status: SpanStatus::Ok,
        }
    }

    /// Sets a span attribute.
    pub fn set_attribute(&mut self, key: &str, value: &str) {
        self.attributes.insert(key.to_string(), value.to_string());
    }

    /// Ends the span, enforcing `end_time_unix_nano >= start_time_unix_nano`.
    pub fn finish(&mut self, status: SpanStatus) {
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        self.end_time_unix_nano = Some(now_ns.max(self.start_time_unix_nano));
        self.status = status;
    }
}

/// Bounded drop-oldest span batch buffer modeled after OpenTelemetry SDK's `BatchSpanProcessor`.
#[derive(Debug, Clone)]
pub struct SpanBuffer {
    max_capacity: usize,
    spans: VecDeque<Span>,
    dropped_spans: u64,
}

impl Default for SpanBuffer {
    fn default() -> Self {
        Self::new(2048)
    }
}

impl SpanBuffer {
    pub fn new(max_capacity: usize) -> Self {
        Self {
            max_capacity: max_capacity.max(1),
            spans: VecDeque::new(),
            dropped_spans: 0,
        }
    }

    /// Enqueues a span, dropping the oldest buffered span if full.
    pub fn push(&mut self, span: Span) {
        if self.spans.len() >= self.max_capacity {
            self.spans.pop_front();
            self.dropped_spans = self.dropped_spans.saturating_add(1);
        }
        self.spans.push_back(span);
    }

    /// Drains up to `max_batch` spans in FIFO order for OTLP export.
    pub fn drain_batch(&mut self, max_batch: usize) -> Vec<Span> {
        let take = max_batch.min(self.spans.len());
        self.spans.drain(..take).collect()
    }

    pub fn len(&self) -> usize {
        self.spans.len()
    }

    pub fn is_empty(&self) -> bool {
        self.spans.is_empty()
    }

    pub fn dropped_spans(&self) -> u64 {
        self.dropped_spans
    }
}

/// Formatter that exports spans in the standard OpenTelemetry OTLP JSON format
/// accepted by any standard OpenTelemetry collector (e.g. `POST /v1/traces`).
/// Attributes are deterministically sorted by key via `BTreeMap`.
pub fn export_otlp_json(service_name: &str, spans: &[Span]) -> serde_json::Value {
    let otel_spans: Vec<serde_json::Value> = spans
        .iter()
        .map(|s| {
            let attrs: Vec<serde_json::Value> = s
                .attributes
                .iter()
                .map(|(k, v)| {
                    serde_json::json!({
                        "key": k,
                        "value": { "stringValue": v }
                    })
                })
                .collect();

            let status_code = match s.status {
                SpanStatus::Ok => 1,
                SpanStatus::Error => 2,
            };

            let mut obj = serde_json::json!({
                "traceId": s.trace_id,
                "spanId": s.span_id,
                "name": s.name,
                "startTimeUnixNano": s.start_time_unix_nano.to_string(),
                "endTimeUnixNano": s.end_time_unix_nano.unwrap_or(s.start_time_unix_nano).to_string(),
                "attributes": attrs,
                "status": { "code": status_code }
            });
            if let Some(ref parent) = s.parent_span_id {
                obj["parentSpanId"] = serde_json::Value::String(parent.clone());
            }
            obj
        })
        .collect();

    serde_json::json!({
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {
                            "key": "service.name",
                            "value": { "stringValue": service_name }
                        }
                    ]
                },
                "scopeSpans": [
                    {
                        "scope": {
                            "name": "edsc-control-plane",
                            "version": "1.0.0"
                        },
                        "spans": otel_spans
                    }
                ]
            }
        ]
    })
}

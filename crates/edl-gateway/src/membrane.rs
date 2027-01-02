use edl_drivers::Untrusted;
use serde_json::Value;
use sha2::Sha256;
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// HMAC-SHA256 (RFC 2104) via the RustCrypto `hmac` crate.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = <hmac::Hmac<Sha256> as hmac::Mac>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts keys of any length"));
    hmac::Mac::update(&mut mac, message);
    hmac::Mac::finalize(mac).into_bytes().into()
}

/// Constant-time hex HMAC verification
pub fn verify_hmac_hex(key: &[u8], message: &[u8], expected_hex: &str) -> bool {
    let computed = hmac_sha256(key, message);
    let computed_hex = hex_encode(&computed);
    constant_time_eq(computed_hex.as_bytes(), expected_hex.as_bytes())
}

/// Constant-time HMAC verification supporting zero-downtime key rotation
pub fn verify_hmac_hex_rotated(keys: &[&[u8]], message: &[u8], expected_hex: &str) -> bool {
    let mut matched = false;
    for key in keys {
        if verify_hmac_hex(key, message, expected_hex) {
            matched = true;
        }
    }
    matched
}

/// Rejects stale or future-dated webhook timestamps outside `[now - max_skew, now + max_skew]`
pub fn verify_webhook_timestamp_window(
    event_ts_sec: i64,
    now_sec: i64,
    max_skew_sec: i64,
) -> Result<(), crate::GatewayError> {
    if max_skew_sec < 0 {
        return Err(crate::GatewayError::Domain(
            "INVALID_TIMESTAMP_WINDOW: max_skew_sec must be non-negative".to_string(),
        ));
    }
    let delta = event_ts_sec.saturating_sub(now_sec).unsigned_abs();
    if delta > max_skew_sec as u64 {
        return Err(crate::GatewayError::Domain(format!(
            "STALE_OR_FUTURE_WEBHOOK_TIMESTAMP: delta {}s exceeds allowed window {}s",
            delta, max_skew_sec
        )));
    }
    Ok(())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    subtle::ConstantTimeEq::ct_eq(a, b).into()
}

/// Idempotency deduplication membrane to prevent webhook replay attacks.
/// Supports optional append-only WAL disk persistence and TTL retention pruning.
#[derive(Debug)]
pub struct IdempotencyLedger {
    /// Maps idempotency key -> insertion unix timestamp (`u64::MAX` for bare/pinned legacy lines).
    seen_keys: Mutex<HashMap<String, u64>>,
    persistence_file: Mutex<Option<File>>,
    pub persistence_path: Option<PathBuf>,
    max_age_sec: Option<u64>,
    last_pruned_at: Mutex<u64>,
}

impl Default for IdempotencyLedger {
    fn default() -> Self {
        Self::new()
    }
}

fn current_unix_sec() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_idempotency_line(trimmed: &str) -> (u64, String) {
    if let Some((ts_str, k)) = trimmed.split_once('\t') {
        if let Ok(ts) = ts_str.parse::<u64>() {
            return (ts, k.to_string());
        }
    }
    // Bare keys without a timestamp are treated as pinned (never auto-expired).
    (u64::MAX, trimmed.to_string())
}

impl IdempotencyLedger {
    pub fn new() -> Self {
        Self {
            seen_keys: Mutex::new(HashMap::new()),
            persistence_file: Mutex::new(None),
            persistence_path: None,
            max_age_sec: None,
            last_pruned_at: Mutex::new(0),
        }
    }

    /// Creates a persistent idempotency ledger backed by an append-only disk journal.
    pub fn with_persistence<P: AsRef<Path>>(path: P) -> std::io::Result<Self> {
        let p = path.as_ref().to_path_buf();
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }

        let mut seen = HashMap::new();
        if p.exists() {
            let f = File::open(&p)?;
            let reader = BufReader::new(f);
            for line in reader.lines().map_while(Result::ok) {
                let trimmed = line.trim();
                if !trimmed.is_empty() {
                    let (ts, key) = parse_idempotency_line(trimmed);
                    seen.insert(key, ts);
                }
            }
        }

        let file = OpenOptions::new().create(true).append(true).open(&p)?;

        Ok(Self {
            seen_keys: Mutex::new(seen),
            persistence_file: Mutex::new(Some(file)),
            persistence_path: Some(p),
            max_age_sec: None,
            last_pruned_at: Mutex::new(0),
        })
    }

    /// Configures TTL retention (seconds) so `idempotency.wal` and the in-memory map stay bounded.
    /// Immediately prunes any expired timestamped keys.
    pub fn with_retention_sec(mut self, max_age_sec: u64) -> Self {
        if max_age_sec > 0 {
            self.max_age_sec = Some(max_age_sec);
            let _ = self.prune_expired(current_unix_sec());
        }
        self
    }

    /// Number of idempotency keys currently retained in memory.
    pub fn len(&self) -> usize {
        self.seen_keys.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Evicts timestamped keys older than `max_age_sec` relative to `now_sec` and atomically
    /// rewrites the WAL file if any keys were removed. Returns the number of evicted keys.
    pub fn prune_expired(&self, now_sec: u64) -> std::io::Result<usize> {
        let Some(ttl) = self.max_age_sec else {
            return Ok(0);
        };
        let cutoff = now_sec.saturating_sub(ttl);
        let mut map = self.seen_keys.lock().unwrap_or_else(|e| e.into_inner());
        let before = map.len();
        map.retain(|_, ts| *ts == u64::MAX || *ts >= cutoff);
        let evicted = before - map.len();
        if let Ok(mut lp) = self.last_pruned_at.lock() {
            *lp = now_sec;
        }
        if evicted > 0 {
            if let Some(ref p) = self.persistence_path {
                let mut opt_file = self.persistence_file.lock().unwrap_or_else(|e| e.into_inner());
                let mut buf = String::new();
                for (k, ts) in map.iter() {
                    if *ts == u64::MAX {
                        buf.push_str(k);
                        buf.push('\n');
                    } else {
                        use std::fmt::Write as _;
                        let _ = writeln!(buf, "{}\t{}", ts, k);
                    }
                }
                edl_storage::write_atomic(p, buf.as_bytes())
                    .map_err(|e| std::io::Error::other(e.to_string()))?;
                *opt_file = Some(OpenOptions::new().create(true).append(true).open(p)?);
            }
        }
        Ok(evicted)
    }

    /// Returns Ok(()) if the key is fresh, Err if it has already been processed or could not be
    /// durably persisted (`fsync`).
    pub fn check_and_record(&self, key: &str) -> Result<(), crate::GatewayError> {
        self.check_and_record_inner(key).map_err(crate::GatewayError::Domain)
    }

    fn check_and_record_inner(&self, key: &str) -> Result<(), String> {
        let now = current_unix_sec();
        if let Some(ttl) = self.max_age_sec {
            let should_prune = self
                .last_pruned_at
                .lock()
                .ok()
                .is_some_and(|lp| now.saturating_sub(*lp) >= (ttl / 10).clamp(60, 3600));
            if should_prune {
                let _ = self.prune_expired(now);
            }
        }
        let mut map = self.seen_keys.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(key) {
            Err(format!("Idempotency key '{}' has already been processed", key))
        } else {
            if let Ok(mut opt_file) = self.persistence_file.lock() {
                if let Some(ref mut file) = *opt_file {
                    writeln!(file, "{}\t{}", now, key)
                        .map_err(|e| format!("IDEMPOTENCY_WAL_WRITE_FAILED: {}", e))?;
                    file.sync_data()
                        .map_err(|e| format!("IDEMPOTENCY_WAL_FSYNC_FAILED: {}", e))?;
                }
            }
            map.insert(key.to_string(), now);
            Ok(())
        }
    }

    pub fn reset(&self) {
        let mut map = self.seen_keys.lock().unwrap_or_else(|e| e.into_inner());
        map.clear();
        if let Some(ref p) = self.persistence_path {
            let _ = std::fs::remove_file(p);
            if let Ok(mut opt_file) = self.persistence_file.lock() {
                *opt_file = OpenOptions::new().create(true).append(true).open(p).ok();
            }
        }
    }

    /// Idempotently applies a replicated WAL line received from Raft consensus, updating
    /// in-memory state and durably appending (`sync_data`) to the local persistence file.
    pub fn apply_replicated_line(&self, line: &str) -> bool {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return false;
        }
        let (ts, key) = parse_idempotency_line(trimmed);
        let mut map = self.seen_keys.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(&key) {
            return false;
        }
        if let Ok(mut opt_file) = self.persistence_file.lock() {
            if let Some(ref mut file) = *opt_file {
                if writeln!(file, "{}", trimmed).is_err() || file.sync_data().is_err() {
                    return false;
                }
            }
        }
        map.insert(key, ts);
        true
    }
}

/// Zero-trust payload membrane sanitization
#[derive(Debug, Clone, Copy, Default)]
pub struct IngressSanitizer;


impl IngressSanitizer {
    pub fn sanitize_json(body_bytes: &[u8]) -> Result<Value, crate::GatewayError> {
        Self::sanitize_json_inner(body_bytes).map_err(crate::GatewayError::Domain)
    }

    fn sanitize_json_inner(body_bytes: &[u8]) -> Result<Value, String> {
        let raw_val: Value = serde_json::from_slice(body_bytes)
            .map_err(|e| format!("MALFORMED_INGRESS_JSON: {}", e))?;

        let untrusted = Untrusted::new(raw_val);
        let inspected = untrusted.inspect();
        Self::check_value_deep(inspected)?;
        Ok(inspected.clone())
    }

    fn check_value_deep(val: &Value) -> Result<(), String> {
        match val {
            Value::Object(map) => {
                for (k, v) in map {
                    if k.contains('\0') {
                        return Err("Ingress payload contains forbidden null byte in key".to_string());
                    }
                    Self::check_value_deep(v)?;
                }
            }
            Value::Array(arr) => {
                for item in arr {
                    Self::check_value_deep(item)?;
                }
            }
            Value::String(s) => {
                if s.contains('\0') {
                    return Err("Ingress payload contains forbidden null byte in string".to_string());
                }
                let lower = s.to_lowercase();
                if lower.contains("<script")
                    || lower.contains("drop table")
                    || lower.contains("$(rm")
                {
                    return Err("Ingress payload contains forbidden injection pattern".to_string());
                }
            }
            _ => {}
        }
        Ok(())
    }
}

/// Shared RFC 3986 percent-encoder reused across connector path substitution, OAuth2 forms,
/// outbox form encoding, and AWS SigV4 canonicalization.
pub fn percent_encode_rfc3986(input: &str, encode_slash: bool, space_as_plus: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved || (!encode_slash && b == b'/') {
            out.push(b as char);
        } else if space_as_plus && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0F) as usize] as char);
        }
    }
    out
}

/// Encodes `(key, value)` pairs as `application/x-www-form-urlencoded` bytes (RFC 3986 `%20`).
pub fn encode_form_pairs(pairs: &[(&str, &str)]) -> Vec<u8> {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                percent_encode_rfc3986(k, true, false),
                percent_encode_rfc3986(v, true, false)
            )
        })
        .collect::<Vec<_>>()
        .join("&")
        .into_bytes()
}

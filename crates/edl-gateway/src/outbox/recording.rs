#![forbid(unsafe_code)]

use super::transport::{EgressHttpTransport, OutboxHttpResponse};
use std::sync::{Mutex, RwLock};

#[derive(Debug, Default)]
pub struct RecordingOutboxTransport {
    pub calls: Mutex<Vec<(String, String, Vec<u8>)>>,
    pub captured_headers: Mutex<Vec<Vec<(String, String)>>>,
    pub next_status_code: RwLock<u16>,
    pub force_error: RwLock<Option<String>>,
}

impl RecordingOutboxTransport {
    pub fn ok(status_code: u16) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            captured_headers: Mutex::new(Vec::new()),
            next_status_code: RwLock::new(status_code),
            force_error: RwLock::new(None),
        }
    }

    pub fn failing(err: &str) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            captured_headers: Mutex::new(Vec::new()),
            next_status_code: RwLock::new(503),
            force_error: RwLock::new(Some(err.to_string())),
        }
    }

    pub fn recorded_calls(&self) -> Vec<(String, String, Vec<u8>)> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn recorded_headers(&self) -> Vec<Vec<(String, String)>> {
        self.captured_headers
            .lock()
            .map(|h| h.clone())
            .unwrap_or_default()
    }
}

impl EgressHttpTransport for RecordingOutboxTransport {
    fn execute(
        &self,
        endpoint: &str,
        method: &str,
        headers: &[(String, String)],
        body: &[u8],
        _timeout_ms: u64,
    ) -> Result<OutboxHttpResponse, String> {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push((endpoint.to_string(), method.to_string(), body.to_vec()));
        }
        if let Ok(mut hdrs) = self.captured_headers.lock() {
            hdrs.push(headers.to_vec());
        }
        if let Ok(guard) = self.force_error.read() {
            if let Some(ref e) = *guard {
                return Err(e.clone());
            }
        }
        let code = *self.next_status_code.read().unwrap_or_else(|e| e.into_inner());
        Ok(OutboxHttpResponse {
            status_code: code,
            body: format!(r#"{{"status":{}}}"#, code),
            pinned_ip: "93.184.216.34".to_string(),
        })
    }
}


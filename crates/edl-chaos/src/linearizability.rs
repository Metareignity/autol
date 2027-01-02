use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Type of KV operation executed against the distributed cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum OpKind {
    Write { key: String, val: String },
    Read { key: String },
}

/// A logged client operation with real-time invocation and completion timestamps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpEvent {
    pub op_id: u64,
    pub client: String,
    pub start_time: u64,
    pub end_time: u64,
    pub op_kind: OpKind,
    pub observed_val: Option<String>,
    pub success: bool,
}

/// Verifies whether an execution history conforms to strict linearizability (sequential consistency).
#[derive(Debug, Clone, Copy, Default)]
pub struct LinearizabilityChecker;

impl LinearizabilityChecker {
    /// Validates an event history of concurrent reads and writes against linearizability rules.
    pub fn verify_kv_history(events: &[OpEvent]) -> Result<(), crate::ChaosError> {
        let mut committed_state: HashMap<String, (String, u64)> = HashMap::new();

        // Sort events by completion time
        let mut sorted_events = events.to_vec();
        sorted_events.sort_by_key(|e| e.end_time);

        for event in &sorted_events {
            if !event.success {
                continue;
            }

            match &event.op_kind {
                OpKind::Write { key, val } => {
                    committed_state.insert(key.clone(), (val.clone(), event.end_time));
                }
                OpKind::Read { key } => {
                    if let Some((expected_val, write_time)) = committed_state.get(key) {
                        // If write completed before this read started, read MUST observe expected_val or a concurrent write
                        if *write_time <= event.start_time {
                            if let Some(ref observed) = event.observed_val {
                                if observed != expected_val {
                                    return Err(crate::ChaosError::LinearizabilityViolation(format!(
                                        "Linearizability violation on key '{}': expected '{}' (committed at {}), but read observed '{}' at [{}, {}]",
                                        key, expected_val, write_time, observed, event.start_time, event.end_time
                                    )));
                                }
                            } else {
                                return Err(crate::ChaosError::LinearizabilityViolation(format!(
                                    "Linearizability violation on key '{}': key exists with value '{}', but read observed None at {}",
                                    key, expected_val, event.start_time
                                )));
                            }
                        }
                    } else if event.observed_val.is_some() {
                        return Err(crate::ChaosError::LinearizabilityViolation(format!(
                            "Linearizability violation on key '{}': key was never written, but read observed value",
                            key
                        )));
                    }
                }
            }
        }

        Ok(())
    }
}

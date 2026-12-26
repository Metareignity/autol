use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProvEvent {
    pub seq: u64,
    pub timestamp_sec: f64,
    pub activity_transition: String,
    pub agent_driver: String,
    pub entity_state_out: String,
    pub ledger_delta_usd: i128,
    pub outcome_ok: bool,
    pub prev_hash: String,
    pub event_hash: String,
}

impl ProvEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn compute_hash(
        seq: u64,
        timestamp_sec: f64,
        activity_transition: &str,
        agent_driver: &str,
        entity_state_out: &str,
        ledger_delta_usd: i128,
        outcome_ok: bool,
        prev_hash: &str,
    ) -> String {
        let mut hasher = Sha256::new();
        let payload = format!(
            "{}|{:.4}|{}|{}|{}|{}|{}|{}",
            seq,
            timestamp_sec,
            activity_transition,
            agent_driver,
            entity_state_out,
            ledger_delta_usd,
            outcome_ok,
            prev_hash
        );
        hasher.update(payload.as_bytes());
        format!("{:x}", hasher.finalize())
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProvLedger {
    pub events: Vec<ProvEvent>,
}

impl ProvLedger {
    pub fn new() -> Self {
        Self { events: Vec::new() }
    }

    pub const GENESIS_HASH: &'static str =
        "0000000000000000000000000000000000000000000000000000000000000000";

    pub fn record_event(
        &mut self,
        timestamp_sec: f64,
        activity_transition: &str,
        agent_driver: &str,
        entity_state_out: &str,
        ledger_delta_usd: i128,
        outcome_ok: bool,
    ) -> &ProvEvent {
        let seq = self.events.len() as u64;
        let prev_hash = self
            .events
            .last()
            .map(|e| e.event_hash.as_str())
            .unwrap_or(Self::GENESIS_HASH);

        let event_hash = ProvEvent::compute_hash(
            seq,
            timestamp_sec,
            activity_transition,
            agent_driver,
            entity_state_out,
            ledger_delta_usd,
            outcome_ok,
            prev_hash,
        );

        let event = ProvEvent {
            seq,
            timestamp_sec,
            activity_transition: activity_transition.to_string(),
            agent_driver: agent_driver.to_string(),
            entity_state_out: entity_state_out.to_string(),
            ledger_delta_usd,
            outcome_ok,
            prev_hash: prev_hash.to_string(),
            event_hash,
        };

        self.events.push(event);
        self.events.last().expect("event was just pushed")
    }

    pub fn verify_chain(&self) -> bool {
        let mut prev = Self::GENESIS_HASH.to_string();
        for (idx, evt) in self.events.iter().enumerate() {
            if evt.seq != idx as u64 {
                return false;
            }
            if evt.prev_hash != prev {
                return false;
            }
            let expected_hash = ProvEvent::compute_hash(
                evt.seq,
                evt.timestamp_sec,
                &evt.activity_transition,
                &evt.agent_driver,
                &evt.entity_state_out,
                evt.ledger_delta_usd,
                evt.outcome_ok,
                &evt.prev_hash,
            );
            if evt.event_hash != expected_hash {
                return false;
            }
            prev = evt.event_hash.clone();
        }
        true
    }
}

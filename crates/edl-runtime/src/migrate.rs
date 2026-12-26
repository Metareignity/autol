use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleCheckpoint {
    pub checkpoint_seq: u64,
    pub timestamp_sec: u64,
    pub state_root_hash: String,
    pub total_ledger_capital: i128,
    pub place_balances: Vec<(String, i128)>,
    pub register_values: Vec<(String, i128)>,
    #[serde(default)]
    pub revoked_stewards: Vec<String>,
    #[serde(default)]
    pub executed_card_ids: Vec<String>,
    #[serde(default)]
    pub processed_ingress_events: Vec<String>,
    /// Vital signs survive WAL compaction by riding in the checkpoint (not in the state root).
    #[serde(default)]
    pub vitals: crate::vitals::VitalsLedger,
    /// Prevents a second capacity refill on the same day after recovery.
    #[serde(default)]
    pub last_capacity_refill_day: Option<u64>,
}

impl MerkleCheckpoint {
    pub fn compute_root_hash(
        wal_seq: u64,
        place_balances: &[(String, i128)],
        register_values: &[(String, i128)],
    ) -> String {
        let mut hasher = Sha256::new();
        hasher.update(format!("WAL_SEQ:{}|", wal_seq).as_bytes());
        for (name, bal) in place_balances {
            hasher.update(format!("{}:{}|", name, bal).as_bytes());
        }
        for (name, val) in register_values {
            hasher.update(format!("{}:{}|", name, val).as_bytes());
        }
        format!("{:x}", hasher.finalize())
    }
}

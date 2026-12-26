use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const BLOOM_WORDS: usize = 64; // 64 * 64 = 4096 bits
const BLOOM_BITS: u64 = (BLOOM_WORDS * 64) as u64;

/// Audit record for a revoked JWT token.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RevocationEntry {
    pub jti: String,
    pub revoked_at: u64,
    pub reason: String,
}

/// High-throughput distributed token revocation ledger backed by a Bloom filter
/// for O(1) negative checks and a hash map for exact cryptographic match.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RevocationLedger {
    entries: HashMap<String, RevocationEntry>,
    bloom_bits: Vec<u64>,
}

impl Default for RevocationLedger {
    fn default() -> Self {
        Self::new()
    }
}

impl RevocationLedger {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
            bloom_bits: vec![0u64; BLOOM_WORDS],
        }
    }

    fn hash_to_bits(jti: &str) -> (usize, usize, usize) {
        let mut hasher = Sha256::new();
        hasher.update(jti.as_bytes());
        let hash = hasher.finalize();

        let h1 = u64::from_le_bytes(hash[0..8].try_into().unwrap_or_default()) % BLOOM_BITS;
        let h2 = u64::from_le_bytes(hash[8..16].try_into().unwrap_or_default()) % BLOOM_BITS;
        let h3 = u64::from_le_bytes(hash[16..24].try_into().unwrap_or_default()) % BLOOM_BITS;

        (h1 as usize, h2 as usize, h3 as usize)
    }

    fn set_bloom_bit(&mut self, bit: usize) {
        let word_idx = bit / 64;
        let bit_idx = bit % 64;
        if word_idx < self.bloom_bits.len() {
            self.bloom_bits[word_idx] |= 1u64 << bit_idx;
        }
    }

    fn test_bloom_bit(&self, bit: usize) -> bool {
        let word_idx = bit / 64;
        let bit_idx = bit % 64;
        if word_idx < self.bloom_bits.len() {
            (self.bloom_bits[word_idx] & (1u64 << bit_idx)) != 0
        } else {
            false
        }
    }

    /// Add a JWT unique ID (jti) to the revocation blacklist.
    pub fn revoke(&mut self, jti: impl Into<String>, reason: impl Into<String>, timestamp: u64) {
        let jti_str = jti.into();
        let (b1, b2, b3) = Self::hash_to_bits(&jti_str);
        self.set_bloom_bit(b1);
        self.set_bloom_bit(b2);
        self.set_bloom_bit(b3);

        self.entries.insert(
            jti_str.clone(),
            RevocationEntry {
                jti: jti_str,
                revoked_at: timestamp,
                reason: reason.into(),
            },
        );
    }

    /// O(1) query checking if a token jti is revoked.
    /// Fast-paths false if Bloom filter bit is unset.
    pub fn is_revoked(&self, jti: &str) -> bool {
        let (b1, b2, b3) = Self::hash_to_bits(jti);
        if !self.test_bloom_bit(b1) || !self.test_bloom_bit(b2) || !self.test_bloom_bit(b3) {
            return false;
        }
        self.entries.contains_key(jti)
    }

    /// Retrieve detailed revocation metadata for a jti.
    pub fn get(&self, jti: &str) -> Option<&RevocationEntry> {
        self.entries.get(jti)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Prune entries older than ttl_sec and regenerate the Bloom filter.
    pub fn prune_older_than(&mut self, current_time: u64, ttl_sec: u64) -> usize {
        let cutoff = current_time.saturating_sub(ttl_sec);
        let before_count = self.entries.len();
        self.entries.retain(|_, v| v.revoked_at >= cutoff);
        let removed = before_count - self.entries.len();

        if removed > 0 {
            self.rebuild_bloom();
        }
        removed
    }

    fn rebuild_bloom(&mut self) {
        self.bloom_bits.fill(0);
        let keys: Vec<String> = self.entries.keys().cloned().collect();
        for jti in &keys {
            let (b1, b2, b3) = Self::hash_to_bits(jti);
            self.set_bloom_bit(b1);
            self.set_bloom_bit(b2);
            self.set_bloom_bit(b3);
        }
    }
}

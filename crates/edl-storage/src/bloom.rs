use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Deterministic Bloom Filter for sub-millisecond SSTable point read pruning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BloomFilter {
    bits: Vec<u8>,
    num_hashes: usize,
    num_bits: usize,
}

impl BloomFilter {
    /// Creates a new BloomFilter sized for `num_elements` with the given false positive rate.
    pub fn new(num_elements: usize, false_positive_rate: f64) -> Self {
        let n = num_elements.max(64) as f64;
        let p = false_positive_rate.clamp(0.0001, 0.5);

        // Optimal number of bits m = - (n * ln(p)) / (ln(2)^2)
        let m = (-n * p.ln() / (2.0f64.ln().powi(2))).ceil() as usize;
        let num_bits = m.max(64);
        let num_bytes = num_bits.div_ceil(8);

        // Optimal number of hash functions k = (m / n) * ln(2)
        let k = ((num_bits as f64 / n) * 2.0f64.ln()).round().max(1.0) as usize;

        Self {
            bits: vec![0u8; num_bytes],
            num_hashes: k.min(16),
            num_bits: num_bytes * 8,
        }
    }

    fn hashes(&self, key: &[u8]) -> (u64, u64) {
        let mut hasher = Sha256::new();
        hasher.update(key);
        let result = hasher.finalize();

        let mut h1_bytes = [0u8; 8];
        let mut h2_bytes = [0u8; 8];
        h1_bytes.copy_from_slice(&result[0..8]);
        h2_bytes.copy_from_slice(&result[8..16]);

        (u64::from_le_bytes(h1_bytes), u64::from_le_bytes(h2_bytes))
    }

    /// Inserts a key into the BloomFilter.
    pub fn insert(&mut self, key: &[u8]) {
        if self.num_bits == 0 {
            return;
        }
        let (h1, h2) = self.hashes(key);
        for i in 0..self.num_hashes {
            let combined = h1.wrapping_add((i as u64).wrapping_mul(h2));
            let bit_idx = (combined as usize) % self.num_bits;
            self.bits[bit_idx / 8] |= 1 << (bit_idx % 8);
        }
    }

    /// Returns `true` if the key might be in the set, `false` if it is definitely not.
    pub fn may_contain(&self, key: &[u8]) -> bool {
        if self.num_bits == 0 {
            return false;
        }
        let (h1, h2) = self.hashes(key);
        for i in 0..self.num_hashes {
            let combined = h1.wrapping_add((i as u64).wrapping_mul(h2));
            let bit_idx = (combined as usize) % self.num_bits;
            if (self.bits[bit_idx / 8] & (1 << (bit_idx % 8))) == 0 {
                return false;
            }
        }
        true
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bits
    }

    pub fn num_hashes(&self) -> usize {
        self.num_hashes
    }

    pub fn from_raw(bits: Vec<u8>, num_hashes: usize) -> Self {
        let num_bits = bits.len() * 8;
        Self {
            bits,
            num_hashes,
            num_bits,
        }
    }
}

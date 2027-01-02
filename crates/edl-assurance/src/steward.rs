use crate::error::AssuranceError;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HumanDecisionCard {
    pub card_id: String,
    pub proposed_spend_usd: i128,
    pub approved: bool,
    #[serde(default)]
    pub nonce: u64,
    #[serde(default)]
    pub expires_at_sec: Option<f64>,
}

impl HumanDecisionCard {
    pub fn new(card_id: &str, proposed_spend_usd: i128, approved: bool) -> Self {
        Self {
            card_id: card_id.to_string(),
            proposed_spend_usd,
            approved,
            nonce: 0,
            expires_at_sec: None,
        }
    }

    pub fn with_nonce_and_ttl(
        card_id: &str,
        proposed_spend_usd: i128,
        approved: bool,
        nonce: u64,
        expires_at_sec: Option<f64>,
    ) -> Self {
        Self {
            card_id: card_id.to_string(),
            proposed_spend_usd,
            approved,
            nonce,
            expires_at_sec,
        }
    }

    pub fn signing_payload(&self) -> Vec<u8> {
        let safe_card_id = self.card_id.replace('|', "\\|");
        if self.nonce > 0 || self.expires_at_sec.is_some() {
            format!(
                "{}|{}|{}|{}|{:.2}",
                safe_card_id,
                self.proposed_spend_usd,
                self.approved,
                self.nonce,
                self.expires_at_sec.unwrap_or(0.0)
            )
            .into_bytes()
        } else {
            format!(
                "{}|{}|{}",
                safe_card_id, self.proposed_spend_usd, self.approved
            )
            .into_bytes()
        }
    }
}

#[derive(Debug, Clone)]
pub struct HumanStewardDriver {
    pub verifying_key: VerifyingKey,
}

impl HumanStewardDriver {
    pub fn new(verifying_key: VerifyingKey) -> Self {
        Self { verifying_key }
    }

    pub fn verify_decision(
        &self,
        card: &HumanDecisionCard,
        signature_bytes: &[u8; 64],
    ) -> Result<bool, AssuranceError> {
        let signature = Signature::from_bytes(signature_bytes);
        let payload = card.signing_payload();

        self.verifying_key.verify(&payload, &signature).map_err(|e| {
            AssuranceError::SignatureVerificationFailed(format!(
                "Cryptographic signature verification failed: {}",
                e
            ))
        })?;

        Ok(card.approved)
    }
}

#[derive(Debug, Clone)]
pub struct MultiSigHumanStewardDriver {
    pub verifying_keys: Vec<VerifyingKey>,
    pub threshold: usize,
}

impl MultiSigHumanStewardDriver {
    pub fn new(verifying_keys: Vec<VerifyingKey>, threshold: usize) -> Self {
        // Enforce uniqueness of all steward verifying keys to prevent Sybil attacks
        let unique_keys: std::collections::HashSet<[u8; 32]> =
            verifying_keys.iter().map(|k| k.to_bytes()).collect();
        assert_eq!(
            unique_keys.len(),
            verifying_keys.len(),
            "MultiSig keys must be unique: duplicate public keys detected!"
        );
        assert!(
            threshold <= verifying_keys.len(),
            "Threshold cannot exceed total keys"
        );
        assert!(threshold > 0, "Threshold must be at least 1");
        Self {
            verifying_keys,
            threshold,
        }
    }

    pub fn verify_decision(
        &self,
        card: &HumanDecisionCard,
        signatures: &[(usize, [u8; 64])],
    ) -> Result<bool, AssuranceError> {
        let payload = card.signing_payload();
        let mut verified_keys = std::collections::HashSet::new();

        for (key_idx, sig_bytes) in signatures {
            if *key_idx >= self.verifying_keys.len() {
                return Err(AssuranceError::General(format!(
                    "Key index {} out of range",
                    key_idx
                )));
            }
            let key = &self.verifying_keys[*key_idx];
            let sig = Signature::from_bytes(sig_bytes);
            if key.verify(&payload, &sig).is_ok() {
                verified_keys.insert(key.to_bytes());
            }
        }

        if verified_keys.len() >= self.threshold {
            Ok(card.approved)
        } else {
            Err(AssuranceError::DualControlQuorumViolated(format!(
                "Multi-sig quorum not reached: {} valid signatures out of required {}",
                verified_keys.len(),
                self.threshold
            )))
        }
    }
}

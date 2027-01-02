use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey};
use edl_drivers::HumanDecisionCard;
use serde::{Deserialize, Serialize};

/// Hexadecimal string encoder for binary signatures and keys.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(s, "{:02x}", b);
    }
    s
}

/// Hexadecimal string decoder.
pub fn hex_decode(hex_str: &str) -> Result<Vec<u8>, crate::CliError> {
    hex_decode_inner(hex_str).map_err(crate::CliError::Steward)
}

fn hex_decode_inner(hex_str: &str) -> Result<Vec<u8>, String> {
    let clean = hex_str.trim().trim_start_matches("0x");
    if !clean.len().is_multiple_of(2) {
        return Err(format!("Invalid hex length: {}", clean.len()));
    }
    let mut bytes = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|e| format!("Invalid hex character at {}: {}", i, e))?;
        bytes.push(byte);
    }
    Ok(bytes)
}

/// Parses an Ed25519 signing key from a raw 32-byte string or 64-character hex string (with optional 0x prefix).
pub fn parse_signing_key(key_input: &str) -> Result<SigningKey, crate::CliError> {
    parse_signing_key_inner(key_input).map_err(crate::CliError::Steward)
}

fn parse_signing_key_inner(key_input: &str) -> Result<SigningKey, String> {
    let trimmed = key_input.trim();
    let hex_candidate = trimmed.trim_start_matches("0x").trim_start_matches("0X");
    let bytes = if hex_candidate.len() == 64 {
        hex_decode_inner(hex_candidate)?
    } else {
        trimmed.as_bytes().to_vec()
    };

    if bytes.len() != 32 {
        return Err(format!(
            "Ed25519 signing key seed must be exactly 32 bytes (or 64 hex chars), got {} bytes",
            bytes.len()
        ));
    }

    let mut key_bytes = [0u8; 32];
    key_bytes.copy_from_slice(&bytes);
    Ok(SigningKey::from_bytes(&key_bytes))
}

/// Signed steward decision payload ready for submission to `/api/v1/decisions/sign`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StewardSignaturePayload {
    pub transition_id: u32,
    pub card: HumanDecisionCard,
    pub signature_hex: String,
    pub signer_public_key_hex: String,
    pub verified: bool,
}

/// Cryptographically signs a HumanDecisionCard with an Ed25519 steward signing key.
pub fn sign_decision_card(
    card: &HumanDecisionCard,
    signing_key: &SigningKey,
    transition_id: u32,
) -> StewardSignaturePayload {
    let payload_bytes = card.signing_payload();
    let signature = signing_key.sign(&payload_bytes);
    let signature_bytes = signature.to_bytes();
    let verifying_key = signing_key.verifying_key();

    StewardSignaturePayload {
        transition_id,
        card: card.clone(),
        signature_hex: hex_encode(&signature_bytes),
        signer_public_key_hex: hex_encode(&verifying_key.to_bytes()),
        verified: true,
    }
}

/// Verifies a signed steward decision payload against its declared public key and card data.
pub fn verify_decision_signature(payload: &StewardSignaturePayload) -> Result<bool, crate::CliError> {
    verify_decision_signature_inner(payload).map_err(crate::CliError::Steward)
}

fn verify_decision_signature_inner(payload: &StewardSignaturePayload) -> Result<bool, String> {
    let pubkey_bytes = hex_decode_inner(&payload.signer_public_key_hex)?;
    if pubkey_bytes.len() != 32 {
        return Err(format!(
            "Invalid public key length: expected 32 bytes, got {}",
            pubkey_bytes.len()
        ));
    }

    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pubkey_bytes);
    let verifying_key = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| format!("Invalid Ed25519 verifying key: {}", e))?;

    let sig_bytes = hex_decode_inner(&payload.signature_hex)?;
    if sig_bytes.len() != 64 {
        return Err(format!(
            "Invalid signature length: expected 64 bytes, got {}",
            sig_bytes.len()
        ));
    }

    let mut sig_arr = [0u8; 64];
    sig_arr.copy_from_slice(&sig_bytes);
    let signature = ed25519_dalek::Signature::from_bytes(&sig_arr);

    let card_payload = payload.card.signing_payload();
    verifying_key
        .verify(&card_payload, &signature)
        .map_err(|e| format!("Cryptographic signature verification failed: {}", e))?;

    Ok(payload.card.approved)
}

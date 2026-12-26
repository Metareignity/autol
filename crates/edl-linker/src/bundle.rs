use crate::CyberneticPetriNet;
use edl_ast::ActorDecl;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

/// Canonical wire format version for compiled enterprise bundles consumed by the runtime.
pub const VERIFIED_BUNDLE_FORMAT_VERSION: u32 = 1;

/// Domain errors emitted when sealing, serializing, or verifying a compiled enterprise bundle.
#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum BundleError {
    #[error("Unsupported enterprise bundle format version {0} (expected {VERIFIED_BUNDLE_FORMAT_VERSION})")]
    UnsupportedFormatVersion(u32),

    #[error("Enterprise bundle topology is empty (zero places)")]
    EmptyTopology,

    #[error("Canonical bundle serialization error: {0}")]
    Serialization(String),

    #[error("Enterprise bundle hash mismatch (expected {expected}, computed {actual})")]
    HashMismatch { expected: String, actual: String },

    #[error("Formal proof attestation incomplete: {0}")]
    MissingProof(String),

    #[error("Enterprise bundle signature required by runtime policy but missing")]
    MissingSignature,

    #[error("Invalid hex or Ed25519 signature encoding: {0}")]
    InvalidSignatureFormat(String),

    #[error("Invalid Ed25519 verifying key encoding: {0}")]
    InvalidPublicKeyFormat(String),

    #[error("Ed25519 bundle signature verification failed: {0}")]
    SignatureVerificationFailed(String),

    #[error("Topology CAS precondition failed (expected base {expected}, active {actual})")]
    BaseTopologyMismatch { expected: String, actual: String },
}

/// Compiled capability profile for a runtime actor, extracted by the Designer compiler.
///
/// The runtime constructs its gateway RBAC matrix from these specs without ever needing
/// access to the raw `.edl` AST or parser.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActorCapabilitySpec {
    pub actor_name: String,
    #[serde(default)]
    pub allow_tools: Vec<String>,
    #[serde(default)]
    pub deny_tools: Vec<String>,
    #[serde(default)]
    pub spend_cap: Option<(String, i128)>,
}

impl ActorCapabilitySpec {
    pub fn from_actor(actor: &ActorDecl) -> Self {
        Self {
            actor_name: actor.name.clone(),
            allow_tools: actor.allow_tools.clone(),
            deny_tools: actor.deny_tools.clone(),
            spend_cap: actor.spend_cap.clone(),
        }
    }
}

/// Formal verification attestation embedded by `edl-designer` and checked by `edl-runtime`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProofAttestation {
    pub algebraic_hash: String,
    pub conservation_proven: bool,
    pub structurally_bounded: bool,
    pub state_space_hash: String,
    pub verified_states: usize,
    pub verified_transitions: usize,
    pub phase1_byzantine_deadlock_free: bool,
    #[serde(default)]
    pub perfection_nines: Option<f64>,
    #[serde(default)]
    pub perfection_passed: bool,
    #[serde(default)]
    pub canary_survival_rate_pct: Option<f64>,
}

#[derive(Serialize)]
struct CanonicalBundlePayload<'a> {
    format_version: u32,
    enterprise_name: &'a str,
    net: &'a CyberneticPetriNet,
    capabilities: &'a [ActorCapabilitySpec],
    solvency_floor: i64,
    proof: &'a ProofAttestation,
    source_hash: &'a str,
    base_topology_hash: Option<&'a str>,
    created_at_sec: u64,
}

/// Parameters required to seal a compiled enterprise design into a [`VerifiedEnterpriseBundle`].
#[derive(Debug, Clone)]
pub struct BundleSealInput {
    pub enterprise_name: String,
    pub net: CyberneticPetriNet,
    pub capabilities: Vec<ActorCapabilitySpec>,
    pub solvency_floor: i64,
    pub proof: ProofAttestation,
    pub source_hash: String,
    pub base_topology_hash: Option<String>,
    pub created_at_sec: u64,
}

/// Compiled, proof-attested, content-addressed Enterprise Design Artifact.
///
/// This artifact forms the sole contract between the Designer (`edl-designer`) and the
/// Runtime (`edl-runtime`). Raw `.edl` source text does not cross into the runtime execution loop.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifiedEnterpriseBundle {
    pub format_version: u32,
    pub enterprise_name: String,
    pub net: CyberneticPetriNet,
    #[serde(default)]
    pub capabilities: Vec<ActorCapabilitySpec>,
    pub solvency_floor: i64,
    pub proof: ProofAttestation,
    pub source_hash: String,
    #[serde(default)]
    pub base_topology_hash: Option<String>,
    pub created_at_sec: u64,
    pub bundle_hash: String,
    #[serde(default)]
    pub signer_key_id: Option<String>,
    #[serde(default)]
    pub signature_hex: Option<String>,
}

impl VerifiedEnterpriseBundle {
    /// Seals an enterprise net, capability profile, and proof attestation into a verified bundle.
    pub fn seal(input: BundleSealInput) -> Result<Self, BundleError> {
        if input.net.places.is_empty() {
            return Err(BundleError::EmptyTopology);
        }
        let mut bundle = Self {
            format_version: VERIFIED_BUNDLE_FORMAT_VERSION,
            enterprise_name: input.enterprise_name,
            net: input.net,
            capabilities: input.capabilities,
            solvency_floor: input.solvency_floor,
            proof: input.proof,
            source_hash: input.source_hash,
            base_topology_hash: input.base_topology_hash,
            created_at_sec: input.created_at_sec,
            bundle_hash: String::new(),
            signer_key_id: None,
            signature_hex: None,
        };
        bundle.bundle_hash = bundle.compute_bundle_hash()?;
        Ok(bundle)
    }

    /// Computes the deterministic SHA-256 content hash over the compiled bundle payload.
    pub fn compute_bundle_hash(&self) -> Result<String, BundleError> {
        let payload = CanonicalBundlePayload {
            format_version: self.format_version,
            enterprise_name: &self.enterprise_name,
            net: &self.net,
            capabilities: &self.capabilities,
            solvency_floor: self.solvency_floor,
            proof: &self.proof,
            source_hash: &self.source_hash,
            base_topology_hash: self.base_topology_hash.as_deref(),
            created_at_sec: self.created_at_sec,
        };
        let bytes = serde_json::to_vec(&payload)
            .map_err(|e| BundleError::Serialization(e.to_string()))?;
        Ok(sha256_hex(&bytes))
    }

    /// Computes the deterministic SHA-256 hash of the linked [`CyberneticPetriNet`] topology.
    pub fn topology_hash(&self) -> Result<String, BundleError> {
        compute_topology_hash(&self.net)
    }

    /// Domain-separated canonical signing payload bound to the bundle content hash.
    pub fn signing_message(bundle_hash: &str) -> Vec<u8> {
        format!("EDL_VERIFIED_BUNDLE_V1:{}", bundle_hash).into_bytes()
    }

    /// Recomputes content hash, seals with Ed25519 signing key, and attaches key identifier.
    pub fn sign_with_key(
        &mut self,
        signer_key_id: impl Into<String>,
        signing_key: &SigningKey,
    ) -> Result<(), BundleError> {
        self.bundle_hash = self.compute_bundle_hash()?;
        let msg = Self::signing_message(&self.bundle_hash);
        let sig: Signature = signing_key.sign(&msg);
        self.signer_key_id = Some(signer_key_id.into());
        self.signature_hex = Some(encode_hex_bytes(&sig.to_bytes()));
        Ok(())
    }

    /// Verifies format version, topology presence, formal proof flags, content hash,
    /// and (when provided or required) Ed25519 digital signature integrity.
    pub fn verify_integrity(&self, expected_signer: Option<&VerifyingKey>) -> Result<(), BundleError> {
        if self.format_version != VERIFIED_BUNDLE_FORMAT_VERSION {
            return Err(BundleError::UnsupportedFormatVersion(self.format_version));
        }
        if self.net.places.is_empty() {
            return Err(BundleError::EmptyTopology);
        }

        let computed = self.compute_bundle_hash()?;
        if computed != self.bundle_hash {
            return Err(BundleError::HashMismatch {
                expected: self.bundle_hash.clone(),
                actual: computed,
            });
        }

        if !self.proof.conservation_proven {
            return Err(BundleError::MissingProof(
                "algebraic conservation_proven is false".to_string(),
            ));
        }
        if self.proof.perfection_passed && !self.proof.phase1_byzantine_deadlock_free {
            return Err(BundleError::MissingProof(
                "perfection_passed cannot be true while phase1_byzantine_deadlock_free is false"
                    .to_string(),
            ));
        }
        if self.proof.algebraic_hash.trim().is_empty()
            || self.proof.state_space_hash.trim().is_empty()
        {
            return Err(BundleError::MissingProof(
                "missing cryptographic proof hashes".to_string(),
            ));
        }

        if let Some(ref sig_hex) = self.signature_hex {
            let sig_bytes = decode_hex_bytes(sig_hex)?;
            let sig_arr: [u8; 64] = sig_bytes.try_into().map_err(|v: Vec<u8>| {
                BundleError::InvalidSignatureFormat(format!(
                    "expected 64-byte Ed25519 signature, got {} bytes",
                    v.len()
                ))
            })?;
            let signature = Signature::from_bytes(&sig_arr);
            if let Some(vk) = expected_signer {
                let msg = Self::signing_message(&self.bundle_hash);
                vk.verify(&msg, &signature).map_err(|e| {
                    BundleError::SignatureVerificationFailed(e.to_string())
                })?;
            }
        } else if expected_signer.is_some() {
            return Err(BundleError::MissingSignature);
        }

        Ok(())
    }
}

/// Computes the deterministic SHA-256 hash of a linked [`CyberneticPetriNet`].
pub fn compute_topology_hash(net: &CyberneticPetriNet) -> Result<String, BundleError> {
    let bytes =
        serde_json::to_vec(net).map_err(|e| BundleError::Serialization(e.to_string()))?;
    Ok(sha256_hex(&bytes))
}

/// Encodes lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    encode_hex_bytes(&digest)
}

/// Encodes raw bytes as lowercase hex string.
pub fn encode_hex_bytes(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(out, "{:02x}", b);
    }
    out
}

/// Decodes an optionally `0x`-prefixed hex string into raw bytes.
pub fn decode_hex_bytes(hex_str: &str) -> Result<Vec<u8>, BundleError> {
    let clean = hex_str
        .trim()
        .trim_start_matches("0x")
        .trim_start_matches("0X");
    if !clean.len().is_multiple_of(2) {
        return Err(BundleError::InvalidSignatureFormat(format!(
            "odd hex length: {}",
            clean.len()
        )));
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for idx in (0..clean.len()).step_by(2) {
        let byte = u8::from_str_radix(&clean[idx..idx + 2], 16).map_err(|e| {
            BundleError::InvalidSignatureFormat(format!("invalid hex byte at {}: {}", idx, e))
        })?;
        out.push(byte);
    }
    Ok(out)
}

/// Parses a hex-encoded 32-byte Ed25519 verifying key.
pub fn parse_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey, BundleError> {
    let bytes = decode_hex_bytes(hex_str)
        .map_err(|e| BundleError::InvalidPublicKeyFormat(e.to_string()))?;
    let arr: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        BundleError::InvalidPublicKeyFormat(format!(
            "expected 32-byte Ed25519 verifying key, got {} bytes",
            v.len()
        ))
    })?;
    VerifyingKey::from_bytes(&arr)
        .map_err(|e| BundleError::InvalidPublicKeyFormat(e.to_string()))
}

#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const SERVICE_NAME: &str = "edsc.v1.EnterpriseControlPlane";
pub const METHOD_VERIFY: &str = "/edsc.v1.EnterpriseControlPlane/VerifyEnterprise";
pub const METHOD_GET_STATE_ROOT: &str = "/edsc.v1.EnterpriseControlPlane/GetStateRoot";
pub const METHOD_QUERY_MARKING: &str = "/edsc.v1.EnterpriseControlPlane/QueryMarking";
pub const METHOD_SUBMIT_TASK: &str = "/edsc.v1.EnterpriseControlPlane/SubmitTask";
pub const METHOD_CLAIM_TASK: &str = "/edsc.v1.EnterpriseControlPlane/ClaimTask";
pub const METHOD_STREAM_TRANSITIONS: &str = "/edsc.v1.EnterpriseControlPlane/StreamTransitions";
pub const METHOD_DEPLOY_BUNDLE: &str = "/edsc.v1.EnterpriseControlPlane/DeployVerifiedEnterprise";
pub const METHOD_PROPOSE_EVOLUTION: &str = "/edsc.v1.EnterpriseControlPlane/ProposeDesignEvolution";

/// Default maximum gRPC frame payload size in bytes (4 MiB, matching `tonic`).
pub const MAX_GRPC_FRAME_BYTES: usize = 4 * 1024 * 1024;

#[derive(Error, Debug, PartialEq, Eq)]
pub enum ProtoError {
    #[error("Framing error: message buffer too short (expected at least 5 bytes, got {0})")]
    BufferTooShort(usize),

    #[error("Framing error: invalid gRPC compression flag 0x{0:02x} (expected 0x00 or 0x01)")]
    InvalidCompressionFlag(u8),

    #[error("Framing error: payload size {len} bytes exceeds maximum allowed {max} bytes")]
    MessageTooLarge { len: usize, max: usize },

    #[error("Framing error: declared payload length {declared} exceeds available bytes {actual}")]
    LengthMismatch { declared: usize, actual: usize },

    #[error("Serialization error: {0}")]
    Serialization(String),

    #[error("Deserialization error: {0}")]
    Deserialization(String),

    #[error("Unimplemented gRPC method: {0}")]
    UnimplementedMethod(String),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyEnterpriseRequest {
    pub edl_source: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct VerifyEnterpriseResponse {
    pub success: bool,
    pub errors: Vec<String>,
    pub enterprise_name: String,
    pub place_count: u32,
    pub transition_count: u32,
    pub controller_count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GetStateRootRequest {
    #[serde(default)]
    pub tenant_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GetStateRootResponse {
    pub state_root_hash: String,
    pub wal_sequence: u64,
    pub clock_sec: f64,
    pub total_capital_usd: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryMarkingRequest {
    #[serde(default)]
    pub tenant_id: String,
    #[serde(default)]
    pub filter_places: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaceBalance {
    pub place_id: u32,
    pub name: String,
    pub kind: String,
    pub balance: i64,
    pub token_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterValue {
    pub register_id: u32,
    pub name: String,
    pub unit: String,
    pub value: i64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryMarkingResponse {
    pub state_root_hash: String,
    pub places: Vec<PlaceBalance>,
    pub registers: Vec<RegisterValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SubmitTaskRequest {
    pub task_id: u64,
    pub transition_id: u32,
    pub actor_name: String,
    pub passed: bool,
    #[serde(default)]
    pub latency_sec: f64,
    #[serde(default)]
    pub payload_json: String,
    #[serde(default)]
    pub signature_hex: Option<String>,
    #[serde(default)]
    pub trace_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubmitTaskResponse {
    pub accepted: bool,
    pub sequence_number: u64,
    pub status: String,
    #[serde(default)]
    pub error_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimTaskRequest {
    pub actor_name: String,
    pub signature_hex: String,
    #[serde(default)]
    pub lease_seconds: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimTaskResponse {
    pub claimed: bool,
    #[serde(default)]
    pub task_id: String,
    #[serde(default)]
    pub target_place: String,
    #[serde(default)]
    pub payload_json: String,
    #[serde(default)]
    pub lease_expires_at: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionEvent {
    pub sequence_number: u64,
    pub transition_id: u32,
    pub transition_name: String,
    pub state_root_hash: String,
    pub timestamp_ns: i64,
    pub trace_id: String,
    pub spend_summary: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DeployVerifiedEnterpriseRequest {
    pub bundle: edl_linker::VerifiedEnterpriseBundle,
    #[serde(default)]
    pub signer_public_key_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployVerifiedEnterpriseResponse {
    pub accepted: bool,
    pub enterprise_name: String,
    pub topology_hash: String,
    pub bundle_hash: String,
    pub state_root_hash: String,
    pub places_count: u32,
    pub transitions_count: u32,
    #[serde(default)]
    pub error_message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposeDesignEvolutionRequest {
    pub current_edl: String,
    pub directive_json: String,
    #[serde(default)]
    pub strict_perfection: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposeDesignEvolutionResponse {
    pub accepted: bool,
    #[serde(default)]
    pub merged_edl: String,
    #[serde(default)]
    pub bundle: Option<edl_linker::VerifiedEnterpriseBundle>,
    #[serde(default)]
    pub summary: String,
    #[serde(default)]
    pub error_message: String,
}

/// Encodes a payload into standard gRPC binary framing:
/// [1 byte compressed_flag][4 bytes big_endian length][N bytes payload]
pub fn encode_grpc_frame(payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(0x00); // uncompressed
    let len = payload.len() as u32;
    frame.extend_from_slice(&len.to_be_bytes());
    frame.extend_from_slice(payload);
    frame
}

/// Fallible gRPC binary frame encoder enforcing [`MAX_GRPC_FRAME_BYTES`].
pub fn try_encode_grpc_frame(payload: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if payload.len() > MAX_GRPC_FRAME_BYTES {
        return Err(ProtoError::MessageTooLarge {
            len: payload.len(),
            max: MAX_GRPC_FRAME_BYTES,
        });
    }
    Ok(encode_grpc_frame(payload))
}

/// Decodes a gRPC binary frame, enforcing strict compression flags (`0x00`/`0x01`),
/// [`MAX_GRPC_FRAME_BYTES`], and overflow-safe length bounds.
pub fn decode_grpc_frame(buf: &[u8]) -> Result<(bool, Vec<u8>), ProtoError> {
    if buf.len() < 5 {
        return Err(ProtoError::BufferTooShort(buf.len()));
    }
    let compressed = match buf[0] {
        0x00 => false,
        0x01 => true,
        other => return Err(ProtoError::InvalidCompressionFlag(other)),
    };
    let mut len_bytes = [0u8; 4];
    len_bytes.copy_from_slice(&buf[1..5]);
    let declared_len = u32::from_be_bytes(len_bytes) as usize;
    if declared_len > MAX_GRPC_FRAME_BYTES {
        return Err(ProtoError::MessageTooLarge {
            len: declared_len,
            max: MAX_GRPC_FRAME_BYTES,
        });
    }

    let total = 5usize.checked_add(declared_len).ok_or(ProtoError::LengthMismatch {
        declared: declared_len,
        actual: buf.len() - 5,
    })?;
    if buf.len() < total {
        return Err(ProtoError::LengthMismatch {
            declared: declared_len,
            actual: buf.len() - 5,
        });
    }

    let payload = buf[5..total].to_vec();
    Ok((compressed, payload))
}

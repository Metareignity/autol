use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Standard Kubernetes Object Metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObjectMeta {
    pub name: String,
    pub namespace: String,
    #[serde(default)]
    pub generation: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_version: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub finalizers: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deletion_timestamp: Option<String>,
    #[serde(default)]
    pub labels: HashMap<String, String>,
    #[serde(default)]
    pub annotations: HashMap<String, String>,
}

/// Persistent Storage Specification for AutoL nodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageSpec {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_class_name: Option<String>,
    pub size: String,
}

/// Compute resource requests and limits for each AutoL replica pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceRequirements {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cpu_limit: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_request: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_limit: Option<String>,
}

/// KMS Envelope Encryption Specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KmsSpec {
    /// Provider type: "vault", "aws-kms", or "mock"
    pub provider: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_role: Option<String>,
    pub key_name: String,
}

/// OIDC Zero-Trust Identity Specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcSpec {
    pub issuer_url: String,
    pub client_id: String,
}

/// Desired state specification of an AutoL Enterprise cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterpriseSpec {
    /// ConfigMap containing the primary .edl enterprise specification
    pub edl_source_config_map: String,
    /// Number of Raft consensus replicas (recommended: 3 or 5 for HA)
    pub replicas: u32,
    /// Persistent storage specification
    pub storage: StorageSpec,
    /// Optional CPU/memory requests and limits per replica pod
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceRequirements>,
    /// Optional KMS envelope encryption at rest
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kms: Option<KmsSpec>,
    /// Optional OIDC Zero-Trust perimeter configuration
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcSpec>,
}

/// Lifecycle phase of an Enterprise custom resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EnterprisePhase {
    Pending,
    Compiling,
    Synchronizing,
    Running,
    Degraded,
    Failed,
}

/// Status condition record conforming to Kubernetes standards.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterpriseCondition {
    #[serde(rename = "type")]
    pub condition_type: String,
    pub status: String,
    pub last_transition_time: String,
    pub reason: String,
    pub message: String,
}

/// Observed runtime status of an Enterprise cluster.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterpriseStatus {
    pub phase: EnterprisePhase,
    pub observed_generation: i64,
    pub ready_replicas: u32,
    pub current_term: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leader_node: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_root_hash: Option<String>,
    #[serde(default)]
    pub conditions: Vec<EnterpriseCondition>,
}

/// Custom Resource: `Enterprise` (`edsc.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnterpriseResource {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: EnterpriseSpec,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<EnterpriseStatus>,
}

/// Environment variable definition for Holon deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvVar {
    pub name: String,
    pub value: String,
}

/// Specification for a dedicated Holon driver worker pod.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolonDeploymentSpec {
    pub enterprise_ref: String,
    pub holon_name: String,
    pub driver_type: String,
    #[serde(default)]
    pub env: Vec<EnvVar>,
}

/// Custom Resource: `HolonDeployment` (`edsc.io/v1alpha1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HolonDeploymentResource {
    pub api_version: String,
    pub kind: String,
    pub metadata: ObjectMeta,
    pub spec: HolonDeploymentSpec,
}

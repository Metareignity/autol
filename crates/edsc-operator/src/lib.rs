#![forbid(unsafe_code)]

//! Kubernetes Operator and Custom Resource Definition (CRD) reconciler for AutoL.

pub mod crd;
pub mod error;
pub mod manifest;
pub mod reconciler;

pub use crd::{
    EnterpriseCondition, EnterprisePhase, EnterpriseResource, EnterpriseSpec, EnterpriseStatus,
    EnvVar, HolonDeploymentResource, HolonDeploymentSpec, KmsSpec, ObjectMeta, OidcSpec,
    ResourceRequirements, StorageSpec,
};
pub use error::OperatorError;
pub use manifest::{render_enterprise_crd_yaml, render_holondeployment_crd_yaml};
pub use reconciler::{
    EnterpriseReconciler, FinalizerDecision, ReconcileAction, ReconcileBackoff, ReconcileResult,
    ENTERPRISE_FINALIZER,
};

use edsc_operator::{
    render_enterprise_crd_yaml, render_holondeployment_crd_yaml, EnterprisePhase,
    EnterpriseReconciler, EnterpriseResource, EnterpriseSpec, EnterpriseStatus, FinalizerDecision,
    KmsSpec, ObjectMeta, OidcSpec, OperatorError, ReconcileAction, ReconcileBackoff,
    ResourceRequirements, StorageSpec, ENTERPRISE_FINALIZER,
};
use std::collections::HashMap;

fn sample_enterprise(replicas: u32) -> EnterpriseResource {
    EnterpriseResource {
        api_version: "edsc.io/v1alpha1".to_string(),
        kind: "Enterprise".to_string(),
        metadata: ObjectMeta {
            name: "autocorp-saas".to_string(),
            namespace: "enterprise-system".to_string(),
            generation: 1,
            resource_version: None,
            finalizers: vec![ENTERPRISE_FINALIZER.to_string()],
            deletion_timestamp: None,
            labels: HashMap::new(),
            annotations: HashMap::new(),
        },
        spec: EnterpriseSpec {
            edl_source_config_map: "autocorp-saas-edl".to_string(),
            replicas,
            storage: StorageSpec {
                storage_class_name: Some("fast-ssd".to_string()),
                size: "50Gi".to_string(),
            },
            resources: Some(ResourceRequirements {
                cpu_request: Some("1".to_string()),
                cpu_limit: Some("4".to_string()),
                memory_request: Some("1Gi".to_string()),
                memory_limit: Some("4Gi".to_string()),
            }),
            kms: Some(KmsSpec {
                provider: "vault".to_string(),
                vault_role: Some("edsc-operator".to_string()),
                key_name: "enterprise-kek".to_string(),
            }),
            oidc: Some(OidcSpec {
                issuer_url: "https://auth.enterprise.internal/realms/autol".to_string(),
                client_id: "edsc-control-plane".to_string(),
            }),
        },
        status: None,
    }
}

#[test]
fn test_reconcile_initial_provisions_all_services_and_statefulset() {
    let reconciler = EnterpriseReconciler::new();
    let enterprise = sample_enterprise(3);

    let result = reconciler.reconcile(&enterprise).expect("Reconcile succeeds");

    assert_eq!(result.actions.len(), 3);
    assert_eq!(
        result.actions[0],
        ReconcileAction::CreateHeadlessService {
            name: "autocorp-saas-peers".to_string(),
            namespace: "enterprise-system".to_string(),
            port: 9090,
        }
    );
    assert_eq!(
        result.actions[1],
        ReconcileAction::CreateClusterService {
            name: "autocorp-saas-grpc".to_string(),
            namespace: "enterprise-system".to_string(),
            grpc_port: 8080,
        }
    );
    assert_eq!(
        result.actions[2],
        ReconcileAction::CreateStatefulSet {
            name: "autocorp-saas".to_string(),
            namespace: "enterprise-system".to_string(),
            replicas: 3,
            storage_size: "50Gi".to_string(),
            storage_class_name: Some("fast-ssd".to_string()),
            resources: Some(ResourceRequirements {
                cpu_request: Some("1".to_string()),
                cpu_limit: Some("4".to_string()),
                memory_request: Some("1Gi".to_string()),
                memory_limit: Some("4Gi".to_string()),
            }),
        }
    );

    assert_eq!(result.status.phase, EnterprisePhase::Running);
    assert_eq!(result.status.ready_replicas, 3);
    assert_eq!(result.status.conditions.len(), 4);

    let ready_cond = result.status.conditions.iter().find(|c| c.condition_type == "Ready").unwrap();
    assert_eq!(ready_cond.status, "True");

    let quorum_cond = result.status.conditions.iter().find(|c| c.condition_type == "RaftQuorumMaintained").unwrap();
    assert_eq!(quorum_cond.status, "True");

    let kms_cond = result.status.conditions.iter().find(|c| c.condition_type == "KmsEncrypted").unwrap();
    assert_eq!(kms_cond.status, "True");

    let oidc_cond = result.status.conditions.iter().find(|c| c.condition_type == "ZeroTrustAuthConfigured").unwrap();
    assert_eq!(oidc_cond.status, "True");
}

#[test]
fn test_reconcile_scaling_generates_replica_update() {
    let reconciler = EnterpriseReconciler::new();
    let mut enterprise = sample_enterprise(5);
    enterprise.status = Some(EnterpriseStatus {
        phase: EnterprisePhase::Running,
        observed_generation: 1,
        ready_replicas: 3,
        current_term: 2,
        leader_node: Some("autocorp-saas-0".to_string()),
        state_root_hash: None,
        conditions: Vec::new(),
    });

    let result = reconciler.reconcile(&enterprise).expect("Scaling reconcile succeeds");

    let scale_action = result.actions.iter().find(|a| matches!(a, ReconcileAction::UpdateStatefulSetReplicas { .. })).unwrap();
    assert_eq!(
        scale_action,
        &ReconcileAction::UpdateStatefulSetReplicas {
            name: "autocorp-saas".to_string(),
            namespace: "enterprise-system".to_string(),
            target_replicas: 5,
        }
    );
}

#[test]
fn test_plan_rolling_restart_with_quorum_safety() {
    let reconciler = EnterpriseReconciler::new();
    let enterprise = sample_enterprise(3);

    let restart_plan = reconciler.plan_rolling_restart(&enterprise).expect("Restart plan succeeds");
    assert_eq!(restart_plan.len(), 3);
    assert_eq!(
        restart_plan[0],
        ReconcileAction::RestartPod {
            pod_name: "autocorp-saas-2".to_string(),
            namespace: "enterprise-system".to_string(),
        }
    );
    assert_eq!(
        restart_plan[1],
        ReconcileAction::RestartPod {
            pod_name: "autocorp-saas-1".to_string(),
            namespace: "enterprise-system".to_string(),
        }
    );
    assert_eq!(
        restart_plan[2],
        ReconcileAction::RestartPod {
            pod_name: "autocorp-saas-0".to_string(),
            namespace: "enterprise-system".to_string(),
        }
    );

    // Invalid replicas
    let invalid = sample_enterprise(0);
    let err = reconciler.reconcile(&invalid).unwrap_err();
    assert!(matches!(err, OperatorError::InvalidSpec(_)));
}

#[test]
fn test_crd_yaml_rendering() {
    let ent_yaml = render_enterprise_crd_yaml();
    assert!(ent_yaml.contains("kind: CustomResourceDefinition"));
    assert!(ent_yaml.contains("name: enterprises.edsc.io"));
    assert!(ent_yaml.contains("edlSourceConfigMap"));

    let holon_yaml = render_holondeployment_crd_yaml();
    assert!(holon_yaml.contains("kind: CustomResourceDefinition"));
    assert!(holon_yaml.contains("name: holondeployments.edsc.io"));
    assert!(holon_yaml.contains("driverType"));
}

#[test]
fn test_finalizer_lifecycle_and_deletion_cleanup() {
    let reconciler = EnterpriseReconciler::new();
    let mut enterprise = sample_enterprise(3);

    // 1. Missing finalizer, active -> AddFinalizer
    enterprise.metadata.finalizers.clear();
    assert_eq!(
        reconciler.finalizer_decision(&enterprise),
        FinalizerDecision::AddFinalizer
    );

    // 2. Finalizer present, active -> Apply
    enterprise
        .metadata
        .finalizers
        .push(ENTERPRISE_FINALIZER.to_string());
    assert_eq!(
        reconciler.finalizer_decision(&enterprise),
        FinalizerDecision::Apply
    );

    // 3. Finalizer present, deleting -> Cleanup with ordered deletions then RemoveFinalizer
    enterprise.metadata.deletion_timestamp = Some("2026-12-23T00:00:00Z".to_string());
    assert_eq!(
        reconciler.finalizer_decision(&enterprise),
        FinalizerDecision::Cleanup
    );
    let res = reconciler.reconcile(&enterprise).expect("cleanup reconcile");
    assert_eq!(res.actions.len(), 4);
    assert!(matches!(res.actions[0], ReconcileAction::DeleteStatefulSet { .. }));
    assert!(matches!(res.actions[1], ReconcileAction::DeleteService { .. }));
    assert!(matches!(res.actions[2], ReconcileAction::DeleteService { .. }));
    assert!(matches!(res.actions[3], ReconcileAction::RemoveFinalizer { .. }));
    assert!(res.status.conditions.iter().any(|c| c.condition_type == "Terminating"));

    // 4. Finalizer removed, deleting -> Done (no-op)
    enterprise.metadata.finalizers.clear();
    assert_eq!(
        reconciler.finalizer_decision(&enterprise),
        FinalizerDecision::Done
    );
    let done = reconciler.reconcile(&enterprise).expect("done reconcile");
    assert!(done.actions.is_empty());
}

#[test]
fn test_rolling_restart_blocks_quorum_loss_and_backoff_resets() {
    let reconciler = EnterpriseReconciler::new();
    let mut enterprise = sample_enterprise(3);
    // 3-node cluster needs quorum = 2; with only 2 ready, removing 1 drops to 1 < 2.
    enterprise.status = Some(EnterpriseStatus {
        phase: EnterprisePhase::Degraded,
        observed_generation: 1,
        ready_replicas: 2,
        current_term: 3,
        leader_node: Some("autocorp-saas-0".to_string()),
        state_root_hash: None,
        conditions: Vec::new(),
    });
    assert!(matches!(
        reconciler.plan_rolling_restart(&enterprise),
        Err(OperatorError::QuorumViolation {
            total_replicas: 2,
            required_quorum: 2
        })
    ));

    // Exponential backoff grows, caps, and resets after idle window
    let mut backoff = ReconcileBackoff::new(2, 10, 60);
    assert_eq!(backoff.next_delay_sec(100), 2);
    assert_eq!(backoff.next_delay_sec(110), 4);
    assert_eq!(backoff.next_delay_sec(120), 8);
    assert_eq!(backoff.next_delay_sec(130), 10);
    assert_eq!(backoff.next_delay_sec(200), 2); // > 60s since 130
    backoff.reset();
    assert_eq!(backoff.attempts(), 0);
}

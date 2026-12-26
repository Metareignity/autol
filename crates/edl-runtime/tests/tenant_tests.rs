use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, TenantId, TenantManager, TenantQuota};

#[test]
fn test_tenant_rate_limiting_and_quota_enforcement() {
    let mut manager = TenantManager::new();
    let tenant = TenantId::new("tenant-acme");

    let quota = TenantQuota {
        max_in_flight_tasks: 2,
        rate_limit_per_second: 5.0, // 5 requests/sec, bucket burst = 10
        max_daily_spend_usd: 100_000,
    };

    manager.register_tenant(tenant.clone(), quota, 0.0);

    // First 2 in-flight admissions should succeed
    assert!(manager.try_admit_task(&tenant, 0.0).is_ok());
    assert!(manager.try_admit_task(&tenant, 0.0).is_ok());
    assert_eq!(manager.in_flight_count(&tenant), 2);

    // 3rd admission exceeds max_in_flight_tasks (2)
    let err = manager.try_admit_task(&tenant, 0.0);
    assert!(err.is_err(), "Should reject due to in-flight tasks limit");
    assert!(err.unwrap_err().to_string().contains("in-flight tasks limit"));

    // Release one task
    manager.release_task(&tenant);
    assert_eq!(manager.in_flight_count(&tenant), 1);

    // Now admitting another task succeeds
    assert!(manager.try_admit_task(&tenant, 0.0).is_ok());
}

#[test]
fn test_tenant_distinct_state_roots_and_storage_keys() {
    let source = include_str!("../../../templates/saas_company.edl");
    let ast = parse_edl(source).expect("parse EDL");
    let net = CyberneticPetriNet::link(&ast).expect("link net");
    let kernel = LiveCloudKernel::new(net, None);

    let manager = TenantManager::new();
    let tenant_a = TenantId::new("org_alpha");
    let tenant_b = TenantId::new("org_beta");

    // Keys are strictly partitioned
    let key_a = TenantManager::storage_key(&tenant_a, "Treasury");
    let key_b = TenantManager::storage_key(&tenant_b, "Treasury");
    assert_ne!(key_a, key_b);
    assert_eq!(key_a, b"org_alpha:Treasury");
    assert_eq!(key_b, b"org_beta:Treasury");

    // Cryptographic roots are distinct per tenant
    let root_a = manager.compute_tenant_state_root(&tenant_a, &kernel);
    let root_b = manager.compute_tenant_state_root(&tenant_b, &kernel);
    assert_ne!(root_a, root_b, "Each tenant must yield an independent state root hash");
    assert!(root_a.starts_with("0x"));
    assert!(root_b.starts_with("0x"));
}

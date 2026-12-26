#![forbid(unsafe_code)]

use edsc_cli::world_sim::{run_high_fidelity_world_sim, WorldSimConfig};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, OnceLock};

fn sim_test_guard() -> MutexGuard<'static, ()> {
    static GUARD: OnceLock<Mutex<()>> = OnceLock::new();
    GUARD
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

#[test]
fn black_box_high_fidelity_world_sim_against_live_production_daemon() {
    let _guard = sim_test_guard();
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let edl_path = manifest_dir.join("../../examples/autosaas_micro_1k.edl");
    let edsc_bin = PathBuf::from(env!("CARGO_BIN_EXE_edsc"));
    let work_root = std::env::temp_dir().join(format!(
        "autol-world-sim-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work_root);

    let mut cfg = WorldSimConfig::new(edl_path, edsc_bin, work_root.clone());
    cfg.customers = 4;
    cfg.billing_cycles = 1;
    cfg.leads = 3;
    cfg.support_tickets = 2;
    cfg.code_issues = 2;
    cfg.alerts = 1;
    cfg.saas_chaos_every_n = 1;
    cfg.cli_fail_every_n = 0;
    cfg.crash_and_recover = true;
    cfg.seed = 77;

    let report = run_high_fidelity_world_sim(cfg).expect("high-fidelity world sim succeeds");

    // Security & boundary invariants must hold 100% under --production
    assert!(report.unauthorized_post_rejected, "unauthenticated POST must return 401");
    assert!(report.invalid_hmac_rejected, "forged webhook HMAC must fail closed");
    assert!(
        !report.benchmark_self_sustaining,
        "simulated livemode=false payments must NEVER count toward self_sustaining"
    );
    assert!(
        report.ledger_floors_intact,
        "no ledger may breach its floor: blockers={:?}",
        report.benchmark_blockers
    );

    // Multi-channel ingress + deduplication across crash recovery
    assert!(report.ingress_accepted >= 6, "expected multi-channel webhooks accepted: {:?}", report);
    assert_eq!(report.ingress_rejected, 0, "valid webhooks unexpectedly rejected: {:?}", report);
    assert!(
        report.ingress_duplicates_rejected >= 3,
        "replayed webhooks after SIGKILL crash must return 409 Conflict: {:?}",
        report
    );

    // Real SIGKILL crash & WAL recovery
    assert!(report.crash_recovery_passed, "daemon crash recovery failed: {:?}", report);
    assert!(report.post_recovery_wal_seq >= report.pre_crash_wal_seq);
    assert!(report.founder_decisions_signed >= 1, "genesis / founder decision ratification expected");

    // Outbound SaaS delivery + 503 chaos retry recovery + zero stranded outbox items
    assert!(
        report.saas_requests_delivered >= 2,
        "expected outbound @egress deliveries to external SaaS mock server: {:?}",
        report
    );
    assert!(
        report.saas_chaos_errors_injected >= 1,
        "expected injected 503 SaaS outage to be retried via outbox: {:?}",
        report
    );
    assert_eq!(report.outbox_pending, 0, "outbox should drain completely: {:?}", report);
    assert!(
        report.tasks_passed + report.tasks_failed >= 1,
        "expected settled sandboxed tasks in vitals ledger: {:?}",
        report
    );

    let _ = std::fs::remove_dir_all(&work_root);
}

#[test]
fn worker_failure_mode_records_failed_tasks_and_preserves_floors() {
    let _guard = sim_test_guard();
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let edl_path = manifest_dir.join("../../examples/autosaas_micro_1k.edl");
    let edsc_bin = PathBuf::from(env!("CARGO_BIN_EXE_edsc"));
    let work_root = std::env::temp_dir().join(format!(
        "autol-world-sim-fail-test-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work_root);

    let mut cfg = WorldSimConfig::new(edl_path, edsc_bin, work_root.clone());
    cfg.customers = 2;
    cfg.leads = 1;
    cfg.support_tickets = 1;
    cfg.code_issues = 1;
    cfg.alerts = 1;
    cfg.saas_chaos_every_n = 0;
    cfg.cli_fail_every_n = 1;
    cfg.crash_and_recover = false;
    cfg.seed = 99;

    let report = run_high_fidelity_world_sim(cfg).expect("worker failure world sim succeeds");
    assert!(!report.benchmark_self_sustaining);
    assert!(report.ledger_floors_intact, "floors breached: {:?}", report.benchmark_blockers);
    assert!(report.tasks_failed >= 1, "expected failing worker shim to record task failures: {:?}", report);

    let _ = std::fs::remove_dir_all(&work_root);
}

#[test]
fn simulates_micro_software_corp_with_zero_ingress_egress_and_custom_human() {
    let _guard = sim_test_guard();
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let edl_path = manifest_dir.join("../../examples/micro_software_corp.edl");
    let edsc_bin = PathBuf::from(env!("CARGO_BIN_EXE_edsc"));
    let work_root = std::env::temp_dir().join(format!(
        "autol-world-sim-micro-corp-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work_root);

    let mut cfg = WorldSimConfig::new(edl_path, edsc_bin, work_root.clone());
    cfg.customers = 2;
    cfg.events_per_route = 2;
    cfg.saas_chaos_every_n = 0;
    cfg.cli_fail_every_n = 0;
    cfg.crash_and_recover = true;
    cfg.seed = 101;

    let report = run_high_fidelity_world_sim(cfg).expect("micro_software_corp world sim succeeds");
    assert!(report.unauthorized_post_rejected);
    assert!(report.invalid_hmac_rejected);
    assert!(report.ledger_floors_intact, "floors breached: {:?}", report.benchmark_blockers);
    assert!(
        report.seeded_entry_queues.iter().any(|q| q == "#Feature<SPECIFIED>"),
        "expected unrouted entry queue #Feature<SPECIFIED> seeded: {:?}",
        report.seeded_entry_queues
    );
    assert!(report.crash_recovery_passed, "crash recovery failed: {:?}", report);
    assert!(report.ingress_accepted >= 2, "expected operating-ledger stripe cohort accepted: {:?}", report);
    assert!(report.ingress_duplicates_rejected >= 1, "expected 409 replay rejection: {:?}", report);
    assert!(report.tasks_passed >= 1, "expected BuilderSwarm/RedTeamAuditor tasks to pass: {:?}", report);

    let _ = std::fs::remove_dir_all(&work_root);
}

#[test]
fn simulates_genesis_micro_corp_without_humans_or_escrow() {
    let _guard = sim_test_guard();
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let edl_path = manifest_dir.join("../../examples/genesis_micro_corp/genesis.edl");
    let edsc_bin = PathBuf::from(env!("CARGO_BIN_EXE_edsc"));
    let work_root = std::env::temp_dir().join(format!(
        "autol-world-sim-genesis-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work_root);

    let mut cfg = WorldSimConfig::new(edl_path, edsc_bin, work_root.clone());
    cfg.customers = 2;
    cfg.events_per_route = 2;
    cfg.saas_chaos_every_n = 0;
    cfg.cli_fail_every_n = 0;
    cfg.crash_and_recover = true;
    cfg.seed = 202;

    let report = run_high_fidelity_world_sim(cfg).expect("genesis world sim succeeds");
    assert!(report.unauthorized_post_rejected);
    assert!(report.invalid_hmac_rejected);
    assert!(report.ledger_floors_intact, "floors breached: {:?}", report.benchmark_blockers);
    assert!(
        report.seeded_entry_queues.iter().any(|q| q == "#BugTicket<REPORTED>"),
        "expected unrouted entry queue #BugTicket<REPORTED> seeded: {:?}",
        report.seeded_entry_queues
    );
    assert!(report.crash_recovery_passed, "crash recovery failed: {:?}", report);
    assert_eq!(report.ingress_rejected, 0, "no disputes should fail on escrow-less genesis: {:?}", report.ingress_errors);
    assert!(report.tasks_passed >= 1, "expected developer/qa_engineer tasks to pass: {:?}", report);

    let _ = std::fs::remove_dir_all(&work_root);
}

#[test]
fn simulates_arbitrary_custom_edl_with_non_usd_ledger_and_custom_shopify_ingress() {
    let _guard = sim_test_guard();
    let work_root = std::env::temp_dir().join(format!(
        "autol-world-sim-custom-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work_root);
    std::fs::create_dir_all(&work_root).unwrap();

    let custom_edl_path = work_root.join("custom_widget_corp.edl");
    let custom_edl = r#"@enterprise CustomWidgetCorp {
    $ledger CreditsVault<CRD> { init: 2000, floor: 100 }
    #entity WidgetOrder { id: string }
    ~fsm #WidgetOrder: [QUEUED -> FULFILLED | HALTED | FAILED] end: [FULFILLED, FAILED]

    *ai FulfillmentNode {
        driver: "claude-3-7-sonnet"
        allow_tools: ["shopify:fulfill_order", "filesystem:*"]
        deny_tools: ["treasury:withdraw"]
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 1.0) }
    }

    *human OverseerChef {
        driver: "human-steward-chief"
        allow_tools: ["treasury:*", "shopify:fulfill_order"]
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(19.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #WidgetOrder<QUEUED> -> *FulfillmentNode
        spend: $CreditsVault => 25
        ok: -> #WidgetOrder<FULFILLED>
        err: ?escalate -> #WidgetOrder<HALTED>

    #WidgetOrder<HALTED> -> *OverseerChef
        spend: $CreditsVault => 10
        ok: -> #WidgetOrder<FULFILLED>
        err: ?escalate -> #WidgetOrder<FAILED>

    @ingress shopify "order.paid" -> #WidgetOrder<QUEUED>
    @egress #WidgetOrder<FULFILLED> -> shopify "fulfill_order" { task_id: task_id, transition: transition }
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *OverseerChef
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;
    std::fs::write(&custom_edl_path, custom_edl).unwrap();

    let edsc_bin = PathBuf::from(env!("CARGO_BIN_EXE_edsc"));
    let mut cfg = WorldSimConfig::new(custom_edl_path, edsc_bin, work_root.join("sim"));
    cfg.events_per_route = 3;
    cfg.saas_chaos_every_n = 1;
    cfg.cli_fail_every_n = 0;
    cfg.crash_and_recover = true;
    cfg.seed = 303;

    let report = run_high_fidelity_world_sim(cfg).expect("arbitrary custom EDL sim succeeds");
    assert_eq!(report.enterprise_name, "CustomWidgetCorp");
    assert!(report.unauthorized_post_rejected);
    assert!(report.invalid_hmac_rejected);
    assert!(report.ledger_floors_intact, "floors breached: {:?}", report.benchmark_blockers);
    assert_eq!(report.declared_ingress_routes, 1);
    assert_eq!(report.declared_egress_count, 1);
    assert!(report.seeded_entry_queues.is_empty());
    assert_eq!(report.ingress_accepted, 3, "expected 3 shopify order.paid events accepted: {:?}", report);
    assert_eq!(report.ingress_rejected, 0, "unexpected custom ingress rejections: {:?}", report.ingress_errors);
    assert!(report.ingress_duplicates_rejected >= 2, "expected 409 idempotency on custom shopify route: {:?}", report);
    assert!(report.crash_recovery_passed, "crash recovery failed: {:?}", report);
    assert!(report.saas_requests_delivered >= 2, "expected shopify connector deliveries: {:?}", report);
    assert!(
        report.saas_paths_hit.contains_key("/connectors/shopify"),
        "expected arbitrary custom connector path /connectors/shopify hit: {:?}",
        report.saas_paths_hit
    );
    assert!(report.saas_chaos_errors_injected >= 1, "expected 503 retry recovery: {:?}", report);
    assert_eq!(report.outbox_pending, 0, "expected outbox drained: {:?}", report);
    assert!(report.tasks_passed >= 1, "expected FulfillmentNode tasks to pass: {:?}", report);

    let _ = std::fs::remove_dir_all(&work_root);
}

#[test]
fn black_box_kms_vault_live_onboarding_and_aws_sigv4_survives_sigkill() {
    let _guard = sim_test_guard();
    let work_root = std::env::temp_dir().join(format!(
        "autol-world-sim-vault-e2e-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&work_root);
    std::fs::create_dir_all(&work_root).unwrap();

    let edl_path = work_root.join("vault_e2e_corp.edl");
    let edl = r#"@enterprise VaultE2ECorp {
    $ledger Vault<USD> { init: 5000, floor: 100 }
    #entity Order { id: string }
    ~fsm #Order: [QUEUED -> SYNCED | FAILED] end: [SYNCED, FAILED]

    *ai Worker {
        driver: "claude-3-7-sonnet"
        allow_tools: ["shopify:*", "aws_s3:*"]
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 1.0) }
    }

    #Order<QUEUED> -> *Worker
        spend: $Vault => 20
        ok: -> #Order<SYNCED>
        err: ?escalate -> #Order<FAILED>

    @ingress shopify "order.paid" -> #Order<QUEUED>
    @egress #Order<SYNCED> -> shopify "fulfill_order" { task_id: task_id, transition: transition }
    @egress #Order<SYNCED> -> aws_s3 "put_object" { task_id: task_id, transition: transition }
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *Worker
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;
    std::fs::write(&edl_path, edl).unwrap();

    let edsc_bin = PathBuf::from(env!("CARGO_BIN_EXE_edsc"));
    let mut cfg = WorldSimConfig::new(edl_path, edsc_bin, work_root.join("sim"));
    cfg.events_per_route = 3;
    cfg.saas_chaos_every_n = 3;
    cfg.cli_fail_every_n = 0;
    cfg.crash_and_recover = true;
    cfg.use_kms_vault_onboarding = true;
    cfg.seed = 404;

    let report = run_high_fidelity_world_sim(cfg).expect("KMS Vault world sim succeeds");
    assert_eq!(report.enterprise_name, "VaultE2ECorp");
    assert!(report.unauthorized_post_rejected);
    assert!(report.invalid_hmac_rejected);
    assert!(report.crash_recovery_passed);
    assert!(
        report.vault_bindings_count >= 2,
        "expected KMS vault bindings persisted across SIGKILL crash: {:?}",
        report
    );
    assert!(
        report.sigv4_headers_observed >= 1,
        "expected real AWS4-HMAC-SHA256 SigV4 header signed from KMS vault STS creds: {:?}",
        report
    );
    assert_eq!(report.ingress_accepted, 3);
    assert_eq!(report.ingress_rejected, 0);
    assert!(report.ingress_duplicates_rejected >= 2);
    assert!(report.saas_paths_hit.contains_key("/connectors/shopify"));
    assert!(report.saas_paths_hit.contains_key("/connectors/aws_s3"));
    assert_eq!(report.outbox_pending, 0);

    let _ = std::fs::remove_dir_all(&work_root);
}

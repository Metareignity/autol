use edl_ast::EnterpriseAst;
use edl_checker::check_ast;
use edl_assurance::{AssuranceError, ExecutionProof, SingleActorProof};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, RuntimeError, TaskSubmission, WorkspaceSandboxManager};
use std::fs;
use std::path::PathBuf;

#[test]
fn test_zero_test_pass_count_is_rejected() {
    let fake_proof = SingleActorProof::GitCiProof {
        commit_sha: "1234567890abcdef".to_string(),
        tree_hash: "a".repeat(64),
        ci_pipeline_id: 42,
        test_pass_count: 0, // Zero tests executed!
        ci_exit_code: 0,
    };

    let res = fake_proof.verify();
    assert!(
        res.is_err(),
        "GitCiProof with zero tests must be rejected by proof verifier"
    );
    match res.unwrap_err() {
        AssuranceError::QuarantineViolation(msg) => {
            assert!(msg.contains("Zero tests executed"));
        }
        other => panic!("Expected QuarantineViolation, got {:?}", other),
    }
}

#[test]
fn test_missing_proof_rejected_by_kernel() {
    let edl = r#"
@enterprise TestEnterprise {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Item { id: string }
    ~fsm #Item: [PENDING -> DONE] end: [DONE]

    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 10
        level: "L1"
        driver: "cli"
        scope: ["items/*"]
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #Item<PENDING> -> *worker
        ok: -> #Item<DONE>
        err: ?escalate -> #Item<PENDING>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *worker
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;
    let ast: EnterpriseAst = parse_edl(edl).unwrap();
    check_ast(&ast).unwrap();
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let mut kernel = LiveCloudKernel::new(net, None);

    // Inject token
    let p_pending = kernel
        .net
        .places
        .iter()
        .position(|p| p.name.contains("PENDING"))
        .unwrap();
    if let PlaceKind::EntityQueue { ref mut count, .. } = kernel.net.places[p_pending].kind {
        *count = 1;
    }

    let claim = kernel.claim_task("worker").expect("Claim succeeds");
    let submission_without_proof = TaskSubmission {
        task_id: claim.task_id,
        transition_id: claim.transition_id,
        actor_name: "worker".to_string(),
        passed: true,
        latency_sec: 1.0,
        payload: serde_json::json!({}),
        signature_hex: None,
        proof: None, // Missing proof!
    };

    let submit_res = kernel.submit_task(submission_without_proof);
    assert!(
        submit_res.is_err(),
        "Kernel must reject task submission without proof"
    );
    assert!(
        submit_res.unwrap_err().to_string().contains("MISSING_PROOF_OF_EXECUTION"),
        "Error must explicitly cite missing proof of execution"
    );
}

#[test]
fn test_sandbox_scope_violation_rejected() {
    let sandbox_dir = PathBuf::from("target/test_workspaces/scope_guard");
    let _ = fs::remove_dir_all(&sandbox_dir);
    fs::create_dir_all(&sandbox_dir).unwrap();
    let sm = WorkspaceSandboxManager::new(&sandbox_dir);

    let ws = sandbox_dir.join("worker_ws");
    fs::create_dir_all(ws.join("src")).unwrap();

    // 1. Authorized file in scope ["src/*"]
    fs::write(ws.join("src/lib.rs"), "pub fn valid() {}").unwrap();

    let scope = vec!["src/*".to_string()];
    let res = sm.verify_scope_compliance(&ws, &scope);
    assert!(res.is_ok(), "Authorized files in scope must pass");

    // 2. Malicious / rogue out-of-scope file
    fs::write(ws.join("malicious_script.sh"), "rm -rf /").unwrap();

    let rogue_res = sm.verify_scope_compliance(&ws, &scope);
    assert!(
        rogue_res.is_err(),
        "Out-of-scope files must be caught and rejected"
    );
    match rogue_res.unwrap_err() {
        RuntimeError::WorkspaceScopeViolation(msg) => {
            assert!(msg.contains("SCOPE_BOUNDARY_VIOLATION"));
            assert!(msg.contains("malicious_script.sh"));
        }
        other => panic!("Expected WorkspaceScopeViolation, got {:?}", other),
    }
}

#[test]
fn test_failed_task_restitutes_token_without_err_place() {
    let edl = r#"
@enterprise RestitutionEnterprise {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [OPEN -> CLOSED] end: [CLOSED]

    *ai engineer {
        headcount: 1
        shifts: 1
        wage_daily: 10
        level: "L2"
        driver: "cli"
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    // Transition WITHOUT err_place (bypasses check_ast to simulate unhandled or legacy transition)
    #Ticket<OPEN> -> *engineer
        ok: -> #Ticket<CLOSED>
}
"#;
    let ast: EnterpriseAst = parse_edl(edl).unwrap();
    // Bypassing check_ast to test kernel-level fallback restitution when err_place is None
    let net = CyberneticPetriNet::link(&ast).unwrap();
    let mut kernel = LiveCloudKernel::new(net, None);

    let p_open = kernel
        .net
        .places
        .iter()
        .position(|p| p.name.contains("OPEN"))
        .unwrap();

    // Initial count is 1
    if let PlaceKind::EntityQueue { ref mut count, .. } = kernel.net.places[p_open].kind {
        *count = 1;
    }

    let claim = kernel.claim_task("engineer").unwrap();
    // In-flight count is now 0
    if let PlaceKind::EntityQueue { count, .. } = kernel.net.places[p_open].kind {
        assert_eq!(count, 0, "Token was consumed on claim");
    }

    // Agent reports failure: passed = false
    let failed_submission = TaskSubmission {
        task_id: claim.task_id,
        transition_id: claim.transition_id,
        actor_name: "engineer".to_string(),
        passed: false, // FAILED!
        latency_sec: 1.0,
        payload: serde_json::json!({ "error": "compiler error" }),
        signature_hex: None,
        proof: Some(ExecutionProof::Single(SingleActorProof::GitCiProof {
            commit_sha: "abcdef1234567890".to_string(),
            tree_hash: "b".repeat(64),
            ci_pipeline_id: 99,
            test_pass_count: 1,
            ci_exit_code: 0,
        })),
    };

    kernel.submit_task(failed_submission).unwrap();

    // Restitution verified: token must return to OPEN place!
    if let PlaceKind::EntityQueue { count, .. } = kernel.net.places[p_open].kind {
        assert_eq!(
            count, 1,
            "Failed task without err_place must restitute token back to source place"
        );
    }
}

#[test]
fn test_verify_contract_parsed_from_edl() {
    let edl = r#"
@enterprise VerificationContractEnterprise {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Job { id: string }
    ~fsm #Job: [INIT -> DONE] end: [DONE]

    *ai dev {
        headcount: 1
        shifts: 1
        wage_daily: 10
        level: "L3"
        driver: "cli"
        scope: ["jobs/*"]
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #Job<INIT> -> *dev
        task: "unit_test_job" {
            difficulty: D2_Scoped,
            accuracy: Strict,
            risk: low,
            domain: SoftwareEngineering,
            category: UnitTestSuite,
            sla_seconds: 120,
            verify: ["has_changes", "lf_only"],
            min_tests: 3
        }
        ok: -> #Job<DONE>
        err: ?escalate -> #Job<INIT>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *dev
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}
"#;
    let ast: EnterpriseAst = parse_edl(edl).expect("Must parse verify contract in EDL");
    check_ast(&ast).expect("Must verify AST");
    let net = CyberneticPetriNet::link(&ast).expect("Must link AST");

    let t = &net.transitions[0];
    let task_desc = t.task.as_ref().expect("Task descriptor must exist");
    assert_eq!(task_desc.verify.len(), 2);
    // Verify entries name supervisor-enforced gates (E0803), never shell commands.
    assert_eq!(task_desc.verify[0], "has_changes");
    assert_eq!(task_desc.verify[1], "lf_only");
    assert_eq!(task_desc.min_tests, Some(3));
}

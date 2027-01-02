//! End-to-end verification of the first-class Decision Plane:
//! - DecisionDriver request/response formatting, calibrated gray-band outcome evaluation, proofs
//! - EDL `@decision` parsing, round-trip formatting, and checker rules E1901–E1904
//! - ProductionDriverBackend routing (decision drivers bypass CLI harness requirement)
//! - Autonomy upward-only ratchet

use edl_checker::check_ast;
use edl_assurance::{ExecutionProof, SingleActorProof};
use edl_drivers::{format_decision_payload, parse_decision_response, DecisionBackendKind, DecisionConfig, DecisionOutcome, DecisionQuestion, DecisionRequest, DecisionResponse, DecisionVerdict, MockDecisionTransport};
use edl_parser::parse_edl;
use edl_runtime::{PendingTask, TaskClaim};
use edsc_cli::supervisor::autonomy::{classify_path, ratchet_with_decision, Tier};
use edsc_cli::supervisor::{ProductionDriverBackend, TaskWorkerBackend};
use std::sync::Arc;

#[test]
fn decision_driver_formats_parses_and_evaluates_bands() {
    assert!(DecisionBackendKind::is_decision_driver_name("gemini-decision-2"));
    assert!(DecisionBackendKind::is_decision_driver_name("mammoth-1"));
    assert!(DecisionBackendKind::is_decision_driver_name("decision:jev-fast"));
    assert!(!DecisionBackendKind::is_decision_driver_name("claude"));
    assert!(!DecisionBackendKind::is_decision_driver_name("opencode"));

    let cfg = DecisionConfig::gemini_decision("gemini-decision-2", "gk_test");
    assert_eq!(cfg.auth_headers(), vec![("x-goog-api-key".to_string(), "gk_test".to_string())]);

    let req = DecisionRequest {
        context: "Customer ticket asking for refund".to_string(),
        questions: vec![
            DecisionQuestion::bool("is_valid", "Is this ticket valid?"),
            DecisionQuestion::choice("urgency", "How urgent?", ["low", "normal", "critical"]),
        ],
        escalate_band: (0.35, 0.75),
    };
    let payload = format_decision_payload(&cfg, &req);
    assert_eq!(payload["model"], "gemini-decision-2");
    assert_eq!(payload["questions"].as_array().unwrap().len(), 2);

    let pass_body = r#"{"verdicts":[{"key":"is_valid","answer":true,"probability":0.94},{"key":"urgency","answer":"normal","probability":0.88}]}"#;
    let pass_resp = parse_decision_response(&cfg, &req, pass_body, 42).unwrap();
    assert_eq!(pass_resp.evaluate_outcome((0.35, 0.75)), DecisionOutcome::Pass);
    assert!(pass_resp.to_proof().verify().is_ok());

    let reject_body = r#"{"verdicts":[{"key":"is_valid","answer":"false","probability":0.92}]}"#;
    let reject_resp = parse_decision_response(&cfg, &req, reject_body, 30).unwrap();
    assert_eq!(reject_resp.evaluate_outcome((0.35, 0.75)), DecisionOutcome::Reject);

    let gray_body = r#"{"verdicts":[{"key":"is_valid","answer":"true","probability":0.55}]}"#;
    let gray_resp = parse_decision_response(&cfg, &req, gray_body, 35).unwrap();
    assert_eq!(gray_resp.evaluate_outcome((0.35, 0.75)), DecisionOutcome::Escalate);
    assert!(gray_resp.to_proof().verify_failure_evidence().is_ok());

    let nan_resp = DecisionResponse {
        verdicts: vec![DecisionVerdict {
            key: "is_valid".into(),
            answer: "true".into(),
            probability: f64::NAN,
        }],
        provider: "mammoth".into(),
        model: "mammoth-1".into(),
        input_hash: "sha256:in".into(),
        questions_hash: "sha256:q".into(),
        duration_ms: 5,
    };
    assert_eq!(nan_resp.evaluate_outcome((0.35, 0.75)), DecisionOutcome::Escalate);
}

#[test]
fn edl_decision_parses_round_trips_and_enforces_e1901_to_e1904() {
    let valid = r#"@enterprise DecTest {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> TRIAGED -> QUARANTINED] end: [TRIAGED, QUARANTINED]
    #entity Termination { id: string }
    ~fsm #Termination: [OPEN -> REVOKED] end: [REVOKED]
    *human oversight { headcount: 1, shifts: 1, wage_daily: 0, driver: "human", ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 0.2) } }
    #Termination<OPEN> -> *oversight
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Termination<REVOKED>
        err: ?escalate -> #Termination<OPEN>
    !revoke_on #Termination<REVOKED> performer
    *ai triager { headcount: 1, shifts: 1, wage_daily: 0, scope: ["tickets/*"], deny_tools: ["treasury:*"], driver: "mammoth-1", ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) } }
    #Ticket<NEW> -> *triager
        ok: -> #Ticket<TRIAGED>
        err: ?escalate -> #Ticket<QUARANTINED>
    @decision #Ticket<NEW> {
        driver: "mammoth-1",
        questions: { is_spam: bool, urgency: ["low", "normal", "critical"] },
        escalate_band: [0.35, 0.75],
        on_reject: #Ticket<QUARANTINED>
    }
}"#;
    let ast = parse_edl(valid).expect("valid @decision should parse");
    check_ast(&ast).expect("valid @decision should pass checker");
    assert_eq!(ast.decisions.len(), 1);
    let rendered = ast.to_edl();
    let reparsed = parse_edl(&rendered).expect("rendered @decision should reparse");
    assert_eq!(reparsed.decisions.len(), 1);
    assert_eq!(reparsed.decisions[0].driver, "mammoth-1");

    let bad_state = valid.replace("@decision #Ticket<NEW>", "@decision #Ticket<MISSING>");
    let errs = check_ast(&parse_edl(&bad_state).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E1901"), "{errs:?}");

    let bad_band = valid.replace("escalate_band: [0.35, 0.75]", "escalate_band: [0.80, 0.20]");
    let errs = check_ast(&parse_edl(&bad_band).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E1902"), "{errs:?}");

    let bad_rej = valid.replace("on_reject: #Ticket<QUARANTINED>", "on_reject: #Other<NOPE>");
    let errs = check_ast(&parse_edl(&bad_rej).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E1903"), "{errs:?}");

    let bad_q = valid.replace(
        "questions: { is_spam: bool, urgency: [\"low\", \"normal\", \"critical\"] }",
        "questions: { only_one: [\"solo\"] }",
    );
    let errs = check_ast(&parse_edl(&bad_q).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E1904"), "{errs:?}");
}

#[test]
fn driver_backend_routes_decision_actors_with_mock_transport_and_proof() {
    let mock = Arc::new(MockDecisionTransport::with_verdicts(vec![DecisionVerdict {
        key: "approve_transition".into(),
        answer: "true".into(),
        probability: 0.96,
    }]));
    std::env::set_var("EDSC_GEMINI_DECISION_API_KEY", "test_gem_dec_key");
    let backend = ProductionDriverBackend::new("DecCorp", true)
        .with_require_live_ai(true)
        .with_decision_transport(mock.clone());

    assert!(backend.has_available_capacity("gemini-decision-2"));
    let task = PendingTask {
        task_id: 1,
        transition_id: 1,
        transition_name: "security_screen".into(),
        actor_name: Some("security_gate".into()),
        source_place: "#ProductFeature<CODED>".into(),
        ok_place: Some("#ProductFeature<VERIFIED>".into()),
        err_place: Some("#ProductFeature<SPEC_REJECTED>".into()),
        spends: Vec::new(),
        requires_signature: false,
        revokes: false,
    };
    let claim = TaskClaim {
        task_id: 1,
        transition_id: 1,
        actor_name: "security_gate".into(),
        max_spend_usd: 0,
        leased_at_sec: 0.0,
        ttl_sec: 60.0,
    };
    let ws = std::env::temp_dir().join("autol_dec_plane_test");
    let _ = std::fs::create_dir_all(&ws);
    let out = backend.execute_task(&task, &claim, &ws, "gemini-decision-2");
    let _ = std::fs::remove_dir_all(&ws);
    std::env::remove_var("EDSC_GEMINI_DECISION_API_KEY");

    assert!(out.passed, "expected Pass outcome: {out:?}");
    assert_eq!(out.output_payload["decision_outcome"], "Pass");
    assert!(matches!(
        out.proof,
        Some(ExecutionProof::Single(SingleActorProof::DecisionExecutionProof { .. }))
    ));
    assert_eq!(mock.recorded.lock().unwrap().len(), 1);
}

#[test]
fn autonomy_ratchet_only_raises_tier() {
    let base_t1 = classify_path("docs/guide.md");
    assert_eq!(base_t1.tier, Tier::LocalCraft);
    let raised = ratchet_with_decision(base_t1, true, "mentions billing invariants");
    assert_eq!(raised.tier, Tier::InterDepartmental);

    let base_t3 = classify_path("crates/edl-auth/src/lib.rs");
    assert_eq!(base_t3.tier, Tier::Constitutional);
    let unchanged = ratchet_with_decision(base_t3, false, "safe");
    assert_eq!(unchanged.tier, Tier::Constitutional);
}

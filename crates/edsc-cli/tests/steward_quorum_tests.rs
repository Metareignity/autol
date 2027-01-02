//! Steward seats and quorum (Phase 1, Evolution Charter law 11): seats are any actor kind on
//! independent drivers; recall and constitutional (Tier 3) design changes need signed approvals
//! from a quorum of seats; approvals are journaled and replay; a revoked seat no longer counts.

use edl_runtime::PrimitiveError;
use ed25519_dalek::{Signer, SigningKey};
use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_designer::{CompileOptions, DesignerCompiler};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::error::RuntimeError;
use edl_runtime::{LiveCloudKernel, WalJournal};
use edl_telemetry::TelemetryEngine;
use edsc_cli::server::{handle_request_with_state, ServerRuntimeState};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const EDL: &str = r#"@enterprise Governed {
    $ledger Treasury<USD> { init: 1000, floor: 100, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    *human founder {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "manual"
        ~dist { latency: LogNormal(2.0, 0.2), pass: Beta(9.9, 0.1), cost: Gamma(1.0, 1.0) }
    }
    *ai board {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["governance/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *ai auditor {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "codex"
        scope: ["audit/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *ai worker {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "agy"
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    @stewards { seats: [*founder, *board, *auditor] quorum: 2 }
    #Ticket<NEW> -> *worker
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *founder
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn sign(seed: u8, action: &str) -> [u8; 64] {
    key(seed).sign(&LiveCloudKernel::quorum_payload(action)).to_bytes()
}

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).expect("parses")).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    let mut k = LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None);
    for (seat, seed) in [("founder", 1), ("board", 2), ("auditor", 3)] {
        k.register_steward_key(seat, key(seed).verifying_key());
    }
    k
}

#[test]
fn stewards_round_trip_and_the_checker_demands_independent_seats() {
    let ast = parse_edl(EDL).unwrap();
    assert_eq!(ast.stewards.as_ref().map(|s| (s.seats.len(), s.quorum)), Some((3, 2)));
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let st = parse_edl(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}")).stewards.expect("printed");
        assert_eq!((st.seats, st.quorum), (vec!["founder".to_string(), "board".into(), "auditor".into()], 2));
    }
    assert_eq!(codes(EDL), Vec::<&str>::new(), "a human and two AI seats: any kind may hold a seat");
    assert_eq!(codes(&EDL.replace("seats: [*founder, *board, *auditor]", "seats: [*founder, *ghost, *auditor]")), vec!["E1201"]);
    assert_eq!(codes(&EDL.replace("quorum: 2", "quorum: 4")), vec!["E1202"]);
    assert_eq!(codes(&EDL.replace("quorum: 2", "quorum: 0")), vec!["E1202"]);
    assert_eq!(codes(&EDL.replace("driver: \"codex\"", "driver: \"claude\"")), vec!["E1203"], "two seats on one driver are not independent");
    let twice = EDL.replace("    @stewards", "    @stewards { seats: [*founder] quorum: 1 }\n    @stewards");
    assert!(parse_edl(&twice).unwrap_err().to_string().contains("only one @stewards"));
}

#[test]
fn approvals_are_verified_counted_once_and_unlock_recall() {
    let d = std::env::temp_dir().join(format!("stewards_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    let action = "recall:worker";

    assert!(matches!(k.approve(action, "worker", &sign(9, action)), Err(PrimitiveError::NotASteward(_))));
    assert!(matches!(k.approve(action, "board", &sign(1, action)), Err(PrimitiveError::QuorumSignatureInvalid(_))), "signed with another seat's key");
    assert!(k.recall("worker").unwrap_err().to_string().starts_with("QUORUM_REQUIRED"));
    assert_eq!(k.approve(action, "founder", &sign(1, action)), Ok(1));
    assert_eq!(k.approve(action, "founder", &sign(1, action)), Ok(1), "a seat counts once");
    assert!(!k.quorum_reached(action));
    assert_eq!(k.approve(action, "board", &sign(2, action)), Ok(2));
    assert!(k.quorum_reached(action));
    k.recall("worker").expect("quorum reached");

    // The recalled actor receives no more work.
    k.inject_tokens("#Ticket<NEW>", 1).unwrap();
    assert!(k.claim_task("worker").unwrap_err().to_string().contains("STEWARD_REVOKED"));

    // Approvals and the revocation replay.
    let mut replayed = LiveCloudKernel::new_live(CyberneticPetriNet::link(&parse_edl(EDL).unwrap()).unwrap(), None)
        .recover_from_disk(None, Some(&wal))
        .expect("replays");
    assert_eq!(replayed.quorum_approvals, k.quorum_approvals);
    assert!(replayed.revoked_stewards.contains("worker"));

    // A recalled seat no longer counts toward any quorum.
    let seat_recall = "recall:board";
    replayed.register_steward_key("founder", key(1).verifying_key());
    replayed.register_steward_key("auditor", key(3).verifying_key());
    replayed.approve(seat_recall, "founder", &sign(1, seat_recall)).unwrap();
    replayed.approve(seat_recall, "auditor", &sign(3, seat_recall)).unwrap();
    replayed.recall("board").unwrap();
    assert!(!replayed.quorum_reached(action), "founder + recalled board is no longer a quorum");
    let other = "recall:nobody";
    replayed.approve(other, "founder", &sign(1, other)).unwrap();
    assert!(matches!(replayed.approve(other, "board", &sign(2, other)), Err(PrimitiveError::StewardRevoked(_))));
}

fn bundle(src: &str) -> edl_linker::VerifiedEnterpriseBundle {
    let opts = CompileOptions { require_byzantine_liveness: false, monte_carlo_runs: 0, ..CompileOptions::default() };
    DesignerCompiler::compile_bundle(src, &opts).expect("compiles")
}

#[test]
fn constitutional_design_changes_need_a_quorum_and_ordinary_ones_do_not() {
    let mut k = kernel();
    // Ordinary change: a new state and transition (structure, no money or governance).
    let ordinary = EDL.replace("[NEW -> DONE -> FAILED] end: [DONE, FAILED]", "[NEW -> DONE -> FAILED -> ARCHIVED] end: [FAILED, ARCHIVED]").replace(
        "        err: ?escalate -> #Ticket<FAILED>\n    #entity Revocation",
        "        err: ?escalate -> #Ticket<FAILED>\n    #Ticket<DONE> -> #Ticket<ARCHIVED>\n    #entity Revocation",
    );
    k.apply_verified_bundle(&bundle(&ordinary), None).expect("no quorum needed");

    // Constitutional change: the treasury floor.
    let floor = ordinary.replace("floor: 100", "floor: 0");
    let b = bundle(&floor);
    let action = format!("design:{}", b.source_hash);
    match k.apply_verified_bundle(&b, None) {
        Err(RuntimeError::QuorumRequired { action: a }) => assert_eq!(a, action),
        other => panic!("expected QuorumRequired, got {other:?}"),
    }
    k.approve(&action, "board", &sign(2, &action)).unwrap();
    k.approve(&action, "auditor", &sign(3, &action)).unwrap();
    k.apply_verified_bundle(&b, None).expect("quorum reached");

    // Removing the stewards is itself constitutional.
    let no_stewards = floor.replace("    @stewards { seats: [*founder, *board, *auditor] quorum: 2 }\n", "");
    assert!(matches!(k.apply_verified_bundle(&bundle(&no_stewards), None), Err(RuntimeError::QuorumRequired { .. })));
}

#[test]
fn governance_routes_take_signed_approvals_and_report_state() {
    let kernel = Arc::new(RwLock::new(kernel()));
    let state = ServerRuntimeState::new(kernel.clone(), Arc::new(RwLock::new(TelemetryEngine::new())));
    let post = |path: &str, body: serde_json::Value| {
        let (code, _, out) = handle_request_with_state("POST", path, &HashMap::new(), body.to_string().as_bytes(), &state);
        (code, serde_json::from_slice::<serde_json::Value>(&out).unwrap())
    };
    let hex = |b: [u8; 64]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let action = "recall:worker";
    let (code, v) = post("/api/v1/governance/approve", serde_json::json!({ "action": action, "seat": "founder", "signature_hex": hex(sign(1, action)) }));
    assert_eq!((code, v["approvals"].as_u64()), (200, Some(1)));
    let (code, _) = post("/api/v1/governance/recall", serde_json::json!({ "actor": "worker" }));
    assert_eq!(code, 403, "no quorum yet");
    post("/api/v1/governance/approve", serde_json::json!({ "action": action, "seat": "auditor", "signature_hex": hex(sign(3, action)) }));
    let (code, v) = post("/api/v1/governance/recall", serde_json::json!({ "actor": "worker" }));
    assert_eq!((code, v["recalled"].as_str()), (200, Some("worker")));
    let (code, _, out) = handle_request_with_state("GET", "/api/v1/governance", &HashMap::new(), &[], &state);
    let v: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(code, 200);
    assert_eq!(v["stewards"]["quorum"], 2);
    assert_eq!(v["revoked"], serde_json::json!(["worker"]));
}

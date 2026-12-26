//! EU AI Act evidence pack (Phase 8): generated from the verified design and the kernel journal;
//! deterministic; reports record continuity, decisions, oversight seats (and the natural persons
//! among them), stop mechanisms and review rules.

use ed25519_dalek::{Signer, SigningKey};
use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{scan_wal, LiveCloudKernel, WalJournal};
use edsc_cli::ai_act::evidence_pack;

const EDL: &str = r#"@enterprise Overseen {
    $ledger Treasury<USD> { init: 1000, floor: 100, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [FAILED]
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
        scope: ["tickets/*"]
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
    @stewards { seats: [*founder, *board] quorum: 2 }
    @fair_pay { min_hourly_usd: 15 }
    #Ticket<NEW> -> *worker
        task: "triage" { difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 3600, budget_usd: 20, review: independent }
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #Ticket<DONE> -> *board
        ok: -> #Ticket<FAILED>
        err: ?escalate -> #Ticket<DONE>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *founder
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

#[test]
fn the_pack_documents_design_records_and_oversight_deterministically() {
    let d = std::env::temp_dir().join(format!("ai_act_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    let mut k = LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None);
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Ticket<NEW>", 1).unwrap();
    let r = k.try_lock_and_dispatch(edl_ir::TransitionId(0)).unwrap();
    k.commit_transition_completion(&r, true, 1.0).unwrap();
    let key = SigningKey::from_bytes(&[5; 32]);
    k.register_steward_key("founder", key.verifying_key());
    let action = "recall:worker";
    k.approve(action, "founder", &key.sign(&LiveCloudKernel::quorum_payload(action)).to_bytes()).unwrap();

    let records = scan_wal(&std::fs::read(&wal).unwrap()).expect("clean journal").records;
    let pack = evidence_pack(&ast, &records, 1_700_000_000);
    assert_eq!(pack, evidence_pack(&ast, &records, 1_700_000_000), "deterministic");
    assert!(pack["disclaimer"].as_str().unwrap().contains("Not a conformity assessment"));

    let docs = &pack["article_11_technical_documentation"];
    assert_eq!(docs["actors"].as_array().unwrap().len(), 3);
    assert_eq!(docs["tasks"][0]["independent_review"], true);

    let log = &pack["article_12_record_keeping"];
    assert_eq!(log["records"].as_u64(), Some(records.len() as u64));
    assert_eq!(log["sequence_gaps"], 0, "a continuous journal");
    assert_eq!(log["decisions"]["settled_passed"], 1);
    assert_eq!(log["records_by_kind"]["QuorumApproval"], 1);

    let oversight = &pack["article_14_human_oversight"];
    assert_eq!(oversight["steward_seats"]["quorum"], 2);
    assert_eq!(oversight["natural_persons_among_seats"], serde_json::json!(["founder"]));
    assert_eq!(oversight["independent_review"]["tasks_requiring_review"], 1);
    assert_eq!(pack["article_9_risk_management"]["fair_pay_min_hourly_usd"], 15.0);
}

#[test]
fn the_cli_writes_the_pack_for_the_live_design() {
    let d = std::env::temp_dir().join(format!("ai_act_cli_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let out = d.join("pack.json");
    let design = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/autosaas_micro_1k.edl");
    let status = std::process::Command::new(env!("CARGO_BIN_EXE_edsc"))
        .args(["ai-act", design, "--data-dir"])
        .arg(&d)
        .arg("--output")
        .arg(&out)
        .status()
        .expect("runs");
    assert!(status.success());
    let pack: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(pack["enterprise"], "AutoSaasMicro1K");
    assert_eq!(pack["article_12_record_keeping"]["records"], 0, "no journal in an empty data dir");
}

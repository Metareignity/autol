//! Workforce (Phase 5): independent review before payout, blind-spot capabilities reviewed until
//! proven, conduct records, a fair-pay floor, and a sandbox connector running briefs end to
//! end. Every rule is the same for every actor kind.

use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_gateway::workforce::{SandboxMarket, SandboxOutcome, SandboxWorker};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WalJournal};

const EDL: &str = r#"@enterprise Workforce {
    $ledger Treasury<USD> { init: 10000, floor: 0, role: operating }
    $ledger Payouts<USD> { init: 0, floor: 0 }
    #entity Contract { id: string }
    ~fsm #Contract: [OPEN -> SIGNED -> FILED -> FAILED] end: [FAILED]
    *human contractor {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "sandbox-market"
        skills: ["legal_signature"]
        ~dist { latency: LogNormal(2.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    *ai reviewer {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["contracts/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *ai colluder {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "sandbox-market"
        scope: ["contracts/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    @blind_spots { capabilities: ["legal_signature"] proof: 2 }
    @fair_pay { min_hourly_usd: 15 }
    #Contract<OPEN> -> *contractor
        task: "sign_nda" { requires: ["legal_signature"], difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 3600, budget_usd: 20 }
        settle: $Treasury => $Payouts(20)
        ok: -> #Contract<SIGNED>
        err: ?escalate -> #Contract<FAILED>
    #Contract<SIGNED> -> *reviewer
        ok: -> #Contract<FILED>
        err: ?escalate -> #Contract<FAILED>
    #Contract<FILED> -> *colluder
        ok: -> #Contract<FAILED>
        err: ?escalate -> #Contract<FILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *contractor
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).expect("parses")).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn payouts(k: &LiveCloudKernel) -> i128 {
    match k.net.places[k.net.find_place_by_name("$Payouts").unwrap().0 as usize].kind {
        PlaceKind::LinearLedger { balance, .. } => balance,
        PlaceKind::EntityQueue { .. } => 0,
    }
}

fn worker(hours: f64, quality: u64) -> SandboxWorker {
    SandboxWorker { actor: "contractor".into(), driver: "sandbox-market".into(), quality_pct: quality, hours_per_task: hours }
}

#[test]
fn workforce_rules_round_trip_and_fair_pay_is_a_compile_rule() {
    let ast = parse_edl(EDL).unwrap();
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}"));
        assert_eq!(again.blind_spots.as_ref().map(|b| (b.capabilities.clone(), b.proof)), Some((vec!["legal_signature".to_string()], 2)));
        assert_eq!(again.fair_pay.as_ref().map(|f| f.min_hourly_usd), Some(15.0));
        let review = EDL.replace("budget_usd: 20 }", "budget_usd: 20, review: independent }");
        assert!(parse_edl(&review).unwrap().to_edl().contains("review: independent"));
    }
    assert_eq!(codes(EDL), Vec::<&str>::new());
    assert_eq!(codes(&EDL.replace("budget_usd: 20", "budget_usd: 10")), vec!["E1301"], "10 USD for an hour is below 15/hour");
    assert_eq!(codes(&EDL.replace("proof: 2", "proof: 0")), vec!["E1302"]);
}

#[test]
fn blind_spot_work_is_reviewed_until_proven_and_pays_only_on_approval() {
    let d = std::env::temp_dir().join(format!("workforce_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Contract<OPEN>", 6).unwrap();
    // quality 50%: deliveries 1..: (n*19)%100 = 19, 38, 57, 76 -> pass, pass, fail, fail ...
    let mut market = SandboxMarket::new(vec![worker(0.5, 50), worker(2.0, 100)], "reviewer");

    assert_eq!(market.run(&mut k, 0), Ok(SandboxOutcome::Paid { task_id: 1, reviewed: true }));
    assert_eq!(payouts(&k), 20, "paid after the independent approval");
    assert_eq!(market.run(&mut k, 0), Ok(SandboxOutcome::Paid { task_id: 2, reviewed: true }));
    assert_eq!(k.capability_proof["contractor"]["legal_signature"], 2, "two approved reviews: proven");
    // Proven: no more review, paid directly.
    assert_eq!(market.run(&mut k, 0), Ok(SandboxOutcome::Paid { task_id: 3, reviewed: false }));
    assert_eq!(payouts(&k), 60);
    // Missing the SLA: the lease expires, the work returns, conduct is recorded.
    assert_eq!(market.run(&mut k, 1), Ok(SandboxOutcome::LeaseExpired { task_id: 4 }));
    assert_eq!(k.conduct["contractor"]["lease_expired"], 1);

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.capability_proof, k.capability_proof);
    assert_eq!(replayed.conduct, k.conduct);
}

#[test]
fn review_must_be_independent_and_a_rejection_never_pays() {
    let mut k = kernel();
    k.inject_tokens("#Contract<OPEN>", 2).unwrap();
    // quality 0: every reviewed delivery is rejected.
    let mut market = SandboxMarket::new(vec![worker(0.5, 0)], "colluder");
    let err = market.run(&mut k, 0).unwrap_err();
    assert!(err.to_string().starts_with("REVIEW_NOT_INDEPENDENT"), "same driver as the maker: {err}");
    let pending: Vec<u64> = k.pending_reviews.keys().copied().collect();
    assert_eq!(pending.len(), 1, "the deliverable still waits");
    assert!(k.review_task(pending[0], "contractor", true).unwrap_err().to_string().starts_with("REVIEW_NOT_INDEPENDENT"));
    k.review_task(pending[0], "reviewer", false).expect("independent reviewer");
    assert_eq!(payouts(&k), 0, "a rejected deliverable is not paid");
    assert_eq!(k.conduct["contractor"]["rejected_by_review"], 1);

    let kernel = std::sync::Arc::new(std::sync::RwLock::new(k));
    let state = edsc_cli::server::ServerRuntimeState::new(kernel, std::sync::Arc::new(std::sync::RwLock::new(edl_telemetry::TelemetryEngine::new())));
    let (code, _, body) = edsc_cli::server::handle_request_with_state("GET", "/api/v1/workforce", &std::collections::HashMap::new(), &[], &state);
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!((code, v["conduct"]["contractor"]["rejected_by_review"].as_u64()), (200, Some(1)));
}

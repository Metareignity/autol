//! `/api/v1/niches`: headless per-niche view of Pareto fronts, verdicts, weights, evidence and
//! solvency, judged exactly as the daily selection pass judges them.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, VariantMoney, VariantStats};
use edl_telemetry::TelemetryEngine;
use edsc_cli::server::{handle_request_with_state, ServerRuntimeState};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};

const EDL: &str = r#"@enterprise Sel {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAST] end: [DONE, FAST]
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate, minimize cost]
        variant slow: #Ticket<DONE> weight 3
        variant fast: #Ticket<FAST> weight 1
    }
    #Ticket<NEW> -> #Ticket<DONE>
    #Ticket<NEW> -> #Ticket<FAST>
}"#;

#[test]
fn the_niche_view_reports_front_verdict_weights_and_money() {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(CyberneticPetriNet::link(&ast).unwrap(), None)));
    {
        let mut k = kernel.write().unwrap();
        let s = |p, f| VariantStats { dispatched: p + f, passed: p, failed: f, latency_sec_total: 0, cost_total: 0 };
        k.variant_daily.entry("Triage::slow".into()).or_default().insert(0, s(95, 5));
        k.variant_daily.entry("Triage::fast".into()).or_default().insert(0, s(50, 50));
        k.variant_money.entry("Triage::slow".into()).or_default().insert(0, VariantMoney { revenue: 40, cost: 10 });
        // Fast also costs more: worse on both objectives, so it is dominated.
        k.variant_money.entry("Triage::fast".into()).or_default().insert(0, VariantMoney { revenue: 0, cost: 30 });
    }
    let state = ServerRuntimeState::production(
        kernel.clone(),
        Arc::new(RwLock::new(TelemetryEngine::new())),
        Arc::new(edl_gateway::Gateway::new(kernel.clone())),
        Some("niche-mesh".to_string()),
    );
    let (code, _, body) = handle_request_with_state("GET", "/api/v1/niches", &HashMap::new(), &[], &state);
    assert_eq!(code, 200);
    let v: Value = serde_json::from_slice(&body).unwrap();
    let n = &v["niches"][0];
    assert_eq!(n["niche"], "Triage");
    assert_eq!(n["source"], "#Ticket<NEW>");
    assert_eq!(n["front"], serde_json::json!(["slow"]));
    assert_eq!(n["dominated"][0]["variant"], "fast");
    let slow = &n["variants"][0];
    assert_eq!((slow["weight"].as_u64(), slow["share_permille"].as_u64()), (Some(3), Some(750)));
    assert_eq!(slow["evidence"]["settled"], 100);
    assert_eq!(slow["margin"], 30);
    assert_eq!(slow["stopped"], false);
    assert_eq!(v["evidence_window_days"], 30);

    let (code, _, body) = handle_request_with_state("GET", "/api/v1/holons/pnl", &HashMap::new(), &[], &state);
    assert_eq!(code, 200);
    let pnl: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(pnl["reconciles"], true);
    assert_eq!(pnl["unassigned"]["revenue"], 40, "top-level variants belong to no department");
}

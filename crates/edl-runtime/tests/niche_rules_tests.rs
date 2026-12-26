//! Niche rules (Evolution Charter laws 1, 6, 7): lineage IDs, a per-niche newborn runway,
//! carrying capacity that squeezes out the weakest, and a Bayesian bound so a daily look at
//! noisy data never decides.

use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::selection::{prob_better, run_pass, PassConfig};
use edl_runtime::{LiveCloudKernel, VariantMoney, VariantStats};

const EDL: &str = r#"@enterprise Rules {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> A -> B -> C] end: [A, B, C]
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        capacity: 2
        runway: 3 days
        variant a: #Ticket<A> weight 2
        variant b: #Ticket<B> weight 1 from a
        variant c: #Ticket<C> weight 0 from b
    }
    #Ticket<NEW> -> #Ticket<A>
    #Ticket<NEW> -> #Ticket<B>
    #Ticket<NEW> -> #Ticket<C>
}"#;

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).expect("parses")).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

fn kernel(src: &str) -> LiveCloudKernel {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn stats(passed: u64, failed: u64) -> VariantStats {
    VariantStats { dispatched: passed + failed, passed, failed, latency_sec_total: 0, cost_total: 0 }
}

#[test]
fn lineage_capacity_and_runway_round_trip_and_link() {
    let ast = parse_edl(EDL).expect("parses");
    let n = &ast.niches[0];
    assert_eq!((n.capacity, n.runway_days), (Some(2), Some(3)));
    assert_eq!(n.variants[1].parent.as_deref(), Some("a"));
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}"));
        assert_eq!(again.niches[0].capacity, Some(2));
        assert_eq!(again.niches[0].runway_days, Some(3));
        assert_eq!(again.niches[0].variants[2].parent.as_deref(), Some("b"), "{printed}");
    }
    let net = CyberneticPetriNet::link(&ast).unwrap();
    assert_eq!(net.niches[0].capacity, Some(2));
    assert_eq!(net.niches[0].variants[1].parent.as_deref(), Some("a"));
}

#[test]
fn checker_enforces_capacity_runway_and_lineage() {
    assert_eq!(codes(EDL), Vec::<&str>::new());
    assert_eq!(codes(&EDL.replace("capacity: 2", "capacity: 0")), vec!["E1006"]);
    assert_eq!(codes(&EDL.replace("capacity: 2", "capacity: 1")), vec!["E1007"], "two variants route work");
    assert_eq!(codes(&EDL.replace("runway: 3 days", "runway: 0 days")), vec!["E1006"]);
    assert_eq!(codes(&EDL.replace("weight 1 from a", "weight 1 from retired_x")), Vec::<&str>::new(), "a parent may be retired");
    let self_parent = EDL.replace("variant c: #Ticket<C> weight 0 from b", "variant c: #Ticket<C> weight 0 from c");
    assert_eq!(codes(&self_parent), vec!["E1008"]);
}

#[test]
fn the_bayesian_bound_keeps_small_noisy_leads_from_deciding() {
    assert!(prob_better(95, 100, 50, 100) > 0.999);
    assert!((prob_better(50, 100, 50, 100) - 0.5).abs() < 1e-9);
    assert!(prob_better(20, 30, 14, 30) < 0.99, "a 67% vs 47% split on 30 each is not proof");
    assert!(prob_better(10, 100, 90, 100) < 0.001);
}

#[test]
fn capacity_squeezes_out_the_weakest_and_blocks_rebirth_beyond_it() {
    let mut k = kernel(EDL);
    // Three routable variants, one beyond the capacity of 2 (as after a design change).
    k.set_variant_weight("Triage", "c", 1).unwrap();
    for (v, s, revenue) in [("a", stats(90, 10), 100), ("b", stats(80, 20), 50), ("c", stats(70, 30), 10)] {
        let key = format!("Triage::{v}");
        k.variant_daily.entry(key.clone()).or_default().insert(0, s);
        k.variant_money.entry(key).or_default().insert(0, VariantMoney { revenue, cost: 0 });
    }
    let out = run_pass(&mut k, &PassConfig::default(), 0);
    let squeezed: Vec<&str> = out.iter().filter(|e| e["event"] == "SELECTION_SQUEEZED").filter_map(|e| e["stopped"].as_str()).collect();
    assert_eq!(squeezed, vec!["c"], "lowest return goes first: {out:?}");
    let routable = k.net.niches[0].variants.iter().filter(|v| k.variant_weight(&k.net.niches[0], v) > 0).count();
    assert_eq!(routable, 2);

    // Much later all evidence has expired, but the niche is full: `c` is not reborn.
    let out = run_pass(&mut k, &PassConfig::default(), 60);
    assert!(!out.iter().any(|e| e["event"] == "SELECTION_READMITTED"), "{out:?}");
}

#[test]
fn a_niche_runway_overrides_the_global_solvency_window() {
    let mut k = kernel(EDL);
    for (v, revenue, cost) in [("a", 100, 10), ("b", 0, 50)] {
        let key = format!("Triage::{v}");
        k.variant_first_day.insert(key.clone(), 0);
        k.variant_money.entry(key).or_default().insert(1, VariantMoney { revenue, cost });
    }
    // Global window is 7 days, the niche's runway 3: on day 3 `b` is already bankrupt.
    let out = run_pass(&mut k, &PassConfig::default(), 3);
    assert!(out.iter().any(|e| e["event"] == "SELECTION_BANKRUPT" && e["demoted"] == "b"), "{out:?}");
}

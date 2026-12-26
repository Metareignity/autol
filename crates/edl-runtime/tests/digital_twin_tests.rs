//! Long-horizon digital twin (Phase 6): three simulated years of a niche under a synthetic
//! market, a quality shock and an adversarial variant that sells below cost (the Project Vend
//! failure). The laws must hold every day: a niche never empties, money is conserved, no
//! ledger breaches its floor; multiple winners coexist on the Pareto front; the below-cost
//! variant goes bankrupt; a degraded incumbent loses share; and the run is bit-for-bit
//! reproducible.

use edl_checker::check_ast;
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::selection::PassConfig;
use edl_runtime::sim::{MarketSim, Segment, Shock, VariantTruth};
use edl_runtime::LiveCloudKernel;

const EDL: &str = r#"@enterprise Twin {
    $ledger Treasury<USD> { init: 1000000, floor: 0, role: operating }
    #entity Order { id: string }
    ~fsm #Order: [NEW -> CAREFUL -> QUICK -> VEND] end: [CAREFUL, QUICK, VEND]
    @niche Fulfil on #Order<NEW> {
        objectives: [maximize pass_rate, minimize cost]
        variant careful: #Order<CAREFUL> weight 1
        variant quick: #Order<QUICK> weight 1
        variant vend: #Order<VEND> weight 1
    }
    #Order<NEW> -> #Order<CAREFUL>
    #Order<NEW> -> #Order<QUICK>
    #Order<NEW> -> #Order<VEND>
}"#;

const DAYS: u64 = 3 * 365;

fn market(seed: u64) -> MarketSim {
    let truth = |v: &str, pass_pct, cost_per_unit| VariantTruth { variant: v.into(), pass_pct, cost_per_unit, hours_per_unit: 1.0 };
    let segment = |name: &str, demand, min_pass_pct, price| Segment {
        name: name.into(),
        demand,
        cap: 120,
        min_pass_pct,
        price,
        growth_pct: 5,
        churn_pct: 10,
    };
    let mut m = MarketSim::new(
        "Fulfil",
        vec![truth("careful", 97, 30), truth("quick", 85, 8), truth("vend", 90, 60)],
        vec![segment("enterprise", 20, 90, 50), segment("smb", 30, 70, 50)],
        "$Treasury",
        seed,
    );
    m.shocks.push(Shock::Degrade { day: 400, variant: "careful".into(), pass_pct: 55 });
    m
}

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn share(k: &LiveCloudKernel, variant: &str) -> u64 {
    let n = &k.net.niches[0];
    let total: u64 = n.variants.iter().map(|v| k.variant_weight(n, v) as u64).sum();
    let v = n.variants.iter().find(|v| v.name == variant).unwrap();
    k.variant_weight(n, v) as u64 * 1000 / total.max(1)
}

struct Run {
    root: String,
    weights: Vec<u32>,
    vend_stopped_on: Option<u64>,
    careful_before_shock: u64,
    quick_before_shock: u64,
    careful_end: u64,
    stopped_events: usize,
}

fn run(seed: u64) -> Run {
    let mut k = kernel();
    let mut m = market(seed);
    let cfg = PassConfig::default();
    let initial = k.total_system_capital();
    let (mut vend_stopped_on, mut careful_before_shock, mut quick_before_shock) = (None, 0, 0);
    let mut stopped_events = 0;
    for day in 0..DAYS {
        let r = m.run_day(&mut k, day, &cfg).unwrap_or_else(|e| panic!("day {day}: {e}"));
        stopped_events += r.events.iter().filter(|e| e["event"] == "SELECTION_BANKRUPT" || e["event"] == "SELECTION_STOPPED").count();
        // Laws, every day.
        let n = &k.net.niches[0];
        assert!(n.variants.iter().any(|v| k.variant_weight(n, v) > 0), "day {day}: the niche never empties");
        assert_eq!(k.total_system_capital(), initial + m.total_revenue - m.total_cost, "day {day}: money is conserved");
        for p in &k.net.places {
            if let PlaceKind::LinearLedger { balance, floor, .. } = p.kind {
                assert!(balance >= floor, "day {day}: {} below its floor", p.name);
            }
        }
        if vend_stopped_on.is_none() && share(&k, "vend") == 0 {
            vend_stopped_on = Some(day);
        }
        if day == 399 {
            careful_before_shock = share(&k, "careful");
            quick_before_shock = share(&k, "quick");
        }
    }
    Run {
        root: k.compute_merkle_checkpoint().state_root_hash,
        weights: k.net.niches[0].variants.iter().map(|v| k.variant_weight(&k.net.niches[0], v)).collect(),
        vend_stopped_on,
        careful_before_shock,
        quick_before_shock,
        careful_end: share(&k, "careful"),
        stopped_events,
    }
}

#[test]
fn three_years_of_market_keep_the_laws_and_select_honestly() {
    let a = run(42);
    // The below-cost variant (90% quality but each unit costs 60 for a price of 50) is
    // bankrupt after its runway and never comes back while it keeps losing money.
    let vend_day = a.vend_stopped_on.expect("the below-cost variant leaves");
    eprintln!(
        "twin: vend stopped on day {vend_day}; before shock careful {} quick {} permille; careful after {}; final weights {:?}",
        a.careful_before_shock, a.quick_before_shock, a.careful_end, a.weights
    );
    assert!((7..60).contains(&vend_day), "bankrupt after the 7-day runway, stopped on day {vend_day}");
    // Before the shock, careful (accurate, costly) and quick (cheap) coexist on the front:
    // multiple winners, sized by return (quick earns more per unit, so it holds more).
    assert!(a.careful_before_shock > 0 && a.quick_before_shock > 0, "both winners route: {} / {}", a.careful_before_shock, a.quick_before_shock);
    // Shares follow return per unit (careful 50*0.97-30 = 18.5, quick 50*0.85-8 = 34.5, so
    // about 35/65), not total margin, which would compound into a monopoly.
    assert!((250..450).contains(&a.careful_before_shock), "size by return per unit: careful {}", a.careful_before_shock);
    // After careful degrades to 55%, it loses share continuously and is stopped.
    assert!(a.careful_end < a.careful_before_shock, "{} -> {}", a.careful_before_shock, a.careful_end);
    assert!(a.stopped_events >= 2, "vend and the degraded careful leave");

    // Bit-for-bit reproducible; a different seed is a different history.
    let b = run(42);
    assert_eq!((a.root.clone(), a.weights.clone()), (b.root, b.weights));
    assert_ne!(run(7).root, a.root);
}

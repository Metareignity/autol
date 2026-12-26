//! The internal-economy niche proposal (docs/proposals) applies cleanly to the live design and
//! lets the mutation planner propose a challenger seat.

use edl_designer::mutation::{cell, Behaviour, Elite, EliteArchive, MutationOperator};
use edl_parser::parse_edl;

const MICRO_1K: &str = include_str!("../../../examples/autosaas_micro_1k.edl");
const FRAGMENT: &str = include_str!("../../../docs/proposals/internal_economy_niche.edl");

fn proposed() -> String {
    let close = MICRO_1K.rfind('}').expect("enterprise closes");
    format!("{}{}\n{}", &MICRO_1K[..close], FRAGMENT, &MICRO_1K[close..])
}

#[test]
fn the_fragment_verifies_and_links_inside_the_live_design() {
    let ast = parse_edl(&proposed()).expect("parses");
    edl_checker::check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    let net = edl_linker::CyberneticPetriNet::link(&ast).expect("links");
    let niche = net.niches.iter().find(|n| n.name == "CorePatch").expect("niche linked");
    assert_eq!((niche.capacity, niche.runway_days), (Some(3), Some(14)));
    assert_eq!(niche.variants.len(), 1);
}

#[test]
fn the_planner_proposes_a_bench_seat_as_challenger() {
    let ast = parse_edl(&proposed()).unwrap();
    let mut archive = EliteArchive::default();
    let behaviour = Behaviour { pass_rate: 0.9, latency_sec: 1800.0, cost: 4.0, settled: 40 };
    archive.insert(Elite { niche: "CorePatch".into(), variant: "incumbent".into(), parent: None, cell: cell(&behaviour), behaviour, day: 30 });
    let m = archive.plan(&ast, "CorePatch").expect("a challenger");
    match &m.operator {
        MutationOperator::SwapActor { actor, .. } => assert!(actor.starts_with("autol_core_maintainer_"), "{actor}"),
        other => panic!("expected a seat swap, got {other:?}"),
    }
}

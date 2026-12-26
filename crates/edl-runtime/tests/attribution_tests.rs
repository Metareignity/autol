//! Money reaches the variant that earned or spent it (Evolution Charter laws 3-4): costs incurred
//! under a lease go to the leased work's variant, revenue to the variant a payment names, and
//! untrusted attribution claims are kept only for variants the design declares.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, VariantMoney, WalJournal};

const EDL: &str = r#"@enterprise Money {
    $ledger Treasury<USD> { init: 10000, floor: 0, role: operating }
    $ledger CloudInfra<USD> { init: 1000, floor: 0 }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    *ai bot {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *ai helper {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        variant a: *bot weight 1
        variant b: *helper weight 1
    }
    #Ticket<NEW> -> *bot
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #Ticket<NEW> -> *helper
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *helper
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn money(k: &LiveCloudKernel, key: &str) -> VariantMoney {
    k.variant_money.get(key).map(|d| d.values().fold(VariantMoney::default(), |mut acc, m| {
        acc.revenue += m.revenue;
        acc.cost += m.cost;
        acc
    })).unwrap_or_default()
}

#[test]
fn costs_under_a_lease_and_named_revenue_reach_their_variant_and_replay() {
    let d = std::env::temp_dir().join(format!("attribution_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Ticket<NEW>", 2).unwrap();

    let claim = k.claim_task("bot").expect("bot holds a lease");
    assert_eq!(k.attribution_for_task(claim.task_id).as_deref(), Some("Triage::a"));
    assert_eq!(k.attribution_for_actor("bot").as_deref(), Some("Triage::a"));
    assert_eq!(k.attribution_for_actor("helper"), None, "no lease, no attribution");

    let key = k.attribution_for_actor("bot");
    k.charge_operating_cost_attributed("$CloudInfra", 7, "llm_tokens", key.as_deref()).unwrap();
    k.record_revenue_attributed(50, "evt_1", true, Some("Triage::a")).unwrap();
    k.record_revenue_attributed(30, "evt_2", true, Some("Triage::ghost")).unwrap();
    k.record_revenue_attributed(20, "evt_3", false, Some("Triage::b")).unwrap();

    let a = money(&k, "Triage::a");
    assert_eq!((a.revenue, a.cost), (50, 7));
    assert_eq!(k.variant_money.get("Triage::ghost"), None, "unknown variants are ignored");
    assert_eq!(money(&k, "Triage::b").revenue, 0, "simulated revenue never counts");

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.variant_money, k.variant_money);
}

#[test]
fn attribution_follows_each_actors_own_leases() {
    let mut k = kernel();
    k.inject_tokens("#Ticket<NEW>", 4).unwrap();
    let first = k.claim_task("bot").unwrap();
    assert!(k.attribution_for_task(first.task_id).is_some());
    k.claim_task("helper").unwrap();
    assert_eq!(k.attribution_for_actor("bot").as_deref(), Some("Triage::a"));
    assert_eq!(k.attribution_for_actor("helper").as_deref(), Some("Triage::b"));
    assert_eq!(k.known_variant("Triage::a").as_deref(), Some("Triage::a"));
    assert_eq!(k.known_variant("Triage"), None);
}

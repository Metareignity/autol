//! Department P&L (Phase 4): a department's money is that of the variants it runs plus spend
//! on its own steps; seat wages reach the variants the seat serves; departments plus
//! unassigned reconcile exactly with every variant's money; all of it replays from the WAL.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::selection::holon_report;
use edl_runtime::{LiveCloudKernel, WalJournal};

const EDL: &str = r#"@enterprise Depts {
    $ledger Treasury<USD> { init: 10000, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> A_IN -> A_WORK -> B_IN -> B_WORK -> DONE -> ARCHIVED -> FAILED] end: [ARCHIVED, FAILED]
    *ai alpha_worker {
        headcount: 1
        shifts: 1
        wage_daily: 10
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *human beta_worker {
        headcount: 1
        shifts: 1
        wage_daily: 20
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    @niche Support on #Ticket<NEW> {
        objectives: [maximize pass_rate]
        variant alpha: #Ticket<A_IN> weight 1
        variant beta: #Ticket<B_IN> weight 1
    }
    #Ticket<NEW> -> #Ticket<A_IN>
    #Ticket<NEW> -> #Ticket<B_IN>
    @holon Alpha(in: [#Ticket<A_IN>], out: []) {
        #Ticket<A_IN> -> #Ticket<A_WORK>
            spend: $Treasury => 3
        #Ticket<A_WORK> -> *alpha_worker
            ok: -> #Ticket<DONE>
            err: ?escalate -> #Ticket<FAILED>
    }
    @holon Beta(in: [#Ticket<B_IN>], out: []) {
        #Ticket<B_IN> -> #Ticket<B_WORK>
        #Ticket<B_WORK> -> *beta_worker
            ok: -> #Ticket<DONE>
            err: ?escalate -> #Ticket<FAILED>
    }
    @holon Ops(in: [#Ticket<DONE>], out: []) {
        #Ticket<DONE> -> #Ticket<ARCHIVED>
            spend: $Treasury => 2
    }
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *beta_worker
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

fn fire(k: &mut LiveCloudKernel, from: &str) {
    let source = k.net.find_place_by_name(from).unwrap();
    let tid = match k.net.niches.iter().find(|n| n.source == source).cloned() {
        Some(n) => k.selected_variant(&n).unwrap(),
        None => k.net.transitions.iter().find(|t| t.source_place == source).unwrap().id,
    };
    let r = k.try_lock_and_dispatch(tid).expect("dispatches");
    k.commit_transition_completion(&r, true, 1.0).unwrap();
}

#[test]
fn departments_carry_their_variants_money_wages_and_own_spend_and_reconcile() {
    let d = std::env::temp_dir().join(format!("holon_pnl_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    k.inject_tokens("#Ticket<NEW>", 2).unwrap();
    fire(&mut k, "#Ticket<NEW>");
    fire(&mut k, "#Ticket<NEW>");
    for from in ["#Ticket<A_IN>", "#Ticket<A_WORK>", "#Ticket<B_IN>", "#Ticket<B_WORK>", "#Ticket<DONE>", "#Ticket<DONE>"] {
        fire(&mut k, from);
    }
    // Wages reach the variants their seats serve.
    assert_eq!(k.variants_served_by("alpha_worker"), vec!["Support::alpha"]);
    assert_eq!(k.execute_daily_payroll("$Treasury"), Ok(30));
    k.record_revenue_attributed(100, "pay_1", true, Some("Support::alpha")).unwrap();

    let r = holon_report(&k, 0, 7);
    assert_eq!(r["reconciles"], true, "{r}");
    let row = |h: &str| r["holons"].as_array().unwrap().iter().find(|x| x["holon"].as_str().is_some_and(|n| n.contains(h))).cloned().unwrap();
    let alpha = row("Alpha");
    assert_eq!((alpha["revenue"].as_i64(), alpha["variant_cost"].as_i64()), (Some(100), Some(13)), "3 spend + 10 wage: {alpha}");
    assert_eq!(alpha["margin"], 87);
    let beta = row("Beta");
    assert_eq!((beta["variant_cost"].as_i64(), beta["solvent"].as_bool()), (Some(20), Some(false)));
    let ops = row("Ops");
    assert_eq!(ops["own_spend"], 4, "two archived tickets at 2 each, outside any variant: {ops}");

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.variant_money, k.variant_money);
    assert_eq!(replayed.holon_spend, k.holon_spend);
}

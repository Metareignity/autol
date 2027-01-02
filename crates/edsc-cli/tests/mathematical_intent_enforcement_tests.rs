use edl_checker::check_ast;
use edl_controllers::{StlRobustnessMetric, StlSafetyZone};
use edl_assurance::{AssuranceError, CodeEleganceSieve};
use edl_parser::parse_edl;

#[test]
fn test_pass5_axiomatic_decoupling_rejects_circular_holons() {
    let edl = r#"
@enterprise CircularEnterprise {
    $ledger GlobalTreasury<USD> { init: 100000, floor: 10000 }

    @holon HolonAlpha(in: [], out: []) {
        #entity AlphaEntity { id: string }
        ~fsm #AlphaEntity: [READY -> DISPATCHED] end: [DISPATCHED]

        // Transitions targeting sibling HolonBeta directly
        #AlphaEntity<READY> -> #BetaEntity<PROCESSING>
    }

    @holon HolonBeta(in: [], out: []) {
        #entity BetaEntity { id: string }
        ~fsm #BetaEntity: [PROCESSING -> RETURNED] end: [RETURNED]

        // Circular cross-coupling back to HolonAlpha!
        #BetaEntity<PROCESSING> -> #AlphaEntity<DISPATCHED>
    }
}
"#;

    let ast = parse_edl(edl).expect("Must parse circular EDL");
    let check_res = check_ast(&ast);
    assert!(
        check_res.is_err(),
        "Axiomatic decoupling pass must reject circular holon coupling"
    );

    let errors = check_res.unwrap_err();
    let has_e0702 = errors.iter().any(|e| {
        e.code == "E0702"
            && e.message.contains("AxiomaticCouplingViolation")
            && e.message.contains("HolonAlpha")
            && e.message.contains("HolonBeta")
    });
    assert!(
        has_e0702,
        "Expected E0702 Cyclical state cross-coupling error, got {:?}",
        errors
    );
}

#[test]
fn test_pass5_axiomatic_decoupling_rejects_sibling_ledger_bypass() {
    let edl = r#"
@enterprise LedgerBypassEnterprise {
    $ledger GlobalTreasury<USD> { init: 100000, floor: 10000 }

    @holon BillingHolon(in: [], out: []) {
        $ledger LocalBillingPool<USD> { init: 5000, floor: 0 }
        #entity Invoice { id: string }
        ~fsm #Invoice: [NEW -> PAID] end: [PAID]

        #Invoice<NEW> -> #Invoice<PAID>
    }

    @holon MarketingHolon(in: [], out: []) {
        #entity Campaign { id: string }
        ~fsm #Campaign: [DRAFT -> LAUNCHED] end: [LAUNCHED]

        // Illegal cross-holon bypass: Marketing directly spends from Billing's local pool!
        #Campaign<DRAFT> -> #Campaign<LAUNCHED>
            spend: $LocalBillingPool => 500
    }
}
"#;

    let ast = parse_edl(edl).expect("Must parse ledger bypass EDL");
    let check_res = check_ast(&ast);
    assert!(
        check_res.is_err(),
        "Axiomatic decoupling pass must reject sibling ledger direct bypass"
    );

    let errors = check_res.unwrap_err();
    let has_e0701 = errors.iter().any(|e| {
        e.code == "E0701"
            && e.message.contains("AxiomaticDecouplingViolation")
            && e.message.contains("MarketingHolon")
            && e.message.contains("LocalBillingPool")
    });
    assert!(
        has_e0701,
        "Expected E0701 Sibling ledger bypass error, got {:?}",
        errors
    );
}

#[test]
fn test_stl_quantitative_robustness_metrics() {
    // 1. Ample safety distance: Balance = 10,000, Floor = 5,000, Burn = 100/day -> 50 days runway
    let rho_safe = StlRobustnessMetric::solvency_margin_days(10_000, 5_000, 100.0);
    assert_eq!(rho_safe, 50.0);
    let report_safe = StlRobustnessMetric::evaluate_metric("Treasury_Solvency", rho_safe, 30.0);
    assert_eq!(report_safe.zone, StlSafetyZone::Safe);
    assert_eq!(report_safe.recommended_throttle_factor, 1.0);

    // 2. Preemptive warning buffer: Balance = 6,000, Floor = 5,000, Burn = 100/day -> 10 days runway (< 30 day warning)
    let rho_warning = StlRobustnessMetric::solvency_margin_days(6_000, 5_000, 100.0);
    assert_eq!(rho_warning, 10.0);
    let report_warning =
        StlRobustnessMetric::evaluate_metric("Treasury_Solvency", rho_warning, 30.0);
    assert_eq!(report_warning.zone, StlSafetyZone::Warning);
    // Throttle factor is proportional to remaining buffer: 10 / 30 = 0.333...
    assert!(
        report_warning.recommended_throttle_factor < 0.5,
        "Warning zone must trigger flow throttle"
    );

    // 3. Invariant breach: Balance = 4,500, Floor = 5,000 -> Deficit -5.0 days
    let rho_critical = StlRobustnessMetric::solvency_margin_days(4_500, 5_000, 100.0);
    assert_eq!(rho_critical, -5.0);
    let report_critical =
        StlRobustnessMetric::evaluate_metric("Treasury_Solvency", rho_critical, 30.0);
    assert_eq!(report_critical.zone, StlSafetyZone::CriticalViolation);
    assert_eq!(report_critical.recommended_throttle_factor, 0.0);
}

#[test]
fn test_birkhoff_elegance_sieve_rejects_spaghetti_code() {
    // 1. Clean, modular, elegant code
    let clean_code = r#"
pub struct UserProfile {
    pub id: u64,
    pub username: String,
    pub is_verified: bool,
}

impl UserProfile {
    pub fn new(id: u64, username: &str) -> Self {
        Self {
            id,
            username: username.to_string(),
            is_verified: false,
        }
    }

    pub fn verify_account(&mut self) -> Result<(), &'static str> {
        if self.is_verified {
            Err("Account is already verified")
        } else {
            self.is_verified = true;
            Ok(())
        }
    }
}
"#;

    let clean_res = CodeEleganceSieve::evaluate(clean_code, 1500, 10);
    assert!(
        clean_res.is_ok(),
        "Clean, structured code must pass elegance sieve"
    );
    let report = clean_res.unwrap();
    assert!(report.birkhoff_score >= 1500);
    assert!(report.cyclomatic_complexity <= 5);

    // 2. High-cyclomatic nested spaghetti code (LLM sprawl)
    let mut spaghetti_code = String::from("pub fn process_spaghetti(x: i32) -> i32 {\n");
    for i in 0..20 {
        spaghetti_code.push_str(&format!(
            "    if x == {} || (x > {} && x < {}) {{\n        return {} * 2;\n    }}\n",
            i,
            i * 2,
            i * 3,
            i
        ));
    }
    spaghetti_code.push_str("    x\n}\n");

    let spaghetti_res = CodeEleganceSieve::evaluate(&spaghetti_code, 1500, 10);
    assert!(
        spaghetti_res.is_err(),
        "Spaghetti code with excessive cyclomatic branching must be rejected"
    );
    match spaghetti_res.unwrap_err() {
        AssuranceError::CodeEleganceDeficit {
            cyclomatic,
            max_cyclomatic,
            ..
        } => {
            assert!(cyclomatic > 20);
            assert_eq!(max_cyclomatic, 10);
        }
        other => panic!("Expected CodeEleganceDeficit, got {:?}", other),
    }
}

#[test]
fn test_2pl_settlement_escrow_locks_and_refunds_on_failure() {
    let edl = r#"
@enterprise EscrowCorp {
    $ledger SourcePool<USD> { init: 10000, floor: 1000 }
    $ledger TargetPool<USD> { init: 0, floor: 0 }
    #entity Item { id: string }
    ~fsm #Item: [PENDING -> COMPLETED] end: [COMPLETED]

    *ai Worker {
        driver: "mock-worker"
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #Item<PENDING> -> *Worker
        settle: $SourcePool => $TargetPool(3000)
        ok: -> #Item<COMPLETED>
        err: ?escalate -> #Item<PENDING>
}
"#;

    let ast = parse_edl(edl).expect("Must parse EscrowCorp");
    let net = edl_linker::CyberneticPetriNet::link(&ast).expect("Must link");
    let mut kernel = edl_runtime::LiveCloudKernel::new(net, None);

    let tid = edl_ir::TransitionId(0);
    // 1. Dispatch: 2PL Escrow locks 3000 out of SourcePool (10,000 -> 7,000)
    let receipt = kernel.try_lock_and_dispatch(tid).expect("Must dispatch");
    let source_balance = match kernel.net.places[0].kind {
        edl_ir::PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("Expected ledger"),
    };
    assert_eq!(source_balance, 7000, "2PL Escrow must deduct settle amount from source at t_start");

    // TargetPool should still be 0 while in-flight
    let target_balance_inflight = match kernel.net.places[1].kind {
        edl_ir::PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("Expected ledger"),
    };
    assert_eq!(target_balance_inflight, 0, "Target pool must remain unchanged while transition is in-flight");

    // 2. Failure completion: Escrowed 3000 must be refunded to SourcePool
    kernel.commit_transition_completion(&receipt, false, 1.0).expect("Must commit");
    let source_balance_refunded = match kernel.net.places[0].kind {
        edl_ir::PlaceKind::LinearLedger { balance, .. } => balance,
        _ => panic!("Expected ledger"),
    };
    assert_eq!(source_balance_refunded, 10000, "Failed transition must refund 100% of escrowed settlement to source");
}

#[test]
fn test_live_kernel_stl_solvency_trap_blocks_insolvent_spend() {
    let edl = r#"
@enterprise StlTrapCorp {
    $ledger StarvedTreasury<USD> { init: 5000, floor: 5000, burn_rate_daily: 1000.0 }
    #entity Job { id: string }
    ~fsm #Job: [A -> B] end: [B]

    *ai JobWorker {
        driver: "jw"
        ~dist { latency: LogNormal(1.0, 0.1), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #Job<A> -> *JobWorker
        spend: $StarvedTreasury => 500
        ok: -> #Job<B>
}
"#;

    let ast = parse_edl(edl).expect("Must parse");
    let net = edl_linker::CyberneticPetriNet::link(&ast).expect("Must link");
    let mut kernel = edl_runtime::LiveCloudKernel::new(net, None);

    let tid = edl_ir::TransitionId(0);
    // At balance=5000, floor=5000, spending 500 would violate floor AND STL margin!
    let dispatch_res = kernel.try_lock_and_dispatch(tid);
    assert!(dispatch_res.is_err(), "Must reject spend when balance is at floor");
}

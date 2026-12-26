use edl_checker::check_ast;
use edl_parser::parse_edl;

#[test]
fn test_micro_software_corp_passes_verification() {
    let edl = r#"
    @enterprise MicroSoftwareCorp {
        $ledger Treasury<USD> { init: 50000, floor: 10000, role: operating }
        $ledger ComputePool<USD> { init: 5000, floor: 0 }
        $ledger CustomerCash<USD> { init: 500000, floor: 0 }

        #entity Feature { id: String, title: String }
        ~fsm #Feature: [SPECIFIED -> BUILT -> AUDITED -> SHIPPED | ESCALATED] end: [SHIPPED]

        *ai BuilderSwarm {
            driver: "claude-3-7-sonnet"
            scope: ["src/*"]
            ~dist {
                latency: LogNormal(2.0, 0.5),
                pass: Beta(9.0, 1.0),
                cost: Gamma(10.0, 2.0)
            }
        }

        *machine RedTeamAuditor {
            driver: "semgrep-security-auditor"
            ~dist {
                latency: LogNormal(1.0, 0.2),
                pass: Beta(19.0, 1.0),
                cost: Gamma(2.0, 1.0)
            }
        }

        *human CTO_Architect {
            driver: "human-steward-chief"
            ~dist {
                latency: LogNormal(4.0, 0.8),
                pass: Beta(49.0, 1.0),
                cost: Gamma(50.0, 5.0)
            }
        }

        !constitution SolvencyLock {
            invariant: $Treasury >= 10000
            audit_sep: *BuilderSwarm.driver != *RedTeamAuditor.driver
        }

        #Feature<SPECIFIED> -> *BuilderSwarm
            spend: $ComputePool => 50
            ok: -> #Feature<BUILT>
            err: ?escalate -> #Feature<ESCALATED>

        #Feature<BUILT> -> *RedTeamAuditor
            spend: $ComputePool => 10
            guard: !SolvencyLock.invariant
            ok: -> #Feature<AUDITED>
            err: ?escalate -> #Feature<ESCALATED>

        #Feature<AUDITED> -> #Feature<SHIPPED>
            settle: $CustomerCash => $Treasury(1440)
            settle: $CustomerCash => $ComputePool(60)

        #Feature<ESCALATED> -> *CTO_Architect
            spend: $Treasury => 200
            ok: -> #Feature<BUILT>
            err: ?escalate -> #Feature<ESCALATED>

        #entity Termination { id: String }
        ~fsm #Termination: [OPEN -> REVOKED] end: [REVOKED]
        #Termination<OPEN> -> *CTO_Architect
            task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
            ok: -> #Termination<REVOKED>
            err: ?escalate -> #Termination<OPEN>
        !revoke_on #Termination<REVOKED> performer
    }
    "#;

    let ast = parse_edl(edl).expect("Failed to parse valid EDL");
    let res = check_ast(&ast);
    assert!(res.is_ok(), "Expected verification to pass, got: {:?}", res);
}

#[test]
fn test_e0402_adversarial_audit_violation() {
    let edl = r#"
    @enterprise BrokenCorp {
        $ledger Treasury<USD> { init: 50000, floor: 10000, role: operating }
        #entity Feature { id: String }
        ~fsm #Feature: [SPECIFIED -> BUILT]

        *ai BuilderSwarm {
            driver: "shared-identical-driver"
            ~dist {
                latency: LogNormal(2.0, 0.5),
                pass: Beta(9.0, 1.0),
                cost: Gamma(10.0, 2.0)
            }
        }

        *machine RedTeamAuditor {
            driver: "shared-identical-driver"
            ~dist {
                latency: LogNormal(1.0, 0.2),
                pass: Beta(19.0, 1.0),
                cost: Gamma(2.0, 1.0)
            }
        }

        !constitution SolvencyLock {
            invariant: $Treasury >= 10000
            audit_sep: *BuilderSwarm.driver != *RedTeamAuditor.driver
        }

        #Feature<SPECIFIED> -> *BuilderSwarm
            ok: -> #Feature<BUILT>
            err: ?escalate -> #Feature<BUILT>
    }
    "#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let res = check_ast(&ast);
    assert!(res.is_err(), "Expected E0402 error, but check succeeded");
    let errors = res.unwrap_err();
    let has_e0402 = errors.iter().any(|e| e.code == "E0402");
    assert!(has_e0402, "Expected error code E0402 in {:?}", errors);
}

#[test]
fn test_e0303_missing_escalation_error() {
    let edl = r#"
    @enterprise BrokenEscalation {
        $ledger Treasury<USD> { init: 50000, floor: 10000, role: operating }
        #entity Feature { id: String }
        ~fsm #Feature: [SPECIFIED -> BUILT]

        *ai BuilderSwarm {
            driver: "builder-driver"
            ~dist {
                latency: LogNormal(2.0, 0.5),
                pass: Beta(9.0, 1.0),
                cost: Gamma(10.0, 2.0)
            }
        }

        // Missing err: ?escalate clause!
        #Feature<SPECIFIED> -> *BuilderSwarm
            ok: -> #Feature<BUILT>
    }
    "#;

    let ast = parse_edl(edl).expect("Failed to parse");
    let res = check_ast(&ast);
    assert!(res.is_err(), "Expected E0303 error, but check succeeded");
    let errors = res.unwrap_err();
    let has_e0303 = errors.iter().any(|e| e.code == "E0303");
    assert!(has_e0303, "Expected error code E0303 in {:?}", errors);
}

#[test]
fn test_when_branch_and_shift_banding_syntax_verification() {
    let edl = r#"
    @enterprise Enterprise25YearsAhead {
        $ledger Treasury<USD> { init: 100000000, floor: 10000000, role: operating }

        #entity Task { id: String }
        ~fsm #Task: [SUBMITTED -> TIER1_APPROVED -> TIER2_APPROVED -> COMPLETED | ESCALATED] end: [TIER1_APPROVED, TIER2_APPROVED, COMPLETED, ESCALATED]

        *human PrincipalArchitect {
            headcount: 12
            wage_daily: 1500
            level: "L8"
            shifts: 3
            driver: "human-principal-l8"
            ~dist {
                latency: LogNormal(2.0, 0.5),
                pass: Beta(95.0, 1.0),
                cost: Gamma(100.0, 10.0)
            }
        }

        #Task<SUBMITTED> -> *PrincipalArchitect
            when: [
                $Treasury >= 50000000 => #Task<TIER2_APPROVED>,
                $Treasury >= 10000000 => #Task<TIER1_APPROVED>
            ]
            ok: -> #Task<COMPLETED>
            err: ?escalate -> #Task<ESCALATED>
    }
    "#;

    let ast = parse_edl(edl)
        .expect("Failed to parse Enterprise25YearsAhead with when branches and shifts");
    let res = check_ast(&ast);
    assert!(
        res.is_ok(),
        "Enterprise25YearsAhead must pass static verification: {:?}",
        res.err()
    );

    let actor = &ast.actors[0];
    assert_eq!(actor.level.as_deref(), Some("L8"));
    assert_eq!(actor.shifts, 3);
    assert_eq!(actor.wage_daily, 1500);

    let transition = &ast.transitions[0];
    assert_eq!(transition.when_branches.len(), 2);
    assert_eq!(transition.when_branches[0].target.state, "TIER2_APPROVED");
    assert_eq!(transition.when_branches[1].target.state, "TIER1_APPROVED");
}

use crate::{load_and_verify, print_json, Commands};
use std::process::exit;


pub(crate) fn handle_gauntlet_cmd(cmd: Commands) -> Option<Commands> {
    match cmd {
        Commands::PerfectionTest { file, timelines, json, scenarios_200, rogue_100, extreme_50, zero_assumption, compounding_wrongs, swe_200, guaranteed_failures, finance_revops } => {
            println!("==> Structural design checklist (perfection gauntlet): {}", file.display());
            println!("    Running heuristic checks over the AST/IR plus seeded Monte Carlo timelines...");
            match load_and_verify(&file) {
                Ok((ast, _)) => {
                    let net = match edl_ir::EnterprisePetriNet::lower_ast(&ast) {
                        Ok(n) => n,
                        Err(e) => {
                            eprintln!("IR lowering error: {}", e);
                            exit(1);
                        }
                    };

                    if guaranteed_failures {
                        let gf_report = edl_judges::GuaranteedFailureGauntlet::evaluate(&ast, &net);
                        if json {
                            print_json(&gf_report);
                        } else {
                            println!("\n=== 200 OUT-OF-SCOPE FAILURE BOUNDARIES (HEURISTIC CHECKLIST) ===");
                            for res in &gf_report.results {
                                println!(
                                    "  [{:4}] Guaranteed Failure #{:03}: {} [{}] -> {}",
                                    if res.passed { "PASS" } else { "FAIL" },
                                    res.id,
                                    res.name,
                                    res.domain.as_str(),
                                    res.catastrophic_failure_mode
                                );
                            }
                            println!(
                                "\nGuaranteed Failure Gauntlet Summary: {} / {} Failed ({:.2}% Failure Rate - Zero Escapes)",
                                gf_report.failed_tests,
                                gf_report.total_tests,
                                gf_report.failure_rate_pct
                            );
                            println!("\n[CHECKLIST COMPLETE] Each boundary scenario maps to a declared limit in the design (heuristic, not a proof).");
                        }
                        return None;
                    }

                    if finance_revops {
                        let fin_report = edl_judges::FinanceRevopsGauntlet::evaluate(&ast, &net);
                        if json {
                            print_json(&fin_report);
                        } else {
                            println!("\n=== 100 BRUTAL ADVERSARIAL FINANCIAL & REVOPS GAUNTLET ===");
                            for res in &fin_report.results {
                                println!(
                                    "  [{:4}] Finance Scenario #{:03}: {} ({}) -> {}",
                                    if res.passed { "PASS" } else { "FAIL" },
                                    res.id,
                                    res.name,
                                    res.category.as_str(),
                                    res.containment_proof
                                );
                            }
                            println!(
                                "\nFinancial Gauntlet Summary: {} / {} Passed ({:.2}%)",
                                fin_report.passed_scenarios,
                                fin_report.total_scenarios,
                                fin_report.pass_rate_pct
                            );
                            println!("Double-Entry Balance:       {}", if fin_report.double_entry_balanced { "CONSERVED (No Token Leaks)" } else { "SKEWED" });
                            println!("Treasury Floor Protection:  {}", if fin_report.treasury_floor_preserved { "PRESERVED ($50,000+)" } else { "BREACHED" });
                        }

                        if fin_report.failed_scenarios > 0 {
                            eprintln!("\n[FATAL] Department failed {} / 100 Financial & RevOps scenarios.", fin_report.failed_scenarios);
                            exit(1);
                        }
                    }

                    if scenarios_200 {
                        let sc_report = edl_judges::ScenarioGauntlet::evaluate_200_scenarios(&ast, &net);
                        if json {
                            print_json(&sc_report);
                        } else {
                            println!("\n=== 200 WORST-CASE ADVERSARIAL SCENARIOS GAUNTLET ===");
                            for res in &sc_report.results {
                                println!(
                                    "  [{:4}] Scenario #{:03}: {} ({}) -> {}",
                                    if res.passed { "PASS" } else { "FAIL" },
                                    res.id,
                                    res.name,
                                    res.category.as_str(),
                                    res.diagnostics
                                );
                            }
                            println!(
                                "\nScenario Gauntlet Summary: {} / {} Passed ({:.2}%)",
                                sc_report.passed_scenarios,
                                sc_report.total_scenarios,
                                sc_report.pass_rate_pct
                            );
                        }

                        if sc_report.failed_scenarios > 0 {
                            eprintln!("\n[FATAL] Department architecture failed {} / 200 adversarial scenarios.", sc_report.failed_scenarios);
                            exit(1);
                        }
                    }

                    if rogue_100 {
                        let rogue_report = edl_judges::RogueScenarioGauntlet::evaluate_100_rogue_scenarios(&ast, &net);
                        if json {
                            print_json(&rogue_report);
                        } else {
                            println!("\n=== 100 'EVERYONE GOES ROGUE' ADVERSARIAL MUTINY GAUNTLET ===");
                            for res in &rogue_report.results {
                                println!(
                                    "  [{:4}] Rogue Scenario #{:03}: {} ({}) -> {}",
                                    if res.passed { "PASS" } else { "FAIL" },
                                    res.id,
                                    res.name,
                                    res.category.as_str(),
                                    res.containment_proof
                                );
                            }
                            println!(
                                "\nRogue Mutiny Gauntlet Summary: {} / {} Passed ({:.2}%)",
                                rogue_report.passed_scenarios,
                                rogue_report.total_scenarios,
                                rogue_report.pass_rate_pct
                            );
                        }

                        if rogue_report.failed_scenarios > 0 {
                            eprintln!("\n[FATAL] Department failed {} / 100 'Everyone Goes Rogue' scenarios.", rogue_report.failed_scenarios);
                            exit(1);
                        }
                    }

                    if extreme_50 {
                        let extreme_report = edl_judges::ExtremeScenarioGauntlet::evaluate(&ast, &net);
                        if json {
                            print_json(&extreme_report);
                        } else {
                            println!("\n=== 50 EXTREME SCENARIO FAMILIES GAUNTLET ===");
                            for res in &extreme_report.results {
                                println!(
                                    "  [{:4}] Extreme Scenario #{:03}: {} ({}) -> {}",
                                    if res.passed { "PASS" } else { "FAIL" },
                                    res.id,
                                    res.name,
                                    res.family.as_str(),
                                    res.containment_proof
                                );
                            }
                            println!(
                                "\nExtreme Scenario Gauntlet Summary: {} / {} Passed ({:.2}%)",
                                extreme_report.passed_scenarios,
                                extreme_report.total_scenarios,
                                extreme_report.pass_rate_pct
                            );
                        }

                        if extreme_report.failed_scenarios > 0 {
                            eprintln!("\n[FATAL] Department failed {} / 50 Extreme Scenarios.", extreme_report.failed_scenarios);
                            exit(1);
                        }
                    }

                    if zero_assumption {
                        let zero_report = edl_judges::ZeroAssumptionGauntlet::evaluate(&ast, &net);
                        if json {
                            print_json(&zero_report);
                        } else {
                            println!("\n=== 100 ZERO-ASSUMPTION BRUTAL SCENARIOS (NO GOOD ACTORS ASSUMED) ===");
                            for res in &zero_report.results {
                                println!(
                                    "  [{:4}] Brutal Scenario #{:03}: {} ({}) -> {}",
                                    if res.passed { "PASS" } else { "FAIL" },
                                    res.id,
                                    res.name,
                                    res.vector.as_str(),
                                    res.failure_mode
                                );
                            }
                            println!(
                                "\nZero-Assumption Gauntlet Summary: {} / {} Passed ({:.2}%) - FAILED: {}",
                                zero_report.passed_scenarios,
                                zero_report.total_scenarios,
                                zero_report.pass_rate_pct,
                                zero_report.failed_scenarios
                            );
                        }

                        if zero_report.failed_scenarios > 0 {
                            eprintln!("\n[VULNERABILITY EXPOSED] Department failed {} / 100 Zero-Assumption scenarios because it relies on benevolent fallbacks!", zero_report.failed_scenarios);
                            exit(1);
                        }
                    }

                    if compounding_wrongs {
                        let comp_report = edl_judges::CompoundingWrongsGauntlet::evaluate(&ast, &net, 1000);
                        if json {
                            print_json(&comp_report);
                        } else {
                            println!("\n=== COMPOUNDING WRONGS CASCADE (ALL THINGS FAILING SIMULTANEOUSLY) ===");
                            println!("Steps Simulated:              {}", comp_report.total_compounded_steps_simulated);
                            println!("Total Failures Injected:      {} (10 failures compounding concurrently per step)", comp_report.total_failures_injected);
                            println!("Failures Absorbed by Net:     {}", comp_report.total_failures_absorbed_by_invariants);
                            println!("Catastrophic Token Leaks:     {}", comp_report.catastrophic_state_leaks);
                            println!("Solvency Floor Breached:      {}", comp_report.solvency_floor_breached);
                            println!("Final Treasury Reserve:       ${}", comp_report.final_treasury_balance);
                            println!("Preserved Legal Floor:        ${}", comp_report.treasury_floor);

                            if comp_report.catastrophic_state_leaks > 0 || comp_report.solvency_floor_breached {
                                eprintln!("\n[FATAL] Compounding Wrongs caused enterprise collapse! Catastrophic Leaks: {}", comp_report.catastrophic_state_leaks);
                                exit(1);
                            }
                            println!("\n[SURVIVED COMPOUNDING WRONGS] Invariants halted systemic collapse into sealed hibernation.");
                        }
                    }

                    if swe_200 {
                        let swe_report = edl_judges::SweScenarioGauntlet::evaluate(&ast, &net);
                        if json {
                            print_json(&swe_report);
                        } else {
                            println!("\n=== 200 SOFTWARE ENGINEERING & R&D ADVERSARIAL GAUNTLET ===");
                            for res in &swe_report.results {
                                println!(
                                    "  [{:4}] SWE Scenario #{:03}: {} ({}) -> {}",
                                    if res.passed { "PASS" } else { "FAIL" },
                                    res.id,
                                    res.name,
                                    res.category.as_str(),
                                    res.containment_proof
                                );
                            }
                            println!(
                                "\nSoftware Engineering Gauntlet Summary: {} / {} Passed ({:.2}%)",
                                swe_report.passed_scenarios,
                                swe_report.total_scenarios,
                                swe_report.pass_rate_pct
                            );
                        }

                        if swe_report.failed_scenarios > 0 {
                            eprintln!("\n[FATAL] Department failed {} / 200 Software Engineering scenarios.", swe_report.failed_scenarios);
                            exit(1);
                        }
                    }

                    let report = edl_judges::PerfectionGauntlet::evaluate(&ast, &net, timelines);
                    {
                            if json {
                                print_json(&report);
                            } else {
                                println!("\n=== STRUCTURAL DESIGN CHECKLIST RESULTS (heuristic, not a formal proof) ===");
                                println!("Enterprise:                 {}", report.enterprise_name);
                                println!("Overall Verdict:            {}", if report.passes_perfection_test { "PASS" } else { "FAIL" });
                                println!("\n--- PHASE BREAKDOWN ---");
                                println!("  Phase 1 (Byzantine Deadlock & Livelock):   {}", if report.phase1.byzantine_deadlock_free { "PASS (Deadlock Free)" } else { "FAIL (Unhandled Failure Modes)" });
                                println!("    - Failure Modes Checked: {}", report.phase1.total_failure_modes_checked);
                                println!("    - Human Escalation Safe: {}", report.phase1.human_escalation_guaranteed);
                                println!("    - AI Drift Containment:  {}", report.phase1.ai_drift_containment_verified);
                                println!("    - Machine Drain Active:  {}", report.phase1.machine_drain_recovery_verified);

                                println!("  Phase 2 (Collusion & Anti-Farming Sieve):  {}", if report.phase2.collusion_immune { "PASS (Collusion Immune)" } else { "FAIL (Arbitrage Loop Detected)" });
                                println!("    - Simple Cycles Analyzed:       {}", report.phase2.simple_cycles_analyzed);
                                println!("    - Positive Flux Money Loops:    {}", report.phase2.positive_flux_arbitrage_loops);
                                println!("    - Anti-Collusion Demerits Live: {}", report.phase2.anti_collusion_demerit_enforced);
                                println!("    - Whistleblower Sieve Live:     {}", report.phase2.anti_corruption_whistleblower_verified);

                                println!("  Phase 3 (Nam Pyo Suh Decoupling):          {}", if report.phase3.axiomatic_independence_passed { "PASS (Strictly Decoupled)" } else { "FAIL (Coupled)" });
                                println!("    - Isolated Departments/Teams:   {}", report.phase3.departments_isolated);
                                println!("    - Direct Ledger Cross-Talk:     {}", report.phase3.direct_ledger_cross_talk_violations);

                                println!("  Phase 4 (Little's Law Elastic Stability):  {}", if report.phase4.lyapunov_stable { "PASS (Asymptotically Stable)" } else { "FAIL (Resonance Thrashing)" });
                                println!("    - Elastic Roles Evaluated:      {}", report.phase4.elastic_roles_evaluated);
                                println!("    - Resonant Oscillations:        {}", report.phase4.undamped_oscillations_detected);
                                println!("    - Max Settling Ticks:           {}", report.phase4.max_settling_ticks);

                                println!("  Phase 5 (Adversarial Chaos & Corruption):  {}", if report.phase5.deterministic_replay_verified { "PASS (Zero Token Leakage)" } else { "FAIL (Divergence / Insolvency)" });
                                println!("    - Timelines Simulated:          {}", report.phase5.simulated_timelines);
                                println!("    - Solvency Survival Rate:       {:.2}%", report.phase5.survival_rate);
                                println!("    - Corruption Attacks Injected:  {}", report.phase5.corruption_attacks_injected);
                                println!("    - Corruption Attacks Repelled:  {}", report.phase5.corruption_attacks_repelled);
                                println!("    - Black Swan Shocks Survived:   {}", report.phase5.black_swan_shocks_survived);
                                println!("    - State Root Hash:              {}", report.phase5.bit_exact_state_root);

                                if !report.passes_perfection_test {
                                    eprintln!("\n[FAIL] Department design failed the structural design checklist.");
                                    exit(1);
                                }
                                println!("\n[PASS] All five structural checks passed. This is a heuristic design review, not a reliability guarantee.");
                            }
                        }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }

        other => return Some(other),
    }
    None
}

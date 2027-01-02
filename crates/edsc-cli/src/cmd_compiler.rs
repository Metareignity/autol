use crate::{load_and_verify, Commands};
use edl_kernel::run_cybernetic_monte_carlo;
use edl_parser::parse_edl;
use std::fs;
use std::path::PathBuf;
use std::process::exit;

use crate::lsp;
pub(crate) fn handle_compiler_cmd(cmd: Commands) -> Option<Commands> {
    match cmd {
        Commands::Check { file } => {
            println!("==> Static Verification: {}", file.display());
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    println!("[SUCCESS] EDL file passed every checker pass, including the circuit rules.");
                    for w in edl_checker::lint_ast(&ast) {
                        println!("    warning {w}");
                    }
                    println!("    Enterprise:   {}", ast.name);
                    println!("    Places:       {}", net.places.len());
                    println!("    Transitions:  {}", net.transitions.len());
                    println!("    Registers:    {}", net.registers.len());
                    println!("    Controllers:  {}", net.controllers.len());
                    if !net.fused_ports.is_empty() {
                        println!("    Fused Ports:  {:?}", net.fused_ports);
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Build { file, output } => {
            println!("==> Compiling EDL IR: {}", file.display());
            match load_and_verify(&file) {
                Ok((_, net)) => {
                    let out_path =
                        output.unwrap_or_else(|| PathBuf::from("target/enterprise.ir.json"));
                    if let Some(parent) = out_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let flat_net = net.to_flat_petri_net();
                    let json = serde_json::to_string_pretty(&flat_net)
                        .expect("Failed to serialize IR to JSON");
                    fs::write(&out_path, json).expect("Failed to write IR output file");
                    println!(
                        "[SUCCESS] Flattened Petri Net IR emitted to {}",
                        out_path.display()
                    );
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Sim { file, runs, days } => {
            println!("==> Monte Carlo Simulation: {}", file.display());
            println!(
                "    Runs: {} timelines | Duration: {} simulated days",
                runs, days
            );
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    let sim_start = std::time::Instant::now();
                    let summary = if !net.controllers.is_empty() {
                        run_cybernetic_monte_carlo(&net, runs, days)
                    } else {
                        let flat_net = net.to_flat_petri_net();
                        let reg_values: Vec<i128> = ast.registers.iter().map(|r| r.init).collect();
                        let watch = net.ledger_with_role(edl_ast::LedgerRole::Operating);
                        edl_kernel::sim::run_monte_carlo_watching(&flat_net, watch.as_deref(), runs, days, &reg_values)
                    };
                    let elapsed_wall_time_ms = sim_start.elapsed().as_millis();

                    println!("\n=== SIMULATION RESULTS ===");
                    println!("Timelines Executed:     {}", summary.total_runs);
                    println!("Survival Rate:          {:.2}%", summary.survival_rate_pct);
                    println!(
                        "Mean Ending Treasury:   ${:.2}",
                        summary.mean_ending_treasury
                    );
                    println!("Min Ending Treasury:    ${}", summary.min_ending_treasury);
                    println!("Max Ending Treasury:    ${}", summary.max_ending_treasury);
                    println!(
                        "Completed Transitions:  {}",
                        summary.total_completed_transitions
                    );
                    println!(
                        "Elapsed Wall Time:      {} ms",
                        elapsed_wall_time_ms
                    );

                    if summary.survival_rate_pct < 100.0 {
                        eprintln!("[WARN] Solvency breached in some simulation timelines!");
                    } else {
                        println!("[VERIFIED] 100.00% solvency maintained across all timelines.");
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Report { file } => {
            println!(
                "==> Enterprise Census & SEC Form 10-K Audit Report: {}",
                file.display()
            );
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    println!("\n================================================================================");
                    println!("                   ENTERPRISE 1:1 REPLICA & AUDIT DOSSIER");
                    println!("================================================================================");
                    println!("Enterprise Name:              {}", ast.name);
                    println!(
                        "Total Human Operating Base:   {:>10} personnel",
                        ast.total_human_headcount()
                    );
                    println!(
                        "  ├─ Direct FTEs (10-K Filing):{:>10} FTEs",
                        ast.total_fte_headcount()
                    );
                    println!(
                        "  └─ Contingent TVCs:          {:>10} TVCs",
                        ast.total_tvc_headcount()
                    );
                    println!(
                        "Total Defined Actor Roles:    {:>10} roles (Human, AI, Machine)",
                        ast.actors.len()
                    );
                    println!(
                        "Total Financial Ledgers:      {:>10} ledgers",
                        ast.ledgers.len()
                    );
                    println!(
                        "Total Transitions (Workflows):{:>10} transitions",
                        net.transitions.len()
                    );
                    println!(
                        "Total State Places (Petri Net):{:>9} places",
                        net.places.len()
                    );

                    println!("\n--------------------------------------------------------------------------------");
                    println!(" 1. WORKFORCE SENIORITY LEVEL BAND DISTRIBUTION");
                    println!("--------------------------------------------------------------------------------");
                    let mut level_map: std::collections::BTreeMap<String, (usize, u64)> =
                        std::collections::BTreeMap::new();
                    let mut machine_ai_count = 0;

                    for a in &ast.actors {
                        match a.kind {
                            edl_ast::ActorKind::Human => {
                                let lvl =
                                    a.level.clone().unwrap_or_else(|| "Unspecified".to_string());
                                let entry = level_map.entry(lvl).or_insert((0, 0));
                                entry.0 += 1;
                                entry.1 += a.headcount;
                            }
                            _ => {
                                machine_ai_count += 1;
                            }
                        }
                    }

                    println!(
                        "{:<16} | {:<12} | {:<16}",
                        "Level Band", "Role Count", "Headcount (Pax)"
                    );
                    println!("{:-<16}-+-{:-<12}-+-{:-<16}", "", "", "");
                    for (lvl, (roles, hc)) in &level_map {
                        println!("{:<16} | {:>12} | {:>16}", lvl, roles, hc);
                    }
                    let mut total_agent_headcount = 0u64;
                    for a in &ast.actors {
                        if !matches!(a.kind, edl_ast::ActorKind::Human) {
                            total_agent_headcount += a.headcount;
                        }
                    }
                    println!(
                        "{:<16} | {:>12} | {:>16}",
                        "AI/Machine Agents", machine_ai_count, format!("{} agents", total_agent_headcount)
                    );

                    println!("\n--------------------------------------------------------------------------------");
                    println!(" 2. 24/7 SHIFT ROTATION & CONCURRENCY CAPACITY DISTRIBUTION");
                    println!("--------------------------------------------------------------------------------");
                    let mut shift_map: std::collections::BTreeMap<u8, (usize, u64, u64)> =
                        std::collections::BTreeMap::new();
                    for a in &ast.actors {
                        if matches!(a.kind, edl_ast::ActorKind::Human) {
                            let shifts = if a.shifts == 0 { 1 } else { a.shifts };
                            let active_cap = if shifts > 1 {
                                (a.headcount / shifts as u64).max(1)
                            } else {
                                a.headcount
                            };
                            let entry = shift_map.entry(shifts).or_insert((0, 0, 0));
                            entry.0 += 1;
                            entry.1 += a.headcount;
                            entry.2 += active_cap;
                        }
                    }

                    println!(
                        "{:<20} | {:<10} | {:<14} | {:<16}",
                        "Shift Schedule", "Roles", "Total Headcount", "Active Concurrency"
                    );
                    println!("{:-<20}-+-{:-<10}-+-{:-<14}-+-{:-<16}", "", "", "", "");
                    for (shifts, (roles, hc, cap)) in &shift_map {
                        let label = match shifts {
                            1 => "1 Shift (Standard)",
                            2 => "2 Shifts (Extended)",
                            3 => "3 Shifts (24/7 Round-the-Clock)",
                            n => &format!("{} Shifts", n),
                        };
                        println!("{:<20} | {:>10} | {:>14} | {:>16}", label, roles, hc, cap);
                    }

                    println!("\n--------------------------------------------------------------------------------");
                    println!(" 3. SEC FORM 10-K FINANCIAL RECONCILIATION & BALANCE SHEET");
                    println!("--------------------------------------------------------------------------------");
                    let mut total_capital = 0i128;
                    let mut total_daily_burn = 0.0f64;

                    println!(
                        "{:<45} | {:<18} | {:<15} | {:<14}",
                        "Ledger Account", "Initial Balance", "Floor Reserve", "Daily Burn"
                    );
                    println!("{:-<45}-+-{:-<18}-+-{:-<15}-+-{:-<14}", "", "", "", "");

                    for l in &ast.ledgers {
                        total_capital += l.init;
                        total_daily_burn += l.burn_rate_daily;
                        let burn_str = if l.burn_rate_daily > 0.0 {
                            format!("${:.0}/day", l.burn_rate_daily)
                        } else {
                            "-".to_string()
                        };
                        println!(
                            "{:<45} | ${:>16} | ${:>13} | {:>14}",
                            l.name, l.init, l.floor, burn_str
                        );
                    }

                    println!("{:-<45}-+-{:-<18}-+-{:-<15}-+-{:-<14}", "", "", "", "");
                    println!(
                        "{:<45} | ${:>16} |                 | ${:>13.0}/day",
                        "CONSOLIDATED CONGLOMERATE CAPITAL", total_capital, total_daily_burn
                    );

                    println!("\n--------------------------------------------------------------------------------");
                    println!(" 4. CYBERNETIC CONTROL PLANE & PETRI NET TOPOLOGY");
                    println!("--------------------------------------------------------------------------------");
                    println!("Linear Ledgers:               {}", ast.ledgers.len());
                    println!(
                        "Entity State Queues:          {}",
                        net.places.len() - ast.ledgers.len()
                    );
                    println!("Transitions (Workflows):      {}", net.transitions.len());
                    println!(
                        "  ├─ Value-Guarded (when:):   {}",
                        net.transitions
                            .iter()
                            .filter(|t| !t.when_branches.is_empty())
                            .count()
                    );
                    println!(
                        "  ├─ Inhibitor Arcs:          {}",
                        net.transitions
                            .iter()
                            .filter(|t| !t.inhibitors.is_empty())
                            .count()
                    );
                    println!(
                        "  └─ Spend/Settle Arcs:       {}",
                        net.transitions
                            .iter()
                            .filter(|t| !t.spends.is_empty() || !t.settles.is_empty())
                            .count()
                    );
                    println!("Cybernetic Registers:         {}", net.registers.len());
                    println!("Cybernetic Probes:            {}", net.probes.len());
                    println!(
                        "Cybernetic Controllers:       {} (PID / Kelly)",
                        net.controllers.len()
                    );
                    println!("Constitutional Laws:          {}", ast.constitutions.len());
                    println!("================================================================================\n");
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Fmt { files, check } => {
            let mut any_diff = false;
            for file in &files {
                let content = match fs::read_to_string(file) {
                    Ok(c) => c,
                    Err(e) => {
                        eprintln!("Error reading {}: {}", file.display(), e);
                        exit(1);
                    }
                };
                let ast = match parse_edl(&content) {
                    Ok(a) => a,
                    Err(e) => {
                        eprintln!("Syntax error in {}: {}", file.display(), e);
                        exit(1);
                    }
                };
                let formatted = edl_ast::format_enterprise(&ast);
                if formatted != content {
                    any_diff = true;
                    if check {
                        println!("DIFF: {} is not canonically formatted", file.display());
                    } else {
                        if let Err(e) = fs::write(file, &formatted) {
                            eprintln!("Error writing {}: {}", file.display(), e);
                            exit(1);
                        }
                        println!("Formatted {}", file.display());
                    }
                } else {
                    println!("Already formatted: {}", file.display());
                }
            }
            if check && any_diff {
                eprintln!("[ERROR] Some files are not canonically formatted.");
                exit(1);
            }
        }
        Commands::Lsp => {
            let mut server = lsp::LspServer::new();
            if let Err(e) = server.run_stdio() {
                eprintln!("[LSP] Server error: {}", e);
                exit(1);
            }
        }
        Commands::BuildBundle {
            file,
            output,
            sign_key,
            key_id,
            strict_perfection,
        } => {
            println!("==> Designer BuildBundle: {}", file.display());
            let source = match fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read {}: {}", file.display(), e);
                    exit(1);
                }
            };
            let opts = edl_designer::CompileOptions {
                strict_full_perfection: strict_perfection,
                ..edl_designer::CompileOptions::default()
            };
            let bundle_res = if let Some(ref key_path) = sign_key {
                let raw_key = match fs::read_to_string(key_path) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("Failed to read signing key {}: {}", key_path.display(), e);
                        exit(1);
                    }
                };
                let sk = match edsc_cli::parse_signing_key(&raw_key) {
                    Ok(k) => k,
                    Err(e) => {
                        eprintln!("Invalid Ed25519 signing key: {}", e);
                        exit(1);
                    }
                };
                edl_designer::DesignerCompiler::compile_signed_bundle(&source, &opts, key_id, &sk)
            } else {
                edl_designer::DesignerCompiler::compile_bundle(&source, &opts)
            };

            match bundle_res {
                Ok(bundle) => {
                    let out_path = output
                        .unwrap_or_else(|| PathBuf::from("target/enterprise.bundle.json"));
                    if let Some(parent) = out_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }
                    let json = serde_json::to_string_pretty(&bundle)
                        .expect("Failed to serialize VerifiedEnterpriseBundle");
                    if let Err(e) = fs::write(&out_path, json) {
                        eprintln!("Failed to write {}: {}", out_path.display(), e);
                        exit(1);
                    }
                    println!("[SUCCESS] Compiled VerifiedEnterpriseBundle: {}", out_path.display());
                    println!("    Enterprise:     {}", bundle.enterprise_name);
                    println!("    Bundle Hash:    {}", bundle.bundle_hash);
                    println!("    Topology Hash:  {}", bundle.topology_hash().unwrap_or_default());
                    println!("    Solvency Floor: ${}", bundle.solvency_floor);
                    println!("    Signed By:      {:?}", bundle.signer_key_id);
                }
                Err(e) => {
                    eprintln!("Design compilation failed: {}", e);
                    exit(1);
                }
            }
        }
        Commands::DesignerMcp {
            file,
            sign_key,
            key_id,
        } => {
            let server = match edsc_cli::build_designer_mcp_server(
                "autol-studio",
                file.as_deref(),
                sign_key.as_deref(),
                key_id,
            ) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            };
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            if let Err(e) = edsc_cli::run_designer_mcp_stdio(&server, stdin.lock(), stdout.lock()) {
                eprintln!("Designer MCP stdio loop error: {}", e);
                exit(1);
            }
        }

        other => return Some(other),
    }
    None
}

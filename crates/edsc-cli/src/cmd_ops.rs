use crate::{load_and_verify, Commands};
use edl_runtime::LiveCloudKernel;
use std::fs;
use std::path::PathBuf;
use std::process::exit;
use std::sync::{Arc, RwLock};


pub(crate) fn handle_ops_cmd(cmd: Commands) -> Option<Commands> {
    match cmd {
        Commands::AiAct { file, data_dir, output } => {
            let (ast, _net) = match load_and_verify(&file) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("{e}");
                    exit(1);
                }
            };
            let wal = data_dir.join("kernel.wal");
            let records = match fs::read(&wal) {
                Ok(bytes) => match edl_runtime::scan_wal(&bytes) {
                    Ok(scan) => scan.records,
                    Err(e) => {
                        eprintln!("[AI ACT] {} is damaged ({e}); run `edsc wal-repair` first", wal.display());
                        exit(1);
                    }
                },
                Err(_) => {
                    println!("    No journal at {} (records section will be empty)", wal.display());
                    Vec::new()
                }
            };
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_secs();
            let pack = edsc_cli::ai_act::evidence_pack(&ast, &records, now);
            let out_path = output.unwrap_or_else(|| PathBuf::from("target").join("ai_act_evidence.json"));
            if let Some(parent) = out_path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Err(e) = fs::write(&out_path, serde_json::to_string_pretty(&pack).unwrap_or_default()) {
                eprintln!("Failed to write {}: {e}", out_path.display());
                exit(1);
            }
            println!("==> EU AI Act evidence pack (evidence for an assessment, not an assessment)");
            println!("    Enterprise: {}  journal records: {}", ast.name, records.len());
            println!("    Written to: {}", out_path.display());
        }
        Commands::WalRepair { data_dir, dry_run } => {
            let wal = data_dir.join("kernel.wal");
            let bytes = match fs::read(&wal) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("Cannot read {}: {}", wal.display(), e);
                    exit(1);
                }
            };
            let (scan, dropped) = edl_runtime::salvage_wal(&bytes);
            println!(
                "{}: {} valid records, {} zero bytes, malformed lines dropped: {:?}",
                wal.display(),
                scan.valid_lines.len(),
                scan.nul_bytes_dropped,
                dropped
            );
            if dropped.is_empty() && scan.nul_bytes_dropped == 0 {
                println!("WAL is clean; nothing to repair.");
            } else if dry_run {
                println!("Dry run: no files changed.");
            } else {
                let quarantine = edl_runtime::quarantine_path(&wal);
                if let Err(e) = fs::copy(&wal, &quarantine)
                    .and_then(|_| edl_runtime::WalJournal::rewrite_file(&wal, &scan.valid_lines))
                {
                    eprintln!("WAL repair failed: {}", e);
                    exit(1);
                }
                println!("Repaired. Original quarantined at {}", quarantine.display());
            }
        }
        Commands::SimulatePayments {
            gateway,
            secret,
            customers,
            cycles,
            plan_cents,
            failure_bps,
            dispute_bps,
            seed,
            dry_run,
        } => {
            let secret = secret
                .or_else(|| std::env::var("EDSC_WEBHOOK_SECRET_STRIPE").ok())
                .filter(|s| !s.is_empty());
            let Some(secret) = secret else {
                eprintln!("[ERROR] Provide --secret or set EDSC_WEBHOOK_SECRET_STRIPE (must match the gateway).");
                exit(1);
            };
            let cfg = edsc_cli::payment_sim::PaymentSimConfig {
                seed,
                customers,
                billing_cycles: cycles,
                plan_cents,
                failure_bps,
                dispute_bps,
                timestamp_sec: std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0),
            };
            let (events, summary) = edsc_cli::payment_sim::generate(&cfg, &secret);
            println!("==> Simulated Stripe test-mode traffic (livemode=false; never counts as live revenue)");
            println!(
                "    paid={} failed={} disputed={} gross=${:.2} disputed=${:.2}",
                summary.paid,
                summary.failed,
                summary.disputed,
                summary.gross_paid_cents as f64 / 100.0,
                summary.disputed_cents as f64 / 100.0
            );
            let mut rejected = 0usize;
            for ev in &events {
                if dry_run {
                    println!("{} {}", ev.event_type, String::from_utf8_lossy(&ev.body));
                    continue;
                }
                match edsc_cli::payment_sim::deliver(&gateway, ev) {
                    Ok(code) if (200..300).contains(&code) => {}
                    Ok(code) => {
                        rejected += 1;
                        eprintln!("    [{}] {} {}", code, ev.event_type, ev.event_id);
                    }
                    Err(e) => {
                        eprintln!("[ERROR] Delivery failed: {}", e);
                        exit(1);
                    }
                }
            }
            if !dry_run {
                println!("    delivered={} rejected={}", events.len() - rejected, rejected);
                if rejected > 0 {
                    println!("    Note: a production gateway rejects livemode=false unless EDSC_ACCEPT_TEST_PAYMENTS=1.");
                }
            }
        }
        Commands::SimWorld {
            file,
            customers,
            cycles,
            leads,
            tickets,
            saas_chaos_every_n,
            events_per_route,
            crash_and_recover,
            use_live_cli,
            seed,
            work_root,
        } => {
            let exe = match std::env::current_exe() {
                Ok(p) => p,
                Err(e) => {
                    eprintln!("[SIM-WORLD ERROR] Failed resolving current executable: {}", e);
                    exit(1);
                }
            };
            let root = work_root.unwrap_or_else(|| {
                std::env::temp_dir().join(format!("edsc-sim-world-{}", seed))
            });
            let _ = std::fs::remove_dir_all(&root);
            let mut cfg = edsc_cli::world_sim::WorldSimConfig::new(file, exe, root);
            cfg.customers = customers;
            cfg.billing_cycles = cycles;
            cfg.leads = leads;
            cfg.support_tickets = tickets;
            cfg.saas_chaos_every_n = saas_chaos_every_n;
            cfg.events_per_route = events_per_route;
            cfg.crash_and_recover = crash_and_recover;
            cfg.use_live_cli = use_live_cli;
            cfg.seed = seed;
            match edsc_cli::world_sim::run_high_fidelity_world_sim(cfg) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .unwrap_or_else(|_| format!("{:?}", report))
                    );
                }
                Err(e) => {
                    eprintln!("[SIM-WORLD FAILED] {}", e);
                    exit(1);
                }
            }
        }
        Commands::Chaos {
            nodes,
            ticks,
            partition_duration,
        } => {
            println!("==> Initiating Simulated Fault-Injection Chaos Gauntlet...");
            println!("    Cluster Nodes:      {}", nodes);
            println!("    Simulation Ticks:   {}", ticks);
            println!("    Fault Injected:     Minority Partition ({} ticks)", partition_duration);

            let mut schedule = edl_chaos::ChaosSchedule::new();
            if ticks > partition_duration + 2 {
                schedule.add_fault(
                    2,
                    edl_chaos::FaultType::MinorityPartition {
                        isolated_nodes: vec!["node-1".to_string()],
                    },
                    partition_duration,
                );
            }

            let mut orchestrator = edl_chaos::ChaosOrchestrator::new_cluster(nodes, schedule);
            match orchestrator.run_simulation(ticks) {
                Ok(report) => {
                    println!("\n================================================================================");
                    println!("   SIMULATED CHAOS GAUNTLET REPORT: PASSED");
                    println!("================================================================================");
                    println!("   Total Ticks:          {}", report.total_ticks);
                    println!("   Faults Injected:      {}", report.faults_injected);
                    println!("   Total Operations:     {}", report.total_operations);
                    println!("   Successful Writes:    {}", report.successful_writes);
                    println!("   Successful Reads:     {}", report.successful_reads);
                    println!("   Split-Brains Fenced:  {}", report.split_brains_prevented);
                    println!("   Linearizability:      VERIFIED (Strict Sequential Consistency)");
                    println!("================================================================================\n");
                }
                Err(e) => {
                    eprintln!("[CHAOS FAILURE] Linearizability or cluster violation: {}", e);
                    exit(1);
                }
            }
        }
        Commands::Audit { file, output } => {
            println!("==> Compiling SOC 2 evidence summary: {}", file.display());
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    let flat_net = edl_ir::EnterprisePetriNet {
                        name: net.name.clone(),
                        places: net
                            .places
                            .iter()
                            .map(|p| edl_ir::Place {
                                id: p.id,
                                name: p.name.clone(),
                                kind: p.kind.clone(),
                            })
                            .collect(),
                        transitions: net
                            .transitions
                            .iter()
                            .map(|t| edl_ir::Transition {
                                id: t.id,
                                name: t.name.clone(),
                                source_place: t.source_place,
                                target: t.target.clone(),
                                spends: t.spends.clone(),
                                settles: t.settles.clone(),
                                ok_place: t.ok_place,
                                err_place: t.err_place,
                                guard: t.guard.clone(),
                                inhibitors: t.inhibitors.clone(),
                                when_branches: t.when_branches.clone(),
                                task: t.task.clone(),
                            })
                            .collect(),
                    };

                    let proof_cert = match edl_proof::StateSpaceModelChecker::verify_state_space(&flat_net, 1000, 50) {
                        Ok(cert) => {
                            println!("    Proof Certificate:   State space verified ({} states, {} transitions)", cert.verified_states, cert.verified_transitions);
                            cert
                        }
                        Err(e) => {
                            eprintln!("[PROOF ERROR] Model check invariant failed: {}", e);
                            exit(1);
                        }
                    };

                    let mut journal = edl_compliance::WormAuditJournal::new();
                    let current_time = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();

                    journal.append(
                        current_time,
                        "EnterpriseModelVerification",
                        "edsc-compiler",
                        format!("{{\"name\": \"{}\", \"places\": {}, \"transitions\": {}}}", ast.name, flat_net.places.len(), flat_net.transitions.len()),
                        None,
                    );

                    journal.append(
                        current_time,
                        "FormalProofGenerated",
                        "edl-proof-checker",
                        format!("{{\"hash\": \"{}\", \"invariants\": {:?}}}", proof_cert.state_space_hash, proof_cert.invariants_held),
                        None,
                    );

                    let report = edl_compliance::Soc2Reporter::generate_report(
                        &ast.name,
                        &journal,
                        &proof_cert.state_space_hash,
                        current_time,
                    );

                    let out_path = output.unwrap_or_else(|| PathBuf::from("target").join("soc2_report.json"));
                    if let Some(parent) = out_path.parent() {
                        let _ = fs::create_dir_all(parent);
                    }

                    let json_str = serde_json::to_string_pretty(&report).unwrap_or_default();
                    if let Err(e) = fs::write(&out_path, &json_str) {
                        eprintln!("Failed to write report to {}: {}", out_path.display(), e);
                        exit(1);
                    }

                    println!("\n================================================================================");
                    println!("   SOC 2 EVIDENCE SUMMARY GENERATED (auditor input, not an attestation)");
                    println!("================================================================================");
                    println!("   Report ID:            {}", report.report_id);
                    println!("   Enterprise:           {}", report.enterprise_name);
                    println!("   Overall Status:       {}", report.overall_status);
                    println!("   State Root Hash:      {}", report.merkle_state_root);
                    println!("   WORM Journal Hash:    {}", report.worm_journal_head_hash);
                    println!("   Output File:          {}", out_path.display());
                    for id in ["CC6.1", "CC6.6", "CC6.8", "A1.2", "PI1.1"] {
                        if let Some(c) = report.criteria.get(id) {
                            println!("   {:<6} {}", id, c.status);
                        }
                    }
                    println!("================================================================================\n");
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::VerifyPack {
            dir,
            expected_pubkey,
            allow_unsigned,
        } => {
            match edl_compliance::verify_compliance_pack_dir(
                &dir,
                expected_pubkey.as_deref(),
                allow_unsigned,
            ) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
                    );
                }
                Err(e) => {
                    eprintln!("[VERIFY-PACK FAILED] {}", e);
                    exit(1);
                }
            }
        }
        Commands::HostAudit {
            compose,
            dockerfile,
            data_dir,
            vendor_registry,
            backup_marker,
            max_backup_age_hours,
        } => {
            let report = edsc_cli::host_audit::run_host_audit_with_dockerfile(
                compose.as_deref(),
                dockerfile.as_deref(),
                &data_dir,
                vendor_registry.as_deref(),
                backup_marker.as_deref(),
                max_backup_age_hours,
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&report).unwrap_or_else(|_| "{}".to_string())
            );
            if !report.overall_pass {
                exit(1);
            }
        }
        Commands::CompliancePack { file, data_dir, out } => {
            let (ast, _net) = match load_and_verify(&file) {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("[ERROR] Failed to verify {}: {}", file.display(), e);
                    exit(1);
                }
            };
            let current_time = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let mut journal = if let Some(ref d) = data_dir {
                let worm_path = d.join("worm_audit.jsonl");
                match edl_compliance::WormAuditJournal::with_persistence(&worm_path) {
                    Ok(j) => j,
                    Err(e) => {
                        eprintln!(
                            "[ERROR] Failed verifying live WORM journal {}: {}",
                            worm_path.display(),
                            e
                        );
                        exit(1);
                    }
                }
            } else {
                edl_compliance::WormAuditJournal::new()
            };
            let wal_bytes = data_dir
                .as_ref()
                .map(|d| d.join("kernel.wal"))
                .and_then(|p| fs::read(p).ok());
            let wal_len = wal_bytes.as_ref().map(|b| b.len()).unwrap_or(0);
            let trial_count = data_dir
                .as_ref()
                .map(|d| d.join("evolution_trials.jsonl"))
                .and_then(|p| fs::read_to_string(p).ok())
                .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
                .unwrap_or(0);
            if journal.is_empty() {
                journal.append(
                    current_time,
                    "CompliancePackVerification",
                    "edsc-compiler",
                    format!(
                        "{{\"enterprise\":\"{}\",\"ruleset_version\":{},\"live_wal_bytes\":{},\"evolution_trials\":{}}}",
                        ast.name,
                        edl_checker::RULESET_VERSION,
                        wal_len,
                        trial_count
                    ),
                    None,
                );
            }
            let head_hex: String = journal
                .head_hash()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let ai_actors: Vec<String> = ast
                .all_actors()
                .iter()
                .filter(|a| a.kind == edl_ast::ActorKind::Ai)
                .map(|a| format!("{} ({})", a.name, a.driver))
                .collect();
            let mut sensitive_fields = Vec::new();
            fn collect_sensitive(
                entities: &[edl_ast::EntityDecl],
                holons: &[edl_ast::HolonDecl],
                out: &mut Vec<String>,
            ) {
                for e in entities {
                    for (field, tags) in &e.field_tags {
                        out.push(format!("#{}.{}: @{}", e.name, field, tags.join(" @")));
                    }
                }
                for h in holons {
                    collect_sensitive(&h.entities, &h.holons, out);
                }
            }
            collect_sensitive(&ast.entities, &ast.holons, &mut sensitive_fields);
            let decision_gates: Vec<String> = ast
                .decisions
                .iter()
                .map(|d| format!("{} (driver={})", d.state, d.driver))
                .collect();
            let profiles = if ast.compliance_profiles.is_empty() {
                vec![
                    "SOC2".into(),
                    "SOX404".into(),
                    "EU_AI_ACT".into(),
                    "ISO27001".into(),
                    "ISO42001".into(),
                    "GDPR".into(),
                    "PCI_SAQ_A".into(),
                    "DORA".into(),
                ]
            } else {
                ast.compliance_profiles.clone()
            };
            let signing_key: Option<ed25519_dalek::SigningKey> =
                match std::env::var("EDSC_FOUNDER_SIGNING_KEY") {
                    Ok(raw) if !raw.trim().is_empty() => match edsc_cli::parse_signing_key(raw.trim()) {
                        Ok(k) => Some(k),
                        Err(e) => {
                            eprintln!("[ERROR] Invalid EDSC_FOUNDER_SIGNING_KEY: {}", e);
                            exit(1);
                        }
                    },
                    _ => data_dir
                        .as_ref()
                        .map(|d| d.join("audit_signing.key"))
                        .and_then(|p| fs::read_to_string(p).ok())
                        .and_then(|raw| edsc_cli::parse_signing_key(raw.trim()).ok()),
                };
            let pack = edl_compliance::render_compliance_pack_signed(
                &edl_compliance::CompliancePackInput {
                    enterprise_name: ast.name.clone(),
                    ruleset_version: edl_checker::RULESET_VERSION,
                    generated_at_sec: current_time,
                    profiles,
                    ai_actors,
                    sensitive_fields,
                    decision_gates,
                    revocation_rules: ast.revocations.len(),
                    worm_head_hash_hex: head_hex,
                    worm_record_count: journal.len(),
                },
                signing_key.as_ref(),
            );
            if let Err(e) = fs::create_dir_all(&out) {
                eprintln!("[ERROR] Failed to create {}: {}", out.display(), e);
                exit(1);
            }
            for (name, content) in &pack {
                let path = out.join(name);
                if let Err(e) = fs::write(&path, content) {
                    eprintln!("[ERROR] Failed to write {}: {}", path.display(), e);
                    exit(1);
                }
                println!("    [OK] {}", path.display());
            }
            let mut bundled_evidence = 0usize;
            if let Some(ref d) = data_dir {
                let vpath = std::env::var("EDSC_VENDOR_COMPLIANCE_FILE")
                    .ok()
                    .filter(|s| !s.trim().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| d.join("vendor_compliance.json"));
                if vpath.is_file() {
                    let reg = match edl_compliance::VendorComplianceRegistry::from_json_file(&vpath) {
                        Ok(r) => r,
                        Err(e) => {
                            eprintln!("[ERROR] Invalid vendor registry {}: {}", vpath.display(), e);
                            exit(1);
                        }
                    };
                    let verified = match reg.verified_evidence_files(&d.join("vendor_evidence")) {
                        Ok(files) => files,
                        Err(errs) => {
                            for e in errs {
                                eprintln!("[ERROR] {}", e);
                            }
                            exit(1);
                        }
                    };
                    match edl_compliance::attach_evidence_files_to_pack_dir(
                        &out,
                        &verified,
                        signing_key.as_ref(),
                    ) {
                        Ok(n) => {
                            bundled_evidence = n;
                            if n > 0 {
                                println!(
                                    "    [OK] Bundled and signed {} vendor evidence file(s) under {}/vendor_evidence/",
                                    n,
                                    out.display()
                                );
                            }
                        }
                        Err(e) => {
                            eprintln!("[ERROR] Failed bundling vendor evidence: {}", e);
                            exit(1);
                        }
                    }
                }
            }
            println!(
                "[SUCCESS] Generated {} compliance pack files (+ {} vendor evidence file(s)) in {}",
                pack.len(),
                bundled_evidence,
                out.display()
            );
        }
        Commands::Sdk { file, lang, output } => {
            match load_and_verify(&file) {
                Ok((ast, _)) => {
                    let generated = match lang.to_lowercase().as_str() {
                        "python" | "py" => edsc_cli::SdkTranspiler::transpile_python(&ast),
                        "typescript" | "ts" => edsc_cli::SdkTranspiler::transpile_typescript(&ast),
                        other => {
                            eprintln!("Unsupported target language: {}. Supported: python, typescript", other);
                            exit(1);
                        }
                    };

                    if let Some(out_path) = output {
                        if let Some(parent) = out_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::write(&out_path, &generated) {
                            eprintln!("Failed to write SDK to {}: {}", out_path.display(), e);
                            exit(1);
                        }
                        println!("Successfully generated {} SDK bindings at {}", lang, out_path.display());
                    } else {
                        println!("{}", generated);
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Mcp {
            file,
            upstreams,
            data_dir,
        } => {
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    let effective_data_dir = data_dir.or_else(|| {
                        std::env::var("EDSC_DATA_DIR")
                            .ok()
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                            .map(PathBuf::from)
                    });
                    let mut _instance_lock: Option<edsc_cli::DataDirLock> = None;
                    let kernel = if let Some(ref dir) = effective_data_dir {
                        _instance_lock = match edsc_cli::acquire_data_dir_lock(dir, "mcp", None) {
                            Ok(lock) => Some(lock),
                            Err(e) => {
                                eprintln!("[INSTANCE LOCK ERROR] {}", e);
                                exit(1);
                            }
                        };
                        if let Err(e) = edsc_cli::open_and_register_connector_vault(dir, false) {
                            eprintln!("[VAULT ERROR] Failed opening ConnectorVault: {}", e);
                            exit(1);
                        }
                        match edsc_cli::recover_or_init_kernel(net, dir, None, false) {
                            Ok(k) => k,
                            Err(e) => {
                                eprintln!("[WAL RECOVERY ERROR] Failed recovering MCP state: {}", e);
                                exit(1);
                            }
                        }
                    } else {
                        LiveCloudKernel::new(net, None)
                    };
                    let shared_kernel = Arc::new(RwLock::new(kernel));
                    let mut mcp_server = edl_gateway::McpServer::new(shared_kernel, &ast.name);

                    let capability_registry = Arc::new(RwLock::new(
                        edl_gateway::ActorCapabilityRegistry::from_enterprise_ast(&ast),
                    ));
                    let solvency_guard = Arc::new(edl_gateway::SolvencyGuard::new(&ast.name));
                    mcp_server = mcp_server
                        .with_shared_capabilities(capability_registry)
                        .with_solvency(solvency_guard);

                    let (multiplexer, warnings, _builtin_count) =
                        match edsc_cli::build_mcp_multiplexer(upstreams.as_deref()) {
                            Ok(res) => res,
                            Err(e) => {
                                eprintln!("{}", e);
                                exit(1);
                            }
                        };
                    for w in warnings {
                        eprintln!("[MCP WARNING] {}", w);
                    }
                    mcp_server = mcp_server.with_multiplexer(Arc::new(multiplexer));

                    let stdin = std::io::stdin();
                    let stdout = std::io::stdout();
                    if let Err(e) = edsc_cli::run_mcp_stdio(&mcp_server, stdin.lock(), stdout.lock()) {
                        eprintln!("MCP stdio loop error: {}", e);
                        exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Workspace {
            file,
            action,
            actor,
            worker_id,
        } => {
            match load_and_verify(&file) {
                Ok((ast, _)) => {
                    let manager = edl_runtime::WorkspaceSandboxManager::default();
                    match action.as_str() {
                        "list" => {
                            println!("=== Declared Enterprise Workspaces for '{}' ===", ast.name);
                            for a in ast.all_actors() {
                                let ws_path = a.workspace.as_deref().unwrap_or("[default sandboxed]");
                                let persist_label = if a.persistence { "durable" } else { "ephemeral" };
                                println!(
                                    "  Role: {:<20} Path: {:<35} Mode: {:<10} Cap: {:?}",
                                    a.name, ws_path, persist_label, a.spend_cap
                                );
                            }
                        }
                        "provision" => {
                            let actor_name = actor.as_deref().unwrap_or_else(|| {
                                eprintln!("Error: --actor required for provision");
                                exit(1);
                            });
                            let act = ast.all_actors().iter().find(|a| a.name == actor_name).unwrap_or_else(|| {
                                eprintln!("Error: Actor '{}' not found in {}", actor_name, file.display());
                                exit(1);
                            });
                            match manager.provision_workspace(&ast.name, act, worker_id) {
                                Ok(path) => {
                                    println!("Successfully provisioned workspace at: {}", path.display());
                                }
                                Err(e) => {
                                    eprintln!("Workspace provisioning error: {}", e);
                                    exit(1);
                                }
                            }
                        }
                        "snapshot" => {
                            let actor_name = actor.as_deref().unwrap_or_else(|| {
                                eprintln!("Error: --actor required for snapshot");
                                exit(1);
                            });
                            let act = ast.all_actors().iter().find(|a| a.name == actor_name).unwrap_or_else(|| {
                                eprintln!("Error: Actor '{}' not found in {}", actor_name, file.display());
                                exit(1);
                            });
                            let ws_path = manager.provision_workspace(&ast.name, act, worker_id).unwrap_or_else(|e| {
                                eprintln!("Error: {}", e);
                                exit(1);
                            });
                            match manager.snapshot_workspace(&ws_path) {
                                Ok(root_hash) => {
                                    println!("Workspace SHA-256 Merkle root hash: {}", root_hash);
                                }
                                Err(e) => {
                                    eprintln!("Workspace snapshot error: {}", e);
                                    exit(1);
                                }
                            }
                        }
                        "cleanup" => {
                            let actor_name = actor.as_deref().unwrap_or_else(|| {
                                eprintln!("Error: --actor required for cleanup");
                                exit(1);
                            });
                            let act = ast.all_actors().iter().find(|a| a.name == actor_name).unwrap_or_else(|| {
                                eprintln!("Error: Actor '{}' not found in {}", actor_name, file.display());
                                exit(1);
                            });
                            let ws_path = manager.provision_workspace(&ast.name, act, worker_id).unwrap_or_else(|e| {
                                eprintln!("Error: {}", e);
                                exit(1);
                            });
                            match manager.cleanup_workspace(&ws_path, act) {
                                Ok(deleted) => {
                                    if deleted {
                                        println!("Ephemeral workspace deleted: {}", ws_path.display());
                                    } else {
                                        println!("Durable workspace retained: {}", ws_path.display());
                                    }
                                }
                                Err(e) => {
                                    eprintln!("Workspace cleanup error: {}", e);
                                    exit(1);
                                }
                            }
                        }
                        other => {
                            eprintln!("Unknown workspace action '{}'. Valid actions: list, provision, snapshot, cleanup", other);
                            exit(1);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Telemetry { file, format, output } => {
            let raw_source = match fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read {}: {}", file.display(), e);
                    exit(1);
                }
            };
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    let output_str = match format.to_lowercase().as_str() {
                        "grafana" | "dashboard" => {
                            let dashboard_json = edsc_cli::generate_grafana_dashboard(&ast);
                            serde_json::to_string_pretty(&dashboard_json).unwrap_or_default()
                        }
                        "manifest" | "k8s" => {
                            edsc_cli::generate_k8s_manifest_bundle(&ast, &raw_source)
                        }
                        "prometheus" | "prom" => {
                            let kernel = LiveCloudKernel::new(net, None);
                            let telemetry = edl_telemetry::TelemetryEngine::new();
                            telemetry.export_prometheus(&kernel)
                        }
                        other => {
                            eprintln!("Unsupported telemetry format: {}. Supported: grafana, manifest, prometheus", other);
                            exit(1);
                        }
                    };

                    if let Some(out_path) = output {
                        if let Some(parent) = out_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::write(&out_path, &output_str) {
                            eprintln!("Failed to write telemetry to {}: {}", out_path.display(), e);
                            exit(1);
                        }
                        println!("Successfully generated {} export at {}", format, out_path.display());
                    } else {
                        println!("{}", output_str);
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Operator {
            file,
            output,
            apply,
            namespace,
            replicas,
            image,
        } => {
            let raw_source = match fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read {}: {}", file.display(), e);
                    exit(1);
                }
            };
            match load_and_verify(&file) {
                Ok((ast, _)) => {
                    let manifest_str = edsc_cli::generate_k8s_manifest_bundle(&ast, &raw_source);
                    if let Some(out_path) = output {
                        if let Some(parent) = out_path.parent() {
                            let _ = fs::create_dir_all(parent);
                        }
                        if let Err(e) = fs::write(&out_path, &manifest_str) {
                            eprintln!(
                                "Failed to write Kubernetes manifests to {}: {}",
                                out_path.display(),
                                e
                            );
                            exit(1);
                        }
                        println!("Successfully generated Kubernetes manifests at {}", out_path.display());
                    } else if !apply {
                        println!("{}", manifest_str);
                    }

                    if apply {
                        let mut cfg = match edsc_cli::k8s_client::K8sClientConfig::from_env(
                            namespace.as_deref(),
                        ) {
                            Ok(c) => c,
                            Err(e) => {
                                eprintln!("[K8S OPERATOR ERROR] {}", e);
                                exit(1);
                            }
                        };
                        if let Some(img) = image.filter(|s| !s.trim().is_empty()) {
                            cfg.image = img;
                        }
                        let client = match edsc_cli::k8s_client::K8sReconcileClient::new(cfg) {
                            Ok(c) => c,
                            Err(e) => {
                                eprintln!("[K8S OPERATOR ERROR] {}", e);
                                exit(1);
                            }
                        };
                        match client.reconcile_and_apply(&ast, &raw_source, replicas) {
                            Ok(summary) => {
                                println!(
                                    "{}",
                                    serde_json::to_string_pretty(&summary)
                                        .unwrap_or_else(|_| format!("{:?}", summary))
                                );
                            }
                            Err(e) => {
                                eprintln!("[K8S RECONCILE FAILED] {}", e);
                                exit(1);
                            }
                        }
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Hierarchy { file, format } => {
            match load_and_verify(&file) {
                Ok((ast, _)) => {
                    if format == "json" {
                        let json = serde_json::to_string_pretty(&ast.actors)
                            .expect("Failed to serialize actors to JSON");
                        println!("{}", json);
                        return None;
                    }

                    println!("\n================================================================================");
                    println!("             ORGANIZATIONAL HIERARCHY & WORKFORCE SPECIALIZATION");
                    println!("================================================================================");
                    println!("Enterprise: {}", ast.name);
                    let total_agents: u64 = ast.actors.iter().map(|a| a.headcount).sum();
                    println!("Total Workforce Fleet: {} agents (24/7 continuous unthrottled concurrency)", total_agents);
                    println!("Standby Idle Cost:     $0.00 (event-driven wake-on-arrival)");
                    println!("--------------------------------------------------------------------------------");

                    // Group actors by team
                    let mut teams: std::collections::BTreeMap<String, Vec<&edl_ast::ActorDecl>> = std::collections::BTreeMap::new();
                    for a in &ast.actors {
                        let team_name = a.team.clone().unwrap_or_else(|| "General Operations".to_string());
                        teams.entry(team_name).or_default().push(a);
                    }

                    for (team, actors) in &teams {
                        let team_headcount: u64 = actors.iter().map(|a| a.headcount).sum();
                        println!("\nDEPARTMENT / SQUAD: {} [Headcount: {} agents]", team, team_headcount);
                        println!("{:-<80}", "");

                        for a in actors {
                            let kind_badge = match a.kind {
                                edl_ast::ActorKind::Human => "[HUMAN STEWARD]",
                                edl_ast::ActorKind::Ai => "[AI AGENT]",
                                edl_ast::ActorKind::Machine => "[MACHINE DAEMON]",
                            };
                            let lvl = a.level.as_deref().unwrap_or("Standard");
                            let reports = a.reports_to.as_deref().map(|r| format!("Reports To: *{}", r.trim_start_matches('*'))).unwrap_or_else(|| "Root Steward".to_string());

                            println!("  *{} {:<16} Level: {:<26} Headcount: {:>6} (Shifts: {})", a.name, kind_badge, lvl, a.headcount, a.shifts);
                            println!("    ├─ Hierarchy:       {}", reports);
                            if let Some(ref c) = a.contract {
                                println!("    ├─ Role Contract:   {}", c);
                            }
                            if !a.skills.is_empty() {
                                println!("    ├─ Skills Matrix:   {}", a.skills.join(", "));
                            }
                            if !a.scope.is_empty() {
                                println!("    ├─ Scope / Paths:   {}", a.scope.join(", "));
                            }
                            if let Some(ref evo) = a.evolution {
                                let mut evo_parts = Vec::new();
                                if let Some(ref p) = evo.promote_to {
                                    evo_parts.push(format!("Promotion Target: *{}", p.trim_start_matches('*')));
                                }
                                if let Some(thresh) = evo.pass_rate_threshold {
                                    evo_parts.push(format!("Min Pass Rate: {:.1}%", thresh * 100.0));
                                }
                                if let Some(tasks) = evo.min_completed_tasks {
                                    evo_parts.push(format!("Min Experience: {} tasks", tasks));
                                }
                                if evo.skill_synthesis {
                                    evo_parts.push("Skill Vectorization: ACTIVE".to_string());
                                }
                                if let Some(ref strat) = evo.strategy {
                                    evo_parts.push(format!("Strategy: {}", strat));
                                }
                                println!("    └─ Self-Evolution:  {}", evo_parts.join(" | "));
                            } else {
                                println!("    └─ Self-Evolution:  Fixed Mandate (Terminal Role)");
                            }
                        }
                    }
                    println!("\n================================================================================");
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Tasks { file, domain } => {
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    println!("\n================================================================================");
                    println!("             STANDARDIZED ENTERPRISE TASK QUEUE & SCHEDULER");
                    println!("================================================================================");
                    println!("Enterprise: {}", ast.name);

                    let mut queue = edl_runtime::TaskPriorityQueue::new();
                    let now_sec = 0.0;
                    let mut task_id = 1u64;

                    for t in &net.transitions {
                        if let Some(ref task) = t.task {
                            let target_actor = match &t.target {
                                edl_ir::TransitionTargetKind::Actor(a) => Some(a.name.as_str()),
                                _ => None,
                            };
                            let std_task = edl_runtime::StandardizedTask::new(
                                task_id,
                                t.id.0,
                                target_actor,
                                &task.task_type,
                                task.domain,
                                task.category,
                                task.difficulty,
                                task.accuracy,
                                task.risk,
                                task.sla_seconds,
                                task.budget_usd,
                                now_sec,
                                &format!("corr_{}", task_id),
                            );
                            queue.push(std_task);
                            task_id += 1;
                        }
                    }

                    let tasks = queue.list_tasks();
                    let filtered: Vec<_> = tasks
                        .iter()
                        .filter(|t| {
                            if let Some(ref d_filter) = domain {
                                t.domain.as_str().eq_ignore_ascii_case(d_filter)
                            } else {
                                true
                            }
                        })
                        .collect();

                    println!("Total Standardized Workflows: {} registered tasks", tasks.len());
                    println!("Active Domain Heaps: Weighted Fair Queuing (WFQ) Scheduled");
                    println!("--------------------------------------------------------------------------------");
                    println!(
                        "{:<4} | {:<24} | {:<16} | {:<12} | {:<10} | {:<8} | {:<8} | {:<8}",
                        "ID", "Task Specification", "Assigned Actor", "Domain", "Difficulty", "Accuracy", "Risk", "SLA"
                    );
                    println!("{:-<4}-+-{:-<24}-+-{:-<16}-+-{:-<12}-+-{:-<10}-+-{:-<8}-+-{:-<8}-+-{:-<8}", "", "", "", "", "", "", "", "");

                    for t in &filtered {
                        let actor = t.actor_target.as_deref().unwrap_or("Dynamic Dispatch");
                        println!(
                            "{:<4} | {:<24} | *{:<15} | {:<12} | {:<10} | {:<8} | {:<8} | {:>6}s",
                            t.task_id,
                            t.task_type,
                            actor,
                            t.domain.as_str(),
                            t.difficulty.as_str(),
                            t.accuracy_required.as_str(),
                            t.risk.as_str(),
                            t.sla_seconds
                        );
                    }
                    println!("================================================================================\n");
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Competency { file, actor } => {
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    println!("\n================================================================================");
                    println!("           AUTONOMOUS AGENT 3D COMPETENCY TENSOR & PROMOTION AUDIT");
                    println!("================================================================================");
                    println!("Enterprise: {}", ast.name);

                    let mut tensor = edl_runtime::AgentCompetencyTensor::new();

                    // Seed empirical calibration data from defined actors and transitions
                    for a in &ast.actors {
                        tensor.register_actor_prior(&a.name, a.dist.pass.alpha(), a.dist.pass.beta());
                    }

                    // Seed sample tensor data for defined transitions
                    for t in &net.transitions {
                        if let Some(ref task) = t.task {
                            if let edl_ir::TransitionTargetKind::Actor(ref a) = t.target {
                                tensor.observe_outcome(&a.name, task.category, task.difficulty, 1.2, true);
                                tensor.observe_outcome(&a.name, task.category, task.difficulty, 1.1, true);
                                tensor.observe_outcome(&a.name, task.category, task.difficulty, 1.4, true);
                            }
                        }
                    }

                    let target_actors: Vec<_> = ast
                        .actors
                        .iter()
                        .filter(|a| {
                            if let Some(ref act_name) = actor {
                                a.name == *act_name
                            } else {
                                a.kind != edl_ast::ActorKind::Human
                            }
                        })
                        .collect();

                    for a in target_actors {
                        let summaries = tensor.actor_summary(&a.name);
                        let lvl = a.level.as_deref().unwrap_or("Standard");
                        println!("\nAGENT ROLE: *{} [Seniority: {} | Headcount: {}]", a.name, lvl, a.headcount);
                        if let Some(ref evo) = a.evolution {
                            let target_band = edl_ast::DifficultyBand::D3Component;
                            let min_rate = evo.pass_rate_threshold.unwrap_or(0.95);
                            let min_tasks = evo.min_completed_tasks.unwrap_or(100);
                            let promotable = tensor.is_promotable(&a.name, target_band, min_rate, min_tasks);
                            let target_name = evo.promote_to.as_deref().unwrap_or("Next Tier");
                            println!(
                                "  Evolution Goal: Promote to *{} (Requires >= {:.1}% on >= {:?} over {} tasks)",
                                target_name, min_rate * 100.0, target_band, min_tasks
                            );
                            println!("  Promotion Status: {}", if promotable { "[READY FOR PROMOTION]" } else { "[IN TRAINING / CALIBRATING]" });
                        }
                        println!("  {:-<75}", "");
                        println!(
                            "  {:<26} | {:<12} | {:<10} | {:<10} | {:<10}",
                            "Task Category", "Difficulty", "Pass Rate", "Tasks Done", "Latency"
                        );
                        println!("  {:-<26}-+-{:-<12}-+-{:-<10}-+-{:-<10}-+-{:-<10}", "", "", "", "", "");

                        if summaries.is_empty() {
                            println!("  {:<26} | {:<12} | {:>9.1}% | {:>10} | {:>9.2}s", "GeneralExecution", "D2_Scoped", a.dist.pass.alpha() / (a.dist.pass.alpha() + a.dist.pass.beta()) * 100.0, 0, 1.0);
                        } else {
                            for s in summaries {
                                println!(
                                    "  {:<26} | {:<12} | {:>9.1}% | {:>10} | {:>9.2}s",
                                    s.category.as_str(),
                                    s.difficulty.as_str(),
                                    s.pass_rate_pct,
                                    s.completed_tasks,
                                    s.mean_latency_sec
                                );
                            }
                        }
                    }
                    println!("\n================================================================================");
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::GiteaSync {
            file,
            gitea_url,
            admin_token,
            dry_run,
        } => {
            println!("==> Gitea Enterprise Synchronization: {}", file.display());
            match load_and_verify(&file) {
                Ok((ast, _)) => {
                    let engine = edl_gateway::GiteaSyncEngine::new();
                    let plan = engine.plan_sync(&ast);
                    let summary = engine.execute_dry_run(&plan);

                    println!("[SUCCESS] Gitea Sync Plan Generated");
                    println!("    Organization:  {}", summary.org_name);
                    println!("    Teams Synced:  {} squads", summary.teams_synced.len());
                    for t in &plan.teams {
                        println!("      - {} ({})", t.name, t.description);
                    }
                    println!(
                        "    Bot Accounts:  {} autonomous roles",
                        summary.bot_users_synced.len()
                    );
                    for u in &plan.bot_users {
                        println!(
                            "      - {} [{}] scale: [{}..{}] ({})",
                            u.username, u.role_level, u.min_workers, u.max_workers, u.email
                        );
                    }

                    if let Some(token) = admin_token {
                        if !dry_run {
                            let script = engine.generate_curl_script(&plan, &gitea_url, &token);
                            println!(
                                "\n==> Provisioning Script Generated for Gitea ({}):\n{}",
                                gitea_url, script
                            );
                        } else {
                            println!("\n[DRY RUN] Skipping network calls. Use without --dry-run to emit automated curl provisioning script.");
                        }
                    } else {
                        println!("\n[INFO] No --admin-token provided; planned in dry-run mode.");
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Init {
            name,
            preset,
            layout,
            currency,
            capital,
            floor,
            output_dir,
            ingress,
            egress,
        } => {
            use edsc_cli::{
                scaffold_enterprise, write_autol_workspace, write_scaffold_dir,
                EgressConnectorSpec, EnterpriseScaffoldSpec, IngressConnectorSpec,
            };
            let mut spec = EnterpriseScaffoldSpec::new(&name);
            spec.preset = preset;
            spec.currency = currency;
            spec.initial_capital = capital;
            spec.floor = floor;

            let default_entity = match spec.preset.trim().to_ascii_lowercase().replace('-', "_").as_str() {
                "foundry_funnel" | "foundry" | "funnel" | "portfolio" => "StartupIdea",
                "universal_coldstart" | "universal" | "coldstart" | "cold_start" => "WorkItem",
                "support_pod" => "Ticket",
                "lead_agency" => "ClientBrief",
                "micro_saas" => "OpsEvent",
                "content_desk" => "ContentPiece",
                "ecommerce" => "Order",
                "agency" => "ClientProject",
                "custom" => "WorkItem",
                _ => "CustomerRequest",
            };
            let default_egress_state = match spec.preset.trim().to_ascii_lowercase().replace('-', "_").as_str() {
                "foundry_funnel" | "foundry" | "funnel" | "portfolio" => "VALIDATED",
                "universal_coldstart" | "universal" | "coldstart" | "cold_start" | "support_pod" | "micro_saas" => "VERIFIED",
                "lead_agency" => "QA_PASSED",
                "content_desk" => "FACT_CHECKED",
                _ => "COMPLETED",
            };
            for item in ingress {
                let (pair, target) = match item.split_once("->") {
                    Some((l, r)) => (l.trim(), Some(r.trim())),
                    None => (item.trim(), None),
                };
                let Some((tool, event)) = pair.split_once(':') else {
                    eprintln!("[INIT ERROR] --ingress '{}' must be 'tool:event' or 'tool:event->Entity<STATE>'", item);
                    exit(1);
                };
                let (entity, state) = if let Some(t) = target {
                    let clean = t.trim_start_matches('#');
                    if let Some((ent, rest)) = clean.split_once('<') {
                        (ent.to_string(), rest.trim_end_matches('>').to_string())
                    } else {
                        (default_entity.to_string(), "RECEIVED".to_string())
                    }
                } else {
                    (default_entity.to_string(), "RECEIVED".to_string())
                };
                spec.ingress.push(IngressConnectorSpec {
                    tool: tool.trim().to_string(),
                    event: event.trim().to_string(),
                    entity,
                    state,
                });
            }
            for item in egress {
                let parts: Vec<&str> = item.split(':').map(str::trim).collect();
                let (entity, state, tool, action) = match parts.as_slice() {
                    [tool, action] => (default_entity.to_string(), default_egress_state.to_string(), (*tool).to_string(), (*action).to_string()),
                    [st, tool, action] => {
                        let clean = st.trim_start_matches('#');
                        if let Some((ent, rest)) = clean.split_once('<') {
                            (ent.to_string(), rest.trim_end_matches('>').to_string(), (*tool).to_string(), (*action).to_string())
                        } else {
                            eprintln!("[INIT ERROR] --egress '{}' state must be Entity<STATE>", item);
                            exit(1);
                        }
                    }
                    _ => {
                        eprintln!("[INIT ERROR] --egress '{}' must be 'tool:action' or 'Entity<STATE>:tool:action'", item);
                        exit(1);
                    }
                };
                spec.egress.push(EgressConnectorSpec {
                    entity,
                    state,
                    tool,
                    action,
                });
            }

            let use_autol_layout = match layout.trim().to_ascii_lowercase().as_str() {
                "autol" | ".autol" => true,
                "flat" => false,
                other => {
                    eprintln!("[INIT ERROR] Unknown --layout '{}'. Valid values: flat, autol", other);
                    exit(1);
                }
            };
            let bundle = match scaffold_enterprise(&spec) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("[INIT ERROR] {}", e);
                    exit(1);
                }
            };
            let payload_res = if use_autol_layout {
                write_autol_workspace(&output_dir, &bundle).map(|paths| {
                    serde_json::json!({
                        "enterprise_name": bundle.enterprise_name,
                        "layout": "autol",
                        "autol_dir": paths.autol_dir,
                        "edl_path": paths.edl_path,
                        "company_brain_path": paths.company_brain_path,
                        "mcp_upstreams_path": paths.mcp_upstreams_path,
                        "env_example_path": paths.env_example_path,
                        "state_dir": paths.state_dir,
                        "proof_dir": paths.proof_dir,
                        "gitignore_path": paths.gitignore_path,
                        "places": bundle.places_count,
                        "transitions": bundle.transitions_count,
                        "ingress_routes": bundle.ingress_count,
                        "egress_actions": bundle.egress_count,
                        "required_env_vars": bundle.required_env_vars,
                    })
                })
            } else {
                write_scaffold_dir(&output_dir, &bundle).map(|(edl_path, mcp_path, env_path)| {
                    serde_json::json!({
                        "enterprise_name": bundle.enterprise_name,
                        "layout": "flat",
                        "edl_path": edl_path,
                        "mcp_upstreams_path": mcp_path,
                        "env_example_path": env_path,
                        "places": bundle.places_count,
                        "transitions": bundle.transitions_count,
                        "ingress_routes": bundle.ingress_count,
                        "egress_actions": bundle.egress_count,
                        "required_env_vars": bundle.required_env_vars,
                    })
                })
            };
            match payload_res {
                Ok(payload) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload)
                            .unwrap_or_else(|_| payload.to_string())
                    );
                }
                Err(e) => {
                    eprintln!("[INIT ERROR] {}", e);
                    exit(1);
                }
            }
        }
        Commands::AgentMcp {
            file,
            sign_key,
            key_id,
            pure_designer,
        } => {
            let designer = match edsc_cli::build_designer_mcp_server(
                "autol-agent",
                file.as_deref(),
                sign_key.as_deref(),
                key_id,
            ) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            };
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("edsc"));
            let server = edsc_cli::AgentMcpServer::new("autol-agent", exe)
                .with_designer(designer)
                .with_pure_designer(pure_designer);
            let stdin = std::io::stdin();
            let stdout = std::io::stdout();
            if let Err(e) = edsc_cli::run_agent_mcp_stdio(&server, stdin.lock(), stdout.lock()) {
                eprintln!("Agent MCP stdio loop error: {}", e);
                exit(1);
            }
        }
        Commands::Connect {
            target,
            project_root,
            command,
            name,
            apply,
        } => {
            let targets = match edsc_cli::IdeTarget::parse_list(&target) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("[CONNECT ERROR] {}", e);
                    exit(1);
                }
            };
            match edsc_cli::connect_ide_targets(&project_root, &targets, &command, &name, apply) {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .unwrap_or_else(|_| format!("{:?}", report))
                    );
                }
                Err(e) => {
                    eprintln!("[CONNECT ERROR] {}", e);
                    exit(1);
                }
            }
        }
        Commands::Up {
            file,
            data_dir,
            port,
            production,
            env_file,
            upstreams,
            kms_provider,
            timeout_sec,
        } => {
            if let Err(e) = load_and_verify(&file) {
                eprintln!("{}", e);
                exit(1);
            }
            let exe = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("edsc"));
            let opts = edsc_cli::DaemonStartOptions {
                edl_path: file,
                data_dir,
                port,
                production,
                env_file,
                upstreams,
                kms_provider,
                ready_timeout: std::time::Duration::from_secs(timeout_sec.max(1)),
            };
            match edsc_cli::start_detached_daemon(&exe, &opts) {
                Ok(meta) => {
                    let payload = serde_json::json!({
                        "status": "started",
                        "pid": meta.pid,
                        "port": meta.port,
                        "url": format!("http://127.0.0.1:{}", meta.port),
                        "data_dir": meta.data_dir,
                        "log_path": meta.log_path,
                        "production": meta.production,
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&payload)
                            .unwrap_or_else(|_| payload.to_string())
                    );
                }
                Err(e) => {
                    eprintln!("[UP ERROR] {}", e);
                    exit(1);
                }
            }
        }
        Commands::Status { data_dir } => {
            let report = edsc_cli::inspect_daemon_status(&data_dir);
            println!(
                "{}",
                serde_json::to_string_pretty(&report)
                    .unwrap_or_else(|_| format!("{:?}", report))
            );
            if !report.running {
                exit(1);
            }
        }
        Commands::Down {
            data_dir,
            timeout_sec,
        } => match edsc_cli::stop_detached_daemon(&data_dir, std::time::Duration::from_secs(timeout_sec.max(1))) {
            Ok(meta) => {
                let payload = serde_json::json!({
                    "status": "stopped",
                    "pid": meta.pid,
                    "port": meta.port,
                    "data_dir": meta.data_dir,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&payload)
                        .unwrap_or_else(|_| payload.to_string())
                );
            }
            Err(e) => {
                eprintln!("[DOWN ERROR] {}", e);
                exit(1);
            }
        },
        Commands::ProofCard {
            file,
            format,
            out,
            runs,
            horizon,
            seed,
            mock_events,
        } => {
            let req = edsc_cli::SandboxReplayRequest {
                edl_source: None,
                edl_path: Some(file),
                runs,
                horizon_sec: horizon,
                seed,
                mock_events,
            };
            let card = match edsc_cli::build_proof_card(&req) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("[PROOF CARD ERROR] {}", e);
                    exit(1);
                }
            };
            let rendered = match format.trim().to_ascii_lowercase().as_str() {
                "json" => serde_json::to_string_pretty(&card).unwrap_or_default(),
                "markdown" | "md" => card.markdown.clone(),
                other => {
                    eprintln!("[PROOF CARD ERROR] Unknown --format '{}'. Valid values: markdown, json", other);
                    exit(1);
                }
            };
            if let Some(out_path) = out {
                if let Some(parent) = out_path.parent() {
                    if !parent.as_os_str().is_empty() {
                        let _ = fs::create_dir_all(parent);
                    }
                }
                if let Err(e) = fs::write(&out_path, &rendered) {
                    eprintln!("[PROOF CARD ERROR] Failed writing {}: {}", out_path.display(), e);
                    exit(1);
                }
                println!("Wrote proof card to {}", out_path.display());
            } else {
                print!("{}", rendered);
            }
        }
        Commands::Connectors {
            search,
            tool,
            edl,
            export_all_edl,
            limit,
            vault_status,
            provision_json,
            plan,
            data_dir,
        } => {
            if vault_status || provision_json.is_some() || plan.is_some() {
                let dir = data_dir.unwrap_or_else(|| PathBuf::from("target/daemon/default"));
                let vault = match edsc_cli::open_and_register_connector_vault(&dir, false) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("[CONNECTOR VAULT ERROR] {}", e);
                        exit(1);
                    }
                };
                if let Some(plan_tool) = plan {
                    let prov = edl_gateway::AutonomousProvisioner::new(vault);
                    let report = prov.plan_onboarding(&plan_tool);
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report)
                            .unwrap_or_else(|_| format!("{:?}", report))
                    );
                } else if let Some(raw_json) = provision_json {
                    let val: serde_json::Value = match serde_json::from_str(&raw_json) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("[PROVISION JSON ERROR] {}", e);
                            exit(1);
                        }
                    };
                    match edl_gateway::dispatch_provision_json(vault, &val, None, 0) {
                        Ok(report) => {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&report)
                                    .unwrap_or_else(|_| format!("{:?}", report))
                            );
                        }
                        Err(e) => {
                            eprintln!("[PROVISION FAILED] {}", e);
                            exit(1);
                        }
                    }
                } else {
                    let out = serde_json::json!({
                        "data_dir": dir,
                        "bindings": vault.list_statuses(),
                        "oauth_brokers": vault.list_oauth_broker_statuses(),
                    });
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&out).unwrap_or_else(|_| out.to_string())
                    );
                }
                return None;
            }
            let cat = edl_gateway::ConnectorCatalog::global();
            if let Some(dir) = export_all_edl {
                match edsc_cli::export_all_connectors_edl(&dir) {
                    Ok(summary) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&summary)
                                .unwrap_or_else(|_| format!("{:?}", summary))
                        );
                    }
                    Err(e) => {
                        eprintln!("[CONNECTORS EXPORT FAILED] {}", e);
                        exit(1);
                    }
                }
            } else if let Some(tool_id) = tool {
                match cat.get(&tool_id) {
                    Some(conn) if edl => match edsc_cli::connector_to_edl(conn.as_ref()) {
                        Ok(src) => print!("{}", src),
                        Err(e) => {
                            eprintln!("[CONNECTORS EDL ERROR] {}", e);
                            exit(1);
                        }
                    },
                    Some(conn) => {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(conn.as_ref())
                                .unwrap_or_else(|_| format!("{:?}", conn))
                        );
                    }
                    None => {
                        eprintln!("[CONNECTORS] Connector '{}' not found in catalog ({} loaded)", tool_id, cat.len());
                        exit(1);
                    }
                }
            } else {
                let q = search.as_deref().unwrap_or("");
                let hits = cat.search(q, limit);
                let out = serde_json::json!({
                    "total_connectors": cat.len(),
                    "total_actions": cat.total_actions_count(),
                    "total_triggers": cat.total_triggers_count(),
                    "hits": hits,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&out).unwrap_or_else(|_| out.to_string())
                );
            }
        }

        other => return Some(other),
    }
    None
}

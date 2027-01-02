use crate::{load_and_verify, read_lock, write_lock, Commands, RUNNING};
use edsc_cli::http_client::{shared_runtime, DnsPinnedReqwestTransport};
use edsc_cli::server;
use edl_runtime::LiveCloudKernel;
use edl_wasm_guard::WasmConstitutionEngine;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::Ordering;
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::Duration;

fn write_atomic_checkpoint(path: &Path, kernel: &Arc<RwLock<LiveCloudKernel>>) {
    let mut k = write_lock(kernel);
    let cp = k.compute_merkle_checkpoint();
    let Ok(bytes) = serde_json::to_vec(&cp) else {
        return;
    };
    if edl_storage::write_atomic(path, &bytes).is_ok() {
        k.compact_wal_after_checkpoint(&cp);
    }
}

fn try_mirror_worm_audit(
    worm_path: &Path,
    state_path: &Path,
    cfg: &edsc_cli::worm_mirror::WormObjectLockConfig,
    creds: &edl_gateway::AwsCredentials,
) {
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let transport = edsc_cli::http_client::ReqwestS3PutTransport::new();
    match edsc_cli::worm_mirror::mirror_worm_if_changed(
        worm_path,
        state_path,
        cfg,
        creds,
        now_unix,
        &transport,
    ) {
        Ok(Some(receipt)) => {
            println!(
                "    [WORM MIRROR] Uploaded {} ({} bytes, retain until {})",
                receipt.object_key, receipt.bytes, receipt.retain_until_iso8601
            );
        }
        Ok(None) => {}
        Err(e) => {
            eprintln!("[WORM MIRROR ERROR] {}", e);
        }
    }
}

#[cfg(windows)]
use crate::{ctrl_handler, SetConsoleCtrlHandler};
pub(crate) fn handle_runtime_cmd(cmd: Commands) -> Option<Commands> {
    match cmd {
        Commands::Run {
            file,
            cycles,
            daemon,
            server,
            port,
            tick_ms: _,
            checkpoint_interval: _,
            checkpoint_dir,
            stream_json: _,
            strict_stewards,
        } => {
            if daemon {
                eprintln!(
                    "[RETIRED] `edsc run --daemon` has been removed because it lacked strict auth, ConnectorVault, outbox durability, and Supervisor controls. Use `edsc daemon {} --port {} --data-dir <DIR>` instead.",
                    file.display(),
                    port
                );
                exit(1);
            }
            println!(
                "==> Booting Live Autonomous Enterprise Kernel: {}",
                file.display()
            );
            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    println!("[SUCCESS] Net verified and linked. Initializing LiveCloudKernel...");
                    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
                    let mut raw_kernel = LiveCloudKernel::new(net, wasm_guard);
                    if strict_stewards {
                        raw_kernel.strict_steward_mode = true;
                        println!("    Strict Steward Enforcement: ENABLED (L10 & human stewards require registered Ed25519 signatures)");
                    }
                    let kernel = Arc::new(RwLock::new(raw_kernel));

                    let active_ledgers_count = {
                        let k = read_lock(&kernel);
                        k.net
                            .places
                            .iter()
                            .filter(|p| matches!(p.kind, edl_ir::PlaceKind::LinearLedger { .. }))
                            .count()
                    };

                    println!("    Enterprise:           {}", ast.name);
                    println!(
                        "    Mode:                 {}",
                        if server {
                            "Interactive Server"
                        } else {
                            "Batch Cycles"
                        }
                    );
                    println!("    Active Ledgers:       {}", active_ledgers_count);

                    let mut telemetry_engine = edl_telemetry::TelemetryEngine::new();
                    server::seed_standard_telemetry(&read_lock(&kernel), &mut telemetry_engine);
                    let telemetry = Arc::new(RwLock::new(telemetry_engine));

                    if server {
                        // Dev-mode server (no strict auth): never expose beyond loopback.
                        let addr = format!("127.0.0.1:{}", port);
                        match server::start_enterprise_server(
                            &addr,
                            kernel.clone(),
                            telemetry.clone(),
                        ) {
                            Ok(_) => {
                                println!(
                                    "\n[ENTERPRISE SERVER ONLINE] Listening on http://{}",
                                    addr
                                );
                                println!("    API Endpoints:");
                                println!("      GET  /health");
                                println!("      GET  /metrics                     (Prometheus OpenMetrics)");
                                println!("      GET  /api/v1/metrics             (Derived KPIs)");
                                println!("      POST /api/v1/metrics/register     (Dynamic Custom Formulas)");
                                println!("      GET  /api/v1/state");
                                println!("      GET  /api/v1/actors");
                                println!("      GET  /api/v1/tasks/pending");
                                println!("      GET  /api/v1/probes");
                                println!("      POST /api/v1/tasks/claim");
                                println!("      POST /api/v1/tasks/submit");
                                println!("      POST /api/v1/decisions/sign");
                                println!("      POST /api/v1/cycle/tick");
                            }
                            Err(e) => {
                                eprintln!(
                                    "[ERROR] Failed to start HTTP enterprise server on {}: {}",
                                    addr, e
                                );
                                exit(1);
                            }
                        }
                    }

                    #[cfg(windows)]
                    unsafe {
                        SetConsoleCtrlHandler(Some(ctrl_handler), 1);
                    }

                    if server {
                        println!(
                            "\n[RUNNING] Enterprise server active. Press Ctrl+C to terminate..."
                        );
                        while RUNNING.load(Ordering::SeqCst) {
                            thread::sleep(Duration::from_millis(500));
                        }
                        println!("\n[SHUTDOWN] Server stopping...");
                    } else {
                        // Batch mode
                        let mut total_dispatched = 0;
                        let mut k = write_lock(&kernel);
                        println!("    Target Cycles:        {}", cycles);

                        for c in 1..=cycles {
                            match k.run_autonomous_cycle(10) {
                                Ok(dispatched) => {
                                    total_dispatched += dispatched;
                                }
                                Err(e) => {
                                    eprintln!(
                                        "[ERROR] Solvency or runtime breach during cycle {}: {}",
                                        c, e
                                    );
                                    exit(1);
                                }
                            }
                        }

                        let checkpoint = k.create_checkpoint_and_compact_wal();
                        fs::create_dir_all(&checkpoint_dir).unwrap_or(());
                        let final_path = checkpoint_dir.join(format!(
                            "checkpoint_final_{}.json",
                            &checkpoint.state_root_hash[..8]
                        ));
                        if let Ok(json_str) = serde_json::to_string_pretty(&checkpoint) {
                            let _ = fs::write(&final_path, json_str);
                        }

                        println!("\n=== LIVE RUN SUMMARY ===");
                        println!("Cycles Completed:         {}", cycles);
                        println!(
                            "Simulated Clock Elapsed:  {:.1} sec ({:.2} hours)",
                            k.clock_sec,
                            k.clock_sec / 3600.0
                        );
                        println!("Total Transitions Fired:  {}", total_dispatched);
                        println!(
                            "Total Capital in Reserves:${}",
                            checkpoint.total_ledger_capital
                        );
                        println!("Merkle State Root Hash:   {}", checkpoint.state_root_hash);
                        println!(
                            "Bayesian Calibrations:    {} actor posteriors updated",
                            k.posteriors.len()
                        );
                        println!("Final Checkpoint Emitted: {}", final_path.display());
                    }
                }
                Err(e) => {
                    eprintln!("{}", e);
                    exit(1);
                }
            }
        }
        Commands::Daemon {
            file,
            port,
            cluster_id,
            node_id,
            peers,
            tenant_id,
            kms_provider,
            kms_key_id,
            oidc_secret,
            data_dir,
            production,
            tick_ms,
            env_file,
            require_live_ai,
            upstreams,
        } => {
            let root_data_dir = data_dir
                .unwrap_or_else(|| PathBuf::from("target/daemon").join(&tenant_id));
            if let Some(ref custom_env) = env_file {
                if let Err(e) = edsc_cli::bootstrap::load_env_file_if_present(custom_env) {
                    eprintln!("[ENV ERROR] Failed loading {}: {}", custom_env.display(), e);
                    exit(1);
                }
            } else {
                let default_env = root_data_dir.join("live.env");
                if let Err(e) = edsc_cli::bootstrap::load_env_file_if_present(&default_env) {
                    eprintln!("[ENV ERROR] Failed loading {}: {}", default_env.display(), e);
                    exit(1);
                }
            }

            let is_prod = production
                || std::env::var("EDSC_PRODUCTION")
                    .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
            let effective_oidc = oidc_secret
                .or_else(|| std::env::var("EDSC_OIDC_SECRET").ok().filter(|s| !s.is_empty()));
            if is_prod && effective_oidc.is_none() {
                eprintln!("[SECURITY ERROR] Unattended --production mode requires --oidc-secret or EDSC_OIDC_SECRET.");
                exit(1);
            }

            println!("==> Booting Enterprise Control Plane & Gateway Daemon (Headless)...");
            println!("    Model:        {}", file.display());
            println!("    Cluster ID:   {}", cluster_id);
            println!("    Node ID:      {} (Peers: {})", node_id, peers.len());
            println!("    Tenant ID:    {}", tenant_id);
            println!("    Production:   {}", if is_prod { "STRICT ENABLED" } else { "dev-compat" });
            let isolated_jwks = effective_oidc.as_ref().map(|sec| {
                let mut set = edl_auth::JwksKeySet::new();
                set.insert_key(edl_auth::JwksKey::new_hmac(
                    "cli-oidc-key",
                    sec.as_bytes(),
                    1000,
                ));
                println!("    Zero-Trust:   Isolated OIDC JWT Authentication ENABLED (dev key disabled)");
                set
            });
            if let Some(ref provider) = kms_provider {
                println!("    KMS Envelope: Provider={}, Key={}", provider, kms_key_id.as_deref().unwrap_or("default-kek"));
            }

            let mut raw_source = match fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("[ERROR] Failed to read {}: {}", file.display(), e);
                    exit(1);
                }
            };

            // After a compiler upgrade the saved design may no longer verify. Boot the design
            // repo's newest commit instead, only if it verifies and keeps the same places and
            // transitions (the journal replays onto it); otherwise refuse to start.
            if let Err(refused) = load_and_verify(&file) {
                let _ = fs::create_dir_all(&root_data_dir);
                let recovered = edsc_cli::supervisor::design_sync::DesignSyncConfig::from_env()
                    .ok_or_else(|| "design sync is not configured (EDSC_DESIGN_SYNC, EDSC_GITEA_DESIGN_REPO_URL)".to_string())
                    .and_then(|cfg| edsc_cli::supervisor::design_sync::recover_boot_design(&cfg, &file, &raw_source, &root_data_dir).map_err(|e| e.to_string()));
                match recovered {
                    Ok(sha) => {
                        println!(
                            "    Boot design:  saved design refused by ruleset {}; booting design repo commit {} (same places and transitions)",
                            edl_checker::RULESET_VERSION,
                            &sha[..sha.len().min(12)]
                        );
                        raw_source = fs::read_to_string(&file).unwrap_or_default();
                    }
                    Err(why) => {
                        eprintln!("{}", refused);
                        eprintln!("[BOOT RECOVERY REFUSED] {}", why);
                        exit(1);
                    }
                }
            }

            match load_and_verify(&file) {
                Ok((ast, net)) => {
                    let _instance_lock = match edsc_cli::acquire_data_dir_lock(
                        &root_data_dir,
                        "daemon",
                        Some(port),
                    ) {
                        Ok(lock) => lock,
                        Err(e) => {
                            eprintln!("[INSTANCE LOCK ERROR] {}", e);
                            exit(1);
                        }
                    };
                    let wasm_guard = WasmConstitutionEngine::compile_universal_guard().ok();
                    let mut raw_kernel = match edsc_cli::recover_or_init_kernel(
                        net,
                        &root_data_dir,
                        wasm_guard,
                        is_prod,
                    ) {
                        Ok(k) => k,
                        Err(e) => {
                            eprintln!("[WAL RECOVERY ERROR] Failed recovering daemon state: {}", e);
                            exit(1);
                        }
                    };
                    let wal_path = root_data_dir.join("kernel.wal");
                    let latest_cp_path = root_data_dir.join("checkpoint_latest.json");

                    // Steward keys for declared seats of any kind: EDSC_STEWARD_KEYS="seat=hex,seat=hex".
                    if let Ok(list) = std::env::var("EDSC_STEWARD_KEYS") {
                        for entry in list.split(',').map(str::trim).filter(|e| !e.is_empty()) {
                            let parsed = entry.split_once('=').and_then(|(seat, hex)| {
                                let bytes = edsc_cli::hex_decode(hex.trim()).ok()?;
                                let arr: [u8; 32] = bytes.try_into().ok()?;
                                Some((seat.trim().to_string(), ed25519_dalek::VerifyingKey::from_bytes(&arr).ok()?))
                            });
                            match parsed {
                                Some((seat, vk)) => {
                                    raw_kernel.register_steward_key(&seat, vk);
                                    println!("    Steward Key:  Registered for seat '{}'", seat);
                                }
                                None => {
                                    eprintln!("[SECURITY ERROR] EDSC_STEWARD_KEYS entry is not seat=<64 hex chars>");
                                    if is_prod {
                                        exit(1);
                                    }
                                }
                            }
                        }
                    }

                    // Keep the recovered sequence counter: a fresh journal restarts at seq 1 and
                    // replay drops records at or below the checkpoint seq on the next boot.
                    raw_kernel.wal.persist_to(wal_path);

                    if is_prod && kms_provider.is_none() {
                        eprintln!(
                            "[KMS ERROR] Production mode (--production / EDSC_PRODUCTION=1) requires --kms-provider (local, vault, aws, gcp, azure)."
                        );
                        exit(1);
                    }
                    let mut kms_arc: Option<Arc<dyn edl_kms::KmsProvider>> = None;
                    let mut active_kms_key_id: Option<String> = None;
                    if let Some(ref provider_kind) = kms_provider {
                        let key_id = kms_key_id.as_deref().unwrap_or("autol-kek-v1");
                        let provider: Arc<dyn edl_kms::KmsProvider> = if provider_kind
                            .eq_ignore_ascii_case("local")
                        {
                            let kek_hex = std::env::var("EDSC_KMS_KEK_HEX").unwrap_or_default();
                            match edl_kms::LocalKekProvider::from_hex(key_id, &kek_hex) {
                                Ok(p) => Arc::new(p),
                                Err(e) => {
                                    eprintln!("[KMS ERROR] EDSC_KMS_KEK_HEX must hold a 32-byte key as 64 hex chars: {}", e);
                                    exit(1);
                                }
                            }
                        } else if provider_kind.eq_ignore_ascii_case("vault") {
                            let vault_addr = std::env::var("VAULT_ADDR").unwrap_or_default();
                            let vault_token = std::env::var("VAULT_TOKEN").unwrap_or_default();
                            if vault_addr.trim().is_empty() || vault_token.trim().is_empty() {
                                eprintln!("[KMS ERROR] --kms-provider vault requires VAULT_ADDR and VAULT_TOKEN.");
                                exit(1);
                            }
                            let mut cfg = edl_kms::VaultTransitConfig::new(vault_addr);
                            if let Ok(mount) = std::env::var("EDSC_VAULT_MOUNT") {
                                if !mount.trim().is_empty() {
                                    cfg = cfg.with_mount(mount);
                                }
                            }
                            if let Ok(ns) = std::env::var("VAULT_NAMESPACE") {
                                if !ns.trim().is_empty() {
                                    cfg = cfg.with_namespace(ns);
                                }
                            }
                            Arc::new(edl_kms::VaultTransitKmsProvider::new(
                                cfg,
                                vault_token,
                                Box::new(edsc_cli::http_client::ReqwestVaultTransport::new()),
                            ))
                        } else if provider_kind.eq_ignore_ascii_case("aws") {
                            let region = std::env::var("AWS_REGION")
                                .or_else(|_| std::env::var("AWS_DEFAULT_REGION"))
                                .unwrap_or_else(|_| "us-east-1".to_string());
                            let access_key_id = std::env::var("AWS_ACCESS_KEY_ID").unwrap_or_default();
                            let secret_access_key =
                                std::env::var("AWS_SECRET_ACCESS_KEY").unwrap_or_default();
                            if access_key_id.trim().is_empty() || secret_access_key.trim().is_empty() {
                                eprintln!("[KMS ERROR] --kms-provider aws requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.");
                                exit(1);
                            }
                            let session_token = std::env::var("AWS_SESSION_TOKEN")
                                .ok()
                                .filter(|s| !s.trim().is_empty());
                            let mut cfg = edl_kms::AwsKmsConfig::new(region.clone());
                            if let Ok(ep) = std::env::var("EDSC_AWS_KMS_ENDPOINT") {
                                cfg = cfg.with_endpoint(ep);
                            }
                            let creds = edl_gateway::AwsCredentials {
                                access_key_id,
                                secret_access_key,
                                session_token,
                                region,
                                service: "kms".to_string(),
                            };
                            Arc::new(edl_kms::AwsKmsProvider::new(
                                cfg,
                                Box::new(edsc_cli::http_client::ReqwestAwsKmsTransport::new(creds)),
                            ))
                        } else if provider_kind.eq_ignore_ascii_case("gcp") {
                            let key_name = std::env::var("EDSC_GCP_KMS_KEY_NAME").unwrap_or_default();
                            let token = std::env::var("EDSC_GCP_ACCESS_TOKEN").unwrap_or_default();
                            if key_name.trim().is_empty() || token.trim().is_empty() {
                                eprintln!("[KMS ERROR] --kms-provider gcp requires EDSC_GCP_KMS_KEY_NAME and EDSC_GCP_ACCESS_TOKEN.");
                                exit(1);
                            }
                            Arc::new(edl_kms::GcpKmsProvider::new(
                                edl_kms::GcpKmsConfig::new(key_name),
                                token,
                                Box::new(edsc_cli::http_client::ReqwestBearerJsonTransport::new()),
                            ))
                        } else if provider_kind.eq_ignore_ascii_case("azure") {
                            let vault_url = std::env::var("EDSC_AZURE_VAULT_URL").unwrap_or_default();
                            let token = std::env::var("EDSC_AZURE_ACCESS_TOKEN").unwrap_or_default();
                            if vault_url.trim().is_empty() || token.trim().is_empty() {
                                eprintln!("[KMS ERROR] --kms-provider azure requires EDSC_AZURE_VAULT_URL and EDSC_AZURE_ACCESS_TOKEN.");
                                exit(1);
                            }
                            Arc::new(edl_kms::AzureKvProvider::new(
                                edl_kms::AzureKvConfig::new(vault_url, key_id),
                                token,
                                Box::new(edsc_cli::http_client::ReqwestBearerJsonTransport::new()),
                            ))
                        } else {
                            eprintln!(
                                "[KMS ERROR] Unsupported --kms-provider '{}'. Supported: local, vault, aws, gcp, azure.",
                                provider_kind
                            );
                            exit(1);
                        };
                        kms_arc = Some(Arc::clone(&provider));
                        active_kms_key_id = Some(key_id.to_string());
                        let envelope = edsc_cli::kms_sealer::KmsEnvelopeSealer::into_arc(
                            std::sync::Arc::new(edl_kms::EnvelopeEngine::new(
                                provider,
                                key_id.to_string(),
                            )),
                        );
                        match edl_storage::StorageEngine::open_encrypted(
                            root_data_dir.join("lsm_storage"),
                            envelope,
                        ) {
                            Ok(storage_engine) => {
                                raw_kernel = raw_kernel.with_storage_engine(Arc::new(storage_engine));
                            }
                            Err(e) => {
                                eprintln!("[KMS ERROR] Failed to open encrypted storage: {}", e);
                                exit(1);
                            }
                        }
                    } else if let Ok(storage_engine) =
                        edl_storage::StorageEngine::open(root_data_dir.join("lsm_storage"))
                    {
                        raw_kernel = raw_kernel.with_storage_engine(Arc::new(storage_engine));
                    }

                    let kernel = Arc::new(RwLock::new(raw_kernel));

                    let mut telemetry_engine = edl_telemetry::TelemetryEngine::new();
                    server::seed_standard_telemetry(&read_lock(&kernel), &mut telemetry_engine);
                    let telemetry = Arc::new(RwLock::new(telemetry_engine));

                    let upstreams_path = upstreams.or_else(|| {
                        std::env::var("EDSC_MCP_UPSTREAMS")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                            .map(PathBuf::from)
                    });
                    let (mplex, warnings, builtin_count) =
                        match edsc_cli::build_mcp_multiplexer(upstreams_path.as_deref()) {
                            Ok(res) => res,
                            Err(e) => {
                                eprintln!("[MCP ERROR] {}", e);
                                exit(1);
                            }
                        };
                    for w in warnings {
                        eprintln!("    [MCP WARNING] {}", w);
                    }
                    if let Some(ref up_path) = upstreams_path {
                        println!(
                            "    MCP Upstreams:{} ({} upstream tool(s) loaded)",
                            up_path.display(),
                            mplex.total_tools_count().saturating_sub(builtin_count)
                        );
                    }
                    println!(
                        "    MCP Catalog:  {} native connectors ({} lazy tools indexed behind mcp_tool_search)",
                        edl_gateway::ConnectorCatalog::global().len(),
                        builtin_count
                    );
                    let loaded_multiplexer = Some(Arc::new(mplex));

                    let shared_capabilities = Arc::new(RwLock::new(
                        edl_gateway::ActorCapabilityRegistry::from_enterprise_ast(&ast),
                    ));
                    let shared_solvency = Arc::new(edl_gateway::SolvencyGuard::new(&ast.name));

                    let decision_rules: Vec<edl_gateway::DecisionPolicyRule> = ast
                        .decisions
                        .iter()
                        .map(|d| edl_gateway::DecisionPolicyRule {
                            state_key: format!("#{}<{}>", d.state.entity, d.state.state),
                            driver: d.driver.clone(),
                            escalate_band: d.escalate_band,
                            has_on_reject: d.on_reject.is_some(),
                        })
                        .collect();
                    let idempotency_ttl_days = std::env::var("EDSC_IDEMPOTENCY_TTL_DAYS")
                        .ok()
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .filter(|&d| d > 0)
                        .unwrap_or(30);
                    let mut gateway = edl_gateway::Gateway::new(kernel.clone())
                        .with_wal_persistence_ttl(
                            root_data_dir.join("idempotency.wal"),
                            idempotency_ttl_days.saturating_mul(86_400),
                        )
                        .with_anomaly_wal(root_data_dir.join("anomalies.wal"))
                        .with_outbox_wal(root_data_dir.join("outbox.wal"))
                        .with_decision_policies(decision_rules);
                    match edsc_cli::open_and_register_connector_vault(
                        &root_data_dir,
                        is_prod && kms_provider.is_some(),
                    ) {
                        Ok(vault_arc) => {
                            println!(
                                "    KMS Vault:    {} connector binding(s) encrypted at rest",
                                vault_arc.list_statuses().len()
                            );
                            gateway = gateway.with_connector_vault(vault_arc);
                        }
                        Err(e) => {
                            eprintln!("[VAULT ERROR] Failed opening ConnectorVault: {}", e);
                            exit(1);
                        }
                    }
                    if let Some(ref mplex) = loaded_multiplexer {
                        gateway = gateway.with_mcp_multiplexer(Arc::clone(mplex));
                    }
                    gateway = gateway
                        .with_capability_registry(Arc::clone(&shared_capabilities))
                        .with_solvency_guard(Arc::clone(&shared_solvency));
                    gateway.load_secrets_from_env();
                    if is_prod {
                        let vendor_path = std::env::var("EDSC_VENDOR_COMPLIANCE_FILE")
                            .ok()
                            .filter(|s| !s.trim().is_empty())
                            .map(PathBuf::from)
                            .unwrap_or_else(|| root_data_dir.join("vendor_compliance.json"));
                        let registry = match edl_compliance::VendorComplianceRegistry::from_json_file(
                            &vendor_path,
                        ) {
                            Ok(r) => r,
                            Err(e) => {
                                eprintln!(
                                    "[COMPLIANCE ERROR] Production mode requires default-deny vendor registry {}: {}",
                                    vendor_path.display(),
                                    e
                                );
                                exit(1);
                            }
                        };
                        let require_baa = ast
                            .compliance_profiles
                            .iter()
                            .any(|p| p.eq_ignore_ascii_case("HIPAA"));
                        let mut egress_tools: Vec<String> = Vec::new();
                        for e in &ast.egress {
                            if !egress_tools.iter().any(|t| t.eq_ignore_ascii_case(&e.tool)) {
                                egress_tools.push(e.tool.clone());
                            }
                        }
                        if let Some(ref mplex) = loaded_multiplexer {
                            for upstream in mplex.registered_upstream_names() {
                                if !egress_tools.iter().any(|t| t.eq_ignore_ascii_case(&upstream)) {
                                    egress_tools.push(upstream);
                                }
                            }
                        }
                        let now_unix = std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        let evidence_dir = root_data_dir.join("vendor_evidence");
                        let violations = registry.check_all_egress_with_dir(
                            &egress_tools,
                            &[],
                            require_baa,
                            now_unix,
                            &evidence_dir,
                        );
                        if !violations.is_empty() {
                            for v in &violations {
                                eprintln!("[COMPLIANCE ERROR] {}", v);
                            }
                            exit(1);
                        }
                        gateway = gateway.with_vendor_registry(Arc::new(registry));
                        let accept_test_payments = std::env::var("EDSC_ACCEPT_TEST_PAYMENTS")
                            .is_ok_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
                        gateway = gateway
                            .with_strict_signatures(true)
                            .with_require_timestamp(true)
                            .with_accept_test_payments(accept_test_payments);
                    }
                    let shared_gateway = Arc::new(gateway);

                    let shared_edl_source = Arc::new(RwLock::new(raw_source.clone()));
                    let shared_evolution_history = Arc::new(RwLock::new(Vec::new()));
                    let evo_wal = root_data_dir.join("evolution_history.wal.jsonl");

                    let mesh_key = std::env::var("EDSC_INTERNAL_MESH_KEY")
                        .ok()
                        .filter(|s| !s.is_empty());
                    let mut base_state = if is_prod {
                        server::ServerRuntimeState::production(
                            kernel.clone(),
                            telemetry.clone(),
                            shared_gateway.clone(),
                            mesh_key,
                        )
                    } else {
                        let mut st = server::ServerRuntimeState::new(kernel.clone(), telemetry.clone());
                        st.gateway = shared_gateway.clone();
                        st.internal_mesh_key = mesh_key;
                        st
                    }
                    .with_evolution_state(
                        shared_edl_source.clone(),
                        shared_evolution_history.clone(),
                        Some(evo_wal),
                    );
                    if let Some(jwks) = isolated_jwks {
                        base_state = base_state.with_isolated_jwks(jwks);
                    }
                    let evolution_trials = Arc::new(RwLock::new(
                        edsc_cli::supervisor::TrialBook::load(
                            Some(root_data_dir.join("evolution_trials.jsonl")),
                            edsc_cli::supervisor::TrialConfig::default(),
                        ),
                    ));
                    base_state = base_state
                        .with_evolution_trials(evolution_trials.clone())
                        .with_mcp_context(
                            loaded_multiplexer,
                            Some(Arc::clone(&shared_capabilities)),
                            Some(Arc::clone(&shared_solvency)),
                        );

                    if let (Some(kms), Some(kek_id)) = (kms_arc, active_kms_key_id) {
                        let sv_path = root_data_dir.join("subject_vault.json");
                        let sv = edl_kms::SubjectVault::load_from_path(kms, kek_id, &sv_path)
                            .unwrap_or_else(|e| {
                                eprintln!("[KMS ERROR] Failed loading subject vault: {}", e);
                                exit(1);
                            });
                        base_state.subject_vault = Arc::new(sv);
                        base_state.subject_vault_path = Some(sv_path);
                        let sr_path = root_data_dir.join("subject_records.json");
                        if sr_path.exists() {
                            if let Ok(raw) = fs::read(&sr_path) {
                                if let Ok(loaded) = serde_json::from_slice(&raw) {
                                    base_state.subject_records = Arc::new(RwLock::new(loaded));
                                }
                            }
                        }
                        base_state.subject_records_path = Some(sr_path);
                    }
                    base_state.data_dir = Some(root_data_dir.clone());
                    let worm_path = root_data_dir.join("worm_audit.jsonl");
                    let audit_journal = Arc::new(RwLock::new(
                        edl_compliance::WormAuditJournal::with_persistence(&worm_path)
                            .unwrap_or_else(|e| {
                                eprintln!(
                                    "[COMPLIANCE ERROR] Failed loading WORM audit journal {}: {}",
                                    worm_path.display(),
                                    e
                                );
                                exit(1);
                            }),
                    ));
                    // Multi-node async Raft consensus & kernel/side-WAL/WORM replication when peers are configured
                    let raft_cluster = if !peers.is_empty() {
                        let raft_port = std::env::var("EDSC_RAFT_PORT")
                            .ok()
                            .and_then(|v| v.trim().parse::<u16>().ok())
                            .unwrap_or_else(|| port.saturating_add(1000));
                        let raft_bind = if is_prod {
                            format!("0.0.0.0:{}", raft_port)
                        } else {
                            format!("127.0.0.1:{}", raft_port)
                        };
                        let mut cfg = edsc_cli::AsyncRaftConfig::new(
                            cluster_id.clone(),
                            node_id.clone(),
                            raft_bind,
                            peers.clone(),
                        )
                        .with_state_path(root_data_dir.join("raft_state.json"));
                        if let Some(ref mk) = base_state.internal_mesh_key {
                            cfg = cfg.with_mesh_key(mk.as_bytes().to_vec());
                        } else if is_prod {
                            eprintln!(
                                "[RAFT ERROR] Production multi-node cluster requires EDSC_INTERNAL_MESH_KEY for HMAC-SHA256 frame authentication."
                            );
                            exit(1);
                        }
                        match edsc_cli::AsyncRaftCluster::start_with_runtime(
                            cfg,
                            kernel.clone(),
                            Some(shared_gateway.clone()),
                            Some(audit_journal.clone()),
                        ) {
                            Ok(c) => {
                                c.attach_subject_vault(
                                    Arc::clone(&base_state.subject_vault),
                                    base_state.subject_vault_path.clone(),
                                );
                                c.attach_subject_records(
                                    Arc::clone(&base_state.subject_records),
                                    base_state.subject_records_path.clone(),
                                );
                                let rc = Arc::new(c);
                                base_state = base_state.with_cluster(Arc::clone(&rc));
                                Some(rc)
                            }
                            Err(e) => {
                                eprintln!(
                                    "[RAFT ERROR] Failed to start AsyncRaftCluster: {}",
                                    e
                                );
                                exit(1);
                            }
                        }
                    } else {
                        None
                    };
                    let audit_key_path = root_data_dir.join("audit_signing.key");
                    let audit_signing_key = if let Ok(raw) = fs::read_to_string(&audit_key_path) {
                        edsc_cli::parse_signing_key(raw.trim()).unwrap_or_else(|_| {
                            ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng)
                        })
                    } else {
                        let sk = ed25519_dalek::SigningKey::generate(&mut rand::rngs::OsRng);
                        let _ = fs::write(&audit_key_path, edsc_cli::hex_encode(&sk.to_bytes()));
                        sk
                    };
                    base_state.audit_journal = Some(audit_journal.clone());
                    base_state.audit_signing_key = Some(Arc::new(audit_signing_key.clone()));
                    let effective_require_live_ai = require_live_ai
                        || std::env::var("EDSC_REQUIRE_LIVE_AI").is_ok_and(|v| {
                            matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes")
                        });
                    let worker_backend = edsc_cli::supervisor::ProductionDriverBackend::new(
                        &ast.name, true,
                    )
                    .with_require_live_ai(effective_require_live_ai)
                    .with_resource_kernel(kernel.clone());
                    let mut sup_builder = edsc_cli::supervisor::AutonomousRuntimeSupervisor::new(
                        kernel.clone(),
                        shared_gateway.clone(),
                        Arc::new(DnsPinnedReqwestTransport::default()),
                        Arc::new(worker_backend),
                        edl_runtime::WorkspaceSandboxManager::new(
                            root_data_dir.join("workspaces"),
                        ),
                        audit_journal,
                        ast.clone(),
                        raw_source,
                        audit_signing_key,
                    )
                    .with_shared_evolution_state(shared_edl_source, shared_evolution_history)
                    .with_active_edl_path(Some(root_data_dir.join("active_enterprise.edl")))
                    .with_evolution_trials(evolution_trials)
                    .with_capability_registry(Arc::clone(&shared_capabilities))
                    .with_solvency_guard(Arc::clone(&shared_solvency))
                    .with_paused_actors(base_state.paused_actors.clone());
                    if let Some(ref rc) = raft_cluster {
                        sup_builder = sup_builder.with_cluster_leadership(rc.is_leader_handle());
                    }
                    let supervisor = Arc::new(sup_builder);
                    base_state = base_state.with_in_flight_counter(supervisor.in_flight_counter());
                    let server_state = Arc::new(base_state);

                    let bind_host = if is_prod { "0.0.0.0" } else { "127.0.0.1" };
                    let addr = format!("{}:{}", bind_host, port);
                    match server::start_production_server(&addr, server_state, 64, 1024) {
                        Ok(mut server_handle) => {
                            let url = format!("http://{}:{}", bind_host, port);
                            println!("\n================================================================================");
                            println!("   ENTERPRISE CONTROL PLANE & GATEWAY DAEMON (HEADLESS ASYNC) ONLINE");
                            println!("================================================================================");
                            println!("   RPC / Gateway URL: {}", url);
                            println!("   Cloud Probes:      {}/healthz  {}/readyz  {}/metrics", url, url, url);
                            println!("   Enterprise:        {}", ast.name);
                            println!("   Data Directory:    {}", root_data_dir.display());
                            println!("   Cluster ID:        {}", cluster_id);
                            println!("   Consensus Node:    {} ({} peer(s))", node_id, peers.len());
                            println!("   Active Tenant:     {}", tenant_id);
                            println!("   Places:            {}", read_lock(&kernel).net.places.len());
                            println!("   Transitions:       {}", read_lock(&kernel).net.transitions.len());
                            println!("   Controllers:       {}", read_lock(&kernel).net.controllers.len());
                            println!("   Supervisor Tick:   {} ms (Async Lease Pool + Outbox + Self-Healing)", tick_ms);
                            println!("================================================================================\n");

                            #[cfg(windows)]
                            unsafe {
                                SetConsoleCtrlHandler(Some(ctrl_handler), 1);
                            }

                            let worm_mirror_cfg =
                                edsc_cli::worm_mirror::WormObjectLockConfig::from_env();
                            let worm_audit_file = root_data_dir.join("worm_audit.jsonl");
                            let worm_mirror_state_file =
                                root_data_dir.join("worm_mirror_state.json");
                            if let Some((ref wcfg, _, w_interval)) = worm_mirror_cfg {
                                println!(
                                    "   WORM Mirror:       s3://{} (every {}s, {}d Object Lock)",
                                    wcfg.bucket, w_interval, wcfg.retention_days
                                );
                            }

                            let rt = shared_runtime();
                            let sentinel_sup = Arc::clone(&supervisor);
                            let sentinel_task = rt.spawn(async move {
                                let mut interval = tokio::time::interval(Duration::from_secs(5));
                                loop {
                                    interval.tick().await;
                                    if !RUNNING.load(Ordering::SeqCst) {
                                        break;
                                    }
                                    let sup = Arc::clone(&sentinel_sup);
                                    let _ = tokio::task::spawn_blocking(move || {
                                        sup.run_sentinel_consciousness_pass();
                                    })
                                    .await;
                                }
                            });

                            rt.block_on(async {
                                let mut cycle_seq: u64 = 0;
                                let mut last_checkpoint = std::time::Instant::now();
                                let mut last_worm_mirror: Option<std::time::Instant> = None;
                                let mut tick_interval =
                                    tokio::time::interval(Duration::from_millis(tick_ms.max(10)));
                                #[cfg(unix)]
                                let mut sigterm = tokio::signal::unix::signal(
                                    tokio::signal::unix::SignalKind::terminate(),
                                )
                                .ok();

                                loop {
                                    let stop_now = {
                                        #[cfg(unix)]
                                        {
                                            tokio::select! {
                                                _ = tick_interval.tick() => !RUNNING.load(Ordering::SeqCst),
                                                _ = tokio::signal::ctrl_c() => true,
                                                _ = async {
                                                    if let Some(ref mut s) = sigterm {
                                                        let _ = s.recv().await;
                                                    } else {
                                                        std::future::pending::<()>().await;
                                                    }
                                                } => true,
                                            }
                                        }
                                        #[cfg(not(unix))]
                                        {
                                            tokio::select! {
                                                _ = tick_interval.tick() => !RUNNING.load(Ordering::SeqCst),
                                                _ = tokio::signal::ctrl_c() => true,
                                            }
                                        }
                                    };

                                    if stop_now {
                                        RUNNING.store(false, Ordering::SeqCst);
                                        break;
                                    }

                                    cycle_seq += 1;
                                    let sup = Arc::clone(&supervisor);
                                    match tokio::task::spawn_blocking(move || sup.tick_async_step(10))
                                        .await
                                    {
                                        Ok(Ok(_)) => {}
                                        Ok(Err(e)) => {
                                            eprintln!("[SUPERVISOR ERROR] Cycle {}: {}", cycle_seq, e);
                                        }
                                        Err(e) => {
                                            eprintln!(
                                                "[SUPERVISOR JOIN ERROR] Cycle {}: {}",
                                                cycle_seq, e
                                            );
                                        }
                                    }

                                    if cycle_seq.is_multiple_of(5)
                                        || last_checkpoint.elapsed() >= Duration::from_secs(120)
                                    {
                                        let k_cp = Arc::clone(&kernel);
                                        let cp_path = latest_cp_path.clone();
                                        let rc_cp = raft_cluster.clone();
                                        let _ = tokio::task::spawn_blocking(move || {
                                            write_atomic_checkpoint(&cp_path, &k_cp);
                                            if let Some(ref rc) = rc_cp {
                                                rc.compact_snapshot();
                                            }
                                        })
                                        .await;
                                        last_checkpoint = std::time::Instant::now();
                                    }

                                    if let Some((ref wcfg, ref wcreds, w_interval)) = worm_mirror_cfg {
                                        let due = last_worm_mirror
                                            .is_none_or(|t| t.elapsed() >= Duration::from_secs(w_interval));
                                        let is_leader = raft_cluster.as_ref().is_none_or(|rc| rc.is_leader());
                                        if due && is_leader {
                                            let wcfg = wcfg.clone();
                                            let wcreds = wcreds.clone();
                                            let wp = worm_audit_file.clone();
                                            let sp = worm_mirror_state_file.clone();
                                            let _ = tokio::task::spawn_blocking(move || {
                                                try_mirror_worm_audit(&wp, &sp, &wcfg, &wcreds);
                                            })
                                            .await;
                                            last_worm_mirror = Some(std::time::Instant::now());
                                        }
                                    }
                                }
                            });

                            println!("[DAEMON] Shutdown signal received; draining HTTP & async tasks...");
                            server_handle.state().mark_draining();
                            let drain_grace_sec = std::env::var("EDSC_DRAIN_GRACE_SEC")
                                .ok()
                                .and_then(|v| v.trim().parse::<u64>().ok())
                                .unwrap_or(0);
                            if drain_grace_sec > 0 {
                                println!(
                                    "[DAEMON] Waiting {}s load-balancer drain grace period (/readyz=503)...",
                                    drain_grace_sec
                                );
                                std::thread::sleep(Duration::from_secs(drain_grace_sec));
                            }
                            server_handle.shutdown();
                            let _ = supervisor.drain_in_flight(Duration::from_secs(15));
                            sentinel_task.abort();
                            let is_leader = raft_cluster.as_ref().is_none_or(|rc| rc.is_leader());
                            if is_leader {
                                if let Some((ref wcfg, ref wcreds, _)) = worm_mirror_cfg {
                                    try_mirror_worm_audit(
                                        &worm_audit_file,
                                        &worm_mirror_state_file,
                                        wcfg,
                                        wcreds,
                                    );
                                }
                            }
                            if let Some(ref rc) = raft_cluster {
                                rc.shutdown();
                            }
                            write_atomic_checkpoint(&latest_cp_path, &kernel);
                            println!("\n[DAEMON] Shutting down Enterprise Daemon cleanly. Done.");
                        }
                        Err(e) => {
                            eprintln!("[ERROR] Failed to bind Enterprise Daemon on {}: {}", addr, e);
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
        Commands::Bootstrap {
            file,
            data_dir,
            founder_sub,
            force,
        } => {
            match edsc_cli::bootstrap::bootstrap_live_enterprise(&file, &data_dir, &founder_sub, force)
            {
                Ok(art) => {
                    println!("\n================================================================================");
                    println!("   LIVE ENTERPRISE PREREQUISITES BOOTSTRAPPED");
                    println!("================================================================================");
                    println!("   Enterprise:            {}", art.enterprise_name);
                    println!("   Data Directory:        {}", art.data_dir.display());
                    println!(
                        "   Founder Keypair:       {} ({})",
                        art.founder_key_path.display(),
                        if art.reused_existing_keys { "reused" } else { "generated" }
                    );
                    println!("   Founder Public Key:    {}", art.founder_verifying_key_hex);
                    println!("   Environment File:      {}", art.env_file_path.display());
                    println!("   Operator Bearer JWT:   {}", art.operator_jwt_path.display());
                    println!("   Genesis Ratify JSON:   {}", art.genesis_payload_path.display());
                    println!("================================================================================\n");
                    println!("Next steps:");
                    println!("  1. Add LLM API key(s) & live SaaS tokens to {}", art.env_file_path.display());
                    println!(
                        "  2. Verify readiness: edsc preflight {} --data-dir {} --strict",
                        file.display(),
                        art.data_dir.display()
                    );
                    println!(
                        "  3. Start daemon:     edsc daemon {} --data-dir {} --production",
                        file.display(),
                        art.data_dir.display()
                    );
                }
                Err(e) => {
                    eprintln!("[BOOTSTRAP ERROR] {}", e);
                    exit(1);
                }
            }
        }
        Commands::Preflight {
            file,
            data_dir,
            env_file,
            json,
            strict,
        } => {
            match edsc_cli::bootstrap::run_live_preflight(
                &file,
                data_dir.as_deref(),
                env_file.as_deref(),
            ) {
                Ok(rep) => {
                    if json {
                        println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                    } else {
                        println!("\n================================================================================");
                        println!("   LIVE PRODUCTION PREFLIGHT: {}", rep.enterprise_name);
                        println!("================================================================================");
                        println!(
                            "   Design Checklist:      {} (heuristic, not a formal proof)",
                            if rep.perfection_passed { "PASS" } else { "FAIL" }
                        );
                        println!(
                            "   Initial Capital:       ${} USD (Treasury: ${}, Floor: ${})",
                            rep.initial_capital_usd, rep.treasury_balance_usd, rep.treasury_floor_usd
                        );
                        println!(
                            "   OIDC Secret:           {}",
                            if rep.oidc_secret_configured { "SET" } else { "MISSING" }
                        );
                        println!(
                            "   Founder Ed25519 Key:   {}",
                            if rep.founder_key_configured { "SET" } else { "MISSING" }
                        );
                        println!(
                            "   AI Actors Ready:       {} / {} (CLI Agents: {}, Fallback: {}, Require Live AI: {})",
                            rep.ai_actors_ready,
                            rep.ai_actors_total,
                            if rep.cli_agents_enabled { "ENABLED" } else { "off" },
                            rep.cli_fallback_provider.as_deref().unwrap_or("none"),
                            rep.require_live_ai
                        );
                        println!("   Max Single Payout Cap: ${} USD", rep.max_single_payout_usd);
                        println!("   Installed Host Bins:   {:?}", rep.installed_host_bins);
                        println!("   Installed AI CLIs:     {:?}", rep.installed_cli_tools);
                        println!("   OAuth CLI Sessions:    {:?}", rep.oauth_sessions_detected);
                        println!("\n   External SaaS Bridges:");
                        for b in &rep.saas_bridges {
                            println!(
                                "     - {:<10} endpoint={} auth={} ({})",
                                b.service,
                                if b.endpoint_configured { "SET" } else { "default/unset" },
                                if b.auth_configured { "SET" } else { "UNSET" },
                                b.endpoint_summary
                            );
                        }
                        if !rep.warnings.is_empty() {
                            println!("\n   Warnings:");
                            for w in &rep.warnings {
                                println!("     [WARN] {}", w);
                            }
                        }
                        if !rep.blockers.is_empty() {
                            println!("\n   Blockers:");
                            for b in &rep.blockers {
                                println!("     [BLOCKER] {}", b);
                            }
                        }
                        println!(
                            "\n   Overall Live Verdict:  {}",
                            if rep.ready_for_unattended_live {
                                "READY FOR UNATTENDED LIVE EXECUTION"
                            } else {
                                "PREREQUISITES INCOMPLETE"
                            }
                        );
                        println!("================================================================================\n");
                    }
                    if strict && !rep.ready_for_unattended_live {
                        exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("[PREFLIGHT ERROR] {}", e);
                    exit(1);
                }
            }
        }
        Commands::SignDecision {
            card_file,
            key_file,
            transition_id,
            output,
        } => {
            let card_str = match fs::read_to_string(&card_file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read decision card {}: {}", card_file.display(), e);
                    exit(1);
                }
            };
            let card: edl_assurance::HumanDecisionCard = match serde_json::from_str(&card_str) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Failed to parse HumanDecisionCard JSON: {}", e);
                    exit(1);
                }
            };

            let key_str = match fs::read_to_string(&key_file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("Failed to read signing key {}: {}", key_file.display(), e);
                    exit(1);
                }
            };
            let signing_key = match edsc_cli::parse_signing_key(&key_str) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("Invalid Ed25519 signing key: {}", e);
                    exit(1);
                }
            };

            let payload = edsc_cli::sign_decision_card(&card, &signing_key, transition_id);
            let json_str = serde_json::to_string_pretty(&payload).unwrap_or_default();

            if let Some(out_path) = output {
                if let Some(parent) = out_path.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                if let Err(e) = fs::write(&out_path, &json_str) {
                    eprintln!("Failed to write signed payload to {}: {}", out_path.display(), e);
                    exit(1);
                }
                println!("Successfully signed decision card to {}", out_path.display());
            } else {
                println!("{}", json_str);
            }
        }

        other => return Some(other),
    }
    None
}

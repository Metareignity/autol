#![forbid(unsafe_code)]

use crate::steward::{hex_encode, parse_signing_key, sign_decision_card, StewardSignaturePayload};
use crate::supervisor::ProductionDriverBackend;
use ed25519_dalek::{SigningKey, VerifyingKey};
use edl_ast::ActorKind;
use edl_auth::{JwksKey, JwksKeySet, JwtToken, OidcClaims};
use edl_checker::check_ast;
use edl_assurance::{HumanDecisionCard};
use edl_drivers::{CliAgentDriver, CliProviderKind, HostCredentialScanner};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_judges::PerfectionGauntlet;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

#[derive(Error, Debug)]
pub enum BootstrapError {
    #[error("BOOTSTRAP_IO_ERROR: {0}")]
    Io(#[from] std::io::Error),
    #[error("BOOTSTRAP_PARSE_ERROR: {0}")]
    Parse(String),
    #[error("BOOTSTRAP_VERIFICATION_FAILED: {0}")]
    Check(String),
    #[error("BOOTSTRAP_LINKER_ERROR: {0}")]
    Link(String),
    #[error("BOOTSTRAP_AUTH_ERROR: {0}")]
    Auth(String),
    #[error("BOOTSTRAP_ENV_SYNTAX_ERROR at line {line}: {reason}")]
    EnvSyntax { line: usize, reason: String },
    #[error("PREFLIGHT_PREREQUISITES_INCOMPLETE: {0}")]
    PreflightBlocked(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BootstrapArtifacts {
    pub enterprise_name: String,
    pub data_dir: PathBuf,
    pub env_file_path: PathBuf,
    pub founder_key_path: PathBuf,
    pub founder_pub_path: PathBuf,
    pub founder_verifying_key_hex: String,
    pub operator_jwt_path: PathBuf,
    pub genesis_payload_path: PathBuf,
    pub genesis_transition_id: Option<u32>,
    pub reused_existing_keys: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ActorReadiness {
    pub actor_name: String,
    pub driver: String,
    pub ready: bool,
    pub execution_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceBridgeStatus {
    pub service: String,
    pub endpoint_configured: bool,
    pub auth_configured: bool,
    pub endpoint_summary: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LivePreflightReport {
    pub enterprise_name: String,
    pub perfection_passed: bool,
    pub achieved_nines: f64,
    pub initial_capital_usd: i128,
    pub treasury_balance_usd: i128,
    pub treasury_floor_usd: i128,
    pub oidc_secret_configured: bool,
    pub founder_key_configured: bool,
    pub internal_mesh_key_configured: bool,
    pub cli_agents_enabled: bool,
    pub cli_fallback_provider: Option<String>,
    pub oauth_sessions_detected: Vec<String>,
    pub require_live_ai: bool,
    pub max_single_payout_usd: i128,
    pub ai_actors_total: usize,
    pub ai_actors_ready: usize,
    pub actor_readiness: Vec<ActorReadiness>,
    pub installed_cli_tools: Vec<String>,
    pub installed_host_bins: Vec<String>,
    pub saas_bridges: Vec<ServiceBridgeStatus>,
    pub blockers: Vec<String>,
    pub warnings: Vec<String>,
    pub ready_for_unattended_live: bool,
}

/// Parses KEY=VALUE pairs from a `.env` file while validating syntax cleanly.
pub fn parse_env_pairs(content: &str) -> Result<Vec<(String, String)>, BootstrapError> {
    let mut pairs = Vec::new();
    // Strip an optional UTF-8 BOM so Windows editors / PowerShell Set-Content -Encoding UTF8 work safely.
    for (idx, raw_line) in content.trim_start_matches('\u{FEFF}').lines().enumerate() {
        let line_num = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let without_export = trimmed.strip_prefix("export ").unwrap_or(trimmed).trim();
        let Some((raw_k, raw_v)) = without_export.split_once('=') else {
            return Err(BootstrapError::EnvSyntax {
                line: line_num,
                reason: format!("Expected KEY=VALUE, found '{}'", trimmed),
            });
        };
        let key = raw_k.trim();
        if key.is_empty()
            || !key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
        {
            return Err(BootstrapError::EnvSyntax {
                line: line_num,
                reason: format!("Invalid environment key '{}'", key),
            });
        }
        let mut val = raw_v.trim().to_string();
        if ((val.starts_with('"') && val.ends_with('"'))
            || (val.starts_with('\'') && val.ends_with('\'')))
            && val.len() >= 2
        {
            val = val[1..val.len() - 1].to_string();
        }
        pairs.push((key.to_string(), val));
    }
    Ok(pairs)
}

/// Loads variables from `env_path` into process env when not already set non-empty.
pub fn load_env_file_if_present(env_path: &Path) -> Result<usize, BootstrapError> {
    if !env_path.exists() {
        return Ok(0);
    }
    let content = fs::read_to_string(env_path)?;
    let pairs = parse_env_pairs(&content)?;
    let mut loaded = 0usize;
    for (k, v) in pairs {
        let already_set = std::env::var(&k)
            .ok()
            .is_some_and(|cur| !cur.trim().is_empty());
        if !already_set {
            std::env::set_var(&k, &v);
            loaded += 1;
        }
    }
    Ok(loaded)
}

fn generate_random_hex_secret() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex_encode(&bytes)
}

fn load_and_check_edl(
    edl_path: &Path,
) -> Result<(edl_ast::EnterpriseAst, CyberneticPetriNet), BootstrapError> {
    let source = fs::read_to_string(edl_path)?;
    let ast = parse_edl(&source).map_err(|e| BootstrapError::Parse(e.to_string()))?;
    if let Err(errs) = check_ast(&ast) {
        let joined = errs
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("; ");
        return Err(BootstrapError::Check(joined));
    }
    let net = CyberneticPetriNet::link(&ast).map_err(|e| BootstrapError::Link(e.to_string()))?;
    Ok((ast, net))
}

fn load_or_create_founder_key(
    key_path: &Path,
    pub_path: &Path,
    force_overwrite: bool,
) -> Result<(SigningKey, VerifyingKey, bool), BootstrapError> {
    if !force_overwrite && key_path.exists() {
        let raw = fs::read_to_string(key_path)?;
        let sk = parse_signing_key(raw.trim()).map_err(|e| BootstrapError::Auth(e.to_string()))?;
        let vk = sk.verifying_key();
        fs::write(pub_path, format!("{}\n", hex_encode(&vk.to_bytes())))?;
        return Ok((sk, vk, true));
    }

    let sk = SigningKey::generate(&mut OsRng);
    let vk = sk.verifying_key();
    fs::write(key_path, format!("{}\n", hex_encode(&sk.to_bytes())))?;
    fs::write(pub_path, format!("{}\n", hex_encode(&vk.to_bytes())))?;
    Ok((sk, vk, false))
}

fn render_live_env_file(
    founder_pub_hex: &str,
    secrets: &HashMap<&'static str, String>,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# AutoL Live Production Environment Configuration");
    let _ = writeln!(out, "# Generated by `edsc bootstrap`. Keep out of version control.");
    let _ = writeln!(out);
    let _ = writeln!(out, "# --- Control Plane Authentication & Founder Dual-Control ---");
    let _ = writeln!(out, "EDSC_OIDC_SECRET={}", secrets["EDSC_OIDC_SECRET"]);
    let _ = writeln!(out, "EDSC_STEWARD_KEYS=founder={}", founder_pub_hex);
    let _ = writeln!(out, "EDSC_INTERNAL_MESH_KEY={}", secrets["EDSC_INTERNAL_MESH_KEY"]);
    let _ = writeln!(out, "EDSC_MAX_SINGLE_PAYOUT_USD=100");
    let _ = writeln!(out, "EDSC_REQUIRE_LIVE_AI=1");
    let _ = writeln!(out);
    let _ = writeln!(out, "# --- Inbound Webhook HMAC Secrets ---");
    for key in [
        "EDSC_WEBHOOK_SECRET_STRIPE",
        "EDSC_WEBHOOK_SECRET_LAGO",
        "EDSC_WEBHOOK_SECRET_GITEA",
        "EDSC_WEBHOOK_SECRET_CHATWOOT",
        "EDSC_WEBHOOK_SECRET_KEEP",
        "EDSC_WEBHOOK_SECRET_HUBSPOT",
    ] {
        let _ = writeln!(out, "{}={}", key, secrets[key]);
    }
    let _ = writeln!(out, "# EDSC_WEBHOOK_SECRET_GITHUB=");
    let _ = writeln!(out);
    let _ = writeln!(out, "# --- LLM Execution Credentials (uncomment at least one path) ---");
    let _ = writeln!(out, "# Option A: Shared API key fallback for all providers:");
    let _ = writeln!(out, "# EDSC_LLM_API_KEY=");
    let _ = writeln!(out, "# Option B: Per-provider API keys matching actor drivers in .edl:");
    let _ = writeln!(out, "# EDSC_ANTHROPIC_API_KEY=");
    let _ = writeln!(out, "# EDSC_OPENAI_API_KEY=");
    let _ = writeln!(out, "# EDSC_GEMINI_API_KEY=");
    let _ = writeln!(out, "# EDSC_DEEPSEEK_API_KEY=");
    let _ = writeln!(out, "# Option C: Local OAuth CLI agent runners (e.g. `agy`, `codex`, `claude`):");
    let _ = writeln!(out, "# EDSC_ENABLE_CLI_AGENTS=1");
    let _ = writeln!(out, "# EDSC_CLI_FALLBACK_PROVIDER=agy");
    let _ = writeln!(out, "# EDSC_STRICT_CLI_AGENTS=1");
    let _ = writeln!(out);
    let _ = writeln!(out, "# --- External SaaS & Financial Egress Endpoints (fill before live deploy/payouts) ---");
    let _ = writeln!(out, "# EDSC_COOLIFY_DEPLOY_URL=https://coolify.yourdomain.com/api/v1/deploy");
    let _ = writeln!(out, "# EDSC_COOLIFY_APP_UUID=");
    let _ = writeln!(out, "# EDSC_COOLIFY_API_TOKEN=");
    let _ = writeln!(out, "# EDSC_STRIPE_API_URL=https://api.stripe.com");
    let _ = writeln!(out, "# EDSC_STRIPE_API_KEY=");
    let _ = writeln!(out, "# EDSC_STRIPE_CUSTOMER_ID=");
    let _ = writeln!(out, "# EDSC_TREASURY_PAYOUT_URL=https://payouts.yourdomain.com/v1/disburse");
    let _ = writeln!(out, "# EDSC_TREASURY_API_KEY=");
    let _ = writeln!(out, "# EDSC_LAGO_API_URL=");
    let _ = writeln!(out, "# EDSC_LAGO_API_KEY=");
    let _ = writeln!(out, "# EDSC_CHATWOOT_API_URL=");
    let _ = writeln!(out, "# EDSC_CHATWOOT_API_TOKEN=");
    let _ = writeln!(out, "# EDSC_CHATWOOT_ACCOUNT_ID=1");
    let _ = writeln!(out, "# EDSC_EMAIL_API_URL=");
    let _ = writeln!(out, "# EDSC_EMAIL_API_KEY=");
    let _ = writeln!(out, "# EDSC_DOCS_PUBLISH_URL=");
    let _ = writeln!(out, "# EDSC_DOCS_API_TOKEN=");
    let _ = writeln!(out, "# Optional explicit allowlist for self-hosted local/LAN bridge origins (e.g. Coolify/Gitea/Mailpit):");
    let _ = writeln!(out, "# EDSC_TRUSTED_INTERNAL_ENDPOINTS=http://127.0.0.1:8000,http://127.0.0.1:3000,http://127.0.0.1:8025");
    out
}

/// Generates local cryptographic prerequisites (Ed25519 founder keypair, OIDC secret, webhook HMAC
/// secrets, live `.env`, founder JWT, and a signed genesis ratification payload) inside `data_dir`.
pub fn bootstrap_live_enterprise(
    edl_path: &Path,
    data_dir: &Path,
    founder_sub: &str,
    force_overwrite: bool,
) -> Result<BootstrapArtifacts, BootstrapError> {
    let (ast, net) = load_and_check_edl(edl_path)?;
    fs::create_dir_all(data_dir)?;

    let founder_key_path = data_dir.join("founder_steward.key");
    let founder_pub_path = data_dir.join("founder_steward.pub");
    let env_file_path = data_dir.join("live.env");
    let operator_jwt_path = data_dir.join("founder_operator.jwt");
    let genesis_payload_path = data_dir.join("genesis_ratification_payload.json");

    let (signing_key, verifying_key, reused_existing_keys) =
        load_or_create_founder_key(&founder_key_path, &founder_pub_path, force_overwrite)?;
    let founder_pub_hex = hex_encode(&verifying_key.to_bytes());

    let mut existing_env_map = HashMap::new();
    if !force_overwrite && env_file_path.exists() {
        if let Ok(content) = fs::read_to_string(&env_file_path) {
            if let Ok(pairs) = parse_env_pairs(&content) {
                for (k, v) in pairs {
                    if !v.trim().is_empty() {
                        existing_env_map.insert(k, v);
                    }
                }
            }
        }
    }

    let secret_keys = [
        "EDSC_OIDC_SECRET",
        "EDSC_INTERNAL_MESH_KEY",
        "EDSC_WEBHOOK_SECRET_STRIPE",
        "EDSC_WEBHOOK_SECRET_LAGO",
        "EDSC_WEBHOOK_SECRET_GITEA",
        "EDSC_WEBHOOK_SECRET_CHATWOOT",
        "EDSC_WEBHOOK_SECRET_KEEP",
        "EDSC_WEBHOOK_SECRET_HUBSPOT",
    ];
    let mut resolved_secrets = HashMap::new();
    for key in secret_keys {
        let val = existing_env_map
            .get(key)
            .cloned()
            .unwrap_or_else(generate_random_hex_secret);
        resolved_secrets.insert(key, val);
    }

    if force_overwrite || !env_file_path.exists() {
        let env_body = render_live_env_file(&founder_pub_hex, &resolved_secrets);
        fs::write(&env_file_path, env_body)?;
    }

    // Mint a 30-day Founder / Architect / Steward Bearer JWT signed with the `cli-oidc-key` kid
    // matching `edsc daemon --production --oidc-secret ...`.
    let oidc_secret = &resolved_secrets["EDSC_OIDC_SECRET"];
    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(1_700_000_000);
    let claims = OidcClaims {
        sub: founder_sub.to_string(),
        iss: "https://auth.enterprise.internal".to_string(),
        aud: "edsc-control-plane".to_string(),
        exp: now_sec + 30 * 86_400,
        nbf: None,
        iat: Some(now_sec),
        email: Some(format!("{}@enterprise.internal", founder_sub)),
        roles: vec![
            "SuperAdmin".to_string(),
            "EnterpriseArchitect".to_string(),
            "TreasurySteward".to_string(),
            "Operator".to_string(),
        ],
        tenant_id: "default".to_string(),
        jti: Some(format!("boot-{}", now_sec)),
    };
    let jwt = JwtToken::create_hmac_sha256(oidc_secret.as_bytes(), &claims, Some("cli-oidc-key"))
        .map_err(|e| BootstrapError::Auth(e.to_string()))?;
    let mut verify_set = JwksKeySet::new();
    verify_set.insert_key(JwksKey::new_hmac(
        "cli-oidc-key",
        oidc_secret.as_bytes(),
        now_sec,
    ));
    verify_set
        .validate_token(&jwt, now_sec, None)
        .map_err(|e| BootstrapError::Auth(e.to_string()))?;
    fs::write(&operator_jwt_path, format!("{}\n", jwt))?;

    // Ready-to-POST signed genesis decision for the transition leaving the declared live
    // marking (`~fsm ... start: N`).
    let genesis_transition_id = net
        .live_marking
        .first()
        .and_then(|(pid, _)| net.transitions.iter().find(|t| t.source_place == *pid))
        .map(|t| t.id.0);

    let tid = genesis_transition_id.unwrap_or(0);
    let card =
        HumanDecisionCard::with_nonce_and_ttl("genesis_bootstrap_1", 0, true, 1, Some(86_400.0));
    let signed_payload: StewardSignaturePayload = sign_decision_card(&card, &signing_key, tid);
    let payload_json = serde_json::to_string_pretty(&serde_json::json!({
        "transition_id": signed_payload.transition_id,
        "card": signed_payload.card,
        "signature_hex": signed_payload.signature_hex,
    }))
    .map_err(|e| BootstrapError::Auth(e.to_string()))?;
    fs::write(&genesis_payload_path, format!("{}\n", payload_json))?;

    Ok(BootstrapArtifacts {
        enterprise_name: ast.name,
        data_dir: data_dir.to_path_buf(),
        env_file_path,
        founder_key_path,
        founder_pub_path,
        founder_verifying_key_hex: founder_pub_hex,
        operator_jwt_path,
        genesis_payload_path,
        genesis_transition_id,
        reused_existing_keys,
    })
}

fn env_is_set(key: &str) -> bool {
    std::env::var(key)
        .ok()
        .is_some_and(|v| !v.trim().is_empty())
}

fn check_service_bridge(
    service: &str,
    url_keys: &[&str],
    auth_keys: &[&str],
    default_ep: Option<&str>,
) -> ServiceBridgeStatus {
    let found_url = url_keys
        .iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.trim().is_empty()));
    let endpoint_configured = found_url.is_some();
    let auth_configured = auth_keys.iter().any(|k| env_is_set(k));
    let endpoint_summary = found_url
        .or_else(|| default_ep.map(str::to_string))
        .unwrap_or_else(|| "not configured".to_string());
    ServiceBridgeStatus {
        service: service.to_string(),
        endpoint_configured,
        auth_configured,
        endpoint_summary,
    }
}

/// Evaluates whether all compile-time, cryptographic, AI execution, and external bridge
/// prerequisites are satisfied before running an enterprise live with capital.
pub fn run_live_preflight(
    edl_path: &Path,
    data_dir: Option<&Path>,
    env_file: Option<&Path>,
) -> Result<LivePreflightReport, BootstrapError> {
    if let Some(ef) = env_file {
        load_env_file_if_present(ef)?;
    } else if let Some(dir) = data_dir {
        let _ = load_env_file_if_present(&dir.join("live.env"));
    }

    let (ast, net) = load_and_check_edl(edl_path)?;
    let flat_net = net.to_flat_petri_net();
    let perfection = PerfectionGauntlet::evaluate(&ast, &flat_net, 50);

    let initial_capital_usd: i128 = ast
        .ledgers
        .iter()
        .filter(|l| edl_ast::LedgerRole::is_capital(l.role))
        .map(|l| l.init)
        .sum();
    let (treasury_balance_usd, treasury_floor_usd) = ast
        .ledgers
        .iter()
        .find(|l| l.role == Some(edl_ast::LedgerRole::Operating))
        .map(|l| (l.init, l.floor))
        .unwrap_or((0, 0));

    let oidc_secret_configured = env_is_set("EDSC_OIDC_SECRET");
    let internal_mesh_key_configured = env_is_set("EDSC_INTERNAL_MESH_KEY");
    let founder_key_configured = env_is_set("EDSC_STEWARD_KEYS");

    let cli_agents_enabled = std::env::var("EDSC_ENABLE_CLI_AGENTS")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let require_live_ai = std::env::var("EDSC_REQUIRE_LIVE_AI")
        .ok()
        .is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"));
    let max_single_payout_usd = std::env::var("EDSC_MAX_SINGLE_PAYOUT_USD")
        .ok()
        .and_then(|v| v.trim().parse::<i128>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(100);

    let installed_host_bins = ["git", "curl", "docker"]
        .into_iter()
        .filter(|bin| CliAgentDriver::is_command_available(bin))
        .map(str::to_string)
        .collect::<Vec<_>>();
    let installed_cli_tools = ["agy", "claude", "codex", "gemini", "ollama", "deepseek"]
        .into_iter()
        .filter(|tool| {
            let cmd = CliProviderKind::from_str(tool)
                .map(|p| CliAgentDriver::resolve_command(&p))
                .unwrap_or_else(|_| (*tool).to_string());
            CliAgentDriver::is_command_available(&cmd)
        })
        .map(str::to_string)
        .collect::<Vec<_>>();

    let oauth_sessions = HostCredentialScanner::discovered_oauth_sessions();
    let oauth_sessions_detected: Vec<String> = oauth_sessions
        .iter()
        .map(|(prov, acc_id, dir)| format!("{}:{} ({})", prov, acc_id, dir.display()))
        .collect();
    let cli_fallback_provider = std::env::var("EDSC_CLI_FALLBACK_PROVIDER")
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty());

    let backend = ProductionDriverBackend::new(&ast.name, true);
    let mut actor_readiness = Vec::new();
    let mut ai_actors_total = 0usize;
    let mut ai_actors_ready = 0usize;
    for actor in ast.all_actors() {
        if actor.kind != ActorKind::Ai {
            continue;
        }
        ai_actors_total += 1;
        if edl_drivers::DecisionBackendKind::is_decision_driver_name(&actor.driver) {
            let (ready, execution_mode) = match backend.resolve_decision_config(&actor.driver) {
                Some(cfg) => (true, format!("decision_api:{}:{}", cfg.backend, cfg.model)),
                None => (
                    false,
                    format!("decision_api_unconfigured:{}", actor.driver),
                ),
            };
            if ready {
                ai_actors_ready += 1;
            }
            actor_readiness.push(ActorReadiness {
                actor_name: actor.name.clone(),
                driver: actor.driver.clone(),
                ready,
                execution_mode,
            });
            continue;
        }
        let llm_cfg = backend.resolve_llm_config(&actor.driver);
        let cli_status = if cli_agents_enabled {
            backend.resolve_cli_provider(&actor.driver).map(|(eff_prov, _, used_fb)| {
                let has_oauth = oauth_sessions.iter().any(|(p, _, _)| {
                    *p == eff_prov || (*p == CliProviderKind::Agy && eff_prov == CliProviderKind::Gemini)
                });
                let has_api_for_cli = llm_cfg.is_some()
                    || backend.resolve_llm_config(&eff_prov.to_string()).is_some()
                    || env_is_set("EDSC_CLI_EXECUTABLE");
                let ready = has_oauth || has_api_for_cli;
                let mode = if eff_prov == CliProviderKind::OpenCode {
                    if let Some(ref cfg) = llm_cfg {
                        format!("cli_harness_api:opencode:{}:{}", cfg.backend, cfg.model)
                    } else if has_oauth {
                        format!("cli_oauth:{}", eff_prov)
                    } else {
                        "cli_unauthenticated:opencode".to_string()
                    }
                } else if has_oauth {
                    if used_fb {
                        format!("cli_fallback_oauth:{}", eff_prov)
                    } else {
                        format!("cli_oauth:{}", eff_prov)
                    }
                } else if has_api_for_cli {
                    format!("cli_api_key:{}", eff_prov)
                } else {
                    format!("cli_unauthenticated:{} (login required or run outside sandbox)", eff_prov)
                };
                (ready, mode)
            })
        } else {
            None
        };
        let (ready, execution_mode) = match cli_status {
            Some((true, mode)) => (true, mode),
            Some((false, unauth_mode)) => {
                if let Some(cfg) = llm_cfg {
                    (
                        false,
                        format!(
                            "cli_harness_required_for_api:{}:{} ({})",
                            cfg.backend, cfg.model, unauth_mode
                        ),
                    )
                } else {
                    (false, unauth_mode)
                }
            }
            None => {
                if let Some(cfg) = llm_cfg {
                    (
                        false,
                        format!(
                            "cli_harness_required_for_api:{}:{} (set EDSC_ENABLE_CLI_AGENTS=1 and configure a headless/open-source CLI harness)",
                            cfg.backend, cfg.model
                        ),
                    )
                } else {
                    (false, "missing_credentials".to_string())
                }
            }
        };
        if ready {
            ai_actors_ready += 1;
        }
        actor_readiness.push(ActorReadiness {
            actor_name: actor.name.clone(),
            driver: actor.driver.clone(),
            ready,
            execution_mode,
        });
    }

    let saas_bridges = vec![
        check_service_bridge(
            "coolify",
            &["EDSC_COOLIFY_DEPLOY_URL"],
            &["EDSC_COOLIFY_API_TOKEN"],
            Some("default internal URL"),
        ),
        check_service_bridge(
            "stripe",
            &["EDSC_STRIPE_API_URL"],
            &["EDSC_STRIPE_API_KEY"],
            Some("https://api.stripe.com"),
        ),
        check_service_bridge(
            "treasury",
            &["EDSC_TREASURY_PAYOUT_URL"],
            &["EDSC_TREASURY_API_KEY"],
            None,
        ),
        check_service_bridge(
            "lago",
            &["EDSC_LAGO_API_URL"],
            &["EDSC_LAGO_API_KEY"],
            None,
        ),
        check_service_bridge(
            "chatwoot",
            &["EDSC_CHATWOOT_API_URL"],
            &["EDSC_CHATWOOT_API_TOKEN"],
            None,
        ),
        check_service_bridge(
            "email",
            &["EDSC_EMAIL_API_URL"],
            &["EDSC_EMAIL_API_KEY"],
            None,
        ),
        check_service_bridge(
            "docs",
            &["EDSC_DOCS_PUBLISH_URL"],
            &["EDSC_DOCS_API_TOKEN"],
            None,
        ),
    ];

    let mut blockers = Vec::new();
    let mut warnings = Vec::new();
    if !perfection.passes_perfection_test {
        blockers.push("EDL failed the structural design checklist (perfection gauntlet).".to_string());
    }
    if !oidc_secret_configured {
        blockers.push("Missing EDSC_OIDC_SECRET (run `edsc bootstrap` or pass --oidc-secret).".to_string());
    }
    if !founder_key_configured {
        blockers.push("Missing steward verifying keys (`EDSC_STEWARD_KEYS=seat=<64 hex chars>`).".to_string());
    }
    if ai_actors_ready < ai_actors_total {
        let missing_list: Vec<String> = actor_readiness
            .iter()
            .filter(|a| !a.ready)
            .map(|a| format!("*{} ({})", a.actor_name, a.driver))
            .collect();
        blockers.push(format!(
            "{} / {} AI actors lack live credentials or CLI harness ({}). Set EDSC_*_API_KEY / EDSC_LLM_API_KEY or EDSC_ENABLE_CLI_AGENTS=1.",
            ai_actors_total - ai_actors_ready,
            ai_actors_total,
            missing_list.join(", ")
        ));
    }
    if !saas_bridges
        .iter()
        .any(|b| b.service == "coolify" && b.auth_configured)
    {
        warnings.push("EDSC_COOLIFY_API_TOKEN unset: deployments will queue without Coolify bearer auth.".to_string());
    }
    if !saas_bridges
        .iter()
        .any(|b| (b.service == "stripe" || b.service == "lago") && b.auth_configured)
    {
        warnings.push("Neither EDSC_STRIPE_API_KEY nor EDSC_LAGO_API_KEY is set: subscription billing egress disabled.".to_string());
    }
    if !saas_bridges
        .iter()
        .any(|b| b.service == "treasury" && b.endpoint_configured && b.auth_configured)
    {
        warnings.push("EDSC_TREASURY_PAYOUT_URL / EDSC_TREASURY_API_KEY unset: live contractor/vendor payouts stay internal-only.".to_string());
    }
    if !internal_mesh_key_configured {
        warnings.push("EDSC_INTERNAL_MESH_KEY unset: /api/v1/tokens/inject will only accept JWT with topology role.".to_string());
    }

    let ready_for_unattended_live = blockers.is_empty();

    Ok(LivePreflightReport {
        enterprise_name: ast.name,
        perfection_passed: perfection.passes_perfection_test,
        achieved_nines: perfection.achieved_nines,
        initial_capital_usd,
        treasury_balance_usd,
        treasury_floor_usd,
        oidc_secret_configured,
        founder_key_configured,
        internal_mesh_key_configured,
        cli_agents_enabled,
        cli_fallback_provider,
        oauth_sessions_detected,
        require_live_ai,
        max_single_payout_usd,
        ai_actors_total,
        ai_actors_ready,
        actor_readiness,
        installed_cli_tools,
        installed_host_bins,
        saas_bridges,
        blockers,
        warnings,
        ready_for_unattended_live,
    })
}

mod cmd_compiler;
mod cmd_gauntlet;
mod cmd_ops;
mod cmd_runtime;
mod lsp;
pub mod workflow_evolution;

use clap::{Parser, Subcommand};
use edl_ast::EnterpriseAst;
use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::RwLock;

pub(crate) static RUNNING: AtomicBool = AtomicBool::new(true);

#[cfg(windows)]
pub(crate) extern "system" fn ctrl_handler(_: u32) -> i32 {
    RUNNING.store(false, std::sync::atomic::Ordering::SeqCst);
    1
}

#[cfg(windows)]
extern "system" {
    pub(crate) fn SetConsoleCtrlHandler(handler: Option<extern "system" fn(u32) -> i32>, add: i32) -> i32;
}

#[derive(Parser, Debug)]
#[command(
    name = "edsc",
    author = "Principal Systems Architect",
    version = "1.0",
    about = "Enterprise Design Studio & Runtime Microkernel CLI"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
pub(crate) enum Commands {
    /// Statically verify an EDL source file using the multi-pass verifier (conservations, typestate, circuit & compliance rules)
    Check {
        /// Path to the .edl file
        file: PathBuf,
    },
    /// Lower EDL to flattened Petri Net IR and serialize to target/enterprise.ir.json
    Build {
        /// Path to the .edl file
        file: PathBuf,
        /// Optional output path (defaults to target/enterprise.ir.json)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Run high-throughput Monte Carlo simulation across parallel timelines
    Sim {
        /// Path to the .edl file
        file: PathBuf,
        /// Number of simulation runs / timelines (default: 10000)
        #[arg(short, long, default_value_t = 10000)]
        runs: usize,
        /// Duration of each timeline in simulated days (default: 30)
        #[arg(short, long, default_value_t = 30.0)]
        days: f64,
    },
    /// Generate a structured financial and workforce report from the EDL model (not a regulatory filing)
    Report {
        /// Path to the .edl file
        file: PathBuf,
    },
    /// Run live autonomous enterprise cycles via LiveCloudKernel with WAL and Merkle checkpointing
    Run {
        /// Path to the .edl file
        file: PathBuf,
        /// Number of autonomous dispatch cycles to execute (default: 100)
        #[arg(short, long, default_value_t = 100)]
        cycles: usize,
        /// Deprecated: legacy unhardened daemon mode is retired; use `edsc daemon` instead
        #[arg(long, default_value_t = false)]
        daemon: bool,
        /// Start embedded HTTP REST & JSON-RPC enterprise server
        #[arg(long, default_value_t = false)]
        server: bool,
        /// Port to bind the HTTP server on (default: 8080)
        #[arg(long, default_value_t = 8080)]
        port: u16,
        /// Milliseconds to sleep between daemon autonomous cycles (default: 500)
        #[arg(long, default_value_t = 500)]
        tick_ms: u64,
        /// Checkpoint interval in cycles (default: 50)
        #[arg(long, default_value_t = 50)]
        checkpoint_interval: usize,
        /// Directory to store Merkle state checkpoints (default: "checkpoints")
        #[arg(long, default_value = "checkpoints")]
        checkpoint_dir: PathBuf,
        /// Stream line-delimited NDJSON events to stdout
        #[arg(long, default_value_t = false)]
        stream_json: bool,
        /// Require cryptographic Ed25519 signatures for all L10/Steward transitions (fails autonomous firing)
        #[arg(long, default_value_t = false)]
        strict_stewards: bool,
    },
    /// Launch the headless Enterprise Control Plane & Integration Gateway Daemon
    #[command(alias = "studio")]
    Daemon {
        /// Path to the .edl file
        file: PathBuf,
        /// Port to bind the HTTP REST & Gateway server on (default: 8080)
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
        /// Cluster Identifier for distributed high-availability consensus
        #[arg(long, default_value = "autol-cluster-primary")]
        cluster_id: String,
        /// Unique Node Identifier in the Raft consensus group
        #[arg(long, default_value = "node-1")]
        node_id: String,
        /// Peer node addresses for distributed quorum replication
        #[arg(long)]
        peers: Vec<String>,
        /// Primary tenant namespace
        #[arg(long, default_value = "default")]
        tenant_id: String,
        /// KMS provider type: "local" (EDSC_KMS_KEK_HEX), "vault", "aws", "gcp", or "azure"
        #[arg(long)]
        kms_provider: Option<String>,
        /// Master KMS Key Encryption Key ID
        #[arg(long)]
        kms_key_id: Option<String>,
        /// OIDC shared secret for HMAC JWT token validation
        #[arg(long)]
        oidc_secret: Option<String>,
        /// Persistent data directory for WAL, Merkle checkpoints, LSM storage, and outbox
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Enable strict unattended production mode (mandatory JWT, strict HMAC/timestamp, SSRF DNS pinning)
        #[arg(long, default_value_t = false)]
        production: bool,
        /// Milliseconds between autonomous supervisor cycles (default: 500)
        #[arg(long, default_value_t = 500)]
        tick_ms: u64,
        /// Optional .env file path to load before initializing daemon security & LLM credentials
        #[arg(long)]
        env_file: Option<PathBuf>,
        /// Fail AI actor tasks instead of local sandbox fallback when no live LLM key / CLI agent is configured
        #[arg(long, default_value_t = false)]
        require_live_ai: bool,
        /// Optional path to upstream MCP configurations JSON file (or EDSC_MCP_UPSTREAMS)
        #[arg(long)]
        upstreams: Option<PathBuf>,
    },
    /// Generate cryptographic prerequisites (Ed25519 founder keys, OIDC secret, webhook HMACs, JWT, and live.env)
    Bootstrap {
        /// Path to the .edl file
        file: PathBuf,
        /// Output directory for daemon state and generated credentials (default: data/live)
        #[arg(long, default_value = "data/live")]
        data_dir: PathBuf,
        /// Subject identifier for the generated Founder/Admin JWT
        #[arg(long, default_value = "founder-steward")]
        founder_sub: String,
        /// Overwrite existing founder keys and live.env if present
        #[arg(long, default_value_t = false)]
        force: bool,
    },
    /// Verify compile-time proofs, cryptographic keys, AI credentials, and SaaS bridge readiness before live launch
    Preflight {
        /// Path to the .edl file
        file: PathBuf,
        /// Optional data directory containing live.env and generated keys
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Optional .env file path to inspect before validating environment
        #[arg(long)]
        env_file: Option<PathBuf>,
        /// Emit JSON preflight report
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Exit with non-zero status if any live prerequisite blocker remains
        #[arg(long, default_value_t = false)]
        strict: bool,
    },
    /// Format EDL source files deterministically
    Fmt {
        /// Paths to .edl files to format
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Check if files are formatted without writing to disk
        #[arg(long, default_value_t = false)]
        check: bool,
    },
    /// Launch the Language Server Protocol (LSP) daemon over stdio
    Lsp,
    /// [prototype] Run the in-process simulated fault-injection gauntlet with a history checker (not a multi-node Jepsen test)
    Chaos {
        /// Number of nodes in the simulated cluster
        #[arg(short, long, default_value_t = 3)]
        nodes: usize,
        /// Total simulation ticks
        #[arg(short, long, default_value_t = 20)]
        ticks: u64,
        /// Partition duration in ticks
        #[arg(long, default_value_t = 5)]
        partition_duration: u64,
    },
    /// Send simulated Stripe test-mode webhooks (livemode=false) to a running gateway.
    /// Simulated revenue exercises the economic loop but never counts toward self-sustainability.
    SimulatePayments {
        /// Gateway base URL (plain HTTP), e.g. http://127.0.0.1:8080
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        gateway: String,
        /// Stripe webhook secret; defaults to EDSC_WEBHOOK_SECRET_STRIPE
        #[arg(long)]
        secret: Option<String>,
        #[arg(long, default_value_t = 10)]
        customers: u32,
        #[arg(long, default_value_t = 1)]
        cycles: u32,
        /// Plan price per billing cycle in cents
        #[arg(long, default_value_t = 4_900)]
        plan_cents: i64,
        /// Payment failure probability in basis points (500 = 5%)
        #[arg(long, default_value_t = 500)]
        failure_bps: u32,
        /// Dispute probability in basis points for paid invoices
        #[arg(long, default_value_t = 100)]
        dispute_bps: u32,
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Print the events instead of sending them
        #[arg(long)]
        dry_run: bool,
    },
    /// Run a black-box high-fidelity staging simulation against a real `--production` daemon process
    /// and external fault-injecting SaaS world server (never books live revenue).
    SimWorld {
        /// Path to the .edl file
        #[arg(default_value = "examples/autosaas_micro_1k.edl")]
        file: PathBuf,
        /// Simulated customer count for Stripe cohorts
        #[arg(long, default_value_t = 4)]
        customers: u32,
        /// Number of billing cycles
        #[arg(long, default_value_t = 1)]
        cycles: u32,
        /// Number of HubSpot lead webhooks
        #[arg(long, default_value_t = 3)]
        leads: u32,
        /// Number of Chatwoot support tickets
        #[arg(long, default_value_t = 3)]
        tickets: u32,
        /// Inject a transient 503 outage every N-th outbound SaaS request (0 disables)
        #[arg(long, default_value_t = 3)]
        saas_chaos_every_n: u32,
        /// Events synthesized per arbitrary declared intake @ingress route or unrouted entry queue
        #[arg(long, default_value_t = 2)]
        events_per_route: u32,
        /// Kill (SIGKILL) and crash-recover the daemon mid-run
        #[arg(long, default_value_t = true)]
        crash_and_recover: bool,
        /// Use configured live headless CLI agents instead of the sandboxed worker shim
        #[arg(long)]
        use_live_cli: bool,
        /// Deterministic simulation seed
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Isolated temporary root directory for the run
        #[arg(long)]
        work_root: Option<PathBuf>,
    },
    /// Steward repair of a WAL with mid-file damage: quarantines the original as
    /// `kernel.wal.corrupt-N`, keeps every valid record and drops malformed lines. Run only on
    /// a stopped daemon; dropped lines are listed so the decision is auditable.
    WalRepair {
        /// Daemon data directory containing kernel.wal
        #[arg(long, default_value = "data/live")]
        data_dir: PathBuf,
        /// Report what would change without touching any file
        #[arg(long)]
        dry_run: bool,
    },
    /// Generate a SOC 2 evidence summary (auditor input, not an attestation) and WORM proof
    Audit {
        /// Path to the .edl file
        file: PathBuf,
        /// Output path for the SOC 2 compliance JSON report (default: target/soc2_report.json)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate an EU AI Act evidence pack (technical documentation, record keeping, oversight)
    /// from the design and the kernel journal. Evidence for an assessment, not an assessment.
    AiAct {
        /// Path to the .edl file
        file: PathBuf,
        /// Daemon data directory containing kernel.wal
        #[arg(long, default_value = "data/live")]
        data_dir: PathBuf,
        /// Output path (default: target/ai_act_evidence.json)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate a unified multi-framework Proof-Carrying Compliance pack (OSCAL SSP, control
    /// matrix, draft policies, EU AI Act Annex IV model cards, GDPR RoPA/DPIA, verify_audit.sh).
    CompliancePack {
        /// Path to the .edl file
        file: PathBuf,
        /// Optional daemon data directory containing kernel.wal / evolution_trials.jsonl
        #[arg(long)]
        data_dir: Option<PathBuf>,
        /// Output directory for generated artifacts
        #[arg(short, long, default_value = "target/compliance_pack")]
        out: PathBuf,
    },
    /// Verify a generated compliance pack (SHA-256 manifest + pure-Rust Ed25519 signature)
    VerifyPack {
        /// Directory containing pack.manifest.json and pack.sig.json
        dir: PathBuf,
        /// Optional pinned 64-hex Ed25519 public key the pack must be signed by
        #[arg(long)]
        expected_pubkey: Option<String>,
        /// Allow unsigned sha256-unsigned packs (for local dry runs only)
        #[arg(long)]
        allow_unsigned: bool,
    },
    /// Run deterministic, fail-closed host & deployment compliance audit (SOC 2 / ISO 27001)
    HostAudit {
        /// Optional docker-compose YAML file to check for :latest tags and non-loopback ports
        #[arg(long)]
        compose: Option<PathBuf>,
        /// Optional Dockerfile to check for non-root USER and pinned ARG versions
        #[arg(long)]
        dockerfile: Option<PathBuf>,
        /// Daemon data directory containing worm_audit.jsonl and vendor_compliance.json
        #[arg(long, default_value = "data")]
        data_dir: PathBuf,
        /// Optional explicit path to vendor_compliance.json
        #[arg(long)]
        vendor_registry: Option<PathBuf>,
        /// Optional backup freshness marker file
        #[arg(long)]
        backup_marker: Option<PathBuf>,
        /// Maximum allowed age in hours for backup_marker (default: 24)
        #[arg(long, default_value_t = 24)]
        max_backup_age_hours: u64,
    },
    /// Transpile EDL enterprise topology to Python and TypeScript SDK bindings
    Sdk {
        /// Path to the .edl file
        file: PathBuf,
        /// Target language: "python" or "typescript"
        #[arg(short, long, default_value = "python")]
        lang: String,
        /// Output file path (optional, prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Launch the Model Context Protocol (MCP) JSON-RPC 2.0 gateway daemon over stdio
    Mcp {
        /// Path to the .edl file
        file: PathBuf,
        /// Optional path to upstream MCP configurations JSON file (aggregates downstream MCP servers)
        #[arg(short, long)]
        upstreams: Option<PathBuf>,
        /// Optional persistent data directory (opens WAL kernel + KMS ConnectorVault)
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
    /// Manage persistent agent workspaces and sandboxed directories
    Workspace {
        /// Path to the .edl file
        file: PathBuf,
        /// Action: "list", "provision", "cleanup", or "snapshot"
        #[arg(long, default_value = "list")]
        action: String,
        /// Target actor role name
        #[arg(short, long)]
        actor: Option<String>,
        /// Worker ID (default: 1)
        #[arg(short, long, default_value_t = 1)]
        worker_id: u32,
    },
    /// Cryptographically sign a human steward decision card with Ed25519 for dual-control ratification
    SignDecision {
        /// Path to the decision card JSON file
        card_file: PathBuf,
        /// Path to the 32-byte Ed25519 steward private key file (or 64-char hex string)
        #[arg(short, long)]
        key_file: PathBuf,
        /// Optional target transition ID (defaults to 0)
        #[arg(short, long, default_value_t = 0)]
        transition_id: u32,
        /// Optional output path to write the signed payload (defaults to stdout)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Export cloud infrastructure telemetry configurations (Grafana dashboards, Prometheus metrics)
    Telemetry {
        /// Path to the .edl file
        file: PathBuf,
        /// Target format: "grafana", "prometheus", or "manifest"
        #[arg(short, long, default_value = "grafana")]
        format: String,
        /// Output file path (optional, prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
    /// Generate Kubernetes CRD/StatefulSet manifests or apply them to a live Kubernetes cluster
    Operator {
        /// Path to the .edl file
        file: PathBuf,
        /// Output file path (optional, prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Reconcile and apply ConfigMap, Services, and StatefulSet to the live Kubernetes API
        #[arg(long)]
        apply: bool,
        /// Target Kubernetes namespace (overrides EDSC_K8S_NAMESPACE / ServiceAccount namespace)
        #[arg(long)]
        namespace: Option<String>,
        /// Desired Raft consensus replica count when applying
        #[arg(long, default_value_t = 3)]
        replicas: u32,
        /// Container image to deploy when applying
        #[arg(long)]
        image: Option<String>,
    },
    /// Display full organizational hierarchy, departments, teams, reporting lines, scopes, and self-evolution targets
    Hierarchy {
        /// Path to the .edl file
        file: PathBuf,
        /// Output format: "tree", "table", or "json"
        #[arg(short, long, default_value = "tree")]
        format: String,
    },
    /// Inspect standardized enterprise task queues, difficulty bands, and SLA countdowns
    Tasks {
        /// Path to the .edl file
        file: PathBuf,
        /// Filter by domain (optional)
        #[arg(long)]
        domain: Option<String>,
    },
    /// Inspect autonomous agent workforce 3D competency tensor and promotion readiness
    Competency {
        /// Path to the .edl file
        file: PathBuf,
        /// Target actor role (optional)
        #[arg(short, long)]
        actor: Option<String>,
    },
    /// Synchronize enterprise organization, teams, and bot accounts with Gitea
    GiteaSync {
        /// Path to the .edl file
        file: PathBuf,
        /// Gitea API Base URL (default: http://localhost:3000)
        #[arg(long, default_value = "http://localhost:3000")]
        gitea_url: String,
        /// Admin API token for Gitea authentication
        #[arg(long)]
        admin_token: Option<String>,
        /// Perform dry-run planning without executing network mutations
        #[arg(long, default_value_t = false)]
        dry_run: bool,
    },
    /// Run the structural design checklist (heuristic phases over the AST/IR; not a formal proof)
    PerfectionTest {
        /// Path to the .edl file
        file: PathBuf,
        /// Number of simulated adversarial timelines (default: 100000)
        #[arg(short, long, default_value_t = 100000)]
        timelines: u64,
        /// Emit JSON format report
        #[arg(long, default_value_t = false)]
        json: bool,
        /// Execute and enlist the 200 Worst-to-Worst Adversarial Scenarios
        #[arg(long, default_value_t = false)]
        scenarios_200: bool,
        /// Run the 100 hostile-actor scenario checklist (heuristic)
        #[arg(long, default_value_t = false)]
        rogue_100: bool,
        /// Execute and enlist the 50 Extreme Scenario Families
        #[arg(long, default_value_t = false)]
        extreme_50: bool,
        /// Execute and enlist the 100 Zero-Assumption Brutal Failure Scenarios (stripping all goodness assumptions)
        #[arg(long, default_value_t = false)]
        zero_assumption: bool,
        /// Execute the Compounding Wrongs Cascade simulation (all things failing concurrently across all steps)
        #[arg(long, default_value_t = false)]
        compounding_wrongs: bool,
        /// Execute and enlist the 200 Software Engineering & R&D Adversarial Scenarios
        #[arg(long, default_value_t = false)]
        swe_200: bool,
        /// Execute and enlist the 200 Guaranteed Failure Tests (Physical, Legal, Kernel, Quorum, & Relativistic Limits)
        #[arg(long, default_value_t = false)]
        guaranteed_failures: bool,
        /// Execute and enlist the 100 Brutal Adversarial Financial & RevOps Scenarios
        #[arg(long, default_value_t = false)]
        finance_revops: bool,
    },
    /// Compile, formally prove, and seal a VerifiedEnterpriseBundle (.bundle.json) from an EDL design
    BuildBundle {
        /// Path to the .edl design file
        file: PathBuf,
        /// Output path for the compiled VerifiedEnterpriseBundle (defaults to target/enterprise.bundle.json)
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Optional Ed25519 private key file (or 64-char hex seed) to sign the compiled bundle
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Key ID recorded in signer_key_id when --sign-key is provided
        #[arg(long, default_value = "designer-steward")]
        key_id: String,
        /// Enforce the full structural design checklist regardless of governance entities
        #[arg(long, default_value_t = false)]
        strict_perfection: bool,
    },
    /// Launch the Pure Designer MCP JSON-RPC 2.0 server over stdio
    DesignerMcp {
        /// Optional default .edl design file loaded into Designer workspace context
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Optional Ed25519 private key file (or 64-char hex seed) to sign compiled bundles
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Key ID recorded in signer_key_id when --sign-key is provided
        #[arg(long, default_value = "designer-steward")]
        key_id: String,
    },
    /// List all built-in starter enterprise blueprints as JSON
    Blueprints,
    /// Scaffold a verified starter enterprise (.edl, lazy mcp_upstreams.json, .env.connectors.example)
    Init {
        /// PascalCase enterprise name (e.g. AcmeAutonomousCorp)
        name: String,
        /// Blueprint/preset: "foundry_funnel", "universal_coldstart", "support_pod", "lead_agency", "micro_saas", "content_desk", "saas", "ecommerce", "agency", or "custom"
        #[arg(long, default_value = "saas")]
        preset: String,
        /// Output layout: "flat" (writes directly to --output-dir) or "autol" (isolates inside <output-dir>/.autol/)
        #[arg(long, default_value = "flat")]
        layout: String,
        /// Ledger currency unit (e.g. USD, EUR, CRD)
        #[arg(long, default_value = "USD")]
        currency: String,
        /// Initial operating capital
        #[arg(long, default_value_t = 25_000)]
        capital: i64,
        /// Minimum floor balance
        #[arg(long, default_value_t = 5_000)]
        floor: i64,
        /// Output directory (defaults to current directory)
        #[arg(short, long, default_value = ".")]
        output_dir: PathBuf,
        /// Add custom @ingress routes (`tool:event` or `tool:event->Entity<STATE>`)
        #[arg(long)]
        ingress: Vec<String>,
        /// Add custom @egress actions (`tool:action` or `Entity<STATE>:tool:action`)
        #[arg(long)]
        egress: Vec<String>,
    },
    /// Launch unified Agent MCP server over stdio (scaffold, connect unlimited connectors/MCPs, sandbox replay; add --pure-designer for untrusted chat sessions)
    AgentMcp {
        /// Optional default .edl design file loaded into Designer workspace context
        #[arg(short, long)]
        file: Option<PathBuf>,
        /// Optional Ed25519 private key file (or 64-char hex seed) to sign compiled bundles
        #[arg(long)]
        sign_key: Option<PathBuf>,
        /// Key ID recorded in signer_key_id when --sign-key is provided
        #[arg(long, default_value = "designer-steward")]
        key_id: String,
        /// Restrict MCP surface strictly to pure design/simulation tools (blocks sim-world subprocesses, bootstrap keygen, and vault provisioning)
        #[arg(long, default_value_t = false)]
        pure_designer: bool,
    },
    /// Safely preview (dry-run) or apply (--apply) pure-designer MCP config into IDE project files with .bak backup
    Connect {
        /// Comma-separated target(s): cursor, claude, gemini, antigravity, codex, or all
        #[arg(long, default_value = "cursor,claude")]
        target: String,
        /// Project root directory (writes project-local config only; never touches global home configs)
        #[arg(long, default_value = ".")]
        project_root: PathBuf,
        /// Command binary written into MCP config
        #[arg(long, default_value = "edsc")]
        command: String,
        /// MCP server key name
        #[arg(long, default_value = "autol-designer")]
        name: String,
        /// Apply changes atomically with .bak backup (omitting runs dry-run preview only)
        #[arg(long, default_value_t = false)]
        apply: bool,
    },
    /// Start a detached local `edsc daemon` owning <data-dir>/instance.lock and writing <data-dir>/daemon.log
    Up {
        /// Path to the .edl enterprise design file
        file: PathBuf,
        /// Durable state/lock/log directory
        #[arg(long, default_value = ".autol/state")]
        data_dir: PathBuf,
        /// Loopback HTTP port
        #[arg(short, long, default_value_t = 8080)]
        port: u16,
        /// Enable strict production controls
        #[arg(long, default_value_t = false)]
        production: bool,
        /// Optional .env file passed through to daemon
        #[arg(long)]
        env_file: Option<PathBuf>,
        /// Optional mcp_upstreams.json file passed through to daemon
        #[arg(long)]
        upstreams: Option<PathBuf>,
        /// Optional KMS provider passed through to daemon
        #[arg(long)]
        kms_provider: Option<String>,
        /// Seconds to wait for /healthz readiness
        #[arg(long, default_value_t = 20)]
        timeout_sec: u64,
    },
    /// Inspect status, OS lock ownership, and /healthz + /readyz for a local daemon
    Status {
        /// Durable state/lock/log directory
        #[arg(long, default_value = ".autol/state")]
        data_dir: PathBuf,
    },
    /// Stop a detached local daemon registered in <data-dir>/daemon.json and wait for lock release
    Down {
        /// Durable state/lock/log directory
        #[arg(long, default_value = ".autol/state")]
        data_dir: PathBuf,
        /// Seconds to wait for OS lock release
        #[arg(long, default_value_t = 10)]
        timeout_sec: u64,
    },
    /// Emit a shareable, secret-free Proof Card (JSON or Markdown) from deterministic sandbox replay
    ProofCard {
        /// Path to the .edl enterprise design file
        file: PathBuf,
        /// Output format: "markdown" or "json"
        #[arg(long, default_value = "markdown")]
        format: String,
        /// Optional output file path (e.g. .autol/proof/proof_card.md)
        #[arg(short, long)]
        out: Option<PathBuf>,
        /// Monte Carlo runs
        #[arg(long, default_value_t = 50)]
        runs: usize,
        /// Simulation horizon in simulated days
        #[arg(long, default_value_t = 30.0)]
        horizon: f64,
        /// Deterministic seed
        #[arg(long, default_value_t = 42)]
        seed: u64,
        /// Mock ingress events injected into entry queue(s)
        #[arg(long, default_value_t = 2)]
        mock_events: u64,
    },
    /// Search, inspect, provision, and convert connectors from an external catalog (EDSC_CONNECTORS_CATALOG) to EDL
    Connectors {
        /// Keyword search across connector IDs, names, categories, and actions
        #[arg(short, long)]
        search: Option<String>,
        /// Inspect full details (or emit verified .edl with --edl) for a single connector ID
        #[arg(short, long)]
        tool: Option<String>,
        /// Emit a compiled standalone .edl module when used with --tool
        #[arg(long, default_value_t = false)]
        edl: bool,
        /// Convert and verify EVERY connector in the catalog into `<DIR>/<id>.edl`
        #[arg(long)]
        export_all_edl: Option<PathBuf>,
        /// Maximum matching connectors to print
        #[arg(short, long, default_value_t = 20)]
        limit: usize,
        /// Show masked non-secret status of provisioned KMS vault bindings
        #[arg(long, default_value_t = false)]
        vault_status: bool,
        /// Provision a connector autonomously from JSON (`mode`: connect_auto, dcr_rfc7591, webhook_auto, root_anchor, self_hosted, register_oauth_broker, oauth_pkce_start, aws_sts_assume_role, browser_copilot_start, credentials)
        #[arg(long)]
        provision_json: Option<String>,
        /// Print the optimal 0/1/2-click onboarding plan for a connector ID
        #[arg(long)]
        plan: Option<String>,
        /// Data directory storing encrypted connector_vault.edlk
        #[arg(long)]
        data_dir: Option<PathBuf>,
    },
}

pub(crate) fn load_and_verify(file: &Path) -> Result<(EnterpriseAst, CyberneticPetriNet), String> {
    let content = fs::read_to_string(file)
        .map_err(|e| format!("Failed to read {}: {}", file.display(), e))?;
    let ast = parse_edl(&content).map_err(|e| format!("Parser error: {}", e))?;

    if let Err(errors) = check_ast(&ast) {
        let mut err_msg = format!("Verification failed with {} error(s):\n", errors.len());
        for err in errors {
            err_msg.push_str(&format!("  {}\n", err));
        }
        return Err(err_msg);
    }

    let net = CyberneticPetriNet::link(&ast).map_err(|e| format!("Linker error: {}", e))?;
    Ok((ast, net))
}

pub(crate) fn print_json<T: serde::Serialize>(val: &T) {
    match serde_json::to_string_pretty(val) {
        Ok(s) => println!("{}", s),
        Err(e) => {
            eprintln!("JSON serialization error: {}", e);
            std::process::exit(1);
        }
    }
}

pub(crate) fn read_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|e| e.into_inner())
}

pub(crate) fn write_lock<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|e| e.into_inner())
}

fn main() {
    // The command tree and its handlers outgrow the 1 MB main-thread stack Windows gives debug
    // builds (clap derive frames are large), so the CLI runs on a thread with an explicit stack.
    let cli_thread = std::thread::Builder::new()
        .name("edsc".to_string())
        .stack_size(16 * 1024 * 1024)
        .spawn(run)
        .unwrap_or_else(|e| {
            eprintln!("failed to start the edsc thread: {e}");
            std::process::exit(1);
        });
    if cli_thread.join().is_err() {
        std::process::exit(101);
    }
}

fn run() {
    let cli = Cli::parse();
    let mut cmd = cli.command;

    for handler in [
        cmd_compiler::handle_compiler_cmd,
        cmd_runtime::handle_runtime_cmd,
        cmd_ops::handle_ops_cmd,
        cmd_gauntlet::handle_gauntlet_cmd,
    ] {
        match handler(cmd) {
            None => return,
            Some(remaining) => cmd = remaining,
        }
    }
}

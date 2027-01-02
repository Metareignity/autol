# Contributor & Agent Guidance for AutoL (`edsc`)

This document defines the architectural standards, crate responsibilities, coding conventions, and verification workflows for human engineers and AI coding agents working on the AutoL (`edsc`) codebase.

---

## 1. Project Identity & Directive

**AutoL (`edsc`)** is an autonomous, high-assurance Enterprise Design Language (EDL) compiler, Colored Timed Stochastic Petri Net (CTSPN) simulation microkernel, and enterprise integration gateway written in Rust.

### System Directives
* **Strictly Headless:** AutoL is 100% headless. There is **zero frontend, zero HTML, zero CSS, and zero UI** in this repository. All interactions occur via the CLI (`edsc`) or the headless REST/JSON Control Plane daemon.
* **Deterministic Core:** The Petri Net engine and compiler pipeline must remain mathematically deterministic. All side effects (network I/O, disk persistence, system clock) are isolated at the outer gateway and runtime layers.
* **Zero Stubs Policy:** Never write `todo!()`, `unimplemented!()`, or dummy mock stubs in production paths. Every crate, struct, and function must be fully implemented, tested, and compilable.

---

## 2. Foundational Architecture Patterns (Inspirations)

All future development must strictly adhere to the patterns synthesized from three reference architectures:

### 1. The AWS Cedar Pattern (`cedar-policy/cedar`)
* **Typed Error Hierarchies:** Never return raw `Result<T, String>` or untyped errors across crate boundaries. Every crate defines domain errors using `thiserror` (e.g., `ParseError`, `CompileError`, `LinkerError`, `WasmGuardError`, `DriverError`, `RuntimeError`, `GatewayError`).
* **Complete Debuggability:** Every public struct and enum must derive or implement `Debug` (enforced by `missing_debug_implementations = "warn"`).
* **Uncompromising Safety:** Workspace lints enforce `#![forbid(unsafe_code)]`. Every crate inherits root workspace lints via `[lints] workspace = true`.

### 2. The Temporal Core Pattern (`temporalio/sdk-rust`)
* **State Machine Replay Purity:** The Petri Net kernel (`edl-kernel`) and live supervisor (`edl-runtime`) advance exclusively through explicit inputs (token injections, firing events, or recorded WAL records).
* **Zero Core Side Effects:** No direct calls to `std::time::SystemTime::now()` or unseeded randomness inside the core execution loop. All clocks and RNG seeds must be injected via context.
* **Bit-for-Bit Determinism:** Replaying an event history against an initial Petri Net marking must yield an identical state root hash, place balances, and register values across runs (verified via `deterministic_replay_tests.rs`).

### 3. The Datadog Vector Pattern (`vectordotdev/vector`)
* **Untrusted Membrane Ingress:** All external payloads (webhooks, MCP requests, external state claims) must enter through `Untrusted<T>` in `edl-gateway` and pass rigorous sanitization.
* **Idempotency WAL:** Every inbound event must pass through an append-only `IdempotencyLedger` before mutating state to guarantee deduplication across process crashes and restarts.
* **Pipeline Decoupling:** Core engine logic is decoupled from transport protocols (`axum`, `tokio`, HTTP, JSON-RPC). Sockets and listeners are confined strictly to Layer 4 (`edsc-cli`).

---

## 3. Workspace Crate Architecture & Layering

AutoL is organized as a Cargo workspace with 26 modular crates across 5 strictly layered tiers. Dependencies must flow **inward** (`dep_layer <= crate_layer`; zero outward dependencies `dep_layer > crate_layer`, zero L2→L3 exceptions). Circular dependencies are strictly forbidden and enforced mechanically by `edsc-cli/tests/architecture_boundary_tests.rs`.

```
Layer 4: Composition Root & Cloud Orchestration
├── edsc-cli                  # Binary executable, CLI subcommands, Headless async REST daemon, live K8s client, Raft driver, DI root (KmsEnvelopeSealer)
└── edsc-operator             # CRD types, multi-node StatefulSet/Service manifest generator, reconciler (applied live by edsc-cli)

Layer 3: Enterprise Gateway, Zero-Trust Ports & Compliance
├── edl-gateway               # Webhook membrane (HMAC, sanitization), Idempotency WAL, worker MCP
├── edl-auth                  # JWT validation (HS256/EdDSA/RS256 via RustCrypto `rsa`), JWKS key set, RBAC
├── edl-kms                   # ChaCha20-Poly1305 envelope encryption (RustCrypto), local/cloud KEK providers, sealed footers
├── edl-compliance            # Hash-chained WORM journal, Ed25519 signatures, SOC 2 evidence summary (not an attestation)
├── edl-proto                 # Protobuf definitions (edsc.v1), gRPC framing, VerifiedEnterpriseBundle deploy wire
├── edl-telemetry             # Metrics collection, OpenTelemetry traces (OTLP/W3C), PROV-DM audit logs
└── edl-drivers               # External/host adapters only: CLI pool, installer, LLM Decision transport, Raw LLM, discovery, TargetResolver, MCP payload builder

Layer 2: Distributed Supervision, Durability & Chaos (Pure Execution Plane)
├── edl-runtime               # Live engine supervisor, multi-tenant isolation, VerifiedEnterpriseBundle verifier/applier
├── edl-storage               # LSM-Tree engine (MemTable, BloomFilter, streaming k-way compactor, `EnvelopeSealer` DIP port)
├── edl-raft                  # Raft consensus state machine driving AsyncRaftCluster kernel WAL & snapshot replication
├── edl-chaos                 # Fault injection and linearizability checker validating simulated and multi-node failover
└── edl-wasm-guard            # Fuel-metered Wasmtime module enforcing ledger floor and separation-of-duty checks

Layer 1: Designer Compiler Plane, Assurance Primitives & Deterministic Engine
├── edl-designer              # Pure Designer compiler, typed mutation + graft (one proof path), simulator, Designer MCP
├── edl-kernel                # CTSPN execution microkernel, flat Arena vectors, marking transitions, 2PL escrow (zero wall-clock calls)
├── edl-assurance             # Pure verification types & gates: `Untrusted<T>`, `HumanDecisionCard`, `ExecutionProof`, `CodeEleganceSieve`, `MutationSieveEngine`
├── edl-controllers           # Industrial closed-loop flow regulators (PID, Kelly, TokenBucket, AIMD, STL robustness)
├── edl-proof                 # Model checking only: TLA+ text generator, bounded BFS state-space checker
├── edl-judges                # Heuristic design judges (gauntlets); opt-in, never a compile gate
├── edl-linker                # Holon place fusion, cross-boundary port resolution, VerifiedEnterpriseBundle artifact
├── edl-checker               # 5-pass static type verification, interval arithmetic, conservation, axiomatic decoupling
└── edl-ir                    # Flat Petri Net intermediate representation

Layer 0: Pure Syntax, Formatting & Crypto Primitives
├── edl-ast                   # Abstract Syntax Tree types, linear resource definitions, AST pretty-printer
├── edl-parser                # Pest grammar specification and text tokenization
└── edl-crypto                # Shared RustCrypto wrappers (`sha256_bytes`, `sha256_hex`, `hmac_sha256`, `constant_time_eq`, `hex_encode`)
```

---

## 4. Mandatory Rules for Adding or Modifying Code

1. **Inward Dependency Rule:** Inner crates (`edl-ast`, `edl-parser`, `edl-crypto`, `edl-checker`, `edl-ir`, `edl-linker`, `edl-kernel`, `edl-assurance`) must **never** import external networking, HTTP, or async frameworks (`axum`, `tokio`, `reqwest`). All 26 crates must satisfy `dep_layer <= crate_layer` (enforced by `architecture_boundary_tests.rs`).
2. **Lint Inheritance:** Every crate `Cargo.toml` must include `[lints]\nworkspace = true`.
3. **PDB & Build Profile Safety:** Root `[profile.dev]` and `[profile.test]` must retain `debug = 1` to prevent MSVC PDB 2GB limits (`LNK1140`) and disk bloat.
4. **Arena-Indexed Indices:** Places, transitions, and registers are stored in flat `Vec` arenas and referenced by strongly typed IDs (`PlaceId(u32)`, `TransitionId(u32)`). Avoid graph pointer soup (`Rc<RefCell<Node>>`).
5. **No Sleeps in Async Tests:** Never use `tokio::time::sleep` in test code. Always synchronize using channels, `tokio::sync::Notify`, or atomic barriers.
6. **Zero Warnings Policy:** Every commit must compile cleanly with `cargo clippy --workspace --all-targets -- -D warnings` (tests included).

---

## 5. Standard Verification & Test Commands

Run these commands to validate changes:

```powershell
# 1. Fast workspace type-check
cargo check --workspace

# 2. Test a specific crate during development
cargo test -p edl-gateway
cargo test -p edsc-cli

# 3. Full workspace unit and integration test suite
cargo test --workspace

# 4. Mandatory linter and safety check (must pass with 0 warnings)
cargo clippy --workspace --all-targets -- -D warnings

# 5. Dependency vulnerability audit (justified exceptions in .cargo/audit.toml)
cargo audit

# 6. Build and verify the headless CLI binary
cargo build -p edsc-cli
.\target\debug\edsc.exe --help
```

---

## 6. Definition of Done (DoD)

Before submitting or completing any task, ensure:
1. `cargo check --workspace` passes without errors.
2. `cargo test --workspace` passes 100% of tests.
3. `cargo clippy --workspace --all-targets -- -D warnings` completes with zero warnings, and `cargo audit` reports no unexcepted advisories.
4. Crate boundary layering is preserved (no inward-to-outward dependency leaks).
5. All public domain errors are strongly typed via `thiserror`.
6. No HTML/CSS/UI assets or placeholder stubs were introduced.
7. Any state-mutating workflow preserves deterministic replay invariants.

---

## 7. Maturity Status (audited 2026-12-13)

Treat this table as ground truth when building on a crate.

| Status | Crates | Meaning |
|---|---|---|
| **Core (harden first)** | `edl-ast`, `edl-parser`, `edl-checker`, `edl-ir`, `edl-linker`, `edl-kernel`, `edl-runtime` | The product's moat. Deterministic replay and conservation must be bulletproof; prioritize property and fuzz tests here. |
| **Working, cloud & multi-node** | `edl-gateway`, `edl-auth`, `edl-kms`, `edl-storage`, `edl-drivers`, `edl-wasm-guard`, `edl-compliance`, `edl-telemetry`, `edl-proto`, `edl-raft`, `edsc-operator`, `edsc-cli` | Asynchronous Tokio/Axum/Reqwest control plane (`/healthz`, `/readyz`, `/metrics`, `/api/v1/cluster`), multi-node `AsyncRaftCluster` kernel WAL & snapshot replication, and live Kubernetes API reconciler (`edsc operator --apply`). Security-sensitive; changes need tests. |
| **Chaos & verification** | `edl-chaos` | Fault injection (`ChaosOrchestrator`) and `LinearizabilityChecker`, verified alongside multi-node Raft failover tests. |
| **Heuristic** | `edl-judges` (`perfection`, `rogue_100`, `swe_200`, ...) | Graph heuristics and scoring, not formal proofs. They run only when a caller asks (`edsc gauntlet`, `CompileOptions::require_byzantine_liveness`/`strict_full_perfection`) and never because of entity names. Model checking is `edl-proof`. |

### Known gaps
* **KMS providers:** `edl-kms` implements `LocalKekProvider` (`EDSC_KMS_KEK_HEX`), `VaultTransitKmsProvider`, `AwsKmsProvider`, `GcpKmsProvider`, and `AzureKvProvider`.
* **Replication, crash durability & node-local state (important):** Multi-node clusters replicate `LiveCloudKernel` `WalRecord` batches, `MerkleCheckpoint` snapshots, `SubjectVault`/records snapshots, and side-WAL lines (`idempotency.wal`, `anomalies.wal`, `outbox.wal`, `worm_audit.jsonl`) via `AsyncRaftCluster` (`edsc daemon --cluster-id ... --node-id ... --peers ...`), persist Raft hard state (`current_term`, `voted_for`, log, snapshot) atomically to `<data-dir>/raft_state.json`, fsync `idempotency.wal` / `outbox.wal` / `anomalies.wal` / kernel `wal.jsonl`, and surface WAL I/O errors as `503 WAL_DEGRADED` on `/readyz`. Standby followers transparently forward mutating HTTP `POST` requests to the elected leader when `EDSC_PEER_HTTP_URLS` (`node_id@http://host:port,...`) is configured (with loop-safe `x-autol-forwarded: 1`), returning `503 NOT_LEADER` only when unconfigured or unreachable. **Remaining node-local state: `workspaces/`, topology hot-swaps (`active_enterprise.edl`, `evolution_trials.jsonl`, `design_sync.json`), and stateful CLI auth directories (`/app/data/agent-auth`).** Single-node deployments with durable disk keep all state cohesive on one node; reserve multi-node failover for setups using stateless API keys and consolidated replication.
* **No SOC 2 attestation:** `edsc audit` emits an evidence summary for an auditor, nothing more.
* **Benchmark = five closures from ground truth:** `/api/v1/organism/benchmark` scores Economic, Operational, Human, Evolutionary and Safety closures from the kernel's vitals ledger (`edl-runtime/src/vitals.rs`, `sustainability.rs`). `self_sustaining: true` requires external revenue covering all burn over an observed window, zero unplanned human interventions and no ledger below its floor. Improve the organism, never the scoring code, to raise it.

### Ledger rules
* Every ledger or queue mutation goes through a `LiveCloudKernel` method that calls `journal()`. Never edit `PlaceKind` balances from outside the kernel: unjournaled changes are lost on crash recovery and invisible to the vitals ledger.
* Revenue is recognized only from external payment events (`record_revenue`); manual deposits are `CapitalSource::OwnerInjection`; metered costs use `charge_operating_cost`.
* Test-mode payments (Stripe `livemode: false`, `edsc simulate-payments`) book as `simulated_revenue` and never count toward `self_sustaining`; production gateways reject them unless `EDSC_ACCEPT_TEST_PAYMENTS=1`.
* The runtime names no parts (Stage 9, enforced by `edsc-cli/tests/no_parts_tests.rs`): no design state, ledger or actor name in runtime code. Ledgers are found by declared `role:` (`operating` receives revenue and fees and measures runway; `tax`, `escrow`, `sink`, `receivable`, `payable`, `reserve`); outbound actions are declared (`@egress #S<X> -> tool "action" { ... }`) and the checker refuses one the performer may not invoke (E1703); critical work needs the declared `critical_change` skill, never a title. Transports take apps, accounts and default recipients from environment wiring and refuse rather than invent them.
* Designs obey the circuit rules (checker pass 18, `edsc-cli/tests/circuit_rules_tests.rs`): every state has an exit or is declared `~fsm ... end: [..]`; no loop of automatic transitions; no burning ledger without inflow; no automatic transition spending above `dual_control_above`. Fix the design, never weaken the rule.
* AI agent capacity lives in `$AiCapacity_<provider>` ledgers (unit e.g. `CALLS`): consumed via `consume_resource`, refilled daily by `refill_ai_capacity`, and excluded from capital totals and conservation. Exhausted providers are skipped in favour of the fallback provider.

### Evolution rules
* Every change to the active topology opens an evolution trial (`edsc-cli/src/supervisor/evolution_trials.rs`, log: `<data-dir>/evolution_trials.jsonl`). After `EDSC_EVOLUTION_TRIAL_DAYS` (default 3) whole days on each side, the supervisor compares vitals: improvements are kept (`KeptProven`); regressions or no measurable gain are reverted to the previous topology (`Reverted`); too little data is kept as `KeptUnproven` after `EDSC_EVOLUTION_TRIAL_MAX_DAYS` (default 14).
* Code changes are trialled the same way. The deployed commit comes from `EDSC_DEPLOYED_COMMIT` / Coolify's `SOURCE_COMMIT`, or the newest finished Coolify deployment (polled every 5 min); the last seen commit persists in `evolution_trials.commit` so a self-deploy restart is still noticed. A failed code trial pins the Coolify app to the previous commit (`PATCH /applications/{uuid}` `git_commit_sha`), redeploys it, and escalates a `git revert` of the bad commit to `#DepartmentReport<AUTOL_CODE_ESCALATED>`. Without Coolify credentials the trial ends `RevertEscalated` and a human must revert.
* Do not bypass trials (e.g. by editing balances or the trial log). Propose changes that target the weakest benchmark closure so they can prove themselves.

### Design sync (GitOps)
* An external enterprise-design repository (configured via `EDSC_DESIGN_REPO_URL` and `EDSC_DESIGN_EDL_PATH`) serves as the single source of truth for the live topology. With `EDSC_DESIGN_SYNC=1`, the supervisor polls the design repo's `main` (every `EDSC_DESIGN_SYNC_INTERVAL_SEC`, default 300) and hot-swaps each new verified commit; the evolution trial then keeps or reverts it.
* Commits that fail to compile are recorded in `<data-dir>/design_sync.json` with the ruleset that refused them (`edl_checker::RULESET_VERSION`), not retried under it, and escalated to `#DepartmentReport<DESIGN_ESCALATED>`; trial reverts are escalated there too. After a compiler upgrade, earlier rejections are judged again. Change the design through design-repo PRs, not by editing `examples/` in core.
* Any change to the grammar or checker must bump `RULESET_VERSION` and its pinned fingerprint (`design_sync_tests::ruleset_version_is_pinned_to_the_rules`).
* Upgrade path: if the saved active design no longer verifies at boot, the daemon boots the design repo's newest commit, only if it verifies and has the same places and transitions (the journal replays onto it). The refused file is kept as `active_enterprise.pre-ruleset-<N>.edl`. Otherwise the daemon refuses to start and the deploy's health gate rolls back. Release order for a tightening: merge the design PR first, then the core release.

### Agent CLI rules
* Only CLI providers with `CliProviderKind::supports_headless()` (agy, claude, codex, opencode, custom) receive unattended work; interactive TUI modes would wait for a human. Add a provider to that list only after verifying its non-interactive invocation against the real CLI.
* Every CLI run is killed at `EDSC_CLI_TIMEOUT_SEC` (default 1200 s) and reported as a failed task (`DriverError::CliTimeout`).
* Agent processes never inherit control-plane secrets (`EDSC_*_SECRET`, `EDSC_*_API_KEY`, `EDSC_*_TOKEN`, mesh key, KMS KEK, webhook secrets); multi-model tools lose all vendor API keys when running on subscription logins.
* The container ships agy, `codex` and `claude`; Codex and Claude logins persist under `/app/data/agent-auth` (`CODEX_HOME`, `CLAUDE_CONFIG_DIR`). Claude runs `-p --permission-mode acceptEdits` unless `EDSC_CLAUDE_PERMISSION_MODE` overrides it.

### Security rules
* Never hand-roll cryptographic primitives. Use RustCrypto (`chacha20poly1305`, `hmac`, `sha2`, `rsa`, `subtle`) or `ed25519-dalek`.
* Mutating HTTP routes fail closed: require a valid JWT with the right RBAC role, or the internal mesh key.
* Servers without strict auth bind to `127.0.0.1` only. Strict (production) state never uses the built-in dev JWKS key.
* No default secrets in deployment manifests; require them to be set explicitly.

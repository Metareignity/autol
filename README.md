# AutoL (`edsc`)

**AutoL** is a headless, deterministic Enterprise Design Language (**EDL**) compiler, Colored Timed Stochastic Petri Net (**CTSPN**) simulation microkernel, and zero-trust enterprise integration gateway written in Rust.

Model an enterprise's ledgers, workflows, AI/human/machine actors, separation-of-duties rules, and external integrations in a single `.edl` file — then **statically verify it, simulate it, pack auditor evidence, and run it as a fail-closed headless daemon**.

- **Strictly headless:** Interact via the `edsc` CLI or REST/JSON and MCP control plane — zero HTML, CSS, or frontend UI in this repository.
- **Deterministic & safe:** Replay-pure state transitions (`edl-kernel`, `edl-runtime`), Arena-indexed Petri nets, and `#![forbid(unsafe_code)]` across all 23 non-FFI crates (only two scoped Windows `SetConsoleCtrlHandler` blocks exist in `edsc-cli`).
- **Split licensing:** OSI-approved **`Apache-2.0`** language/compiler core + Fair Source **`FSL-1.1-Apache-2.0`** platform (each release converts to `Apache-2.0` after 2 years).

---

## What EDL Looks Like

Excerpt adapted from [examples/micro_software_corp.edl](examples/micro_software_corp.edl):

```edl
@enterprise MicroSoftwareCorp {
    $ledger Treasury<USD>     { init: 50000, floor: 10000, role: operating }
    $ledger ComputePool<USD>  { init: 5000,  floor: 0 }
    $ledger CustomerCash<USD> { init: 500000, floor: 0 }

    #entity Feature { id: String, title: String }
    ~fsm #Feature: [SPECIFIED -> BUILT -> AUDITED -> SHIPPED | ESCALATED] end: [SHIPPED]

    *ai BuilderSwarm {
        driver: "claude-3-7-sonnet"
        scope: ["workspace/*"]
        deny_tools: ["treasury:*"]
        ~dist { latency: LogNormal(2.0, 0.5), pass: Beta(9.0, 1.0), cost: Gamma(10.0, 2.0) }
    }

    *machine RedTeamAuditor {
        driver: "semgrep-security-auditor"
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(19.0, 1.0), cost: Gamma(2.0, 1.0) }
    }

    !constitution SolvencyLock {
        invariant: $Treasury >= 10000
        audit_sep: *BuilderSwarm.driver != *RedTeamAuditor.driver
    }

    #Feature<SPECIFIED> -> *BuilderSwarm
        spend: $ComputePool => 50
        ok: -> #Feature<BUILT>
        err: ?escalate -> #Feature<ESCALATED>

    #Feature<AUDITED> -> #Feature<SHIPPED>
        settle: $CustomerCash => $Treasury(1440)
        settle: $CustomerCash => $ComputePool(60)
}
```

The compiler rejects designs that break linear resource conservation, leave dead-end states, lack escalation paths, violate `audit_sep` independence, omit offboarding revocation (`!revoke_on`), or give AI seats wildcard treasury access.

---

## Try It in 2 Minutes (Offline, Zero API Keys Required)

Everything in this walkthrough runs locally on a fresh clone with **no Docker, no API keys, and no external connector catalog**.

### Prerequisites
- Rust stable toolchain (`cargo`, `rustc`, `clippy`)
- ~5–8 GB free disk space for compiling dependencies (`wasmtime` / `cranelift`)
- Optional: `cargo-audit` for dependency advisory scanning

### 1. Build (or install) `edsc`

```bash
# Option A: Build locally
cargo build -p edsc-cli
# Linux/macOS binary: ./target/debug/edsc
# Windows binary:     .\target\debug\edsc.exe

# Option B: Install `edsc` onto your PATH
cargo install --path crates/edsc-cli
```

> **Low-disk / Windows tip:** Set `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0`, and `CARGO_PROFILE_TEST_DEBUG=0` when running full workspace builds/tests to keep `target/` small and avoid MSVC `LNK1140` PDB limits.

### 2. Scaffold, Verify, Simulate & Pack Evidence

Replace `edsc` with `./target/debug/edsc` (Bash) or `.\target\debug\edsc.exe` (PowerShell) if you skipped `cargo install`:

```bash
# Scaffold a verified starter enterprise (.edl, mcp_upstreams.json, .env.connectors.example)
edsc init AcmeCorp --preset saas --output-dir ./acme-demo
edsc check ./acme-demo/acmecorp.edl

# Format the starter file canonically, then verify formatting
edsc fmt ./acme-demo/acmecorp.edl
edsc fmt ./acme-demo/acmecorp.edl --check

# Verify the full reference design
edsc check examples/autosaas_micro_1k.edl

# Inspect org hierarchy, actors, teams, reporting lines, and scopes
edsc hierarchy examples/autosaas_micro_1k.edl

# Run a parallel Monte Carlo simulation (100 timelines over 30 simulated days)
edsc sim examples/autosaas_micro_1k.edl --runs 100 --days 30

# Generate and verify a multi-framework compliance evidence pack (OSCAL SSP, matrix, drafts)
edsc compliance-pack examples/autosaas_micro_1k.edl --out target/compliance_pack
edsc verify-pack target/compliance_pack --allow-unsigned
```

### 3. Run the End-to-End Black-Box Staging Demo (`sim-world`)

`sim-world` spawns a real `edsc daemon --production` process against a local fault-injecting mock world server and verifies fail-closed auth (`401`), HMAC tamper rejection (`401`/`403`), webhook replay deduplication (`409`), outbox retries through `503` outages, and mid-run `SIGKILL` WAL crash recovery:

```bash
edsc sim-world examples/autosaas_micro_1k.edl --events-per-route 2 --seed 42
```

### 4. Boot & Smoke-Check the Live Control Plane

```bash
# 1. Generate Ed25519 steward keys, OIDC secret, mesh key, webhook HMAC secrets, and live.env
edsc bootstrap examples/autosaas_micro_1k.edl --data-dir data/live

# 2. Check prerequisites (add LLM API key(s) or EDSC_ENABLE_CLI_AGENTS=1 to data/live/live.env for --strict to pass)
edsc preflight examples/autosaas_micro_1k.edl --data-dir data/live --strict

# 3. Start the strict production daemon (requires explicit secrets from live.env)
edsc daemon examples/autosaas_micro_1k.edl \
  --production \
  --data-dir data/live \
  --env-file data/live/live.env \
  --port 8080
```

Smoke-check the running daemon:

```bash
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/metrics | head -n 20
# Unauthenticated mutating routes must fail closed (HTTP 401):
curl -i -X POST http://127.0.0.1:8080/api/v1/tokens/inject -d '{}'
```

### 5. Run Repo Verification Checks (Matches CI)

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo audit
```

Advisory exceptions (with explicit justification and removal criteria) live in [.cargo/audit.toml](.cargo/audit.toml).

---

## CLI Command Reference (35 Subcommands)

Run `edsc --help` or `edsc <command> --help` for full flags.

| Category | Commands |
|---|---|
| **Design & Compile** | `init`, `check`, `fmt`, `build`, `build-bundle`, `sdk` (Python/TypeScript), `lsp` |
| **Simulate & Inspect** | `sim`, `sim-world`, `report`, `hierarchy`, `tasks`, `competency`, `chaos` *(prototype)*, `perfection-test` *(heuristic)* |
| **Operate & Deploy** | `bootstrap`, `preflight`, `daemon` *(alias: `studio`)*, `run`, `wal-repair`, `workspace`, `sign-decision`, `telemetry`, `operator`, `gitea-sync`, `simulate-payments` |
| **Compliance & Security** | `audit`, `ai-act`, `compliance-pack`, `verify-pack`, `host-audit` |
| **AI Agents & MCP** | `agent-mcp`, `mcp`, `designer-mcp`, `connectors` |

---

## Examples & Templates

| Path | Description |
|---|---|
| [templates/saas_company.edl](templates/saas_company.edl) | Clean SaaS company starter template (with `saas_company.substrate.json`) |
| [examples/micro_software_corp.edl](examples/micro_software_corp.edl) | Compact 82-line software corp with `audit_sep` and revenue settlement |
| [examples/genesis_micro_corp/genesis.edl](examples/genesis_micro_corp/genesis.edl) | Minimal genesis enterprise |
| [examples/autosaas_micro_1k.edl](examples/autosaas_micro_1k.edl) | Full reference enterprise model used by CI, `sim-world`, and quickstart |
| [examples/fractal_conglomerate.edl](examples/fractal_conglomerate.edl) | Multi-tier nested `@holon` conglomerate |
| [examples/alphabet_inc.edl](examples/alphabet_inc.edl) | Fictionalized synthetic large-scale benchmark (not affiliated with Alphabet Inc. / Google LLC) |

---

## AI Agent Integration & Skill Package

AutoL ships a progressive-disclosure MCP + skill bundle in [skill/autol-enterprise/](skill/autol-enterprise/README.md) compatible with Antigravity, Claude Code, Codex CLI, Cursor, and Gemini CLI:

- `edsc agent-mcp` — unified stdio MCP server for scaffolding, verification, external connector search/onboarding, `sim-world`, and bootstrap.
- `edsc mcp <file.edl> --upstreams mcp_upstreams.json` — lazy worker MCP multiplexer keeping external tool catalogs behind `mcp_tool_search`.
- `edsc designer-mcp` — isolated Pure Designer MCP server for typed edits and bundle compilation.

---

## Licensing at a Glance

See [LICENSE](LICENSE) and each crate's `Cargo.toml` for the authoritative license:

| Tier | License | Crates |
|---|---|---|
| **EDL Language, Parser, Static Checker & IR** | [`Apache-2.0`](LICENSE-APACHE) (Open Source) | `edl-ast`, `edl-parser`, `edl-checker`, `edl-ir` |
| **Runtime, Gateway, Compliance, Operator & CLI** | [`FSL-1.1-Apache-2.0`](LICENSE-FSL-1.1-Apache-2.0) (Fair Source) | Remaining 20 workspace crates (incl. `edl-linker`, `edl-kernel`, `edl-runtime`, `edl-gateway`, `edl-compliance`, `edsc-operator`, `edsc-cli`) |

> **Note:** `FSL-1.1-Apache-2.0` is **Fair Source**, not OSI-approved open source. It permits free internal production use, research, education, and professional services, while prohibiting competing commercial hosted/managed products until the second anniversary of each release (when that release irrevocably converts to `Apache-2.0`).

Managed/hosted cloud infrastructure and live enterprise designs live in separate private repositories. Trademark usage is governed by [TRADEMARKS.md](TRADEMARKS.md). Pattern acknowledgments are listed in [NOTICE](NOTICE).

---

## Architecture (24 Crates, 5 Strict Inward Layers)

```text
Layer 4 — Composition Root & Orchestration
  edsc-cli, edsc-operator

Layer 3 — Enterprise Gateway, Zero-Trust Ports & Compliance
  edl-gateway, edl-auth, edl-kms, edl-compliance, edl-proto, edl-telemetry, edl-drivers

Layer 2 — Distributed Supervision, Durability & Chaos
  edl-runtime, edl-storage, edl-raft, edl-chaos, edl-wasm-guard

Layer 1 — Designer Compiler Plane, Deterministic Kernel & Assurance
  edl-designer, edl-kernel, edl-controllers, edl-proof, edl-judges, edl-linker, edl-checker, edl-ir

Layer 0 — Pure Syntax & AST
  edl-ast, edl-parser
```

Dependencies strictly flow inward (Layer *N* may only depend on Layer < *N*). Inner crates (`edl-ast`, `edl-parser`, `edl-checker`, `edl-ir`, `edl-linker`, `edl-kernel`) contain no HTTP, async runtime, or networking dependencies. See [AGENTS.md](AGENTS.md) and [MATHEMATICAL_AXIOMS.md](MATHEMATICAL_AXIOMS.md) for full invariants.

---

## External Connector Catalogs & Resolver Tables

This public repository does **not** bundle proprietary or large third-party connector catalogs or upstream endpoint tables. To attach your own catalog or resolver at runtime:

- `EDSC_CONNECTORS_CATALOG=/path/to/catalog/manifest.json` — loads a sharded JSONL connector catalog manifest lazily on demand.
- `EDSC_CONNECTOR_RESOLVER_DIR=/path/to/resolver` — mounts external endpoint resolver tables (`connector_targets.{idx,dat}`).
- `EDSC_CONNECTOR_PROXY_URL=https://...` — delegates connector resolution to a remote proxy.

Without an external catalog mounted, `edsc` and `cargo test --workspace` still build and pass cleanly; catalog-wide matrix tests automatically skip with `[SKIP]` unless `EDSC_CONNECTORS_CATALOG` is set.

---

## Container & Self-Hosting

A non-root, pinned multi-stage container definition is provided in [Dockerfile.enterprise](Dockerfile.enterprise) alongside an optional loopback-bound local stack in [docker-compose.enterprise.yaml](docker-compose.enterprise.yaml).

- External installer scripts in `Dockerfile.enterprise` are disabled by default (`INSTALL_AGY=0`); pass `--build-arg GITEA_MCP_SHA256=<sha256>` to verify the `gitea-mcp` tarball checksum during image builds.
- Production deployments require explicit secrets (no default keys or passwords are shipped).
- KMS providers supported by `edsc daemon --kms-provider`: `local`, `vault`, `aws`, `gcp`, and `azure`.

---

## Honest Status & Limitations

- **Heuristics vs proofs:** `edl-judges` (`edsc perfection-test`) runs graph/AST **heuristics**, not formal proofs. Formal model checking lives in `edl-proof`.
- **Chaos prototype:** `edsc chaos` is an in-process simulated fault-injection prototype with a history checker — not a multi-node Jepsen test suite.
- **Compliance packs:** `edsc audit`, `edsc ai-act`, and `edsc compliance-pack` emit technical auditor **evidence**, never CPA/SOC 2 attestations or legal certifications.
- **Multi-node caveats:** While Raft replicates kernel WAL batches, checkpoints, subject vaults, and side-WALs, `workspaces/`, hot-swaps (`active_enterprise.edl`, `evolution_trials.jsonl`, `design_sync.json`), and stateful CLI auth dirs remain node-local. Keep `EDSC_RAFT_PORT` strictly on a private VPC/mesh (see [SECURITY.md](SECURITY.md)).
- **No frontend UI:** This repository is intentionally 100% headless.

---

## Documentation & Community
- [AGENTS.md](AGENTS.md) — Architectural conventions, crate layers, and verification standards
- [MATHEMATICAL_AXIOMS.md](MATHEMATICAL_AXIOMS.md) — Formal CTSPN & conservation axioms
- [CONTRIBUTING.md](CONTRIBUTING.md) — Contribution guidelines and CLA requirements
- [SECURITY.md](SECURITY.md) — Vulnerability disclosure and deployment hardening
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) — Community standards
- [TRADEMARKS.md](TRADEMARKS.md) — Brand & trademark policy
- [NOTICE](NOTICE) — License summary and pattern acknowledgments

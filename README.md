![AutoL — The Deterministic Runtime for Autonomous Enterprises](docs/assets/autol-banner.svg)

# AutoL — The Deterministic Runtime for Autonomous Enterprises

[![CI](https://github.com/Metareignity/autol/actions/workflows/ci.yml/badge.svg)](https://github.com/Metareignity/autol/actions/workflows/ci.yml)
![Core License: Apache-2.0](https://img.shields.io/badge/core-Apache--2.0-10B981?style=flat-square)
![Platform License: FSL-1.1-Apache-2.0](https://img.shields.io/badge/platform-FSL--1.1--Apache--2.0-6366F1?style=flat-square)
![Rust](https://img.shields.io/badge/rust-stable-0EA5E9?style=flat-square&logo=rust&logoColor=white)
![Unsafe Code](https://img.shields.io/badge/unsafe_code-forbidden-059669?style=flat-square)
![Interface](https://img.shields.io/badge/interface-100%25_headless-475569?style=flat-square)

**Stop AI agents from draining budgets, skipping approvals, or breaking audit rules — as a compile error, not a prompt.**

Write an enterprise's ledgers, approvals, roles, and invariants once in EDL. Verify them before deployment. Simulate them across parallel timelines. Run them as a fail-closed, replay-pure Rust daemon.

---

**Jump to:** [Catch a Bug First](#catch-a-bug-before-runtime) · [See EDL](#see-edl-in-10-seconds) · [Quickstart](#try-it-in-2-minutes-offline-zero-keys) · [Managed Cloud](#managed-cloud--early-access) · [CLI Reference](#cli-reference) · [Architecture](#architecture) · [Licensing](#licensing) · [Status & Limits](#status--limitations)

---

## Catch a Bug Before Runtime

Give an AI agent wildcard treasury access and forget offboarding revocation in `bad_ai.edl`:

```edl
@enterprise BadAiDemo {
    $ledger Treasury<USD> { init: 50000, floor: 10000, role: operating }

    #entity Payout { id: string }
    ~fsm #Payout: [OPEN -> PAID] end: [PAID]

    *ai RogueBot {
        driver: "llm-agent"
        allow_tools: ["treasury:*"]
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }

    #Payout<OPEN> -> *RogueBot
        spend: $Treasury => 25000
        ok: -> #Payout<PAID>
        err: ?escalate -> #Payout<OPEN>
}
```

Run `edsc check bad_ai.edl` — it refuses to compile before an agent ever executes:

```text
==> Static Verification: bad_ai.edl
Verification failed with 2 error(s):
  [E2003] (line 1): Compulsory compliance (SOC 2 CC6.2 / SOX): enterprises with *ai actors must declare at least one !revoke_on termination revocation rule
  [E2001] (line 7): Compulsory compliance (SOX 404 SoD): *ai RogueBot may not grant treasury access without deny_tools or capped *human dual-control SoD
```

---

## Why AutoL

AI agents, workflows, and ledgers usually drift because rules live in prompts, spreadsheets, and scattered glue code. **AutoL** compiles the entire operating model — **linear money/resource ledgers, state machines, AI/human/machine roles, separation-of-duties constitutions, and external integrations** — into one mathematically deterministic microkernel:

```mermaid
flowchart LR
    A["1. Model (.edl)"] --> B["2. Static Proof (check)"]
    B --> C["3. Simulate (sim / sim-world)"]
    C --> D["4. Run (daemon --production)"]
    D --> E["5. Evidence (compliance-pack)"]
```

| Pillar | What It Enforces |
|---|---|
| **Compiler-Grade Guardrails** | 20-pass static checker refuses broken conservation, dead-end states, missing escalations, wildcard AI treasury access, missing `!revoke_on`, and `audit_sep` violations before anything runs. |
| **Replay-Pure Microkernel** | Arena-indexed Colored Timed Stochastic Petri Net (**CTSPN**) engine (`edl-kernel`, `edl-runtime`) with journaled mutations, WAL crash recovery, and Raft replication (`edl-raft`). |
| **Zero-Trust Gateway & MCP** | Untrusted ingress membrane, HMAC verification, idempotency WAL, fail-closed JWT/RBAC, SSRF DNS pinning, and bounded HTTP/stdio MCP transports (`edl-gateway`, `edl-auth`). |
| **Proof-Carrying Compliance** | Hash-chained Ed25519-signed WORM audit journal (`edl-compliance`), per-subject envelope encryption & crypto-shredding (`edl-kms`), and multi-framework auditor evidence packs. |
| **Strictly Headless** | Operated entirely via CLI, REST/JSON, and MCP — zero frontend, HTML, CSS, or UI code in this repository. |
| **Memory Safety** | `#![forbid(unsafe_code)]` across all 23 non-FFI crates *(only two scoped Windows `SetConsoleCtrlHandler` blocks exist in `edsc-cli`)*. |

---

## See EDL in 10 Seconds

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

---

## Try It in 2 Minutes (Offline, Zero Keys)

Every command below runs locally on a fresh clone with **no Docker, no API keys, and no external connector catalog**.

### 1. Download a Prebuilt Binary or Build From Source

- **Prebuilt binaries (recommended, ~5 seconds):** Download `edsc` + SHA-256 checksums for **Linux (`x86_64`)**, **macOS (`aarch64`)**, or **Windows (`x86_64`)** from [GitHub Releases](https://github.com/Metareignity/autol/releases).

```bash
# Or build from source (requires Rust stable + ~5–8 GB free disk space for wasmtime/cranelift)
cargo build -p edsc-cli
# Linux/macOS binary: ./target/debug/edsc
# Windows binary:     .\target\debug\edsc.exe

# Or install onto PATH
cargo install --path crates/edsc-cli
```

> **Windows / low-disk tip:** Set `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0`, and `CARGO_PROFILE_TEST_DEBUG=0` for full workspace builds/tests to keep `target/` small and avoid MSVC `LNK1140` PDB limits.

### 2. Scaffold (`.autol/`), Connect Your IDE, Simulate & Emit a Proof Card

```bash
# Scaffold a multi-role blueprint strictly inside .autol/ (never overwrites root AGENTS.md / .mcp.json)
# Blueprints: support_pod | lead_agency | micro_saas | content_desk (plus legacy saas, ecommerce, agency)
edsc init AcmeCorp --preset micro_saas --layout autol --output-dir .
edsc check .autol/enterprise.edl

# Safely preview (dry-run) or apply (--apply) pure-designer MCP config with .bak backup
edsc connect --target cursor,claude --project-root .
edsc connect --target cursor,claude --project-root . --apply

# Emit a secret-free, deterministic Proof Card (static check + Monte Carlo + in-memory replay)
edsc proof-card .autol/enterprise.edl --out .autol/proof/proof_card.md

# Or try the full reference enterprise design
edsc check examples/autosaas_micro_1k.edl
edsc hierarchy examples/autosaas_micro_1k.edl
edsc sim examples/autosaas_micro_1k.edl --runs 100 --days 30
edsc compliance-pack examples/autosaas_micro_1k.edl --out target/compliance_pack
edsc verify-pack target/compliance_pack --allow-unsigned
```

**Real `edsc proof-card examples/micro_software_corp.edl` output (`v0.2.0`):**

```text
### AutoL Proof Card — `MicroSoftwareCorp` (VERIFIED)
Static & Circuit Ruleset:  v17 (PASS)  |  audit_sep Rules: 1
Monte Carlo (100 × 30d):   100.0% survival (mean ending treasury: 190838.00)
Sandbox Replay (seed 42):  9 transitions executed, floors intact: true
Topology SHA-256:          76edbef5acaf2908
Receipt SHA-256:           7b372a5dc081d869
Ending Balances:           $ComputePool: 5000 | $CustomerCash: 495500 | $Treasury: 54320
```

**Visual Companion & Zero-Install Options**
- **Local Visual Cockpit (separate repo, zero deps, zero UI inside `autol`):** [Metareignity/autol-cockpit](https://github.com/Metareignity/autol-cockpit) — Blueprint & Sandbox UI, live SSE Org Graph (`GET /api/v1/events`), Vitals, and human-only Steward Approval Inbox.
- **Standalone Skill & MCP Plugin:** [Metareignity/autol-enterprise-skill](https://github.com/Metareignity/autol-enterprise-skill) — defaults to `edsc agent-mcp --pure-designer` for Cursor, Claude Code, Codex CLI, Antigravity, and Gemini CLI.
- **Packaging & Codespace:** [.devcontainer/devcontainer.json](.devcontainer/devcontainer.json), [packaging/homebrew/autol.rb](packaging/homebrew/autol.rb), and [packaging/scoop/autol.json](packaging/scoop/autol.json) *(pinned to verified `v0.2.0` SHA-256 checksums)*.

### 3. Black-Box Staging Simulation (`sim-world`)

`sim-world` spawns a real `--production` daemon against a local fault-injecting mock server and verifies fail-closed auth (`401`), HMAC tamper rejection (`401`/`403`), replay deduplication (`409`), outbox retries through `503` outages, and mid-run `SIGKILL` WAL crash recovery:

```bash
edsc sim-world examples/autosaas_micro_1k.edl --events-per-route 2 --seed 42
```

---

## Boot & Smoke-Check the Live Control Plane

```bash
# 1. Generate Ed25519 steward keys, OIDC secret, mesh key, webhook HMAC secrets, and live.env
edsc bootstrap examples/autosaas_micro_1k.edl --data-dir data/live

# 2. Check prerequisites (add LLM API key(s) or EDSC_ENABLE_CLI_AGENTS=1 to data/live/live.env for --strict)
edsc preflight examples/autosaas_micro_1k.edl --data-dir data/live --strict

# 3. Start the hardened production daemon
edsc daemon examples/autosaas_micro_1k.edl \
  --production \
  --data-dir data/live \
  --env-file data/live/live.env \
  --port 8080
```

Verify live endpoints:

```bash
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS http://127.0.0.1:8080/readyz
curl -fsS http://127.0.0.1:8080/metrics | head -n 20
# Unauthenticated mutating routes must fail closed (HTTP 401):
curl -i -X POST http://127.0.0.1:8080/api/v1/tokens/inject -d '{}'
```

### Repository Verification (Matches CI)

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo audit
```

---

## Architecture

![AutoL 24-Crate Layered Architecture and Split Licensing](docs/assets/autol-architecture.svg)

Dependencies flow strictly inward. Inner crates (`edl-ast`, `edl-parser`, `edl-checker`, `edl-ir`, `edl-linker`, `edl-kernel`) contain zero HTTP, async runtime, or networking dependencies. See [AGENTS.md](AGENTS.md) and [MATHEMATICAL_AXIOMS.md](MATHEMATICAL_AXIOMS.md) for formal invariants.

---

## CLI Reference

Run `edsc --help` or `edsc <command> --help` for flags across all **40 subcommands**:

| Category | Subcommands |
|---|---|
| **Design & Compile** | `init` · `check` · `fmt` · `build` · `build-bundle` · `sdk` *(Python/TypeScript)* · `lsp` |
| **Simulate & Inspect** | `sim` · `sim-world` · `proof-card` · `report` · `hierarchy` · `tasks` · `competency` · `chaos` *(prototype)* · `perfection-test` *(heuristic)* |
| **Operate & Deploy** | `bootstrap` · `preflight` · `up` · `status` · `down` · `daemon` *(alias: `studio`)* · `run` · `wal-repair` · `workspace` · `sign-decision` · `telemetry` · `operator` · `gitea-sync` · `simulate-payments` |
| **Compliance & Security** | `audit` · `ai-act` · `compliance-pack` · `verify-pack` · `host-audit` |
| **AI Agents & MCP** | `connect` · `agent-mcp` *(`--pure-designer`)* · `mcp` · `designer-mcp` · `connectors` |

---

## Examples & Templates

| Path | Description |
|---|---|
| [templates/saas_company.edl](templates/saas_company.edl) | Clean SaaS starter template (paired with `saas_company.substrate.json`) |
| [examples/micro_software_corp.edl](examples/micro_software_corp.edl) | Compact 82-line software corp with `audit_sep` and revenue settlement |
| [examples/genesis_micro_corp/genesis.edl](examples/genesis_micro_corp/genesis.edl) | Minimal genesis enterprise |
| [examples/autosaas_micro_1k.edl](examples/autosaas_micro_1k.edl) | Full reference enterprise model used by CI, `sim-world`, and quickstart |
| [examples/heterogeneous_fleet.edl](examples/heterogeneous_fleet.edl) | Multi-driver AI fleet topology |
| [examples/fractal_conglomerate.edl](examples/fractal_conglomerate.edl) | Multi-tier nested `@holon` conglomerate |
| [examples/alphabet_inc.edl](examples/alphabet_inc.edl) | Fictionalized synthetic scale benchmark *(not affiliated with Alphabet Inc. / Google LLC)* |

---

## AI Agent Integration & External Connectors

### Skill & MCP Bundle
AutoL ships a progressive-disclosure skill + `--pure-designer` MCP bundle in [skill/autol-enterprise/](skill/autol-enterprise/README.md) (mirrored standalone at [Metareignity/autol-enterprise-skill](https://github.com/Metareignity/autol-enterprise-skill)) for **Antigravity**, **Claude Code**, **Codex CLI**, **Cursor**, and **Gemini CLI**:
- `edsc connect --target cursor,claude --apply` — safe dry-run-first merger with `.bak` backup pointing to `edsc agent-mcp --pure-designer`.
- `edsc agent-mcp --pure-designer` — safe default for untrusted chat sessions (blueprints, scaffold, connect, MCP presets, deterministic sandbox replay, Proof Cards — no daemon spawning, no key generation, no vault writes).
- `edsc mcp <file.edl> --upstreams mcp_upstreams.json` — Host-Worker MCP pull (`autol_claim_task` / `autol_submit_task`) keeping external hubs lazily behind `mcp_tool_search`.
- `edsc designer-mcp` — isolated Pure Designer MCP server for typed edits and verified bundle compilation.

### Opt-In External Connector Catalogs
This public repo does **not** bundle proprietary or large third-party connector catalogs or endpoint resolver tables. Mount your own at runtime:

| Environment Variable | Purpose |
|---|---|
| `EDSC_CONNECTORS_CATALOG` | Path to a sharded JSONL connector catalog `manifest.json` (loaded lazily on demand) |
| `EDSC_CONNECTOR_RESOLVER_DIR` | Directory containing external endpoint resolver tables (`connector_targets.{idx,dat}`) |
| `EDSC_CONNECTOR_PROXY_URL` | Remote proxy URL for connector resolution |

Without an external catalog mounted, builds and `cargo test --workspace` pass cleanly (catalog-wide matrix tests automatically skip with `[SKIP]`).

---

## Self-Hosting & Containers

- [Dockerfile.enterprise](Dockerfile.enterprise) — non-root, pinned multi-stage image; external installers disabled by default (`INSTALL_AGY=0`); supports `GITEA_MCP_SHA256` checksum verification.
- [docker-compose.enterprise.yaml](docker-compose.enterprise.yaml) — loopback-bound local stack with required explicit secrets (zero default keys).
- **KMS providers** supported by `edsc daemon --kms-provider`: `local`, `vault`, `aws`, `gcp`, and `azure`.

---

## Licensing

Authoritative licenses are declared in [LICENSE](LICENSE) and each crate's `Cargo.toml`:

| Tier | License | Classification | Crates |
|---|---|---|---|
| **Language, Parser, Checker & IR** | [`Apache-2.0`](LICENSE-APACHE) | OSI Open Source | `edl-ast`, `edl-parser`, `edl-checker`, `edl-ir` |
| **Runtime, Gateway, Compliance, Operator & CLI** | [`FSL-1.1-Apache-2.0`](LICENSE-FSL-1.1-Apache-2.0) | Fair Source | Remaining 20 crates *(converts irrevocably to `Apache-2.0` two years after each release)* |

> `FSL-1.1-Apache-2.0` is **Fair Source**, not OSI-approved open source: free for internal production use, research, education, and professional services; competing commercial hosted/managed products are restricted until each release's second anniversary.

Managed/hosted cloud infrastructure and live enterprise designs live in separate private repositories. Trademarks are governed by [TRADEMARKS.md](TRADEMARKS.md). Pattern acknowledgments are listed in [NOTICE](NOTICE).

---

## Managed Cloud & Early Access

- **Self-host free:** Run `edsc` locally or on your own infrastructure under `Apache-2.0` (core compiler crates) and `FSL-1.1-Apache-2.0` (platform crates).
- **Need dedicated managed hosting, HA Raft, external KMS, or workflow design review?** Request early access or book a guided setup at **[metareignity.com](https://metareignity.com)**.

---

## Status & Limitations

- **Heuristics vs proofs:** `edl-judges` (`perfection-test`) runs AST/IR **heuristics**, not formal proofs. Model checking lives in `edl-proof`.
- **Chaos prototype:** `edsc chaos` is an in-process simulated fault-injection prototype with a history checker — not a multi-node Jepsen test suite.
- **Compliance evidence:** `edsc audit`, `edsc ai-act`, and `edsc compliance-pack` emit technical auditor **evidence**, never CPA/SOC 2 attestations or legal certifications.
- **Multi-node caveats:** Raft replicates kernel WAL batches, checkpoints, subject vaults, and side-WALs; `workspaces/`, hot-swaps (`active_enterprise.edl`, `evolution_trials.jsonl`, `design_sync.json`), and stateful CLI auth dirs remain node-local. Keep `EDSC_RAFT_PORT` strictly on a private VPC/mesh (see [SECURITY.md](SECURITY.md)).
- **Security exceptions:** Justified advisory exceptions live in [.cargo/audit.toml](.cargo/audit.toml).

---

## Community & Docs

[AGENTS.md](AGENTS.md) · [MATHEMATICAL_AXIOMS.md](MATHEMATICAL_AXIOMS.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [CLA.md](CLA.md) · [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) · [TRADEMARKS.md](TRADEMARKS.md) · [NOTICE](NOTICE)

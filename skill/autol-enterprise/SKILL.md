---
name: autol-enterprise
description: >-
  Create, test, connect to 1 to 1,000+ external tools/MCPs without context bloat,
  and launch an autonomous enterprise on AutoL (`edsc`). Use when the user asks
  to build, simulate, wire integrations into, or run an autonomous organization.
---

# AutoL Autonomous Enterprise Builder

Follow the 3-mode ladder (**Sandbox → Local Live → Production/Cloud**). Keep context small: never read full example files (`1,000+` lines) — use `edsc agent-mcp --pure-designer` and focused reference docs only when needed.

> **Security boundary:** Default `.mcp.json` launches `edsc agent-mcp --pure-designer` (safe for untrusted chat sessions: no signing keys, no daemon spawning, no vault writes). Never ask an AI chat tool to sign `HumanDecisionCard`s or read private keys.

## Workflow

### Mode 1: Sandbox (5 Seconds, Zero Secrets, Zero Keys)
1. Call `agent_list_blueprints` to pick a multi-role blueprint (`support_pod`, `lead_agency`, `micro_saas`, `content_desk`) — each includes `*ai` + independent `*machine` (`audit_sep`), `*human` steward escalation, revenue `settle` loop, and `!revoke_on`.
2. Call `agent_scaffold_enterprise` with `workspace_root: "."` to isolate generated files strictly inside `.autol/` (never overwrites root `AGENTS.md`, `CLAUDE.md`, or `.mcp.json`).
   - CLI equivalent:
     ```bash
     edsc init AcmeAutonomousCorp --preset micro_saas --layout autol --output-dir .
     edsc check .autol/enterprise.edl
     ```
3. Call `agent_mcp_presets` and `agent_connect_tools` to wire open MCP servers (all `"always_expose": false` behind `mcp_tool_search`) and custom `@ingress`/`@egress` connectors.
4. Call `agent_sandbox_replay` (or `agent_export_proof_card` / `edsc proof-card .autol/enterprise.edl`) to run static verification, Monte Carlo survival simulation, and deterministic in-memory `LiveCloudKernel` replay — emits a secret-free SHA-256 Proof Card with zero API keys or network calls.
   - IDE wiring (dry-run by default): `edsc connect --target cursor,claude` (add `--apply` to merge atomically with `.bak` backup).

### Mode 2: Local Live (Host-Worker MCP Pull by Default)
1. Prefer **Host-Worker MCP Pull** (`edsc mcp .autol/enterprise.edl --data-dir .autol/state --upstreams .autol/mcp_upstreams.json`) so the user's open IDE session pulls tasks via `autol_claim_task` / `autol_submit_task` instead of spawning unattended consumer-subscription CLI subprocesses.
2. Only one process can hold `<data-dir>` at a time (`<data-dir>/instance.lock` enforces WAL safety automatically). For detached background execution, use `edsc up .autol/enterprise.edl`, `edsc status`, and `edsc down`.
3. For real unattended runs, supply dedicated provider API keys (`EDSC_ANTHROPIC_API_KEY`, `EDSC_OPENAI_API_KEY`, etc.) or approved headless runners.

### Mode 3: Production / Cloud
1. Run `edsc sim-world .autol/enterprise.edl` to fault-test outbox retries (`503`), `SIGKILL` WAL recovery, and fail-closed `401`/`403`/`409` defenses.
2. Run `edsc bootstrap .autol/enterprise.edl --data-dir data/live`, fill real credentials in `data/live/live.env`, verify `edsc preflight .autol/enterprise.edl --strict`, and start `edsc daemon .autol/enterprise.edl --production --env-file data/live/live.env`.
3. Read [references/test-and-launch.md](references/test-and-launch.md) for out-of-band human steward signing (`edsc sign-decision`) and [references/connectors-and-mcp.md](references/connectors-and-mcp.md) for custom connectors/auth headers.

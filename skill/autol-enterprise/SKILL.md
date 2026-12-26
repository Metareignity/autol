---
name: autol-enterprise
description: >-
  Create, test, connect to 1 to 1,000+ external tools/MCPs without context bloat,
  and launch an autonomous enterprise on AutoL (`edsc`). Use when the user asks
  to build, simulate, wire integrations into, or run an autonomous organization.
---

# AutoL Autonomous Enterprise Builder

Follow this 4-step workflow. Keep context small: never read full example files (`1,000+` lines) unless explicitly modifying them — use `edsc init`, `edsc agent-mcp`, and the focused reference docs below only when needed.

## Workflow

### Step 1: Collect Minimum Business Intent
Ask only what is missing:
1. Enterprise name (PascalCase, e.g. `AcmeAutonomousCorp`) and currency (`USD`, `EUR`, or custom token like `CRD`).
2. Core workflow states (what enters, who works it — `*ai`, `*human`, `*machine` — and terminal outcomes).
3. External triggers (`@ingress`: Stripe, Shopify, Slack, Linear, Gitea, custom webhooks) and outbound actions (`@egress`: HTTP APIs, MCP tools, email, deploys).

### Step 2: Scaffold & Compile (Zero Guessing)
Prefer deterministic generation over hand-writing large `.edl` files:
- With `autol-agent` MCP (`edsc agent-mcp`): call `agent_grammar_guide` (only if editing raw EDL) or `agent_scaffold_enterprise` directly.
- Via CLI:
  ```bash
  edsc init AcmeAutonomousCorp --preset saas --ingress shopify:order.paid --egress slack:notify
  edsc check acmeautonomouscorp.edl
  ```
- Read [references/edl-cheat-sheet.md](references/edl-cheat-sheet.md) only if writing complex multi-department flows, budgets, or constitutions by hand.

### Step 3: Connect External Integrations & 1,000+ MCP Tools Without Losing Context
AutoL uses **three open-ended connector mechanisms** with zero hardcoded vendor limits:
1. **Inbound webhooks**: `@ingress <tool> "<event>" -> #<Entity><STATE>` + `EDSC_WEBHOOK_SECRET_<TOOL>=...`
2. **Outbound HTTP/REST actions**: `@egress #<Entity><STATE> -> <tool> "<action>"` + `EDSC_CONNECTOR_<TOOL>_URL` & `EDSC_CONNECTOR_<TOOL>_TOKEN` (and add `"<tool>:<action>"` to `allow_tools` on seats reaching `<STATE>`).
3. **1,000+ external MCP tools in O(1) context**: add stdio/HTTP servers to `mcp_upstreams.json` with `"always_expose": false` so only `mcp_tool_search` sits in model context.
- Using MCP: call `agent_connect_tools`.
- Read [references/connectors-and-mcp.md](references/connectors-and-mcp.md) when configuring auth headers, custom events, or large upstream MCP catalogs.

### Step 4: High-Fidelity Test, Bootstrap & Run
Always prove the enterprise end-to-end before touching live credentials:
1. Run `edsc sim-world <file.edl>` (or `agent_sim_world`) to boot a real `--production` daemon, fault-test outbox retries (`503`), verify `SIGKILL` WAL recovery, check fail-closed `401`/`403`/`409` defenses, and confirm ledger floors hold.
2. Run `edsc bootstrap <file.edl> --data-dir data/live` (or `agent_bootstrap_preflight`) to generate Ed25519 steward keys, OIDC secret, webhook HMACs, and `live.env`.
3. Fill only real secrets/URLs in `data/live/live.env`, run `edsc preflight <file.edl> --strict`, then boot `edsc daemon <file.edl> --production --env-file data/live/live.env`.
- Read [references/test-and-launch.md](references/test-and-launch.md) for signing human approvals (`edsc sign-decision`) and multi-channel ops.

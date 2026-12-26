# AutoL Enterprise Skill (`autol-enterprise`)

Standalone, progressive-disclosure skill + MCP plugin allowing AI agents (Antigravity, Claude Code, Codex CLI, Cursor, Gemini CLI) to create, verify, connect to unlimited external APIs/MCPs in O(1) context, simulate (`edsc sim-world`), and boot autonomous organizations on AutoL (`edsc`).

## Why Context Stays Tiny
1. `SKILL.md` is ~55 lines and loads focused `references/*.md` files only when needed.
2. `edsc agent-mcp` (`autol-agent` MCP server) exposes compact tools (`agent_grammar_guide`, `agent_scaffold_enterprise`, `agent_connect_tools`, `agent_sim_world`, `agent_bootstrap_preflight`, plus Pure Designer `designer_*` tools).
3. `edsc mcp <file.edl> --upstreams mcp_upstreams.json` keeps external MCP hubs at `"always_expose": false`, exposing only `mcp_tool_search` until specific tools are queried.

## Quick Install

- **Antigravity**: Copy this directory to `.agents/skills/autol-enterprise/` in your project or `~/.gemini/config/skills/autol-enterprise/`.
- **Claude Code**: Copy to `.claude/skills/autol-enterprise/` (or install as a plugin using `.claude-plugin/plugin.json`).
- **Codex CLI / Gemini CLI / Cursor**: Point skills discovery to this directory (`SKILL.md` follows open Agent Skills frontmatter) and configure `edsc agent-mcp` from `.mcp.json`.

## Publishing as a Separate GitHub Repository

From the parent `autol` repository root:

```bash
git subtree split --prefix=skill/autol-enterprise -b skill-release
git push <your-skill-repo-url> skill-release:main
```

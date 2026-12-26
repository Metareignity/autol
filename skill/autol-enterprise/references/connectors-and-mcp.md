# Connecting External APIs & 1,000+ Tools Without Context Bloat

## 1. Inbound Webhooks (`@ingress`) — Unlimited Tools
Declare any tool and event in EDL:
```edl
@ingress shopify "order.paid" -> #Order<RECEIVED>
@ingress slack "app_mention" -> #SupportTicket<NEW>
@ingress github "issues.opened" -> #Feature<BACKLOG>
```
Configure HMAC validation dynamically via environment variables:
- Set `EDSC_WEBHOOK_SECRET_<UPPERCASE_TOOL>=<secret>` (for example `EDSC_WEBHOOK_SECRET_SHOPIFY=...`).
- Gateway automatically loads all `EDSC_WEBHOOK_SECRET_*` variables on startup (`load_secrets_from_env`), checks `x-webhook-timestamp` replay windows, sanitizes payloads, and deduplicates IDs in `idempotency.wal` (`409` on replay).
- Point external webhooks to `POST https://<daemon-host>/gateway/v1/ingress/<tool>`.

## 2. Outbound APIs & Webhooks (`@egress`) — Unlimited Tools
Declare any lowercase connector name in EDL:
```edl
@egress #Order<FULFILLED> -> shopify "fulfill_order" { task_id: task_id, actor: actor }
@egress #Feature<SHIPPED> -> slack "post_message" { transition: transition, endpoint: "https://hooks.slack.com/..." }
```
Wire endpoints and credentials via the encrypted runtime vault (`ConnectorVault`) **or** env vars (secrets never enter `outbox.wal`):
- **Autonomous Zero-Human Provisioning (`ConnectorVault` encrypted via `edl-kms` ChaCha20-Poly1305 in `<data_dir>/connector_vault.edlk`):**
  - Agents & operators provision services at runtime via `edsc agent-mcp` (`agent_onboarding_plan`, `agent_provision_connector`), HTTP Control Plane (`GET /api/v1/connectors/onboarding-plan?tool=<id>`, `POST /api/v1/connectors/connect`, `GET /api/v1/connectors/vault`, `POST /api/v1/connectors/oauth/start`), or CLI (`edsc connectors --plan <id>`, `--provision-json '...'`, `--vault-status`):
    - `connect_auto`: Picks the fastest tier automatically (`tier0_local_runtime` -> `dcr_rfc7591` -> `oauth_pkce_start` via OAuth broker -> `aws_sts_assume_role` -> `browser_copilot_start`).
    - `dcr_rfc7591`: Discovers `/.well-known/oauth-authorization-server`, registers an OAuth2 client via RFC 7591 `POST`, exchanges `client_credentials`, stores tokens encrypted in `ConnectorVault`, and optionally registers inbound webhooks.
    - `register_oauth_broker`: Stores a pre-registered OAuth2 client (`client_id`, optional `client_secret`) encrypted in `ConnectorVault` (or via `EDSC_OAUTH_<TOOL>_CLIENT_ID` / `EDSC_OAUTH_BROKER_APPS_JSON`) so end users only make 1 consent click with `oauth_pkce_start` (and rotated `refresh_token`s persist automatically on 401 refresh).
    - `webhook_auto`: Mints a CSPRNG signing secret, calls the vendor Webhook API, and activates HMAC verification immediately in `Gateway` with zero restarts.
    - `aws_sts_assume_role`: Exchanges an AWS IAM anchor or OIDC `web_identity_token` via STS `AssumeRole` and signs `aws_sigv4` calls across both `BuiltinConnectorTransport` and `@egress` (`TransactionalOutbox`) in pure Rust (`hmac` + `sha2`).
    - `browser_copilot_start` / `browser_copilot_complete`: Runs the generic Playwright/CDP co-pilot (`EDSC_BROWSER_COPILOT_CMD="node scripts/browser_copilot.mjs"`, optional `EDSC_BROWSER_CDP_URL`); never bypasses CAPTCHAs or 2FA, pausing cleanly at `browser_copilot_needs_human` with manual `credentials` / `browser_copilot_complete` always available as fallback.
    - `root_anchor`: Mints downstream API keys/projects via a root cloud/control anchor.
    - `self_hosted`: Health-checks & bootstraps cluster containers/K8s services directly into `ConnectorVault`.
    - `oauth_pkce_start` / `GET /api/v1/connectors/oauth/callback`: 1-click PKCE S256 consent URL + encrypted `refresh_token` storage.
- **Resolution Order — Endpoint URL:** payload `"endpoint"` / `"url"` / `"webhook_url"`, else `EDSC_CONNECTOR_<TOOL>_URL` / `ConnectorVault.base_url` / catalog `base_url`. All endpoints must pass HTTPS/SSRF validation unless explicitly whitelisted in `EDSC_TRUSTED_INTERNAL_ENDPOINTS`.
- **Resolution Order — Auth Token:** `ConnectorVault.bearer_token` (or Vault OAuth2), else `EDSC_CONNECTOR_<TOOL>_TOKEN`, `EDSC_<TOOL>_API_TOKEN`, `EDSC_<TOOL>_API_KEY`, `EDSC_<TOOL>_BEARER_TOKEN`, or `EDSC_EGRESS_BEARER_TOKEN`.
- **Webhook HMAC Verification:** `Gateway` verifies inbound signatures against static `EDSC_WEBHOOK_SECRET_<TOOL>` or dynamic `ConnectorVault.webhook_secret` without restarts.
- **OAuth2 Token Broker** (automatic fallback when static token is unset): configure `EDSC_CONNECTOR_<TOOL>_CLIENT_ID` with `EDSC_CONNECTOR_<TOOL>_CLIENT_SECRET` and/or `EDSC_CONNECTOR_<TOOL>_REFRESH_TOKEN` (optional `EDSC_CONNECTOR_<TOOL>_TOKEN_URL` / `EDSC_CONNECTOR_<TOOL>_SCOPES` override the catalog `auth_spec`). Exchanges and caches bearer tokens in memory until near expiry over DNS-pinned HTTPS.
- **Custom Header Name** (optional): `EDSC_CONNECTOR_<TOOL>_HEADER=X-Shopify-Access-Token` (defaults to `Authorization: Bearer <token>`).
- **HTTP Method** (optional): pass `"method": "PUT"` in the `@egress` block (defaults to `POST`).
- **Multi-Protocol Runners** (fail-closed unless explicitly opted in): `container`, `cli`, `kubernetes`, and `package_runner` connectors bridge to HTTP if `EDSC_CONNECTOR_<TOOL>_URL` / payload `endpoint` is provided, or run direct sandboxed processes (zero shell interpolation, secret env stripping) when enabled via `EDSC_ENABLE_CONTAINER_RUNNER=1`, `EDSC_ENABLE_CLI_RUNNER=1` (`EDSC_CLI_RUNNER_ALLOWLIST`), `EDSC_ENABLE_K8S_RUNNER=1`, `EDSC_ENABLE_PACKAGE_RUNNER=1`, or `EDSC_ENABLE_LOCAL_RUNNERS=1`.
- Built-in specialized adapters remain available: `stripe`, `lago`, `treasury`, `coolify`, `chatwoot`, `woodpecker`, `email`, `docs`, `mcp`, `steward_passkey`.

### External Connector Catalog (Opt-In)
This public repository does **not** bundle proprietary or large third-party connector catalogs or upstream endpoint tables. Deployments can mount their own sharded catalog and endpoint resolver externally:
- `EDSC_CONNECTORS_CATALOG=/path/to/catalog/manifest.json` — loads a sharded JSONL connector catalog manifest lazily on demand (with on-disk binary index `catalog.idx` for O(log N) lookup and ranked search without loading all schemas into RAM).
- `EDSC_CONNECTOR_RESOLVER_DIR=/path/to/resolver` — mounts external endpoint resolver tables (`connector_targets.{idx,dat}`).
- `EDSC_CONNECTOR_PROXY_URL=https://...` — delegates connector resolution through a remote internal proxy (scrubs upstream endpoints/errors).
- Or configure per-connector endpoints directly in `ConnectorVault` / `EDSC_CONNECTOR_<TOOL>_URL` (templated `${...}` and invalid URLs are stripped and placeholder hosts fail closed with `MISSING_TENANT_URL` unless overridden).
- When a catalog is mounted, query it without bloating context via:
  - CLI: `edsc connectors --search <query> --limit 10` or `edsc connectors --tool <id>`
  - Convert to compilable `.edl`: `edsc connectors --tool <id> --edl` or `edsc connectors --export-all-edl ./connectors_edl`
  - Over `edsc agent-mcp`: `agent_search_connectors(query="...")` or `agent_export_connector_edl(tool="...")`
  - Over `edsc mcp` or `edsc daemon` `POST /mcp`: `mcp_tool_search(query="...")`

## 3. Lazy MCP Catalog for 1,000+ Tools (`mcp_tool_search`)
Instead of injecting hundreds of third-party schemas into agent prompts, index upstream stdio or remote Streamable-HTTP MCP hubs inside `mcp_upstreams.json` with `"always_expose": false`:
```json
{
  "name": "mcp_hub",
  "url": "https://mcp.example.com/mcp",
  "headers": { "Authorization": "Bearer ${MCP_HUB_API_KEY}" },
  "always_expose": false
}
```
Start either the standalone stdio bridge or the full daemon with `--upstreams mcp_upstreams.json` (or `EDSC_MCP_UPSTREAMS=mcp_upstreams.json`):
```bash
edsc mcp enterprise.edl --upstreams mcp_upstreams.json
edsc daemon enterprise.edl --production --upstreams mcp_upstreams.json
```
- Only `mcp_tool_search` stays loaded in the model's context initially; agents query `mcp_tool_search(query="shopify refund")` to promote just the 1–5 matching tools when needed.
- You can also bind any loaded upstream tool directly in `@egress`:
  `@egress #Order<FULFILLED> -> mcp "mcp_hub__shopify_fulfill" { order_id: task_id }`.

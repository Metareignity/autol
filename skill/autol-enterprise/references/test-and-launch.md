# Black-Box Testing, Bootstrapping & Running Live

## 1. Stage-Zero Black-Box World Simulation (`edsc sim-world`)
Before risking live capital or external customers, run the AST-driven world simulator against any valid `.edl`:
```bash
edsc sim-world enterprise.edl --events-per-route 3 --saas-chaos-every-n 2 --seed 42
```
What it proves end-to-end against a real `edsc daemon --production --require-live-ai` child process:
- Unauthenticated `POST` fails closed (`401`).
- Tampered webhook HMAC fails closed (`401`/`403`).
- Replayed webhooks fail idempotently (`409`).
- Every `@ingress` route (and unrouted entry queues when `@ingress`/`start:` are omitted) executes real worker transitions.
- Custom `@egress` endpoints survive injected `503` failures via `TransactionalOutbox` retries (`outbox_pending == 0`).
- Mid-run `SIGKILL` recovers cleanly from `kernel.wal` (`post_recovery_wal_seq >= pre_crash_wal_seq`).
- Ledger floors stay intact and simulated payments (`livemode=false`) never mark `benchmark_self_sustaining=true`.

## 2. Cryptographic Bootstrap & Strict Preflight
Generate steward Ed25519 keys, OIDC secret, internal mesh key, webhook HMAC secrets, and `live.env`:
```bash
edsc bootstrap enterprise.edl --data-dir data/live
```
Fill in AI provider credentials (`EDSC_OPENAI_API_KEY`, `EDSC_ANTHROPIC_API_KEY`, or `EDSC_ENABLE_CLI_AGENTS=1`) and your connector `EDSC_*_URL` / `EDSC_*_TOKEN` values in `data/live/live.env`, then run:
```bash
edsc preflight enterprise.edl --data-dir data/live --strict
```

## 3. Launch & Dual-Control Governance
Start the headless control plane:
```bash
edsc daemon enterprise.edl --production --data-dir data/live --env-file data/live/live.env --port 8080
```
Inspect & approve pending steward signatures (`HumanDecisionCard`):
- List pending: `GET /api/v1/founder/tasks`
- Sign locally with your private key (never put `.key` on untrusted hosts):
  ```bash
  edsc sign-decision card.json --key-file data/live/founder_steward.key --transition-id 0 --output signed.json
  ```
- Submit via `POST /api/v1/decisions/sign` with `Authorization: Bearer <operator.jwt>`.
- Monitor truth metrics: `GET /api/v1/organism/vitals`, `GET /api/v1/organism/benchmark`, `GET /api/v1/holons/pnl`, `/metrics`.

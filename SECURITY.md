# Security Policy

## Reporting a Vulnerability

**Please do not open public GitHub issues for security vulnerabilities.**

Report suspected vulnerabilities privately using **GitHub Private Vulnerability Reporting** on this repository (Security → Advisories → *Report a vulnerability*).

Include:
- Affected crate(s), endpoint, or CLI subcommand
- Minimal reproduction steps or proof-of-concept
- Potential impact (e.g., auth bypass, conservation violation, secret leak, SSRF, sandbox escape)

## Scope

Security-critical areas include:
- Authentication, JWT/JWKS validation, and RBAC (`edl-auth`, `edsc-cli`)
- Webhook membrane, HMAC verification, SSRF guards, MCP transports, and outbox egress (`edl-gateway`)
- Envelope encryption, KMS providers, and subject vaults (`edl-kms`)
- WORM audit journal and scrubbing (`edl-compliance`)
- WASM sandbox guard (`edl-wasm-guard`)
- Deterministic replay, ledger conservation, and Raft replication (`edl-kernel`, `edl-runtime`, `edl-raft`)

## Security Architecture Notes

- Non-FFI crates enforce `#![forbid(unsafe_code)]`.
- Cryptographic primitives come from audited RustCrypto crates (`chacha20poly1305`, `hmac`, `sha2`, `rsa`, `subtle`) and `ed25519-dalek` — never hand-rolled crypto.
- Mutating HTTP routes fail closed under strict/production auth.
- Supply-chain advisory exceptions are tracked transparently with justification and removal criteria in [.cargo/audit.toml](.cargo/audit.toml).

## Deployment Hardening Notes

- In `--production` mode, multi-node Raft (`EDSC_RAFT_PORT`) binds `0.0.0.0` (loopback in dev mode). Keep Raft traffic strictly on a private VPC or encrypted mesh (e.g., WireGuard, Tailscale, or internal Kubernetes ClusterIP), never exposed directly to the public internet, and set a strong `EDSC_INTERNAL_MESH_KEY`.
- Set strong random values for `EDSC_OIDC_SECRET` and `EDSC_KMS_KEK_HEX` (or configure an external KMS provider: Vault Transit, AWS KMS, GCP KMS, or Azure Key Vault).

## Supported Versions

Security fixes are applied to the latest commit on `main`.

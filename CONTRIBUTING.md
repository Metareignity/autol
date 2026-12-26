# Contributing to AutoL (`edsc`)

Thank you for your interest in contributing to AutoL.

## Contributor License Agreement (CLA)

Because this repository uses a split license (`Apache-2.0` for `edl-ast`, `edl-parser`, `edl-checker`, and `edl-ir`; `FSL-1.1-Apache-2.0` for the remaining 20 crates) and Metareignity operates separate commercial/cloud distributions, **all external contributors must agree to a Contributor License Agreement (CLA)** (plus sign off commits with `git commit -s` for Developer Certificate of Origin tracking) before pull requests can be merged.

By submitting a pull request prior to formal CLA automation being enabled, you represent that your contribution is your original work and that you have the right to submit it under the applicable crate license (`Apache-2.0` or `FSL-1.1-Apache-2.0`) — maintainers will confirm CLA execution before merge.

## Architecture & Coding Standards

Please read [AGENTS.md](AGENTS.md) before making changes. Key invariants enforced in CI:

1. **Inward dependencies only:** Layer *N* crates may only depend on Layer < *N*. Core crates (`edl-ast`, `edl-parser`, `edl-checker`, `edl-ir`, `edl-linker`, `edl-kernel`) must never depend on `tokio`, `axum`, or `reqwest`.
2. **Safety:** `#![forbid(unsafe_code)]` on all non-FFI crates; typed `thiserror` error hierarchies across crate boundaries; `Debug` implemented on all public types.
3. **Line endings:** LF only (CI rejects CRLF).
4. **Zero stubs / zero warnings:** No `todo!()` or `unimplemented!()` in production paths; zero Clippy warnings under `-D warnings`.
5. **No secrets or large third-party catalogs:** Never commit credentials, private resolver tables, or compiled binary blobs.
6. **Grammar / checker changes:** Any modification to `edl-parser/src/edl.pest` or `edl-checker/src/lib.rs` must bump `edl_checker::RULESET_VERSION` and its pinned hash in `crates/edsc-cli/tests/design_sync_tests.rs`.

## Before Opening a Pull Request

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo audit
```

Note: `cargo-deny` may report `FSL-1.1-Apache-2.0` as an unknown SPDX term in older releases; check [LICENSE](LICENSE) and each crate's `Cargo.toml` directly.

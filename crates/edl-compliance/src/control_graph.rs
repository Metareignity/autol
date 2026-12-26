//! Unified multi-framework Control Graph mapping AutoL's 10 canonical Proof-Carrying
//! Compliance controls to SOC 2, SOX 404, EU AI Act, ISO 27001/42001, GDPR, PCI SAQ-A, and DORA.
//!
//! All generated artifacts are auditor evidence packs derived from code and runtime state —
//! never fabricated legal attestations or CPA signatures.

use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;

/// One canonical AutoL technical control mapped across multiple compliance frameworks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanonicalControl {
    pub id: &'static str,
    pub title: &'static str,
    pub edl_rule: &'static str,
    pub enforcement: &'static str,
    pub mappings: BTreeMap<&'static str, &'static str>,
}

/// Returns the canonical 10-control graph enforced by AutoL.
pub fn canonical_control_graph() -> Vec<CanonicalControl> {
    let m = |pairs: &[(&'static str, &'static str)]| -> BTreeMap<&'static str, &'static str> {
        pairs.iter().copied().collect()
    };
    vec![
        CanonicalControl {
            id: "AUTOL-CTL-01",
            title: "Segregation of Duties (No Wildcard Treasury for AI)",
            edl_rule: "E2001 / dual_control_above",
            enforcement: "Compile-time + Wasm guard",
            mappings: m(&[
                ("SOX404", "ITGC-SoD-01"),
                ("SOC2", "CC6.1 / CC6.3"),
                ("ISO27001", "A.5.3"),
            ]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-02",
            title: "Least Privilege on AI Seats",
            edl_rule: "E2002 (scope / allow_tools / deny_tools)",
            enforcement: "Compile-time + Gateway permission check",
            mappings: m(&[
                ("SOC2", "CC6.1 / CC6.3"),
                ("ISO27001", "A.5.15 / A.8.2"),
                ("SOX404", "ITGC-ACC-01"),
            ]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-03",
            title: "Automated Offboarding & Credential Revocation",
            edl_rule: "E2003 (!revoke_on)",
            enforcement: "Compile-time + Runtime revocation hook",
            mappings: m(&[
                ("SOC2", "CC6.2"),
                ("ISO27001", "A.5.18"),
                ("SOX404", "ITGC-TERM-01"),
            ]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-04",
            title: "Human Oversight & Uncertain-Band Escalation",
            edl_rule: "E2004 (@decision escalate_band) + sla_seconds (E0802)",
            enforcement: "Compile-time + DecisionDriver band router",
            mappings: m(&[
                ("EU_AI_ACT", "Art. 14"),
                ("ISO42001", "A.9.3"),
                ("DORA", "Art. 11"),
            ]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-05",
            title: "Payment Card Data Ban (PCI Scope Minimization)",
            edl_rule: "E0801 / E2005",
            enforcement: "Compile-time entity field ban + hosted Stripe Checkout",
            mappings: m(&[("PCI_SAQ_A", "Req. 3.2 / SAQ-A")]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-06",
            title: "Data Classification & Crypto-Shredding Erasure",
            edl_rule: "E2006 (@pii / @phi / @cui)",
            enforcement: "Compile-time tag check + SubjectVault DEK shred + PII-free WORM",
            mappings: m(&[
                ("GDPR", "Art. 5 / Art. 17 / Art. 30 / Art. 32"),
                ("ISO27001", "A.5.12 / A.8.11"),
            ]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-07",
            title: "Operational Resilience & Failure Recovery Edges",
            edl_rule: "E2007 (AI ok: requires err:) + E1801-E1805",
            enforcement: "Compile-time + edsc sim-world SIGKILL recovery",
            mappings: m(&[
                ("DORA", "Art. 11 / Art. 25"),
                ("SOC2", "A1.2 / CC7.4"),
                ("ISO27001", "A.5.29 / A.5.30"),
            ]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-08",
            title: "Immutable Change Management & GitOps Trials",
            edl_rule: "RULESET_VERSION pin + design_sync + evolution_trials",
            enforcement: "CI + health-gated rollout + auto-revert",
            mappings: m(&[
                ("SOC2", "CC8.1"),
                ("SOX404", "ITGC-CHG-01"),
                ("ISO27001", "A.8.32"),
            ]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-09",
            title: "Tamper-Evident WORM Audit Trail & Replay",
            edl_rule: "WormAuditJournal + DecisionExecutionProof + CliExecutionProof",
            enforcement: "SHA-256 hash chain + Ed25519 signatures",
            mappings: m(&[
                ("SOC2", "PI1.1 / CC7.2"),
                ("EU_AI_ACT", "Art. 12"),
                ("ISO42001", "A.6.2.8"),
                ("SOX404", "ITGC-LOG-01"),
            ]),
        },
        CanonicalControl {
            id: "AUTOL-CTL-10",
            title: "Encryption at Rest & Zero Ambient Secret Leakage",
            edl_rule: "edl-kms EnvelopeCipher + ALL_VENDOR_LLM_KEYS scrub",
            enforcement: "ChaCha20-Poly1305 AEAD + subprocess env scrubbing",
            mappings: m(&[
                ("SOC2", "CC6.8"),
                ("GDPR", "Art. 32"),
                ("ISO27001", "A.8.24"),
            ]),
        },
    ]
}

/// Summary inputs extracted from the compiled EDL AST for pack generation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompliancePackInput {
    pub enterprise_name: String,
    pub ruleset_version: u32,
    pub generated_at_sec: u64,
    pub profiles: Vec<String>,
    pub ai_actors: Vec<String>,
    pub sensitive_fields: Vec<String>,
    pub decision_gates: Vec<String>,
    pub revocation_rules: usize,
    pub worm_head_hash_hex: String,
    pub worm_record_count: usize,
}

/// Renders all auditor-ready compliance pack files as `(filename, content)`.
pub fn render_compliance_pack(input: &CompliancePackInput) -> Vec<(String, String)> {
    render_compliance_pack_signed(input, None)
}

fn build_pack_sig_json(
    manifest_hash: &str,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> serde_json::Value {
    if let Some(key) = signing_key {
        use ed25519_dalek::Signer;
        let sig_bytes = key.sign(manifest_hash.as_bytes()).to_bytes();
        let sig_hex: String = sig_bytes.iter().map(|b| format!("{b:02x}")).collect();
        let pk_hex: String = key
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        json!({
            "manifest_sha256": manifest_hash,
            "algorithm": "ed25519",
            "public_key_hex": pk_hex,
            "signature_hex": sig_hex,
        })
    } else {
        json!({
            "manifest_sha256": manifest_hash,
            "algorithm": "sha256-unsigned",
            "note": "Provide EDSC_FOUNDER_SIGNING_KEY (64-hex Ed25519 seed) for a signed pack.",
        })
    }
}

/// Renders all auditor-ready compliance pack files and optionally signs `pack.manifest.json`
/// with an Ed25519 steward/daemon signing key in `pack.sig.json`.
pub fn render_compliance_pack_signed(
    input: &CompliancePackInput,
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> Vec<(String, String)> {
    let controls = canonical_control_graph();
    let disclaimer = "Generated technical evidence and draft documentation from the EDL AST and WORM journal. Not a legal certification, CPA SOC 2 attestation, or HIPAA BAA.";

    let oscal_ssp = json!({
        "system-security-plan": {
            "uuid": format!("autol-ssp-{}-{}", input.enterprise_name, input.generated_at_sec),
            "metadata": {
                "title": format!("{} — AutoL Proof-Carrying Compliance SSP", input.enterprise_name),
                "version": format!("ruleset-{}", input.ruleset_version),
                "remarks": disclaimer,
            },
            "system-characteristics": {
                "system-name": input.enterprise_name,
                "status": {
                    "state": if input.worm_record_count > 0 { "operational" } else { "under-investigation" }
                },
                "profiles": input.profiles,
                "ai-actors": input.ai_actors,
                "sensitive-fields": input.sensitive_fields,
                "decision-gates": input.decision_gates,
                "worm-head-hash": input.worm_head_hash_hex,
                "worm-records": input.worm_record_count,
            },
            "control-implementation": {
                "implemented-requirements": controls.iter().map(|c| json!({
                    "control-id": c.id,
                    "title": c.title,
                    "edl-rule": c.edl_rule,
                    "enforcement": c.enforcement,
                    "framework-mappings": c.mappings,
                })).collect::<Vec<_>>()
            }
        }
    });

    let mut matrix = format!(
        "# Control Traceability Matrix — {}\n\n> {}\n\n| Control | Title | EDL Rule | Enforcement | Framework Mappings |\n| :--- | :--- | :--- | :--- | :--- |\n",
        input.enterprise_name, disclaimer
    );
    for c in &controls {
        let maps = c
            .mappings
            .iter()
            .map(|(k, v)| format!("{k}:{v}"))
            .collect::<Vec<_>>()
            .join(", ");
        matrix.push_str(&format!(
            "| {} | {} | `{}` | {} | {} |\n",
            c.id, c.title, c.edl_rule, c.enforcement, maps
        ));
    }

    let policies = format!(
        "# Security & Governance Policies (Draft) — {}\n\n> {}\n\n## 1. Access Control & Least Privilege\n- Ruleset: `v{}`\n- AI actors governed by explicit `scope:`, `allow_tools`, and `deny_tools`: {}\n\n## 2. Offboarding & Revocation\n- Declared `!revoke_on` rules: {}\n\n## 3. Change Management\n- All topology changes are verified via `edsc check` and tracked under GitOps `design_sync` and evolution trials.\n\n## 4. Audit Trail Integrity\n- WORM records verified: {} (head hash `{}`)\n",
        input.enterprise_name,
        disclaimer,
        input.ruleset_version,
        if input.ai_actors.is_empty() { "none".into() } else { input.ai_actors.join(", ") },
        input.revocation_rules,
        input.worm_record_count,
        input.worm_head_hash_hex
    );

    let ai_cards = format!(
        "# EU AI Act Annex IV & Model Cards (Draft) — {}\n\n> {}\n\n## AI Actors\n{}\n\n## Declared `@decision` Gates\n{}\n",
        input.enterprise_name,
        disclaimer,
        if input.ai_actors.is_empty() { "- None declared".into() } else { input.ai_actors.iter().map(|a| format!("- `{a}`")).collect::<Vec<_>>().join("\n") },
        if input.decision_gates.is_empty() { "- None declared".into() } else { input.decision_gates.iter().map(|d| format!("- `{d}`")).collect::<Vec<_>>().join("\n") },
    );

    let ropa = format!(
        "# GDPR Record of Processing Activities (RoPA) & DPIA Draft — {}\n\n> {}\n\n## Classified Sensitive Fields\n{}\n\n## Erasure Mechanism\n- `@pii` / `@phi` / `@cui` fields are encrypted under per-subject DEKs (`edl-kms::SubjectVault`).\n- `scrub_sensitive_payload` redacts raw values before appending to `WormAuditJournal`, enabling irreversible crypto-shredding without breaking the audit hash chain.\n",
        input.enterprise_name,
        disclaimer,
        if input.sensitive_fields.is_empty() { "- None tagged (add `@pii` / `@phi` / `@cui` to entity fields holding personal data)".into() } else { input.sensitive_fields.iter().map(|f| format!("- `{f}`")).collect::<Vec<_>>().join("\n") },
    );

    let verify_sh = format!(
        "#!/usr/bin/env bash\nset -euo pipefail\nEDL=\"${{1:?usage: ./verify_audit.sh path/to/enterprise.edl}}\"\nDIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\necho \"==> Verifying {} under RULESET_VERSION {}\"\nedsc verify-pack \"$DIR\"\nedsc check \"$EDL\"\nedsc audit \"$EDL\"\necho \"[OK] Compliance baseline, pack manifest, and Ed25519 signature verified.\"\n",
        input.enterprise_name, input.ruleset_version
    );

    let per_framework = |framework: &str, auto_ev: &str, human_req: &str| -> String {
        serde_json::to_string_pretty(&json!({
            "framework": framework,
            "enterprise": input.enterprise_name,
            "ruleset_version": input.ruleset_version,
            "generated_at_sec": input.generated_at_sec,
            "worm_head_hash": input.worm_head_hash_hex,
            "worm_records": input.worm_record_count,
            "automated_evidence": auto_ev,
            "human_legal_action_required": human_req,
            "disclaimer": disclaimer,
        }))
        .unwrap_or_default()
    };

    let external_checklist = format!(
        "# External & Legal Checklist (Non-Code Items) — {}\n\n> {}\n\nThis checklist explicitly separates responsibilities **outside software** from the automated technical controls enforced by AutoL (`RULESET_VERSION = {}`). Complete and sign each applicable item with your auditor or legal counsel.\n\n- [ ] **1. Vendor DPAs, SCCs & BAAs** (`SOC2 CC9.2`, `GDPR Art. 28`, `HIPAA`): Confirm `vendor_compliance.json` contains only live approved vendors with real artifact SHA-256 digests, signed DPAs (and BAAs for `HIPAA`), and future expiry dates.\n- [ ] **2. Physical Datacenter Attestation** (`SOC2 CC6.4`, `ISO27001 A.7`): Attach cloud provider SOC 2 / ISO 27001 datacenter cert (AWS, GCP, Hetzner, OVH) — or document on-prem room locks, cameras, UPS, fire suppression, and disk disposal.\n- [ ] **3. Operating-Effectiveness Window** (`SOC2 Type II`): Run continuously until `edsc host-audit` reports `type2_continuous_evidence_ready: true` (>= 180 days observed, max silent gap <= 24h).\n- [ ] **4. Independent Third-Party Attestations** (`SOC2`, `SOX404`, `PCI SAQ-A`, `ISO27001/42001`, `EU AI Act`): Engage accredited CPA, ISO registrar, merchant officer (annual SAQ-A), or EU notified body where applicable.\n- [ ] **5. Hardware-Mandated Verticals** (`CMMC`/`FedRAMP`, `FINRA 17a-4`): Configure a FIPS 140-3 validated KMS/HSM endpoint and S3 Object Lock (`COMPLIANCE` mode) WORM mirror bucket when required by regulation.\n- [ ] **6. Human Governance & Incident Contacts** (`GDPR Art. 33`, `DORA Art. 19`, `ISO27001 A.6`): Maintain written incident-response playbook, 72-hour breach-notification contacts, background checks, and annual security awareness training.\n\n## Sign-Off\n- Compliance Officer / Owner: ______________________  Date: ______________\n- Independent Auditor (if applicable): ___________  Date: ______________\n",
        input.enterprise_name, disclaimer, input.ruleset_version
    );

    let mut files = vec![
        (
            "oscal-ssp.json".to_string(),
            serde_json::to_string_pretty(&oscal_ssp).unwrap_or_default(),
        ),
        ("control-matrix.md".to_string(), matrix),
        ("policies.md".to_string(), policies),
        ("ai-model-cards.md".to_string(), ai_cards),
        ("gdpr-ropa-dpia.md".to_string(), ropa),
        ("external-checklist.md".to_string(), external_checklist),
        (
            "soc2-evidence.json".to_string(),
            per_framework(
                "SOC2",
                "E2002 positive least privilege, E2003 reachable !revoke_on, HMAC ingress, WORM chain",
                "External KMS/backups, written HR/incident policies, independent CPA attestation",
            ),
        ),
        (
            "sox-sod-population.json".to_string(),
            per_framework(
                "SOX404",
                "E2001 treasury disbursement SoD, linear conservation, Wasm floors, 100% WAL population",
                "Fiscal-period close sign-off and external auditor opinion",
            ),
        ),
        (
            "eu-ai-act-annex-iv.json".to_string(),
            per_framework(
                "EU_AI_ACT",
                "E2004 escalate_band + *human oversight seat, DecisionExecutionProof, declared drivers",
                "Conformity assessment, legal risk-tier determination, notified body where applicable",
            ),
        ),
        (
            "gdpr-ropa.json".to_string(),
            per_framework(
                "GDPR",
                "E2006 mandatory PII field tags, SubjectVault persistent DEK crypto-shredding, PII-free WORM",
                "Lawful basis review, controller/DPO sign-off, DPAs with subprocessors",
            ),
        ),
        (
            "pci-saq-a-check.json".to_string(),
            per_framework(
                "PCI_SAQ_A",
                "E0801 entity card-field ban, Luhn PAN redactor, hosted Stripe Checkout",
                "Annual SAQ-A signed by merchant officer",
            ),
        ),
        (
            "dora-resilience.json".to_string(),
            per_framework(
                "DORA",
                "E2007 err: recovery without silent self-loop, edsc sim-world SIGKILL recovery proof",
                "ICT third-party register and statutory incident reporting timelines",
            ),
        ),
        ("verify_audit.sh".to_string(), verify_sh),
    ];

    use sha2::{Digest, Sha256};
    let mut manifest_map = BTreeMap::new();
    for (name, body) in &files {
        let digest = format!("{:x}", Sha256::digest(body.as_bytes()));
        manifest_map.insert(name.clone(), digest);
    }
    let manifest_json = serde_json::to_string_pretty(&json!({
        "enterprise": input.enterprise_name,
        "ruleset_version": input.ruleset_version,
        "generated_at_sec": input.generated_at_sec,
        "files": manifest_map,
    }))
    .unwrap_or_default();
    let manifest_hash = format!("{:x}", Sha256::digest(manifest_json.as_bytes()));
    files.push(("pack.manifest.json".to_string(), manifest_json));
    let sig_json = build_pack_sig_json(&manifest_hash, signing_key);
    files.push((
        "pack.sig.json".to_string(),
        serde_json::to_string_pretty(&sig_json).unwrap_or_default(),
    ));
    files
}

/// Structured result of pure-Rust verification via [`verify_compliance_pack_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackVerificationReport {
    pub enterprise: String,
    pub ruleset_version: u32,
    pub files_verified: usize,
    pub manifest_sha256: String,
    pub algorithm: String,
    pub signature_verified: bool,
    pub public_key_hex: Option<String>,
}

fn decode_hex(s: &str) -> Result<Vec<u8>, crate::error::ComplianceError> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(crate::error::ComplianceError::PackVerificationFailed(
            "Invalid hex encoding in pack.sig.json".to_string(),
        ));
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for i in (0..trimmed.len()).step_by(2) {
        let byte = u8::from_str_radix(&trimmed[i..i + 2], 16).map_err(|_| {
            crate::error::ComplianceError::PackVerificationFailed(
                "Invalid hex byte in pack.sig.json".to_string(),
            )
        })?;
        out.push(byte);
    }
    Ok(out)
}

/// Verifies every file SHA-256 hash in `pack.manifest.json`, checks `pack.sig.json`'s
/// `manifest_sha256`, and performs pure-Rust Ed25519 signature verification (zero Python/OpenSSL
/// dependency). Rejects unsigned packs unless `allow_unsigned` is explicitly `true`.
pub fn verify_compliance_pack_dir(
    dir: &std::path::Path,
    expected_pubkey_hex: Option<&str>,
    allow_unsigned: bool,
) -> Result<PackVerificationReport, crate::error::ComplianceError> {
    use crate::error::ComplianceError;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use sha2::{Digest, Sha256};

    let manifest_path = dir.join("pack.manifest.json");
    let manifest_raw = std::fs::read(&manifest_path).map_err(|e| {
        ComplianceError::Io(format!("Failed reading {}: {}", manifest_path.display(), e))
    })?;
    let manifest_sha256 = format!("{:x}", Sha256::digest(&manifest_raw));
    let manifest_val: serde_json::Value = serde_json::from_slice(&manifest_raw).map_err(|e| {
        ComplianceError::Serialization(format!("Invalid pack.manifest.json: {}", e))
    })?;
    let enterprise = manifest_val
        .get("enterprise")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let ruleset_version = manifest_val
        .get("ruleset_version")
        .and_then(|v| v.as_u64())
        .unwrap_or(0) as u32;
    let files_obj = manifest_val
        .get("files")
        .and_then(|v| v.as_object())
        .ok_or_else(|| {
            ComplianceError::PackVerificationFailed("pack.manifest.json missing 'files' object".into())
        })?;

    for (name, expected_val) in files_obj {
        if name.contains("..") || name.starts_with('/') || name.starts_with('\\') {
            return Err(ComplianceError::PackVerificationFailed(format!(
                "Unsafe manifest path entry: '{}'",
                name
            )));
        }
        let expected_hex = expected_val.as_str().ok_or_else(|| {
            ComplianceError::PackVerificationFailed(format!(
                "Manifest entry '{}' is not a SHA-256 string",
                name
            ))
        })?;
        let target = dir.join(name);
        let bytes = std::fs::read(&target).map_err(|e| {
            ComplianceError::PackVerificationFailed(format!(
                "Missing or unreadable file '{}': {}",
                name, e
            ))
        })?;
        let actual_hex = format!("{:x}", Sha256::digest(&bytes));
        if !actual_hex.eq_ignore_ascii_case(expected_hex) {
            return Err(ComplianceError::PackVerificationFailed(format!(
                "SHA-256 mismatch for '{}' (expected {}, got {})",
                name, expected_hex, actual_hex
            )));
        }
    }

    let sig_path = dir.join("pack.sig.json");
    let sig_raw = std::fs::read(&sig_path).map_err(|e| {
        ComplianceError::Io(format!("Failed reading {}: {}", sig_path.display(), e))
    })?;
    let sig_val: serde_json::Value = serde_json::from_slice(&sig_raw)
        .map_err(|e| ComplianceError::Serialization(format!("Invalid pack.sig.json: {}", e)))?;
    let sig_manifest_hash = sig_val
        .get("manifest_sha256")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            ComplianceError::PackVerificationFailed("pack.sig.json missing 'manifest_sha256'".into())
        })?;
    if !sig_manifest_hash.eq_ignore_ascii_case(&manifest_sha256) {
        return Err(ComplianceError::PackVerificationFailed(format!(
            "pack.manifest.json digest mismatch (sig {}, actual {})",
            sig_manifest_hash, manifest_sha256
        )));
    }

    let algorithm = sig_val
        .get("algorithm")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    match algorithm.as_str() {
        "ed25519" => {
            let pk_hex = sig_val
                .get("public_key_hex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ComplianceError::PackVerificationFailed("Missing 'public_key_hex'".into())
                })?;
            if let Some(pinned) = expected_pubkey_hex {
                if !pk_hex.eq_ignore_ascii_case(pinned.trim()) {
                    return Err(ComplianceError::PackVerificationFailed(format!(
                        "Signing public key {} does not match expected pin {}",
                        pk_hex, pinned
                    )));
                }
            }
            let sig_hex = sig_val
                .get("signature_hex")
                .and_then(|v| v.as_str())
                .ok_or_else(|| {
                    ComplianceError::PackVerificationFailed("Missing 'signature_hex'".into())
                })?;
            let pk_bytes: [u8; 32] = decode_hex(pk_hex)?.try_into().map_err(|_| {
                ComplianceError::PackVerificationFailed("Ed25519 public key must be 32 bytes".into())
            })?;
            let sig_bytes: [u8; 64] = decode_hex(sig_hex)?.try_into().map_err(|_| {
                ComplianceError::PackVerificationFailed("Ed25519 signature must be 64 bytes".into())
            })?;
            let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| {
                ComplianceError::PackVerificationFailed(format!("Invalid Ed25519 public key: {}", e))
            })?;
            let sig = Signature::from_bytes(&sig_bytes);
            vk.verify(manifest_sha256.as_bytes(), &sig).map_err(|_| {
                ComplianceError::PackVerificationFailed(
                    "Ed25519 signature verification failed over manifest_sha256".into(),
                )
            })?;
            Ok(PackVerificationReport {
                enterprise,
                ruleset_version,
                files_verified: files_obj.len(),
                manifest_sha256,
                algorithm,
                signature_verified: true,
                public_key_hex: Some(pk_hex.to_string()),
            })
        }
        "sha256-unsigned" if allow_unsigned && expected_pubkey_hex.is_none() => {
            Ok(PackVerificationReport {
                enterprise,
                ruleset_version,
                files_verified: files_obj.len(),
                manifest_sha256,
                algorithm,
                signature_verified: false,
                public_key_hex: None,
            })
        }
        other => Err(ComplianceError::PackVerificationFailed(format!(
            "Pack algorithm '{}' rejected (provide Ed25519-signed pack or pass --allow-unsigned)",
            other
        ))),
    }
}

/// Copies verified vendor evidence artifacts into `<pack_dir>/vendor_evidence/<rel>`, inserts
/// their SHA-256 digests into `pack.manifest.json`, and updates (and re-signs when `signing_key`
/// is supplied) `pack.sig.json`. Every file added is verified by [`verify_compliance_pack_dir`].
pub fn attach_evidence_files_to_pack_dir(
    pack_dir: &std::path::Path,
    evidence_files: &[(String, std::path::PathBuf)],
    signing_key: Option<&ed25519_dalek::SigningKey>,
) -> Result<usize, crate::error::ComplianceError> {
    use crate::error::ComplianceError;
    use sha2::{Digest, Sha256};

    if evidence_files.is_empty() {
        return Ok(0);
    }

    let manifest_path = pack_dir.join("pack.manifest.json");
    let manifest_raw = std::fs::read(&manifest_path).map_err(|e| {
        ComplianceError::Io(format!("Failed reading {}: {}", manifest_path.display(), e))
    })?;
    let mut manifest_val: serde_json::Value = serde_json::from_slice(&manifest_raw).map_err(|e| {
        ComplianceError::Serialization(format!("Invalid pack.manifest.json: {}", e))
    })?;
    let files_obj = manifest_val
        .get_mut("files")
        .and_then(|v| v.as_object_mut())
        .ok_or_else(|| {
            ComplianceError::PackVerificationFailed("pack.manifest.json missing 'files' object".into())
        })?;

    let evidence_root = pack_dir.join("vendor_evidence");
    std::fs::create_dir_all(&evidence_root).map_err(|e| {
        ComplianceError::Io(format!("Failed creating {}: {}", evidence_root.display(), e))
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&evidence_root, std::fs::Permissions::from_mode(0o700));
    }

    for (rel, src_abs) in evidence_files {
        if rel.is_empty() || rel.contains("..") || rel.starts_with('/') || rel.contains('\\') {
            return Err(ComplianceError::PackVerificationFailed(format!(
                "Unsafe vendor evidence relative path: '{}'",
                rel
            )));
        }
        let dest = evidence_root.join(rel);
        if let Some(parent) = dest.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                ComplianceError::Io(format!("Failed creating {}: {}", parent.display(), e))
            })?;
        }
        let bytes = std::fs::read(src_abs).map_err(|e| {
            ComplianceError::Io(format!("Failed reading evidence {}: {}", src_abs.display(), e))
        })?;
        let digest = format!("{:x}", Sha256::digest(&bytes));
        std::fs::write(&dest, &bytes).map_err(|e| {
            ComplianceError::Io(format!("Failed writing evidence {}: {}", dest.display(), e))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o600));
        }
        files_obj.insert(format!("vendor_evidence/{}", rel), serde_json::Value::String(digest));
    }

    let updated_manifest = serde_json::to_string_pretty(&manifest_val).map_err(|e| {
        ComplianceError::Serialization(format!("Failed serializing pack.manifest.json: {}", e))
    })?;
    std::fs::write(&manifest_path, updated_manifest.as_bytes()).map_err(|e| {
        ComplianceError::Io(format!("Failed writing {}: {}", manifest_path.display(), e))
    })?;
    let manifest_hash = format!("{:x}", Sha256::digest(updated_manifest.as_bytes()));
    let sig_json = build_pack_sig_json(&manifest_hash, signing_key);
    let sig_path = pack_dir.join("pack.sig.json");
    let sig_body = serde_json::to_string_pretty(&sig_json).unwrap_or_default();
    std::fs::write(&sig_path, sig_body).map_err(|e| {
        ComplianceError::Io(format!("Failed writing {}: {}", sig_path.display(), e))
    })?;

    Ok(evidence_files.len())
}

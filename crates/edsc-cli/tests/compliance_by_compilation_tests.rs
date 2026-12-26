//! Proof-Carrying Compliance tests:
//! - Compulsory Pass 20 rules (E2001-E2008) refuse non-compliant designs unconditionally
//! - `@compliance [...]` and `@pii`/`@phi`/`@cui` field tags round-trip cleanly
//! - SubjectVault crypto-shredding + PII-scrubbed WormAuditJournal preserve hash-chain integrity
//! - `render_compliance_pack` emits all 6 auditor artifacts including valid OSCAL SSP JSON

use edl_checker::check_ast;
use edl_compliance::{
    canonical_control_graph, render_compliance_pack, scrub_sensitive_payload, CompliancePackInput,
    WormAuditJournal,
};
use edl_kms::{LocalKekProvider, SubjectVault};
use edl_parser::parse_edl;
use std::sync::Arc;

const VALID_BASE: &str = r#"@enterprise CompliantCorp {
    $ledger Treasury<USD> { init: 1000, floor: 100, role: operating }
    #entity Ticket { id: string, email: string @pii }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    #entity Termination { id: string }
    ~fsm #Termination: [OPEN -> REVOKED] end: [REVOKED]
    *human oversight { headcount: 1, shifts: 1, wage_daily: 0, driver: "human", ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(1.0, 0.2) } }
    #Termination<OPEN> -> *oversight
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Termination<REVOKED>
        err: ?escalate -> #Termination<OPEN>
    !revoke_on #Termination<REVOKED> performer
    *ai worker {
        headcount: 1,
        shifts: 1,
        wage_daily: 0,
        scope: ["docs/*"],
        allow_tools: ["docs:read"],
        deny_tools: ["treasury:*"],
        driver: "claude",
        ~dist { latency: LogNormal(1.0, 0.2), pass: Beta(9.0, 1.0), cost: Gamma(1.0, 1.0) }
    }
    #Ticket<NEW> -> *worker
        task: "handle_ticket" { difficulty: D5_Pinnacle, accuracy: Standard, risk: low, domain: CustomerSupport, category: TicketTriage, sla_seconds: 300 }
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    @decision #Ticket<NEW> {
        driver: "mammoth-1",
        questions: { is_spam: bool },
        escalate_band: [0.35, 0.75],
        on_reject: #Ticket<FAILED>
    }
    @compliance [SOC2, SOX404, EU_AI_ACT, GDPR, PCI_SAQ_A, DORA]
    @stewards { seats: [*oversight], quorum: 1 }
}"#;

#[test]
fn valid_compliant_enterprise_passes_and_round_trips_tags_and_profiles() {
    let ast = parse_edl(VALID_BASE).expect("valid compliant EDL should parse");
    check_ast(&ast).expect("valid compliant EDL must pass all checker passes including Pass 20");
    assert_eq!(ast.compliance_profiles.len(), 6);
    assert_eq!(
        ast.entities[0].field_tags.get("email").map(Vec::as_slice),
        Some(["pii".to_string()].as_slice())
    );
    let reparsed = parse_edl(&ast.to_edl()).expect("round-tripped EDL must reparse");
    check_ast(&reparsed).expect("round-tripped EDL must still pass");
    assert_eq!(reparsed.compliance_profiles.len(), 6);
    assert_eq!(
        reparsed.entities[0].field_tags.get("email").map(Vec::as_slice),
        Some(["pii".to_string()].as_slice())
    );
}

#[test]
fn compulsory_pass20_refuses_every_non_compliant_pattern() {
    // E2001: wildcard treasury grant without deny_tools
    let e2001 = VALID_BASE
        .replace("allow_tools: [\"docs:read\"]", "allow_tools: [\"treasury:*\"]")
        .replace("deny_tools: [\"treasury:*\"],", "");
    let errs = check_ast(&parse_edl(&e2001).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2001"), "expected E2001: {errs:?}");

    // E2002: AI actor with no scope, allow_tools, or deny_tools
    let e2002 = VALID_BASE
        .replace("scope: [\"docs/*\"],", "")
        .replace("allow_tools: [\"docs:read\"],", "")
        .replace("deny_tools: [\"treasury:*\"],", "");
    let errs = check_ast(&parse_edl(&e2002).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2002"), "expected E2002: {errs:?}");

    // E2003: AI actor present with no !revoke_on
    let e2003 = VALID_BASE.replace("!revoke_on #Termination<REVOKED> performer", "");
    let errs = check_ast(&parse_edl(&e2003).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2003"), "expected E2003: {errs:?}");

    // E2004: @decision missing escalate_band
    let e2004 = VALID_BASE.replace("escalate_band: [0.35, 0.75],", "");
    let errs = check_ast(&parse_edl(&e2004).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2004"), "expected E2004: {errs:?}");

    // E2006: unknown field classification tag + untagged PII field name
    let e2006 = VALID_BASE.replace("@pii", "@secret_foo");
    let errs = check_ast(&parse_edl(&e2006).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2006"), "expected E2006: {errs:?}");
    let e2006_untagged = VALID_BASE.replace("email: string @pii", "email: string");
    let errs = check_ast(&parse_edl(&e2006_untagged).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2006"), "expected E2006 for untagged email: {errs:?}");

    // E2007: AI transition with ok: but no err:, and err: == ok:
    let e2007 = VALID_BASE.replace("err: ?escalate -> #Ticket<FAILED>", "");
    let errs = check_ast(&parse_edl(&e2007).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2007"), "expected E2007: {errs:?}");
    let e2007_same = VALID_BASE.replace("err: ?escalate -> #Ticket<FAILED>", "err: ?escalate -> #Ticket<DONE>");
    let errs = check_ast(&parse_edl(&e2007_same).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2007"), "expected E2007 for err==ok: {errs:?}");

    // E2008: unknown @compliance profile
    let e2008 = VALID_BASE.replace("PCI_SAQ_A", "MADE_UP_CERT");
    let errs = check_ast(&parse_edl(&e2008).unwrap()).unwrap_err();
    assert!(errs.iter().any(|e| e.code == "E2008"), "expected E2008: {errs:?}");
}

#[test]
fn crypto_shredding_and_pii_free_worm_preserve_chain_integrity() {
    let kms = LocalKekProvider::new();
    let kek_id = kms.provision_random_kek("subject-kek");
    let vault = SubjectVault::new(Arc::new(kms), kek_id);

    let secret_email = b"alice@example.com";
    let sealed = vault
        .encrypt_field("subj_42", "email", secret_email)
        .expect("encrypt pii");
    assert_eq!(vault.decrypt_field(&sealed).unwrap(), secret_email);

    let scrubbed = scrub_sensitive_payload(
        r#"{"ticket_id": 7, "email": "alice@example.com", "note": "help"}"#,
        &["email"],
        "subj_42",
    );
    assert!(!scrubbed.contains("alice@example.com"), "PII leaked: {scrubbed}");
    assert!(scrubbed.contains("subj_42"));

    let mut journal = WormAuditJournal::new();
    journal.append(100, "TicketCreated", "gateway", scrubbed, None);
    assert!(journal.verify_integrity().is_ok());

    // Shred subject DEK -> ciphertext permanently unrecoverable, WORM chain intact
    assert!(vault.shred_subject("subj_42"));
    assert!(vault.is_shredded("subj_42"));
    assert!(vault.decrypt_field(&sealed).is_err());
    assert!(journal.verify_integrity().is_ok());
}

#[test]
fn compliance_pack_emits_all_six_artifacts_and_valid_oscal() {
    assert_eq!(canonical_control_graph().len(), 10);
    let pack = render_compliance_pack(&CompliancePackInput {
        enterprise_name: "CompliantCorp".into(),
        ruleset_version: edl_checker::RULESET_VERSION,
        generated_at_sec: 1_700_000_000,
        profiles: vec!["SOC2".into(), "SOX404".into(), "GDPR".into()],
        ai_actors: vec!["worker (claude)".into()],
        sensitive_fields: vec!["#Ticket.email: @pii".into()],
        decision_gates: vec!["#Ticket<NEW> (driver=mammoth-1)".into()],
        revocation_rules: 1,
        worm_head_hash_hex: "abcd1234".into(),
        worm_record_count: 1,
    });
    assert_eq!(pack.len(), 15);
    assert!(pack.iter().any(|(n, _)| n == "external-checklist.md"));
    let (_, oscal_json) = pack.iter().find(|(n, _)| n == "oscal-ssp.json").unwrap();
    let v: serde_json::Value = serde_json::from_str(oscal_json).expect("valid OSCAL JSON");
    assert_eq!(
        v["system-security-plan"]["control-implementation"]["implemented-requirements"]
            .as_array()
            .unwrap()
            .len(),
        10
    );
    assert!(pack.iter().any(|(n, _)| n == "pack.manifest.json"));
    assert!(pack.iter().any(|(n, _)| n == "pack.sig.json"));
    assert!(pack.iter().any(|(n, _)| n == "soc2-evidence.json"));
    assert!(pack.iter().any(|(n, _)| n == "sox-sod-population.json"));
    assert!(pack.iter().any(|(n, _)| n == "eu-ai-act-annex-iv.json"));
    assert!(pack.iter().any(|(n, _)| n == "gdpr-ropa.json"));
    assert!(pack.iter().any(|(n, _)| n == "pci-saq-a-check.json"));
    assert!(pack.iter().any(|(n, _)| n == "dora-resilience.json"));
}

#[test]
fn worm_append_scrubbed_redacts_pans_and_pii_and_pack_signature_verifies() {
    use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
    use edl_compliance::{is_luhn_pan, redact_luhn_pans, render_compliance_pack_signed};

    assert!(is_luhn_pan("4111111111111111"));
    assert!(!is_luhn_pan("4111111111111112"));
    assert_eq!(
        redact_luhn_pans("card=4111-1111-1111-1111 ok"),
        "card=[REDACTED_PAN] ok"
    );

    let mut journal = WormAuditJournal::new();
    let rec = journal.append_scrubbed(
        10,
        "WebhookReceived",
        "gateway",
        r#"{"email":"bob@example.com","note":"4111 1111 1111 1111"}"#,
        &["email"],
        "subj_bob",
        None,
    );
    assert!(!rec.payload_json.contains("bob@example.com"));
    assert!(!rec.payload_json.contains("4111 1111 1111 1111"));
    assert!(rec.payload_json.contains("[REDACTED_PAN]"));
    assert!(journal.verify_integrity().is_ok());

    let key = SigningKey::from_bytes(&[7u8; 32]);
    let pack = render_compliance_pack_signed(
        &CompliancePackInput {
            enterprise_name: "SignedCorp".into(),
            ruleset_version: edl_checker::RULESET_VERSION,
            generated_at_sec: 1_700_000_001,
            profiles: vec!["SOC2".into()],
            ai_actors: vec!["worker (claude)".into()],
            sensitive_fields: vec!["#Ticket.email: @pii".into()],
            decision_gates: vec![],
            revocation_rules: 1,
            worm_head_hash_hex: "deadbeef".into(),
            worm_record_count: 1,
        },
        Some(&key),
    );
    let (_, sig_raw) = pack.iter().find(|(n, _)| n == "pack.sig.json").unwrap();
    let sig_val: serde_json::Value = serde_json::from_str(sig_raw).unwrap();
    assert_eq!(sig_val["algorithm"], "ed25519");
    let manifest_sha = sig_val["manifest_sha256"].as_str().unwrap();
    let pk_hex = sig_val["public_key_hex"].as_str().unwrap();
    let sig_hex = sig_val["signature_hex"].as_str().unwrap();
    let from_hex = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let pk = VerifyingKey::from_bytes(&from_hex(pk_hex).try_into().unwrap()).unwrap();
    let sig = Signature::from_bytes(&from_hex(sig_hex).try_into().unwrap());
    assert!(pk.verify(manifest_sha.as_bytes(), &sig).is_ok());
}

#[test]
fn eu_ai_act_profile_requires_named_human_steward_while_default_stays_actor_agnostic() {
    let base = r#"
    $ledger Cash<USD> { init: 10000, floor: 0, burn_rate_daily: 10, role: operating }
    #entity Offboard { id: string }
    ~fsm #Offboard: [OPEN -> REVOKED] end: [REVOKED]
    *ai ai_steward {
        headcount: 1 shifts: 1 wage_daily: 0 driver: "claude"
        allow_tools: ["ops:review"] deny_tools: ["treasury:*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    #Offboard<OPEN> -> *ai_steward ok: -> #Offboard<REVOKED> err: ?escalate -> #Offboard<OPEN>
    !revoke_on #Offboard<REVOKED> performer
    @stewards { seats: [*ai_steward], quorum: 1 }
"#;

    // 1. Default (no EU_AI_ACT profile): AI-only stewards stay 100% actor-agnostic and pass.
    let default_edl = format!("@enterprise ActorAgnostic {{{base}}}");
    let ast_default = edl_parser::parse_edl(&default_edl).expect("parse default");
    assert!(
        edl_checker::check_ast(&ast_default).is_ok(),
        "default mode must remain actor-agnostic"
    );

    // 2. With @compliance [EU_AI_ACT] and AI-only stewards: compiler refuses with E2009.
    let eu_missing = format!("@enterprise EuMissingHuman {{\n    @compliance [EU_AI_ACT]\n{base}}}");
    let ast_missing = edl_parser::parse_edl(&eu_missing).expect("parse eu missing");
    let errs = edl_checker::check_ast(&ast_missing).unwrap_err();
    assert!(
        errs.iter().any(|e| e.code == "E2009"),
        "expected E2009, got: {errs:?}"
    );

    // 3. With @compliance [EU_AI_ACT] and a named *human steward seat: compiles cleanly.
    let eu_valid = format!(
        "@enterprise EuWithHuman {{\n    @compliance [EU_AI_ACT]\n{}\n    *human alice_oversight {{ headcount: 1 shifts: 1 wage_daily: 100 allow_tools: [\"ops:override\"] ~dist {{ latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }} }}\n    @stewards {{ seats: [*ai_steward, *alice_oversight], quorum: 1 }}\n}}",
        base.replace("@stewards { seats: [*ai_steward], quorum: 1 }", "")
    );
    let ast_valid = edl_parser::parse_edl(&eu_valid).expect("parse eu valid");
    assert!(
        edl_checker::check_ast(&ast_valid).is_ok(),
        "expected EU_AI_ACT with named human steward to compile"
    );
}

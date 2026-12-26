use edl_compliance::{
    attach_evidence_files_to_pack_dir, render_compliance_pack_signed, verify_compliance_pack_dir,
    CompliancePackInput, EvidenceKind, VendorApproval, VendorCheckError, VendorComplianceRegistry,
    VendorComplianceTier, VendorEvidenceArtifact,
};
use sha2::{Digest, Sha256};

const VALID_SHA256: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn artifact(kind: EvidenceKind, path: &str, sha256: &str, expires_at_unix: u64) -> VendorEvidenceArtifact {
    VendorEvidenceArtifact {
        kind,
        path: path.to_string(),
        sha256: sha256.to_string(),
        version: Some(1),
        period_start_unix: None,
        period_end_unix: None,
        expires_at_unix,
        frameworks: vec![],
        uploaded_by: None,
        reviewed_by: None,
        reviewed_at_unix: None,
    }
}

#[test]
fn empty_registry_is_strict_default_deny() {
    let reg = VendorComplianceRegistry::new();
    let err = reg.check_egress("random_saas", &[], false, 1000).unwrap_err();
    assert!(matches!(err, VendorCheckError::Blocked { .. }));
    assert_eq!(reg.tier_for("random_saas"), VendorComplianceTier::Blocked);
}

#[test]
fn self_hosted_and_multi_artifact_approved_vendor_pass_and_report_expiry() {
    let mut reg = VendorComplianceRegistry::new();
    reg.approve(VendorApproval {
        tool: "Gitea".to_string(),
        tier: VendorComplianceTier::SelfHosted,
        has_dpa: false,
        has_baa: false,
        allowed_data_classes: vec![],
        artifacts: vec![],
    });
    let mut soc2 = artifact(
        EvidenceKind::Soc2Type2,
        "stripe/soc2-type2.pdf",
        VALID_SHA256,
        3_000,
    );
    soc2.period_end_unix = Some(1_000);
    reg.approve(VendorApproval {
        tool: "Stripe".to_string(),
        tier: VendorComplianceTier::ApprovedWithEvidence,
        has_dpa: true,
        has_baa: false,
        allowed_data_classes: vec!["public".to_string(), "pii".to_string()],
        artifacts: vec![
            soc2,
            artifact(
                EvidenceKind::Soc2BridgeLetter,
                "stripe/soc2-bridge.pdf",
                VALID_SHA256,
                2_000,
            ),
            artifact(
                EvidenceKind::PciAoc,
                "stripe/pci-aoc.pdf",
                VALID_SHA256,
                2_500,
            ),
        ],
    });

    assert!(reg.check_egress("gitea", &["phi"], true, 1_500).is_ok());
    assert!(reg.check_egress("stripe", &["pii"], false, 1_500).is_ok());
    assert!(matches!(
        reg.check_egress("stripe", &["phi"], false, 1_500),
        Err(VendorCheckError::DisallowedDataClass { .. })
    ));
    assert!(matches!(
        reg.check_egress("stripe", &["pii"], true, 1_500),
        Err(VendorCheckError::MissingBaa { .. })
    ));

    // Per-artifact expiry pinpoints the exact expired file (`soc2-bridge.pdf`).
    let exp = reg.check_egress("stripe", &["pii"], false, 2_100).unwrap_err();
    assert!(matches!(
        exp,
        VendorCheckError::ArtifactExpired { ref path, .. } if path == "stripe/soc2-bridge.pdf"
    ));

    // Expiring-within window lists artifacts soonest first without failing.
    let soon = reg.expiring_within(1_500, 1_200);
    assert_eq!(soon.len(), 2);
    assert_eq!(soon[0].path, "stripe/soc2-bridge.pdf");
    assert_eq!(soon[1].path, "stripe/pci-aoc.pdf");
}

#[test]
fn missing_artifacts_bad_digest_unsafe_path_bridge_gap_and_four_eyes_fail_closed() {
    let raw = r#"{
        "require_four_eyes": true,
        "vendors": [
            {
                "tool": "no_artifacts",
                "tier": "approved_with_evidence",
                "has_dpa": true,
                "artifacts": []
            },
            {
                "tool": "bad_digest",
                "tier": "approved_with_evidence",
                "has_dpa": true,
                "artifacts": [
                    { "kind": "pci_aoc", "path": "x/aoc.pdf", "sha256": "deadbeef", "expires_at_unix": 9999999999, "uploaded_by": "a", "reviewed_by": "b" }
                ]
            },
            {
                "tool": "traversal_path",
                "tier": "approved_with_evidence",
                "has_dpa": true,
                "artifacts": [
                    { "kind": "pci_aoc", "path": "../secret.pdf", "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "expires_at_unix": 9999999999, "uploaded_by": "a", "reviewed_by": "b" }
                ]
            },
            {
                "tool": "self_reviewed",
                "tier": "approved_with_evidence",
                "has_dpa": true,
                "artifacts": [
                    { "kind": "pci_aoc", "path": "s/aoc.pdf", "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "expires_at_unix": 9999999999, "uploaded_by": "alice", "reviewed_by": "alice" }
                ]
            },
            {
                "tool": "bridge_gap",
                "tier": "approved_with_evidence",
                "has_dpa": true,
                "artifacts": [
                    { "kind": "soc2_type2", "path": "b/soc2.pdf", "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "period_end_unix": 50, "expires_at_unix": 9999999999, "uploaded_by": "a", "reviewed_by": "b" }
                ]
            },
            {
                "tool": "no_dpa",
                "tier": "approved_with_evidence",
                "has_dpa": false,
                "artifacts": [
                    { "kind": "pci_aoc", "path": "d/aoc.pdf", "sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", "expires_at_unix": 9999999999, "uploaded_by": "a", "reviewed_by": "b" }
                ]
            }
        ]
    }"#;
    let reg = VendorComplianceRegistry::from_json_str(raw).expect("valid json");
    assert!(matches!(
        reg.check_egress("no_artifacts", &[], false, 100),
        Err(VendorCheckError::MissingEvidenceArtifacts { .. })
    ));
    assert!(matches!(
        reg.check_egress("bad_digest", &[], false, 100),
        Err(VendorCheckError::MissingEvidenceDigest { .. })
    ));
    assert!(matches!(
        reg.check_egress("traversal_path", &[], false, 100),
        Err(VendorCheckError::UnsafeEvidencePath { .. })
    ));
    assert!(matches!(
        reg.check_egress("self_reviewed", &[], false, 100),
        Err(VendorCheckError::FourEyesViolation { .. })
    ));
    assert!(matches!(
        reg.check_egress("bridge_gap", &[], false, 100),
        Err(VendorCheckError::MissingBridgeLetter { .. })
    ));
    assert!(matches!(
        reg.check_egress("no_dpa", &[], false, 100),
        Err(VendorCheckError::MissingDpa { .. })
    ));
}

#[test]
fn multiple_evidence_files_verify_on_disk_and_bundle_into_signed_pack() {
    let base = std::env::temp_dir().join(format!("autol_vendor_multi_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let ev_dir = base.join("vendor_evidence");
    let stripe_dir = ev_dir.join("stripe");
    let pack_dir = base.join("pack");
    std::fs::create_dir_all(&stripe_dir).unwrap();
    std::fs::create_dir_all(&pack_dir).unwrap();

    let soc2_bytes = b"%PDF-1.7\nStripe SOC 2 Type II\n";
    let bridge_bytes = b"%PDF-1.7\nStripe SOC 2 Bridge Letter\n";
    let aoc_bytes = b"%PDF-1.7\nStripe PCI AoC\n";
    let soc2_sha = format!("{:x}", Sha256::digest(soc2_bytes));
    let bridge_sha = format!("{:x}", Sha256::digest(bridge_bytes));
    let aoc_sha = format!("{:x}", Sha256::digest(aoc_bytes));
    std::fs::write(stripe_dir.join("soc2-type2.pdf"), soc2_bytes).unwrap();
    std::fs::write(stripe_dir.join("soc2-bridge.pdf"), bridge_bytes).unwrap();
    std::fs::write(stripe_dir.join("pci-aoc.pdf"), aoc_bytes).unwrap();

    let mut soc2 = artifact(
        EvidenceKind::Soc2Type2,
        "stripe/soc2-type2.pdf",
        &soc2_sha,
        9_999_999_999,
    );
    soc2.period_end_unix = Some(50);

    let mut reg = VendorComplianceRegistry::new();
    reg.approve(VendorApproval {
        tool: "stripe".to_string(),
        tier: VendorComplianceTier::ApprovedWithEvidence,
        has_dpa: true,
        has_baa: false,
        allowed_data_classes: vec!["pii".to_string()],
        artifacts: vec![
            soc2,
            artifact(
                EvidenceKind::Soc2BridgeLetter,
                "stripe/soc2-bridge.pdf",
                &bridge_sha,
                9_999_999_999,
            ),
            artifact(
                EvidenceKind::PciAoc,
                "stripe/pci-aoc.pdf",
                &aoc_sha,
                9_999_999_999,
            ),
        ],
    });

    assert!(reg.validate_all_entries_with_dir(100, &ev_dir).is_empty());
    let verified = reg.verified_evidence_files(&ev_dir).expect("all 3 artifacts verify");
    assert_eq!(verified.len(), 3);

    let key = ed25519_dalek::SigningKey::from_bytes(&[42u8; 32]);
    let files = render_compliance_pack_signed(
        &CompliancePackInput {
            enterprise_name: "TestCorp".to_string(),
            ruleset_version: 15,
            generated_at_sec: 100,
            profiles: vec!["SOC2".to_string(), "PCI_SAQ_A".to_string()],
            ai_actors: vec![],
            sensitive_fields: vec![],
            decision_gates: vec![],
            revocation_rules: 1,
            worm_head_hash_hex: "00".repeat(32),
            worm_record_count: 1,
        },
        Some(&key),
    );
    for (name, body) in &files {
        std::fs::write(pack_dir.join(name), body).unwrap();
    }
    let bundled = attach_evidence_files_to_pack_dir(&pack_dir, &verified, Some(&key))
        .expect("bundles all 3 PDFs and re-signs pack");
    assert_eq!(bundled, 3);

    let pk_hex: String = key
        .verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let report = verify_compliance_pack_dir(&pack_dir, Some(&pk_hex), false)
        .expect("signed pack with all 3 nested PDFs must verify");
    assert!(report.signature_verified);
    assert!(pack_dir.join("vendor_evidence/stripe/soc2-type2.pdf").is_file());
    assert!(pack_dir.join("vendor_evidence/stripe/soc2-bridge.pdf").is_file());
    assert!(pack_dir.join("vendor_evidence/stripe/pci-aoc.pdf").is_file());

    // Tampering 1 byte in one bundled PDF must break pack verification.
    let mut tampered = aoc_bytes.to_vec();
    tampered[0] ^= 0x01;
    std::fs::write(pack_dir.join("vendor_evidence/stripe/pci-aoc.pdf"), &tampered).unwrap();
    assert!(verify_compliance_pack_dir(&pack_dir, Some(&pk_hex), false).is_err());

    // Tampering 1 byte in the source PDF must fail closed.
    std::fs::write(stripe_dir.join("pci-aoc.pdf"), &tampered).unwrap();
    let errs = reg.validate_all_entries_with_dir(100, &ev_dir);
    assert!(errs
        .iter()
        .any(|e| matches!(e, VendorCheckError::EvidenceHashMismatch { path, .. } if path == "stripe/pci-aoc.pdf")));

    // Missing source file must fail closed.
    std::fs::remove_file(stripe_dir.join("soc2-bridge.pdf")).unwrap();
    let errs = reg.validate_all_entries_with_dir(100, &ev_dir);
    assert!(errs
        .iter()
        .any(|e| matches!(e, VendorCheckError::EvidenceFileMissing { path, .. } if path == "stripe/soc2-bridge.pdf")));

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn all_evidence_kind_as_str_matches_serde_json() {
    let all = [
        EvidenceKind::Soc2Type2,
        EvidenceKind::Soc2BridgeLetter,
        EvidenceKind::Soc1Type2,
        EvidenceKind::Soc1BridgeLetter,
        EvidenceKind::PciAoc,
        EvidenceKind::PciResponsibilityMatrix,
        EvidenceKind::Iso27001,
        EvidenceKind::Dpa,
        EvidenceKind::Baa,
        EvidenceKind::PrivacyInfoPack,
        EvidenceKind::PentestReport,
        EvidenceKind::BusinessContinuity,
        EvidenceKind::IncidentResponsePlan,
        EvidenceKind::Other,
    ];
    for kind in all {
        let serialized = serde_json::to_string(&kind).expect("serialize EvidenceKind");
        assert_eq!(
            serialized,
            format!("\"{}\"", kind.as_str()),
            "EvidenceKind::as_str() must match serde JSON wire name for {:?}",
            kind
        );
        let roundtrip: EvidenceKind =
            serde_json::from_str(&serialized).expect("deserialize EvidenceKind");
        assert_eq!(roundtrip, kind);
    }
}

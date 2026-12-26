use edl_parser::parse_edl;
use edsc_cli::{generate_grafana_dashboard, generate_k8s_manifest_bundle};
use std::fs;
use std::path::PathBuf;

#[test]
fn test_grafana_dashboard_generation() {
    let edl_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples")
        .join("micro_software_corp.edl");

    let content = fs::read_to_string(&edl_path).expect("read edl file");
    let ast = parse_edl(&content).expect("parse edl");

    let dashboard = generate_grafana_dashboard(&ast);
    assert_eq!(dashboard["schemaVersion"], 38);
    assert_eq!(dashboard["title"], "AutoL: MicroSoftwareCorp - Enterprise Telemetry Dashboard");
    assert_eq!(dashboard["uid"], "autol-microsoftwarecorp");

    let panels = dashboard["panels"].as_array().expect("panels array");
    assert!(!panels.is_empty());

    let titles: Vec<&str> = panels
        .iter()
        .filter_map(|p| p["title"].as_str())
        .collect();

    // Must include ledger panels
    assert!(titles.contains(&"$Treasury Balance"));
    assert!(titles.contains(&"$ComputePool Balance"));
    assert!(titles.contains(&"$CustomerCash Balance"));

    // Must include queue panels
    assert!(titles.contains(&"#Feature: In-Flight & Queue Depth"));

    // Must include health panels
    assert!(titles.contains(&"Microkernel Invariant State & Durability"));
}

#[test]
fn test_k8s_manifest_bundle_generation() {
    let edl_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .join("examples")
        .join("micro_software_corp.edl");

    let content = fs::read_to_string(&edl_path).expect("read edl file");
    let ast = parse_edl(&content).expect("parse edl");

    let bundle = generate_k8s_manifest_bundle(&ast, &content);

    // Verify presence of CRDs
    assert!(bundle.contains("name: enterprises.edsc.io"));
    assert!(bundle.contains("name: holondeployments.edsc.io"));

    // Verify ConfigMap with EDL source
    assert!(bundle.contains("kind: ConfigMap"));
    assert!(bundle.contains("name: microsoftwarecorp-edl-spec"));
    assert!(bundle.contains("Treasury<USD>"));

    // Verify Enterprise Custom Resource
    assert!(bundle.contains("kind: Enterprise"));
    assert!(bundle.contains("name: microsoftwarecorp"));
    assert!(bundle.contains("replicas: 3"));

    // Verify HolonDeployments for each declared actor
    assert!(bundle.contains("kind: HolonDeployment"));
    assert!(bundle.contains("holonName: BuilderSwarm"));
    assert!(bundle.contains("holonName: RedTeamAuditor"));
    assert!(bundle.contains("holonName: CTO_Architect"));
}

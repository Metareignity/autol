//! GitOps design sync: the organism reconciles its live topology to the design repository.

use ed25519_dalek::SigningKey;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WorkspaceSandboxManager};
use edsc_cli::supervisor::design_sync::{decide, parse_latest_sha};
use edsc_cli::supervisor::{
    AutonomousRuntimeSupervisor, DesignSyncConfig, DesignSyncDecision, DesignSyncState, ProductionDriverBackend,
    TrialStatus,
};
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, RwLock};

const BASE: &str = include_str!("../../../examples/autosaas_micro_1k.edl");
const TREASURY: &str = "$ledger Treasury<USD> { init: 500, floor: 150, burn_rate_daily: 5, role: operating }";

fn changed() -> String {
    assert!(BASE.contains(TREASURY));
    BASE.replace(TREASURY, &format!("{TREASURY}\n    $ledger ExperimentFund<USD> {{ init: 0, floor: 0 }}"))
}

#[test]
fn decision_rules() {
    let mut st = DesignSyncState::default();
    assert_eq!(decide(&st, "a1", "x", "y", 10), DesignSyncDecision::Apply);
    assert_eq!(decide(&st, "a1", "same", " same\n", 10), DesignSyncDecision::RecordOnly);
    st.last_applied_sha = Some("a1".into());
    assert_eq!(decide(&st, "a1", "x", "y", 10), DesignSyncDecision::Skip, "already applied");
    st.reject("bad", 10);
    assert_eq!(decide(&st, "bad", "x", "y", 10), DesignSyncDecision::Skip, "refused under this ruleset: final");
    assert_eq!(decide(&st, "bad", "x", "y", 11), DesignSyncDecision::Apply, "a newer compiler judges it again");
    // Rejections recorded before rulesets were stamped are judged again by any ruleset.
    let legacy: DesignSyncState = serde_json::from_str(r#"{"last_applied_sha":null,"rejected_shas":["old"]}"#).unwrap();
    assert_eq!(decide(&legacy, "old", "x", "y", 10), DesignSyncDecision::Apply);
    let mut again = legacy.clone();
    again.reject("old", 10);
    assert!(again.rejected_shas.is_empty() && again.rejected_under("old", 10));
}

#[test]
fn repo_url_and_commit_parsing() {
    assert_eq!(
        DesignSyncConfig::split_repo_url("http://gitea:3000/org/enterprise-design.git"),
        Some(("http://gitea:3000".to_string(), "org/enterprise-design".to_string()))
    );
    assert_eq!(DesignSyncConfig::split_repo_url("not a url"), None);
    assert_eq!(parse_latest_sha(r#"[{"sha":"abc123"},{"sha":"old"}]"#).as_deref(), Some("abc123"));
    assert_eq!(parse_latest_sha("[]"), None);
}

/// Minimal Gitea: `/commits` returns the current sha, `/raw/` returns the current EDL.
fn mock_gitea(state: Arc<Mutex<(String, String)>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
            }
            let (sha, edl) = state.lock().expect("lock").clone();
            let body = if line.contains("/commits") { format!(r#"[{{"sha":"{sha}"}}]"#) } else { edl };
            let mut s = stream;
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", body.len(), body);
        }
    });
    base
}

fn supervisor(api_base: &str) -> (AutonomousRuntimeSupervisor, Arc<RwLock<LiveCloudKernel>>) {
    let ast = parse_edl(BASE).expect("parses");
    check_ast(&ast).expect("verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)));
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(std::env::temp_dir().join(format!("design_sync_ws_{}", std::process::id()))),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        BASE.to_string(),
        SigningKey::from_bytes(&[3u8; 32]),
    )
    .with_design_sync(Some(DesignSyncConfig {
        api_base: api_base.to_string(),
        repo: "org/enterprise-design".to_string(),
        edl_path: "edl/autosaas_micro_1k.edl".to_string(),
        branch: "main".to_string(),
        interval_sec: 0,
    }));
    (sup, kernel)
}

fn queue(k: &LiveCloudKernel, place: &str) -> u64 {
    k.net
        .find_place_by_name(place)
        .map(|pid| match k.net.places[pid.0 as usize].kind {
            PlaceKind::EntityQueue { count, .. } => count,
            PlaceKind::LinearLedger { .. } => 0,
        })
        .unwrap_or(0)
}

#[test]
fn new_design_commit_is_applied_once_and_trialled() {
    let state = Arc::new(Mutex::new(("c0ffee1".to_string(), changed())));
    let (sup, kernel) = supervisor(&mock_gitea(state.clone()));
    sup.run_evolution_trials(); // baseline on the current topology

    assert_eq!(sup.run_design_sync().as_deref(), Some("c0ffee1"));
    assert!(kernel.read().expect("lock").net.find_place_by_name("$ExperimentFund").is_some());
    assert_eq!(*sup.active_edl_source.read().expect("lock"), changed());
    assert!(sup.evolution_history.read().expect("lock").iter().any(|r| r.status == "DESIGN_SYNCED"));

    sup.run_evolution_trials();
    let book = sup.evolution_trials.read().expect("lock");
    assert_eq!(book.trials.last().map(|t| t.status), Some(TrialStatus::Pending), "the synced design is trialled");
    drop(book);

    assert_eq!(sup.run_design_sync(), None, "same commit is never applied twice");
}

#[test]
fn broken_design_is_rejected_and_escalated_not_applied() {
    let state = Arc::new(Mutex::new(("deadbee".to_string(), "@enterprise Broken { this is not edl".to_string())));
    let (sup, kernel) = supervisor(&mock_gitea(state));
    let before = queue(&kernel.read().expect("lock"), "#DepartmentReport<DESIGN_ESCALATED>");

    assert_eq!(sup.run_design_sync(), None);
    assert_eq!(*sup.active_edl_source.read().expect("lock"), BASE, "live topology untouched");
    assert!(sup.design_sync_state.read().expect("lock").rejected_under("deadbee", edl_checker::RULESET_VERSION));
    assert_eq!(
        queue(&kernel.read().expect("lock"), "#DepartmentReport<DESIGN_ESCALATED>"),
        before + 1,
        "design department gets a report"
    );
}

// Boot recovery after a compiler upgrade: the saved design no longer verifies; the design repo's
// newest commit is booted only if it verifies and keeps the same places and transitions.

/// The live design as an older compiler accepted it: no declared end states.
const OLD_RULES: &str = r#"@enterprise Upgrade {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE]
    #Ticket<NEW> -> #Ticket<DONE>
}"#;

#[test]
fn boot_recovery_accepts_only_declaration_changes() {
    use edsc_cli::supervisor::design_sync::boot_recovery;
    assert!(check_ast(&parse_edl(OLD_RULES).unwrap()).is_err(), "the saved design is refused by the current rules");
    let declared = OLD_RULES.replace("[NEW -> DONE]", "[NEW -> DONE] end: [DONE]");
    assert_eq!(boot_recovery(OLD_RULES, &declared), Ok(()));
    let new_state = declared.replace("[NEW -> DONE] end: [DONE]", "[NEW -> DONE -> LOST] end: [DONE, LOST]");
    assert!(boot_recovery(OLD_RULES, &new_state).unwrap_err().to_string().contains("places"));
    let new_work = declared.replace("    #Ticket<NEW> -> #Ticket<DONE>", "    #Ticket<NEW> -> #Ticket<DONE>\n    #Ticket<DONE> -> #Ticket<NEW>").replace(" end: [DONE]", "");
    assert!(boot_recovery(OLD_RULES, &new_work).is_err(), "changed transitions (or a loop) never boot");
    assert!(boot_recovery(OLD_RULES, OLD_RULES).unwrap_err().to_string().contains("verify"), "an unfixed design never boots");
}

#[test]
fn boot_recovery_installs_the_design_and_records_the_commit() {
    use edsc_cli::supervisor::design_sync::recover_boot_design;
    let declared = OLD_RULES.replace("[NEW -> DONE]", "[NEW -> DONE] end: [DONE]");
    let base = mock_gitea(Arc::new(Mutex::new(("c0ffee1".to_string(), declared.clone()))));
    let (api_base, repo) = DesignSyncConfig::split_repo_url(&format!("{base}/autol/design")).unwrap();
    let cfg = DesignSyncConfig { api_base, repo, edl_path: "edl/x.edl".into(), branch: "main".into(), interval_sec: 300 };
    let dir = std::env::temp_dir().join(format!("boot_recovery_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("active_enterprise.edl");
    std::fs::write(&file, OLD_RULES).unwrap();
    // A rejection recorded by the old runtime is cleared once the commit boots.
    let mut st = DesignSyncState::default();
    st.rejected_shas.push("c0ffee1".into());
    st.save(&Some(dir.join("design_sync.json")));

    assert_eq!(recover_boot_design(&cfg, &file, OLD_RULES, &dir), Ok("c0ffee1".to_string()));
    assert_eq!(std::fs::read_to_string(&file).unwrap(), declared, "the verified design is the boot design");
    let kept = dir.join(format!("active_enterprise.pre-ruleset-{}.edl", edl_checker::RULESET_VERSION));
    assert_eq!(std::fs::read_to_string(kept).unwrap(), OLD_RULES, "the refused design is kept beside it");
    let st = DesignSyncState::load(&Some(dir.join("design_sync.json")));
    assert_eq!(st.last_applied_sha.as_deref(), Some("c0ffee1"));
    assert!(st.rejected_shas.is_empty() && st.rejected.is_empty());

    // A design repo commit that changes structure is refused and nothing is touched.
    std::fs::write(&file, OLD_RULES).unwrap();
    let moved = declared.replace("[NEW -> DONE] end: [DONE]", "[NEW -> DONE -> X] end: [DONE, X]");
    let base = mock_gitea(Arc::new(Mutex::new(("bad0001".to_string(), moved))));
    let (api_base, repo) = DesignSyncConfig::split_repo_url(&format!("{base}/autol/design")).unwrap();
    let cfg = DesignSyncConfig { api_base, repo, ..cfg };
    assert!(recover_boot_design(&cfg, &file, OLD_RULES, &dir).is_err());
    assert_eq!(std::fs::read_to_string(&file).unwrap(), OLD_RULES);
}

/// The ruleset version is pinned to the rules' text: changing the grammar or the checker fails
/// this test until RULESET_VERSION is bumped and the fingerprint below updated, so a tightening
/// can never ship without older rejections being judged again.
#[test]
fn ruleset_version_is_pinned_to_the_rules() {
    use sha2::{Digest, Sha256};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut h = Sha256::new();
    for f in ["edl-checker/src/lib.rs", "edl-parser/src/edl.pest"] {
        h.update(std::fs::read_to_string(root.join(f)).unwrap().replace('\r', "").as_bytes());
    }
    let fingerprint = format!("{:x}", h.finalize());
    let pinned: &[(u32, &str)] = &[
        (10, "b414a4f73b1ed7af4b396af8e8e2b69bbd4f9eec74fbdb322a5262209ace5ea8"),
        (11, "7eda3717502d42060829e8f378b6af652f354353d31af0d20529f961a33d66af"),
        (12, "4859b80287a4c163c68bdaea60f757f3e982cd1fac4a4e6f4a92f1636b46cdad"),
        (13, "a6b635024c113911e162067a97bc24f71ecb0ed6bba0be9a97b95bc19af3e04c"),
        (14, "32602dc0ebac96d2dbec3a736261da7eb9aeb3142014c88cffd9ad523493d459"),
        (15, "c293029ab22cc01a374cb9d8259e4e7849ecfe310e99609fd9d756bde6dac21c"),
        (16, "7559050b056bd446cec0cd469eb67b371b9c2371d0b0b325d103ff295371bf3b"),
        (17, "d0824647b5cb85bf539661bb869ac096bcc2daeaf815f81e52f564e8afa18a21"),
    ];
    let expected = pinned.iter().find(|(v, _)| *v == edl_checker::RULESET_VERSION).map(|(_, f)| *f);
    assert_eq!(
        expected,
        Some(fingerprint.as_str()),
        "rules changed: bump edl_checker::RULESET_VERSION and pin ({}, \"{fingerprint}\")",
        edl_checker::RULESET_VERSION + 1
    );
}

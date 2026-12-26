//! Merge actor against a mock Gitea: only clean Tier 1 changes merge, with the merge identity,
//! and the kill switch stops everything.

use ed25519_dalek::SigningKey;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WorkspaceSandboxManager};
use edsc_cli::supervisor::{AutonomousRuntimeSupervisor, ProductionDriverBackend};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, RwLock};

const MICRO_1K: &str = include_str!("../../../examples/autosaas_micro_1k.edl");

/// Records `METHOD path [auth]` for every request and answers like Gitea.
fn mock_gitea(log: Arc<Mutex<Vec<String>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let (mut auth, mut len) = (String::new(), 0usize);
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
                let lower = h.to_ascii_lowercase();
                if lower.starts_with("authorization:") {
                    auth = h.trim()["authorization:".len()..].trim().to_string();
                } else if let Some(v) = lower.strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            let _ = reader.read_exact(&mut body);
            let mut parts = line.split_whitespace();
            let (method, path) = (parts.next().unwrap_or("").to_string(), parts.next().unwrap_or("").to_string());
            log.lock().unwrap().push(format!("{method} {path} [{auth}]"));
            let reply = if path == "/api/v1/user" {
                if auth.ends_with("merge-secret") { r#"{"login":"autol-merge"}"# } else { r#"{"login":"autol-agent"}"# }
                    .to_string()
            } else if path.contains("/pulls?state=open") {
                r#"[{"number":1,"user":{"login":"autol-agent"},"head":{"sha":"h1"},"base":{"sha":"b1"}},
                    {"number":2,"user":{"login":"autol-agent"},"head":{"sha":"h2"},"base":{"sha":"b1"}}]"#
                    .to_string()
            } else if path.ends_with("/pulls/1/files") {
                r#"[{"filename":"docs/guide.md"}]"#.to_string()
            } else if path.ends_with("/pulls/2/files") {
                r#"[{"filename":"crates/edl-auth/src/lib.rs"}]"#.to_string()
            } else if path.contains("/commits/") && path.ends_with("/status") {
                r#"{"state":"success"}"#.to_string()
            } else {
                "{}".to_string()
            };
            let mut s = stream;
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", reply.len(), reply);
        }
    });
    base
}

fn supervisor() -> AutonomousRuntimeSupervisor {
    let ast = parse_edl(MICRO_1K).expect("parses");
    check_ast(&ast).expect("verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)));
    AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(std::env::temp_dir().join(format!("autonomy_ws_{}", std::process::id()))),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        MICRO_1K.to_string(),
        SigningKey::from_bytes(&[7u8; 32]),
    )
}

/// One test owns the process environment (tests in a binary run in parallel).
#[test]
fn only_clean_tier1_merges_with_the_merge_identity_and_freeze_stops_all() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let base = mock_gitea(log.clone());
    std::env::set_var("EDSC_GITEA_CORE_REPO_URL", format!("{base}/autol/autol-core.git"));
    std::env::remove_var("EDSC_GITEA_DESIGN_REPO_URL");
    std::env::set_var("GITEA_ACCESS_TOKEN", "agent-secret");
    std::env::set_var("EDSC_GITEA_MERGE_TOKEN", "merge-secret");
    std::env::remove_var("EDSC_AUTONOMY_FREEZE");

    // Off by default.
    std::env::remove_var("EDSC_AUTONOMY");
    assert_eq!(supervisor().run_autonomous_merges(), 0);
    assert!(log.lock().unwrap().is_empty(), "disabled actor makes no requests");

    // Enabled: the docs PR merges, the auth PR (Tier 3) does not.
    std::env::set_var("EDSC_AUTONOMY", "1");
    let sup = supervisor();
    assert_eq!(sup.run_autonomous_merges(), 1);
    let merges: Vec<String> = log.lock().unwrap().iter().filter(|l| l.contains("/merge")).cloned().collect();
    assert_eq!(merges.len(), 1, "{merges:?}");
    assert!(merges[0].starts_with("POST /api/v1/repos/autol/autol-core/pulls/1/merge"), "{merges:?}");
    assert!(merges[0].ends_with("[token merge-secret]"), "merged with the merge identity: {merges:?}");
    let audit = sup.audit_journal.read().unwrap();
    assert!(audit.records().iter().any(|e| e.event_type == "AUTONOMY_MERGE"), "automatic merge journaled");
    drop(audit);

    // Kill switch: nothing merges.
    log.lock().unwrap().clear();
    std::env::set_var("EDSC_AUTONOMY_FREEZE", "1");
    assert_eq!(supervisor().run_autonomous_merges(), 0);
    assert!(!log.lock().unwrap().iter().any(|l| l.contains("/merge")));
    std::env::remove_var("EDSC_AUTONOMY_FREEZE");
}

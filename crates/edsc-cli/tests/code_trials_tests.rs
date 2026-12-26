//! Code-change trials: deployed commits are trialled like topology changes; a failed trial pins
//! the previous commit in Coolify, redeploys it, and escalates a `git revert`.

use ed25519_dalek::SigningKey;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::vitals::{VitalsLedger, SECONDS_PER_DAY};
use edl_runtime::{LiveCloudKernel, WalRecord, WorkspaceSandboxManager};
use edsc_cli::supervisor::{
    AutonomousRuntimeSupervisor, ProductionDriverBackend, TrialAction, TrialBook, TrialConfig, TrialKind, TrialStatus,
};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, RwLock};

/// The deployment EDL carries the triage and department-report places used for escalation.
const BASE_EDL: &str = include_str!("../../../examples/autosaas_micro_1k.edl");

fn settled(passed: bool, day: u64) -> WalRecord {
    WalRecord::TransitionSettled {
        seq: 0,
        transition_id: 0,
        passed,
        dest_place: None,
        settles: vec![],
        timestamp_sec: day * SECONDS_PER_DAY + 100,
    }
}

fn record_days(v: &mut VitalsLedger, days: std::ops::RangeInclusive<u64>, per_day: u32, passes: u32) {
    for d in days {
        for i in 0..per_day {
            v.observe(&settled(i < passes, d));
        }
    }
}

fn day(d: u64) -> u64 {
    d * SECONDS_PER_DAY + 3_600
}

#[test]
fn first_commit_is_baseline_and_new_commit_opens_code_trial() {
    let mut book = TrialBook::load(None, TrialConfig::default());
    assert_eq!(book.observe_deployment("aaa111", day(1)), None);
    assert_eq!(book.observe_deployment("aaa111", day(1)), None);
    assert!(book.observe_deployment("bbb222", day(2)).is_some());
    let t = &book.trials[0];
    assert_eq!(t.kind, TrialKind::CodeDeploy);
    assert_eq!(t.previous_commit.as_deref(), Some("aaa111"));
    assert_eq!(t.new_commit.as_deref(), Some("bbb222"));
}

#[test]
fn failed_code_trial_requests_redeploy_of_previous_commit() {
    let mut book = TrialBook::load(None, TrialConfig::default());
    let mut v = VitalsLedger::new();
    book.observe_deployment("good", day(9));
    book.observe_deployment("bad", day(10));
    record_days(&mut v, 7..=9, 5, 5);
    record_days(&mut v, 11..=13, 5, 2);
    let actions = book.evaluate(&v, day(14), "");
    let [TrialAction::RevertDeployment { trial_id, previous_commit, bad_commit, .. }] = actions.as_slice() else {
        panic!("expected a deployment revert, got {actions:?}");
    };
    assert_eq!((previous_commit.as_str(), bad_commit.as_str()), ("good", "bad"));
    book.mark_code_reverted(trial_id, true, "redeployed", day(14));
    assert_eq!(book.trials[0].status, TrialStatus::Reverted);
    // The bad commit can stay visible until the redeploy finishes; neither it nor the restored
    // commit may open a new trial.
    assert_eq!(book.observe_deployment("bad", day(14)), None);
    assert_eq!(book.observe_deployment("good", day(14)), None);
    assert!(book.trials.iter().all(|t| t.status != TrialStatus::Pending));
}

#[test]
fn improved_code_is_kept() {
    let mut book = TrialBook::load(None, TrialConfig::default());
    let mut v = VitalsLedger::new();
    book.observe_deployment("v1", day(9));
    book.observe_deployment("v2", day(10));
    record_days(&mut v, 7..=9, 5, 3);
    record_days(&mut v, 11..=13, 5, 5);
    assert!(book.evaluate(&v, day(14), "").is_empty());
    assert_eq!(book.trials[0].status, TrialStatus::KeptProven);
}

#[test]
fn code_and_topology_trials_do_not_supersede_each_other() {
    let mut book = TrialBook::load(None, TrialConfig::default());
    book.observe("edl-v1", day(1));
    book.observe_deployment("c1", day(1));
    book.observe("edl-v2", day(2));
    book.observe_deployment("c2", day(2));
    assert_eq!(book.trials.iter().filter(|t| t.status == TrialStatus::Pending).count(), 2);
}

#[test]
fn last_deployed_commit_survives_restart() {
    let path = std::env::temp_dir().join(format!("code_trials_{}.jsonl", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("commit"));
    TrialBook::load(Some(path.clone()), TrialConfig::default()).observe_deployment("before-restart", day(1));
    // The organism redeployed itself: a fresh process sees a new commit.
    let mut book = TrialBook::load(Some(path.clone()), TrialConfig::default());
    assert_eq!(book.last_seen_commit(), Some("before-restart"));
    assert!(book.observe_deployment("after-restart", day(2)).is_some());
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(path.with_extension("commit"));
}

#[test]
fn coolify_listing_yields_newest_finished_commit() {
    let body = r#"[
        {"status":"in_progress","commit":"ccc"},
        {"status":"failed","commit":"bbb"},
        {"status":"finished","commit":"aaa"}
    ]"#;
    assert_eq!(AutonomousRuntimeSupervisor::parse_latest_finished_commit(body).as_deref(), Some("aaa"));
    assert_eq!(AutonomousRuntimeSupervisor::parse_latest_finished_commit(r#"{"deployments":[]}"#), None);
}

/// Minimal Coolify stand-in: records `METHOD path body` for each request and answers 200.
fn mock_coolify() -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}/api/v1", listener.local_addr().expect("addr"));
    let log = Arc::new(Mutex::new(Vec::new()));
    let log_thread = log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut request_line = String::new();
            if reader.read_line(&mut request_line).is_err() {
                continue;
            }
            let mut content_len = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    content_len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; content_len];
            let _ = reader.read_exact(&mut body);
            let mut parts = request_line.split_whitespace();
            let entry = format!(
                "{} {} {}",
                parts.next().unwrap_or(""),
                parts.next().unwrap_or(""),
                String::from_utf8_lossy(&body)
            );
            // Like Coolify 4.7: `/deploy` is POST-only and answers GET with 405.
            let get_deploy = entry.starts_with("GET /api/v1/deploy");
            log_thread.lock().expect("lock").push(entry);
            let mut s = stream;
            let response: &[u8] = if get_deploy {
                b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
            };
            let _ = s.write_all(response);
        }
    });
    (base, log)
}

#[test]
fn supervisor_pins_and_redeploys_previous_commit_when_code_trial_fails() {
    let (api_base, requests) = mock_coolify();
    // This test binary owns these variables; no other test here reads them.
    std::env::set_var("EDSC_COOLIFY_DEPLOY_URL", format!("{api_base}/deploy"));
    std::env::set_var("EDSC_COOLIFY_API_TOKEN", "test-token");
    std::env::set_var("EDSC_COOLIFY_APP_UUID", "app-1");

    let ast = parse_edl(BASE_EDL).expect("parses");
    check_ast(&ast).expect("verifies");
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None)));
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(std::env::temp_dir().join(format!("code_trial_ws_{}", std::process::id()))),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        BASE_EDL.to_string(),
        SigningKey::from_bytes(&[9u8; 32]),
    );

    kernel.write().expect("lock").advance_clock(day(10) as f64).expect("clock");
    std::env::set_var("EDSC_DEPLOYED_COMMIT", "good-sha");
    sup.run_evolution_trials();
    std::env::set_var("EDSC_DEPLOYED_COMMIT", "bad-sha");
    sup.run_evolution_trials();
    {
        let mut k = kernel.write().expect("lock");
        for d in 7..=9 {
            for _ in 0..5 {
                k.journal(settled(true, d));
            }
        }
        for d in 11..=13 {
            for i in 0..5 {
                k.journal(settled(i < 2, d));
            }
        }
        k.advance_clock(day(14) as f64).expect("clock");
    }

    assert_eq!(sup.run_evolution_trials(), 1, "bad commit rolled back");
    let reqs = requests.lock().expect("lock").clone();
    assert!(
        reqs.iter().any(|r| r.starts_with("PATCH /api/v1/applications/app-1") && r.contains("good-sha")),
        "{reqs:?}"
    );
    assert!(reqs.iter().any(|r| r.starts_with("POST /api/v1/deploy?uuid=app-1&force=true")), "{reqs:?}");

    let book = sup.evolution_trials.read().expect("lock");
    let trial = book.trials.iter().find(|t| t.kind == TrialKind::CodeDeploy).expect("code trial");
    assert_eq!(trial.status, TrialStatus::Reverted);
    assert!(trial.detail.contains("git revert bad-sha"), "{}", trial.detail);
    drop(book);
    assert!(sup.evolution_history.read().expect("lock").iter().any(|r| r.status == "CODE_REVERTED"));
    assert!(!sup.gateway.anomaly_resolver.list_incidents().is_empty(), "engineering escalation captured");

    for key in ["EDSC_COOLIFY_DEPLOY_URL", "EDSC_COOLIFY_API_TOKEN", "EDSC_COOLIFY_APP_UUID", "EDSC_DEPLOYED_COMMIT"] {
        std::env::remove_var(key);
    }
}

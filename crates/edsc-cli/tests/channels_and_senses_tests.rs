//! Stage 5 of docs/PRIMITIVES_PLAN.md (completion): the supervisor names no design state.
//! Outlets are declared channels, seeding rules are declared `@sense` rules, work order is a
//! declared `@priority`, and every department can run as a declared primitive call.

use ed25519_dalek::SigningKey;
use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WalJournal, WorkspaceSandboxManager};
use edsc_cli::supervisor::{AutonomousRuntimeSupervisor, ProductionDriverBackend};
use std::collections::BTreeSet;
use std::sync::{Arc, RwLock};

const EDL: &str = r#"@enterprise Sensing {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Triage { id: string }
    ~fsm #Triage: [DIAGNOSED -> CLOSED] end: [CLOSED]
    #entity Fix { id: string }
    ~fsm #Fix: [REPORTED -> PATCHED -> DONE] end: [PATCHED, DONE]
    #entity Report { id: string }
    ~fsm #Report: [FILED -> CODE -> DESIGN] end: [CODE, DESIGN]
    !channel report_filed -> #Report<FILED>
    !channel code_escalated -> #Report<CODE>
    @sense #Fix<REPORTED> when count(#Triage<DIAGNOSED>) >= 3 and idle(#Fix<REPORTED>, #Fix<PATCHED>)
    @sense #Fix<REPORTED> when signal(staging_unhealthy) and idle(#Fix<REPORTED>, #Fix<PATCHED>)
    @priority [#Fix, #Triage | #Report]
    #Triage<DIAGNOSED> -> #Triage<CLOSED>
    #Fix<REPORTED> -> #Fix<PATCHED>
    #Report<FILED> -> #Report<CODE>
}"#;

fn codes(src: &str) -> Vec<&'static str> {
    check_ast(&parse_edl(src).expect("parses")).err().unwrap_or_default().into_iter().map(|e| e.code).collect()
}

fn count(k: &LiveCloudKernel, place: &str) -> u64 {
    match k.net.places[k.net.find_place_by_name(place).unwrap().0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { .. } => 0,
    }
}

fn kernel() -> LiveCloudKernel {
    let mut k = LiveCloudKernel::new_live(CyberneticPetriNet::link(&parse_edl(EDL).unwrap()).unwrap(), None);
    k.initialize_live_genesis();
    k
}

fn collect_rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    let mut entries: Vec<std::path::PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn the_supervisor_names_no_design_state() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/supervisor");
    let mut files = Vec::new();
    collect_rs_files(&dir, &mut files);
    let mut offenders = Vec::new();
    for path in files {
        let text = std::fs::read_to_string(&path).unwrap();
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if let Some(i) = code.find("\"#") {
                let rest = &code[i + 2..];
                if rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()) && rest.contains('<') && rest.contains(">\"") {
                    offenders.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
                }
            }
        }
    }
    assert!(offenders.is_empty(), "the supervisor must address channels and declared rules, not states:\n{}", offenders.join("\n"));
}

#[test]
fn declarations_round_trip_and_are_checked() {
    let ast = parse_edl(EDL).unwrap();
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}"));
        assert_eq!((again.channels.len(), again.senses.len()), (2, 2));
        let text = |v: &[edl_ast::SenseDecl]| v.iter().map(|x| x.to_edl("")).collect::<Vec<_>>();
        assert_eq!(text(&again.senses), text(&ast.senses), "{printed}");
        assert_eq!(again.priority, vec![vec!["Fix".to_string()], vec!["Triage".to_string(), "Report".to_string()]]);
    }
    assert_eq!(codes(EDL), Vec::<&str>::new());
    assert_eq!(codes(&EDL.replace("!channel report_filed", "!channel gossip")), vec!["E1603"]);
    assert_eq!(codes(&EDL.replace("signal(staging_unhealthy)", "signal(vibes)")), vec!["E1602"]);
    assert_eq!(codes(&EDL.replace("count(#Triage<DIAGNOSED>)", "count(#Triage<GONE>)")), vec!["E1601"]);
    assert_eq!(codes(&EDL.replace("#Triage | #Report", "#Triage | #Ghost")), vec!["E1601"]);
}

#[test]
fn sensing_rules_seed_work_only_when_every_condition_holds_and_replay() {
    let d = std::env::temp_dir().join(format!("senses_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());
    let none = BTreeSet::new();
    k.inject_tokens("#Triage<DIAGNOSED>", 2).unwrap();
    assert!(k.evaluate_senses(&none).is_empty(), "two diagnoses are below the threshold");
    k.inject_tokens("#Triage<DIAGNOSED>", 1).unwrap();
    assert_eq!(k.evaluate_senses(&none), vec!["#Fix<REPORTED>"]);
    assert!(k.evaluate_senses(&none).is_empty(), "idle() holds the rule while work is in flight");
    // The fix moves to PATCHED: still in flight, so even the alternative rule (signal) waits.
    let r = k.try_lock_and_dispatch(k.net.transitions[1].id).unwrap();
    k.commit_transition_completion(&r, true, 1.0).unwrap();
    let signals: BTreeSet<String> = ["staging_unhealthy".to_string()].into();
    assert!(k.evaluate_senses(&signals).is_empty(), "#Fix<PATCHED> holds a token");
    // A fresh enterprise: the second line for the same target is an alternative (or).
    let mut fresh = kernel();
    assert_eq!(fresh.evaluate_senses(&signals), vec!["#Fix<REPORTED>"], "the signal alone suffices");
    assert_eq!(k.channel_places("code_escalated"), vec!["#Report<CODE>"]);
    assert!(!k.channel_active("report_filed"));

    let replayed = LiveCloudKernel::new_live(CyberneticPetriNet::link(&parse_edl(EDL).unwrap()).unwrap(), None)
        .recover_from_disk(None, Some(&wal))
        .expect("replays");
    assert_eq!(count(&replayed, "#Fix<REPORTED>"), count(&k, "#Fix<REPORTED>"));
}

#[test]
fn the_supervisor_runs_declared_sensing_and_every_department_is_a_declared_call() {
    let ast = parse_edl(EDL).unwrap();
    let kernel = Arc::new(RwLock::new(kernel()));
    kernel.write().unwrap().inject_tokens("#Triage<DIAGNOSED>", 3).unwrap();
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(std::env::temp_dir().join(format!("sense_ws_{}", std::process::id()))),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        EDL.to_string(),
        SigningKey::from_bytes(&[13u8; 32]),
    );
    assert_eq!(sup.run_sense_pass(), vec!["#Fix<REPORTED>"]);
    assert!(sup.audit_journal.read().unwrap().records().iter().any(|r| r.event_type == "SENSE_SEEDED"));

    for call in edl_checker::PRIMITIVE_CALLS {
        let src = format!(
            "@enterprise C {{\n    $ledger Treasury<USD> {{ init: 1, floor: 0, role: operating }}\n    #entity Ops {{ id: string }}\n    ~fsm #Ops: [DUE -> DONE -> FAILED] end: [DONE, FAILED]\n    *machine runner {{\n        headcount: 1\n        shifts: 1\n        wage_daily: 0\n        driver: \"primitive\"\n        ~dist {{ latency: LogNormal(0.1, 0.1), pass: Beta(9.9, 0.1), cost: Gamma(0.1, 0.1) }}\n    }}\n    @every 1 day -> #Ops<DUE>\n    #Ops<DUE> -> *runner\n        task: \"run\" {{ call: \"{call}\", difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 600 }}\n        ok: -> #Ops<DONE>\n        err: ?escalate -> #Ops<FAILED>\n}}"
        );
        assert_eq!(codes(&src), Vec::<&str>::new(), "{call}");
    }
}

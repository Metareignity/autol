//! Stage 2 of docs/PRIMITIVES_PLAN.md: behaviour the kernel used to special-case by state name
//! is declared in the design (live starting marking, revocations, the cost exception queue,
//! the code-quality gate), and the kernel names no design state.

use edl_ast::format_enterprise;
use edl_checker::check_ast;
use edl_assurance::{ExecutionProof, SingleActorProof};
use edl_ir::PlaceKind;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, TaskSubmission};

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
fn the_kernel_names_no_design_state() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../crates/edl-runtime/src");
    let mut files = Vec::new();
    let kernel_dir = root.join("kernel");
    if kernel_dir.is_dir() {
        collect_rs_files(&kernel_dir, &mut files);
    } else {
        files.push(root.join("kernel.rs"));
    }
    files.push(root.join("selection.rs"));
    files.push(root.join("dispatcher.rs"));
    let mut offenders = Vec::new();
    for f in files {
        let label = f.strip_prefix(&root).unwrap_or(&f).display().to_string();
        let text = std::fs::read_to_string(&f).unwrap();
        for (n, line) in text.lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            // A string literal shaped like a design state: "#Entity<STATE>".
            if let Some(i) = code.find("\"#") {
                let rest = &code[i + 2..];
                if rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()) && rest.contains('<') && rest.contains(">\"") {
                    offenders.push(format!("{label}:{}: {}", n + 1, line.trim()));
                }
            }
        }
    }
    assert!(offenders.is_empty(), "the kernel must not special-case design states:\n{}", offenders.join("\n"));
}

const EDL: &str = r#"@enterprise Declared {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Life { id: string }
    ~fsm #Life: [DORMANT -> RUNNING] end: [RUNNING] start: 1 end: [RUNNING]
    #entity Exit { id: string }
    ~fsm #Exit: [OPEN -> REVOKED -> REVOKED_SELF -> DONE] end: [REVOKED_SELF, DONE]
    *ai officer {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "codex"
        scope: ["exit/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *ai builder {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "claude"
        scope: ["life/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    !revoke_on #Exit<REVOKED>
    !revoke_on #Exit<REVOKED_SELF> performer
    #Life<DORMANT> -> *builder
        task: "build" { verify: ["code_elegance"], difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 600 }
        ok: -> #Life<RUNNING>
        err: ?escalate -> #Life<DORMANT>
    #Exit<OPEN> -> *officer
        task: "offboard" { difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 600 }
        ok: -> #Exit<REVOKED>
        err: ?escalate -> #Exit<DONE>
    #Exit<REVOKED> -> *officer
        task: "self_offboard" { difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 600 }
        ok: -> #Exit<REVOKED_SELF>
        err: ?escalate -> #Exit<DONE>
}"#;

fn kernel(src: &str) -> LiveCloudKernel {
    let ast = parse_edl(src).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn count(k: &LiveCloudKernel, place: &str) -> u64 {
    match k.net.places[k.net.find_place_by_name(place).unwrap().0 as usize].kind {
        PlaceKind::EntityQueue { count, .. } => count,
        PlaceKind::LinearLedger { .. } => 0,
    }
}

#[test]
fn declarations_round_trip_and_unknown_states_are_rejected() {
    let ast = parse_edl(EDL).unwrap();
    for printed in [format_enterprise(&ast), ast.to_edl()] {
        let again = parse_edl(&printed).unwrap_or_else(|e| panic!("{e}\n{printed}"));
        assert_eq!(again.fsms[0].start, 1);
        assert_eq!(again.revocations.len(), 2);
        assert!(again.revocations[1].performer);
    }
    let bad = EDL.replace("!revoke_on #Exit<REVOKED>\n", "!revoke_on #Exit<GONE>\n");
    let codes: Vec<&str> = check_ast(&parse_edl(&bad).unwrap()).unwrap_err().into_iter().map(|e| e.code).collect();
    assert_eq!(codes, vec!["E0904"]);
}

#[test]
fn live_boot_uses_the_declared_marking_only() {
    let mut k = kernel(EDL);
    k.initialize_live_genesis();
    assert_eq!(count(&k, "#Life<DORMANT>"), 1, "declared start: 1");
    assert_eq!(count(&k, "#Exit<OPEN>"), 0, "everything else starts empty");
}

#[test]
fn revocations_are_declared_with_an_explicit_target_or_the_performer() {
    let mut k = kernel(EDL);
    k.initialize_live_genesis();
    k.inject_tokens("#Exit<OPEN>", 1).unwrap();
    // Without a named target, a plain `!revoke_on` revokes nobody.
    let r = k.try_lock_and_dispatch(k.net.transitions[1].id).unwrap();
    k.commit_transition_completion(&r, true, 1.0).unwrap();
    assert!(k.revoked_stewards.is_empty());
    // With `performer`, the actor that performed the step is revoked when none is named.
    let r = k.try_lock_and_dispatch(k.net.transitions[2].id).unwrap();
    k.commit_transition_completion(&r, true, 1.0).unwrap();
    assert!(k.revoked_stewards.contains("officer"));
}

#[test]
fn the_code_quality_check_runs_only_when_the_task_opts_in() {
    let submit = |k: &mut LiveCloudKernel, actor: &str| {
        let claim = k.claim_task(actor).unwrap();
        k.submit_task(TaskSubmission {
            task_id: claim.task_id,
            transition_id: claim.transition_id,
            actor_name: actor.to_string(),
            passed: true,
            latency_sec: 1.0,
            // Deliberately tangled code: 60 branches, above the gate's cyclomatic limit of 50.
            payload: serde_json::json!({ "code": format!("fn f(x: u32) {{
{}}}", "    if x > 1 { return; }
".repeat(60)) }),
            signature_hex: None,
            proof: Some(ExecutionProof::Single(SingleActorProof::CliExecutionProof {
                actor_name: actor.to_string(),
                driver_name: "agent".to_string(),
                execution_digest: "sha256:work".to_string(),
                workspace_merkle_root: "merkle:root".to_string(),
                duration_ms: 1000,
                exit_code: 0,
            })),
        })
    };
    let mut k = kernel(EDL);
    k.initialize_live_genesis();
    let opted_in = submit(&mut k, "builder").unwrap_err();
    assert!(opted_in.to_string().starts_with("CODE_ELEGANCE_DEFICIT"), "{opted_in}");
    k.inject_tokens("#Exit<OPEN>", 1).unwrap();
    submit(&mut k, "officer").expect("no code_elegance gate declared: not checked");
}

//! Daily engineered mutation: measured variants enter the MAP-Elites archive; a niche due a
//! proposal gets the archive's planned (verified) mutation, opened as a design-repo PR; the
//! book persists and paces proposals per niche.

use ed25519_dalek::SigningKey;
use edl_checker::check_ast;
use edl_compliance::WormAuditJournal;
use edl_gateway::{Gateway, RecordingOutboxTransport};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, VariantStats, WorkspaceSandboxManager};
use edsc_cli::supervisor::design_sync::DesignSyncConfig;
use edsc_cli::supervisor::mutation::{base64, MutationBook, MutationConfig};
use edsc_cli::supervisor::{AutonomousRuntimeSupervisor, ProductionDriverBackend};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex, RwLock};

const EDL: &str = r#"@enterprise Evolve {
    $ledger Treasury<USD> { init: 100, floor: 0, role: operating }
    #entity Ticket { id: string }
    ~fsm #Ticket: [NEW -> DONE -> FAILED] end: [DONE, FAILED]
    *ai bot {
        headcount: 1
        shifts: 1
        wage_daily: 0
        scope: ["tickets/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    *human clerk {
        headcount: 1
        shifts: 1
        wage_daily: 0
        ~dist { latency: LogNormal(2.0, 0.2), pass: Beta(9.9, 0.1), cost: Gamma(2.0, 1.0) }
    }
    @niche Triage on #Ticket<NEW> {
        objectives: [maximize pass_rate, minimize cost]
        variant a: *bot weight 1
    }
    #Ticket<NEW> -> *bot
        ok: -> #Ticket<DONE>
        err: ?escalate -> #Ticket<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *clerk
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

/// Records `METHOD path` and bodies; answers the contents lookup with a blob sha.
fn mock_gitea(log: Arc<Mutex<Vec<(String, String)>>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let base = format!("http://{}", listener.local_addr().expect("addr"));
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut line = String::new();
            if reader.read_line(&mut line).is_err() {
                continue;
            }
            let mut len = 0usize;
            loop {
                let mut h = String::new();
                if reader.read_line(&mut h).is_err() || h.trim().is_empty() {
                    break;
                }
                if let Some(v) = h.to_ascii_lowercase().strip_prefix("content-length:") {
                    len = v.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; len];
            let _ = reader.read_exact(&mut body);
            let mut parts = line.split_whitespace();
            let req = format!("{} {}", parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let reply = if req.starts_with("GET ") && req.contains("/contents/") { r#"{"sha":"blob123"}"# } else { "{}" };
            log.lock().unwrap().push((req, String::from_utf8_lossy(&body).to_string()));
            let mut s = stream;
            let _ = write!(s, "HTTP/1.1 201 Created\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", reply.len(), reply);
        }
    });
    base
}

#[test]
fn base64_matches_rfc_4648_vectors() {
    for (input, expected) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foobar", "Zm9vYmFy")] {
        assert_eq!(base64(input.as_bytes()), expected);
    }
}

#[test]
fn a_measured_niche_gets_a_verified_mutation_opened_as_a_design_pr() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let base = mock_gitea(log.clone());
    std::env::set_var("GITEA_ACCESS_TOKEN", "agent-secret");
    let dir = std::env::temp_dir().join(format!("mutation_sup_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    let kernel = Arc::new(RwLock::new(LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)));
    kernel.write().unwrap().variant_daily.entry("Triage::a".into()).or_default().insert(
        0,
        VariantStats { dispatched: 100, passed: 70, failed: 30, latency_sec_total: 3000, cost_total: 500 },
    );
    let sup = AutonomousRuntimeSupervisor::new(
        kernel.clone(),
        Arc::new(Gateway::new(kernel.clone())),
        Arc::new(RecordingOutboxTransport::ok(200)),
        Arc::new(ProductionDriverBackend::new("Test", false)),
        WorkspaceSandboxManager::new(dir.join("ws")),
        Arc::new(RwLock::new(WormAuditJournal::new())),
        ast,
        EDL.to_string(),
        SigningKey::from_bytes(&[11u8; 32]),
    )
    .with_active_edl_path(Some(dir.join("active.edl")))
    .with_design_sync(Some(DesignSyncConfig {
        api_base: base,
        repo: "org/enterprise-design".into(),
        edl_path: "edl/design.edl".into(),
        branch: "main".into(),
        interval_sec: 300,
    }))
    .with_mutation(Some(MutationConfig { interval_days: 7 }));

    assert!(sup.run_mutation().is_empty(), "first tick only records the day");
    kernel.write().unwrap().advance_clock(86_400.0).unwrap();
    let out = sup.run_mutation();
    assert_eq!(out.len(), 1, "{out:?}");
    assert_eq!(out[0]["operator"], "add_verification", "accuracy below the top fifth: verify");
    assert_eq!(out[0]["variant"], "a_verified1");
    assert_eq!(out[0]["pr_opened"], true);

    let reqs = log.lock().unwrap().clone();
    let paths: Vec<&str> = reqs.iter().map(|(r, _)| r.as_str()).collect();
    assert_eq!(
        paths,
        vec![
            "GET /api/v1/repos/org/enterprise-design/contents/edl/design.edl?ref=main",
            "PUT /api/v1/repos/org/enterprise-design/contents/edl/design.edl",
            "POST /api/v1/repos/org/enterprise-design/pulls",
        ]
    );
    assert!(reqs[1].1.contains("\"sha\":\"blob123\"") && reqs[1].1.contains("autol/mutation-triage-a-verified1-d1"), "{}", reqs[1].1);
    assert!(sup.audit_journal.read().unwrap().records().iter().any(|r| r.event_type == "MUTATION_PROPOSED"));

    // Persisted, with the archive and the pacing state.
    let book = MutationBook::load(&Some(dir.join("mutation_state.json")));
    assert_eq!(book.proposals.len(), 1);
    assert_eq!(book.archive.elites.len(), 1);

    // Paced: not again until the interval has passed.
    kernel.write().unwrap().advance_clock(3.0 * 86_400.0).unwrap();
    assert!(sup.run_mutation().is_empty());
    kernel.write().unwrap().advance_clock(8.0 * 86_400.0).unwrap();
    assert_eq!(sup.run_mutation().len(), 1, "due again after 7 days");
}

#[test]
fn tenants_pool_mutation_patterns_but_not_their_own_twice() {
    use edsc_cli::supervisor::mutation::{pooled_genome, publish_genome};
    let dir = std::env::temp_dir().join(format!("genome_pool_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let objectives = parse_edl(EDL).unwrap().niches[0].objectives.clone();
    let mut acme = edl_designer::mutation::SharedGenome::default();
    acme.record("swap_actor", &objectives, true);
    let mut globex = edl_designer::mutation::SharedGenome::default();
    globex.record("swap_actor", &objectives, false);
    globex.record("add_verification", &objectives, true);
    publish_genome(Some(&dir), "Acme", &acme);
    publish_genome(Some(&dir), "Globex", &globex);

    let pooled = pooled_genome(Some(&dir), "Acme", &acme);
    let mut expected = acme.clone();
    expected.merge(&globex);
    assert_eq!(pooled, expected, "own patterns once, others merged");
    assert_eq!(pooled_genome(None, "Acme", &acme), acme, "no pool configured");
}

use edl_ast::{
    AccuracyTier, ActorDecl, ActorKind, DifficultyBand, DistBlock, DistSpec, RiskTier,
    TaskCategory, TaskDomain,
};
use edl_runtime::bayesian::AgentCompetencyTensor;
use edl_runtime::dispatcher::{AutonomousTaskDispatcher, CandidateWorker, DispatcherError};
use edl_runtime::task_queue::{StandardizedTask, TaskPriorityQueue};

fn mock_actor(name: &str, level: Option<&str>, team: Option<&str>, scope: Vec<&str>) -> ActorDecl {
    ActorDecl {
        name: name.to_string(),
        kind: ActorKind::Machine,
        driver: "cli".to_string(),
        headcount: 1,
        wage_daily: 100,
        level: level.map(|l| l.to_string()),
        shifts: 1,
        dist: DistBlock {
            latency: DistSpec::LogNormal {
                mu: 1.0,
                sigma: 0.1,
            },
            pass: DistSpec::Beta {
                alpha: 95.0,
                beta: 5.0,
            },
            cost: DistSpec::Gamma {
                shape: 1.0,
                scale: 1.0,
            },
        },
        line: 1,
        allow_tools: Vec::new(),
        deny_tools: Vec::new(),
        workspace: None,
        persistence: false,
        spend_cap: None,
        contract: None,
        skills: vec!["rust".to_string(), "compiler".to_string()],
        accounts: Vec::new(),
        team: team.map(|t| t.to_string()),
        scope: scope.into_iter().map(|s| s.to_string()).collect(),
        reports_to: None,
        evolution: None,
        scale_policy: None,
    }
}

#[test]
fn test_standardized_task_dynamic_priority_scoring() {
    let now = 1000.0;
    // Task A: Routine D1, Low Risk, SLA 3600s
    let task_a = StandardizedTask::new(
        1,
        10,
        Some("JuniorDev"),
        "unit_test",
        TaskDomain::SoftwareEngineering,
        TaskCategory::UnitTestSuite,
        DifficultyBand::D1Routine,
        AccuracyTier::Standard,
        RiskTier::Low,
        3600,
        1.0,
        now,
        "corr_1",
    );

    // Task B: Pinnacle D5, Critical Risk, SLA 60s
    let task_b = StandardizedTask::new(
        2,
        20,
        Some("PrincipalDev"),
        "hotfix",
        TaskDomain::SiteReliability,
        TaskCategory::IncidentMitigation,
        DifficultyBand::D5Pinnacle,
        AccuracyTier::Critical,
        RiskTier::Critical,
        60,
        100.0,
        now,
        "corr_2",
    );

    let score_a = task_a.compute_priority(now);
    let score_b = task_b.compute_priority(now);

    assert!(
        score_b > score_a,
        "Critical D5 emergency task must have significantly higher priority score than D1 routine task"
    );

    // As deadline approaches for task_a, its priority score must increase dynamically
    let near_deadline = now + 3590.0;
    let score_a_urgent = task_a.compute_priority(near_deadline);
    assert!(
        score_a_urgent > score_a,
        "Task priority score must increase as deadline approaches"
    );
}

#[test]
fn test_wfq_task_priority_queue_prevents_starvation() {
    let mut pq = TaskPriorityQueue::new();
    let now = 500.0;

    // Enqueue 3 SoftwareEngineering tasks
    for i in 1..=3 {
        let task = StandardizedTask::new(
            i,
            1,
            None,
            "feature",
            TaskDomain::SoftwareEngineering,
            TaskCategory::SystemsProgramming,
            DifficultyBand::D2Scoped,
            AccuracyTier::High,
            RiskTier::Medium,
            300,
            5.0,
            now,
            &format!("corr_{}", i),
        );
        pq.push(task);
    }

    // Enqueue 2 SiteReliability tasks
    for i in 4..=5 {
        let task = StandardizedTask::new(
            i,
            2,
            None,
            "incident",
            TaskDomain::SiteReliability,
            TaskCategory::IncidentMitigation,
            DifficultyBand::D4Subsystem,
            AccuracyTier::Critical,
            RiskTier::Critical,
            60,
            20.0,
            now,
            &format!("corr_{}", i),
        );
        pq.push(task);
    }

    // Dequeue using WFQ: both domains should receive service
    let mut dequeued_domains = Vec::new();
    while let Some(task) = pq.pop_next(now) {
        dequeued_domains.push(task.domain);
    }

    assert_eq!(dequeued_domains.len(), 5);
    assert!(
        dequeued_domains.contains(&TaskDomain::SoftwareEngineering),
        "WFQ must serve SoftwareEngineering domain"
    );
    assert!(
        dequeued_domains.contains(&TaskDomain::SiteReliability),
        "WFQ must serve SiteReliability domain"
    );
}

#[test]
fn test_bayesian_competency_tensor_3d_updates_and_promotion() {
    let mut tensor = AgentCompetencyTensor::new();
    tensor.register_actor_prior("ai_agent_42", 2.0, 1.0);

    let actor = "ai_agent_42";
    let cat_test = TaskCategory::UnitTestSuite;
    let cat_kernel = TaskCategory::SystemsProgramming;
    let d1 = DifficultyBand::D1Routine;
    let d5 = DifficultyBand::D5Pinnacle;

    // Initially prior Beta(2, 1) -> empirical pass rate = 2 / 3 = 0.667
    let initial_rate = tensor.empirical_pass_rate(actor, cat_test, d1);
    assert!((initial_rate - 2.0 / 3.0).abs() < 1e-4);

    // Observe 10 consecutive successes in UnitTestSuite at D1Routine
    for _ in 0..10 {
        tensor.observe_outcome(actor, cat_test, d1, 5.0, true);
    }

    let updated_rate_test = tensor.empirical_pass_rate(actor, cat_test, d1);
    assert!(
        updated_rate_test > 0.90,
        "Pass rate for UnitTestSuite at D1 should exceed 90% after 10 successes"
    );

    // Verify competence isolation: SystemsProgramming at D5Pinnacle must NOT be inflated!
    let kernel_d5_rate = tensor.empirical_pass_rate(actor, cat_kernel, d5);
    assert_eq!(
        kernel_d5_rate,
        2.0 / 3.0,
        "Successes in UnitTestSuite must NOT cross-contaminate SystemsProgramming at D5"
    );

    // Test promotion criteria:
    // Requires min 10 samples and threshold >= 0.85
    assert!(
        tensor.is_promotable(actor, d1, 0.85, 10),
        "Actor should be promotable at D1 band after 10 successes"
    );
    assert!(
        !tensor.is_promotable(actor, d5, 0.85, 10),
        "Actor must NOT be promotable at D5 band without sufficient samples"
    );
}

#[test]
fn test_dispatcher_5_phase_lease_and_fencing_token() {
    let mut dispatcher = AutonomousTaskDispatcher::new();
    let now = 1000.0;

    // Create a Critical Risk, D4Subsystem task
    let task = StandardizedTask::new(
        101,
        1,
        None,
        "consensus_fix",
        TaskDomain::SoftwareEngineering,
        TaskCategory::SystemsProgramming,
        DifficultyBand::D4Subsystem,
        AccuracyTier::Critical,
        RiskTier::Critical,
        120,
        50.0,
        now,
        "corr_101",
    );
    dispatcher.enqueue_task(task.clone());

    // Worker 1: Junior machine worker (L2) - below Critical risk ceiling (L6/L7 required)
    let junior_actor = mock_actor("JuniorBot", Some("L2"), Some("CoreEng"), vec!["crates/edl-ast"]);
    let junior_worker = CandidateWorker {
        actor: &junior_actor,
        worker_id: 1,
        is_busy: false,
        active_leases_count: 0,
    };

    // Worker 2: machine worker declared qualified for critical work
    // A title alone does not qualify; the declared `critical_change` skill does.
    let mut principal_actor = mock_actor("PrincipalBot", Some("L7"), Some("CoreEng"), vec!["crates/edl-runtime"]);
    principal_actor.skills.push("critical_change".to_string());
    let principal_worker = CandidateWorker {
        actor: &principal_actor,
        worker_id: 2,
        is_busy: false,
        active_leases_count: 0,
    };

    // Dispatch: should reject JuniorBot and select PrincipalBot
    let result = dispatcher
        .dispatch_next(now, &[junior_worker, principal_worker])
        .expect("Dispatch must succeed")
        .expect("A lease must be granted to the qualified worker");

    let (dispatched_task, lease) = result;
    assert_eq!(dispatched_task.task_id, 101);
    assert_eq!(lease.leased_actor, "PrincipalBot");
    assert_eq!(lease.fencing_token, 2); // initialized to 1, incremented to 2

    // Reconcile: valid completion with correct fencing token
    let reconcile_res = dispatcher.reconcile_completion(
        &dispatched_task,
        lease.fencing_token,
        true,
        5.0,
        now + 10.0,
        None,
    );
    assert!(reconcile_res.is_ok(), "Reconciliation with correct fencing token must succeed");

    // Stale fencing token rejection test:
    // Attempting to complete with old fencing token 0 must fail
    let stale_res = dispatcher.reconcile_completion(
        &dispatched_task,
        0,
        true,
        5.0,
        now + 15.0,
        None,
    );
    assert!(
        matches!(stale_res, Err(DispatcherError::InvalidFencingToken(_, _)) | Err(DispatcherError::TaskNotFound(_))),
        "Late/stale completion must be rejected by fencing token guard"
    );
}

#[test]
fn test_dispatcher_reaps_expired_leases_to_dlq() {
    let mut dispatcher = AutonomousTaskDispatcher::new();
    let now = 2000.0;

    let task = StandardizedTask::new(
        202,
        3,
        None,
        "investigation",
        TaskDomain::SiteReliability,
        TaskCategory::IncidentMitigation,
        DifficultyBand::D3Component,
        AccuracyTier::Strict,
        RiskTier::High,
        30, // 30s TTL
        10.0,
        now,
        "corr_202",
    );
    dispatcher.enqueue_task(task);

    let sre_actor = mock_actor("SreBot", Some("L6"), Some("SreTeam"), vec!["all"]);
    let worker = CandidateWorker {
        actor: &sre_actor,
        worker_id: 1,
        is_busy: false,
        active_leases_count: 0,
    };

    let result = dispatcher
        .dispatch_next(now, &[worker])
        .unwrap()
        .expect("Lease granted");

    let (_dispatched_task, lease) = result;
    assert_eq!(lease.task_id, 202);

    // Fast-forward time past TTL (now + 40s > now + 30s)
    let expired_tasks = dispatcher.drain_expired_leases(now + 40.0);
    assert_eq!(expired_tasks.len(), 1);
    assert_eq!(expired_tasks[0].task_id, 202);

    // Verify Dead-Letter Queue contains the timed-out task
    assert_eq!(dispatcher.dead_letter_queue.len(), 1);
    let dlq_entry = &dispatcher.dead_letter_queue[0];
    assert_eq!(dlq_entry.task.task_id, 202);
    assert_eq!(dlq_entry.failure_count, 1);
    assert_eq!(dlq_entry.escalation_target, Some("sre_commander".to_string()));
}

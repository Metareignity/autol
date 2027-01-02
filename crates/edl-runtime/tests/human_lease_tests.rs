//! Human-paced work leases: a claim lasts at least the task's SLA, its holder may renew it a
//! limited number of times, and abandoned or hoarded work returns to the queue.

use edl_checker::check_ast;
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::kernel::MAX_CLAIM_RENEWALS;
use edl_runtime::LiveCloudKernel;

/// Deployment EDL: `#HumanWorkOrder<ASSIGNED> -> *hired_human_specialist` with `sla_seconds: 3600`.
const MICRO_1K: &str = include_str!("../../../examples/autosaas_micro_1k.edl");
const HUMAN: &str = "hired_human_specialist";
const SLA: f64 = 3_600.0;

fn kernel_with_work_order() -> LiveCloudKernel {
    let ast = parse_edl(MICRO_1K).expect("parses");
    check_ast(&ast).expect("verifies");
    let mut k = LiveCloudKernel::new(CyberneticPetriNet::link(&ast).expect("links"), None);
    k.initialize_live_genesis();
    k.inject_tokens("#HumanWorkOrder<ASSIGNED>", 1).expect("work order");
    k
}

fn at(k: &mut LiveCloudKernel, sec: f64) {
    k.advance_clock(sec).expect("clock");
}

#[test]
fn human_lease_lasts_the_task_sla_not_five_minutes() {
    let mut k = kernel_with_work_order();
    let claim = k.claim_task(HUMAN).expect("human claims the work order");
    assert!(claim.ttl_sec >= SLA, "lease {}s shorter than the 1h SLA", claim.ttl_sec);

    at(&mut k, claim.leased_at_sec + 1_800.0);
    assert!(k.reap_expired_claims().is_empty(), "honest worker still inside the SLA");

    at(&mut k, claim.leased_at_sec + SLA + 1.0);
    assert_eq!(k.reap_expired_claims(), vec![claim.task_id], "abandoned work returns to the queue");
    assert!(k.claim_task(HUMAN).is_ok(), "the work order can be claimed again");
}

#[test]
fn holder_can_renew_a_limited_number_of_times() {
    let mut k = kernel_with_work_order();
    let claim = k.claim_task(HUMAN).expect("claim");
    let mut t = claim.leased_at_sec;
    for _ in 0..MAX_CLAIM_RENEWALS {
        t += SLA - 60.0;
        at(&mut k, t);
        let renewed = k.renew_claim(claim.task_id, HUMAN).expect("renewal within limit");
        assert_eq!(renewed.leased_at_sec, t, "lease clock restarts on renewal");
    }
    t += 60.0;
    at(&mut k, t);
    let err = k.renew_claim(claim.task_id, HUMAN).expect_err("hoarding beyond the cap is refused");
    assert!(err.to_string().contains("CLAIM_RENEWAL_LIMIT"), "{err}");

    // Held at most (1 + MAX_CLAIM_RENEWALS) x SLA: then it is reaped.
    at(&mut k, t + SLA);
    assert_eq!(k.reap_expired_claims(), vec![claim.task_id]);
}

#[test]
fn only_the_holder_can_renew_a_live_lease() {
    let mut k = kernel_with_work_order();
    let claim = k.claim_task(HUMAN).expect("claim");
    let err = k.renew_claim(claim.task_id, "someone_else").expect_err("not the holder");
    assert!(err.to_string().contains("CLAIM_NOT_OWNED"), "{err}");

    at(&mut k, claim.leased_at_sec + SLA + 1.0);
    let err = k.renew_claim(claim.task_id, HUMAN).expect_err("expired lease cannot be revived");
    assert!(err.to_string().contains("CLAIM_NOT_ACTIVE"), "{err}");
}

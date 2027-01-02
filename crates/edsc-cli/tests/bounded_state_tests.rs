//! Stage 4 of docs/PRIMITIVES_PLAN.md: replay-protection state is bounded by age, never by
//! count, without ever letting an old event, approval or decision be replayed.

use ed25519_dalek::{Signer, SigningKey};
use edl_checker::check_ast;
use edl_assurance::HumanDecisionCard;
use edl_gateway::{IngressDispatcher, IngressWebhookEvent};
use edl_linker::CyberneticPetriNet;
use edl_parser::parse_edl;
use edl_runtime::{LiveCloudKernel, WalJournal};
use serde_json::json;

const DAY: f64 = 86_400.0;

const EDL: &str = r#"@enterprise Bounded {
    $ledger Treasury<USD> { init: 1000, floor: 0, role: operating }
    #entity Card { id: string }
    ~fsm #Card: [OPEN -> DONE -> FAILED] end: [DONE, FAILED]
    *human board {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "human"
        ~dist { latency: LogNormal(2.0, 0.2), pass: Beta(9.9, 0.1), cost: Gamma(1.0, 1.0) }
    }
    *ai auditor {
        headcount: 1
        shifts: 1
        wage_daily: 0
        driver: "codex"
        scope: ["cards/*"]
        ~dist { latency: LogNormal(0.9, 0.2), pass: Beta(9.6, 0.4), cost: Gamma(1.0, 0.2) }
    }
    @stewards { seats: [*board, *auditor] quorum: 2 }
    @policy { idempotency_days: 30, approval_days: 10 }
    #Card<OPEN> -> *board
        task: "decide" { difficulty: D1_Routine, accuracy: Standard, risk: low, sla_seconds: 600 }
        ok: -> #Card<DONE>
        err: ?escalate -> #Card<FAILED>
    #entity Revocation { id: string }
    ~fsm #Revocation: [OPEN -> REVOKED] end: [REVOKED]
    #Revocation<OPEN> -> *board
        task: "revoke_actor" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }
        ok: -> #Revocation<REVOKED>
        err: ?escalate -> #Revocation<OPEN>
    !revoke_on #Revocation<REVOKED> performer
}"#;

fn kernel() -> LiveCloudKernel {
    let ast = parse_edl(EDL).expect("parses");
    check_ast(&ast).unwrap_or_else(|e| panic!("verifies: {e:?}"));
    LiveCloudKernel::new_live(CyberneticPetriNet::link(&ast).unwrap(), None)
}

fn pay(id: &str, created: Option<u64>) -> IngressWebhookEvent {
    let mut payload = json!({ "amount_usd": 10 });
    if let Some(c) = created {
        payload["created"] = json!(c);
    }
    IngressWebhookEvent { tool: "lago".into(), event_type: "invoice.paid".into(), event_id: id.into(), payload }
}

#[test]
fn ingress_ids_are_forgotten_by_age_and_stale_events_are_refused() {
    let d = std::env::temp_dir().join(format!("bounded_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    let wal = d.join("kernel.wal");
    let mut k = kernel();
    k.wal = WalJournal::with_disk_persistence(wal.clone());

    IngressDispatcher::process_event(&mut k, &pay("evt_1", Some(0))).unwrap();
    assert!(IngressDispatcher::process_event(&mut k, &pay("evt_1", Some(0))).unwrap_err().to_string().starts_with("DUPLICATE_INGRESS_EVENT"));

    // 40 days later (window 30): a new event evicts the old id...
    k.advance_clock(40.0 * DAY).unwrap();
    IngressDispatcher::process_event(&mut k, &pay("evt_2", Some(40 * 86_400))).unwrap();
    assert!(!k.processed_ingress_events.contains("evt_1"), "forgotten after the window");
    // ...and a re-sent copy of it is refused as stale, never booked twice.
    let err = IngressDispatcher::process_event(&mut k, &pay("evt_1", Some(0))).unwrap_err();
    assert!(err.to_string().starts_with("STALE_INGRESS_EVENT"), "{err}");

    let replayed = kernel().recover_from_disk(None, Some(&wal)).expect("replays");
    assert_eq!(replayed.processed_ingress_events, k.processed_ingress_events);
}

#[test]
fn steward_approvals_expire_after_the_declared_window() {
    let (board, auditor) = (SigningKey::from_bytes(&[1; 32]), SigningKey::from_bytes(&[2; 32]));
    let mut k = kernel();
    k.register_steward_key("board", board.verifying_key());
    k.register_steward_key("auditor", auditor.verifying_key());
    let sign = |key: &SigningKey, a: &str| key.sign(&LiveCloudKernel::quorum_payload(a)).to_bytes();
    let action = "recall:someone";
    k.approve(action, "board", &sign(&board, action)).unwrap();
    // 12 days later (window 10) the second approval does not make a quorum with a stale one.
    k.advance_clock(12.0 * DAY).unwrap();
    k.approve(action, "auditor", &sign(&auditor, action)).unwrap();
    assert!(!k.quorum_reached(action), "the board's approval has expired");
    assert!(!k.quorum_approvals[action].contains("board"), "and was pruned");
    k.approve(action, "board", &sign(&board, action)).unwrap();
    assert!(k.quorum_reached(action), "fresh approvals from both seats");
}

#[test]
fn executed_decision_cards_with_an_expiry_are_forgotten_once_expired() {
    let board = SigningKey::from_bytes(&[1; 32]);
    let mut k = kernel();
    k.register_steward_key("board", board.verifying_key());
    k.inject_tokens("#Card<OPEN>", 2).unwrap();
    let decide = |k: &mut LiveCloudKernel, card: HumanDecisionCard| {
        let sig = board.sign(&card.signing_payload()).to_bytes();
        let r = k.try_lock_and_dispatch_signed(edl_ir::TransitionId(0), Some(&card), Some(&sig)).unwrap();
        k.commit_transition_completion(&r, true, 1.0).unwrap();
    };
    decide(&mut k, HumanDecisionCard::with_nonce_and_ttl("expiring", 0, true, 1, Some(DAY)));
    decide(&mut k, HumanDecisionCard::new("forever", 0, true));
    assert!(k.executed_card_ids.contains("expiring") && k.executed_card_ids.contains("forever"));

    // After its expiry the card would be refused anyway, so its id is forgotten; a card without
    // an expiry is kept for good.
    k.advance_clock(2.0 * DAY).unwrap();
    k.inject_tokens("#Card<OPEN>", 1).unwrap();
    decide(&mut k, HumanDecisionCard::with_nonce_and_ttl("later", 0, true, 2, Some(3.0 * DAY)));
    assert!(!k.executed_card_ids.contains("expiring"));
    assert!(k.executed_card_ids.contains("forever"));
    let card = HumanDecisionCard::with_nonce_and_ttl("expiring", 0, true, 1, Some(DAY));
    let sig = board.sign(&card.signing_payload()).to_bytes();
    k.inject_tokens("#Card<OPEN>", 1).unwrap();
    let err = k.try_lock_and_dispatch_signed(edl_ir::TransitionId(0), Some(&card), Some(&sig)).unwrap_err();
    assert!(err.to_string().contains("DECISION_CARD_EXPIRED"), "a replay of the forgotten card is still refused: {err}");
}

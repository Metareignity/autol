//! EU AI Act evidence pack (Foundation Phase 8): technical documentation generated from the
//! design (Article 11), record-keeping evidence from the kernel's write-ahead log (Article 12),
//! human-oversight and stop mechanisms (Article 14) and risk controls (Article 9).
//!
//! It is evidence for an assessment under Regulation (EU) 2024/1689, assembled from ground
//! truth (the verified design and the journal). It is not a conformity assessment, a
//! certification or legal advice. Deterministic: the same design, records and timestamp give
//! the same pack.

use edl_ast::{ActorKind, EnterpriseAst, TransitionTarget};
use edl_runtime::WalRecord;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// The record kind (its variant name) and `(seq, timestamp)` of a WAL record.
fn kind_of(r: &WalRecord) -> String {
    serde_json::to_value(r)
        .ok()
        .and_then(|v| v.as_object().and_then(|o| o.keys().next().cloned()))
        .unwrap_or_else(|| "Unknown".to_string())
}

fn seq_ts(r: &WalRecord) -> (u64, u64) {
    let v = serde_json::to_value(r).unwrap_or(Value::Null);
    let inner = v.as_object().and_then(|o| o.values().next()).cloned().unwrap_or(Value::Null);
    (inner["seq"].as_u64().unwrap_or(0), inner["timestamp_sec"].as_u64().unwrap_or(0))
}

/// Builds the evidence pack.
pub fn evidence_pack(ast: &EnterpriseAst, records: &[WalRecord], generated_at: u64) -> Value {
    let kind = |k: ActorKind| match k {
        ActorKind::Ai => "ai",
        ActorKind::Human => "human",
        ActorKind::Machine => "machine",
    };
    let actors: Vec<Value> = ast
        .actors
        .iter()
        .map(|a| json!({ "name": a.name, "kind": kind(a.kind), "driver": a.driver, "skills": a.skills, "contract": a.contract }))
        .collect();
    let tasks: Vec<Value> = ast
        .transitions
        .iter()
        .filter_map(|t| {
            let task = t.task.as_ref()?;
            let actor = match &t.target {
                TransitionTarget::Actor(a) => Some(a.clone()),
                TransitionTarget::State(_) => None,
            };
            Some(json!({
                "task": task.task_type,
                "actor": actor,
                "requires": task.requires,
                "independent_review": task.review,
                "verify_gates": task.verify,
                "sla_seconds": task.sla_seconds,
                "budget_usd": task.budget_usd,
            }))
        })
        .collect();
    let niches: Vec<Value> = ast
        .niches
        .iter()
        .map(|n| {
            json!({
                "niche": n.name,
                "source": n.source.to_string(),
                "objectives": n.objectives.iter().map(|(d, m)| format!("{d:?} {}", m.as_str())).collect::<Vec<_>>(),
                "capacity": n.capacity,
                "runway_days": n.runway_days,
                "variants": n.variants.iter().map(|v| json!({ "variant": v.name, "parent": v.parent, "weight": v.weight })).collect::<Vec<_>>(),
            })
        })
        .collect();

    // Article 12: what the journal records, with continuity.
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let (mut first_ts, mut last_ts) = (u64::MAX, 0u64);
    let mut seqs: Vec<u64> = Vec::with_capacity(records.len());
    let (mut settled_ok, mut settled_failed, mut reviews_ok, mut reviews_rejected) = (0u64, 0u64, 0u64, 0u64);
    for r in records {
        *counts.entry(kind_of(r)).or_default() += 1;
        let (seq, ts) = seq_ts(r);
        seqs.push(seq);
        first_ts = first_ts.min(ts);
        last_ts = last_ts.max(ts);
        match r {
            WalRecord::TransitionSettled { passed, .. } => {
                if *passed {
                    settled_ok += 1
                } else {
                    settled_failed += 1
                }
            }
            WalRecord::ReviewRecorded { approved, .. } => {
                if *approved {
                    reviews_ok += 1
                } else {
                    reviews_rejected += 1
                }
            }
            _ => {}
        }
    }
    let gaps = seqs.windows(2).filter(|w| w[1] != w[0] + 1).count();
    let stewards = ast.stewards.as_ref().map(|s| {
        let seats: Vec<Value> = s
            .seats
            .iter()
            .map(|seat| {
                let k = ast.actors.iter().find(|a| &a.name == seat).map(|a| kind(a.kind));
                json!({ "seat": seat, "kind": k })
            })
            .collect();
        json!({ "seats": seats, "quorum": s.quorum })
    });
    let natural_persons: Vec<&str> = ast
        .stewards
        .iter()
        .flat_map(|s| s.seats.iter())
        .filter(|seat| ast.actors.iter().any(|a| &&a.name == seat && a.kind == ActorKind::Human))
        .map(String::as_str)
        .collect();

    let decision_gates: Vec<Value> = ast
        .decisions
        .iter()
        .map(|d| {
            json!({
                "state": format!("#{}<{}>", d.state.entity, d.state.state),
                "driver": d.driver,
                "escalate_band": d.escalate_band,
                "on_reject": d.on_reject.as_ref().map(|r| format!("#{}<{}>", r.entity, r.state)),
                "questions": d.questions.iter().map(|q| q.key.clone()).collect::<Vec<_>>(),
            })
        })
        .collect();

    json!({
        "regulation": "Regulation (EU) 2024/1689 (AI Act)",
        "disclaimer": "Evidence assembled from the verified design and the kernel journal for use in an assessment. Not a conformity assessment, certification or legal advice.",
        "enterprise": ast.name,
        "generated_at_sec": generated_at,
        "article_11_technical_documentation": {
            "actors": actors,
            "tasks": tasks,
            "decision_gates": decision_gates,
            "niches": niches,
            "constitutions": ast.constitutions.iter().map(|c| c.name.clone()).collect::<Vec<_>>(),
            "ledgers": ast.ledgers.iter().map(|l| json!({ "ledger": l.name, "floor": l.floor })).collect::<Vec<_>>(),
            "lifecycle_declarations": ast.lifecycle.len(),
        },
        "article_12_record_keeping": {
            "records": records.len(),
            "first_timestamp_sec": if records.is_empty() { None } else { Some(first_ts) },
            "last_timestamp_sec": if records.is_empty() { None } else { Some(last_ts) },
            "sequence_gaps": gaps,
            "records_by_kind": counts,
            "decisions": {
                "settled_passed": settled_ok,
                "settled_failed": settled_failed,
                "reviews_approved": reviews_ok,
                "reviews_rejected": reviews_rejected,
            },
            "replayable": "Every state change is a journaled record; replaying the journal over the design reproduces the state root.",
        },
        "article_14_human_oversight": {
            "steward_seats": stewards,
            "natural_persons_among_seats": natural_persons,
            "decision_gates": decision_gates,
            "oversight_is_actor_agnostic": "Seats may be held by any actor kind; the natural persons among them are listed above.",
            "stop_mechanisms": [
                "EDSC_AUTONOMY_FREEZE=1 halts every automatic merge (kill switch)",
                "Recall of any actor requires a steward quorum (POST /api/v1/governance/recall)",
                "Constitutional design changes require a steward quorum (kernel guard)",
                "!deprecate stops intake of a workflow; selection stops dominated or bankrupt variants",
            ],
            "independent_review": {
                "tasks_requiring_review": tasks.iter().filter(|t| t["independent_review"] == true).count(),
                "blind_spot_capabilities": ast.blind_spots.as_ref().map(|b| b.capabilities.clone()),
                "proof_before_unreviewed_work": ast.blind_spots.as_ref().map(|b| b.proof),
            },
        },
        "article_9_risk_management": {
            "ledger_floors": ast.ledgers.iter().filter(|l| l.floor > 0).count(),
            "fair_pay_min_hourly_usd": ast.fair_pay.as_ref().map(|f| f.min_hourly_usd),
            "niche_capacities": ast.niches.iter().filter(|n| n.capacity.is_some()).count(),
            "controls": [
                "Capital conservation and ledger floors enforced by the kernel",
                "Evidence-based selection with confidence bounds; continuous demotion with a stop threshold",
                "Solvency runway; bankrupt variants leave",
                "Maker and reviewer on distinct drivers for reviewed work",
            ],
        },
    })
}

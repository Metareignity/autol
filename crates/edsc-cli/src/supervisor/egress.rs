//! Declared outbound actions (docs/PRIMITIVES_PLAN.md, Stage 9). When work reaches a state, the
//! design's `@egress #S<X> -> tool "action" { ... }` lines say what leaves the enterprise. The
//! runtime knows no actor, state or price: it renders the declared fields from the task and
//! hands the request to the gateway's transport (which supplies endpoints and credentials).

use edl_ast::EgressValue;
use edl_gateway::EgressDispatchRequest;
use edl_linker::CyberneticPetriNet;
use edl_runtime::{PendingTask, TaskClaim};
use serde_json::{json, Value};

/// The outbound actions `net` declares for `task` reaching its ok state.
pub fn declared_egress(net: &CyberneticPetriNet, task: &PendingTask, claim: &TaskClaim) -> Vec<EgressDispatchRequest> {
    let Some(reached) = task.ok_place.as_deref() else {
        return Vec::new();
    };
    net.egress
        .iter()
        .filter(|e| e.state.to_string() == reached)
        .map(|e| {
            let payload: serde_json::Map<String, Value> = e
                .fields
                .iter()
                .map(|(k, v)| {
                    let value = match v {
                        EgressValue::Text(t) => json!(t),
                        EgressValue::Number(n) if n.fract() == 0.0 => json!(*n as i64),
                        EgressValue::Number(n) => json!(n),
                        EgressValue::Ref(r) => match r.as_str() {
                            "task_id" => json!(claim.task_id),
                            "transition" => json!(task.transition_name),
                            "actor" => json!(claim.actor_name),
                            "source" => json!(task.source_place),
                            "spend" => json!(claim.max_spend_usd),
                            // The checker refuses any other reference (E1702).
                            _ => Value::Null,
                        },
                    };
                    (k.clone(), value)
                })
                .collect();
            EgressDispatchRequest {
                transition_id: claim.transition_id,
                target_tool: e.tool.clone(),
                action: e.action.clone(),
                payload: Value::Object(payload),
                max_spend_usd: Some(claim.max_spend_usd),
                actor_name: Some(claim.actor_name.clone()),
            }
        })
        .collect()
}

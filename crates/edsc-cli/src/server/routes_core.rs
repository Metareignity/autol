use edl_ir::PlaceKind;
use serde_json::{json, Value};
use std::collections::HashMap;

use super::state::*;

pub(super) fn try_route_core(
    method: &str,
    path: &str,
    _raw_path: &str,
    headers: &HashMap<String, String>,
    body_bytes: &[u8],
    state: &ServerRuntimeState,
) -> Option<(u16, String, Vec<u8>)> {
    let kernel = &state.kernel;
    let telemetry = &state.telemetry;
    let to_json = |status: u16, val: Value| -> (u16, String, Vec<u8>) {
        (status, "application/json".to_string(), json_vec(&val))
    };
    let resp = match (method, path) {
        ("GET", "/") | ("GET", "/api/v1") => to_json(
            200,
            json!({
                "service": "edsc-daemon",
                "mode": "headless-control-plane",
                "status": "ONLINE",
                "endpoints": {
                    "health": "/health",
                    "healthz": "/healthz",
                    "readyz": "/readyz",
                    "cluster": "/api/v1/cluster",
                    "prometheus_metrics": "/metrics",
                    "state": "/api/v1/state",
                    "topology": "/api/v1/topology",
                    "metrics": "/api/v1/metrics",
                    "actors": "/api/v1/actors",
                    "tasks_pending": "/api/v1/tasks/pending",
                    "founder_tasks": "/api/v1/founder/tasks",
                    "probes": "/api/v1/probes",
                    "roles": "/api/v1/auth/roles",
                    "mcp": "/mcp",
                    "gateway_ingress": "/gateway/v1/ingress/:tool",
                    "gateway_egress": "/gateway/v1/egress/dispatch",
                    "gateway_report": "/gateway/v1/report",
                    "organism_directive": "/api/v1/organism/directive",
                    "organism_vitals": "/api/v1/organism/vitals",
                    "organism_benchmark": "/api/v1/organism/benchmark",
                    "niches": "/api/v1/niches",
                    "holons_pnl": "/api/v1/holons/pnl",
                    "costs": "/api/v1/costs",
                    "governance": "/api/v1/governance"
                }
            }),
        ),
        ("GET", "/healthz") => to_json(
            200,
            json!({
                "status": "ALIVE",
                "draining": !state.is_ready(),
            }),
        ),
        ("GET", "/api/v1/cluster") => {
            let k = read_lock(kernel);
            let wal_seq = k.wal.next_seq;
            let state_root_hash = k.compute_merkle_checkpoint().state_root_hash;
            drop(k);
            match state.cluster_status() {
                Some(snap) => to_json(
                    200,
                    json!({
                        "mode": if snap.multi_node { "multi-node" } else { "single-node" },
                        "wal_seq": wal_seq,
                        "state_root_hash": state_root_hash,
                        "cluster": snap,
                    }),
                ),
                None => to_json(
                    200,
                    json!({
                        "mode": "single-node",
                        "is_leader": true,
                        "wal_seq": wal_seq,
                        "state_root_hash": state_root_hash,
                    }),
                ),
            }
        }
        ("GET", "/readyz") => {
            if !state.is_ready() {
                to_json(
                    503,
                    json!({
                        "status": "DRAINING",
                        "ready": false,
                    }),
                )
            } else if let Some(err) = read_lock(kernel).wal.persistence_error().map(str::to_string) {
                to_json(
                    503,
                    json!({
                        "status": "WAL_DEGRADED",
                        "ready": false,
                        "error": err,
                    }),
                )
            } else {
                to_json(
                    200,
                    json!({
                        "status": "READY",
                        "in_flight_tasks": state.in_flight_tasks(),
                    }),
                )
            }
        }
        ("GET", "/health") => {
            let k = read_lock(kernel);
            let total_capital: i128 = k
                .net
                .places
                .iter()
                .filter_map(|p| {
                    if let PlaceKind::LinearLedger { balance, .. } = p.kind {
                        Some(balance)
                    } else {
                        None
                    }
                })
                .sum();

            to_json(
                200,
                json!({
                    "status": "ONLINE",
                    "clock_sec": k.clock_sec,
                    "places_count": k.net.places.len(),
                    "transitions_count": k.net.transitions.len(),
                    "active_claims": k.active_claims.len(),
                    "wal_seq": k.wal.next_seq,
                    "total_capital_usd": total_capital,
                }),
            )
        }

        ("GET", "/api/v1/auth/whoami") => {
            match extract_and_validate_jwt_with_state(headers, state) {
                Ok(claims) => to_json(
                    200,
                    json!({
                        "authenticated": true,
                        "sub": claims.sub,
                        "email": claims.email,
                        "roles": claims.roles,
                        "tenant_id": claims.tenant_id,
                        "exp": claims.exp
                    }),
                ),
                Err(err_msg) => to_json(
                    401,
                    json!({
                        "authenticated": false,
                        "error": "UNAUTHORIZED",
                        "message": err_msg.to_string()
                    }),
                ),
            }
        }

        ("GET", "/api/v1/auth/jwks") => {
            let jwks = read_lock(state.active_jwks());
            to_json(200, json!(&*jwks))
        }

        ("GET", "/metrics") => {
            let k = read_lock(kernel);
            let t = read_lock(telemetry);
            let mut prometheus_text = t.export_prometheus(&k);
            let (raft_leader, raft_term, raft_commit) = match state.cluster_status() {
                Some(snap) => (if snap.is_leader { 1 } else { 0 }, snap.current_term, snap.commit_index),
                None => (1, 1, 0),
            };
            prometheus_text.push_str(&format!(
                "# TYPE edsc_supervisor_in_flight_tasks gauge\nedsc_supervisor_in_flight_tasks {}\n# TYPE edsc_server_ready gauge\nedsc_server_ready {}\n# TYPE edsc_raft_is_leader gauge\nedsc_raft_is_leader {}\n# TYPE edsc_raft_current_term gauge\nedsc_raft_current_term {}\n# TYPE edsc_raft_commit_index gauge\nedsc_raft_commit_index {}\n",
                state.in_flight_tasks(),
                if state.is_ready() { 1 } else { 0 },
                raft_leader,
                raft_term,
                raft_commit
            ));
            (
                200,
                "text/plain; version=0.0.4; charset=utf-8".to_string(),
                prometheus_text.into_bytes(),
            )
        }

        ("GET", "/api/v1/metrics") => {
            let k = read_lock(kernel);
            let t = read_lock(telemetry);
            let evaluated = t.evaluate_all(&k);
            to_json(
                200,
                json!({
                    "clock_sec": k.clock_sec,
                    "metrics": evaluated,
                }),
            )
        }

        ("POST", "/api/v1/metrics/register") => {
            let req: Result<RegisterMetricRequest, _> = serde_json::from_slice(body_bytes);
            match req {
                Ok(reg_req) => {
                    let mut t = write_lock(telemetry);
                    t.register_metric(&reg_req.name, reg_req.formula);
                    to_json(
                        200,
                        json!({
                            "status": "REGISTERED",
                            "metric_name": reg_req.name,
                        }),
                    )
                }
                Err(e) => to_json(
                    400,
                    json!({ "error": format!("Invalid JSON request: {}", e) }),
                ),
            }
        }

        ("GET", "/api/v1/state") => {
            let k = read_lock(kernel);
            let places: Vec<Value> = k
                .net
                .places
                .iter()
                .map(|p| match p.kind {
                    PlaceKind::LinearLedger {
                        balance,
                        floor,
                        burn_rate_daily,
                        ..
                    } => json!({
                        "id": p.id.0,
                        "name": p.name,
                        "kind": "LinearLedger",
                        "balance": balance,
                        "floor": floor,
                        "burn_rate_daily": burn_rate_daily,
                    }),
                    PlaceKind::EntityQueue { count, .. } => json!({
                        "id": p.id.0,
                        "name": p.name,
                        "kind": "EntityQueue",
                        "count": count,
                    }),
                })
                .collect();

            let registers: Vec<Value> = k
                .net
                .registers
                .iter()
                .map(|r| {
                    let current = k.reg_values[r.id.0 as usize];
                    json!({
                        "name": r.name,
                        "current": current,
                        "min": r.min,
                        "max": r.max,
                    })
                })
                .collect();

            to_json(
                200,
                json!({
                    "clock_sec": k.clock_sec,
                    "places": places,
                    "registers": registers,
                }),
            )
        }

        ("GET", "/api/v1/topology") => {
            let k = read_lock(kernel);
            let mut places = Vec::new();
            for p in &k.net.places {
                match &p.kind {
                    PlaceKind::LinearLedger {
                        balance,
                        floor,
                        burn_rate_daily,
                        unit,
                    } => {
                        places.push(json!({
                            "id": p.id.0,
                            "name": p.name,
                            "kind": "LinearLedger",
                            "balance": balance.to_string(),
                            "balance_num": *balance as f64,
                            "floor": floor.to_string(),
                            "burn_rate_daily": burn_rate_daily,
                            "unit": unit,
                        }));
                    }
                    PlaceKind::EntityQueue { entity, state, count } => {
                        places.push(json!({
                            "id": p.id.0,
                            "name": p.name,
                            "kind": "EntityQueue",
                            "entity": entity,
                            "state": state,
                            "count": count,
                        }));
                    }
                }
            }

            let mut transitions = Vec::new();
            let mut arcs = Vec::new();

            for t in &k.net.transitions {
                let (target_kind, actor_obj) = match &t.target {
                    edl_ir::TransitionTargetKind::Actor(a) => {
                        let in_flight = k.actor_in_flight.get(&a.name).copied().unwrap_or(0);
                        let active_cap = if a.shifts > 1 {
                            (a.headcount / a.shifts as u64).max(1)
                        } else if a.headcount == 0 {
                            1
                        } else {
                            a.headcount
                        };
                        (
                            "Actor",
                            Some(json!({
                                "name": a.name,
                                "driver": a.driver,
                                "headcount": a.headcount,
                                "shifts": a.shifts,
                                "active_capacity": active_cap,
                                "in_flight": in_flight,
                                "wage_daily": a.wage_daily,
                            })),
                        )
                    }
                    edl_ir::TransitionTargetKind::DirectState(_) => ("DirectState", None),
                };

                let spends_json: Vec<Value> = t
                    .spends
                    .iter()
                    .map(|s| {
                        json!({
                            "place_id": s.place.0,
                            "place_name": k.net.places.get(s.place.0 as usize).map(|p| p.name.as_str()).unwrap_or(""),
                            "weight_desc": format!("{:?}", s.weight),
                        })
                    })
                    .collect();

                let settles_json: Vec<Value> = t
                    .settles
                    .iter()
                    .map(|s| {
                        json!({
                            "from_id": s.from_place.0,
                            "from_name": k.net.places.get(s.from_place.0 as usize).map(|p| p.name.as_str()).unwrap_or(""),
                            "to_id": s.to_place.0,
                            "to_name": k.net.places.get(s.to_place.0 as usize).map(|p| p.name.as_str()).unwrap_or(""),
                            "weight_desc": format!("{:?}", s.weight),
                        })
                    })
                    .collect();

                let inhibitors_json: Vec<Value> = t
                    .inhibitors
                    .iter()
                    .map(|inh| {
                        json!({
                            "place_id": inh.0,
                            "place_name": k.net.places.get(inh.0 as usize).map(|p| p.name.as_str()).unwrap_or(""),
                        })
                    })
                    .collect();

                transitions.push(json!({
                    "id": t.id.0,
                    "name": t.name,
                    "source_place_id": t.source_place.0,
                    "source_place": k.net.places.get(t.source_place.0 as usize).map(|p| p.name.as_str()).unwrap_or(""),
                    "target_kind": target_kind,
                    "actor": actor_obj,
                    "ok_place": t.ok_place.map(|p| json!({ "id": p.0, "name": k.net.places.get(p.0 as usize).map(|pl| pl.name.as_str()).unwrap_or("") })),
                    "err_place": t.err_place.map(|p| json!({ "id": p.0, "name": k.net.places.get(p.0 as usize).map(|pl| pl.name.as_str()).unwrap_or("") })),
                    "spends": spends_json,
                    "settles": settles_json,
                    "inhibitors": inhibitors_json,
                    "guard": t.guard,
                }));

                arcs.push(json!({
                    "source": format!("p_{}", t.source_place.0),
                    "target": format!("t_{}", t.id.0),
                    "kind": "token",
                    "weight": 1,
                }));

                if let Some(ok_p) = t.ok_place {
                    arcs.push(json!({
                        "source": format!("t_{}", t.id.0),
                        "target": format!("p_{}", ok_p.0),
                        "kind": "token",
                        "weight": 1,
                    }));
                }

                if let Some(err_p) = t.err_place {
                    arcs.push(json!({
                        "source": format!("t_{}", t.id.0),
                        "target": format!("p_{}", err_p.0),
                        "kind": "error",
                        "weight": 1,
                    }));
                }

                for s in &t.spends {
                    arcs.push(json!({
                        "source": format!("p_{}", s.place.0),
                        "target": format!("t_{}", t.id.0),
                        "kind": "spend",
                        "weight": format!("{:?}", s.weight),
                    }));
                }

                for inh in &t.inhibitors {
                    arcs.push(json!({
                        "source": format!("p_{}", inh.0),
                        "target": format!("t_{}", t.id.0),
                        "kind": "inhibitor",
                        "weight": 0,
                    }));
                }
            }

            let registers: Vec<Value> = k
                .net
                .registers
                .iter()
                .map(|r| {
                    let current = k.reg_values.get(r.id.0 as usize).copied().unwrap_or(0);
                    json!({
                        "id": r.id.0,
                        "name": r.name,
                        "current": current,
                        "min": r.min,
                        "max": r.max,
                    })
                })
                .collect();

            let controllers: Vec<Value> = k
                .net
                .controllers
                .iter()
                .map(|c| {
                    let target_reg_name = k
                        .net
                        .registers
                        .get(c.target_register.0 as usize)
                        .map(|r| r.name.as_str())
                        .unwrap_or("");
                    json!({
                        "id": c.id,
                        "name": c.name,
                        "kind": format!("{:?}", c.algo).split('(').next().unwrap_or("PID"),
                        "target_register": target_reg_name,
                        "probe_name": c.probe_name,
                        "tick_sec": c.tick_sec,
                    })
                })
                .collect();

            let probes: Vec<Value> = k
                .net
                .probes
                .iter()
                .map(|p| {
                    let reading = k.sample_probe(&p.name).unwrap_or(0.0);
                    json!({
                        "name": p.name,
                        "target": p.target,
                        "reading": reading,
                        "window_sec": p.window_sec,
                    })
                })
                .collect();

            to_json(
                200,
                json!({
                    "model_name": k.net.name,
                    "clock_sec": k.clock_sec,
                    "places": places,
                    "transitions": transitions,
                    "arcs": arcs,
                    "registers": registers,
                    "controllers": controllers,
                    "probes": probes,
                }),
            )
        }

        ("GET", "/api/v1/actors") => {
            let k = read_lock(kernel);
            let mut actors = Vec::new();
            for (idx, t) in k.net.transitions.iter().enumerate() {
                if let edl_ir::TransitionTargetKind::Actor(ref a) = t.target {
                    let active_cap = if a.shifts > 1 {
                        (a.headcount / a.shifts as u64).max(1)
                    } else if a.headcount == 0 {
                        1
                    } else {
                        a.headcount
                    };
                    let in_flight = k.actor_in_flight.get(&a.name).copied().unwrap_or(0);
                    actors.push(json!({
                        "transition_id": idx,
                        "name": a.name,
                        "driver": a.driver,
                        "headcount": a.headcount,
                        "shifts": a.shifts,
                        "active_capacity": active_cap,
                        "in_flight": in_flight,
                    }));
                }
            }
            to_json(200, json!({ "actors": actors }))
        }

        ("GET", "/api/v1/tasks/pending") => {
            let k = read_lock(kernel);
            let tasks = k.list_pending_tasks();
            to_json(200, json!({ "pending_tasks": tasks }))
        }

        ("GET", "/api/v1/founder/tasks") => {
            let k = read_lock(kernel);
            let founder_tasks: Vec<_> = k
                .list_pending_tasks()
                .into_iter()
                .filter(|t| t.requires_signature || t.actor_name.as_deref().is_some_and(|a| k.is_steward_seat(a)))
                .collect();
            to_json(
                200,
                json!({
                    "founder_tasks_count": founder_tasks.len(),
                    "founder_tasks": founder_tasks,
                    "submit_endpoint": "POST /api/v1/tasks/submit",
                }),
            )
        }

        ("GET", "/api/v1/probes") => {
            let k = read_lock(kernel);
            let mut probes = Vec::new();
            for p in &k.net.probes {
                let reading = k.sample_probe(&p.name).unwrap_or(0.0);
                probes.push(json!({
                    "name": p.name,
                    "reading": reading,
                    "target": p.target,
                    "window_sec": p.window_sec,
                }));
            }
            to_json(200, json!({ "probes": probes }))
        }

        ("GET", "/api/v1/auth/roles") => {
            // Every seat that does work in the loaded design, as the design declares it. Nothing
            // is invented or guessed from names.
            let k = read_lock(kernel);
            let name_of = |p: Option<edl_ir::PlaceId>| p.and_then(|p| k.net.places.get(p.0 as usize)).map(|p| p.name.clone());
            let mut seen = std::collections::HashSet::new();
            let mut roles = Vec::new();
            for t in &k.net.transitions {
                if let edl_ir::TransitionTargetKind::Actor(ref a) = t.target {
                    if !seen.insert(a.name.clone()) {
                        continue;
                    }
                    let spends: Vec<String> = t.spends.iter().filter_map(|s| name_of(Some(s.place)).map(|n| format!("{n} ({:?})", s.weight))).collect();
                    roles.push(json!({
                        "id": a.name,
                        "name": format_role_display_name(&a.name),
                        "actor": a.name,
                        "kind": format!("{:?}", a.kind),
                        "driver": a.driver,
                        "level": a.level,
                        "headcount": a.headcount,
                        "shifts": a.shifts,
                        "wage_daily": a.wage_daily,
                        "bound_queue": name_of(Some(t.source_place)),
                        "ok_target": name_of(t.ok_place),
                        "err_target": name_of(t.err_place),
                        "spends": spends,
                    }));
                }
            }
            to_json(200, json!({ "roles": roles }))
        }

        // ---------------------------------------------------------------------
        // UNIFIED INTEGRATION GATEWAY ENDPOINTS (`/gateway/v1/...`)
        // ---------------------------------------------------------------------

        _ => return None,
    };
    Some(resp)
}


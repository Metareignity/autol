use crate::prov::ProvLedger;
use crate::sim::{summarize_monte_carlo, MonteCarloSummary};
use crate::stepper::{sample_latency, sample_pass, SimulationConfig};
use edl_ast::*;
use edl_ir::*;
use edl_linker::*;
use rand::{Rng, SeedableRng};
use rayon::prelude::*;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, VecDeque};
use std::time::Instant;

#[derive(Debug, Clone)]
pub enum SimEventKind {
    TransitionComplete {
        transition_id: TransitionId,
        passed: bool,
        spends: Vec<(PlaceId, i128)>,
        settles: Vec<(PlaceId, PlaceId, i128)>,
        destination_place: Option<PlaceId>,
        driver_name: String,
        transition_name: String,
        actor_name: Option<String>,
    },
    ControllerTick {
        controller_id: u32,
    },
}

#[derive(Debug, Clone)]
pub struct TimedEvent {
    pub fire_at_sec: f64,
    pub kind: SimEventKind,
}

impl PartialEq for TimedEvent {
    fn eq(&self, other: &Self) -> bool {
        self.fire_at_sec == other.fire_at_sec
    }
}

impl Eq for TimedEvent {}

impl PartialOrd for TimedEvent {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for TimedEvent {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .fire_at_sec
            .partial_cmp(&self.fire_at_sec)
            .unwrap_or(Ordering::Equal)
    }
}

#[derive(Debug, Clone)]
pub struct CyberneticSimulationResult {
    pub solvency_breached: bool,
    pub final_clock_sec: f64,
    pub completed_transitions: u64,
    pub places: Vec<LinkedPlace>,
    pub final_reg_values: Vec<i128>,
    pub prov_ledger: ProvLedger,
}

pub fn execute_cybernetic_net<R: Rng>(
    net: &CyberneticPetriNet,
    config: &SimulationConfig,
    rng: &mut R,
) -> CyberneticSimulationResult {
    let mut places = net.places.clone();
    let mut reg_values: Vec<i128> = net.registers.iter().map(|r| r.init).collect();
    let mut heap: BinaryHeap<TimedEvent> = BinaryHeap::new();
    let mut prov_ledger = ProvLedger::new();
    let mut clock_sec = 0.0;
    let mut completed_transitions = 0u64;
    let mut solvency_breached = false;

    // Controller states
    let mut sim_controllers: Vec<edl_controllers::AnyController> =
        net.controllers.iter().map(|c| (&c.algo).into()).collect();
    let mut actor_history: HashMap<String, VecDeque<(f64, bool)>> = HashMap::new();
    let mut actor_in_flight: HashMap<String, u64> = HashMap::new();

    // Probes lookup
    let probe_map: HashMap<String, &ProbeDecl> =
        net.probes.iter().map(|p| (p.name.clone(), p)).collect();

    // Schedule initial controller ticks
    for c in &net.controllers {
        heap.push(TimedEvent {
            fire_at_sec: c.tick_sec,
            kind: SimEventKind::ControllerTick {
                controller_id: c.id,
            },
        });
    }

    // Check initial solvency
    for p in &places {
        if let PlaceKind::LinearLedger { balance, floor, .. } = p.kind {
            if balance < floor {
                solvency_breached = true;
                return CyberneticSimulationResult {
                    solvency_breached,
                    final_clock_sec: clock_sec,
                    completed_transitions,
                    places,
                    final_reg_values: reg_values,
                    prov_ledger,
                };
            }
        }
    }

    let mut step = 0;
    while step < config.max_steps && clock_sec < config.max_time_sec && !solvency_breached {
        step += 1;

        // 1. Try to fire enabled transitions at current clock_sec
        loop {
            let mut fired = false;
            for t in &net.transitions {
                let has_input = match &places[t.source_place.0 as usize].kind {
                    PlaceKind::EntityQueue { count, .. } => *count > 0,
                    PlaceKind::LinearLedger { .. } => true,
                };

                if !has_input {
                    continue;
                }

                // Check inhibitor arcs
                let mut inhibited = false;
                for inh_pid in &t.inhibitors {
                    let count = match places[inh_pid.0 as usize].kind {
                        PlaceKind::EntityQueue { count, .. } => count,
                        PlaceKind::LinearLedger { balance, .. } => {
                            if balance > 0 {
                                1
                            } else {
                                0
                            }
                        }
                    };
                    if count > 0 {
                        inhibited = true;
                        break;
                    }
                }

                if inhibited {
                    continue;
                }

                // Check actor pool concurrency capacity
                if let TransitionTargetKind::Actor(ref a) = t.target {
                    let active_capacity = if a.shifts > 1 {
                        (a.headcount / a.shifts as u64).max(1)
                    } else if a.headcount == 0 {
                        1
                    } else {
                        a.headcount
                    };
                    let in_flight = actor_in_flight.get(&a.name).copied().unwrap_or(0);
                    if in_flight >= active_capacity {
                        continue; // Capacity saturated! Tokens must queue in source place.
                    }
                }

                // Check spends
                let mut can_spend = true;
                let mut spend_evals = Vec::new();
                for s in &t.spends {
                    let amt = s.weight.evaluate(&reg_values);
                    if let PlaceKind::LinearLedger { balance, floor, burn_rate_daily, .. } =
                        &places[s.place.0 as usize].kind
                    {
                        if *balance < amt || (*balance - amt) < *floor {
                            can_spend = false;
                            break;
                        }

                        // STL Proactive Invariant Guard: Prevent immediate solvency cliff under continuous operational burn
                        if *burn_rate_daily > 0.0 {
                            let rho = edl_controllers::StlRobustnessMetric::solvency_margin_days(
                                *balance - amt,
                                *floor,
                                *burn_rate_daily,
                            );
                            if rho < 0.0 {
                                can_spend = false;
                                break;
                            }
                        }
                    }
                    spend_evals.push((s.place, amt));
                }

                if !can_spend {
                    continue;
                }

                // Check settles
                let mut can_settle = true;
                let mut settle_evals = Vec::new();
                for st in &t.settles {
                    let amt = st.weight.evaluate(&reg_values);
                    if let PlaceKind::LinearLedger { balance, floor, .. } =
                        &places[st.from_place.0 as usize].kind
                    {
                        if *balance < amt || (*balance - amt) < *floor {
                            can_settle = false;
                            break;
                        }
                    }
                    settle_evals.push((st.from_place, st.to_place, amt));
                }

                if !can_settle {
                    continue;
                }

                // Fire! Deduct input token & spends atomically at t_start
                match &mut places[t.source_place.0 as usize].kind {
                    PlaceKind::EntityQueue { count, .. } => *count -= 1,
                    PlaceKind::LinearLedger { balance, .. } => *balance -= 1,
                }

                for (pid, amt) in &spend_evals {
                    if let PlaceKind::LinearLedger { balance, .. } =
                        &mut places[pid.0 as usize].kind
                    {
                        *balance -= amt;
                    }
                }

                // 2PL Escrow: Deduct settle amounts from from_place atomically at t_start
                for (from_pid, _to_pid, amt) in &settle_evals {
                    if let PlaceKind::LinearLedger { balance, .. } =
                        &mut places[from_pid.0 as usize].kind
                    {
                        *balance -= amt;
                    }
                }

                let (delay, passed, driver_name, actor_name) = match &t.target {
                    TransitionTargetKind::Actor(a) => {
                        *actor_in_flight.entry(a.name.clone()).or_insert(0) += 1;
                        let d = sample_latency(&a.latency, rng);
                        let p = sample_pass(&a.pass, rng);
                        (d, p, a.driver.clone(), Some(a.name.clone()))
                    }
                    TransitionTargetKind::DirectState(_) => {
                        (0.001, true, "direct-engine".to_string(), None)
                    }
                };

                let dest_place = if passed {
                    let mut matched_target = None;
                    for wb in &t.when_branches {
                        let current_val = match places[wb.condition_ledger.0 as usize].kind {
                            PlaceKind::LinearLedger { balance, .. } => balance,
                            PlaceKind::EntityQueue { count, .. } => count as i128,
                        };
                        let thresh = wb.threshold.evaluate(&reg_values);
                        let matches = match wb.op {
                            ComparisonOp::Gt => current_val > thresh,
                            ComparisonOp::Gte => current_val >= thresh,
                            ComparisonOp::Lt => current_val < thresh,
                            ComparisonOp::Lte => current_val <= thresh,
                            ComparisonOp::Eq => current_val == thresh,
                            ComparisonOp::Neq => current_val != thresh,
                        };
                        if matches {
                            matched_target = Some(wb.target_place);
                            break;
                        }
                    }
                    matched_target.or(t.ok_place).or(match &t.target {
                        TransitionTargetKind::DirectState(pid) => Some(*pid),
                        _ => None,
                    })
                } else {
                    t.err_place
                };

                heap.push(TimedEvent {
                    fire_at_sec: clock_sec + delay,
                    kind: SimEventKind::TransitionComplete {
                        transition_id: t.id,
                        passed,
                        spends: spend_evals,
                        settles: settle_evals,
                        destination_place: dest_place,
                        driver_name,
                        transition_name: t.name.clone(),
                        actor_name,
                    },
                });

                fired = true;
                break;
            }

            if !fired {
                break;
            }
        }

        // 2. Check next event time against max_time_sec horizon
        if let Some(next_event) = heap.peek() {
            if next_event.fire_at_sec > config.max_time_sec {
                let delta_sec = config.max_time_sec - clock_sec;
                clock_sec = config.max_time_sec;
                apply_ledger_burn(&mut places, delta_sec, &mut solvency_breached);
                break;
            }
        }

        // 3. Advance to next timed event in heap
        if let Some(event) = heap.pop() {
            let delta_sec = event.fire_at_sec - clock_sec;
            clock_sec = event.fire_at_sec;

            // Apply continuous operational burn on ledgers
            apply_ledger_burn(&mut places, delta_sec, &mut solvency_breached);

            match event.kind {
                SimEventKind::TransitionComplete {
                    passed,
                    settles,
                    destination_place,
                    driver_name,
                    transition_name,
                    actor_name,
                    ..
                } => {
                    if let Some(dest_pid) = destination_place {
                        match &mut places[dest_pid.0 as usize].kind {
                            PlaceKind::EntityQueue { count, .. } => *count += 1,
                            PlaceKind::LinearLedger { balance, .. } => *balance += 1,
                        }
                    }

                    let mut total_delta_usd = 0i128;
                    for (from_pid, to_pid, amt) in &settles {
                        if passed {
                            if let PlaceKind::LinearLedger { balance, .. } =
                                &mut places[to_pid.0 as usize].kind
                            {
                                *balance += amt;
                            }
                            total_delta_usd += amt;
                        } else {
                            // 2PL Escrow Refund: Return locked settle funds to from_place on failure
                            if let PlaceKind::LinearLedger { balance, .. } =
                                &mut places[from_pid.0 as usize].kind
                            {
                                *balance += amt;
                            }
                        }
                    }

                    if let Some(ref a_name) = actor_name {
                        let history = actor_history.entry(a_name.clone()).or_default();
                        history.push_back((clock_sec, passed));
                        // Retain last 500 events
                        if history.len() > 500 {
                            history.pop_front();
                        }
                    }

                    let dest_state_name = destination_place
                        .map(|p| places[p.0 as usize].name.clone())
                        .unwrap_or_else(|| "NONE".to_string());

                    prov_ledger.record_event(
                        clock_sec,
                        &transition_name,
                        &driver_name,
                        &dest_state_name,
                        total_delta_usd,
                        passed,
                    );

                    completed_transitions += 1;

                    if let Some(ref a_name) = actor_name {
                        if let Some(count) = actor_in_flight.get_mut(a_name) {
                            if *count > 0 {
                                *count -= 1;
                            }
                        }
                    }
                }
                SimEventKind::ControllerTick { controller_id } => {
                    let ctrl = &net.controllers[controller_id as usize];
                    let reg_idx = ctrl.target_register.0 as usize;
                    let reg_bounds = &net.registers[reg_idx];

                    // Reschedule next tick
                    heap.push(TimedEvent {
                        fire_at_sec: clock_sec + ctrl.tick_sec,
                        kind: SimEventKind::ControllerTick { controller_id },
                    });

                    if let Some(probe) = probe_map.get(&ctrl.probe_name) {
                        let probe_val = match &probe.source {
                            ProbeSource::Ledger(l_name) => {
                                let pid = net.find_place_by_name(&format!("${}", l_name));
                                if let Some(id) = pid {
                                    match places[id.0 as usize].kind {
                                        PlaceKind::LinearLedger { balance, .. } => balance as f64,
                                        _ => 0.0,
                                    }
                                } else {
                                    0.0
                                }
                            }
                            ProbeSource::Queue(q_name) => {
                                let pid = net.find_place_by_name(q_name);
                                if let Some(id) = pid {
                                    match places[id.0 as usize].kind {
                                        PlaceKind::EntityQueue { count, .. } => count as f64,
                                        _ => 0.0,
                                    }
                                } else {
                                    0.0
                                }
                            }
                            ProbeSource::Register(r_name) => {
                                let rid = net.find_register_by_name(r_name);
                                if let Some(id) = rid {
                                    reg_values[id.0 as usize] as f64
                                } else {
                                    0.0
                                }
                            }
                            ProbeSource::Actor(aname) => {
                                if let Some(history) = actor_history.get(aname) {
                                    let window = probe.window_sec.unwrap_or(3600.0);
                                    let recent: Vec<&bool> = history
                                        .iter()
                                        .filter(|(t, _)| clock_sec - *t <= window)
                                        .map(|(_, p)| p)
                                        .collect();
                                    if !recent.is_empty() {
                                        let passes = recent.iter().filter(|&&p| *p).count();
                                        passes as f64 / recent.len() as f64
                                    } else {
                                        0.95
                                    }
                                } else {
                                    0.95
                                }
                            }
                        };

                        let input = edl_controllers::ControllerInput {
                            reading: probe_val,
                            target: probe.target,
                            current_reg: reg_values[reg_idx],
                            dt_sec: ctrl.tick_sec,
                            bounds: (reg_bounds.min, reg_bounds.max),
                        };

                        let out = sim_controllers[controller_id as usize].evaluate(&input);
                        reg_values[reg_idx] = out.clamped_value;
                    }
                }
            }
        } else {
            break;
        }
    }

    CyberneticSimulationResult {
        solvency_breached,
        final_clock_sec: clock_sec,
        completed_transitions,
        places,
        final_reg_values: reg_values,
        prov_ledger,
    }
}

fn apply_ledger_burn(places: &mut [LinkedPlace], delta_sec: f64, solvency_breached: &mut bool) {
    if delta_sec <= 0.0 {
        return;
    }
    for p in places {
        if let PlaceKind::LinearLedger {
            balance,
            floor,
            burn_rate_daily,
            ..
        } = &mut p.kind
        {
            if *burn_rate_daily > 0.0 {
                let burn = ((*burn_rate_daily / 86400.0) * delta_sec).round() as i128;
                if burn > 0 {
                    *balance -= burn;
                    if *balance < *floor {
                        *solvency_breached = true;
                    }
                }
            }
        }
    }
}

pub fn run_cybernetic_monte_carlo(
    net: &CyberneticPetriNet,
    runs: usize,
    days: f64,
) -> MonteCarloSummary {
    let start_wall = Instant::now();
    let config = SimulationConfig {
        max_time_sec: days * 86400.0,
        max_steps: 10_000,
        initial_work_units: 100,
    };

    let treasury_pid = net
        .ledger_with_role(edl_ast::LedgerRole::Operating)
        .and_then(|name| net.find_place_by_name(&name))
        .or_else(|| {
            net.places
                .iter()
                .find(|p| matches!(p.kind, PlaceKind::LinearLedger { .. }))
                .map(|p| p.id)
        });

    let results: Vec<CyberneticSimulationResult> = (0..runs)
        .into_par_iter()
        .map(|seed| {
            let mut rng = rand::rngs::StdRng::seed_from_u64((seed as u64) + 4242);
            execute_cybernetic_net(net, &config, &mut rng)
        })
        .collect();

    summarize_monte_carlo(
        runs,
        start_wall,
        &results,
        |res| res.solvency_breached,
        |res| res.completed_transitions,
        |res| match treasury_pid {
            Some(pid) => match res.places[pid.0 as usize].kind {
                PlaceKind::LinearLedger { balance, .. } => balance,
                _ => 0,
            },
            None => 0,
        },
    )
}

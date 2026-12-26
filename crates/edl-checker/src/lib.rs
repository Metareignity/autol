#![forbid(unsafe_code)]

pub mod error;
pub use error::CompileError;

use edl_ast::*;
use std::collections::{HashMap, HashSet};

/// Version of the rules a design is judged by. Bump it whenever a change to the grammar or
/// checker can refuse a design that compiled before (a CI test pins the rules' fingerprint to
/// this number). Design commits rejected under an older ruleset are retried after an upgrade;
/// only a rejection under the current ruleset is final.
pub const RULESET_VERSION: u32 = 17;

pub fn check_ast(ast: &EnterpriseAst) -> Result<(), Vec<CompileError>> {
    let mut errors = Vec::new();

    check_pass1_conservation(ast, &mut errors);
    check_pass2_typestate(ast, &mut errors);
    check_pass3_escalation(ast, &mut errors);
    check_pass4_constitution(ast, &mut errors);
    check_phase1_cybernetics(ast, &mut errors);
    check_task_declarations(ast, &mut errors);
    check_pass5_axiomatic_decoupling(ast, &mut errors);
    check_pass8_governance(ast, &mut errors);
    check_pass9_lifecycle(ast, &mut errors);
    check_pass10_niches(ast, &mut errors);
    check_pass11_capabilities(ast, &mut errors);
    check_pass12_stewards(ast, &mut errors);
    check_pass13_workforce(ast, &mut errors);
    check_pass14_policy(ast, &mut errors);
    check_pass15_schedules(ast, &mut errors);
    check_pass16_channels_and_senses(ast, &mut errors);
    check_pass18_circuit(ast, &mut errors);
    check_pass19_decisions(ast, &mut errors);
    check_pass20_compliance(ast, &mut errors);

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors)
    }
}

fn collect_transitions<'a>(holons: &'a [HolonDecl], out: &mut Vec<&'a TransitionDecl>) {
    for h in holons {
        for t in &h.transitions {
            out.push(t);
        }
        collect_transitions(&h.holons, out);
    }
}

fn all_transitions(ast: &EnterpriseAst) -> Vec<&TransitionDecl> {
    let mut result = Vec::new();
    for t in &ast.transitions {
        result.push(t);
    }
    collect_transitions(&ast.holons, &mut result);
    result
}

fn collect_actors<'a>(holons: &'a [HolonDecl], out: &mut HashMap<String, &'a ActorDecl>) {
    for h in holons {
        for a in &h.actors {
            out.insert(a.name.clone(), a);
        }
        collect_actors(&h.holons, out);
    }
}

fn all_actors(ast: &EnterpriseAst) -> HashMap<String, &ActorDecl> {
    let mut map = HashMap::new();
    for a in &ast.actors {
        map.insert(a.name.clone(), a);
    }
    collect_actors(&ast.holons, &mut map);
    map
}

fn all_ledgers(ast: &EnterpriseAst) -> HashMap<String, &LedgerDecl> {
    let mut map = HashMap::new();
    for l in &ast.ledgers {
        map.insert(l.name.clone(), l);
    }
    map
}

fn all_registers(ast: &EnterpriseAst) -> HashMap<String, &RegisterDecl> {
    let mut map = HashMap::new();
    for r in &ast.registers {
        map.insert(r.name.clone(), r);
    }
    map
}

fn all_probes(ast: &EnterpriseAst) -> HashMap<String, &ProbeDecl> {
    let mut map = HashMap::new();
    for p in &ast.probes {
        map.insert(p.name.clone(), p);
    }
    map
}

/// Pass 1 (E0101–E0108 Linear Conservation)
fn check_pass1_conservation(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let mut seen_ledgers = HashMap::new();
    for l in &ast.ledgers {
        if seen_ledgers.contains_key(&l.name) {
            errors.push(CompileError {
                code: "E0101",
                line: l.line,
                message: format!("Duplicate ledger declaration: ${}", l.name),
            });
        } else {
            seen_ledgers.insert(l.name.clone(), l);
        }

        if l.init < l.floor {
            errors.push(CompileError {
                code: "E0102",
                line: l.line,
                message: format!(
                    "Ledger ${} initial balance ({}) is below floor ({})",
                    l.name, l.init, l.floor
                ),
            });
        }
    }

    let ledgers = all_ledgers(ast);
    for t in all_transitions(ast) {
        for s in &t.spends {
            if ledgers.contains_key(&s.ledger) {
                if let ParamValue::Fixed(amt) = s.amount {
                    if amt <= 0 {
                        errors.push(CompileError {
                            code: "E0104",
                            line: s.line,
                            message: format!(
                                "Spend amount on ${} must be positive, got {}",
                                s.ledger, amt
                            ),
                        });
                    }
                }
            } else {
                errors.push(CompileError {
                    code: "E0103",
                    line: s.line,
                    message: format!("Spend references unknown ledger: ${}", s.ledger),
                });
            }
        }

        for st in &t.settles {
            let from_opt = ledgers.get(&st.from_ledger);
            let to_opt = ledgers.get(&st.to_ledger);

            if from_opt.is_none() {
                errors.push(CompileError {
                    code: "E0105",
                    line: st.line,
                    message: format!(
                        "Settlement references unknown source ledger: ${}",
                        st.from_ledger
                    ),
                });
            }
            if to_opt.is_none() {
                errors.push(CompileError {
                    code: "E0105",
                    line: st.line,
                    message: format!(
                        "Settlement references unknown destination ledger: ${}",
                        st.to_ledger
                    ),
                });
            }

            if st.from_ledger == st.to_ledger {
                errors.push(CompileError {
                    code: "E0105",
                    line: st.line,
                    message: format!(
                        "Settlement cannot be a self-transfer on ${}",
                        st.from_ledger
                    ),
                });
            }

            if let (Some(from_l), Some(to_l)) = (from_opt, to_opt) {
                if from_l.unit != to_l.unit {
                    errors.push(CompileError {
                        code: "E0106",
                        line: st.line,
                        message: format!(
                            "Settlement unit mismatch between ${}<{}> and ${}<{}>",
                            from_l.name, from_l.unit, to_l.name, to_l.unit
                        ),
                    });
                }
            }

            if let ParamValue::Fixed(amt) = st.amount {
                if amt <= 0 {
                    errors.push(CompileError {
                        code: "E0107",
                        line: st.line,
                        message: format!("Settlement amount must be positive, got {}", amt),
                    });
                }
            }
        }
    }
}

fn collect_fsms<'a>(holons: &'a [HolonDecl], out: &mut Vec<&'a FsmDecl>) {
    for h in holons {
        out.extend(h.fsms.iter());
        collect_fsms(&h.holons, out);
    }
}

fn all_fsms(ast: &EnterpriseAst) -> Vec<&FsmDecl> {
    let mut out: Vec<&FsmDecl> = ast.fsms.iter().collect();
    collect_fsms(&ast.holons, &mut out);
    out
}

fn collect_ports(holons: &[HolonDecl], out: &mut HashSet<String>) {
    for h in holons {
        out.extend(h.in_ports.iter().chain(h.out_ports.iter()).map(|p| p.to_string()));
        collect_ports(&h.holons, out);
    }
}

/// Pass 18: the enterprise's circuit rules (docs/PRIMITIVES_PLAN.md, Stage 10). Like an
/// electrical rule check, these refuse a design whose structure is wrong whatever its numbers:
///
/// - E1801 floating output: a state with no exit that is not declared `end:`;
/// - E1802 a declared end that has an exit, or names no state of the machine;
/// - E1803 short circuit: a cycle of automatic transitions (no seat does work on it);
/// - E1804 battery without a charger: a ledger that burns daily with no inflow (no settlement
///   into it and not the operating ledger that receives revenue);
/// - E1805 unchecked payment: an automatic transition spending above the dual-control threshold.
///
/// Units (E0106) and money origin (the language has no arc that creates money) are enforced by
/// pass 1 and the grammar.
pub fn check_pass18_circuit(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let transitions = all_transitions(ast);
    let mut exits: HashSet<String> = transitions.iter().map(|t| t.source.to_string()).collect();
    for r in &ast.ingress {
        for a in &r.actions {
            if let RouteAction::Advance { from, .. } = a {
                exits.insert(from.to_string());
            }
        }
    }
    collect_ports(&ast.holons, &mut exits);

    for f in all_fsms(ast) {
        for st in &f.states {
            let name = format!("#{}<{}>", f.entity, st);
            let declared_end = f.ends.contains(st);
            match (exits.contains(&name), declared_end) {
                (false, false) => errors.push(CompileError {
                    code: "E1801",
                    line: f.line,
                    message: format!("{name} has no exit: add a transition out of it or declare it `end: [{st}]`"),
                }),
                (true, true) => errors.push(CompileError {
                    code: "E1802",
                    line: f.line,
                    message: format!("{name} is declared an end but work leaves it"),
                }),
                _ => {}
            }
        }
        for e in f.ends.iter().filter(|e| !f.states.contains(e)) {
            errors.push(CompileError { code: "E1802", line: f.line, message: format!("end: '{e}' is not a state of #{}", f.entity) });
        }
    }

    // Automatic transitions form a graph between states; any cycle in it runs with no work.
    let mut auto: HashMap<String, Vec<(String, usize)>> = HashMap::new();
    for t in &transitions {
        if let TransitionTarget::State(to) = &t.target {
            auto.entry(t.source.to_string()).or_default().push((to.to_string(), t.line));
        }
    }
    let mut reported: HashSet<String> = HashSet::new();
    let mut nodes: Vec<&String> = auto.keys().collect();
    nodes.sort();
    for start in nodes {
        // Depth-first search for a path back to `start`.
        let mut stack = vec![(start.clone(), vec![start.clone()])];
        let mut seen: HashSet<String> = HashSet::new();
        while let Some((at, path)) = stack.pop() {
            for (next, line) in auto.get(&at).map(Vec::as_slice).unwrap_or(&[]) {
                if next == start {
                    let mut key: Vec<String> = path.clone();
                    key.sort();
                    if reported.insert(key.join("|")) {
                        errors.push(CompileError {
                            code: "E1803",
                            line: *line,
                            message: format!("automatic transitions loop with no work: {} -> {start}", path.join(" -> ")),
                        });
                    }
                } else if seen.insert(next.clone()) {
                    let mut p = path.clone();
                    p.push(next.clone());
                    stack.push((next.clone(), p));
                }
            }
        }
    }

    let inflow: HashSet<&str> = transitions.iter().flat_map(|t| t.settles.iter().map(|s| s.to_ledger.as_str())).collect();
    for l in &ast.ledgers {
        if l.burn_rate_daily > 0.0 && l.role != Some(LedgerRole::Operating) && !inflow.contains(l.name.as_str()) {
            errors.push(CompileError {
                code: "E1804",
                line: l.line,
                message: format!("${} burns {} a day but nothing flows into it: settle into it or declare it `role: operating`", l.name, l.burn_rate_daily),
            });
        }
    }

    let threshold = match ast.policy.get("dual_control_above") {
        Some(PolicyValue::Number(n)) => *n as i128,
        _ => 1000,
    };
    for t in &transitions {
        if matches!(t.target, TransitionTarget::State(_)) {
            let fixed: i128 = t.spends.iter().filter_map(|s| if let ParamValue::Fixed(a) = s.amount { Some(a) } else { None }).sum();
            if fixed > threshold {
                errors.push(CompileError {
                    code: "E1805",
                    line: t.line,
                    message: format!("{} spends {fixed} with no seat doing the work (dual control above {threshold}): assign it to a seat", t.source),
                });
            }
        }
    }
}

/// Warnings: parts placed on the schematic but connected to nothing (W1901 seat, W1902 ledger,
/// W1903 entity). They never fail a check.
pub fn lint_ast(ast: &EnterpriseAst) -> Vec<CompileError> {
    let mut out = Vec::new();
    let transitions = all_transitions(ast);
    let mut used_actors: HashSet<String> = HashSet::new();
    for t in &transitions {
        if let TransitionTarget::Actor(a) = &t.target {
            used_actors.insert(a.clone());
        }
    }
    for n in &ast.niches {
        for v in &n.variants {
            if let TransitionTarget::Actor(a) = &v.target {
                used_actors.insert(a.clone());
            }
        }
    }
    if let Some(s) = &ast.stewards {
        used_actors.extend(s.seats.iter().cloned());
    }
    for a in ast.all_actors() {
        if let Some(m) = &a.reports_to {
            used_actors.insert(m.clone());
        }
    }
    for a in &ast.actors {
        if !used_actors.contains(&a.name) {
            out.push(CompileError { code: "W1901", line: a.line, message: format!("*{} does no work, manages no one and holds no steward seat", a.name) });
        }
    }
    let mut used_ledgers: HashSet<String> = HashSet::new();
    for t in &transitions {
        used_ledgers.extend(t.spends.iter().map(|s| s.ledger.clone()));
        for s in &t.settles {
            used_ledgers.insert(s.from_ledger.clone());
            used_ledgers.insert(s.to_ledger.clone());
        }
        used_ledgers.extend(t.when_branches.iter().map(|w| w.condition_ledger.clone()));
    }
    for a in ast.all_actors() {
        if let Some((l, _)) = &a.spend_cap {
            used_ledgers.insert(l.clone());
        }
    }
    used_ledgers.extend(ast.constitutions.iter().map(|c| c.invariant_ledger.clone()));
    for l in &ast.ledgers {
        if l.role.is_none() && !used_ledgers.contains(&l.name) && !l.name.starts_with("AiCapacity_") {
            out.push(CompileError { code: "W1902", line: l.line, message: format!("${} has no arcs, no role and no spend cap", l.name) });
        }
    }
    let with_fsm: HashSet<&str> = all_fsms(ast).iter().map(|f| f.entity.as_str()).collect();
    for e in &ast.entities {
        if !with_fsm.contains(e.name.as_str()) {
            out.push(CompileError { code: "W1903", line: e.line, message: format!("#{} has no state machine", e.name) });
        }
    }
    out
}

/// Pass 2 (E0201–E0202 Typestate Reachability)
fn check_pass2_typestate(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let mut fsm_states: HashMap<String, HashSet<String>> = HashMap::new();
    let mut initial_states: HashSet<StateRef> = HashSet::new();

    for f in &ast.fsms {
        let set = fsm_states.entry(f.entity.clone()).or_default();
        for (idx, st) in f.states.iter().enumerate() {
            set.insert(st.clone());
            if idx == 0 {
                initial_states.insert(StateRef {
                    entity: f.entity.clone(),
                    state: st.clone(),
                });
            }
        }
    }

    let transitions = all_transitions(ast);

    // E0201: verify existence of states
    let verify_state = |sr: &StateRef, line: usize, errors: &mut Vec<CompileError>| {
        if let Some(states) = fsm_states.get(&sr.entity) {
            if !states.contains(&sr.state) {
                errors.push(CompileError {
                    code: "E0201",
                    line,
                    message: format!("State '{}' not defined in FSM for #{}", sr.state, sr.entity),
                });
            }
        } else {
            errors.push(CompileError {
                code: "E0201",
                line,
                message: format!("Entity #{} has no declared ~fsm", sr.entity),
            });
        }
    };

    for t in &transitions {
        verify_state(&t.source, t.line, errors);
        if let TransitionTarget::State(ref sr) = t.target {
            verify_state(sr, t.line, errors);
        }
        if let Some(ref ok_sr) = t.ok_target {
            verify_state(ok_sr, t.line, errors);
        }
        if let Some(ref err_sr) = t.err_target {
            verify_state(err_sr, t.line, errors);
        }
        for inh in &t.inhibitors {
            verify_state(inh, t.line, errors);
        }
        for wb in &t.when_branches {
            verify_state(&wb.target, wb.line, errors);
        }
    }

    // E0202: reachability check
    let mut produced_states = initial_states.clone();
    for t in &transitions {
        if let TransitionTarget::State(ref sr) = t.target {
            produced_states.insert(sr.clone());
        }
        if let Some(ref ok_sr) = t.ok_target {
            produced_states.insert(ok_sr.clone());
        }
        if let Some(ref err_sr) = t.err_target {
            produced_states.insert(err_sr.clone());
        }
        for wb in &t.when_branches {
            produced_states.insert(wb.target.clone());
        }
    }
    // Also holon in ports
    for h in ast.all_holons_flattened() {
        for p in &h.in_ports {
            produced_states.insert(p.clone());
        }
    }

    for t in &transitions {
        if !produced_states.contains(&t.source) {
            errors.push(CompileError {
                code: "E0202",
                line: t.line,
                message: format!(
                    "Transition input state {} is unreachable from initial state or upstream transitions",
                    t.source
                ),
            });
        }
    }
}

/// Pass 3 (E0301–E0303 Exhaustive Escalation)
fn check_pass3_escalation(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let actors = all_actors(ast);

    for t in all_transitions(ast) {
        if let TransitionTarget::Actor(ref actor_name) = t.target {
            if let Some(_actor) = actors.get(actor_name) {
                if t.ok_target.is_none() {
                    errors.push(CompileError {
                        code: "E0302",
                        line: t.line,
                        message: format!(
                            "Transition to actor *{} is missing required 'ok: ->' target",
                            actor_name
                        ),
                    });
                }
                if t.err_target.is_none() {
                    errors.push(CompileError {
                        code: "E0303",
                        line: t.line,
                        message: format!(
                            "Transition to actor *{} is missing required 'err: ?escalate ->' fallback state",
                            actor_name
                        ),
                    });
                }
            } else {
                errors.push(CompileError {
                    code: "E0301",
                    line: t.line,
                    message: format!("Transition references unknown actor: *{}", actor_name),
                });
            }
        }
    }
}

/// Pass 4 (E0400–E0403 Constitutional & Adversarial Audit Separation)
fn check_pass4_constitution(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let ledgers = all_ledgers(ast);
    let actors = all_actors(ast);

    for c in &ast.constitutions {
        if let Some(l) = ledgers.get(&c.invariant_ledger) {
            if l.floor < c.invariant_floor {
                errors.push(CompileError {
                    code: "E0401",
                    line: c.line,
                    message: format!(
                        "Ledger ${} floor ({}) is below constitutional invariant minimum ({})",
                        l.name, l.floor, c.invariant_floor
                    ),
                });
            }
        } else {
            errors.push(CompileError {
                code: "E0400",
                line: c.line,
                message: format!(
                    "Constitution references unknown ledger: ${}",
                    c.invariant_ledger
                ),
            });
        }

        let a_opt = actors.get(&c.audit_sep_actor_a);
        let b_opt = actors.get(&c.audit_sep_actor_b);

        if a_opt.is_none() {
            errors.push(CompileError {
                code: "E0400",
                line: c.line,
                message: format!(
                    "Constitution references unknown actor: *{}",
                    c.audit_sep_actor_a
                ),
            });
        }
        if b_opt.is_none() {
            errors.push(CompileError {
                code: "E0400",
                line: c.line,
                message: format!(
                    "Constitution references unknown actor: *{}",
                    c.audit_sep_actor_b
                ),
            });
        }

        if let (Some(a), Some(b)) = (a_opt, b_opt) {
            if a.driver == b.driver {
                errors.push(CompileError {
                    code: "E0402",
                    line: c.line,
                    message: format!(
                        "AdversarialAuditViolation: Actors *{} and *{} share identical driver '{}'",
                        a.name, b.name, a.driver
                    ),
                });
            }
        }
    }
}

/// Phase 1 Static Verification (E0601–E0606)
pub fn check_phase1_cybernetics(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let registers = all_registers(ast);
    let probes = all_probes(ast);

    for r in &ast.registers {
        if r.min < 0 || r.min > r.max {
            errors.push(CompileError {
                code: "E0601",
                line: r.line,
                message: format!(
                    "Register ^{} has invalid bounds [{}..{}]",
                    r.name, r.min, r.max
                ),
            });
        }
        if r.init < r.min || r.init > r.max {
            errors.push(CompileError {
                code: "E0602",
                line: r.line,
                message: format!(
                    "Register ^{} init ({}) is outside bounds [{}..{}]",
                    r.name, r.init, r.min, r.max
                ),
            });
        }
    }

    for c in &ast.controllers {
        if c.tick_sec <= 0.0 {
            errors.push(CompileError {
                code: "E0605",
                line: c.line,
                message: format!(
                    "Controller ^{} tick_sec must be positive, got {}",
                    c.name, c.tick_sec
                ),
            });
        }
        if !probes.contains_key(&c.reads_probe) {
            errors.push(CompileError {
                code: "E0603",
                line: c.line,
                message: format!(
                    "Controller ^{} reads unknown probe: ^{}",
                    c.name, c.reads_probe
                ),
            });
        }
        if !registers.contains_key(&c.writes_register) {
            errors.push(CompileError {
                code: "E0604",
                line: c.line,
                message: format!(
                    "Controller ^{} writes unknown register: ^{}",
                    c.name, c.writes_register
                ),
            });
        }
    }

    // E0606 (Interval Underflow Proof)
    for t in all_transitions(ast) {
        let mut check_param = |pv: &ParamValue, line: usize| {
            if let ParamValue::Complement { base, reg } = pv {
                if let Some(r) = registers.get(reg) {
                    if *base < r.max {
                        errors.push(CompileError {
                            code: "E0606",
                            line,
                            message: format!(
                                "IntervalUnderflowError: Complement base ({}) < register ^{} max ({})",
                                base, r.name, r.max
                            ),
                        });
                    }
                } else {
                    errors.push(CompileError {
                        code: "E0604",
                        line,
                        message: format!("Complement references unknown register: ^{}", reg),
                    });
                }
            }
        };

        for s in &t.spends {
            check_param(&s.amount, s.line);
        }
        for st in &t.settles {
            check_param(&st.amount, st.line);
        }
    }
}

/// Field names that hold payment-card data. Card data must stay with the payment processor
/// (Stripe); declaring it in the organization would pull the whole system into PCI-DSS scope.
const CARD_DATA_FIELD_NAMES: &[&str] = &[
    "card_number", "cardnumber", "card_no", "cc_number", "ccnumber", "credit_card", "creditcard",
    "pan", "primary_account_number", "cvv", "cvc", "cvv2", "cvc2", "card_cvc", "card_cvv",
    "card_expiry", "card_exp", "track_data", "magstripe",
];

/// Pass 9: workflow lifecycle (Evolution Charter law 8).
/// - E0901: `!deprecate` names an entity with no `~fsm` workflow.
/// - E0902: a `!migrate` target is not a declared state (work would migrate into nothing).
pub fn check_pass9_lifecycle(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let known = |s: &StateRef| ast.fsms.iter().any(|f| f.entity == s.entity && f.states.contains(&s.state));
    for r in &ast.revocations {
        if !known(&r.state) {
            errors.push(CompileError { code: "E0904", line: r.line, message: format!("!revoke_on {}: no such state", r.state) });
        }
    }
    if let Some(q) = ast.cost_exceptions_to.as_ref().filter(|q| !known(q)) {
        errors.push(CompileError { code: "E0904", line: ast.line, message: format!("!cost_exceptions_to {q}: no such state") });
    }
    let mut states: HashMap<&str, HashSet<&str>> = HashMap::new();
    for f in &ast.fsms {
        states.entry(f.entity.as_str()).or_default().extend(f.states.iter().map(String::as_str));
    }
    for l in &ast.lifecycle {
        match l {
            LifecycleDecl::Deprecate { entity, line } if !states.contains_key(entity.as_str()) => {
                errors.push(CompileError {
                    code: "E0901",
                    line: *line,
                    message: format!("!deprecate #{entity}: no ~fsm workflow is declared for this entity"),
                });
            }
            LifecycleDecl::Migrate { from, to, line }
                if !states.get(to.entity.as_str()).is_some_and(|s| s.contains(to.state.as_str())) =>
            {
                errors.push(CompileError {
                    code: "E0902",
                    line: *line,
                    message: format!("!migrate {from} -> {to}: the target state is not declared"),
                });
            }
            _ => {}
        }
    }
}

/// Pass 10: niches and competing variants (Evolution Charter laws 1-5).
/// - E1001: a variant names no transition from the niche's source state to its target.
/// - E1002: duplicate variant names in a niche, or a total weight of zero.
/// - E1003: two niches on the same source state.
/// - E1005: a transition from a niche's source state is not one of its variants (routing would
///   be ambiguous: it would compete outside the declared split).
pub fn check_pass10_niches(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let mut sources: HashSet<&StateRef> = HashSet::new();
    for n in &ast.niches {
        if !sources.insert(&n.source) {
            errors.push(CompileError {
                code: "E1003",
                line: n.line,
                message: format!("@niche {}: another niche already competes on {}", n.name, n.source),
            });
        }
        let from_source: Vec<&TransitionDecl> = ast.transitions.iter().filter(|t| t.source == n.source).collect();
        let mut names = HashSet::new();
        for v in &n.variants {
            if !names.insert(v.name.as_str()) {
                errors.push(CompileError {
                    code: "E1002",
                    line: v.line,
                    message: format!("@niche {}: duplicate variant '{}'", n.name, v.name),
                });
            }
            if !from_source.iter().any(|t| t.target == v.target) {
                errors.push(CompileError {
                    code: "E1001",
                    line: v.line,
                    message: format!("@niche {}: variant '{}' names no transition from {}", n.name, v.name, n.source),
                });
            }
        }
        if n.capacity == Some(0) {
            errors.push(CompileError { code: "E1006", line: n.line, message: format!("@niche {}: capacity must be at least 1", n.name) });
        }
        let routable = n.variants.iter().filter(|v| v.weight > 0).count() as u32;
        if n.capacity.is_some_and(|c| c > 0 && routable > c) {
            errors.push(CompileError {
                code: "E1007",
                line: n.line,
                message: format!("@niche {}: {} variants route work but capacity is {}", n.name, routable, n.capacity.unwrap_or(0)),
            });
        }
        if n.runway_days == Some(0) {
            errors.push(CompileError { code: "E1006", line: n.line, message: format!("@niche {}: runway must be at least 1 day", n.name) });
        }
        for v in n.variants.iter().filter(|v| v.parent.as_deref() == Some(v.name.as_str())) {
            errors.push(CompileError { code: "E1008", line: v.line, message: format!("@niche {}: variant '{}' cannot descend from itself", n.name, v.name) });
        }
        if n.variants.iter().map(|v| v.weight as u64).sum::<u64>() == 0 {
            errors.push(CompileError {
                code: "E1002",
                line: n.line,
                message: format!("@niche {}: total variant weight is zero", n.name),
            });
        }
        for t in from_source.iter().filter(|t| !n.variants.iter().any(|v| v.target == t.target)) {
            errors.push(CompileError {
                code: "E1005",
                line: t.line,
                message: format!("transition from {} is not a variant of @niche {} (routing would be ambiguous)", n.source, n.name),
            });
        }
    }
}

/// Pass 11: capabilities. A task's `requires:` must be a subset of the assigned actor's
/// `skills:` (E1101). The kernel refuses the same mismatch at dispatch, so this is the
/// compile-time half of one rule, independent of whether the actor is AI or human.
pub fn check_pass11_capabilities(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let actors = all_actors(ast);
    for t in all_transitions(ast) {
        let (Some(task), TransitionTarget::Actor(actor_name)) = (&t.task, &t.target) else {
            continue;
        };
        let Some(actor) = actors.get(actor_name) else {
            continue;
        };
        for cap in task.requires.iter().filter(|c| !actor.skills.contains(c)) {
            errors.push(CompileError {
                code: "E1101",
                line: task.line,
                message: format!(
                    "Task '{}' requires capability '{}' that actor '{}' does not declare in skills:",
                    task.task_type, cap, actor_name
                ),
            });
        }
    }
}

/// Pass 12: steward seats. Every seat is a declared actor (E1201); the quorum is between 1 and
/// the number of seats (E1202); seats are independent: distinct actors on distinct drivers, so
/// no single driver or account can make up a quorum (E1203). Any actor kind may hold a seat.
pub fn check_pass12_stewards(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let Some(st) = &ast.stewards else { return };
    let actors = all_actors(ast);
    for seat in st.seats.iter().filter(|s| !actors.contains_key(*s)) {
        errors.push(CompileError { code: "E1201", line: st.line, message: format!("@stewards seat *{seat} is not a declared actor") });
    }
    if st.quorum == 0 || st.quorum as usize > st.seats.len() {
        errors.push(CompileError {
            code: "E1202",
            line: st.line,
            message: format!("@stewards quorum {} must be between 1 and the {} seats", st.quorum, st.seats.len()),
        });
    }
    let mut seen_names = HashSet::new();
    let mut seen_drivers: HashMap<&str, &str> = HashMap::new();
    for seat in &st.seats {
        if !seen_names.insert(seat.as_str()) {
            errors.push(CompileError { code: "E1203", line: st.line, message: format!("@stewards seat *{seat} is listed twice") });
            continue;
        }
        if let Some(a) = actors.get(seat) {
            if let Some(other) = seen_drivers.insert(a.driver.as_str(), seat.as_str()) {
                errors.push(CompileError {
                    code: "E1203",
                    line: st.line,
                    message: format!("@stewards seats *{other} and *{seat} share driver '{}': seats must be independent", a.driver),
                });
            }
        }
    }
}

/// Pass 13: workforce rules. With `@fair_pay`, every task with a budget and an SLA pays at least
/// the floor per SLA hour (E1301), whoever does it. Blind spots need a proof count of at least 1
/// (E1302).
pub fn check_pass13_workforce(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    if let Some(b) = &ast.blind_spots {
        if b.proof == 0 || b.capabilities.is_empty() {
            errors.push(CompileError { code: "E1302", line: b.line, message: "@blind_spots needs capabilities and a proof count of at least 1".into() });
        }
    }
    let Some(fp) = &ast.fair_pay else { return };
    for t in all_transitions(ast) {
        let Some(task) = &t.task else { continue };
        let (Some(budget), Some(sla)) = (task.budget_usd, task.sla_seconds) else { continue };
        let hourly = budget * 3600.0 / sla.max(1) as f64;
        if hourly + 1e-9 < fp.min_hourly_usd {
            errors.push(CompileError {
                code: "E1301",
                line: task.line,
                message: format!(
                    "Task '{}' pays {:.2} USD/hour ({} USD over {} s), below the fair-pay floor of {} USD/hour",
                    task.task_type, hourly, budget, sla, fp.min_hourly_usd
                ),
            });
        }
    }
}

/// Declared tunables: key, minimum, maximum (germline bounds), allowed in a niche `policy:`.
/// Minimums on `min_settled` and `min_confidence` are germline floors: a design may only be
/// stricter than the charter about evidence.
pub const POLICY_KEYS: &[(&str, f64, f64, bool)] = &[
    ("exploration_pct", 0.0, 100.0, true),
    ("rate_pct", 1.0, 100.0, true),
    ("stop_pct", 0.0, 100.0, true),
    ("evidence_days", 1.0, 366.0, true),
    ("min_settled", 30.0, 1_000_000.0, true),
    ("min_confidence", 0.99, 1.0, true),
    ("solvency_days", 1.0, 366.0, false),
    ("mutation_interval_days", 1.0, 366.0, false),
    ("cost_proof_days", 1.0, 366.0, false),
    ("erase_worktree_days", 0.0, 3650.0, false),
    ("lease_sec", 30.0, 604_800.0, false),
    ("renewals", 0.0, 100.0, false),
    ("dual_control_above", 0.0, 1e15, false),
    ("trial_days", 1.0, 365.0, false),
    ("trial_max_days", 1.0, 3650.0, false),
    ("idempotency_days", 1.0, 3650.0, false),
    ("approval_days", 1.0, 366.0, false),
    ("planner_min_evidence", 3.0, 10_000.0, false),
    ("signature_sla_sec", 60.0, 31_536_000.0, false),
    ("congestion_threshold", 1.0, 1e9, false),
    ("low_runway_days", 0.0, 3650.0, false),
    ("token_usd_per_m_prompt", 0.0, 10_000.0, false),
    ("token_usd_per_m_completion", 0.0, 10_000.0, false),
];
/// Declared tunables that are lists of names (design level).
pub const POLICY_LIST_KEYS: &[&str] = &[];

/// Built-in specialized outbound protocols; custom lowercase connector names are also allowed
/// and routed via declarative HTTP/MCP connector wiring (`EDSC_CONNECTOR_<TOOL>_URL`).
pub const EGRESS_TOOLS: &[&str] = &["coolify", "mcp", "woodpecker", "lago", "stripe", "treasury", "chatwoot", "steward_passkey", "email", "docs"];

/// Returns true for valid lowercase snake_case `@egress` connector identifiers (`^[a-z][a-z0-9_]{0,63}$`).
pub fn is_valid_egress_tool_name(tool: &str) -> bool {
    let mut chars = tool.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    tool.len() <= 64
        && first.is_ascii_lowercase()
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_')
}

/// Task properties an `@egress` field may reference.
pub const EGRESS_REFS: &[&str] = &["task_id", "transition", "actor", "source", "spend"];
/// Declared strategy choices: key, allowed values (one, as `["value"]`), allowed in a niche.
pub const POLICY_CHOICES: &[(&str, &[&str], bool)] = &[
    ("allocation_rule", &["per_unit_return", "kelly"], true),
    ("squeeze_rule", &["dominated_first", "return_first"], true),
];

/// Pass 14: declared policy. Unknown keys, wrong types, keys a niche may not set (E1401) and
/// values outside the germline bounds (E1402) do not compile.
pub fn check_pass14_policy(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let mut check = |policy: &Policy, scope: &str, niche: bool, line: usize| {
        for (key, value) in policy {
            match (POLICY_KEYS.iter().find(|(k, ..)| k == key), value) {
                (Some((_, min, max, allowed)), PolicyValue::Number(n)) => {
                    if niche && !allowed {
                        errors.push(CompileError { code: "E1401", line, message: format!("{scope}: '{key}' is a design-level policy") });
                    } else if !(*min..=*max).contains(n) {
                        errors.push(CompileError { code: "E1402", line, message: format!("{scope}: {key} = {n} is outside [{min}, {max}]") });
                    }
                }
                (None, PolicyValue::List(_)) if !niche && POLICY_LIST_KEYS.contains(&key.as_str()) => {}
                (None, PolicyValue::List(items)) if POLICY_CHOICES.iter().any(|(k, ..)| k == key) => {
                    let (_, allowed, _) = POLICY_CHOICES.iter().find(|(k, ..)| k == key).expect("checked");
                    if items.len() != 1 || !allowed.contains(&items[0].as_str()) {
                        errors.push(CompileError {
                            code: "E1402",
                            line,
                            message: format!("{scope}: {key} must be one of {allowed:?}, written as [\"value\"]"),
                        });
                    }
                }
                _ => errors.push(CompileError { code: "E1401", line, message: format!("{scope}: unknown or mistyped policy '{key}'") }),
            }
        }
    };
    check(&ast.policy, "@policy", false, ast.line);
    for n in &ast.niches {
        check(&n.policy, &format!("@niche {}", n.name), true, n.line);
    }
}

/// Built-in primitives a task may `call:` (implemented by the runtime executor).
pub const PRIMITIVE_CALLS: &[&str] = &[
    "erase_cycle",
    "selection_pass",
    "mutation_proposals",
    "pr_hygiene",
    "autonomous_merges",
    "design_sync",
    "evolution_trials",
    "sense_pass",
];

/// Channels the runtime writes to or reads (the design maps them to states).
pub const CHANNELS: &[&str] =
    &["design_escalated", "code_escalated", "report_filed", "design_committed", "self_sustained", "incident", "hr_case", "anomaly", "anomaly_escalated", "signature_requested"];

/// Signals the runtime computes for sensing rules.
pub const SIGNALS: &[&str] = &[
    "staging_unhealthy",
    "degraded_actors",
    "signatures_overdue",
    "congested",
    "low_runway",
    "treasury_healthy",
    "autonomous_company",
];

/// Pass 16: channels, sensing rules and priority. States and entities must exist (E1601);
/// channel names (E1603) and signals (E1602) must be ones the runtime implements.
pub fn check_pass16_channels_and_senses(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let known = |s: &StateRef| ast.fsms.iter().any(|f| f.entity == s.entity && f.states.contains(&s.state));
    let unknown = |s: &StateRef, line: usize, what: &str| {
        (!known(s)).then(|| CompileError { code: "E1601", line, message: format!("{what}: no such state {s}") })
    };
    for c in &ast.channels {
        errors.extend(unknown(&c.state, c.line, &format!("!channel {}", c.name)));
    }
    for s in &ast.senses {
        errors.extend(unknown(&s.target, s.line, "@sense"));
        for c in &s.conds {
            match c {
                SenseCond::Count { state, .. } | SenseCond::Active(state) => errors.extend(unknown(state, s.line, "@sense")),
                SenseCond::Idle(states) => states.iter().for_each(|st| errors.extend(unknown(st, s.line, "@sense"))),
                SenseCond::Signal(_) => {}
            }
        }
    }
    for c in ast.channels.iter().filter(|c| !CHANNELS.contains(&c.name.as_str())) {
        errors.push(CompileError { code: "E1603", line: c.line, message: format!("unknown channel '{}' (known: {})", c.name, CHANNELS.join(", ")) });
    }
    for s in &ast.senses {
        for c in &s.conds {
            if let SenseCond::Signal(n) = c {
                if !SIGNALS.contains(&n.as_str()) {
                    errors.push(CompileError { code: "E1602", line: s.line, message: format!("unknown signal '{n}' (known: {})", SIGNALS.join(", ")) });
                }
            }
        }
    }
    for e in &ast.egress {
        errors.extend(unknown(&e.state, e.line, "@egress"));
        // Every seat whose work can reach the state must be permitted to cause the action: the
        // gateway would refuse it at run time and fail the task (E1703).
        for t in ast.transitions.iter().filter(|t| t.ok_target.as_ref() == Some(&e.state) || t.err_target.as_ref() == Some(&e.state)) {
            if let TransitionTarget::Actor(name) = &t.target {
                if let Some(a) = ast.all_actors().iter().find(|a| &a.name == name) {
                    if !edl_ast::permissions::tool_action_permitted(&a.allow_tools, &a.deny_tools, &e.tool, &e.action) {
                        errors.push(CompileError {
                            code: "E1703",
                            line: e.line,
                            message: format!("@egress {} -> {} \"{}\": *{} reaches the state but may not use {}:{}", e.state, e.tool, e.action, name, e.tool, e.action),
                        });
                    }
                }
            }
        }
        if !is_valid_egress_tool_name(&e.tool) {
            errors.push(CompileError {
                code: "E1701",
                line: e.line,
                message: format!("@egress: invalid tool name '{}' (use lowercase identifier like shopify, slack, coolify)", e.tool),
            });
        }
        for (k, v) in &e.fields {
            if let EgressValue::Ref(r) = v {
                if !EGRESS_REFS.contains(&r.as_str()) {
                    errors.push(CompileError { code: "E1702", line: e.line, message: format!("@egress field '{k}': unknown reference '{r}' (known: {})", EGRESS_REFS.join(", ")) });
                }
            }
        }
    }
    for r in &ast.ingress {
        for a in &r.actions {
            match a {
                RouteAction::Inject(st) => errors.extend(unknown(st, r.line, "@ingress")),
                RouteAction::Advance { from, to, .. } => {
                    errors.extend(unknown(from, r.line, "@ingress"));
                    if let Some(t) = to {
                        errors.extend(unknown(t, r.line, "@ingress"));
                    }
                }
                RouteAction::Channel(c) if !CHANNELS.contains(&c.as_str()) => {
                    errors.push(CompileError { code: "E1603", line: r.line, message: format!("@ingress: unknown channel '{c}'") });
                }
                _ => {}
            }
        }
    }
    for e in ast.priority.iter().flatten().filter(|e| !ast.fsms.iter().any(|f| &f.entity == *e)) {
        errors.push(CompileError { code: "E1601", line: ast.line, message: format!("@priority: no state machine for #{e}") });
    }
}

/// Pass 15: schedules and primitive calls. A schedule targets a declared state with a period
/// of at least one minute (E1501); a `call:` names a known primitive (E1502); calls run only on
/// seats whose driver is `primitive`, and such seats only take calls (E1503).
pub fn check_pass15_schedules(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let known = |s: &StateRef| ast.fsms.iter().any(|f| f.entity == s.entity && f.states.contains(&s.state));
    for sc in &ast.schedules {
        if !known(&sc.target) || sc.period_sec < 60 {
            errors.push(CompileError { code: "E1501", line: sc.line, message: format!("@every -> {}: unknown state or period under a minute", sc.target) });
        }
    }
    let actors = all_actors(ast);
    for t in all_transitions(ast) {
        let Some(task) = &t.task else { continue };
        let primitive_seat = match &t.target {
            TransitionTarget::Actor(a) => actors.get(a).is_some_and(|d| d.driver == "primitive"),
            TransitionTarget::State(_) => false,
        };
        if let Some(call) = &task.call {
            if !PRIMITIVE_CALLS.contains(&call.as_str()) {
                errors.push(CompileError { code: "E1502", line: task.line, message: format!("Task '{}' calls unknown primitive '{call}' (known: {})", task.task_type, PRIMITIVE_CALLS.join(", ")) });
            }
        }
        if task.call.is_some() != primitive_seat {
            errors.push(CompileError {
                code: "E1503",
                line: task.line,
                message: format!("Task '{}': primitive calls run only on seats with driver \"primitive\", and those seats only take calls", task.task_type),
            });
        }
    }
}

/// Task `verify:` gates the runtime implements (`edsc-cli` supervisor `task_gates`). Gates are
/// named, never shell commands, so a design change cannot execute arbitrary code.
pub const VERIFY_GATES: &[&str] = &["lf_only", "no_secrets", "has_changes", "edsc_check", "staging_healthy", "code_elegance", "semantic_diff_ok"];

/// Pass 8: Governance rules from the System Design Charter, enforced at compile time.
/// - E0801: no payment-card data fields in any entity (PCI scope stays with Stripe).
/// - E0802: every task assigned to an actor declares `sla_seconds` (work leases are sized from
///   it; without it an honest worker of any kind would be reaped by the short default lease).
/// - E0803: every `verify:` entry names a gate the runtime implements.
pub fn check_pass8_governance(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let mut entities: Vec<&EntityDecl> = ast.entities.iter().collect();
    fn collect_entities<'a>(holons: &'a [HolonDecl], out: &mut Vec<&'a EntityDecl>) {
        for h in holons {
            out.extend(h.entities.iter());
            collect_entities(&h.holons, out);
        }
    }
    collect_entities(&ast.holons, &mut entities);
    for e in entities {
        for (field, _) in &e.fields {
            let normalized = field.to_ascii_lowercase().replace('-', "_");
            if CARD_DATA_FIELD_NAMES.contains(&normalized.as_str()) {
                errors.push(CompileError {
                    code: "E0801",
                    line: e.line,
                    message: format!(
                        "Entity #{} declares payment-card field '{}': card data must stay with the payment processor (PCI-DSS scope)",
                        e.name, field
                    ),
                });
            }
        }
    }

    let actors = all_actors(ast);
    for t in all_transitions(ast) {
        let (Some(task), TransitionTarget::Actor(ref actor_name)) = (&t.task, &t.target) else {
            continue;
        };
        for gate in task.verify.iter().filter(|g| !VERIFY_GATES.contains(&g.trim())) {
            errors.push(CompileError {
                code: "E0803",
                line: task.line,
                message: format!(
                    "Task '{}' lists unknown verify gate '{}' (known: {})",
                    task.task_type,
                    gate,
                    VERIFY_GATES.join(", ")
                ),
            });
        }
        if actors.contains_key(actor_name) && task.sla_seconds.is_none() {
            errors.push(CompileError {
                code: "E0802",
                line: task.line,
                message: format!(
                    "Task '{}' for *{} must declare sla_seconds (work leases are sized from it)",
                    task.task_type, actor_name
                ),
            });
        }
    }
}

fn check_task_declarations(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let actors = all_actors(ast);
    for t in all_transitions(ast) {
        if let Some(ref task) = t.task {
            if let TransitionTarget::Actor(ref actor_name) = t.target {
                if let Some(actor) = actors.get(actor_name) {
                    if task.risk == RiskTier::Critical {
                        // Qualification is the declared `critical_change` skill: never the actor's
                        // kind, title or steward seat (stewards approve; they are not exempt).
                        let is_steward = actor.skills.iter().any(|s| s == "critical_change");
                        if !is_steward {
                            errors.push(CompileError {
                                code: "E0405",
                                line: task.line,
                                message: format!(
                                    "Critical risk task '{}' needs a seat with skill \"critical_change\"; *{} has none",
                                    task.task_type, actor_name
                                ),
                            });
                        }
                    }
                }
            }
        }
    }
}

/// Pass 5: Axiomatic Decoupling & Fragility Verification (E0701–E0702)
/// Enforces Nam Pyo Suh's Independence Axiom on Holon Architecture:
/// 1. E0701 (Sibling Direct Ledger Bypass): Holons cannot directly mutate or spend
///    from sibling ledgers without going through declared port wires or enterprise global scope.
/// 2. E0702 (Cyclical Holon Coupling): Direct circular cross-talk between holons
///    creates unbuffered spaghetti feedback (det(A) = 0).
pub fn check_pass5_axiomatic_decoupling(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    // 1. Check E0701: Direct Sibling Ledger Bypass
    for h_target in &ast.holons {
        let target_prefix = format!("{}_", h_target.name);
        for h_caller in &ast.holons {
            if h_caller.name == h_target.name {
                continue;
            }
            // Skip hierarchical parent-child relationships (delegation is permitted between ancestor and child)
            if h_caller.name.starts_with(&target_prefix)
                || h_target.name.starts_with(&format!("{}_", h_caller.name))
            {
                continue;
            }

            // Skip if an explicit port wire exists between the two holons
            let port_wired = ast.port_wires.iter().any(|pw| {
                (pw.from_holon == h_caller.name && pw.to_holon == h_target.name)
                    || (pw.from_holon == h_target.name && pw.to_holon == h_caller.name)
            });
            if port_wired {
                continue;
            }

            let caller_prefix = format!("{}_", h_caller.name);

            for t in &h_caller.transitions {
                let mut check_ledger = |l_name: &str, line: usize| {
                    if l_name.starts_with(&caller_prefix) {
                        return;
                    }
                    if l_name.starts_with(&target_prefix) {
                        errors.push(CompileError {
                            code: "E0701",
                            line,
                            message: format!(
                                "AxiomaticDecouplingViolation: Holon '{}' directly mutates ledger '${}' declared in sibling holon '{}' (violates Independence Axiom)",
                                h_caller.name, l_name, h_target.name
                            ),
                        });
                    }
                };
                for s in &t.spends {
                    check_ledger(&s.ledger, s.line);
                }
                for st in &t.settles {
                    check_ledger(&st.from_ledger, st.line);
                    check_ledger(&st.to_ledger, st.line);
                }
            }
        }
    }

    // 2. Check E0702: Cyclical Holon Entity/State Cross-Coupling
    let mut holon_source_entities: HashMap<String, HashSet<String>> = HashMap::new();
    let mut holon_source_states: HashMap<String, HashSet<(String, String)>> = HashMap::new();

    for h in &ast.holons {
        let mut ents = HashSet::new();
        let mut states = HashSet::new();
        for p in &h.in_ports {
            ents.insert(p.entity.clone());
            states.insert((p.entity.clone(), p.state.clone()));
        }
        for t in &h.transitions {
            ents.insert(t.source.entity.clone());
            states.insert((t.source.entity.clone(), t.source.state.clone()));
        }
        holon_source_entities.insert(h.name.clone(), ents);
        holon_source_states.insert(h.name.clone(), states);
    }

    let mut holon_cross_edges: HashMap<(String, String), usize> = HashMap::new();
    for h_src in &ast.holons {
        let src_prefix = format!("{}_", h_src.name);
        let Some(src_ents) = holon_source_entities.get(&h_src.name) else {
            continue;
        };

        for t in &h_src.transitions {
            let mut check_target = |sr: &StateRef, line: usize| {
                for (h_dest, dest_ents) in &holon_source_entities {
                    if h_dest == &h_src.name
                        || h_dest.starts_with(&src_prefix)
                        || h_src.name.starts_with(&format!("{}_", h_dest))
                    {
                        continue;
                    }
                    let Some(dest_states) = holon_source_states.get(h_dest) else {
                        continue;
                    };

                    let reaches_foreign_entity =
                        !src_ents.contains(&sr.entity) && dest_ents.contains(&sr.entity);
                    let feeds_dest_state =
                        dest_states.contains(&(sr.entity.clone(), sr.state.clone()));

                    if reaches_foreign_entity || feeds_dest_state {
                        holon_cross_edges.insert((h_src.name.clone(), h_dest.clone()), line);
                    }
                }
            };

            if let TransitionTarget::State(ref sr) = t.target {
                check_target(sr, t.line);
            }
            if let Some(ref ok_sr) = t.ok_target {
                check_target(ok_sr, t.line);
            }
            if let Some(ref err_sr) = t.err_target {
                check_target(err_sr, t.line);
            }
        }
    }

    let mut reported_pairs = HashSet::new();
    for ((from_h, to_h), line) in &holon_cross_edges {
        if holon_cross_edges.contains_key(&(to_h.clone(), from_h.clone())) {
            let pair_key = if from_h < to_h {
                (from_h.clone(), to_h.clone())
            } else {
                (to_h.clone(), from_h.clone())
            };
            if !reported_pairs.contains(&pair_key) {
                reported_pairs.insert(pair_key);
                errors.push(CompileError {
                    code: "E0702",
                    line: *line,
                    message: format!(
                        "AxiomaticCouplingViolation: Cyclical state cross-coupling detected between holon '{}' and holon '{}' (violates DAG independence)",
                        from_h, to_h
                    ),
                });
            }
        }
    }
}

/// Pass 19: Declarative `@decision` gate verification.
/// - E1901: `@decision` state (or `driver`) is undeclared/empty.
/// - E1902: `escalate_band: [lo, hi]` must satisfy `0.0 <= lo < hi <= 1.0`.
/// - E1903: `on_reject` target state must exist inside the same entity FSM.
/// - E1904: `questions` must be non-empty and every choice question must have >= 2 options.
fn check_pass19_decisions(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    let mut fsm_states: HashMap<&str, HashSet<&str>> = HashMap::new();
    for f in all_fsms(ast) {
        let entry = fsm_states.entry(f.entity.as_str()).or_default();
        for s in &f.states {
            entry.insert(s.as_str());
        }
    }

    for d in &ast.decisions {
        let state_exists = fsm_states
            .get(d.state.entity.as_str())
            .is_some_and(|set| set.contains(d.state.state.as_str()));
        if !state_exists {
            errors.push(CompileError {
                code: "E1901",
                line: d.line,
                message: format!("@decision: unknown state {}", d.state),
            });
        }
        if d.driver.trim().is_empty() {
            errors.push(CompileError {
                code: "E1901",
                line: d.line,
                message: format!("@decision {}: driver must not be empty", d.state),
            });
        }
        if let Some((lo, hi)) = d.escalate_band {
            if !lo.is_finite() || !hi.is_finite() || lo < 0.0 || hi > 1.0 || lo >= hi {
                errors.push(CompileError {
                    code: "E1902",
                    line: d.line,
                    message: format!(
                        "@decision {}: escalate_band [{lo}, {hi}] must satisfy 0.0 <= lo < hi <= 1.0",
                        d.state
                    ),
                });
            }
        }
        if let Some(ref rej) = d.on_reject {
            let same_entity = rej.entity == d.state.entity;
            let rej_exists = fsm_states
                .get(rej.entity.as_str())
                .is_some_and(|set| set.contains(rej.state.as_str()));
            if !same_entity || !rej_exists {
                errors.push(CompileError {
                    code: "E1903",
                    line: d.line,
                    message: format!(
                        "@decision {}: on_reject target {} must exist in #{} FSM",
                        d.state, rej, d.state.entity
                    ),
                });
            }
        }
        if d.questions.is_empty() {
            errors.push(CompileError {
                code: "E1904",
                line: d.line,
                message: format!("@decision {}: questions block must not be empty", d.state),
            });
        }
        for q in &d.questions {
            if let DecisionQuestionType::Choice(ref choices) = q.kind {
                if choices.len() < 2 {
                    errors.push(CompileError {
                        code: "E1904",
                        line: d.line,
                        message: format!(
                            "@decision {}: choice question '{}' must have at least 2 options",
                            d.state, q.key
                        ),
                    });
                }
            }
        }
    }
}

/// Known field-level data sensitivity classifications (`@pii`, `@phi`, `@cui`, `@public`, `@confidential`).
pub const KNOWN_DATA_TAGS: &[&str] = &["pii", "phi", "cui", "public", "confidential"];

/// Field names that imply personal data and must carry an explicit classification tag (`@pii`,
/// `@phi`, `@cui`, `@public`, or `@confidential`) so GDPR / HIPAA obligations cannot be bypassed.
pub const PII_FIELD_NAMES: &[&str] = &[
    "email",
    "email_address",
    "ssn",
    "social_security",
    "phone",
    "phone_number",
    "mobile",
    "address",
    "street_address",
    "dob",
    "date_of_birth",
    "passport",
    "national_id",
    "drivers_license",
    "tax_id",
    "full_name",
];

/// Known additive `@compliance [...]` profiles.
pub const KNOWN_COMPLIANCE_PROFILES: &[&str] = &[
    "SOC2",
    "SOX404",
    "EU_AI_ACT",
    "ISO27001",
    "ISO42001",
    "GDPR",
    "PCI_SAQ_A",
    "DORA",
    "HIPAA",
    "FDA_21CFR11",
    "CMMC",
    "FINRA_17A4",
    "NIS2",
];

/// Pass 20: Compulsory Universal Compliance Baseline (runs unconditionally on every EDL file).
/// - E2001 (SOX 404 / SOC 2 SoD): `*ai` actors may not hold `"*"`, `"treasury:*"`,
///   `"treasury:payout"`, or `"treasury:disburse"` in `allow_tools` unless denied via `deny_tools`.
/// - E2002 (SOC 2 / ISO 27001 Least Privilege): every `*ai` actor must declare explicit positive
///   `scope:` or `allow_tools` (deny-only does not satisfy least privilege).
/// - E2003 (SOC 2 CC6.2 / SOX Offboarding): any enterprise with `*ai` actors must declare at
///   least one `!revoke_on` rule whose target state is reachable via a declared transition.
/// - E2004 (EU AI Act / ISO 42001 Human Oversight): every `@decision` gate must specify
///   `escalate_band`, and the enterprise must declare at least one `*human` oversight seat.
/// - E2006 (GDPR / HIPAA / CMMC Data Tagging): unknown `@<tag>` is rejected, and common PII field
///   names must carry an explicit classification tag (`@pii`, `@phi`, `@cui`, `@public`, `@confidential`).
/// - E2007 (DORA Resilience): every `*ai`-performed transition with `ok:` must also declare `err:`,
///   and `err:` must not point to the same state as `ok:`.
/// - E2008 (Additive Profiles): unknown `@compliance [...]` profile name is rejected.
///
/// Note: PCI SAQ-A (`E2005`) is enforced unconditionally by Pass 8 (`E0801`).
fn check_pass20_compliance(ast: &EnterpriseAst, errors: &mut Vec<CompileError>) {
    for prof in &ast.compliance_profiles {
        if !KNOWN_COMPLIANCE_PROFILES.contains(&prof.as_str()) {
            errors.push(CompileError {
                code: "E2008",
                line: ast.line,
                message: format!(
                    "@compliance: unknown profile '{}' (known: {})",
                    prof,
                    KNOWN_COMPLIANCE_PROFILES.join(", ")
                ),
            });
        }
    }

    let mut entities: Vec<&EntityDecl> = ast.entities.iter().collect();
    fn collect_entities<'a>(holons: &'a [HolonDecl], out: &mut Vec<&'a EntityDecl>) {
        for h in holons {
            out.extend(h.entities.iter());
            collect_entities(&h.holons, out);
        }
    }
    collect_entities(&ast.holons, &mut entities);
    for e in entities {
        for (field, _) in &e.fields {
            let norm = field.to_ascii_lowercase().replace('-', "_");
            if PII_FIELD_NAMES.contains(&norm.as_str())
                && e.field_tags.get(field).is_none_or(|t| t.is_empty())
            {
                errors.push(CompileError {
                    code: "E2006",
                    line: e.line,
                    message: format!(
                        "Entity #{}.{}: untagged PII field '{}' must declare a data tag (e.g. @pii, @phi, @cui, @public, @confidential)",
                        e.name, field, field
                    ),
                });
            }
        }
        for (field, tags) in &e.field_tags {
            for tag in tags {
                if !KNOWN_DATA_TAGS.contains(&tag.as_str()) {
                    errors.push(CompileError {
                        code: "E2006",
                        line: e.line,
                        message: format!(
                            "Entity #{}.{}: unknown data classification tag '@{}' (known: {})",
                            e.name,
                            field,
                            tag,
                            KNOWN_DATA_TAGS.join(", ")
                        ),
                    });
                }
            }
        }
    }

    let actors = all_actors(ast);
    let transitions = all_transitions(ast);
    let ai_actors: Vec<&&ActorDecl> = actors
        .values()
        .filter(|a| a.kind == ActorKind::Ai)
        .collect();
    let has_human = actors.values().any(|a| a.kind == ActorKind::Human);

    if !ai_actors.is_empty() {
        if ast.revocations.is_empty() {
            errors.push(CompileError {
                code: "E2003",
                line: ast.line,
                message: "Compulsory compliance (SOC 2 CC6.2 / SOX): enterprises with *ai actors must declare at least one !revoke_on termination revocation rule".to_string(),
            });
        } else {
            let reachable_revocation = ast.revocations.iter().any(|rev| {
                transitions.iter().any(|t| {
                    t.ok_target.as_ref() == Some(&rev.state)
                        || t.err_target.as_ref() == Some(&rev.state)
                })
            });
            if !reachable_revocation {
                errors.push(CompileError {
                    code: "E2003",
                    line: ast.line,
                    message: "Compulsory compliance (SOC 2 CC6.2 / SOX): !revoke_on state is unreachable — add a transition targeting the revocation state".to_string(),
                });
            }
        }
    }

    for a in &ai_actors {
        let grants_wildcard_treasury = a
            .allow_tools
            .iter()
            .any(|t| t == "*" || t == "treasury:*");
        let grants_direct_disburse = a
            .allow_tools
            .iter()
            .any(|t| t == "treasury:payout" || t == "treasury:disburse");
        let denies_treasury = a
            .deny_tools
            .iter()
            .any(|t| t == "treasury:*" || t == "*");
        let has_capped_human_sod =
            has_human && a.spend_cap.is_some() && a.deny_tools.iter().any(|t| t == "treasury:direct_withdraw");
        if (grants_wildcard_treasury && !denies_treasury)
            || (grants_direct_disburse && !denies_treasury && !has_capped_human_sod)
        {
            errors.push(CompileError {
                code: "E2001",
                line: a.line,
                message: format!(
                    "Compulsory compliance (SOX 404 SoD): *ai {} may not grant treasury access without deny_tools or capped *human dual-control SoD",
                    a.name
                ),
            });
        }
        if a.scope.is_empty() && a.allow_tools.is_empty() {
            errors.push(CompileError {
                code: "E2002",
                line: a.line,
                message: format!(
                    "Compulsory compliance (SOC 2 / ISO 27001 least privilege): *ai {} must declare explicit positive scope: or allow_tools (deny-only is insufficient)",
                    a.name
                ),
            });
        }
    }

    for d in &ast.decisions {
        if d.escalate_band.is_none() {
            errors.push(CompileError {
                code: "E2004",
                line: d.line,
                message: format!(
                    "Compulsory compliance (EU AI Act oversight): @decision {} must declare escalate_band: [lo, hi]",
                    d.state
                ),
            });
        }
        if !has_human {
            errors.push(CompileError {
                code: "E2004",
                line: d.line,
                message: format!(
                    "Compulsory compliance (EU AI Act oversight): @decision {} requires at least one *human oversight seat in the enterprise",
                    d.state
                ),
            });
        }
    }

    // E2009 (EU AI Act Art. 14 — opt-in via `@compliance [EU_AI_ACT]` only):
    // Core AutoL remains 100% actor-agnostic. Only enterprises declaring `@compliance [EU_AI_ACT]`
    // must include at least one named natural person (`*human`) among `stewards.seats`.
    let has_eu_ai_act = ast
        .compliance_profiles
        .iter()
        .any(|p| p.eq_ignore_ascii_case("EU_AI_ACT"));
    if has_eu_ai_act {
        let has_human_steward = ast.stewards.as_ref().is_some_and(|s| {
            s.seats
                .iter()
                .any(|seat| actors.get(seat).is_some_and(|a| a.kind == ActorKind::Human))
        });
        if !has_human_steward {
            let line = ast.stewards.as_ref().map(|s| s.line).unwrap_or(1);
            errors.push(CompileError {
                code: "E2009",
                line,
                message: "EU AI Act Art. 14 (@compliance [EU_AI_ACT]): stewards must be declared with at least one named *human (natural person) oversight seat"
                    .to_string(),
            });
        }
    }

    for t in &transitions {
        if let TransitionTarget::Actor(ref actor_name) = t.target {
            if let Some(a) = actors.get(actor_name) {
                if a.kind == ActorKind::Ai && t.ok_target.is_some() {
                    match &t.err_target {
                        None => {
                            errors.push(CompileError {
                                code: "E2007",
                                line: t.line,
                                message: format!(
                                    "Compulsory compliance (DORA resilience): *ai {} transition from {} with ok: must also declare err: recovery target",
                                    actor_name, t.source
                                ),
                            });
                        }
                        Some(err_st) if t.ok_target.as_ref() == Some(err_st) => {
                            errors.push(CompileError {
                                code: "E2007",
                                line: t.line,
                                message: format!(
                                    "Compulsory compliance (DORA resilience): *ai {} transition from {} sends err: to the same state as ok: ({})",
                                    actor_name, t.source, err_st
                                ),
                            });
                        }
                        Some(_) => {}
                    }
                }
            }
        }
    }
}


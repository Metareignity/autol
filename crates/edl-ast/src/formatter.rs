use crate::ast::*;
use std::fmt::Write;

/// Formats an `EnterpriseAst` into canonical, deterministic EDL code.
pub fn format_enterprise(ast: &EnterpriseAst) -> String {
    let mut out = String::new();
    format_enterprise_to(&mut out, ast);
    out
}

fn format_enterprise_to(out: &mut String, ast: &EnterpriseAst) {
    let _ = writeln!(out, "@enterprise {} {{", ast.name);

    let mut has_prev_section = false;

    // 1. Ledgers
    if !ast.ledgers.is_empty() {
        has_prev_section = true;
        for l in &ast.ledgers {
            format_ledger(out, l, 1);
        }
    }

    // 2. Entities & FSMs
    if !ast.entities.is_empty() || !ast.fsms.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for e in &ast.entities {
            format_entity(out, e, 1);
        }
        for f in &ast.fsms {
            format_fsm(out, f, 1);
        }
    }

    // 3. Constitutions
    if !ast.constitutions.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for c in &ast.constitutions {
            format_constitution(out, c, 1);
        }
    }

    // 4. Registers
    if !ast.registers.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for r in &ast.registers {
            format_register(out, r, 1);
        }
    }

    // 5. Probes
    if !ast.probes.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for p in &ast.probes {
            format_probe(out, p, 1);
        }
    }

    // 6. Controllers
    if !ast.controllers.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for c in &ast.controllers {
            format_controller(out, c, 1);
        }
    }

    // 7. Mutations
    if !ast.mutations.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for m in &ast.mutations {
            format_mutation(out, m, 1);
        }
    }

    // 8. Port Wires
    if !ast.port_wires.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for w in &ast.port_wires {
            format_port_wire(out, w, 1);
        }
    }

    // 9. Holons
    if !ast.holons.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for h in &ast.holons {
            format_holon(out, h, 1);
        }
    }

    // 10. Actors
    if !ast.actors.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for a in &ast.actors {
            format_actor(out, a, 1);
        }
    }

    // 10b. Steward seats
    if let Some(st) = &ast.stewards {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        let _ = writeln!(out, "{}", st.to_edl(&indent(1)));
    }

    // 10b2. Revocations
    for r in &ast.revocations {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        let _ = writeln!(out, "{}", r.to_edl(&indent(1)));
    }

    if !ast.channels.is_empty() || !ast.senses.is_empty() || !ast.priority.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
    }
    for c in &ast.channels {
        let _ = writeln!(out, "{}!channel {} -> {}", indent(1), c.name, c.state);
    }
    for s in &ast.senses {
        let _ = writeln!(out, "{}", s.to_edl(&indent(1)));
    }
    if !ast.priority.is_empty() {
        let _ = writeln!(out, "{}", crate::ast::priority_to_edl(&ast.priority, &indent(1)));
    }
    for r in &ast.ingress {
        let _ = writeln!(out, "{}", r.to_edl(&indent(1)));
    }
    for e in &ast.egress {
        let _ = writeln!(out, "{}", e.to_edl(&indent(1)));
    }
    for sc in &ast.schedules {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        let _ = writeln!(out, "{}", sc.to_edl(&indent(1)));
    }
    if !ast.policy.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        let _ = writeln!(out, "{}@policy {}", indent(1), crate::ast::policy_to_edl(&ast.policy));
    }
    if let Some(q) = &ast.cost_exceptions_to {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        let _ = writeln!(out, "{}!cost_exceptions_to {}", indent(1), q);
    }

    // 10c. Workforce rules
    for line in [ast.blind_spots.as_ref().map(|b| b.to_edl(&indent(1))), ast.fair_pay.as_ref().map(|f| f.to_edl(&indent(1)))]
        .into_iter()
        .flatten()
    {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        let _ = writeln!(out, "{}", line);
    }

    // 11a. Niches (competing variants)
    if !ast.niches.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for n in &ast.niches {
            let _ = writeln!(out, "{}", n.to_edl(&indent(1)));
        }
    }

    // 11b. Lifecycle (deprecations and migrations)
    if !ast.lifecycle.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        has_prev_section = true;
        for l in &ast.lifecycle {
            match l {
                LifecycleDecl::Deprecate { entity, .. } => {
                    let _ = writeln!(out, "{}!deprecate #{}", indent(1), entity);
                }
                LifecycleDecl::Migrate { from, to, .. } => {
                    let _ = writeln!(out, "{}!migrate {} -> {}", indent(1), from, to);
                }
            }
        }
    }

    // 12. Transitions
    if !ast.transitions.is_empty() {
        if has_prev_section {
            out.push('\n');
        }
        for t in &ast.transitions {
            format_transition(out, t, 1);
        }
    }

    let _ = writeln!(out, "}}");
}

fn indent(n: usize) -> String {
    "    ".repeat(n)
}

fn format_ledger(out: &mut String, l: &LedgerDecl, ind: usize) {
    let p = indent(ind);
    let burn = if l.burn_rate_daily > 0.0 { format!(", burn_rate_daily: {}", l.burn_rate_daily) } else { String::new() };
    let role = l.role.map(|r| format!(", role: {}", r.as_str())).unwrap_or_default();
    let _ = writeln!(out, "{}$ledger {}<{}> {{ init: {}, floor: {}{burn}{role} }}", p, l.name, l.unit, l.init, l.floor);
}

fn format_entity(out: &mut String, e: &EntityDecl, ind: usize) {
    let p = indent(ind);
    if e.fields.is_empty() {
        let _ = writeln!(out, "{}#entity {} {{}}", p, e.name);
    } else {
        let fields = e
            .fields
            .iter()
            .map(|(k, v)| format!("{}: {}", k, v))
            .collect::<Vec<_>>()
            .join(", ");
        let _ = writeln!(out, "{}#entity {} {{ {} }}", p, e.name, fields);
    }
}

fn format_fsm(out: &mut String, f: &FsmDecl, ind: usize) {
    let p = indent(ind);
    let states = f.states.join(" -> ");
    let start = if f.start > 0 { format!(" start: {}", f.start) } else { String::new() };
    let ends = if f.ends.is_empty() { String::new() } else { format!(" end: [{}]", f.ends.join(", ")) };
    let _ = writeln!(out, "{}~fsm #{}: [{}]{start}{ends}", p, f.entity, states);
}

fn format_constitution(out: &mut String, c: &ConstitutionDecl, ind: usize) {
    let p = indent(ind);
    let p_inner = indent(ind + 1);
    let _ = writeln!(out, "{}!constitution {} {{", p, c.name);
    let _ = writeln!(
        out,
        "{}invariant: ${} >= {}",
        p_inner, c.invariant_ledger, c.invariant_floor
    );
    let _ = writeln!(
        out,
        "{}audit_sep: *{}.driver != *{}.driver",
        p_inner, c.audit_sep_actor_a, c.audit_sep_actor_b
    );
    let _ = writeln!(out, "{}}}", p);
}

fn format_register(out: &mut String, r: &RegisterDecl, ind: usize) {
    let p = indent(ind);
    let _ = writeln!(
        out,
        "{}^register {}<{}> {{ init: {}, bounds: [{}..{}] }}",
        p, r.name, r.unit, r.init, r.min, r.max
    );
}

fn format_probe(out: &mut String, pr: &ProbeDecl, ind: usize) {
    let p = indent(ind);
    let src_str = match &pr.source {
        ProbeSource::Ledger(l) => format!("${}", l),
        ProbeSource::Actor(a) => format!("*{}", a),
        ProbeSource::Queue(q) => q.clone(),
        ProbeSource::Register(r) => format!("^register.{}", r),
    };
    let mut parts = vec![format!("source: {}", src_str)];
    if let Some(target) = pr.target {
        parts.push(format!("target: {}", target));
    }
    if let Some(w) = pr.window_sec {
        parts.push(format!("window_sec: {}", w));
    }
    let _ = writeln!(out, "{}^probe {} {{ {} }}", p, pr.name, parts.join(", "));
}

fn format_controller(out: &mut String, c: &ControllerDecl, ind: usize) {
    let p = indent(ind);
    let p_inner = indent(ind + 1);
    let (kind_str, body_extra) = match &c.algo {
        ControlAlgorithm::Pid { kp, ki, kd } => (
            "PID",
            format!("{}gains: {{ kp: {}, ki: {}, kd: {} }}", p_inner, kp, ki, kd),
        ),
        ControlAlgorithm::FractionalKelly { fraction } => {
            ("Kelly", format!("{}fraction: {}", p_inner, fraction))
        }
        ControlAlgorithm::Aimd {
            additive_step,
            multiplicative_factor,
            threshold,
        } => (
            "AIMD",
            format!(
                "{}aimd: {{ step: {}, backoff: {}, threshold: {} }}",
                p_inner, additive_step, multiplicative_factor, threshold
            ),
        ),
        ControlAlgorithm::BangBang {
            low_threshold,
            high_threshold,
            on_value,
            off_value,
        } => (
            "BangBang",
            format!(
                "{}thresholds: {{ low: {}, high: {}, on: {}, off: {} }}",
                p_inner, low_threshold, high_threshold, on_value, off_value
            ),
        ),
        ControlAlgorithm::Cppi {
            multiplier,
            floor_fraction,
        } => (
            "CPPI",
            format!(
                "{}cppi: {{ multiplier: {}, floor_fraction: {} }}",
                p_inner, multiplier, floor_fraction
            ),
        ),
        _ => ("PID", format!("{}gains: {{ kp: 1.0, ki: 0.0, kd: 0.0 }}", p_inner)),
    };

    let _ = writeln!(out, "{}^controller {} [{}] {{", p, c.name, kind_str);
    let _ = writeln!(out, "{}tick_sec: {}", p_inner, c.tick_sec);
    let _ = writeln!(out, "{}reads: ^probe.{}", p_inner, c.reads_probe);
    let _ = writeln!(out, "{}writes: ^register.{}", p_inner, c.writes_register);
    let _ = writeln!(out, "{}", body_extra);
    let _ = writeln!(out, "{}}}", p);
}

fn format_mutation(out: &mut String, m: &MutateDecl, ind: usize) {
    let p = indent(ind);
    let p_inner = indent(ind + 1);
    let _ = writeln!(out, "{}^mutate {} [{}] {{", p, m.name, m.engine);
    let _ = writeln!(out, "{}schedule_sec: {}", p_inner, m.schedule_sec);
    let _ = writeln!(out, "{}sim_runs: {}", p_inner, m.sim_runs);
    let _ = writeln!(out, "{}min_pareto_gain_pct: {}", p_inner, m.min_pareto_gain_pct);
    let _ = writeln!(out, "{}targets: [{}]", p_inner, m.targets.join(", "));
    let _ = writeln!(out, "{}forbids: [{}]", p_inner, m.forbids.join(", "));
    let shocks_quoted = m
        .shocks
        .iter()
        .map(|s| format!("\"{}\"", s))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "{}shocks: [{}]", p_inner, shocks_quoted);
    let _ = writeln!(out, "{}}}", p);
}

fn format_port_wire(out: &mut String, w: &PortWireDecl, ind: usize) {
    let p = indent(ind);
    let _ = writeln!(out, "{}@{} -> @{}", p, w.from_holon, w.to_holon);
}

fn format_holon(out: &mut String, h: &HolonDecl, ind: usize) {
    let p = indent(ind);
    let in_str = h
        .in_ports
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    let out_str = h
        .out_ports
        .iter()
        .map(|s| s.to_string())
        .collect::<Vec<_>>()
        .join(", ");

    let _ = writeln!(
        out,
        "{}@holon {}(in: [{}], out: [{}]) {{",
        p, h.name, in_str, out_str
    );

    for l in &h.ledgers {
        format_ledger(out, l, ind + 1);
    }
    for e in &h.entities {
        format_entity(out, e, ind + 1);
    }
    for f in &h.fsms {
        format_fsm(out, f, ind + 1);
    }
    for c in &h.constitutions {
        format_constitution(out, c, ind + 1);
    }
    for r in &h.registers {
        format_register(out, r, ind + 1);
    }
    for pr in &h.probes {
        format_probe(out, pr, ind + 1);
    }
    for c in &h.controllers {
        format_controller(out, c, ind + 1);
    }
    for m in &h.mutations {
        format_mutation(out, m, ind + 1);
    }
    for w in &h.port_wires {
        format_port_wire(out, w, ind + 1);
    }
    for sub in &h.holons {
        format_holon(out, sub, ind + 1);
    }
    for a in &h.actors {
        format_actor(out, a, ind + 1);
    }
    for t in &h.transitions {
        format_transition(out, t, ind + 1);
    }

    let _ = writeln!(out, "{}}}", p);
}

fn format_dist_spec(d: &DistSpec) -> String {
    match d {
        DistSpec::LogNormal { mu, sigma } => format!("LogNormal({}, {})", mu, sigma),
        DistSpec::Beta { alpha, beta } => format!("Beta({}, {})", alpha, beta),
        DistSpec::Gamma { shape, scale } => format!("Gamma({}, {})", shape, scale),
    }
}

fn format_actor(out: &mut String, a: &ActorDecl, ind: usize) {
    let p = indent(ind);
    let p_inner = indent(ind + 1);
    let kind_str = match a.kind {
        ActorKind::Ai => "*ai",
        ActorKind::Human => "*human",
        ActorKind::Machine => "*machine",
    };

    let _ = writeln!(out, "{}{} {} {{", p, kind_str, a.name);
    let _ = writeln!(out, "{}headcount: {}", p_inner, a.headcount);
    let _ = writeln!(out, "{}wage_daily: {}", p_inner, a.wage_daily);
    if let Some(lvl) = &a.level {
        let _ = writeln!(out, "{}level: \"{}\"", p_inner, lvl);
    }
    if let Some(t) = &a.team {
        let _ = writeln!(out, "{}team: \"{}\"", p_inner, t);
    }
    if let Some(r) = &a.reports_to {
        let _ = writeln!(out, "{}reports_to: *{}", p_inner, r.trim_start_matches('*'));
    }
    if !a.scope.is_empty() {
        let joined = a.scope.iter().map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(", ");
        let _ = writeln!(out, "{}scope: [{}]", p_inner, joined);
    }
    if let Some(ref evo) = a.evolution {
        let mut parts = Vec::new();
        if let Some(ref p) = evo.promote_to {
            parts.push(format!("promote_to: *{}", p.trim_start_matches('*')));
        }
        if let Some(thresh) = evo.pass_rate_threshold {
            parts.push(format!("pass_rate_threshold: {:.2}", thresh));
        }
        if let Some(tasks) = evo.min_completed_tasks {
            parts.push(format!("min_completed_tasks: {}", tasks));
        }
        if evo.skill_synthesis {
            parts.push("skill_synthesis: true".to_string());
        }
        if let Some(ref strat) = evo.strategy {
            parts.push(format!("strategy: \"{}\"", strat));
        }
        let _ = writeln!(out, "{}evolution: {{ {} }}", p_inner, parts.join(", "));
    }
    let _ = writeln!(out, "{}shifts: {}", p_inner, a.shifts);
    if let Some(c) = &a.contract {
        let _ = writeln!(out, "{}contract: \"{}\"", p_inner, c);
    }
    if !a.skills.is_empty() {
        let joined = a.skills.iter().map(|s| format!("\"{}\"", s)).collect::<Vec<_>>().join(", ");
        let _ = writeln!(out, "{}skills: [{}]", p_inner, joined);
    }
    if !a.allow_tools.is_empty() {
        let joined = a.allow_tools.iter().map(|t| format!("\"{}\"", t)).collect::<Vec<_>>().join(", ");
        let _ = writeln!(out, "{}allow_tools: [{}]", p_inner, joined);
    }
    if !a.deny_tools.is_empty() {
        let joined = a.deny_tools.iter().map(|t| format!("\"{}\"", t)).collect::<Vec<_>>().join(", ");
        let _ = writeln!(out, "{}deny_tools: [{}]", p_inner, joined);
    }
    let _ = writeln!(out, "{}driver: \"{}\"", p_inner, a.driver);

    let _ = writeln!(out, "{}~dist {{", p_inner);
    let p_dist = indent(ind + 2);
    let _ = writeln!(out, "{}latency: {},", p_dist, format_dist_spec(&a.dist.latency));
    let _ = writeln!(out, "{}pass: {},", p_dist, format_dist_spec(&a.dist.pass));
    let _ = writeln!(out, "{}cost: {}", p_dist, format_dist_spec(&a.dist.cost));
    let _ = writeln!(out, "{}}}", p_inner);

    let _ = writeln!(out, "{}}}", p);
}

fn format_param_value(pv: &ParamValue) -> String {
    match pv {
        ParamValue::Fixed(n) => n.to_string(),
        ParamValue::Register(r) => format!("^register.{}", r),
        ParamValue::Complement { base, reg } => format!("{} - ^register.{}", base, reg),
    }
}

fn format_transition(out: &mut String, t: &TransitionDecl, ind: usize) {
    let p = indent(ind);
    let target_str = match &t.target {
        TransitionTarget::Actor(a) => format!("*{}", a),
        TransitionTarget::State(s) => s.to_string(),
    };

    let mut line = format!("{}{} -> {}", p, t.source, target_str);

    if let Some(task) = &t.task {
        let mut parts = Vec::new();
        parts.push(format!("difficulty: {}", task.difficulty.as_str()));
        parts.push(format!("accuracy: {}", task.accuracy.as_str()));
        parts.push(format!("risk: {}", task.risk.as_str()));
        if let Some(d) = task.domain {
            parts.push(format!("domain: {}", d.as_str()));
        }
        if let Some(c) = task.category {
            parts.push(format!("category: {}", c.as_str()));
        }
        if let Some(sla) = task.sla_seconds {
            parts.push(format!("sla_seconds: {}", sla));
        }
        if let Some(b) = task.budget_usd {
            parts.push(format!("budget_usd: {:.2}", b));
        }
        if !task.verify.is_empty() {
            let joined = task.verify.iter().map(|v| format!("\"{}\"", v)).collect::<Vec<_>>().join(", ");
            parts.push(format!("verify: [{}]", joined));
        }
        if let Some(m) = task.min_tests {
            parts.push(format!("min_tests: {}", m));
        }
        if !task.requires.is_empty() {
            let joined = task.requires.iter().map(|r| format!("\"{}\"", r)).collect::<Vec<_>>().join(", ");
            parts.push(format!("requires: [{}]", joined));
        }
        if task.review {
            parts.push("review: independent".to_string());
        }
        if let Some(c) = &task.call {
            parts.push(format!("call: \"{c}\""));
        }
        let _ = write!(line, " task: \"{}\" {{ {} }}", task.task_type, parts.join(", "));
    }

    for s in &t.spends {
        let _ = write!(line, " spend: ${} => {}", s.ledger, format_param_value(&s.amount));
    }
    for g in &t.guards {
        let _ = write!(line, " guard: !{}.{}", g.constitution, g.invariant_ident);
    }
    for s in &t.settles {
        let verb = match s.kind {
            SettleKind::Settle => "settle:",
            SettleKind::SettleNet => "settle_net:",
            SettleKind::Refill => "refill:",
            SettleKind::RefillCmp => "refill_cmp:",
        };
        let _ = write!(
            line,
            " {} ${} => ${}({})",
            verb,
            s.from_ledger,
            s.to_ledger,
            format_param_value(&s.amount)
        );
    }
    for inh in &t.inhibitors {
        let _ = write!(line, " inhibited_by: {}", inh);
    }
    if !t.when_branches.is_empty() {
        let branches = t
            .when_branches
            .iter()
            .map(|b| {
                let op_str = match b.op {
                    ComparisonOp::Gt => ">",
                    ComparisonOp::Gte => ">=",
                    ComparisonOp::Lt => "<",
                    ComparisonOp::Lte => "<=",
                    ComparisonOp::Eq => "==",
                    ComparisonOp::Neq => "!=",
                };
                format!(
                    "${} {} {} => {}",
                    b.condition_ledger,
                    op_str,
                    format_param_value(&b.threshold),
                    b.target
                )
            })
            .collect::<Vec<_>>()
            .join(", ");
        let _ = write!(line, " when: [{}]", branches);
    }
    if let Some(ok) = &t.ok_target {
        let _ = write!(line, " ok: -> {}", ok);
    }
    if let Some(err) = &t.err_target {
        let _ = write!(line, " err: ?escalate -> {}", err);
    }

    let _ = writeln!(out, "{}", line);
}

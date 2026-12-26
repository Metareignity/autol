use crate::error::ParseError;
use crate::{EdlParser, Rule};
use edl_ast::*;
use pest::iterators::Pair;
use pest::Parser;

/// Maximum accepted EDL source file size in bytes (guards against parser DoS).
pub const MAX_EDL_SOURCE_BYTES: usize = 4 * 1024 * 1024;

/// Maximum accepted `@holon` nesting depth (guards against recursive stack overflow).
pub const MAX_HOLON_DEPTH: usize = 32;

/// Iterative, stack-safe pre-flight check on `@holon` nesting depth before Pest recurses.
/// Pattern inspired by iterative nesting-depth guards (e.g., AWS Cedar's parser depth check).
fn check_raw_nesting_depth(input: &str) -> Result<(), ParseError> {
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut in_string = false;
    let mut in_line_comment = false;
    let mut brace_depth = 0usize;
    let mut pending_holon = false;
    let mut holon_braces: Vec<usize> = Vec::new();

    while i < bytes.len() {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_string {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            i += 1;
            continue;
        }
        if b == b'@' && bytes[i..].starts_with(b"@holon") {
            let after = bytes.get(i + 6).copied();
            if after.is_none_or(|c| !c.is_ascii_alphanumeric() && c != b'_') {
                pending_holon = true;
                i += 6;
                continue;
            }
        }
        if b == b'{' {
            brace_depth += 1;
            if pending_holon {
                pending_holon = false;
                holon_braces.push(brace_depth);
                if holon_braces.len() > MAX_HOLON_DEPTH {
                    return Err(ParseError::NestingTooDeep {
                        depth: holon_braces.len(),
                        max: MAX_HOLON_DEPTH,
                    });
                }
            }
        } else if b == b'}' && brace_depth > 0 {
            if holon_braces.last().copied() == Some(brace_depth) {
                holon_braces.pop();
            }
            brace_depth -= 1;
        }
        i += 1;
    }
    Ok(())
}

pub fn parse_edl(input: &str) -> Result<EnterpriseAst, ParseError> {
    if input.len() > MAX_EDL_SOURCE_BYTES {
        return Err(ParseError::SourceTooLarge {
            len: input.len(),
            max: MAX_EDL_SOURCE_BYTES,
        });
    }
    check_raw_nesting_depth(input)?;

    let pairs = EdlParser::parse(Rule::file, input).map_err(|e| ParseError::Syntax(e.to_string()))?;
    for pair in pairs {
        if pair.as_rule() == Rule::file {
            for inner in pair.into_inner() {
                if inner.as_rule() == Rule::enterprise_decl {
                    return parse_enterprise(inner).map_err(ParseError::from);
                }
            }
        }
    }
    Err(ParseError::MissingEnterpriseDeclaration)
}


fn line_of(pair: &Pair<Rule>) -> usize {
    pair.as_span().start_pos().line_col().0
}

fn parse_enterprise(pair: Pair<Rule>) -> Result<EnterpriseAst, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing enterprise name")?
        .as_str()
        .to_string();

    let mut ledgers = Vec::new();
    let mut entities = Vec::new();
    let mut fsms = Vec::new();
    let mut constitutions = Vec::new();
    let mut probes = Vec::new();
    let mut registers = Vec::new();
    let mut controllers = Vec::new();
    let mut mutations = Vec::new();
    let mut actors = Vec::new();
    let mut transitions = Vec::new();
    let mut holons = Vec::new();
    let mut port_wires = Vec::new();
    let mut lifecycle = Vec::new();
    let mut niches = Vec::new();
    let mut stewards = None;
    let mut blind_spots = None;
    let mut fair_pay = None;
    let mut revocations = Vec::new();
    let mut cost_exceptions_to = None;
    let mut policy = Policy::new();
    let mut schedules = Vec::new();
    let mut channels = Vec::new();
    let mut senses = Vec::new();
    let mut priority = Vec::new();
    let mut ingress = Vec::new();
    let mut egress = Vec::new();
    let mut decisions = Vec::new();
    let mut compliance_profiles = Vec::new();

    for stmt in inner {
        match stmt.as_rule() {
            Rule::policy_decl => policy.extend(parse_policy_entries(stmt)?),
            Rule::channel_decl => {
                let line = line_of(&stmt);
                let mut inner = stmt.into_inner();
                let name = inner.next().ok_or("Missing channel name")?.as_str().to_string();
                let state = parse_state_ref(inner.next().ok_or("Missing channel state")?)?;
                channels.push(ChannelDecl { name, state, line });
            }
            Rule::sense_decl => {
                let line = line_of(&stmt);
                let mut inner = stmt.into_inner();
                let target = parse_state_ref(inner.next().ok_or("Missing sense target")?)?;
                let mut conds = Vec::new();
                for c in inner {
                    let c = c.into_inner().next().ok_or("Missing sense condition")?;
                    conds.push(match c.as_rule() {
                        Rule::count_cond => {
                            let mut p = c.into_inner();
                            let state = parse_state_ref(p.next().ok_or("Missing count state")?)?;
                            let at_least = p.next().ok_or("Missing count")?.as_str().parse::<u64>().map_err(|e| format!("Invalid count: {e}"))?;
                            SenseCond::Count { state, at_least }
                        }
                        Rule::active_cond => SenseCond::Active(parse_state_ref(c.into_inner().next().ok_or("Missing state")?)?),
                        Rule::idle_cond => SenseCond::Idle(c.into_inner().map(parse_state_ref).collect::<Result<Vec<_>, _>>()?),
                        _ => SenseCond::Signal(c.into_inner().next().ok_or("Missing signal")?.as_str().to_string()),
                    });
                }
                senses.push(SenseDecl { target, conds, line });
            }
            Rule::egress_decl => {
                let line = line_of(&stmt);
                let mut inner = stmt.into_inner();
                let state = parse_state_ref(inner.next().ok_or("Missing egress state")?)?;
                let tool = inner.next().ok_or("Missing egress tool")?.as_str().to_string();
                let action = inner.next().ok_or("Missing egress action")?.as_str().trim_matches('"').to_string();
                let mut fields = Vec::new();
                for f in inner {
                    let mut p = f.into_inner();
                    let key = p.next().ok_or("Missing egress field")?.as_str().to_string();
                    let v = p.next().and_then(|v| v.into_inner().next()).ok_or("Missing egress value")?;
                    let value = match v.as_rule() {
                        Rule::string_lit => EgressValue::Text(v.as_str().trim_matches('"').to_string()),
                        Rule::number => EgressValue::Number(v.as_str().parse::<f64>().map_err(|e| format!("Invalid egress number: {e}"))?),
                        _ => EgressValue::Ref(v.as_str().to_string()),
                    };
                    fields.push((key, value));
                }
                egress.push(EgressDecl { state, tool, action, fields, line });
            }
            Rule::decision_decl => {
                let line = line_of(&stmt);
                let mut inner = stmt.into_inner();
                let state = parse_state_ref(inner.next().ok_or("Missing decision state")?)?;
                let mut driver = String::new();
                let mut questions = Vec::new();
                let mut escalate_band = None;
                let mut on_reject = None;
                for f in inner {
                    let mut p = f.into_inner();
                    let key = p.next().ok_or("Missing decision field")?.as_str();
                    let val_pair = p.next().and_then(|v| v.into_inner().next()).ok_or("Missing decision value")?;
                    match key {
                        "driver" => driver = val_pair.as_str().trim_matches('"').to_string(),
                        "questions" => {
                            for qp in val_pair.into_inner() {
                                let mut qit = qp.into_inner();
                                let qkey = qit.next().ok_or("Missing question key")?.as_str().to_string();
                                let kind = match qit.next() {
                                    Some(cp) if cp.as_rule() == Rule::decision_choices => {
                                        let choices = cp
                                            .into_inner()
                                            .map(|s| s.as_str().trim_matches('"').to_string())
                                            .collect();
                                        DecisionQuestionType::Choice(choices)
                                    }
                                    _ => DecisionQuestionType::Bool,
                                };
                                questions.push(DecisionQuestionDecl { key: qkey, kind });
                            }
                        }
                        "escalate_band" => {
                            let mut nums = val_pair.into_inner();
                            let lo = nums.next().ok_or("Missing escalate_band low")?.as_str().parse::<f64>().map_err(|e| format!("Invalid escalate_band low: {e}"))?;
                            let hi = nums.next().ok_or("Missing escalate_band high")?.as_str().parse::<f64>().map_err(|e| format!("Invalid escalate_band high: {e}"))?;
                            escalate_band = Some((lo, hi));
                        }
                        "on_reject" => {
                            on_reject = Some(parse_state_ref(val_pair)?);
                        }
                        other => return Err(format!("Line {line}: unknown @decision field '{other}'")),
                    }
                }
                decisions.push(DecisionDecl { state, driver, questions, escalate_band, on_reject, line });
            }
            Rule::compliance_decl => {
                for p in stmt.into_inner() {
                    let name = p.as_str().to_string();
                    if !compliance_profiles.contains(&name) {
                        compliance_profiles.push(name);
                    }
                }
            }
            Rule::ingress_decl => {
                let line = line_of(&stmt);
                let mut inner = stmt.into_inner();
                let tool = inner.next().ok_or("Missing ingress tool")?.as_str().to_string();
                let event = inner.next().ok_or("Missing ingress event")?.as_str().trim_matches('"').to_string();
                let mut actions = Vec::new();
                for a in inner {
                    let a = a.into_inner().next().ok_or("Missing route action")?;
                    let parse_advance = |p: Pair<Rule>, tolerant: bool| -> Result<RouteAction, String> {
                        let mut it = p.into_inner();
                        let from = parse_state_ref(it.next().ok_or("Missing advance source")?)?;
                        let to = it.next().map(parse_state_ref).transpose()?;
                        Ok(RouteAction::Advance { from, to, tolerant })
                    };
                    actions.push(match a.as_rule() {
                        Rule::nothing_action => RouteAction::Nothing,
                        Rule::channel_action => RouteAction::Channel(a.into_inner().next().ok_or("Missing channel")?.as_str().to_string()),
                        Rule::try_advance => parse_advance(a.into_inner().next().ok_or("Missing advance")?, true)?,
                        Rule::advance_action => parse_advance(a, false)?,
                        _ => RouteAction::Inject(parse_state_ref(a)?),
                    });
                }
                ingress.push(IngressRoute { tool, event, actions, line });
            }
            Rule::priority_decl => {
                for tier in stmt.into_inner() {
                    priority.push(tier.into_inner().map(|e| e.as_str().to_string()).collect());
                }
            }
            Rule::schedule_decl => {
                let line = line_of(&stmt);
                let mut inner = stmt.into_inner();
                let n = inner.next().ok_or("Missing schedule period")?.as_str().parse::<u64>().map_err(|e| format!("Invalid schedule period: {e}"))?;
                let unit = match inner.next().ok_or("Missing schedule unit")?.as_str() {
                    "minute" | "minutes" => 60,
                    "hour" | "hours" => 3_600,
                    _ => 86_400,
                };
                let target = parse_state_ref(inner.next().ok_or("Missing schedule target")?)?;
                schedules.push(ScheduleDecl { period_sec: n * unit, target, line });
            }
            Rule::cost_exceptions_decl => {
                let p = stmt.into_inner().next().ok_or("Missing cost exception state")?;
                cost_exceptions_to = Some(parse_state_ref(p)?);
            }
            Rule::revoke_decl => {
                let line = line_of(&stmt);
                let mut inner = stmt.into_inner();
                let state = parse_state_ref(inner.next().ok_or("Missing revocation state")?)?;
                let performer = inner.next().is_some_and(|p| p.as_rule() == Rule::revoke_performer);
                revocations.push(RevocationDecl { state, performer, line });
            }
            Rule::blind_spots_decl => {
                let line = line_of(&stmt);
                let mut capabilities = Vec::new();
                let mut proof = 0;
                for p in stmt.into_inner() {
                    match p.as_rule() {
                        Rule::string_lit => capabilities.push(p.as_str().trim_matches('"').to_string()),
                        Rule::number => proof = p.as_str().parse::<u64>().map_err(|e| format!("Invalid proof count: {e}"))?,
                        _ => {}
                    }
                }
                blind_spots = Some(BlindSpotsDecl { capabilities, proof, line });
            }
            Rule::fair_pay_decl => {
                let line = line_of(&stmt);
                let n = stmt.into_inner().next().ok_or("Missing min_hourly_usd")?.as_str();
                fair_pay = Some(FairPayDecl { min_hourly_usd: n.parse::<f64>().map_err(|e| format!("Invalid min_hourly_usd: {e}"))?, line });
            }
            Rule::stewards_decl => {
                if stewards.is_some() {
                    return Err(format!("line {}: only one @stewards declaration is allowed", line_of(&stmt)));
                }
                stewards = Some(parse_stewards(stmt)?);
            }
            Rule::deprecate_decl | Rule::migrate_decl => lifecycle.push(parse_lifecycle(stmt)?),
            Rule::niche_decl => niches.push(parse_niche(stmt)?),
            Rule::ledger_decl => ledgers.push(parse_ledger(stmt)?),
            Rule::entity_decl => entities.push(parse_entity(stmt)?),
            Rule::fsm_decl => fsms.push(parse_fsm(stmt)?),
            Rule::constitution_decl => constitutions.push(parse_constitution(stmt)?),
            Rule::probe_decl => probes.push(parse_probe(stmt)?),
            Rule::register_decl => registers.push(parse_register(stmt)?),
            Rule::controller_decl => controllers.push(parse_controller(stmt)?),
            Rule::mutate_decl => mutations.push(parse_mutate(stmt)?),
            Rule::holon_decl => holons.push(parse_holon(stmt, 1)?),
            Rule::port_wire_decl => port_wires.push(parse_port_wire(stmt)?),
            Rule::actor_decl => actors.push(parse_actor(stmt)?),
            Rule::transition_stmt => transitions.push(parse_transition(stmt)?),
            _ => {}
        }
    }

    let raw_ast = EnterpriseAst {
        name,
        ledgers,
        entities,
        fsms,
        constitutions,
        probes,
        registers,
        controllers,
        mutations,
        actors,
        transitions,
        holons,
        port_wires,
        lifecycle,
        niches,
        stewards,
        blind_spots,
        fair_pay,
        revocations,
        cost_exceptions_to,
        policy,
        schedules,
        channels,
        senses,
        priority,
        ingress,
        egress,
        decisions,
        compliance_profiles,
        line,
    };

    Ok(raw_ast.canonicalize_fractal_tree())
}

fn parse_target_ref(target_pair: Pair<Rule>) -> Result<TransitionTarget, String> {
    let actual = target_pair.into_inner().next().ok_or("Empty target_ref")?;
    match actual.as_rule() {
        Rule::actor_ref => {
            let name = actual.into_inner().next().ok_or("Missing actor ident")?.as_str().to_string();
            Ok(TransitionTarget::Actor(name))
        }
        Rule::state_ref => Ok(TransitionTarget::State(parse_state_ref(actual)?)),
        other => Err(format!("Unknown target ref rule {:?}", other)),
    }
}

fn parse_policy_entries(pair: Pair<Rule>) -> Result<Policy, String> {
    let mut out = Policy::new();
    for entry in pair.into_inner().filter(|p| p.as_rule() == Rule::policy_entry) {
        let mut parts = entry.into_inner();
        let key = parts.next().ok_or("Missing policy key")?.as_str().to_string();
        let value = parts.next().and_then(|v| v.into_inner().next()).ok_or("Missing policy value")?;
        let parsed = match value.as_rule() {
            Rule::policy_list => PolicyValue::List(value.into_inner().map(|s| s.as_str().trim_matches('"').to_string()).collect()),
            _ => PolicyValue::Number(value.as_str().parse::<f64>().map_err(|e| format!("Invalid policy value for {key}: {e}"))?),
        };
        out.insert(key, parsed);
    }
    Ok(out)
}

fn parse_stewards(pair: Pair<Rule>) -> Result<StewardsDecl, String> {
    let line = line_of(&pair);
    let mut seats = Vec::new();
    let mut quorum = 0;
    for p in pair.into_inner() {
        match p.as_rule() {
            Rule::actor_ref => seats.push(p.as_str().trim_start_matches('*').trim().to_string()),
            Rule::number => quorum = p.as_str().parse::<u32>().map_err(|e| format!("Invalid quorum: {e}"))?,
            _ => {}
        }
    }
    Ok(StewardsDecl { seats, quorum, line })
}

fn parse_niche(pair: Pair<Rule>) -> Result<NicheDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner.next().ok_or("Missing niche name")?.as_str().to_string();
    let source = parse_state_ref(inner.next().ok_or("Missing niche source state")?)?;
    let mut objectives = Vec::new();
    let mut variants = Vec::new();
    let (mut capacity, mut runway_days) = (None, None);
    let mut policy = Policy::new();
    for p in inner {
        match p.as_rule() {
            Rule::niche_policy => policy.extend(parse_policy_entries(p)?),
            Rule::niche_capacity => {
                let n = p.into_inner().next().ok_or("Missing capacity")?.as_str();
                capacity = Some(n.parse::<u32>().map_err(|e| format!("Invalid niche capacity: {e}"))?);
            }
            Rule::niche_runway => {
                let n = p.into_inner().next().ok_or("Missing runway")?.as_str();
                runway_days = Some(n.parse::<u64>().map_err(|e| format!("Invalid niche runway: {e}"))?);
            }
            Rule::objectives_field => {
                for obj in p.into_inner() {
                    let mut parts = obj.into_inner();
                    let dir = match parts.next().ok_or("Missing objective direction")?.as_str() {
                        "maximize" => ObjectiveDirection::Maximize,
                        _ => ObjectiveDirection::Minimize,
                    };
                    let metric = match parts.next().ok_or("Missing objective metric")?.as_str() {
                        "pass_rate" => ObjectiveMetric::PassRate,
                        "latency" => ObjectiveMetric::Latency,
                        _ => ObjectiveMetric::Cost,
                    };
                    objectives.push((dir, metric));
                }
            }
            Rule::variant_field => {
                let vline = line_of(&p);
                let mut parts = p.into_inner();
                let vname = parts.next().ok_or("Missing variant name")?.as_str().to_string();
                let target = parse_target_ref(parts.next().ok_or("Missing variant target")?)?;
                let weight = parts
                    .next()
                    .ok_or("Missing variant weight")?
                    .as_str()
                    .parse::<u32>()
                    .map_err(|e| format!("Invalid variant weight: {e}"))?;
                let parent = parts.next().map(|p| p.as_str().to_string());
                variants.push(VariantDecl { name: vname, target, weight, parent, line: vline });
            }
            _ => {}
        }
    }
    Ok(NicheDecl { name, source, objectives, variants, capacity, runway_days, policy, line })
}

fn parse_lifecycle(pair: Pair<Rule>) -> Result<LifecycleDecl, String> {
    let line = line_of(&pair);
    let rule = pair.as_rule();
    let mut inner = pair.into_inner();
    match rule {
        Rule::deprecate_decl => {
            let entity = inner.next().ok_or("Missing entity in !deprecate")?.as_str().to_string();
            Ok(LifecycleDecl::Deprecate { entity, line })
        }
        _ => {
            let from = parse_state_ref(inner.next().ok_or("Missing source state in !migrate")?)?;
            let to = parse_state_ref(inner.next().ok_or("Missing target state in !migrate")?)?;
            Ok(LifecycleDecl::Migrate { from, to, line })
        }
    }
}

fn parse_ledger(pair: Pair<Rule>) -> Result<LedgerDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing ledger name")?
        .as_str()
        .to_string();
    let unit = inner
        .next()
        .ok_or("Missing ledger unit")?
        .as_str()
        .to_string();
    let init_str = inner.next().ok_or("Missing ledger init")?.as_str();
    let floor_str = inner.next().ok_or("Missing ledger floor")?.as_str();

    let init = init_str
        .parse::<i128>()
        .map_err(|e| format!("Invalid ledger init at line {}: {}", line, e))?;
    let floor = floor_str
        .parse::<i128>()
        .map_err(|e| format!("Invalid ledger floor at line {}: {}", line, e))?;

    let mut burn_rate_daily = 0.0;
    let mut role = None;
    for p in inner {
        match p.as_rule() {
            Rule::ledger_role => role = Some(LedgerRole::parse(p.as_str()).ok_or("Invalid ledger role")?),
            _ => burn_rate_daily = p.as_str().parse::<f64>().unwrap_or(0.0),
        }
    }

    Ok(LedgerDecl {
        name,
        unit,
        init,
        floor,
        burn_rate_daily,
        role,
        line,
    })
}

fn parse_entity(pair: Pair<Rule>) -> Result<EntityDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing entity name")?
        .as_str()
        .to_string();

    let mut fields = Vec::new();
    let mut field_tags = std::collections::BTreeMap::new();
    for field_pair in inner {
        if field_pair.as_rule() == Rule::field_decl {
            let mut f_inner = field_pair.into_inner();
            let fname = f_inner
                .next()
                .ok_or("Missing field name")?
                .as_str()
                .to_string();
            let ftype = f_inner
                .next()
                .ok_or("Missing field type")?
                .as_str()
                .to_string();
            let tags: Vec<String> = f_inner
                .filter(|p| p.as_rule() == Rule::field_tag)
                .filter_map(|p| p.into_inner().next().map(|id| id.as_str().to_string()))
                .collect();
            if !tags.is_empty() {
                field_tags.insert(fname.clone(), tags);
            }
            fields.push((fname, ftype));
        }
    }

    Ok(EntityDecl { name, fields, field_tags, line })
}

fn parse_fsm(pair: Pair<Rule>) -> Result<FsmDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let entity = inner
        .next()
        .ok_or("Missing FSM entity")?
        .as_str()
        .to_string();
    let state_list_pair = inner.next().ok_or("Missing FSM state list")?;
    let mut states = Vec::new();
    for st in state_list_pair.into_inner() {
        if st.as_rule() == Rule::ident {
            states.push(st.as_str().to_string());
        }
    }

    let mut start = 0;
    let mut ends = Vec::new();
    for p in inner {
        match p.as_rule() {
            Rule::fsm_start => {
                start = p.into_inner().next().map(|n| n.as_str().parse::<u64>()).transpose().map_err(|e| format!("Invalid fsm start: {e}"))?.unwrap_or(0);
            }
            Rule::fsm_end => ends.extend(p.into_inner().map(|s| s.as_str().to_string())),
            _ => {}
        }
    }
    Ok(FsmDecl {
        entity,
        states,
        start,
        ends,
        line,
    })
}

fn parse_constitution(pair: Pair<Rule>) -> Result<ConstitutionDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing constitution name")?
        .as_str()
        .to_string();
    let invariant_ledger = inner
        .next()
        .ok_or("Missing invariant ledger")?
        .as_str()
        .to_string();
    let floor_str = inner.next().ok_or("Missing invariant floor")?.as_str();
    let invariant_floor = floor_str
        .parse::<i128>()
        .map_err(|e| format!("Invalid constitution floor at line {}: {}", line, e))?;

    let actor_a = inner
        .next()
        .ok_or("Missing audit_sep actor A")?
        .as_str()
        .to_string();
    let actor_b = inner
        .next()
        .ok_or("Missing audit_sep actor B")?
        .as_str()
        .to_string();

    Ok(ConstitutionDecl {
        name,
        invariant_ledger,
        invariant_floor,
        audit_sep_actor_a: actor_a,
        audit_sep_actor_b: actor_b,
        line,
    })
}

fn parse_probe(pair: Pair<Rule>) -> Result<ProbeDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing probe name")?
        .as_str()
        .to_string();
    let src_pair = inner.next().ok_or("Missing probe source")?;
    let source = match src_pair.as_rule() {
        Rule::ledger_ref => {
            let l_name = src_pair
                .into_inner()
                .next()
                .ok_or("Missing ledger ref ident")?
                .as_str()
                .to_string();
            ProbeSource::Ledger(l_name)
        }
        Rule::actor_ref => {
            let a_name = src_pair
                .into_inner()
                .next()
                .ok_or("Missing actor ref ident")?
                .as_str()
                .to_string();
            ProbeSource::Actor(a_name)
        }
        Rule::state_ref => {
            let mut s_inner = src_pair.into_inner();
            let entity = s_inner.next().ok_or("Missing entity ident")?.as_str();
            let state = s_inner.next().ok_or("Missing state ident")?.as_str();
            ProbeSource::Queue(format!("#{}<{}>", entity, state))
        }
        Rule::reg_ref => {
            let r_name = src_pair
                .into_inner()
                .next()
                .ok_or("Missing reg ident")?
                .as_str()
                .to_string();
            ProbeSource::Register(r_name)
        }
        _ => return Err(format!("Unknown probe source at line {}", line)),
    };

    let mut target = None;
    let mut window_sec = None;

    for opt_pair in inner {
        if opt_pair.as_rule() == Rule::number {
            // target or window
            let val = opt_pair
                .as_str()
                .parse::<f64>()
                .map_err(|e| format!("Invalid probe number: {}", e))?;
            if target.is_none() {
                target = Some(val);
            } else {
                window_sec = Some(val);
            }
        }
    }

    Ok(ProbeDecl {
        name,
        source,
        target,
        window_sec,
        line,
    })
}

fn parse_register(pair: Pair<Rule>) -> Result<RegisterDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing register name")?
        .as_str()
        .to_string();
    let unit = inner
        .next()
        .ok_or("Missing register unit")?
        .as_str()
        .to_string();
    let init_str = inner.next().ok_or("Missing register init")?.as_str();
    let min_str = inner.next().ok_or("Missing register min")?.as_str();
    let max_str = inner.next().ok_or("Missing register max")?.as_str();

    let init = init_str
        .parse::<i128>()
        .map_err(|e| format!("Invalid register init: {}", e))?;
    let min = min_str
        .parse::<i128>()
        .map_err(|e| format!("Invalid register min: {}", e))?;
    let max = max_str
        .parse::<i128>()
        .map_err(|e| format!("Invalid register max: {}", e))?;

    Ok(RegisterDecl {
        name,
        unit,
        init,
        min,
        max,
        line,
    })
}

fn parse_controller(pair: Pair<Rule>) -> Result<ControllerDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing controller name")?
        .as_str()
        .to_string();
    let ctrl_kind = inner.next().ok_or("Missing controller kind")?.as_str();
    let tick_str = inner.next().ok_or("Missing tick_sec")?.as_str();
    let tick_sec = tick_str
        .parse::<f64>()
        .map_err(|e| format!("Invalid tick_sec: {}", e))?;
    let reads_probe = inner
        .next()
        .ok_or("Missing reads probe")?
        .as_str()
        .to_string();
    let writes_register = inner
        .next()
        .ok_or("Missing writes register")?
        .as_str()
        .to_string();

    let algo = match ctrl_kind {
        "PID" => {
            let pid_pair = inner.next().ok_or("Missing pid_gains")?;
            let mut p_inner = pid_pair.into_inner();
            let kp = p_inner
                .next()
                .ok_or("Missing kp")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            let ki = p_inner
                .next()
                .ok_or("Missing ki")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            let kd = p_inner
                .next()
                .ok_or("Missing kd")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            ControlAlgorithm::Pid { kp, ki, kd }
        }
        "Kelly" => {
            let kelly_pair = inner.next().ok_or("Missing kelly_param")?;
            let frac_str = kelly_pair
                .into_inner()
                .next()
                .ok_or("Missing fraction")?
                .as_str();
            let fraction = frac_str.parse::<f64>().map_err(|e| e.to_string())?;
            ControlAlgorithm::FractionalKelly { fraction }
        }
        "AIMD" => {
            let aimd_pair = inner.next().ok_or("Missing aimd_param")?;
            let mut a_inner = aimd_pair.into_inner();
            let step = a_inner
                .next()
                .ok_or("Missing step")?
                .as_str()
                .parse::<i64>()
                .map_err(|e| e.to_string())?;
            let backoff = a_inner
                .next()
                .ok_or("Missing backoff")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            let threshold = a_inner
                .next()
                .ok_or("Missing threshold")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            ControlAlgorithm::Aimd {
                additive_step: step,
                multiplicative_factor: backoff,
                threshold,
            }
        }
        "BangBang" => {
            let bb_pair = inner.next().ok_or("Missing bangbang_param")?;
            let mut bb_inner = bb_pair.into_inner();
            let low = bb_inner
                .next()
                .ok_or("Missing low")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            let high = bb_inner
                .next()
                .ok_or("Missing high")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            let on = bb_inner
                .next()
                .ok_or("Missing on")?
                .as_str()
                .parse::<i64>()
                .map_err(|e| e.to_string())?;
            let off = bb_inner
                .next()
                .ok_or("Missing off")?
                .as_str()
                .parse::<i64>()
                .map_err(|e| e.to_string())?;
            ControlAlgorithm::BangBang {
                low_threshold: low,
                high_threshold: high,
                on_value: on,
                off_value: off,
            }
        }
        "CPPI" => {
            let cppi_pair = inner.next().ok_or("Missing cppi_param")?;
            let mut c_inner = cppi_pair.into_inner();
            let mult = c_inner
                .next()
                .ok_or("Missing multiplier")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            let floor_f = c_inner
                .next()
                .ok_or("Missing floor_fraction")?
                .as_str()
                .parse::<f64>()
                .map_err(|e| e.to_string())?;
            ControlAlgorithm::Cppi {
                multiplier: mult,
                floor_fraction: floor_f,
            }
        }
        other => {
            return Err(format!(
                "Unknown controller kind '{}' at line {}",
                other, line
            ))
        }
    };

    Ok(ControllerDecl {
        name,
        tick_sec,
        reads_probe,
        writes_register,
        algo,
        line,
    })
}

fn parse_mutate(pair: Pair<Rule>) -> Result<MutateDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing mutate name")?
        .as_str()
        .to_string();
    let schedule_str = inner.next().ok_or("Missing schedule_sec")?.as_str();
    let schedule_sec = schedule_str.parse::<f64>().map_err(|e| e.to_string())?;
    let runs_str = inner.next().ok_or("Missing sim_runs")?.as_str();
    let sim_runs = runs_str.parse::<usize>().map_err(|e| e.to_string())?;
    let gain_str = inner.next().ok_or("Missing min_pareto_gain_pct")?.as_str();
    let min_pareto_gain_pct = gain_str.parse::<f64>().map_err(|e| e.to_string())?;

    let targets_pair = inner.next().ok_or("Missing targets list")?;
    let mut targets = Vec::new();
    for t in targets_pair.into_inner() {
        if t.as_rule() == Rule::target_path {
            targets.push(t.as_str().to_string());
        }
    }

    let forbids_pair = inner.next().ok_or("Missing forbids list")?;
    let mut forbids = Vec::new();
    for f in forbids_pair.into_inner() {
        if f.as_rule() == Rule::target_path {
            forbids.push(f.as_str().to_string());
        }
    }

    let shocks_pair = inner.next().ok_or("Missing shocks list")?;
    let mut shocks = Vec::new();
    for s in shocks_pair.into_inner() {
        if s.as_rule() == Rule::string_lit {
            let raw = s.as_str();
            shocks.push(raw[1..raw.len() - 1].to_string());
        }
    }

    Ok(MutateDecl {
        name,
        engine: "MAP_Elites".to_string(),
        schedule_sec,
        sim_runs,
        min_pareto_gain_pct,
        targets,
        forbids,
        shocks,
        line,
    })
}

fn parse_holon(pair: Pair<Rule>, depth: usize) -> Result<HolonDecl, String> {
    if depth > MAX_HOLON_DEPTH {
        return Err(format!(
            "Holon nesting depth ({}) exceeds maximum allowed depth ({})",
            depth, MAX_HOLON_DEPTH
        ));
    }
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let name = inner
        .next()
        .ok_or("Missing holon name")?
        .as_str()
        .to_string();

    let in_ports_pair = inner.next().ok_or("Missing holon in ports")?;
    let mut in_ports = Vec::new();
    for p in in_ports_pair.into_inner() {
        if p.as_rule() == Rule::state_ref {
            in_ports.push(parse_state_ref(p)?);
        }
    }

    let out_ports_pair = inner.next().ok_or("Missing holon out ports")?;
    let mut out_ports = Vec::new();
    for p in out_ports_pair.into_inner() {
        if p.as_rule() == Rule::state_ref {
            out_ports.push(parse_state_ref(p)?);
        }
    }

    let mut actors = Vec::new();
    let mut transitions = Vec::new();
    let mut holons = Vec::new();
    let mut port_wires = Vec::new();
    let mut ledgers = Vec::new();
    let mut entities = Vec::new();
    let mut fsms = Vec::new();
    let mut constitutions = Vec::new();
    let mut probes = Vec::new();
    let mut registers = Vec::new();
    let mut controllers = Vec::new();
    let mut mutations = Vec::new();

    for stmt in inner {
        match stmt.as_rule() {
            Rule::ledger_decl => ledgers.push(parse_ledger(stmt)?),
            Rule::entity_decl => entities.push(parse_entity(stmt)?),
            Rule::fsm_decl => fsms.push(parse_fsm(stmt)?),
            Rule::constitution_decl => constitutions.push(parse_constitution(stmt)?),
            Rule::probe_decl => probes.push(parse_probe(stmt)?),
            Rule::register_decl => registers.push(parse_register(stmt)?),
            Rule::controller_decl => controllers.push(parse_controller(stmt)?),
            Rule::mutate_decl => mutations.push(parse_mutate(stmt)?),
            Rule::holon_decl => holons.push(parse_holon(stmt, depth + 1)?),
            Rule::port_wire_decl => port_wires.push(parse_port_wire(stmt)?),
            Rule::actor_decl => actors.push(parse_actor(stmt)?),
            Rule::transition_stmt => transitions.push(parse_transition(stmt)?),
            Rule::deprecate_decl
            | Rule::migrate_decl
            | Rule::niche_decl
            | Rule::stewards_decl
            | Rule::revoke_decl
            | Rule::cost_exceptions_decl
            | Rule::policy_decl
            | Rule::schedule_decl
            | Rule::channel_decl
            | Rule::sense_decl
            | Rule::priority_decl
            | Rule::ingress_decl
            | Rule::egress_decl
            | Rule::decision_decl
            | Rule::compliance_decl
            | Rule::blind_spots_decl
            | Rule::fair_pay_decl => {
                return Err(format!(
                    "line {}: !deprecate, !migrate, @niche and @stewards are enterprise-level declarations, not allowed inside @holon",
                    line_of(&stmt)
                ));
            }
            _ => {}
        }
    }

    Ok(HolonDecl {
        name,
        in_ports,
        out_ports,
        ledgers,
        entities,
        fsms,
        constitutions,
        probes,
        registers,
        controllers,
        mutations,
        actors,
        transitions,
        holons,
        port_wires,
        line,
    })
}

fn parse_port_wire(pair: Pair<Rule>) -> Result<PortWireDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let from_raw = inner.next().ok_or("Missing from endpoint")?.as_str();
    let to_raw = inner.next().ok_or("Missing to endpoint")?.as_str();

    let from_holon = from_raw
        .strip_suffix(".out")
        .ok_or_else(|| {
            format!(
                "Port wire source '@{}' must end with '.out' (line {})",
                from_raw, line
            )
        })?
        .replace('.', "_");

    let to_holon = to_raw
        .strip_suffix(".in")
        .ok_or_else(|| {
            format!(
                "Port wire destination '@{}' must end with '.in' (line {})",
                to_raw, line
            )
        })?
        .replace('.', "_");

    Ok(PortWireDecl {
        from_holon,
        to_holon,
        line,
    })
}

fn parse_actor(pair: Pair<Rule>) -> Result<ActorDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let kind_str = inner.next().ok_or("Missing actor kind")?.as_str();
    let kind = match kind_str {
        "*ai" => ActorKind::Ai,
        "*human" => ActorKind::Human,
        "*machine" => ActorKind::Machine,
        _ => {
            return Err(format!(
                "Unknown actor kind '{}' at line {}",
                kind_str, line
            ))
        }
    };
    let name = inner
        .next()
        .ok_or("Missing actor name")?
        .as_str()
        .to_string();

    let mut driver = String::new();
    let mut headcount = 1u64;
    let mut wage_daily = 0u64;
    let mut level = None;
    let mut shifts = 1u8;
    let mut dist = None;
    let mut allow_tools = Vec::new();
    let mut deny_tools = Vec::new();
    let mut workspace = None;
    let mut persistence = false;
    let mut spend_cap = None;
    let mut accounts = Vec::new();
    let mut contract = None;
    let mut skills = Vec::new();
    let mut team = None;
    let mut reports_to = None;
    let mut scope = Vec::new();
    let mut evolution = None;
    let mut scale_policy = None;

    for item in inner {
        match item.as_rule() {
            Rule::driver_field => {
                let inner_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing driver string")?
                    .as_str();
                driver = inner_str[1..inner_str.len() - 1].to_string();
            }
            Rule::headcount_field => {
                let num_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing headcount number")?
                    .as_str();
                headcount = num_str.parse::<u64>().map_err(|e| {
                    format!("Invalid headcount '{}' at line {}: {}", num_str, line, e)
                })?;
            }
            Rule::wage_field => {
                let num_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing wage_daily number")?
                    .as_str();
                wage_daily = num_str.parse::<u64>().map_err(|e| {
                    format!("Invalid wage_daily '{}' at line {}: {}", num_str, line, e)
                })?;
            }
            Rule::level_field => {
                let val_pair = item.into_inner().next().ok_or("Missing level value")?;
                let val_str = val_pair.as_str();
                let clean = if val_str.starts_with('"') && val_str.ends_with('"') {
                    val_str[1..val_str.len() - 1].to_string()
                } else {
                    val_str.to_string()
                };
                level = Some(clean);
            }
            Rule::shifts_field => {
                let num_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing shifts number")?
                    .as_str();
                shifts = num_str
                    .parse::<u8>()
                    .map_err(|e| format!("Invalid shifts '{}' at line {}: {}", num_str, line, e))?;
            }
            Rule::workspace_field => {
                let inner_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing workspace string")?
                    .as_str();
                workspace = Some(inner_str[1..inner_str.len() - 1].to_string());
            }
            Rule::persistence_field => {
                let val_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing persistence value")?
                    .as_str()
                    .trim_matches('"')
                    .to_lowercase();
                persistence = val_str == "durable" || val_str == "true" || val_str == "persistent";
            }
            Rule::allow_tools_field => {
                for list_pair in item.into_inner() {
                    for s in list_pair.into_inner() {
                        if s.as_rule() == Rule::string_lit {
                            let raw = s.as_str();
                            allow_tools.push(raw[1..raw.len() - 1].to_string());
                        }
                    }
                }
            }
            Rule::deny_tools_field => {
                for list_pair in item.into_inner() {
                    for s in list_pair.into_inner() {
                        if s.as_rule() == Rule::string_lit {
                            let raw = s.as_str();
                            deny_tools.push(raw[1..raw.len() - 1].to_string());
                        }
                    }
                }
            }
            Rule::spend_cap_field => {
                let mut field_inner = item.into_inner();
                let ledger_pair = field_inner.next().ok_or("Missing spend_cap ledger")?;
                let ledger_name = ledger_pair.as_str().trim_start_matches('$').to_string();
                let cap_str = field_inner.next().ok_or("Missing spend_cap amount")?.as_str();
                let cap = cap_str
                    .parse::<i128>()
                    .or_else(|_| cap_str.parse::<f64>().map(|v| v as i128))
                    .map_err(|e| {
                        format!("Invalid spend_cap amount '{}' at line {}: {}", cap_str, line, e)
                    })?;
                spend_cap = Some((ledger_name, cap));
            }
            Rule::accounts_field => {
                for list_pair in item.into_inner() {
                    for s in list_pair.into_inner() {
                        if s.as_rule() == Rule::string_lit {
                            let raw = s.as_str();
                            accounts.push(raw[1..raw.len() - 1].to_string());
                        }
                    }
                }
            }
            Rule::contract_field => {
                let inner_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing contract string")?
                    .as_str();
                contract = Some(inner_str[1..inner_str.len() - 1].to_string());
            }
            Rule::skills_field => {
                for list_pair in item.into_inner() {
                    for s in list_pair.into_inner() {
                        if s.as_rule() == Rule::string_lit {
                            let raw = s.as_str();
                            skills.push(raw[1..raw.len() - 1].to_string());
                        }
                    }
                }
            }
            Rule::team_field => {
                let inner_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing team string")?
                    .as_str();
                team = Some(inner_str[1..inner_str.len() - 1].to_string());
            }
            Rule::reports_to_field => {
                let inner_str = item
                    .into_inner()
                    .next()
                    .ok_or("Missing reports_to identifier")?
                    .as_str();
                reports_to = Some(inner_str.trim_start_matches('*').to_string());
            }
            Rule::scope_field => {
                for list_pair in item.into_inner() {
                    for s in list_pair.into_inner() {
                        if s.as_rule() == Rule::string_lit {
                            let raw = s.as_str();
                            scope.push(raw[1..raw.len() - 1].to_string());
                        }
                    }
                }
            }
            Rule::evolution_field => {
                let mut promote_to = None;
                let mut pass_rate_threshold = None;
                let mut min_completed_tasks = None;
                let mut skill_synthesis = false;
                let mut strategy = None;

                for sub in item.into_inner() {
                    match sub.as_rule() {
                        Rule::promote_to_subfield => {
                            let id_str = sub.into_inner().next().ok_or("Missing promote_to target")?.as_str();
                            promote_to = Some(id_str.trim_start_matches('*').to_string());
                        }
                        Rule::pass_rate_subfield => {
                            let n_str = sub.into_inner().next().ok_or("Missing pass_rate_threshold")?.as_str();
                            pass_rate_threshold = Some(n_str.parse::<f64>().map_err(|e| format!("Invalid pass_rate_threshold: {}", e))?);
                        }
                        Rule::min_tasks_subfield => {
                            let n_str = sub.into_inner().next().ok_or("Missing min_completed_tasks")?.as_str();
                            min_completed_tasks = Some(n_str.parse::<u64>().map_err(|e| format!("Invalid min_completed_tasks: {}", e))?);
                        }
                        Rule::skill_synthesis_subfield => {
                            let b_str = sub.into_inner().next().ok_or("Missing skill_synthesis")?.as_str();
                            skill_synthesis = b_str == "true";
                        }
                        Rule::strategy_subfield => {
                            let s_str = sub.into_inner().next().ok_or("Missing strategy")?.as_str();
                            strategy = Some(s_str[1..s_str.len() - 1].to_string());
                        }
                        _ => {}
                    }
                }
                evolution = Some(edl_ast::ActorEvolutionDecl {
                    promote_to,
                    pass_rate_threshold,
                    min_completed_tasks,
                    skill_synthesis,
                    strategy,
                });
            }
            Rule::scale_field => {
                let mut min_workers = 0u32;
                let mut max_workers = 1u32;
                let mut target_batch_size = 2.0f64;
                let mut scale_up_step = 1u32;
                let mut cooldown_sec = 180.0f64;
                let mut signal = None;
                let mut max_spend_rate_hourly_usd = None;

                for sub in item.into_inner() {
                    match sub.as_rule() {
                        Rule::min_workers_subfield => {
                            let n_str = sub.into_inner().next().ok_or("Missing min workers number")?.as_str();
                            min_workers = n_str.parse::<u32>().map_err(|e| format!("Invalid min: {}", e))?;
                        }
                        Rule::max_workers_subfield => {
                            let n_str = sub.into_inner().next().ok_or("Missing max workers number")?.as_str();
                            max_workers = n_str.parse::<u32>().map_err(|e| format!("Invalid max: {}", e))?;
                        }
                        Rule::driver_subfield => {
                            let inner_pair = sub.into_inner().next().ok_or("Missing driver value")?;
                            if inner_pair.as_rule() == Rule::scale_driver_call {
                                let mut call_inner = inner_pair.into_inner();
                                let fn_name = call_inner.next().ok_or("Missing driver function name")?.as_str();
                                let arg_str = call_inner.next().map(|p| p.as_str().trim_matches('"')).unwrap_or("");
                                match fn_name {
                                    "QueueDepth" => signal = Some(edl_ast::ScalingSignalDecl::QueueDepth(arg_str.to_string())),
                                    "PendingReviews" => signal = Some(edl_ast::ScalingSignalDecl::PendingReviews(arg_str.to_string())),
                                    "IncidentAlerts" => signal = Some(edl_ast::ScalingSignalDecl::IncidentAlerts(arg_str.to_string())),
                                    "ArrivalRate" => {
                                        let lat = arg_str.parse::<f64>().unwrap_or(60.0);
                                        signal = Some(edl_ast::ScalingSignalDecl::ArrivalRate { target_latency_sec: lat });
                                    }
                                    "Fixed" => {
                                        let n = arg_str.parse::<u32>().unwrap_or(1);
                                        signal = Some(edl_ast::ScalingSignalDecl::Fixed(n));
                                    }
                                    _ => signal = Some(edl_ast::ScalingSignalDecl::QueueDepth(arg_str.to_string())),
                                }
                            } else {
                                let s = inner_pair.as_str().trim_matches('"');
                                signal = Some(edl_ast::ScalingSignalDecl::QueueDepth(s.to_string()));
                            }
                        }
                        Rule::target_batch_subfield => {
                            let n_str = sub.into_inner().next().ok_or("Missing target_queue_per_worker")?.as_str();
                            target_batch_size = n_str.parse::<f64>().map_err(|e| format!("Invalid target_queue_per_worker: {}", e))?;
                        }
                        Rule::scale_step_subfield => {
                            let n_str = sub.into_inner().next().ok_or("Missing scale_up_step")?.as_str();
                            scale_up_step = n_str.parse::<u32>().map_err(|e| format!("Invalid scale_up_step: {}", e))?;
                        }
                        Rule::cooldown_subfield => {
                            let n_str = sub.into_inner().next().ok_or("Missing cooldown_sec")?.as_str();
                            cooldown_sec = n_str.parse::<f64>().map_err(|e| format!("Invalid cooldown_sec: {}", e))?;
                        }
                        Rule::max_spend_rate_subfield => {
                            let n_str = sub.into_inner().next().ok_or("Missing max_cost_rate_usd_hr")?.as_str();
                            max_spend_rate_hourly_usd = Some(n_str.parse::<f64>().map_err(|e| format!("Invalid max_cost_rate_usd_hr: {}", e))?);
                        }
                        _ => {}
                    }
                }

                scale_policy = Some(edl_ast::RoleScalePolicy {
                    min_workers,
                    max_workers,
                    target_batch_size,
                    scale_up_step,
                    cooldown_sec,
                    signal,
                    max_spend_rate_hourly_usd,
                });
            }
            Rule::dist_block => {
                dist = Some(parse_dist_block(item)?);
            }
            _ => {}
        }
    }

    let dist =
        dist.ok_or_else(|| format!("Missing dist block in actor '{}' at line {}", name, line))?;
    Ok(ActorDecl {
        name,
        kind,
        driver,
        headcount,
        wage_daily,
        level,
        shifts,
        dist,
        line,
        allow_tools,
        deny_tools,
        workspace,
        persistence,
        spend_cap,
        accounts,
        contract,
        skills,
        team,
        scope,
        reports_to,
        evolution,
        scale_policy,
    })
}

fn parse_dist_block(pair: Pair<Rule>) -> Result<DistBlock, String> {
    let mut inner = pair.into_inner();
    let latency_pair = inner.next().ok_or("Missing latency dist")?;
    let pass_pair = inner.next().ok_or("Missing pass dist")?;
    let cost_pair = inner.next().ok_or("Missing cost dist")?;

    let latency = parse_prob_dist(latency_pair)?;
    let pass = parse_prob_dist(pass_pair)?;
    let cost = parse_prob_dist(cost_pair)?;

    Ok(DistBlock {
        latency,
        pass,
        cost,
    })
}

fn parse_prob_dist(pair: Pair<Rule>) -> Result<DistSpec, String> {
    let mut inner = pair.into_inner();
    let name = inner.next().ok_or("Missing dist name")?.as_str();
    let p1 = inner
        .next()
        .ok_or("Missing dist param 1")?
        .as_str()
        .parse::<f64>()
        .map_err(|e| e.to_string())?;
    let p2 = inner
        .next()
        .ok_or("Missing dist param 2")?
        .as_str()
        .parse::<f64>()
        .map_err(|e| e.to_string())?;

    match name {
        "LogNormal" => Ok(DistSpec::LogNormal { mu: p1, sigma: p2 }),
        "Beta" => Ok(DistSpec::Beta {
            alpha: p1,
            beta: p2,
        }),
        "Gamma" => Ok(DistSpec::Gamma {
            shape: p1,
            scale: p2,
        }),
        other => Err(format!("Unknown distribution '{}'", other)),
    }
}

fn parse_state_ref(pair: Pair<Rule>) -> Result<StateRef, String> {
    let mut inner = pair.into_inner();
    let entity = inner
        .next()
        .ok_or("Missing entity in state_ref")?
        .as_str()
        .to_string();
    let state = inner
        .next()
        .ok_or("Missing state in state_ref")?
        .as_str()
        .to_string();
    Ok(StateRef { entity, state })
}

fn parse_param_expr(pair: Pair<Rule>) -> Result<ParamValue, String> {
    let mut inner = pair.into_inner();
    let first = inner.next().ok_or("Empty param_expr")?;
    match first.as_rule() {
        Rule::complement_expr => {
            let mut c_inner = first.into_inner();
            let base_str = c_inner.next().ok_or("Missing complement base")?.as_str();
            let base = base_str.parse::<i128>().map_err(|e| e.to_string())?;
            let reg_pair = c_inner.next().ok_or("Missing complement reg")?;
            let reg = reg_pair
                .into_inner()
                .next()
                .ok_or("Missing reg name")?
                .as_str()
                .to_string();
            Ok(ParamValue::Complement { base, reg })
        }
        Rule::reg_ref => {
            let reg = first
                .into_inner()
                .next()
                .ok_or("Missing reg name")?
                .as_str()
                .to_string();
            Ok(ParamValue::Register(reg))
        }
        Rule::number => {
            let val = first.as_str().parse::<i128>().map_err(|e| e.to_string())?;
            Ok(ParamValue::Fixed(val))
        }
        _ => Err(format!(
            "Unexpected rule in param_expr: {:?}",
            first.as_rule()
        )),
    }
}

fn parse_transition(pair: Pair<Rule>) -> Result<TransitionDecl, String> {
    let line = line_of(&pair);
    let mut inner = pair.into_inner();
    let source_pair = inner.next().ok_or("Missing transition source")?;
    let source = parse_state_ref(source_pair)?;

    let target = parse_target_ref(inner.next().ok_or("Missing transition target")?)?;

    let mut spends = Vec::new();
    let mut guards = Vec::new();
    let mut ok_target = None;
    let mut err_target = None;
    let mut settles = Vec::new();
    let mut inhibitors = Vec::new();
    let mut when_branches = Vec::new();
    let mut task = None;

    for clause in inner {
        if clause.as_rule() == Rule::transition_clause {
            for c in clause.into_inner() {
                let c_line = line_of(&c);
                match c.as_rule() {
                    Rule::spend_clause => {
                        let mut s_inner = c.into_inner();
                        let l_ref = s_inner.next().ok_or("Missing spend ledger")?;
                        let ledger = l_ref
                            .into_inner()
                            .next()
                            .ok_or("Missing spend ledger ident")?
                            .as_str()
                            .to_string();
                        let p_expr = s_inner.next().ok_or("Missing spend param expr")?;
                        let amount = parse_param_expr(p_expr)?;
                        spends.push(SpendClause {
                            ledger,
                            amount,
                            line: c_line,
                        });
                    }
                    Rule::guard_clause => {
                        let mut g_inner = c.into_inner();
                        let constitution = g_inner
                            .next()
                            .ok_or("Missing guard constitution")?
                            .as_str()
                            .to_string();
                        let invariant_ident = g_inner
                            .next()
                            .ok_or("Missing guard invariant")?
                            .as_str()
                            .to_string();
                        guards.push(GuardClause {
                            constitution,
                            invariant_ident,
                            line: c_line,
                        });
                    }
                    Rule::ok_clause => {
                        let st = c.into_inner().next().ok_or("Missing ok state")?;
                        ok_target = Some(parse_state_ref(st)?);
                    }
                    Rule::err_clause => {
                        let st = c.into_inner().next().ok_or("Missing err state")?;
                        err_target = Some(parse_state_ref(st)?);
                    }
                    Rule::settle_clause => {
                        let mut st_inner = c.into_inner();
                        let verb_str = st_inner.next().ok_or("Missing settle verb")?.as_str();
                        let kind = match verb_str {
                            "settle_net:" => SettleKind::SettleNet,
                            "refill_cmp:" => SettleKind::RefillCmp,
                            "settle:" => SettleKind::Settle,
                            "refill:" => SettleKind::Refill,
                            _ => SettleKind::Settle,
                        };
                        let from_pair = st_inner.next().ok_or("Missing from ledger")?;
                        let from_ledger = from_pair
                            .into_inner()
                            .next()
                            .ok_or("Missing from ledger ident")?
                            .as_str()
                            .to_string();
                        let to_pair = st_inner.next().ok_or("Missing to ledger")?;
                        let to_ledger = to_pair
                            .into_inner()
                            .next()
                            .ok_or("Missing to ledger ident")?
                            .as_str()
                            .to_string();
                        let amt_pair = st_inner.next().ok_or("Missing settle amount")?;
                        let amount = parse_param_expr(amt_pair)?;
                        settles.push(SettleClause {
                            kind,
                            from_ledger,
                            to_ledger,
                            amount,
                            line: c_line,
                        });
                    }
                    Rule::inhibitor_clause => {
                        let st = c.into_inner().next().ok_or("Missing inhibitor state")?;
                        inhibitors.push(parse_state_ref(st)?);
                    }
                    Rule::when_clause => {
                        for branch_pair in c.into_inner() {
                            if branch_pair.as_rule() == Rule::when_branch {
                                let b_line = line_of(&branch_pair);
                                let mut b_inner = branch_pair.into_inner();
                                let cond_pair = b_inner.next().ok_or("Missing when condition")?;
                                let mut cond_inner = cond_pair.into_inner();
                                let l_ref =
                                    cond_inner.next().ok_or("Missing when condition ledger")?;
                                let condition_ledger = l_ref
                                    .into_inner()
                                    .next()
                                    .ok_or("Missing ledger ident")?
                                    .as_str()
                                    .to_string();
                                let op_str =
                                    cond_inner.next().ok_or("Missing comparison op")?.as_str();
                                let op = match op_str {
                                    ">" => ComparisonOp::Gt,
                                    ">=" => ComparisonOp::Gte,
                                    "<" => ComparisonOp::Lt,
                                    "<=" => ComparisonOp::Lte,
                                    "==" => ComparisonOp::Eq,
                                    "!=" => ComparisonOp::Neq,
                                    _ => {
                                        return Err(format!(
                                            "Unknown comparison op '{}' at line {}",
                                            op_str, b_line
                                        ))
                                    }
                                };
                                let p_expr = cond_inner
                                    .next()
                                    .ok_or("Missing when threshold expression")?;
                                let threshold = parse_param_expr(p_expr)?;
                                let st_pair =
                                    b_inner.next().ok_or("Missing when branch target state")?;
                                let target = parse_state_ref(st_pair)?;
                                when_branches.push(WhenBranch {
                                    condition_ledger,
                                    op,
                                    threshold,
                                    target,
                                    line: b_line,
                                });
                            }
                        }
                    }
                    Rule::task_clause => {
                        let mut t_inner = c.into_inner();
                        let raw_type = t_inner.next().ok_or("Missing task_type string")?.as_str();
                        let task_type = raw_type[1..raw_type.len() - 1].to_string();

                        let mut difficulty = DifficultyBand::D2Scoped;
                        let mut accuracy = AccuracyTier::High;
                        let mut risk = RiskTier::Medium;
                        let mut domain = None;
                        let mut category = None;
                        let mut sla_seconds = None;
                        let mut budget_usd = None;
                        let mut verify = Vec::new();
                        let mut requires = Vec::new();
                    let mut review = false;
                    let mut call: Option<String> = None;
                        let mut min_tests = None;

                        for prop in t_inner {
                            match prop.as_rule() {
                                Rule::difficulty_prop => {
                                    let val = prop.into_inner().next().ok_or("Missing difficulty value")?.as_str();
                                    difficulty = match val {
                                        "D1" | "D1_Routine" | "Routine" => DifficultyBand::D1Routine,
                                        "D2" | "D2_Scoped" | "Scoped" => DifficultyBand::D2Scoped,
                                        "D3" | "D3_Component" | "Component" => DifficultyBand::D3Component,
                                        "D4" | "D4_Subsystem" | "Subsystem" => DifficultyBand::D4Subsystem,
                                        "D5" | "D5_Pinnacle" | "Pinnacle" => DifficultyBand::D5Pinnacle,
                                        num_str => {
                                            let n = num_str.parse::<f64>().map_err(|e| format!("Invalid difficulty number '{}': {}", num_str, e))?;
                                            DifficultyBand::from_f64(n)
                                        }
                                    };
                                }
                                Rule::accuracy_prop => {
                                    let val = prop.into_inner().next().ok_or("Missing accuracy value")?.as_str();
                                    accuracy = match val {
                                        "Standard" => AccuracyTier::Standard,
                                        "High" => AccuracyTier::High,
                                        "Strict" => AccuracyTier::Strict,
                                        "Critical" => AccuracyTier::Critical,
                                        num_str => {
                                            let n = num_str.parse::<f64>().map_err(|e| format!("Invalid accuracy number '{}': {}", num_str, e))?;
                                            AccuracyTier::from_f64(n)
                                        }
                                    };
                                }
                                Rule::risk_prop => {
                                    let val = prop.into_inner().next().ok_or("Missing risk value")?.as_str();
                                    risk = match val.to_lowercase().as_str() {
                                        "low" => RiskTier::Low,
                                        "medium" => RiskTier::Medium,
                                        "high" => RiskTier::High,
                                        "critical" => RiskTier::Critical,
                                        _ => RiskTier::Medium,
                                    };
                                }
                                Rule::domain_prop => {
                                    let val = prop.into_inner().next().ok_or("Missing domain value")?.as_str();
                                    domain = match val {
                                        "SoftwareEngineering" | "Software" => Some(TaskDomain::SoftwareEngineering),
                                        "SecurityAndAssurance" | "Security" => Some(TaskDomain::SecurityAndAssurance),
                                        "SiteReliability" | "SRE" => Some(TaskDomain::SiteReliability),
                                        "ProductAndDesign" | "Product" => Some(TaskDomain::ProductAndDesign),
                                        "CustomerOperations" | "Support" => Some(TaskDomain::CustomerOperations),
                                        "GoToMarket" | "Growth" | "GTM" => Some(TaskDomain::GoToMarket),
                                        "RevenueOperations" | "RevOps" | "Finance" => Some(TaskDomain::RevenueOperations),
                                        "GovernanceAndLegal" | "Governance" => Some(TaskDomain::GovernanceAndLegal),
                                        _ => None,
                                    };
                                }
                                Rule::category_prop => {
                                    let val = prop.into_inner().next().ok_or("Missing category value")?.as_str();
                                    category = match val {
                                        "ArchitectureDesign" => Some(TaskCategory::ArchitectureDesign),
                                        "SystemsProgramming" => Some(TaskCategory::SystemsProgramming),
                                        "FeatureImplementation" => Some(TaskCategory::FeatureImplementation),
                                        "UnitTestSuite" => Some(TaskCategory::UnitTestSuite),
                                        "ClippyAndRefactor" => Some(TaskCategory::ClippyAndRefactor),
                                        "RegressionAndFuzzing" => Some(TaskCategory::RegressionAndFuzzing),
                                        "FormalProofVerification" => Some(TaskCategory::FormalProofVerification),
                                        "VulnerabilityTriage" => Some(TaskCategory::VulnerabilityTriage),
                                        "CryptographicAudit" => Some(TaskCategory::CryptographicAudit),
                                        "SecretScrubbing" => Some(TaskCategory::SecretScrubbing),
                                        "IncidentMitigation" => Some(TaskCategory::IncidentMitigation),
                                        "LogTelemetryAnalysis" => Some(TaskCategory::LogTelemetryAnalysis),
                                        "AutomatedRollback" => Some(TaskCategory::AutomatedRollback),
                                        "ChaosDrill" => Some(TaskCategory::ChaosDrill),
                                        "SupportTicketTriage" => Some(TaskCategory::SupportTicketTriage),
                                        "CustomerDeescalation" => Some(TaskCategory::CustomerDeescalation),
                                        "UsageMeteringAudit" => Some(TaskCategory::UsageMeteringAudit),
                                        "InvoiceReconciliation" => Some(TaskCategory::InvoiceReconciliation),
                                        "DualControlRatification" => Some(TaskCategory::DualControlRatification),
                                        "SlaBreachInvestigation" => Some(TaskCategory::SlaBreachInvestigation),
                                        "CapitalAllocation" => Some(TaskCategory::CapitalAllocation),
                                        _ => None,
                                    };
                                }
                                Rule::sla_prop => {
                                    let val_str = prop.into_inner().next().ok_or("Missing sla number")?.as_str();
                                    sla_seconds = Some(val_str.parse::<u64>().map_err(|e| format!("Invalid sla_seconds: {}", e))?);
                                }
                                Rule::budget_prop => {
                                    let val_str = prop.into_inner().next().ok_or("Missing budget number")?.as_str();
                                    budget_usd = Some(val_str.parse::<f64>().map_err(|e| format!("Invalid budget_usd: {}", e))?);
                                }
                                Rule::verify_prop => {
                                    for item in prop.into_inner() {
                                        let raw_str = item.as_str();
                                        if raw_str.len() >= 2 && raw_str.starts_with('"') && raw_str.ends_with('"') {
                                            verify.push(raw_str[1..raw_str.len() - 1].to_string());
                                        }
                                    }
                                }
                                Rule::min_tests_prop => {
                                    let val_str = prop.into_inner().next().ok_or("Missing min_tests number")?.as_str();
                                    min_tests = Some(val_str.parse::<u32>().map_err(|e| format!("Invalid min_tests: {}", e))?);
                                }
                                Rule::review_prop => review = true,
                                Rule::call_prop => {
                                    let raw = prop.into_inner().next().map(|s| s.as_str().trim_matches('"').to_string());
                                    call = raw.filter(|c| !c.is_empty());
                                }
                                Rule::requires_prop => {
                                    for item in prop.into_inner() {
                                        let raw_str = item.as_str();
                                        if raw_str.len() >= 2 && raw_str.starts_with('"') && raw_str.ends_with('"') {
                                            requires.push(raw_str[1..raw_str.len() - 1].to_string());
                                        }
                                    }
                                }
                                _ => {}
                            }
                        }

                        task = Some(TaskSpecDecl {
                            task_type,
                            domain,
                            category,
                            difficulty,
                            accuracy,
                            risk,
                            sla_seconds,
                            budget_usd,
                            verify,
                            min_tests,
                            requires,
                            review,
                            call,
                            line: c_line,
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(TransitionDecl {
        source,
        target,
        spends,
        guards,
        ok_target,
        err_target,
        settles,
        inhibitors,
        when_branches,
        task,
        line,
    })
}

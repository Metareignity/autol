//! Engineered mutation and the quality-diversity archive (Evolution Charter, Phase 3).
//!
//! Operators are typed edits of the design that each add (or prune) one niche variant. A
//! proposal is only returned once the mutated design re-parses, passes every checker pass and
//! links, so every mutation is a valid EDL diff. Selection then judges the newcomer like any
//! other variant. The archive keeps, per niche and behaviour cell (pass rate x latency x cost),
//! the best variant ever measured (MAP-Elites, Mouret & Clune 2015); [`EliteArchive::plan`]
//! aims the next mutation at what the niche lacks. Everything here is deterministic.

use edl_ast::{DistSpec, EnterpriseAst, StateRef, TransitionDecl, TransitionTarget, VariantDecl};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use thiserror::Error;

/// A typed edit that yields a new variant (or removes a stopped one).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MutationOperator {
    /// The parent's work, done by another actor seat.
    SwapActor { niche: String, parent: String, actor: String },
    /// The parent's work followed by a verification step by `verifier`.
    AddVerification { niche: String, parent: String, verifier: String },
    /// Removes a variant from the design (its entry transition goes with it).
    Prune { niche: String, variant: String },
    /// Speciation (Phase 7): the work leaving `source` (downstream of a saturated niche) becomes
    /// a new niche whose variants are its existing transitions, so it can compete and mutate.
    Speciate { niche: String, source: StateRef, name: String },
}

impl MutationOperator {
    pub fn niche(&self) -> &str {
        match self {
            Self::SwapActor { niche, .. }
            | Self::AddVerification { niche, .. }
            | Self::Prune { niche, .. }
            | Self::Speciate { niche, .. } => niche,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::SwapActor { .. } => "swap_actor",
            Self::AddVerification { .. } => "add_verification",
            Self::Prune { .. } => "prune",
            Self::Speciate { .. } => "speciate",
        }
    }
}

#[derive(Error, Debug, Clone, PartialEq, Eq)]
pub enum MutationError {
    #[error("unknown niche '{0}'")]
    UnknownNiche(String),
    #[error("unknown variant '{1}' in niche '{0}'")]
    UnknownVariant(String, String),
    #[error("unknown actor '{0}'")]
    UnknownActor(String),
    #[error("not applicable: {0}")]
    NotApplicable(String),
    #[error("mutated design is invalid: {0}")]
    Invalid(String),
}

/// A verified mutation: the operator, the variant it adds or removes, and the full new design.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Mutation {
    pub operator: MutationOperator,
    pub variant: String,
    pub edl: String,
}

/// Applies `op` and proves the result: re-parse of the printed design, all checker passes,
/// link. Returns the new design text only if all succeed.
pub fn propose(ast: &EnterpriseAst, op: &MutationOperator) -> Result<Mutation, MutationError> {
    let (mutated, variant) = apply(ast, op)?;
    let edl = mutated.to_edl();
    prove(&edl)?;
    Ok(Mutation { operator: op.clone(), variant, edl })
}

/// A design that passed the one proof every edit goes through.
#[derive(Debug, Clone)]
pub struct Proven {
    pub ast: EnterpriseAst,
    pub net: edl_linker::CyberneticPetriNet,
}

/// The single proof for any design change (typed mutation, graft, healing patch): parse, every
/// checker pass, link.
pub fn prove(edl: &str) -> Result<Proven, MutationError> {
    let ast = edl_parser::parse_edl(edl).map_err(|e| MutationError::Invalid(e.to_string()))?;
    edl_checker::check_ast(&ast).map_err(|errs| {
        MutationError::Invalid(errs.iter().map(|e| format!("{}: {}", e.code, e.message)).collect::<Vec<_>>().join("; "))
    })?;
    let net = edl_linker::CyberneticPetriNet::link(&ast).map_err(|e| MutationError::Invalid(e.to_string()))?;
    Ok(Proven { ast, net })
}

/// Typed graft of new declarations into a design, as a minimal diff. `fragment` must parse as
/// the body of an enterprise; it is re-printed from its AST, never spliced as text, so it cannot
/// close the enterprise or smuggle code through `note` (single-line comments, control characters
/// stripped). `new_states` are inserted before the last state of `entity`'s state machine, and
/// those listed in `new_ends` are declared end states. The result is proven.
pub fn graft(
    source: &str,
    entity: Option<&str>,
    new_states: &[String],
    new_ends: &[String],
    fragment: &str,
    note: &[String],
) -> Result<(String, Proven), MutationError> {
    let base = edl_parser::parse_edl(source).map_err(|e| MutationError::Invalid(format!("current design: {e}")))?;
    let frag = edl_parser::parse_edl(&format!("@enterprise Graft {{
{fragment}
}}"))
        .map_err(|e| MutationError::Invalid(format!("fragment is not EDL declarations: {e}")))?;
    let printed = frag.to_edl();
    let body: Vec<&str> = printed.lines().skip(1).collect();
    let body = body[..body.len().saturating_sub(1)].iter().map(|l| l.trim_end()).collect::<Vec<_>>().join("
");

    let mut lines: Vec<String> = source.trim_end().lines().map(str::to_string).collect();
    if let (Some(entity), false) = (entity, new_states.is_empty()) {
        let fsm = base
            .fsms
            .iter()
            .find(|f| f.entity == entity)
            .ok_or_else(|| MutationError::NotApplicable(format!("no state machine for #{entity}")))?;
        let mut grown = fsm.clone();
        for st in new_states.iter().filter(|st| !fsm.states.contains(st)) {
            let at = if grown.states.len() > 1 { grown.states.len() - 1 } else { grown.states.len() };
            grown.states.insert(at, st.clone());
        }
        for e in new_ends.iter().filter(|e| new_states.contains(e)) {
            if !grown.ends.contains(e) {
                grown.ends.push(e.clone());
            }
        }
        let row = lines
            .get_mut(fsm.line.saturating_sub(1))
            .filter(|l| l.contains(&format!("~fsm #{entity}")) && l.contains(']'))
            .ok_or_else(|| MutationError::NotApplicable(format!("#{entity}'s state machine does not fit on one line")))?;
        let indent: String = row.chars().take_while(|c| c.is_whitespace()).collect();
        let tail = row.split_once("//").map(|(_, c)| format!(" //{c}")).unwrap_or_default();
        *row = format!("{indent}{}{tail}", grown.to_edl().trim_start());
    }
    if lines.last().map(|l| l.trim()) != Some("}") {
        return Err(MutationError::Invalid("current design does not end with the enterprise's closing brace".into()));
    }
    let close = lines.len() - 1;
    let mut block = vec![String::new()];
    for n in note {
        let clean: String = n.chars().filter(|c| !c.is_control()).take(180).collect();
        block.push(format!("    // {clean}"));
    }
    block.extend(body.lines().map(str::to_string));
    lines.splice(close..close, block);
    let edl = lines.join("
") + "
";
    let proven = prove(&edl)?;
    if let Some(entity) = entity {
        let fsm = proven.ast.fsms.iter().find(|f| f.entity == entity);
        if new_states.iter().any(|st| !fsm.is_some_and(|f| f.states.contains(st))) {
            return Err(MutationError::Invalid(format!("grafted states missing from #{entity}")));
        }
    }
    Ok((edl, proven))
}

/// Applies `op` to a copy of the design (unverified; use [`propose`]).
pub fn apply(ast: &EnterpriseAst, op: &MutationOperator) -> Result<(EnterpriseAst, String), MutationError> {
    let mut out = ast.clone();
    let ni = out.niches.iter().position(|n| n.name == op.niche()).ok_or_else(|| MutationError::UnknownNiche(op.niche().into()))?;
    let source = out.niches[ni].source.clone();
    let entry_of = |out: &EnterpriseAst, target: &TransitionTarget| {
        out.transitions.iter().position(|t| t.source == source && &t.target == target)
    };
    let routable = out.niches[ni].variants.iter().filter(|v| v.weight > 0).count() as u32;
    let full = out.niches[ni].capacity.is_some_and(|c| routable >= c);
    match op {
        MutationOperator::Speciate { niche: _, source: at, name } => {
            if out.niches.iter().any(|n| &n.name == name || &n.source == at) {
                return Err(MutationError::NotApplicable(format!("{at} already has a niche")));
            }
            let outgoing: Vec<&TransitionDecl> = out.transitions.iter().filter(|t| &t.source == at).collect();
            if outgoing.is_empty() {
                return Err(MutationError::NotApplicable(format!("no work leaves {at}")));
            }
            let mut targets: Vec<&TransitionTarget> = outgoing.iter().map(|t| &t.target).collect();
            targets.sort_by_key(|t| t.to_edl());
            if targets.windows(2).any(|w| w[0] == w[1]) {
                return Err(MutationError::NotApplicable(format!("two transitions from {at} share a target")));
            }
            let variants = outgoing
                .iter()
                .enumerate()
                .map(|(i, t)| VariantDecl { name: format!("v{}", i + 1), target: t.target.clone(), weight: 1, parent: None, line: 0 })
                .collect();
            let parent = &out.niches[ni];
            let new = edl_ast::NicheDecl {
                name: name.clone(),
                source: at.clone(),
                objectives: parent.objectives.clone(),
                variants,
                capacity: parent.capacity,
                runway_days: parent.runway_days,
                policy: parent.policy.clone(),
                line: 0,
            };
            out.niches.push(new);
            Ok((out, name.clone()))
        }
        MutationOperator::Prune { niche, variant } => {
            let vi = out.niches[ni]
                .variants
                .iter()
                .position(|v| &v.name == variant)
                .ok_or_else(|| MutationError::UnknownVariant(niche.clone(), variant.clone()))?;
            let target = out.niches[ni].variants[vi].target.clone();
            let others_route = out.niches[ni].variants.iter().enumerate().any(|(i, v)| i != vi && v.weight > 0);
            if !others_route {
                return Err(MutationError::NotApplicable(format!("'{variant}' is the last routable variant")));
            }
            let entry = entry_of(&out, &target).ok_or_else(|| MutationError::Invalid(format!("no entry for '{variant}'")))?;
            // The variant's exclusive region: what only its entry reaches (as the linker computes).
            let others: Vec<usize> = out.niches[ni]
                .variants
                .iter()
                .enumerate()
                .filter(|(i, _)| *i != vi)
                .filter_map(|(_, v)| entry_of(&out, &v.target))
                .collect();
            let reach = |from: usize| ast_reach(&out.transitions, from, &source);
            let shared: std::collections::BTreeSet<usize> = others.iter().flat_map(|&e| reach(e)).collect();
            let mut doomed: Vec<usize> = reach(entry).into_iter().filter(|t| *t == entry || !shared.contains(t)).collect();
            doomed.sort_unstable();
            let removed: Vec<TransitionDecl> = doomed.iter().rev().map(|&i| out.transitions.remove(i)).collect();
            out.niches[ni].variants.remove(vi);
            // States only the removed transitions used leave the fsm (never an initial state).
            let used = |out: &EnterpriseAst, st: &StateRef| {
                out.transitions.iter().any(|t| states_of(t).contains(st))
                    || out.niches.iter().any(|n| &n.source == st || n.variants.iter().any(|v| v.target == TransitionTarget::State(st.clone())))
                    || out.holons.iter().any(|h| h.in_ports.contains(st) || h.out_ports.contains(st))
            };
            let mut orphaned: Vec<StateRef> = removed.iter().flat_map(states_of).filter(|st| !used(&out, st)).collect();
            orphaned.sort_by(|a, b| (&a.entity, &a.state).cmp(&(&b.entity, &b.state)));
            orphaned.dedup();
            for st in orphaned {
                if let Some(f) = out.fsms.iter_mut().find(|f| f.entity == st.entity) {
                    if f.states.first() != Some(&st.state) {
                        f.states.retain(|x| x != &st.state);
                        f.ends.retain(|x| x != &st.state);
                    }
                }
            }
            Ok((out, variant.clone()))
        }
        MutationOperator::SwapActor { niche, parent, actor } => {
            if full {
                return Err(MutationError::NotApplicable(format!("niche '{niche}' is at capacity")));
            }
            let p = parent_variant(&out, ni, niche, parent)?;
            if !out.actors.iter().any(|a| &a.name == actor) {
                return Err(MutationError::UnknownActor(actor.clone()));
            }
            let target = TransitionTarget::Actor(actor.clone());
            if entry_of(&out, &target).is_some() {
                return Err(MutationError::NotApplicable(format!("*{actor} already competes in '{niche}'")));
            }
            let TransitionTarget::Actor(_) = p.target else {
                return Err(MutationError::NotApplicable(format!("'{parent}' is not an actor seat")));
            };
            let pt = entry_of(&out, &p.target).ok_or_else(|| MutationError::Invalid(format!("no entry for '{parent}'")))?;
            let mut t = out.transitions[pt].clone();
            t.target = target.clone();
            out.transitions.push(t);
            let name = fresh_name(&out.niches[ni].variants, parent, "swap");
            out.niches[ni].variants.push(VariantDecl { name: name.clone(), target, weight: 1, parent: Some(parent.clone()), line: 0 });
            Ok((out, name))
        }
        MutationOperator::AddVerification { niche, parent, verifier } => {
            if full {
                return Err(MutationError::NotApplicable(format!("niche '{niche}' is at capacity")));
            }
            let p = parent_variant(&out, ni, niche, parent)?;
            if !out.actors.iter().any(|a| &a.name == verifier) {
                return Err(MutationError::UnknownActor(verifier.clone()));
            }
            let name = fresh_name(&out.niches[ni].variants, parent, "verified");
            let fsm = out
                .fsms
                .iter()
                .position(|f| f.entity == source.entity)
                .ok_or_else(|| MutationError::Invalid(format!("no ~fsm for #{}", source.entity)))?;
            let state = |suffix: &str| StateRef { entity: source.entity.clone(), state: format!("{}_{suffix}", name.to_ascii_uppercase()) };
            let pt = entry_of(&out, &p.target).ok_or_else(|| MutationError::Invalid(format!("no entry for '{parent}'")))?;
            let parent_t = out.transitions[pt].clone();
            let blank = |src: StateRef, target: TransitionTarget| TransitionDecl {
                source: src,
                target,
                spends: Vec::new(),
                guards: Vec::new(),
                ok_target: None,
                err_target: None,
                settles: Vec::new(),
                inhibitors: Vec::new(),
                when_branches: Vec::new(),
                task: None,
                line: 0,
            };
            let mut steps = Vec::new();
            let (entry_state, verify_from, done, failed) = match &p.target {
                // Actor seat: work by the parent's actor, then verification.
                TransitionTarget::Actor(_) => {
                    let (work, check) = (state("WORK"), state("CHECK"));
                    let done = parent_t.ok_target.clone().ok_or_else(|| MutationError::NotApplicable("parent has no ok: target".into()))?;
                    let failed = parent_t.err_target.clone().unwrap_or_else(|| source.clone());
                    let mut work_t = parent_t.clone();
                    work_t.source = work.clone();
                    work_t.ok_target = Some(check.clone());
                    work_t.err_target = Some(failed.clone());
                    steps.push(work_t);
                    (work, check, done, failed)
                }
                // Workflow or department: verification before handing work to it.
                TransitionTarget::State(s) => (state("CHECK"), state("CHECK"), s.clone(), source.clone()),
            };
            for st in [&entry_state, &verify_from] {
                if !out.fsms[fsm].states.contains(&st.state) {
                    out.fsms[fsm].states.push(st.state.clone());
                }
            }
            let mut verify = blank(verify_from, TransitionTarget::Actor(verifier.clone()));
            verify.ok_target = Some(done);
            verify.err_target = Some(failed);
            steps.push(verify);
            let target = TransitionTarget::State(entry_state.clone());
            out.transitions.push(blank(source.clone(), target.clone()));
            out.transitions.extend(steps);
            out.niches[ni].variants.push(VariantDecl { name: name.clone(), target, weight: 1, parent: Some(parent.clone()), line: 0 });
            Ok((out, name))
        }
    }
}

/// States a transition touches (source, targets, branches).
fn states_of(t: &TransitionDecl) -> Vec<StateRef> {
    let mut out = vec![t.source.clone()];
    if let TransitionTarget::State(s) = &t.target {
        out.push(s.clone());
    }
    out.extend(t.ok_target.iter().cloned());
    out.extend(t.err_target.iter().cloned());
    out.extend(t.when_branches.iter().map(|w| w.target.clone()));
    out
}

/// Transitions (by index) reachable from `from` without passing `stop` (the niche source).
fn ast_reach(transitions: &[TransitionDecl], from: usize, stop: &StateRef) -> std::collections::BTreeSet<usize> {
    let mut seen = std::collections::BTreeSet::from([from]);
    let mut frontier = vec![from];
    while let Some(i) = frontier.pop() {
        for st in states_of(&transitions[i]).into_iter().skip(1).filter(|s| s != stop) {
            for (j, t) in transitions.iter().enumerate() {
                if t.source == st && seen.insert(j) {
                    frontier.push(j);
                }
            }
        }
    }
    seen
}

fn parent_variant(out: &EnterpriseAst, ni: usize, niche: &str, parent: &str) -> Result<VariantDecl, MutationError> {
    out.niches[ni]
        .variants
        .iter()
        .find(|v| v.name == parent)
        .cloned()
        .ok_or_else(|| MutationError::UnknownVariant(niche.into(), parent.into()))
}

/// `{parent}_{tag}{n}` with the smallest unused `n`.
fn fresh_name(variants: &[VariantDecl], parent: &str, tag: &str) -> String {
    (1..).map(|n| format!("{parent}_{tag}{n}")).find(|c| !variants.iter().any(|v| &v.name == c)).unwrap_or_default()
}

/// Expected value of a declared distribution (used to rank actor seats by declared cost).
fn mean(d: &DistSpec) -> f64 {
    match *d {
        DistSpec::LogNormal { mu, sigma } => (mu + sigma * sigma / 2.0).exp(),
        DistSpec::Beta { alpha, beta } => alpha / (alpha + beta),
        DistSpec::Gamma { shape, scale } => shape * scale,
    }
}

/// Measured behaviour of a variant over the evidence window.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Behaviour {
    pub pass_rate: f64,
    pub latency_sec: f64,
    pub cost: f64,
    pub settled: u64,
}

/// Behaviour cell: pass rate in fifths, latency and cost in decades.
pub type Cell = (u8, u8, u8);

pub fn cell(b: &Behaviour) -> Cell {
    let decade = |x: f64| if x < 1.0 { 0 } else { (x.log10().floor() as i64 + 1).clamp(0, 4) as u8 };
    (((b.pass_rate * 5.0).floor() as i64).clamp(0, 4) as u8, decade(b.latency_sec), decade(b.cost))
}

/// The best variant measured in one niche cell.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Elite {
    pub niche: String,
    pub variant: String,
    pub parent: Option<String>,
    pub cell: Cell,
    pub behaviour: Behaviour,
    pub day: u64,
}

impl Elite {
    /// Higher pass rate, then lower cost, then lower latency, then more evidence.
    fn beats(&self, other: &Elite) -> bool {
        let key = |e: &Elite| (e.behaviour.pass_rate, -e.behaviour.cost, -e.behaviour.latency_sec, e.behaviour.settled as f64);
        key(self).partial_cmp(&key(other)) == Some(std::cmp::Ordering::Greater)
    }
}

/// MAP-Elites archive over all niches. Persisted by the caller (serde).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct EliteArchive {
    /// `niche|p,l,c` -> elite (string keys keep the JSON stable).
    pub elites: BTreeMap<String, Elite>,
}

impl EliteArchive {
    /// Records a measurement; returns true when it became the cell's elite.
    pub fn insert(&mut self, elite: Elite) -> bool {
        let (p, l, c) = elite.cell;
        let key = format!("{}|{p},{l},{c}", elite.niche);
        match self.elites.get(&key) {
            Some(cur) if !elite.beats(cur) => false,
            _ => {
                self.elites.insert(key, elite);
                true
            }
        }
    }

    pub fn niche_elites<'a>(&'a self, niche: &'a str) -> impl Iterator<Item = &'a Elite> + 'a {
        self.elites.values().filter(move |e| e.niche == niche)
    }

    /// The next mutation for `niche`, aimed at what its archive lacks. Deterministic:
    /// - no elite reaches the top accuracy fifth: add verification to the best routable variant;
    /// - otherwise, no elite is cheaper than the best one's cost decade: hand its work to the
    ///   actor seat with the lowest declared cost that does not compete in the niche yet and holds
///   every skill of the seat it replaces;
    /// - otherwise none (the niche's archive is covered).
    ///
    /// Only operators that [`propose`] accepts are returned.
    pub fn plan(&self, ast: &EnterpriseAst, niche: &str) -> Option<Mutation> {
        let n = ast.niches.iter().find(|n| n.name == niche)?;
        let routable: Vec<&VariantDecl> = n.variants.iter().filter(|v| v.weight > 0).collect();
        let elites: Vec<&Elite> = self.niche_elites(niche).filter(|e| routable.iter().any(|v| v.name == e.variant)).collect();
        let best = elites
            .iter()
            .copied()
            .max_by(|a, b| if a.beats(b) { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Less })
            .map(|e| e.variant.clone())
            .or_else(|| routable.first().map(|v| v.name.clone()))?;
        let parent = n.variants.iter().find(|v| v.name == best)?;
        let parent_actor = match &parent.target {
            TransitionTarget::Actor(a) => Some(a.clone()),
            TransitionTarget::State(_) => None,
        };
        let competing: Vec<&str> = n
            .variants
            .iter()
            .filter_map(|v| match &v.target {
                TransitionTarget::Actor(a) => Some(a.as_str()),
                TransitionTarget::State(_) => None,
            })
            .collect();
        let mut by_cost: Vec<&edl_ast::ActorDecl> = ast.actors.iter().collect();
        by_cost.sort_by(|a, b| mean(&a.dist.cost).partial_cmp(&mean(&b.dist.cost)).unwrap_or(std::cmp::Ordering::Equal));

        let top_accuracy = elites.iter().any(|e| e.cell.0 >= 4);
        let mut candidates = Vec::new();
        if !top_accuracy {
            for a in by_cost.iter().filter(|a| Some(&a.name) != parent_actor.as_ref()) {
                candidates.push(MutationOperator::AddVerification { niche: niche.into(), parent: best.clone(), verifier: a.name.clone() });
            }
        } else if parent_actor.is_some() {
            let best_cost = elites.iter().map(|e| e.cell.2).min().unwrap_or(0);
            let cheaper_known = elites.iter().any(|e| e.cell.2 < best_cost);
            // A challenger seat must hold every skill of the seat it would replace.
            let needed: Vec<String> = parent_actor
                .as_ref()
                .and_then(|p| ast.actors.iter().find(|a| &a.name == p))
                .map(|a| a.skills.clone())
                .unwrap_or_default();
            if !cheaper_known {
                for a in by_cost.iter().filter(|a| !competing.contains(&a.name.as_str()) && needed.iter().all(|s| a.skills.contains(s))) {
                    candidates.push(MutationOperator::SwapActor { niche: niche.into(), parent: best.clone(), actor: a.name.clone() });
                }
            }
        }
        candidates.iter().find_map(|op| propose(ast, op).ok())
    }
}

/// Rewrites `source` (the live design text, parsed as `base`) into `mutated` by inserting or
/// removing only the lines a mutation touches (variant lines, fsm states, transitions), so a
/// proposal's diff is minimal and its merge tier reflects the change, not reformatting.
/// Returns `None` unless the patched text parses to exactly the mutated design (canonical
/// forms equal); the caller then falls back to the canonical text.
pub fn minimal_patch(source: &str, base: &EnterpriseAst, mutated: &EnterpriseAst) -> Option<String> {
    let mut lines: Vec<String> = source.lines().map(str::to_string).collect();
    let indent_of = |l: &str| l.len() - l.trim_start().len();

    // Removed transitions (header line plus its indented clause lines).
    let printed = |t: &TransitionDecl| t.to_edl();
    for t in base.transitions.iter().filter(|t| !mutated.transitions.iter().any(|m| printed(m) == printed(t))) {
        let header = format!("{} -> {}", t.source, t.target.to_edl());
        let at = lines.iter().position(|l| l.trim() == header)?;
        let depth = indent_of(&lines[at]);
        let mut end = at + 1;
        const CLAUSES: &[&str] = &["ok:", "err:", "task:", "spend:", "guard:", "settle", "refill", "inhibited_by:", "when:"];
        while end < lines.len() && indent_of(&lines[end]) > depth && CLAUSES.iter().any(|c| lines[end].trim().starts_with(c)) {
            end += 1;
        }
        lines.drain(at..end);
    }
    for (bn, mn) in base.niches.iter().zip(&mutated.niches) {
        let start = lines.iter().position(|l| l.trim().starts_with(&format!("@niche {} ", bn.name)))?;
        let close = start + lines[start..].iter().position(|l| l.trim() == "}")?;
        // Removed variants.
        for v in bn.variants.iter().filter(|v| !mn.variants.iter().any(|m| m.name == v.name)) {
            let at = (start..close).find(|&i| lines[i].trim().starts_with(&format!("variant {}:", v.name)))?;
            lines.remove(at);
        }
        // Added variants, after the niche's last variant line.
        let close = start + lines[start..].iter().position(|l| l.trim() == "}")?;
        let last = (start..close).rev().find(|&i| lines[i].trim().starts_with("variant "))?;
        let pad = " ".repeat(indent_of(&lines[last]));
        for (k, v) in mn.variants.iter().filter(|v| !bn.variants.iter().any(|b| b.name == v.name)).enumerate() {
            let target = match &v.target {
                TransitionTarget::Actor(a) => format!("*{a}"),
                TransitionTarget::State(s) => s.to_string(),
            };
            let lineage = v.parent.as_ref().map(|p| format!(" from {p}")).unwrap_or_default();
            lines.insert(last + 1 + k, format!("{pad}variant {}: {target} weight {}{lineage}", v.name, v.weight));
        }
    }
    // Changed state machines: the line is re-printed from the AST (states and ends), keeping its
    // indentation and trailing comment.
    for mf in &mutated.fsms {
        let bf = base.fsms.iter().find(|f| f.entity == mf.entity)?;
        if bf.states == mf.states && bf.ends == mf.ends {
            continue;
        }
        let at = lines.iter().position(|l| l.trim().starts_with(&format!("~fsm #{}:", mf.entity)))?;
        let indent: String = lines[at].chars().take_while(|c| c.is_whitespace()).collect();
        let tail = lines[at].split_once("//").map(|(_, c)| format!(" //{c}")).unwrap_or_default();
        lines[at] = format!("{indent}{}{tail}", mf.to_edl().trim_start());
    }
    // Added niches (speciation), before the enterprise's closing brace.
    for n in mutated.niches.iter().filter(|m| !base.niches.iter().any(|b| b.name == m.name)) {
        let close = lines.iter().rposition(|l| l.trim() == "}")?;
        for (k, l) in n.to_edl("    ").lines().enumerate() {
            lines.insert(close + k, l.to_string());
        }
    }
    // Added transitions, before the enterprise's closing brace.
    let close = lines.iter().rposition(|l| l.trim() == "}")?;
    let added: Vec<String> = mutated.transitions.iter().filter(|m| !base.transitions.iter().any(|t| printed(t) == printed(m))).map(printed).collect();
    for (k, t) in added.iter().enumerate() {
        lines.insert(close + k, t.clone());
    }
    let mut text = lines.join("\n");
    if source.ends_with('\n') {
        text.push('\n');
    }
    let reparsed = edl_parser::parse_edl(&text).ok()?;
    (reparsed.to_edl() == mutated.to_edl()).then_some(text)
}

/// Downstream speciation target for a saturated niche: the first state (in transition order)
/// reachable from the niche's variants but owned by none of them, with outgoing work, no niche
/// yet and distinct targets. `None` when nothing qualifies. The caller decides saturation and solvency.
pub fn speciation_site(ast: &EnterpriseAst, niche: &str) -> Option<MutationOperator> {
    let n = ast.niches.iter().find(|n| n.name == niche)?;
    let entries: Vec<usize> = n
        .variants
        .iter()
        .filter_map(|v| ast.transitions.iter().position(|t| t.source == n.source && t.target == v.target))
        .collect();
    let reaches: Vec<std::collections::BTreeSet<usize>> = entries.iter().map(|&e| ast_reach(&ast.transitions, e, &n.source)).collect();
    // Work a single variant owns is part of that variant, not an adjacent niche; with one
    // variant, everything past its entry is downstream.
    let owned = |i: usize| {
        entries.contains(&i) || (reaches.len() > 1 && reaches.iter().filter(|r| r.contains(&i)).count() == 1)
    };
    let mut reach: Vec<usize> = reaches.iter().flatten().copied().filter(|&i| !owned(i)).collect();
    reach.sort_unstable();
    reach.dedup();
    for i in reach {
        let at = &ast.transitions[i].source;
        if at == &n.source || ast.niches.iter().any(|x| &x.source == at) {
            continue;
        }
        let name = format!("{}_{}", niche, at.state.to_ascii_lowercase());
        let op = MutationOperator::Speciate { niche: niche.to_string(), source: at.clone(), name };
        if propose(ast, &op).is_ok() {
            return Some(op);
        }
    }
    None
}

/// Mutation patterns pooled across tenants (Phase 7 shared genome): per operator kind and
/// niche shape (its objective list), how often a proposal was kept or reverted. Patterns only,
/// never a tenant's data.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedGenome {
    /// `kind|objectives` -> (kept, reverted).
    pub patterns: BTreeMap<String, (u64, u64)>,
}

impl SharedGenome {
    fn key(kind: &str, objectives: &[(edl_ast::ObjectiveDirection, edl_ast::ObjectiveMetric)]) -> String {
        let shape: Vec<String> = objectives.iter().map(|(d, m)| format!("{d:?}:{}", m.as_str())).collect();
        format!("{kind}|{}", shape.join(","))
    }

    /// Records the outcome of one proposal of `kind` in a niche with `objectives`.
    pub fn record(&mut self, kind: &str, objectives: &[(edl_ast::ObjectiveDirection, edl_ast::ObjectiveMetric)], kept: bool) {
        let e = self.patterns.entry(Self::key(kind, objectives)).or_default();
        if kept {
            e.0 += 1;
        } else {
            e.1 += 1;
        }
    }

    /// Laplace-smoothed keep rate (x1000) of `kind` for this niche shape (500 when unknown).
    pub fn keep_rate(&self, kind: &str, objectives: &[(edl_ast::ObjectiveDirection, edl_ast::ObjectiveMetric)]) -> u64 {
        let (k, r) = self.patterns.get(&Self::key(kind, objectives)).copied().unwrap_or((0, 0));
        (k + 1) * 1000 / (k + r + 2)
    }

    /// Merges another tenant's patterns (counts add).
    pub fn merge(&mut self, other: &SharedGenome) {
        for (key, (k, r)) in &other.patterns {
            let e = self.patterns.entry(key.clone()).or_default();
            e.0 += k;
            e.1 += r;
        }
    }
}

impl EliteArchive {
    /// Like [`EliteArchive::plan`], but a new niche starts from what worked elsewhere: when the
    /// archive knows nothing about `niche` yet, the operator kind with the best pooled keep
    /// rate for this niche shape is tried first.
    pub fn plan_with_genome(&self, ast: &EnterpriseAst, niche: &str, genome: &SharedGenome) -> Option<Mutation> {
        if self.niche_elites(niche).next().is_some() {
            return self.plan(ast, niche);
        }
        self.plan_with(PlannerStrategy::Genome, ast, niche, genome)
    }

    /// The next mutation for `niche` under a planner strategy. Strategies compete: the
    /// supervisor routes proposals between them by weight and keeps the one whose proposals
    /// are kept (continuous selection over their kept/reverted record).
    pub fn plan_with(&self, strategy: PlannerStrategy, ast: &EnterpriseAst, niche: &str, genome: &SharedGenome) -> Option<Mutation> {
        if strategy == PlannerStrategy::Gap {
            return self.plan(ast, niche);
        }
        let n = ast.niches.iter().find(|n| n.name == niche)?;
        let (swaps, verifies) = seat_candidates(ast, niche)?;
        let mut candidates: Vec<MutationOperator> = swaps.into_iter().chain(verifies).collect();
        if strategy == PlannerStrategy::Genome {
            // Best pooled keep rate first (stable: cost order within a kind).
            candidates.sort_by_key(|op| std::cmp::Reverse(genome.keep_rate(op.kind(), &n.objectives)));
        }
        candidates.iter().find_map(|op| propose(ast, op).ok())
    }
}

/// How the next mutation is chosen. Each is a competing strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum PlannerStrategy {
    /// Aim at what the archive lacks (MAP-Elites gaps).
    Gap,
    /// What worked elsewhere first (shared genome keep rates).
    Genome,
    /// The cheapest capable seat first; verification only when no seat qualifies.
    Cheapest,
}

impl PlannerStrategy {
    pub const ALL: [PlannerStrategy; 3] = [PlannerStrategy::Gap, PlannerStrategy::Genome, PlannerStrategy::Cheapest];

    pub fn name(&self) -> &'static str {
        match self {
            Self::Gap => "gap",
            Self::Genome => "genome",
            Self::Cheapest => "cheapest",
        }
    }
}

/// Seat swaps (capable seats not yet competing, cheapest first) and verification steps (any
/// other seat, cheapest first) for the first routable variant of `niche`.
fn seat_candidates(ast: &EnterpriseAst, niche: &str) -> Option<(Vec<MutationOperator>, Vec<MutationOperator>)> {
    let n = ast.niches.iter().find(|n| n.name == niche)?;
    let parent = n.variants.iter().find(|v| v.weight > 0)?;
    let parent_actor = match &parent.target {
        TransitionTarget::Actor(a) => Some(a.clone()),
        TransitionTarget::State(_) => None,
    };
    let needed: Vec<String> = parent_actor
        .as_ref()
        .and_then(|p| ast.actors.iter().find(|a| &a.name == p))
        .map(|a| a.skills.clone())
        .unwrap_or_default();
    let mut by_cost: Vec<&edl_ast::ActorDecl> = ast.actors.iter().collect();
    by_cost.sort_by(|a, b| mean(&a.dist.cost).partial_cmp(&mean(&b.dist.cost)).unwrap_or(std::cmp::Ordering::Equal));
    let competing: Vec<&str> = n
        .variants
        .iter()
        .filter_map(|v| match &v.target {
            TransitionTarget::Actor(a) => Some(a.as_str()),
            TransitionTarget::State(_) => None,
        })
        .collect();
    let swaps = by_cost
        .iter()
        .filter(|a| parent_actor.is_some() && !competing.contains(&a.name.as_str()) && needed.iter().all(|s| a.skills.contains(s)))
        .map(|a| MutationOperator::SwapActor { niche: niche.into(), parent: parent.name.clone(), actor: a.name.clone() })
        .collect();
    let verifies = by_cost
        .iter()
        .filter(|a| Some(&a.name) != parent_actor.as_ref())
        .map(|a| MutationOperator::AddVerification { niche: niche.into(), parent: parent.name.clone(), verifier: a.name.clone() })
        .collect();
    Some((swaps, verifies))
}


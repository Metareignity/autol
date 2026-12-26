#![forbid(unsafe_code)]

use edl_ast::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Errors raised while lowering an AST into the flat Petri net IR.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IrError {
    /// A declaration references a name that was never declared.
    #[error("Unknown {kind} {name}")]
    UnknownReference { kind: &'static str, name: String },
}

impl IrError {
    fn unknown(kind: &'static str, name: impl std::fmt::Display) -> Self {
        Self::UnknownReference { kind, name: name.to_string() }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct PlaceId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct RegisterId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct TransitionId(pub u32);

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum PlaceKind {
    LinearLedger {
        balance: i128,
        floor: i128,
        burn_rate_daily: f64,
        unit: String,
    },
    EntityQueue {
        entity: String,
        state: String,
        count: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Place {
    pub id: PlaceId,
    pub name: String,
    pub kind: PlaceKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DynamicWeight {
    Fixed(i128),
    FromReg(RegisterId),
    Complement { base: i128, reg: RegisterId },
}

impl DynamicWeight {
    pub fn evaluate(&self, reg_values: &[i128]) -> i128 {
        match self {
            DynamicWeight::Fixed(w) => *w,
            DynamicWeight::FromReg(id) => reg_values[id.0 as usize],
            DynamicWeight::Complement { base, reg } => *base - reg_values[reg.0 as usize],
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActorSpec {
    pub name: String,
    pub kind: ActorKind,
    pub driver: String,
    pub headcount: u64,
    pub wage_daily: u64,
    pub level: Option<String>,
    pub shifts: u8,
    pub latency: DistSpec,
    pub pass: DistSpec,
    pub cost: DistSpec,
    #[serde(default)]
    pub scale_policy: Option<edl_ast::RoleScalePolicy>,
    /// Declared capabilities (the actor's `skills:`); a task's `requires:` must be a subset.
    #[serde(default)]
    pub capabilities: Vec<String>,
}

impl ActorSpec {
    pub fn effective_scale_policy(&self) -> edl_ast::RoleScalePolicy {
        self.scale_policy.clone().unwrap_or_else(|| {
            edl_ast::RoleScalePolicy::fixed(self.headcount.max(1) as u32)
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WhenBranchSpec {
    pub condition_ledger: PlaceId,
    pub op: ComparisonOp,
    pub threshold: DynamicWeight,
    pub target_place: PlaceId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SpendArc {
    pub place: PlaceId,
    pub weight: DynamicWeight,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SettleArc {
    pub kind: SettleKind,
    pub from_place: PlaceId,
    pub to_place: PlaceId,
    pub weight: DynamicWeight,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum TransitionTargetKind {
    Actor(ActorSpec),
    DirectState(PlaceId),
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TaskDescriptor {
    pub task_type: String,
    pub domain: TaskDomain,
    pub category: TaskCategory,
    pub difficulty: DifficultyBand,
    pub accuracy: AccuracyTier,
    pub risk: RiskTier,
    pub sla_seconds: u64,
    pub budget_usd: f64,
    #[serde(default)]
    pub verify: Vec<String>,
    #[serde(default)]
    pub min_tests: Option<u32>,
    /// Capabilities the assigned actor must declare (subset of its `capabilities`).
    #[serde(default)]
    pub requires: Vec<String>,
    /// Independent review before payout (`review: independent`).
    #[serde(default)]
    pub review: bool,
    /// Built-in primitive the task performs (`call:`).
    #[serde(default)]
    pub call: Option<String>,
}

impl TaskDescriptor {
    /// Lowers a parsed [`TaskSpecDecl`] into its flat IR [`TaskDescriptor`].
    pub fn from_ast(t: &TaskSpecDecl) -> Self {
        let cat = t.category.unwrap_or(TaskCategory::FeatureImplementation);
        let dom = t.domain.unwrap_or_else(|| cat.default_domain());
        Self {
            task_type: t.task_type.clone(),
            domain: dom,
            category: cat,
            difficulty: t.difficulty,
            accuracy: t.accuracy,
            risk: t.risk,
            sla_seconds: t.sla_seconds.unwrap_or(1800),
            budget_usd: t.budget_usd.unwrap_or(10.0),
            verify: t.verify.clone(),
            min_tests: t.min_tests,
            requires: t.requires.clone(),
            review: t.review,
            call: t.call.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Transition {
    pub id: TransitionId,
    pub name: String,
    pub source_place: PlaceId,
    pub target: TransitionTargetKind,
    pub spends: Vec<SpendArc>,
    pub settles: Vec<SettleArc>,
    pub ok_place: Option<PlaceId>,
    pub err_place: Option<PlaceId>,
    pub guard: Option<String>,
    pub inhibitors: Vec<PlaceId>,
    pub when_branches: Vec<WhenBranchSpec>,
    #[serde(default)]
    pub task: Option<TaskDescriptor>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnterprisePetriNet {
    pub name: String,
    pub places: Vec<Place>,
    pub transitions: Vec<Transition>,
}

impl EnterprisePetriNet {
    pub fn find_place_by_name(&self, name: &str) -> Option<PlaceId> {
        self.places
            .iter()
            .position(|p| p.name == name)
            .map(|idx| PlaceId(idx as u32))
    }

    pub fn place(&self, id: PlaceId) -> &Place {
        &self.places[id.0 as usize]
    }

    pub fn place_mut(&mut self, id: PlaceId) -> &mut Place {
        &mut self.places[id.0 as usize]
    }

    pub fn transition(&self, id: TransitionId) -> &Transition {
        &self.transitions[id.0 as usize]
    }

    pub fn lower_ast(ast: &EnterpriseAst) -> Result<Self, IrError> {
        let mut places = Vec::new();
        let mut name_to_place: HashMap<String, PlaceId> = HashMap::new();

        // 1. Create places for Ledgers
        for l in &ast.ledgers {
            let pid = PlaceId(places.len() as u32);
            let name = format!("${}", l.name);
            places.push(Place {
                id: pid,
                name: name.clone(),
                kind: PlaceKind::LinearLedger {
                    balance: l.init,
                    floor: l.floor,
                    burn_rate_daily: l.burn_rate_daily,
                    unit: l.unit.clone(),
                },
            });
            name_to_place.insert(name, pid);
        }

        // 2. Create places for Entity FSM states
        for fsm in &ast.fsms {
            for (i, state) in fsm.states.iter().enumerate() {
                let pid = PlaceId(places.len() as u32);
                let name = format!("#{}<{}>", fsm.entity, state);
                let initial_tokens = if i == 0 { 100 } else { 0 }; // initial work pool tokens
                places.push(Place {
                    id: pid,
                    name: name.clone(),
                    kind: PlaceKind::EntityQueue {
                        entity: fsm.entity.clone(),
                        state: state.clone(),
                        count: initial_tokens,
                    },
                });
                name_to_place.insert(name, pid);
            }
        }

        // Actors lookup
        let mut actors_map = HashMap::new();
        for a in &ast.actors {
            actors_map.insert(a.name.clone(), a);
        }
        let flattened_holons = ast.all_holons_flattened();
        for h in &flattened_holons {
            for a in &h.actors {
                actors_map.insert(a.name.clone(), a);
            }
        }

        // Registers lookup
        let mut reg_map: HashMap<String, RegisterId> = HashMap::new();
        for (i, r) in ast.registers.iter().enumerate() {
            reg_map.insert(r.name.clone(), RegisterId(i as u32));
        }

        let map_param = |p: &ParamValue| -> Result<DynamicWeight, IrError> {
            match p {
                ParamValue::Fixed(w) => Ok(DynamicWeight::Fixed(*w)),
                ParamValue::Register(rname) => {
                    let rid = reg_map
                        .get(rname)
                        .ok_or_else(|| IrError::unknown("register", rname))?;
                    Ok(DynamicWeight::FromReg(*rid))
                }
                ParamValue::Complement { base, reg } => {
                    let rid = reg_map
                        .get(reg)
                        .ok_or_else(|| IrError::unknown("register", reg))?;
                    Ok(DynamicWeight::Complement {
                        base: *base,
                        reg: *rid,
                    })
                }
            }
        };

        // 3. Lower transitions
        let mut transitions = Vec::new();
        let all_decls: Vec<&TransitionDecl> = ast
            .transitions
            .iter()
            .chain(flattened_holons.iter().flat_map(|h| h.transitions.iter()))
            .collect();

        for t_decl in all_decls {
            let tid = TransitionId(transitions.len() as u32);
            let src_name = format!("#{}<{}>", t_decl.source.entity, t_decl.source.state);
            let src_id = name_to_place
                .get(&src_name)
                .cloned()
                .ok_or_else(|| IrError::unknown("source place", &src_name))?;

            let target = match &t_decl.target {
                TransitionTarget::Actor(aname) => {
                    let actor_decl = actors_map
                        .get(aname)
                        .ok_or_else(|| IrError::unknown("actor", aname))?;
                    TransitionTargetKind::Actor(ActorSpec {
                        name: actor_decl.name.clone(),
                        kind: actor_decl.kind,
                        driver: actor_decl.driver.clone(),
                        headcount: actor_decl.headcount,
                        wage_daily: actor_decl.wage_daily,
                        level: actor_decl.level.clone(),
                        shifts: actor_decl.shifts,
                        latency: actor_decl.dist.latency.clone(),
                        pass: actor_decl.dist.pass.clone(),
                        cost: actor_decl.dist.cost.clone(),
                        scale_policy: actor_decl.scale_policy.clone(),
                        capabilities: actor_decl.skills.clone(),
                    })
                }
                TransitionTarget::State(st) => {
                    let st_name = format!("#{}<{}>", st.entity, st.state);
                    let st_id = name_to_place
                        .get(&st_name)
                        .cloned()
                        .ok_or_else(|| IrError::unknown("target state", &st_name))?;
                    TransitionTargetKind::DirectState(st_id)
                }
            };

            let mut spends = Vec::new();
            for s in &t_decl.spends {
                let l_name = format!("${}", s.ledger);
                let l_id = name_to_place
                    .get(&l_name)
                    .cloned()
                    .ok_or_else(|| IrError::unknown("spend ledger", &l_name))?;
                spends.push(SpendArc {
                    place: l_id,
                    weight: map_param(&s.amount)?,
                });
            }

            let mut settles = Vec::new();
            for st in &t_decl.settles {
                let from_name = format!("${}", st.from_ledger);
                let to_name = format!("${}", st.to_ledger);
                let from_id = name_to_place
                    .get(&from_name)
                    .cloned()
                    .ok_or_else(|| IrError::unknown("settle source", &from_name))?;
                let to_id = name_to_place
                    .get(&to_name)
                    .cloned()
                    .ok_or_else(|| IrError::unknown("settle dest", &to_name))?;
                settles.push(SettleArc {
                    kind: st.kind,
                    from_place: from_id,
                    to_place: to_id,
                    weight: map_param(&st.amount)?,
                });
            }

            let ok_place = if let Some(ref ok_st) = t_decl.ok_target {
                let name = format!("#{}<{}>", ok_st.entity, ok_st.state);
                Some(
                    name_to_place
                        .get(&name)
                        .cloned()
                        .ok_or_else(|| IrError::unknown("ok state", &name))?,
                )
            } else {
                None
            };

            let err_place = if let Some(ref err_st) = t_decl.err_target {
                let name = format!("#{}<{}>", err_st.entity, err_st.state);
                Some(
                    name_to_place
                        .get(&name)
                        .cloned()
                        .ok_or_else(|| IrError::unknown("err state", &name))?,
                )
            } else {
                None
            };

            let mut inhibitors = Vec::new();
            for inh_st in &t_decl.inhibitors {
                let name = format!("#{}<{}>", inh_st.entity, inh_st.state);
                let pid = name_to_place
                    .get(&name)
                    .cloned()
                    .ok_or_else(|| IrError::unknown("inhibitor state", &name))?;
                inhibitors.push(pid);
            }

            let mut when_branches = Vec::new();
            for wb in &t_decl.when_branches {
                let l_name = format!("${}", wb.condition_ledger);
                let l_id = name_to_place
                    .get(&l_name)
                    .cloned()
                    .ok_or_else(|| IrError::unknown("when condition ledger", &l_name))?;
                let target_name = format!("#{}<{}>", wb.target.entity, wb.target.state);
                let target_id = name_to_place
                    .get(&target_name)
                    .cloned()
                    .ok_or_else(|| IrError::unknown("when branch target state", &target_name))?;
                when_branches.push(WhenBranchSpec {
                    condition_ledger: l_id,
                    op: wb.op,
                    threshold: map_param(&wb.threshold)?,
                    target_place: target_id,
                });
            }

            let guard = t_decl
                .guards
                .first()
                .map(|g| format!("!{}.{}", g.constitution, g.invariant_ident));

            let t_name = match &target {
                TransitionTargetKind::Actor(a) => format!("{}->*{}", src_name, a.name),
                TransitionTargetKind::DirectState(pid) => {
                    format!("{}->{}", src_name, places[pid.0 as usize].name)
                }
            };

            let task = t_decl.task.as_ref().map(TaskDescriptor::from_ast);

            transitions.push(Transition {
                id: tid,
                name: t_name,
                source_place: src_id,
                target,
                spends,
                settles,
                ok_place,
                err_place,
                guard,
                inhibitors,
                when_branches,
                task,
            });
        }

        Ok(EnterprisePetriNet {
            name: ast.name.clone(),
            places,
            transitions,
        })
    }
}

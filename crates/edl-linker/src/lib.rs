#![forbid(unsafe_code)]

pub mod bundle;
pub mod error;
pub use bundle::{
    compute_topology_hash, decode_hex_bytes, encode_hex_bytes, parse_verifying_key_hex,
    sha256_hex, ActorCapabilitySpec, BundleError, BundleSealInput, ProofAttestation,
    VerifiedEnterpriseBundle, VERIFIED_BUNDLE_FORMAT_VERSION,
};
pub use error::LinkerError;

use edl_ast::*;
use edl_ir::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;


#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkedPlace {
    pub id: PlaceId,
    pub name: String,
    pub kind: PlaceKind,
    pub holon_group: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedRegister {
    pub id: RegisterId,
    pub name: String,
    pub unit: String,
    pub init: i128,
    pub min: i128,
    pub max: i128,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkedController {
    pub id: u32,
    pub name: String,
    pub tick_sec: f64,
    pub probe_name: String,
    pub target_register: RegisterId,
    pub algo: ControlAlgorithm,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkedTransition {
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
    pub holon: String,
}

/// A competing variant resolved to its entry transition and its region. Anything that can
/// receive work competes the same way: an actor seat, a workflow, a department (holon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedVariant {
    pub name: String,
    /// Entry transition: the niche's work enters the variant here.
    pub transition: TransitionId,
    pub weight: u32,
    /// Transitions reachable only through this variant (entry included, ascending): the
    /// workflow or department the variant stands for. A unit of work is measured end to end
    /// across it. For a single actor seat it is just the entry.
    #[serde(default)]
    pub region: Vec<TransitionId>,
    /// Places consumed inside the region, excluding the niche source: a unit settling into one
    /// of these is still inside the variant; anywhere else, it has left.
    #[serde(default)]
    pub region_places: Vec<PlaceId>,
    /// Lineage: the variant this one was derived from.
    #[serde(default)]
    pub parent: Option<String>,
}

/// Places a transition can deliver a unit to (success, error and conditional branches).
fn outputs(t: &LinkedTransition) -> Vec<PlaceId> {
    let mut out: Vec<PlaceId> = t.ok_place.into_iter().chain(t.err_place).collect();
    if let TransitionTargetKind::DirectState(pid) = t.target {
        out.push(pid);
    }
    out.extend(t.when_branches.iter().map(|w| w.target_place));
    out
}

/// Fills each variant's region: transitions reachable from its entry without passing the niche
/// source, minus anything another variant of the same niche also reaches (shared downstream
/// work belongs to no single variant).
fn compute_regions(transitions: &[LinkedTransition], niche: &mut LinkedNiche) {
    let reach = |entry: TransitionId| {
        let mut seen = std::collections::BTreeSet::from([entry]);
        let mut frontier = vec![entry];
        while let Some(tid) = frontier.pop() {
            for place in outputs(&transitions[tid.0 as usize]) {
                if place == niche.source {
                    continue;
                }
                for t in transitions.iter().filter(|t| t.source_place == place) {
                    if seen.insert(t.id) {
                        frontier.push(t.id);
                    }
                }
            }
        }
        seen
    };
    let reached: Vec<std::collections::BTreeSet<TransitionId>> = niche.variants.iter().map(|v| reach(v.transition)).collect();
    for (i, v) in niche.variants.iter_mut().enumerate() {
        v.region = reached[i]
            .iter()
            .copied()
            .filter(|t| *t == v.transition || reached.iter().enumerate().all(|(j, r)| j == i || !r.contains(t)))
            .collect();
        let mut places: Vec<PlaceId> = v
            .region
            .iter()
            .map(|t| transitions[t.0 as usize].source_place)
            .filter(|p| *p != niche.source)
            .collect();
        places.sort();
        places.dedup();
        v.region_places = places;
    }
}

/// A sensing condition resolved to places.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LinkedCond {
    Count(PlaceId, u64),
    Active(PlaceId),
    Idle(Vec<PlaceId>),
    Signal(String),
}

/// A sensing rule resolved to places.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedSense {
    pub target: PlaceId,
    pub conds: Vec<LinkedCond>,
}

/// Blind-spot capabilities and the approved reviews an actor needs before working them unreviewed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedBlindSpots {
    pub capabilities: Vec<String>,
    pub proof: u64,
}

/// Steward seats and quorum, as declared.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkedStewards {
    pub seats: Vec<String>,
    pub quorum: u32,
}

/// A niche resolved to its source place and variant transitions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LinkedNiche {
    pub name: String,
    pub source: PlaceId,
    pub objectives: Vec<(edl_ast::ObjectiveDirection, edl_ast::ObjectiveMetric)>,
    pub variants: Vec<LinkedVariant>,
    /// Carrying capacity (routable variants at once), if declared.
    #[serde(default)]
    pub capacity: Option<u32>,
    /// Newborn runway in days, if declared.
    #[serde(default)]
    pub runway_days: Option<u64>,
    /// Per-niche policy overrides.
    #[serde(default)]
    pub policy: edl_ast::Policy,
}

impl LinkedNiche {
    /// A per-niche strategy choice (`policy: { key: ["value"] }`), else the design's.
    pub fn policy_choice<'a>(&'a self, net: &'a CyberneticPetriNet, key: &str) -> Option<&'a str> {
        let pick = |p: &'a edl_ast::Policy| match p.get(key) {
            Some(edl_ast::PolicyValue::List(items)) => items.first().map(String::as_str),
            _ => None,
        };
        pick(&self.policy).or_else(|| pick(&net.policy))
    }

    /// A numeric per-niche policy, if declared.
    pub fn policy_num(&self, key: &str) -> Option<f64> {
        match self.policy.get(key) {
            Some(edl_ast::PolicyValue::Number(n)) => Some(*n),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CyberneticPetriNet {
    pub name: String,
    pub places: Vec<LinkedPlace>,
    pub registers: Vec<LinkedRegister>,
    pub transitions: Vec<LinkedTransition>,
    pub controllers: Vec<LinkedController>,
    pub probes: Vec<ProbeDecl>,
    pub fused_ports: Vec<String>,
    /// Entities whose workflows are deprecated: no new work enters; in-flight work drains.
    #[serde(default)]
    pub deprecated_entities: Vec<String>,
    /// `(removed place, successor place)` by canonical name, applied on a live topology swap.
    #[serde(default)]
    pub migrations: Vec<(String, String)>,
    /// Niches whose variants the kernel splits work between.
    #[serde(default)]
    pub niches: Vec<LinkedNiche>,
    #[serde(default)]
    pub stewards: Option<LinkedStewards>,
    #[serde(default)]
    pub blind_spots: Option<LinkedBlindSpots>,
    /// Live starting marking (place, tokens) from `~fsm ... start: N`.
    #[serde(default)]
    pub live_marking: Vec<(PlaceId, u64)>,
    /// Revoking states (place, fall back to the performer) from `!revoke_on`.
    #[serde(default)]
    pub revocations: Vec<(PlaceId, bool)>,
    /// Queue for unproven or disputed costs (`!cost_exceptions_to`).
    #[serde(default)]
    pub cost_exception_queue: Option<PlaceId>,
    /// Declared design-level tunables (`@policy`).
    #[serde(default)]
    pub policy: edl_ast::Policy,
    /// Declared schedules (place, period in seconds).
    #[serde(default)]
    pub schedules: Vec<(PlaceId, u64)>,
    /// Declared channels (name, place).
    #[serde(default)]
    pub channels: Vec<(String, PlaceId)>,
    /// Declared sensing rules.
    #[serde(default)]
    pub senses: Vec<LinkedSense>,
    /// Declared work priority (entity tiers, highest first).
    #[serde(default)]
    pub priority: Vec<Vec<String>>,
    /// Declared ingress routes.
    #[serde(default)]
    pub ingress: Vec<edl_ast::IngressRoute>,
    /// Declared outbound actions, by the state that causes them.
    #[serde(default)]
    pub egress: Vec<edl_ast::EgressDecl>,
    /// Declared ledger roles, by ledger place name (`$Treasury`).
    #[serde(default)]
    pub ledger_roles: std::collections::BTreeMap<String, edl_ast::LedgerRole>,
}

impl CyberneticPetriNet {
    /// A numeric design-level policy (`@policy`), if declared.
    pub fn policy_num(&self, key: &str) -> Option<f64> {
        match self.policy.get(key) {
            Some(edl_ast::PolicyValue::Number(n)) => Some(*n),
            _ => None,
        }
    }

    /// A list-valued design-level policy, if declared.
    pub fn policy_list(&self, key: &str) -> Option<&[String]> {
        match self.policy.get(key) {
            Some(edl_ast::PolicyValue::List(items)) => Some(items),
            _ => None,
        }
    }

    pub fn find_place_by_name(&self, name: &str) -> Option<PlaceId> {
        self.places
            .iter()
            .position(|p| p.name == name)
            .map(|idx| PlaceId(idx as u32))
    }

    /// The first declared ledger with `role` (place name, e.g. `$Treasury`).
    pub fn ledger_with_role(&self, role: edl_ast::LedgerRole) -> Option<String> {
        self.places.iter().find(|p| self.ledger_roles.get(&p.name) == Some(&role)).map(|p| p.name.clone())
    }

    pub fn find_register_by_name(&self, name: &str) -> Option<RegisterId> {
        self.registers
            .iter()
            .position(|r| r.name == name)
            .map(|idx| RegisterId(idx as u32))
    }

    /// Computes the read set and write set of places touched by a transition.
    pub fn get_transition_footprint(
        &self,
        tid: TransitionId,
    ) -> (
        std::collections::HashSet<PlaceId>,
        std::collections::HashSet<PlaceId>,
    ) {
        let t = &self.transitions[tid.0 as usize];
        let mut read_set = std::collections::HashSet::new();
        let mut write_set = std::collections::HashSet::new();

        read_set.insert(t.source_place);
        write_set.insert(t.source_place);

        for inh in &t.inhibitors {
            read_set.insert(*inh);
        }
        for s in &t.spends {
            read_set.insert(s.place);
            write_set.insert(s.place);
        }
        for st in &t.settles {
            read_set.insert(st.from_place);
            write_set.insert(st.from_place);
            read_set.insert(st.to_place);
            write_set.insert(st.to_place);
        }
        if let Some(ok) = t.ok_place {
            write_set.insert(ok);
        }
        if let Some(err) = t.err_place {
            write_set.insert(err);
        }
        for wb in &t.when_branches {
            read_set.insert(wb.condition_ledger);
            write_set.insert(wb.target_place);
        }

        (read_set, write_set)
    }

    /// Verifies Bernstein's conditions (1966) for deterministic parallel execution:
    /// Two transitions are disjoint if their memory read/write footprints do not intersect.
    pub fn are_transitions_disjoint(&self, t1: TransitionId, t2: TransitionId) -> bool {
        let (r1, w1) = self.get_transition_footprint(t1);
        let (r2, w2) = self.get_transition_footprint(t2);

        w1.is_disjoint(&r2) && r1.is_disjoint(&w2) && w1.is_disjoint(&w2)
    }

    /// Partitions all transitions into independent parallel batches (shards) where
    /// transitions within each shard can execute concurrently without lock contention.
    pub fn partition_disjoint_transition_groups(&self) -> Vec<Vec<TransitionId>> {
        let mut groups: Vec<Vec<TransitionId>> = Vec::new();
        for tid_idx in 0..self.transitions.len() {
            let tid = TransitionId(tid_idx as u32);
            let mut placed = false;
            for group in &mut groups {
                let all_disjoint = group
                    .iter()
                    .all(|&other| self.are_transitions_disjoint(tid, other));
                if all_disjoint {
                    group.push(tid);
                    placed = true;
                    break;
                }
            }
            if !placed {
                groups.push(vec![tid]);
            }
        }
        groups
    }

    pub fn to_flat_petri_net(&self) -> EnterprisePetriNet {
        let places = self
            .places
            .iter()
            .map(|p| Place {
                id: p.id,
                name: p.name.clone(),
                kind: p.kind.clone(),
            })
            .collect();

        let transitions = self
            .transitions
            .iter()
            .map(|t| Transition {
                id: t.id,
                name: t.name.clone(),
                source_place: t.source_place,
                target: t.target.clone(),
                spends: t.spends.clone(),
                settles: t.settles.clone(),
                ok_place: t.ok_place,
                err_place: t.err_place,
                guard: t.guard.clone(),
                inhibitors: t.inhibitors.clone(),
                when_branches: t.when_branches.clone(),
                task: t.task.clone(),
            })
            .collect();

        EnterprisePetriNet {
            name: self.name.clone(),
            places,
            transitions,
        }
    }

    pub fn from_flat_net(net: &EnterprisePetriNet, reg_values: &[i128]) -> Self {
        let places = net
            .places
            .iter()
            .map(|p| LinkedPlace {
                id: p.id,
                name: p.name.clone(),
                kind: p.kind.clone(),
                holon_group: String::new(),
            })
            .collect();

        let transitions = net
            .transitions
            .iter()
            .map(|t| LinkedTransition {
                id: t.id,
                name: t.name.clone(),
                source_place: t.source_place,
                target: t.target.clone(),
                spends: t.spends.clone(),
                settles: t.settles.clone(),
                ok_place: t.ok_place,
                err_place: t.err_place,
                guard: t.guard.clone(),
                inhibitors: t.inhibitors.clone(),
                when_branches: t.when_branches.clone(),
                task: t.task.clone(),
                holon: String::new(),
            })
            .collect();

        let registers = reg_values
            .iter()
            .enumerate()
            .map(|(idx, &val)| LinkedRegister {
                id: RegisterId(idx as u32),
                name: format!("reg_{}", idx),
                unit: "units".to_string(),
                init: val,
                min: i128::MIN,
                max: i128::MAX,
            })
            .collect();

        CyberneticPetriNet {
            name: net.name.clone(),
            places,
            registers,
            transitions,
            controllers: Vec::new(),
            probes: Vec::new(),
            fused_ports: Vec::new(),
            deprecated_entities: Vec::new(),
            migrations: Vec::new(),
            niches: Vec::new(),
            stewards: None,
            blind_spots: None,
            live_marking: Vec::new(),
            revocations: Vec::new(),
            cost_exception_queue: None,
            policy: edl_ast::Policy::new(),
            schedules: Vec::new(),
            channels: Vec::new(),
            senses: Vec::new(),
            priority: Vec::new(),
            ingress: Vec::new(),
            egress: Vec::new(),
            ledger_roles: Default::default(),
        }
    }

    pub fn link(ast: &EnterpriseAst) -> Result<Self, LinkerError> {

        // 1. Verify Port Wires and Port Type Signatures
        let flattened_holons = ast.all_holons_flattened();
        let all_wires = ast.all_port_wires();
        let mut holon_map = HashMap::new();
        for h in &flattened_holons {
            holon_map.insert(h.name.clone(), h);
        }

        // Map fused port canonical names
        // e.g. "RndPod::out::#Feature<AUDITED>" -> "PORT::RndPod->CommercialPod::#Feature<AUDITED>"
        let mut port_fusions: HashMap<String, String> = HashMap::new();
        let mut fused_port_names = Vec::new();

        for wire in &all_wires {
            let from_h = holon_map.get(&wire.from_holon).ok_or_else(|| {
                LinkerError::UnknownHolon(format!("Wire references unknown from_holon: @{}", wire.from_holon))
            })?;
            let to_h = holon_map
                .get(&wire.to_holon)
                .ok_or_else(|| LinkerError::UnknownHolon(format!("Wire references unknown to_holon: @{}", wire.to_holon)))?;

            // E0501 PortTypeMismatch verification
            if from_h.out_ports.len() != to_h.in_ports.len() {
                return Err(LinkerError::PortTypeMismatch(format!(
                    "E0501 PortTypeMismatch: @{}.out has {} ports, but @{}.in expects {} ports (line {})",
                    wire.from_holon, from_h.out_ports.len(), wire.to_holon, to_h.in_ports.len(), wire.line
                )));
            }

            for (idx, (out_p, in_p)) in from_h
                .out_ports
                .iter()
                .zip(to_h.in_ports.iter())
                .enumerate()
            {
                if out_p != in_p {
                    return Err(LinkerError::PortTypeMismatch(format!(
                        "E0501 PortTypeMismatch: Port {} mismatch: @{}.out ({}) != @{}.in ({}) (line {})",
                        idx, wire.from_holon, out_p, wire.to_holon, in_p, wire.line
                    )));
                }


                let fused_name = format!("PORT::{}->{}::{}", wire.from_holon, wire.to_holon, out_p);
                fused_port_names.push(fused_name.clone());

                let out_key = format!("{}::out::{}", wire.from_holon, out_p);
                let in_key = format!("{}::in::{}", wire.to_holon, in_p);

                port_fusions.insert(out_key, fused_name.clone());
                port_fusions.insert(in_key, fused_name.clone());
                // Also general state lookup in the holon
                port_fusions.insert(
                    format!("{}::{}", wire.from_holon, out_p),
                    fused_name.clone(),
                );
                port_fusions.insert(format!("{}::{}", wire.to_holon, in_p), fused_name);
            }
        }

        // 2. Build Places Arena
        let mut places = Vec::new();
        let mut name_to_place: HashMap<String, PlaceId> = HashMap::new();

        // 2a. Ledgers
        for l in &ast.ledgers {
            let pid = PlaceId(places.len() as u32);
            let name = format!("${}", l.name);
            places.push(LinkedPlace {
                id: pid,
                name: name.clone(),
                kind: PlaceKind::LinearLedger {
                    balance: l.init,
                    floor: l.floor,
                    burn_rate_daily: l.burn_rate_daily,
                    unit: l.unit.clone(),
                },
                holon_group: "GLOBAL".to_string(),
            });
            name_to_place.insert(name, pid);
        }

        // 2b. Entity States and Fused Ports
        for fsm in &ast.fsms {
            for (i, state) in fsm.states.iter().enumerate() {
                let s_name = format!("#{}<{}>", fsm.entity, state);
                let initial_tokens = if i == 0 { 100 } else { 0 };

                // Check if this state is fused
                let mut is_fused = false;
                for fused_name in &fused_port_names {
                    if fused_name.ends_with(&s_name) {
                        if !name_to_place.contains_key(fused_name) {
                            let pid = PlaceId(places.len() as u32);
                            places.push(LinkedPlace {
                                id: pid,
                                name: fused_name.clone(),
                                kind: PlaceKind::EntityQueue {
                                    entity: fsm.entity.clone(),
                                    state: state.clone(),
                                    count: 0,
                                },
                                holon_group: "FUSED_PORT".to_string(),
                            });
                            name_to_place.insert(fused_name.clone(), pid);
                        }
                        is_fused = true;
                    }
                }

                // Normal un-fused place
                let pid = PlaceId(places.len() as u32);
                places.push(LinkedPlace {
                    id: pid,
                    name: s_name.clone(),
                    kind: PlaceKind::EntityQueue {
                        entity: fsm.entity.clone(),
                        state: state.clone(),
                        count: if is_fused { 0 } else { initial_tokens },
                    },
                    holon_group: "GLOBAL".to_string(),
                });
                name_to_place.insert(s_name, pid);
            }
        }

        // 3. Registers Arena
        let mut registers = Vec::new();
        let mut reg_map: HashMap<String, RegisterId> = HashMap::new();
        for (i, r) in ast.registers.iter().enumerate() {
            let rid = RegisterId(i as u32);
            registers.push(LinkedRegister {
                id: rid,
                name: r.name.clone(),
                unit: r.unit.clone(),
                init: r.init,
                min: r.min,
                max: r.max,
            });
            reg_map.insert(r.name.clone(), rid);
        }

        // 4. Controllers
        let mut controllers = Vec::new();
        for (i, c) in ast.controllers.iter().enumerate() {
            let reg_id = *reg_map
                .get(&c.writes_register)
                .ok_or_else(|| format!("Unknown register ^{}", c.writes_register))?;
            controllers.push(LinkedController {
                id: i as u32,
                name: c.name.clone(),
                tick_sec: c.tick_sec,
                probe_name: c.reads_probe.clone(),
                target_register: reg_id,
                algo: c.algo.clone(),
            });
        }

        // Helper to resolve state name taking port fusion into account
        let resolve_state_pid =
            |holon_opt: Option<&str>, sr: &StateRef| -> Result<PlaceId, String> {
                let bare_name = format!("#{}<{}>", sr.entity, sr.state);
                if let Some(hname) = holon_opt {
                    let lookup_key = format!("{}::{}", hname, bare_name);
                    if let Some(fused_name) = port_fusions.get(&lookup_key) {
                        if let Some(pid) = name_to_place.get(fused_name) {
                            return Ok(*pid);
                        }
                    }
                }
                name_to_place
                    .get(&bare_name)
                    .cloned()
                    .ok_or_else(|| format!("Unknown place {}", bare_name))
            };

        let map_param = |p: &ParamValue| -> Result<DynamicWeight, String> {
            match p {
                ParamValue::Fixed(w) => Ok(DynamicWeight::Fixed(*w)),
                ParamValue::Register(rname) => {
                    let rid = reg_map
                        .get(rname)
                        .ok_or_else(|| format!("Unknown register ^{}", rname))?;
                    Ok(DynamicWeight::FromReg(*rid))
                }
                ParamValue::Complement { base, reg } => {
                    let rid = reg_map
                        .get(reg)
                        .ok_or_else(|| format!("Unknown register ^{}", reg))?;
                    Ok(DynamicWeight::Complement {
                        base: *base,
                        reg: *rid,
                    })
                }
            }
        };

        let mut actors_map = HashMap::new();
        for a in &ast.actors {
            actors_map.insert(a.name.clone(), a);
        }
        for h in &flattened_holons {
            for a in &h.actors {
                actors_map.insert(a.name.clone(), a);
            }
        }

        // 5. Lower Transitions (with place fusion)
        let mut transitions = Vec::new();

        let process_transition = |t_decl: &TransitionDecl,
                                  holon_name: &str,
                                  transitions: &mut Vec<LinkedTransition>,
                                  actors_map: &HashMap<String, &ActorDecl>,
                                  name_to_place: &HashMap<String, PlaceId>|
         -> Result<(), String> {
            let tid = TransitionId(transitions.len() as u32);
            let holon_opt = if holon_name == "GLOBAL" {
                None
            } else {
                Some(holon_name)
            };
            let src_id = resolve_state_pid(holon_opt, &t_decl.source)?;

            let target = match &t_decl.target {
                TransitionTarget::Actor(aname) => {
                    let a_decl = actors_map
                        .get(aname)
                        .ok_or_else(|| format!("Unknown actor *{}", aname))?;
                    TransitionTargetKind::Actor(ActorSpec {
                        name: a_decl.name.clone(),
                        kind: a_decl.kind,
                        driver: a_decl.driver.clone(),
                        headcount: a_decl.headcount,
                        wage_daily: a_decl.wage_daily,
                        level: a_decl.level.clone(),
                        shifts: a_decl.shifts,
                        latency: a_decl.dist.latency.clone(),
                        pass: a_decl.dist.pass.clone(),
                        cost: a_decl.dist.cost.clone(),
                        scale_policy: a_decl.scale_policy.clone(),
                        capabilities: a_decl.skills.clone(),
                    })
                }
                TransitionTarget::State(st) => {
                    let st_id = resolve_state_pid(holon_opt, st)?;
                    TransitionTargetKind::DirectState(st_id)
                }
            };

            let mut spends = Vec::new();
            for s in &t_decl.spends {
                let l_name = format!("${}", s.ledger);
                let l_id = name_to_place
                    .get(&l_name)
                    .cloned()
                    .ok_or_else(|| format!("Unknown spend ledger {}", l_name))?;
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
                    .ok_or_else(|| format!("Unknown settle source {}", from_name))?;
                let to_id = name_to_place
                    .get(&to_name)
                    .cloned()
                    .ok_or_else(|| format!("Unknown settle dest {}", to_name))?;
                settles.push(SettleArc {
                    kind: st.kind,
                    from_place: from_id,
                    to_place: to_id,
                    weight: map_param(&st.amount)?,
                });
            }

            let ok_place = if let Some(ref ok_st) = t_decl.ok_target {
                Some(resolve_state_pid(holon_opt, ok_st)?)
            } else {
                None
            };

            let err_place = if let Some(ref err_st) = t_decl.err_target {
                Some(resolve_state_pid(holon_opt, err_st)?)
            } else {
                None
            };

            let mut inhibitors = Vec::new();
            for inh_st in &t_decl.inhibitors {
                inhibitors.push(resolve_state_pid(holon_opt, inh_st)?);
            }

            let mut when_branches = Vec::new();
            for wb in &t_decl.when_branches {
                let l_name = format!("${}", wb.condition_ledger);
                let l_id = name_to_place
                    .get(&l_name)
                    .cloned()
                    .ok_or_else(|| format!("Unknown when condition ledger {}", l_name))?;
                let target_id = resolve_state_pid(holon_opt, &wb.target)?;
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
            let t_name = format!("{}::{}", holon_name, t_decl.source);

            let task = t_decl.task.as_ref().map(TaskDescriptor::from_ast);

            transitions.push(LinkedTransition {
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
                holon: holon_name.to_string(),
            });

            Ok(())
        };

        // Top level transitions
        for t in &ast.transitions {
            process_transition(t, "GLOBAL", &mut transitions, &actors_map, &name_to_place)?;
        }

        // Holon transitions
        for h in &flattened_holons {
            for t in &h.transitions {
                process_transition(t, &h.name, &mut transitions, &actors_map, &name_to_place)?;
            }
        }

        let mut deprecated_entities = Vec::new();
        let mut migrations = Vec::new();
        for l in &ast.lifecycle {
            match l {
                edl_ast::LifecycleDecl::Deprecate { entity, .. } => deprecated_entities.push(entity.clone()),
                edl_ast::LifecycleDecl::Migrate { from, to, .. } => {
                    migrations.push((from.to_string(), to.to_string()))
                }
            }
        }

        let mut niches = Vec::new();
        for n in &ast.niches {
            let Some(&source) = name_to_place.get(&n.source.to_string()) else { continue };
            let variants = n
                .variants
                .iter()
                .filter_map(|v| {
                    let t = transitions.iter().find(|t| {
                        t.source_place == source
                            && match (&t.target, &v.target) {
                                (TransitionTargetKind::Actor(a), edl_ast::TransitionTarget::Actor(name)) => &a.name == name,
                                (TransitionTargetKind::DirectState(pid), edl_ast::TransitionTarget::State(s)) => {
                                    name_to_place.get(&s.to_string()) == Some(pid)
                                }
                                _ => false,
                            }
                    })?;
                    Some(LinkedVariant {
                        name: v.name.clone(),
                        transition: t.id,
                        weight: v.weight,
                        region: Vec::new(),
                        region_places: Vec::new(),
                        parent: v.parent.clone(),
                    })
                })
                .collect();
            let mut niche = LinkedNiche {
                name: n.name.clone(),
                source,
                objectives: n.objectives.clone(),
                variants,
                capacity: n.capacity,
                runway_days: n.runway_days,
                policy: n.policy.clone(),
            };
            compute_regions(&transitions, &mut niche);
            niches.push(niche);
        }

        Ok(CyberneticPetriNet {
            name: ast.name.clone(),
            places,
            registers,
            transitions,
            controllers,
            probes: ast.probes.clone(),
            fused_ports: fused_port_names,
            deprecated_entities,
            migrations,
            niches,
            stewards: ast.stewards.as_ref().map(|s| LinkedStewards { seats: s.seats.clone(), quorum: s.quorum }),
            blind_spots: ast.blind_spots.as_ref().map(|b| LinkedBlindSpots { capabilities: b.capabilities.clone(), proof: b.proof }),
            live_marking: ast
                .fsms
                .iter()
                .filter(|f| f.start > 0)
                .filter_map(|f| {
                    let first = f.states.first()?;
                    name_to_place.get(&format!("#{}<{}>", f.entity, first)).map(|pid| (*pid, f.start))
                })
                .collect(),
            revocations: ast
                .revocations
                .iter()
                .filter_map(|r| name_to_place.get(&r.state.to_string()).map(|pid| (*pid, r.performer)))
                .collect(),
            cost_exception_queue: ast.cost_exceptions_to.as_ref().and_then(|s| name_to_place.get(&s.to_string()).copied()),
            policy: ast.policy.clone(),
            channels: ast
                .channels
                .iter()
                .filter_map(|c| name_to_place.get(&c.state.to_string()).map(|pid| (c.name.clone(), *pid)))
                .collect(),
            senses: ast
                .senses
                .iter()
                .filter_map(|s| {
                    let place = |st: &edl_ast::StateRef| name_to_place.get(&st.to_string()).copied();
                    let conds = s
                        .conds
                        .iter()
                        .map(|c| {
                            Some(match c {
                                edl_ast::SenseCond::Count { state, at_least } => LinkedCond::Count(place(state)?, *at_least),
                                edl_ast::SenseCond::Active(st) => LinkedCond::Active(place(st)?),
                                edl_ast::SenseCond::Idle(states) => LinkedCond::Idle(states.iter().map(place).collect::<Option<Vec<_>>>()?),
                                edl_ast::SenseCond::Signal(n) => LinkedCond::Signal(n.clone()),
                            })
                        })
                        .collect::<Option<Vec<_>>>()?;
                    Some(LinkedSense { target: place(&s.target)?, conds })
                })
                .collect(),
            priority: ast.priority.clone(),
            ingress: ast.ingress.clone(),
            egress: ast.egress.clone(),
            ledger_roles: ast.ledgers.iter().filter_map(|l| l.role.map(|r| (format!("${}", l.name), r))).collect(),
            schedules: ast
                .schedules
                .iter()
                .filter_map(|sc| name_to_place.get(&sc.target.to_string()).map(|pid| (*pid, sc.period_sec.max(60))))
                .collect(),
        })
    }
}

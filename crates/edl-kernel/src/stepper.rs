use crate::cybernetic_stepper::execute_cybernetic_net;
use crate::prov::ProvLedger;
use edl_ast::*;
use edl_ir::*;
use edl_linker::CyberneticPetriNet;
use rand::Rng;
use rand_distr::{Beta, Distribution, Gamma, Normal};
use std::cmp::Ordering;

#[derive(Debug, Clone)]
pub struct InFlightToken {
    pub fire_at_sec: f64,
    pub transition_id: TransitionId,
    pub passed: bool,
    pub spends: Vec<(PlaceId, i128)>,
    pub settles: Vec<(PlaceId, PlaceId, i128)>,
    pub destination_place: Option<PlaceId>,
    pub driver_name: String,
    pub transition_name: String,
    pub actor_name: Option<String>,
}

impl PartialEq for InFlightToken {
    fn eq(&self, other: &Self) -> bool {
        self.fire_at_sec == other.fire_at_sec
    }
}

impl Eq for InFlightToken {}

impl PartialOrd for InFlightToken {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

// Min-heap ordering: lowest fire_at_sec comes first
impl Ord for InFlightToken {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .fire_at_sec
            .partial_cmp(&self.fire_at_sec)
            .unwrap_or(Ordering::Equal)
    }
}

#[derive(Debug, Clone)]
pub struct SimulationConfig {
    pub max_time_sec: f64,
    pub max_steps: usize,
    pub initial_work_units: u64,
}

impl Default for SimulationConfig {
    fn default() -> Self {
        Self {
            max_time_sec: 3600.0 * 24.0 * 30.0, // 30 days default
            max_steps: 100_000,
            initial_work_units: 100,
        }
    }
}

#[derive(Debug, Clone)]
pub struct SimulationResult {
    pub solvency_breached: bool,
    pub final_clock_sec: f64,
    pub completed_transitions: u64,
    pub places: Vec<Place>,
    pub prov_ledger: ProvLedger,
}

pub fn sample_latency<R: Rng>(dist: &DistSpec, rng: &mut R) -> f64 {
    match dist {
        DistSpec::LogNormal { mu, sigma } => {
            let safe_mu = if mu.is_finite() { *mu } else { 0.0 };
            let safe_sigma = if sigma.is_finite() {
                (*sigma).max(0.0001)
            } else {
                1.0
            };
            let z = match Normal::new(safe_mu, safe_sigma) {
                Ok(normal) => normal.sample(rng),
                Err(_) => 0.0,
            };
            let sample = z.exp();
            if sample.is_finite() {
                sample.max(0.001)
            } else {
                1.0
            }
        }
        DistSpec::Beta { alpha, beta } => {
            let a = if alpha.is_finite() {
                (*alpha).max(0.001)
            } else {
                1.0
            };
            let b_param = if beta.is_finite() {
                (*beta).max(0.001)
            } else {
                1.0
            };
            match Beta::new(a, b_param) {
                Ok(b) => b.sample(rng).max(0.001),
                Err(_) => 0.5,
            }
        }
        DistSpec::Gamma { shape, scale } => {
            let k = if shape.is_finite() {
                (*shape).max(0.001)
            } else {
                1.0
            };
            let theta = if scale.is_finite() {
                (*scale).max(0.001)
            } else {
                1.0
            };
            match Gamma::new(k, theta) {
                Ok(g) => g.sample(rng).max(0.001),
                Err(_) => 1.0,
            }
        }
    }
}

pub fn sample_pass<R: Rng>(dist: &DistSpec, rng: &mut R) -> bool {
    match dist {
        DistSpec::Beta { alpha, beta } => {
            let a = if alpha.is_finite() {
                (*alpha).max(0.001)
            } else {
                1.0
            };
            let b_param = if beta.is_finite() {
                (*beta).max(0.001)
            } else {
                1.0
            };
            let pass_prob: f64 = match Beta::new(a, b_param) {
                Ok(b) => b.sample(rng),
                Err(_) => 0.5,
            };
            rng.gen::<f64>() < pass_prob
        }
        _ => rng.gen::<f64>() < 0.95,
    }
}

pub fn execute_petri_net<R: Rng>(
    net: &EnterprisePetriNet,
    config: &SimulationConfig,
    rng: &mut R,
    reg_values: &[i128],
) -> SimulationResult {
    let c_net = CyberneticPetriNet::from_flat_net(net, reg_values);
    let c_res = execute_cybernetic_net(&c_net, config, rng);

    let places = c_res
        .places
        .into_iter()
        .map(|lp| Place {
            id: lp.id,
            name: lp.name,
            kind: lp.kind,
        })
        .collect();

    SimulationResult {
        solvency_breached: c_res.solvency_breached,
        final_clock_sec: c_res.final_clock_sec,
        completed_transitions: c_res.completed_transitions,
        places,
        prov_ledger: c_res.prov_ledger,
    }
}

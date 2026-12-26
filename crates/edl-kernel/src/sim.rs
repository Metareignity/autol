use crate::stepper::{execute_petri_net, SimulationConfig, SimulationResult};
use edl_ir::*;
use rand::SeedableRng;
use rayon::prelude::*;
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct MonteCarloSummary {
    pub total_runs: usize,
    pub successful_runs: usize,
    pub survival_rate_pct: f64,
    pub mean_ending_treasury: f64,
    pub min_ending_treasury: i128,
    pub max_ending_treasury: i128,
    pub total_completed_transitions: u64,
    pub elapsed_wall_time_ms: u128,
}

/// Monte Carlo over the flat net, watching the first declared ledger.
pub fn run_monte_carlo(
    net: &EnterprisePetriNet,
    runs: usize,
    days: f64,
    reg_values: &[i128],
) -> MonteCarloSummary {
    run_monte_carlo_watching(net, None, runs, days, reg_values)
}

/// Monte Carlo over the flat net, watching `watch` (the operating ledger), else the first ledger.
pub fn run_monte_carlo_watching(
    net: &EnterprisePetriNet,
    watch: Option<&str>,
    runs: usize,
    days: f64,
    reg_values: &[i128],
) -> MonteCarloSummary {
    let start_wall = Instant::now();
    let config = SimulationConfig {
        max_time_sec: days * 86400.0,
        max_steps: 10_000,
        initial_work_units: 100,
    };

    let treasury_pid = watch
        .and_then(|name| net.find_place_by_name(name))
        .or_else(|| {
            net.places
                .iter()
                .find(|p| matches!(p.kind, PlaceKind::LinearLedger { .. }))
                .map(|p| p.id)
        });

    let results: Vec<SimulationResult> = (0..runs)
        .into_par_iter()
        .map(|seed| {
            let mut rng = rand::rngs::StdRng::seed_from_u64((seed as u64) + 1337);
            execute_petri_net(net, &config, &mut rng, reg_values)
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

pub(crate) fn summarize_monte_carlo<R>(
    runs: usize,
    start_wall: Instant,
    results: &[R],
    breached: impl Fn(&R) -> bool,
    completed: impl Fn(&R) -> u64,
    ending_balance: impl Fn(&R) -> i128,
) -> MonteCarloSummary {
    let mut successful_runs = 0usize;
    let mut ending_treasuries = Vec::with_capacity(runs);
    let mut total_completed = 0u64;

    for res in results {
        if !breached(res) {
            successful_runs += 1;
        }
        total_completed += completed(res);
        ending_treasuries.push(ending_balance(res));
    }

    let survival_rate_pct = if runs > 0 {
        (successful_runs as f64 / runs as f64) * 100.0
    } else {
        100.0
    };
    let mean_ending_treasury = if runs > 0 {
        ending_treasuries.iter().copied().sum::<i128>() as f64 / runs as f64
    } else {
        0.0
    };
    let min_ending_treasury = ending_treasuries.iter().copied().min().unwrap_or(0);
    let max_ending_treasury = ending_treasuries.iter().copied().max().unwrap_or(0);
    let elapsed_wall_time_ms = start_wall.elapsed().as_millis();

    MonteCarloSummary {
        total_runs: runs,
        successful_runs,
        survival_rate_pct,
        mean_ending_treasury,
        min_ending_treasury,
        max_ending_treasury,
        total_completed_transitions: total_completed,
        elapsed_wall_time_ms,
    }
}

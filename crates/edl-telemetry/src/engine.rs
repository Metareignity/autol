use crate::formulas::MetricFormula;
use crate::windows::RollingWindowBuffer;
use edl_ir::PlaceKind;
use edl_runtime::LiveCloudKernel;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Supervisory Telemetry & Custom Metric Engine.
/// Computes derived KPIs (Runway, P95 Latency, WIP, Burn Rates) on a non-blocking read snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TelemetryEngine {
    pub metrics: HashMap<String, MetricFormula>,
    pub actor_latencies: HashMap<String, RollingWindowBuffer>,
    pub actor_completions: HashMap<String, RollingWindowBuffer>,
    pub ledger_burns: HashMap<String, RollingWindowBuffer>,
}

impl TelemetryEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a new custom metric formula.
    pub fn register_metric(&mut self, name: &str, formula: MetricFormula) {
        self.metrics.insert(name.to_string(), formula);
    }

    /// Ingests a task completion event to update latency and throughput windows.
    pub fn record_task_completion(&mut self, actor: &str, latency_sec: f64, timestamp_sec: f64) {
        self.actor_latencies
            .entry(actor.to_string())
            .or_default()
            .record(timestamp_sec, latency_sec);

        self.actor_completions
            .entry(actor.to_string())
            .or_default()
            .record(timestamp_sec, 1.0);
    }

    /// Ingests an operational ledger burn event.
    pub fn record_ledger_burn(&mut self, ledger: &str, amount: f64, timestamp_sec: f64) {
        self.ledger_burns
            .entry(ledger.to_string())
            .or_default()
            .record(timestamp_sec, amount);
    }

    /// Evaluates a single formula against current microkernel state safely.
    pub fn evaluate(&self, kernel: &LiveCloudKernel, formula: &MetricFormula) -> f64 {
        let now = kernel.clock_sec;

        match formula {
            MetricFormula::RawProbe(probe_name) => kernel.sample_probe(probe_name).unwrap_or(0.0),

            MetricFormula::QueueDepth(queue_name) => {
                if let Some(pid) = kernel.net.find_place_by_name(queue_name) {
                    match kernel.net.places[pid.0 as usize].kind {
                        PlaceKind::EntityQueue { count, .. } => count as f64,
                        _ => 0.0,
                    }
                } else {
                    0.0
                }
            }

            MetricFormula::LedgerBalance(ledger_name) => {
                let canonical = if ledger_name.starts_with('$') {
                    ledger_name.clone()
                } else {
                    format!("${}", ledger_name)
                };
                if let Some(pid) = kernel.net.find_place_by_name(&canonical) {
                    match kernel.net.places[pid.0 as usize].kind {
                        PlaceKind::LinearLedger { balance, .. } => balance as f64,
                        _ => 0.0,
                    }
                } else {
                    0.0
                }
            }

            MetricFormula::RegisterValue(reg_name) => {
                if let Some(rid) = kernel.net.find_register_by_name(reg_name) {
                    kernel.reg_values[rid.0 as usize] as f64
                } else {
                    0.0
                }
            }

            MetricFormula::BurnRate { ledger, window_sec } => {
                if let Some(buf) = self.ledger_burns.get(ledger) {
                    let total_burn = buf.sum(now, *window_sec);
                    // Standardized to daily burn: (burn / window_sec) * 86,400 sec/day
                    if *window_sec > 0.0 {
                        (total_burn / window_sec) * 86_400.0
                    } else {
                        0.0
                    }
                } else {
                    // Fall back to static daily burn rate declared on ledger
                    let canonical = if ledger.starts_with('$') {
                        ledger.clone()
                    } else {
                        format!("${}", ledger)
                    };
                    if let Some(pid) = kernel.net.find_place_by_name(&canonical) {
                        match kernel.net.places[pid.0 as usize].kind {
                            PlaceKind::LinearLedger {
                                burn_rate_daily, ..
                            } => burn_rate_daily,
                            _ => 0.0,
                        }
                    } else {
                        0.0
                    }
                }
            }

            MetricFormula::Throughput { actor, window_sec } => {
                if let Some(buf) = self.actor_completions.get(actor) {
                    let count = buf.count(now, *window_sec) as f64;
                    // Standardized to tasks per hour: (count / window_sec) * 3600 sec/hr
                    if *window_sec > 0.0 {
                        (count / window_sec) * 3600.0
                    } else {
                        0.0
                    }
                } else {
                    0.0
                }
            }

            MetricFormula::RunwayMonths { ledger, window_sec } => {
                let balance = self.evaluate(kernel, &MetricFormula::LedgerBalance(ledger.clone()));
                let daily_burn = self.evaluate(
                    kernel,
                    &MetricFormula::BurnRate {
                        ledger: ledger.clone(),
                        window_sec: *window_sec,
                    },
                );
                let monthly_burn = daily_burn * 30.0;

                if monthly_burn > 0.0 {
                    (balance / monthly_burn).max(0.0)
                } else {
                    999.0 // Infinite runway if burn is zero
                }
            }

            MetricFormula::LatencyQuantile {
                actor,
                quantile,
                window_sec,
            } => {
                if let Some(buf) = self.actor_latencies.get(actor) {
                    buf.quantile(now, *window_sec, *quantile)
                } else {
                    // Fall back to empirical mean
                    if let Some(post) = kernel.posteriors.get(actor) {
                        post.mean_latency()
                    } else {
                        0.0
                    }
                }
            }

            MetricFormula::WipDwellTime {
                queue,
                actor,
                window_sec,
            } => {
                let l_queue = self.evaluate(kernel, &MetricFormula::QueueDepth(queue.clone()));
                let throughput_per_sec = if let Some(buf) = self.actor_completions.get(actor) {
                    buf.rate(now, *window_sec)
                } else {
                    0.0
                };

                // Little's Law: W = L / lambda
                if throughput_per_sec > 0.0 {
                    l_queue / throughput_per_sec
                } else {
                    0.0
                }
            }

            MetricFormula::Ratio(a, b) => {
                let val_a = self.evaluate(kernel, a);
                let val_b = self.evaluate(kernel, b);
                if val_b.abs() > 1e-9 {
                    val_a / val_b
                } else {
                    0.0
                }
            }

            MetricFormula::Difference(a, b) => self.evaluate(kernel, a) - self.evaluate(kernel, b),

            MetricFormula::Product(a, b) => self.evaluate(kernel, a) * self.evaluate(kernel, b),

            MetricFormula::Sum(a, b) => self.evaluate(kernel, a) + self.evaluate(kernel, b),
        }
    }

    /// Evaluates all registered custom metrics against current kernel state.
    pub fn evaluate_all(&self, kernel: &LiveCloudKernel) -> HashMap<String, f64> {
        let mut results = HashMap::new();
        for (name, formula) in &self.metrics {
            results.insert(name.clone(), self.evaluate(kernel, formula));
        }
        results
    }

    /// Formats all custom metrics in standard Prometheus OpenMetrics text format.
    /// Output is deterministically sorted by metric name and strictly ASCII-sanitized.
    pub fn export_prometheus(&self, kernel: &LiveCloudKernel) -> String {
        let mut out = String::new();
        out.push_str("# Autonomous Enterprise Telemetry OpenMetrics Exporter\n");

        let mut names: Vec<&String> = self.metrics.keys().collect();
        names.sort();

        for name in names {
            let formula = &self.metrics[name];
            let raw_val = self.evaluate(kernel, formula);
            let formatted = if raw_val.is_finite() {
                format!("{:.4}", raw_val)
            } else if raw_val.is_nan() {
                "NaN".to_string()
            } else if raw_val.is_sign_positive() {
                "+Inf".to_string()
            } else {
                "-Inf".to_string()
            };
            let safe_name = name.replace(|c: char| !c.is_ascii_alphanumeric() && c != '_', "_");
            out.push_str(&format!("# TYPE enterprise_{} gauge\n", safe_name));
            out.push_str(&format!("enterprise_{} {}\n", safe_name, formatted));
        }

        out
    }
}

use serde::{Deserialize, Serialize};

/// Mathematical formulas for custom derived business and operational metrics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum MetricFormula {
    /// Reads a kernel raw probe directly
    RawProbe(String),
    /// Current number of tokens in an entity place (e.g. "#Task<OPEN>")
    QueueDepth(String),
    /// Current balance of a linear ledger (e.g. "$Treasury")
    LedgerBalance(String),
    /// Current integer value of a control register (e.g. "%MaxConcurrency")
    RegisterValue(String),
    /// Rolling operational burn rate ($/day) over a time window
    BurnRate { ledger: String, window_sec: f64 },
    /// Rolling task throughput (completions / hour) over a time window
    Throughput { actor: String, window_sec: f64 },
    /// Estimated cash runway in months: Balance / (DailyBurn * 30.0)
    RunwayMonths { ledger: String, window_sec: f64 },
    /// Latency quantile (e.g. 0.95 for P95) of an actor over a time window
    LatencyQuantile {
        actor: String,
        quantile: f64,
        window_sec: f64,
    },
    /// Work-in-Progress dwell time (Little's Law: L / lambda) in seconds
    WipDwellTime {
        queue: String,
        actor: String,
        window_sec: f64,
    },
    /// Ratio of two metrics (A / B) with divide-by-zero protection
    Ratio(Box<MetricFormula>, Box<MetricFormula>),
    /// Difference between two metrics (A - B)
    Difference(Box<MetricFormula>, Box<MetricFormula>),
    /// Product of two metrics (A * B)
    Product(Box<MetricFormula>, Box<MetricFormula>),
    /// Sum of two metrics (A + B)
    Sum(Box<MetricFormula>, Box<MetricFormula>),
}

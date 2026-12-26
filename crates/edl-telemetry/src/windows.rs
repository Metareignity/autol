use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Default hard cap on retained samples per rolling window buffer (guards against OOM).
pub const DEFAULT_MAX_SAMPLES: usize = 10_000;

/// Time-windowed bounded ring buffer tracking telemetry events with timestamps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollingWindowBuffer {
    /// Ordered queue of (timestamp_sec, value)
    samples: VecDeque<(f64, f64)>,
    #[serde(default = "default_max_samples")]
    max_samples: usize,
}

fn default_max_samples() -> usize {
    DEFAULT_MAX_SAMPLES
}

impl Default for RollingWindowBuffer {
    fn default() -> Self {
        Self::new()
    }
}

impl RollingWindowBuffer {
    pub fn new() -> Self {
        Self::with_capacity(DEFAULT_MAX_SAMPLES)
    }

    pub fn with_capacity(max_samples: usize) -> Self {
        Self {
            samples: VecDeque::new(),
            max_samples: max_samples.max(1),
        }
    }

    /// Records a finite sample at a finite timestamp, evicting the oldest entry if full.
    /// Non-finite (`NaN`, `±Inf`) timestamps or values are ignored to prevent metric poisoning.
    pub fn record(&mut self, timestamp_sec: f64, val: f64) {
        if !timestamp_sec.is_finite() || !val.is_finite() {
            return;
        }
        while self.samples.len() >= self.max_samples {
            self.samples.pop_front();
        }
        self.samples.push_back((timestamp_sec, val));
    }

    /// Current number of retained samples.
    pub fn len(&self) -> usize {
        self.samples.len()
    }

    pub fn is_empty(&self) -> bool {
        self.samples.is_empty()
    }

    /// Prunes samples older than `current_time - window_sec`.
    pub fn prune(&mut self, current_time: f64, window_sec: f64) {
        let cutoff = current_time - window_sec;
        while let Some(&(t, _)) = self.samples.front() {
            if t < cutoff {
                self.samples.pop_front();
            } else {
                break;
            }
        }
    }

    /// Computes the sum of all sample values currently in the window.
    pub fn sum(&self, current_time: f64, window_sec: f64) -> f64 {
        let cutoff = current_time - window_sec;
        self.samples
            .iter()
            .filter(|(t, _)| *t >= cutoff)
            .map(|(_, v)| *v)
            .sum()
    }

    /// Computes rate per second (or per unit time) over the window.
    pub fn rate(&self, current_time: f64, window_sec: f64) -> f64 {
        let s = self.sum(current_time, window_sec);
        if window_sec > 0.0 {
            s / window_sec
        } else {
            0.0
        }
    }

    /// Computes count of events in the window.
    pub fn count(&self, current_time: f64, window_sec: f64) -> usize {
        let cutoff = current_time - window_sec;
        self.samples.iter().filter(|(t, _)| *t >= cutoff).count()
    }

    /// Computes the empirical quantile (e.g. 0.95 for P95) of values in the window.
    pub fn quantile(&self, current_time: f64, window_sec: f64, q: f64) -> f64 {
        let cutoff = current_time - window_sec;
        let mut vals: Vec<f64> = self
            .samples
            .iter()
            .filter(|(t, _)| *t >= cutoff)
            .map(|(_, v)| *v)
            .collect();

        if vals.is_empty() {
            return 0.0;
        }

        vals.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
        let clamped_q = q.clamp(0.0, 1.0);
        let idx = ((vals.len() as f64 - 1.0) * clamped_q).round() as usize;
        vals[idx]
    }
}

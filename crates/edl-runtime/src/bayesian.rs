use edl_ast::{DifficultyBand, TaskCategory};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LiveActorPosterior {
    pub actor_name: String,
    // Beta-Bernoulli conjugate moments
    pub beta_alpha: f64,
    pub beta_beta: f64,
    // Online Welford in log-space (x = ln(max(1.0, latency_ms/sec)))
    pub welford_n: u64,
    pub log_latency_mean: f64,
    pub log_latency_m2: f64,
}

impl LiveActorPosterior {
    pub fn new(
        actor_name: &str,
        prior_alpha: f64,
        prior_beta: f64,
        prior_mu: f64,
        prior_sigma: f64,
    ) -> Self {
        Self {
            actor_name: actor_name.to_string(),
            beta_alpha: prior_alpha.max(0.1),
            beta_beta: prior_beta.max(0.1),
            welford_n: 1,
            log_latency_mean: prior_mu,
            log_latency_m2: prior_sigma * prior_sigma,
        }
    }

    /// Observe transition outcome and update Beta-Bernoulli conjugate distribution
    pub fn observe_pass_outcome(&mut self, passed: bool) {
        if passed {
            self.beta_alpha += 1.0;
        } else {
            self.beta_beta += 1.0;
        }
    }

    /// Observe transition latency and update LogNormal moments via online Welford in log-space
    pub fn observe_latency(&mut self, latency_sec: f64) {
        let x = (latency_sec.max(0.001)).ln();
        self.welford_n += 1;
        let delta = x - self.log_latency_mean;
        self.log_latency_mean += delta / (self.welford_n as f64);
        let delta2 = x - self.log_latency_mean;
        self.log_latency_m2 += delta * delta2;
    }

    /// Combined observation
    pub fn observe(&mut self, latency_sec: f64, passed: bool) {
        self.observe_pass_outcome(passed);
        self.observe_latency(latency_sec);
    }

    /// Empirical mean pass probability: alpha / (alpha + beta)
    pub fn empirical_pass_rate(&self) -> f64 {
        self.beta_alpha / (self.beta_alpha + self.beta_beta)
    }

    /// Estimated LogNormal parameter mu (mean in log-space)
    pub fn log_mu(&self) -> f64 {
        self.log_latency_mean
    }

    /// Estimated LogNormal parameter sigma (sample standard deviation in log-space)
    pub fn log_sigma(&self) -> f64 {
        if self.welford_n > 1 {
            (self.log_latency_m2 / (self.welford_n - 1) as f64).sqrt()
        } else {
            self.log_latency_m2.sqrt()
        }
    }

    /// Empirical mean latency in seconds
    pub fn mean_latency(&self) -> f64 {
        self.log_latency_mean.exp().max(0.01)
    }
}

/// Summary report for an actor's competency in a specific category and difficulty band
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CategoryScoreSummary {
    pub category: TaskCategory,
    pub difficulty: DifficultyBand,
    pub pass_rate_pct: f64,
    pub completed_tasks: u64,
    pub mean_latency_sec: f64,
}

/// 3D Bayesian Competency Tensor tracking empirical accuracy and latency
/// across the space of [Agent × TaskCategory × DifficultyBand].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AgentCompetencyTensor {
    posteriors: HashMap<(String, TaskCategory, DifficultyBand), LiveActorPosterior>,
    actor_priors: HashMap<String, (f64, f64)>,
}

impl AgentCompetencyTensor {
    pub fn new() -> Self {
        Self {
            posteriors: HashMap::new(),
            actor_priors: HashMap::new(),
        }
    }

    /// Registers base prior moments for an actor role
    pub fn register_actor_prior(&mut self, actor_name: &str, alpha: f64, beta: f64) {
        self.actor_priors.insert(actor_name.to_string(), (alpha, beta));
    }

    /// Records a verified task outcome and updates the 3D tensor moments
    pub fn observe_outcome(
        &mut self,
        actor_name: &str,
        category: TaskCategory,
        difficulty: DifficultyBand,
        latency_sec: f64,
        passed: bool,
    ) {
        let key = (actor_name.to_string(), category, difficulty);
        let default_prior = self
            .actor_priors
            .get(actor_name)
            .cloned()
            .unwrap_or((8.0, 1.0));

        let entry = self.posteriors.entry(key).or_insert_with(|| {
            LiveActorPosterior::new(actor_name, default_prior.0, default_prior.1, 1.0, 0.3)
        });

        entry.observe(latency_sec, passed);
    }

    /// Empirical pass rate for an agent on a specific task category and difficulty band
    pub fn empirical_pass_rate(
        &self,
        actor_name: &str,
        category: TaskCategory,
        difficulty: DifficultyBand,
    ) -> f64 {
        let key = (actor_name.to_string(), category, difficulty);
        if let Some(post) = self.posteriors.get(&key) {
            post.empirical_pass_rate()
        } else if let Some((alpha, beta)) = self.actor_priors.get(actor_name) {
            alpha / (alpha + beta)
        } else {
            0.85
        }
    }

    /// Evaluates whether an agent has satisfied graduation criteria across its target difficulty band
    pub fn is_promotable(
        &self,
        actor_name: &str,
        target_band: DifficultyBand,
        min_pass_rate: f64,
        min_tasks: u64,
    ) -> bool {
        let mut total_tasks = 0u64;
        let mut weighted_pass = 0.0;

        for ((act, _cat, diff), post) in &self.posteriors {
            if act == actor_name && *diff >= target_band {
                let n = post.welford_n.saturating_sub(1);
                total_tasks += n;
                weighted_pass += post.empirical_pass_rate() * (n as f64);
            }
        }

        if total_tasks < min_tasks {
            return false;
        }

        let mean_rate = weighted_pass / (total_tasks as f64);
        mean_rate >= min_pass_rate
    }

    /// Returns a structured summary of an actor's competencies across all categories
    pub fn actor_summary(&self, actor_name: &str) -> Vec<CategoryScoreSummary> {
        let mut summaries = Vec::new();
        for ((act, cat, diff), post) in &self.posteriors {
            if act == actor_name {
                summaries.push(CategoryScoreSummary {
                    category: *cat,
                    difficulty: *diff,
                    pass_rate_pct: post.empirical_pass_rate() * 100.0,
                    completed_tasks: post.welford_n.saturating_sub(1),
                    mean_latency_sec: post.mean_latency(),
                });
            }
        }
        summaries.sort_by(|a, b| {
            b.difficulty
                .cmp(&a.difficulty)
                .then_with(|| b.completed_tasks.cmp(&a.completed_tasks))
        });
        summaries
    }
}

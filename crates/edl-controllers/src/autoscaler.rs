use edl_ast::{RoleScalePolicy, ScalingSignalDecl};
use serde::{Deserialize, Serialize};

/// Dynamic Closed-Loop Autoscaler for Actor Roles.
/// Implements Little's Law queue-driven capacity adjustments, STL solvency governors,
/// and cooldown hysteresis to prevent worker thrashing while enabling scale-to-zero.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RoleAutoscaler {
    pub role_name: String,
    pub policy: RoleScalePolicy,
    pub current_active: u32,
    pub in_flight_tasks: u32,
    pub last_scale_change_sec: f64,
}

impl RoleAutoscaler {
    /// Creates a new autoscaler for a given role and scaling policy.
    pub fn new(role_name: String, policy: RoleScalePolicy) -> Self {
        let initial_active = policy.min_workers;
        Self {
            role_name,
            policy,
            current_active: initial_active,
            in_flight_tasks: 0,
            last_scale_change_sec: 0.0,
        }
    }

    /// Computes and adjusts desired active worker count given the observed signal value,
    /// current timestamp (in seconds), and enterprise financial runway (in days).
    pub fn compute_desired_workers(
        &mut self,
        signal_val: f64,
        clock_sec: f64,
        solvency_runway_days: f64,
    ) -> u32 {
        let target_batch = if self.policy.target_batch_size <= 0.0 {
            1.0
        } else {
            self.policy.target_batch_size
        };

        let raw_desired = match &self.policy.signal {
            Some(ScalingSignalDecl::Fixed(n)) => *n,
            _ => {
                if signal_val <= 0.0 {
                    0
                } else {
                    (signal_val / target_batch).ceil() as u32
                }
            }
        };

        // Closed-Loop STL Solvency Governor:
        // When runway drops below 60 days, dynamically throttle concurrency to protect enterprise cash.
        let throttle_factor = if solvency_runway_days >= 60.0 {
            1.0
        } else if solvency_runway_days <= 0.0 {
            0.0
        } else {
            (solvency_runway_days / 60.0).clamp(0.0, 1.0)
        };

        let governed_desired = ((raw_desired as f64) * throttle_factor).floor() as u32;

        // Clamp between min_workers and max_workers
        let clamped_desired = governed_desired.clamp(self.policy.min_workers, self.policy.max_workers);

        if clamped_desired > self.current_active {
            // Scale up immediately by up to scale_up_step
            let step = self.policy.scale_up_step.max(1);
            let next_active = (self.current_active + step)
                .min(clamped_desired)
                .min(self.policy.max_workers);

            if next_active != self.current_active {
                self.current_active = next_active;
                self.last_scale_change_sec = clock_sec;
            }
        } else if clamped_desired < self.current_active {
            // Scale down only after cooldown_sec has passed (hysteresis debounce)
            if clock_sec - self.last_scale_change_sec >= self.policy.cooldown_sec {
                self.current_active = clamped_desired;
                self.last_scale_change_sec = clock_sec;
            }
        }

        self.current_active
    }

    /// Checks whether the role has available worker capacity to accept a new task.
    pub fn can_dispatch(&self) -> bool {
        self.in_flight_tasks < self.current_active
    }

    /// Increments in-flight task count when a task is scheduled or dispatched.
    pub fn on_task_started(&mut self) {
        self.in_flight_tasks = self.in_flight_tasks.saturating_add(1);
    }

    /// Decrements in-flight task count when a task finishes.
    pub fn on_task_completed(&mut self) {
        self.in_flight_tasks = self.in_flight_tasks.saturating_sub(1);
    }

    /// Scale-to-zero / idle worker reaper: resets capacity to min_workers if no tasks are in-flight
    /// and cooldown duration has expired.
    pub fn reap_idle_workers(&mut self, clock_sec: f64) -> u32 {
        if self.in_flight_tasks == 0
            && self.current_active > self.policy.min_workers
            && clock_sec - self.last_scale_change_sec >= self.policy.cooldown_sec
        {
            self.current_active = self.policy.min_workers;
            self.last_scale_change_sec = clock_sec;
        }
        self.current_active
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_queue_policy() -> RoleScalePolicy {
        RoleScalePolicy {
            min_workers: 0,
            max_workers: 8,
            target_batch_size: 2.0,
            scale_up_step: 4,
            cooldown_sec: 60.0,
            signal: Some(ScalingSignalDecl::QueueDepth("#Feature<BACKLOG>".to_string())),
            max_spend_rate_hourly_usd: Some(50.0),
        }
    }

    #[test]
    fn test_autoscaler_instant_scale_up() {
        let mut scaler = RoleAutoscaler::new("SeniorDev".to_string(), sample_queue_policy());
        assert_eq!(scaler.current_active, 0);
        assert!(!scaler.can_dispatch());

        // Queue arrives: 6 items in backlog. Target batch = 2 -> raw desired = 3.
        // Step is 4, so active becomes 3.
        let active = scaler.compute_desired_workers(6.0, 10.0, 120.0);
        assert_eq!(active, 3);
        assert_eq!(scaler.current_active, 3);
        assert!(scaler.can_dispatch());

        scaler.on_task_started();
        scaler.on_task_started();
        assert_eq!(scaler.in_flight_tasks, 2);
        assert!(scaler.can_dispatch());

        scaler.on_task_started();
        assert_eq!(scaler.in_flight_tasks, 3);
        assert!(!scaler.can_dispatch());
    }

    #[test]
    fn test_autoscaler_cooldown_scale_down() {
        let mut scaler = RoleAutoscaler::new("SeniorDev".to_string(), sample_queue_policy());
        // Scale up to 4 at t = 100
        scaler.compute_desired_workers(8.0, 100.0, 120.0);
        assert_eq!(scaler.current_active, 4);

        // Queue drops to 0 at t = 120 (only 20s elapsed, cooldown is 60s)
        let active = scaler.compute_desired_workers(0.0, 120.0, 120.0);
        assert_eq!(active, 4); // Still 4 due to cooldown debounce!

        // At t = 165 (65s elapsed > 60s cooldown)
        let active_reaped = scaler.compute_desired_workers(0.0, 165.0, 120.0);
        assert_eq!(active_reaped, 0); // Scaled down to min_workers (0)!
    }

    #[test]
    fn test_autoscaler_stl_solvency_throttling() {
        let mut scaler = RoleAutoscaler::new("SeniorDev".to_string(), sample_queue_policy());
        // High queue: 20 items. Desired = 10, clamped to max = 8.
        // But runway is only 30 days (< 60 days threshold). Factor = 30 / 60 = 0.5.
        // Governed desired = floor(8 * 0.5) = 4.
        let active = scaler.compute_desired_workers(20.0, 10.0, 30.0);
        assert_eq!(active, 4);

        // Critical floor breach: runway <= 0 days -> throttle factor 0.0. Clamped to min_workers = 0.
        let active_emergency = scaler.compute_desired_workers(20.0, 100.0, -5.0);
        assert_eq!(active_emergency, 0);
    }

    #[test]
    fn test_autoscaler_fixed_policy() {
        let mut scaler = RoleAutoscaler::new("FounderSteward".to_string(), RoleScalePolicy::fixed(1));
        assert_eq!(scaler.current_active, 1);

        let active = scaler.compute_desired_workers(100.0, 50.0, 100.0);
        assert_eq!(active, 1);
    }
}

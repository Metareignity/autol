#![forbid(unsafe_code)]

use super::LiveCloudKernel;
use crate::error::PrimitiveError;
use crate::wal::WalRecord;
use edl_ir::{PlaceId, PlaceKind, TransitionId};

impl LiveCloudKernel {
    /// Spend above which work needs dual control: `@policy { dual_control_above }`, else 1000.
    pub fn dual_control_above(&self) -> i128 {
        self.net.policy_num("dual_control_above").map_or(1000, |v| v as i128)
    }

    /// Default lease when a claim names none: `@policy { lease_sec }`, else 300 s.
    pub fn default_lease_sec(&self) -> f64 {
        self.net.policy_num("lease_sec").unwrap_or(300.0)
    }

    /// Runway of the ledgers declared `role: operating` (the shortest); 100 days when the design
    /// declares none.
    pub fn calculate_solvency_runway_days(&self) -> f64 {
        let mut days = f64::INFINITY;
        for p in self.net.places.iter().filter(|p| self.net.ledger_roles.get(&p.name) == Some(&edl_ast::LedgerRole::Operating)) {
            if let PlaceKind::LinearLedger { balance, floor, burn_rate_daily, .. } = &p.kind {
                days = days.min(edl_controllers::StlRobustnessMetric::solvency_margin_days(*balance, *floor, *burn_rate_daily));
            }
        }
        if days.is_finite() { days } else { 100.0 }
    }

    /// Bytes a steward seat signs to approve `action` (domain-separated).
    pub fn quorum_payload(action: &str) -> Vec<u8> {
        [b"autol-quorum-v1:".as_slice(), action.as_bytes()].concat()
    }

    /// Records a steward seat's approval of `action` after verifying its Ed25519 signature with
    /// the seat's registered key. Refused for undeclared or revoked seats, seats without a key,
    /// and bad signatures. Journaled; returns the number of distinct approving seats.
    pub fn approve(&mut self, action: &str, seat: &str, signature: &[u8; 64]) -> Result<usize, PrimitiveError> {
        use ed25519_dalek::Verifier;
        let stewards = self.net.stewards.as_ref().ok_or(PrimitiveError::NoStewards)?;
        if !stewards.seats.iter().any(|s| s == seat) {
            return Err(PrimitiveError::NotASteward(seat.into()));
        }
        if self.revoked_stewards.contains(seat) {
            return Err(PrimitiveError::StewardRevoked(seat.into()));
        }
        let key = self.steward_keys.get(seat).ok_or_else(|| PrimitiveError::StewardKeyMissing(seat.into()))?;
        let sig = ed25519_dalek::Signature::from_bytes(signature);
        key.verify(&Self::quorum_payload(action), &sig).map_err(|_| PrimitiveError::QuorumSignatureInvalid(seat.into()))?;
        if self.quorum_approvals.get(action).is_some_and(|s| s.contains(seat)) {
            return Ok(self.quorum_approvals[action].len());
        }
        self.prune_approvals(self.clock_sec.max(0.0) as u64 / crate::vitals::SECONDS_PER_DAY);
        self.quorum_approvals.entry(action.to_string()).or_default().insert(seat.to_string());
        self.quorum_approval_day.insert(format!("{action}|{seat}"), self.clock_sec.max(0.0) as u64 / crate::vitals::SECONDS_PER_DAY);
        self.journal(WalRecord::QuorumApproval {
            seq: 0,
            action: action.to_string(),
            seat: seat.to_string(),
            timestamp_sec: self.clock_sec as u64,
        });
        Ok(self.quorum_approvals[action].len())
    }

    /// True when `quorum` distinct, unrevoked, currently declared seats approved `action`.
    /// Always false without `@stewards`.
    pub fn quorum_reached(&self, action: &str) -> bool {
        let Some(stewards) = self.net.stewards.as_ref() else { return false };
        let approvals = self.quorum_approvals.get(action);
        let today = self.clock_sec.max(0.0) as u64 / crate::vitals::SECONDS_PER_DAY;
        let fresh = |seat: &str| {
            self.quorum_approval_day.get(&format!("{action}|{seat}")).is_none_or(|d| today < d + self.approval_days())
        };
        let valid = stewards
            .seats
            .iter()
            .filter(|s| !self.revoked_stewards.contains(*s) && approvals.is_some_and(|a| a.contains(*s)) && fresh(s))
            .count();
        valid >= stewards.quorum.max(1) as usize
    }

    /// Places mapped to a declared channel, in declaration order.
    pub fn channel_places(&self, name: &str) -> Vec<String> {
        self.net
            .channels
            .iter()
            .filter(|(n, _)| n == name)
            .map(|(_, pid)| self.net.places[pid.0 as usize].name.clone())
            .collect()
    }

    /// True when any place of the channel holds a token.
    /// Work waiting along a channel's workflow: tokens in the channel state and every state
    /// on its chain of declared `ok` transitions, except the last (where work rests).
    pub fn channel_backlog(&self, name: &str) -> u64 {
        let Some(&(_, start)) = self.net.channels.iter().find(|(n, _)| n == name) else {
            return 0;
        };
        let chain = self.ok_chain(start);
        let mut states = vec![start];
        states.extend(chain.iter().filter_map(|t| self.net.transitions[t.0 as usize].ok_place));
        states.pop();
        states.iter().map(|p| self.queue_count(*p)).sum()
    }

    /// The chain of declared transitions from `start`, following each first `ok` exit (at most
    /// 16 hops, never revisiting a state).
    pub fn ok_chain(&self, start: PlaceId) -> Vec<TransitionId> {
        let mut out = Vec::new();
        let mut seen = vec![start];
        let mut at = start;
        while out.len() < 16 {
            let Some(t) = self.net.transitions.iter().find(|t| t.source_place == at && t.ok_place.is_some_and(|p| !seen.contains(&p))) else {
                break;
            };
            out.push(t.id);
            at = t.ok_place.unwrap_or(at);
            seen.push(at);
        }
        out
    }

    pub fn channel_active(&self, name: &str) -> bool {
        self.net.channels.iter().any(|(n, pid)| n == name && self.queue_count(*pid) > 0)
    }

    fn queue_count(&self, pid: PlaceId) -> u64 {
        match self.net.places.get(pid.0 as usize).map(|p| &p.kind) {
            Some(PlaceKind::EntityQueue { count, .. }) => *count,
            _ => 0,
        }
    }

    /// Sensing primitive: each declared `@sense` rule whose conditions all hold (counts and
    /// idleness from the marking, signals from `signals`) places one token in its target,
    /// journaled. Rules are evaluated in declaration order against the live marking, so a rule
    /// that seeds a state makes later rules over that state see it. Returns the places seeded.
    pub fn evaluate_senses(&mut self, signals: &std::collections::BTreeSet<String>) -> Vec<String> {
        let mut seeded = Vec::new();
        for rule in self.net.senses.clone() {
            let holds = rule.conds.iter().all(|c| match c {
                edl_linker::LinkedCond::Count(pid, n) => self.queue_count(*pid) >= *n,
                edl_linker::LinkedCond::Active(pid) => self.queue_count(*pid) > 0,
                edl_linker::LinkedCond::Idle(pids) => pids.iter().all(|p| self.queue_count(*p) == 0),
                edl_linker::LinkedCond::Signal(name) => signals.contains(name),
            });
            if !holds {
                continue;
            }
            let name = self.net.places[rule.target.0 as usize].name.clone();
            if self.inject_tokens(&name, 1).is_ok() {
                seeded.push(name);
            }
        }
        seeded
    }

    /// The clock primitive: for each declared schedule whose period boundary has passed since
    /// it last fired, places one token in its target (journaled). The first observation only
    /// records the baseline, so a restart or a fresh boot never fires a backlog. Returns the
    /// places fired.
    pub fn fire_schedules(&mut self) -> Vec<String> {
        let now = self.clock_sec.max(0.0) as u64;
        let mut fired = Vec::new();
        for (pid, period_sec) in self.net.schedules.clone() {
            let period = now / period_sec.max(1);
            let last = self.schedule_periods.get(&pid.0).copied();
            if last.is_some_and(|l| period <= l) {
                continue;
            }
            let injected = last.is_some();
            let name = self.net.places[pid.0 as usize].name.clone();
            if injected && self.inject_tokens(&name, 1).is_err() {
                continue;
            }
            self.schedule_periods.insert(pid.0, period);
            self.journal(WalRecord::ScheduleFired { seq: 0, place: pid.0, period, injected, timestamp_sec: now });
            if injected {
                fired.push(name);
            }
        }
        fired
    }

    /// Days a steward approval stays valid (`@policy { approval_days }`, default 30).
    pub fn approval_days(&self) -> u64 {
        self.net.policy_num("approval_days").map_or(30, |v| (v as u64).max(1))
    }

    /// Forgets approvals older than the approval window (journal path, by record day).
    pub(super) fn prune_approvals(&mut self, day: u64) {
        let window = self.approval_days();
        let stale: Vec<String> = self.quorum_approval_day.iter().filter(|(_, d)| day >= **d + window).map(|(k, _)| k.clone()).collect();
        for key in stale {
            self.quorum_approval_day.remove(&key);
            if let Some((action, seat)) = key.split_once('|') {
                if let Some(seats) = self.quorum_approvals.get_mut(action) {
                    seats.remove(seat);
                    if seats.is_empty() {
                        self.quorum_approvals.remove(action);
                    }
                }
            }
        }
    }

    /// Forgets executed decision cards whose expiry has passed (they are refused anyway).
    pub(super) fn prune_expired_cards(&mut self, now_sec: u64) {
        let expired: Vec<String> = self.executed_card_expiry.iter().filter(|(_, e)| now_sec > **e).map(|(k, _)| k.clone()).collect();
        for cid in expired {
            self.executed_card_expiry.remove(&cid);
            self.executed_card_ids.remove(&cid);
        }
    }

    /// Recall: revokes `actor` (any kind, steward or not) once a quorum approved
    /// `recall:<actor>`. A revoked actor can no longer receive work or approve. Journaled.
    pub fn recall(&mut self, actor: &str) -> Result<(), PrimitiveError> {
        let action = format!("recall:{actor}");
        if !self.quorum_reached(&action) {
            return Err(PrimitiveError::RecallNeedsQuorum { actor: actor.into(), action });
        }
        self.steward_keys.remove(actor);
        if self.revoked_stewards.insert(actor.to_string()) {
            self.journal(WalRecord::StewardRevoked { seq: 0, actor_name: actor.to_string(), timestamp_sec: self.clock_sec as u64 });
        }
        Ok(())
    }

    /// True when `actor` holds a declared steward seat.
    pub fn is_steward_seat(&self, actor: &str) -> bool {
        self.net.stewards.as_ref().is_some_and(|s| s.seats.iter().any(|x| x == actor))
    }

    pub fn register_steward_key(&mut self, actor_name: &str, key: ed25519_dalek::VerifyingKey) {
        self.revoked_stewards.remove(actor_name);
        self.steward_keys.insert(actor_name.to_string(), key);
    }

    pub fn advance_clock(&mut self, new_clock_sec: f64) -> Result<(), crate::RuntimeError> {
        self.advance_clock_inner(new_clock_sec).map_err(crate::RuntimeError::Domain)
    }

    fn advance_clock_inner(&mut self, new_clock_sec: f64) -> Result<(), String> {
        if new_clock_sec < self.clock_sec {
            return Err(format!(
                "CLOCK_ROLLBACK_REJECTED: Cannot roll kernel clock backward from {} to {}",
                self.clock_sec, new_clock_sec
            ));
        }
        self.clock_sec = new_clock_sec;
        Ok(())
    }

}

use crate::manifest::SubstrateManifest;
use edl_ast::{EnterpriseAst, TransitionTarget};
use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubstrateValidationError {
    DanglingIngressPort {
        entity_state: String,
        details: String,
    },
    DanglingEgressActuator {
        transition: String,
        details: String,
    },
    InvalidActuatorTransition {
        actuator_name: String,
        transition: String,
        details: String,
    },
    UnregisteredActorDriver {
        actor_name: String,
        driver: String,
        details: String,
    },
    UnknownLedgerReference {
        sensor_name: String,
        ledger: String,
    },
    InvalidEntityStateReference {
        source_name: String,
        token: String,
        details: String,
    },
}

impl std::fmt::Display for SubstrateValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DanglingIngressPort { entity_state, details } => {
                write!(f, "Rule S01 Violation (Dangling Ingress Port): State '{}' has no inbound sensor bound in manifest. {}", entity_state, details)
            }
            Self::DanglingEgressActuator { transition, details } => {
                write!(f, "Rule S02 Violation (Dangling Egress Actuator): Transition '{}' has no outbound actuator bound. {}", transition, details)
            }
            Self::InvalidActuatorTransition { actuator_name, transition, details } => {
                write!(f, "Rule S02 Violation (Invalid Actuator Target): Actuator '{}' references nonexistent transition '{}'. {}", actuator_name, transition, details)
            }
            Self::UnregisteredActorDriver { actor_name, driver, details } => {
                write!(f, "Rule S03 Violation (Unregistered Actor Driver): Actor '{}' (driver: '{}') has no configuration in manifest.agents. {}", actor_name, driver, details)
            }
            Self::UnknownLedgerReference { sensor_name, ledger } => {
                write!(f, "Rule S04 Violation (Unknown Ledger): Sensor '{}' references unknown ledger '{}'", sensor_name, ledger)
            }
            Self::InvalidEntityStateReference { source_name, token, details } => {
                write!(f, "Rule S05 Violation (Invalid Typestate): Source '{}' references invalid token '{}'. {}", source_name, token, details)
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SubstrateValidator;


impl SubstrateValidator {
    /// Validates the closure between the declarative EnterpriseAst and SubstrateManifest
    pub fn validate_closure(
        ast: &EnterpriseAst,
        manifest: &SubstrateManifest,
        strict_egress: bool,
    ) -> Result<(), Vec<SubstrateValidationError>> {
        let mut errors = Vec::new();

        // Index AST ledgers
        let declared_ledgers: HashSet<String> = ast.ledgers.iter().map(|l| format!("${}", l.name)).collect();

        // Index AST entities and their states
        let mut fsm_states: HashMap<String, HashSet<String>> = HashMap::new();
        for fsm in &ast.fsms {
            let set = fsm_states.entry(fsm.entity.clone()).or_default();
            for s in &fsm.states {
                set.insert(s.clone());
            }
        }

        // Index all transitions in AST: e.g. "#Feature<STAGING> -> #Feature<PROD>"
        let mut ast_transitions: HashSet<String> = HashSet::new();
        let mut cross_entity_produced_states: HashSet<String> = HashSet::new();

        for t in &ast.transitions {
            let target_str = match &t.target {
                TransitionTarget::State(sr) => {
                    let s = format!("#{}<{}>", sr.entity, sr.state);
                    if sr.entity != t.source.entity {
                        cross_entity_produced_states.insert(s.clone());
                    }
                    s
                }
                TransitionTarget::Actor(a) => format!("*{}", a),
            };

            let trans_key = format!("#{}<{}> -> {}", t.source.entity, t.source.state, target_str);
            ast_transitions.insert(trans_key);

            if let Some(ref ok_sr) = t.ok_target {
                let s = format!("#{}<{}>", ok_sr.entity, ok_sr.state);
                if ok_sr.entity != t.source.entity {
                    cross_entity_produced_states.insert(s);
                }
            }
            if let Some(ref err_sr) = t.err_target {
                let s = format!("#{}<{}>", err_sr.entity, err_sr.state);
                if err_sr.entity != t.source.entity {
                    cross_entity_produced_states.insert(s);
                }
            }
        }

        // 1. Verify Sensor Ingress (Rule S04 & S05)
        let mut sensor_injected_states: HashSet<String> = HashSet::new();
        for sensor in &manifest.sensors {
            // Check ledger
            if let Some(ref l) = sensor.settle_ledger {
                let formatted_ledger = if l.starts_with('$') { l.clone() } else { format!("${}", l) };
                if !declared_ledgers.contains(&formatted_ledger) {
                    errors.push(SubstrateValidationError::UnknownLedgerReference {
                        sensor_name: sensor.name.clone(),
                        ledger: l.clone(),
                    });
                }
            }

            // Check inject_token format: #Entity<State>
            let token = &sensor.inject_token;
            if let Some((entity, state)) = parse_token_repr(token) {
                if let Some(states) = fsm_states.get(&entity) {
                    if !states.contains(&state) {
                        errors.push(SubstrateValidationError::InvalidEntityStateReference {
                            source_name: sensor.name.clone(),
                            token: token.clone(),
                            details: format!("State '{}' is not declared in ~fsm for #{}", state, entity),
                        });
                    } else {
                        sensor_injected_states.insert(token.clone());
                    }
                } else {
                    errors.push(SubstrateValidationError::InvalidEntityStateReference {
                        source_name: sensor.name.clone(),
                        token: token.clone(),
                        details: format!("Entity '{}' has no declared ~fsm in AST", entity),
                    });
                }
            } else {
                errors.push(SubstrateValidationError::InvalidEntityStateReference {
                    source_name: sensor.name.clone(),
                    token: token.clone(),
                    details: "Must be in format '#Entity<State>'".to_string(),
                });
            }
        }

        // 2. Verify Rule S01: Root FSM states must have either a sensor or a cross-entity producer transition
        for fsm in &ast.fsms {
            if let Some(first_state) = fsm.states.first() {
                let root_token = format!("#{}<{}>", fsm.entity, first_state);
                let has_sensor = sensor_injected_states.contains(&root_token);
                let has_cross_producer = cross_entity_produced_states.contains(&root_token);

                if !has_sensor && !has_cross_producer {
                    errors.push(SubstrateValidationError::DanglingIngressPort {
                        entity_state: root_token,
                        details: format!("Root entity state for #{} has no inbound webhook sensor bound and is not produced cross-entity", fsm.entity),
                    });
                }
            }
        }

        // 3. Verify Rule S02: Actuator targets must match real transitions
        let bound_actuator_transitions: HashSet<String> = manifest.actuators.iter().map(|a| a.on_transition.clone()).collect();
        for actuator in &manifest.actuators {
            if !ast_transitions.contains(&actuator.on_transition) {
                errors.push(SubstrateValidationError::InvalidActuatorTransition {
                    actuator_name: actuator.name.clone(),
                    transition: actuator.on_transition.clone(),
                    details: "No matching transition found in AST".to_string(),
                });
            }
        }

        // In strict mode: Ensure critical production transitions are bound
        if strict_egress {
            for trans in &ast_transitions {
                if (trans.contains("<PROD>") || trans.contains("<CLOSED_WON>"))
                    && !bound_actuator_transitions.contains(trans)
                {
                    errors.push(SubstrateValidationError::DanglingEgressActuator {
                        transition: trans.clone(),
                        details: "Critical terminal transition requires an egress actuator in strict mode".to_string(),
                    });
                }
            }
        }

        // 4. Verify Rule S03: Actor Driver Registrations
        let registered_actors: HashSet<String> = manifest.agents.iter().map(|a| normalize_actor_name(&a.actor)).collect();

        for actor in &ast.actors {
            let actor_clean = normalize_actor_name(&actor.name);
            if !registered_actors.contains(&actor_clean) && actor.driver != "cargo-ci-runner" && actor.driver != "treasury-service" {
                errors.push(SubstrateValidationError::UnregisteredActorDriver {
                    actor_name: actor.name.clone(),
                    driver: actor.driver.clone(),
                    details: "Actor is declared in AST but has no matching agent definition in substrate manifest".to_string(),
                });
            }
        }

        if errors.is_empty() {
            Ok(())
        } else {
            Err(errors)
        }
    }
}

fn normalize_actor_name(s: &str) -> String {
    let mut clean = s.trim().trim_start_matches('*');
    if let Some(rest) = clean.strip_prefix("ai ") {
        clean = rest;
    } else if let Some(rest) = clean.strip_prefix("human ") {
        clean = rest;
    } else if let Some(rest) = clean.strip_prefix("machine ") {
        clean = rest;
    }
    clean.trim().to_string()
}

fn parse_token_repr(token: &str) -> Option<(String, String)> {
    let trimmed = token.trim();
    if !trimmed.starts_with('#') || !trimmed.ends_with('>') {
        return None;
    }
    let inner = &trimmed[1..trimmed.len() - 1];
    let parts: Vec<&str> = inner.split('<').collect();
    if parts.len() == 2 {
        Some((parts[0].trim().to_string(), parts[1].trim().to_string()))
    } else {
        None
    }
}

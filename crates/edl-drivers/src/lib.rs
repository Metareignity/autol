#![forbid(unsafe_code)]

use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

pub mod cli;
pub mod cli_installer;
pub mod decision;
pub mod discovery;
pub mod elegance;
pub mod error;
pub mod mutation;
pub mod proof;
pub mod raw_llm;
pub mod target_resolver;

pub use cli::{
    parse_cli_usage_metrics, AccountLease, AccountPool, AccountProfile, CliAgentDriver,
    CliCommandConfig, CliExecutionResult, CliProviderKind, CliUsageMetrics, PromptInjectionMode,
};
pub use cli_installer::{
    auto_install_enabled, build_install_args, cli_tools_bin_dir, cli_tools_root,
    ensure_installed_if_enabled, ensure_installed_with_runner, find_in_tools_dir,
    lookup_install_spec, CliInstallSpec, InstallRunner, SystemInstallRunner, CLI_INSTALL_SPECS,
};
pub use decision::{
    format_decision_payload, parse_decision_response, DecisionBackendKind, DecisionConfig,
    DecisionOutcome, DecisionQuestion, DecisionQuestionKind, DecisionRequest, DecisionResponse,
    DecisionTransport, DecisionVerdict, MockDecisionTransport,
};
pub use discovery::HostCredentialScanner;
pub use elegance::{CodeEleganceReport, CodeEleganceSieve};
pub use error::DriverError;
pub use mutation::{MutationReport, MutationSieveEngine, SourceMutant};
pub use proof::{ExecutionProof, SingleActorProof};
pub use raw_llm::{
    ChatMessage, LlmBackendKind, RawLlmConfig, RawLlmDriver, RawLlmRequest, RawLlmResponse,
};
pub use target_resolver::{ResolvedConnectorTarget, TargetResolver};

#[derive(Debug, Clone)]
pub struct Untrusted<T>(T);


impl<T> Untrusted<T> {
    pub fn new(val: T) -> Self {
        Self(val)
    }

    pub fn inspect(&self) -> &T {
        &self.0
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedToken {
    pub entity_name: String,
    pub fields: HashMap<String, String>,
    pub audit_passed: bool,
}

impl Untrusted<Value> {
    pub fn parse_and_verify(
        &self,
        entity_name: &str,
        required_fields: &[&str],
    ) -> Result<VerifiedToken, DriverError> {
        let obj = self
            .0
            .as_object()
            .ok_or(DriverError::InvalidJsonObject)?;


        // Ingress hygiene: reject null bytes and a few blatant attack markers. This is a coarse
        // heuristic, not a security boundary: AutoL renders no HTML and runs no SQL, so the real
        // protection is that untrusted values are only ever treated as data.
        for (k, v) in obj {
            if k.contains('\0') {
                return Err(DriverError::QuarantineViolation("Untrusted payload key contains forbidden null byte".to_string()));
            }
            if let Some(s) = v.as_str() {
                if s.contains('\0') {
                    return Err(DriverError::QuarantineViolation(format!(
                        "Untrusted payload field '{}' contains forbidden null byte",
                        k
                    )));
                }
                let lower = s.to_lowercase();
                if lower.contains("<script")
                    || lower.contains("drop table")
                    || lower.contains("$(rm")
                {
                    return Err(DriverError::QuarantineViolation(format!(
                        "Untrusted payload field '{}' contains forbidden injection pattern",
                        k
                    )));
                }
            }
        }

        let mut fields = HashMap::new();
        for req in required_fields {
            let val = obj
                .get(*req)
                .ok_or_else(|| DriverError::MissingRequiredField(format!("Missing required entity field '{}'", req)))?;
            let val_str = val.as_str().unwrap_or(&val.to_string()).to_string();
            fields.insert(req.to_string(), val_str);
        }

        if let Some(passed) = obj.get("audit_passed") {
            match passed {
                Value::Bool(true) => {}
                Value::Bool(false) => {
                    return Err(DriverError::QuarantineViolation(
                        "Untrusted verification rejected: 'audit_passed' is false".to_string()
                    ));
                }
                _ => {
                    return Err(DriverError::QuarantineViolation(
                        "Untrusted verification rejected: 'audit_passed' must be a boolean"
                            .to_string(),
                    ));
                }
            }
        }


        Ok(VerifiedToken {
            entity_name: entity_name.to_string(),
            fields,
            audit_passed: true,
        })
    }
}

#[derive(Debug, Clone)]
pub struct McpAgentDriver {

    pub agent_id: String,
    pub max_spend_usd: i128,
}

impl McpAgentDriver {
    pub fn new(agent_id: &str, max_spend_usd: i128) -> Self {
        Self {
            agent_id: agent_id.to_string(),
            max_spend_usd,
        }
    }

    pub fn build_tool_call_payload(&self, tool_name: &str, arguments: Value) -> Value {
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
                "_meta": {
                    "max_spend_usd": self.max_spend_usd,
                    "agent_id": self.agent_id
                }
            },
            "id": 1
        })
    }

    pub fn wrap_raw_response(&self, response: Value) -> Untrusted<Value> {
        Untrusted::new(response)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct HumanDecisionCard {
    pub card_id: String,
    pub proposed_spend_usd: i128,
    pub approved: bool,
    #[serde(default)]
    pub nonce: u64,
    #[serde(default)]
    pub expires_at_sec: Option<f64>,
}

impl HumanDecisionCard {
    pub fn new(card_id: &str, proposed_spend_usd: i128, approved: bool) -> Self {
        Self {
            card_id: card_id.to_string(),
            proposed_spend_usd,
            approved,
            nonce: 0,
            expires_at_sec: None,
        }
    }

    pub fn with_nonce_and_ttl(
        card_id: &str,
        proposed_spend_usd: i128,
        approved: bool,
        nonce: u64,
        expires_at_sec: Option<f64>,
    ) -> Self {
        Self {
            card_id: card_id.to_string(),
            proposed_spend_usd,
            approved,
            nonce,
            expires_at_sec,
        }
    }

    pub fn signing_payload(&self) -> Vec<u8> {
        let safe_card_id = self.card_id.replace('|', "\\|");
        if self.nonce > 0 || self.expires_at_sec.is_some() {
            format!(
                "{}|{}|{}|{}|{:.2}",
                safe_card_id,
                self.proposed_spend_usd,
                self.approved,
                self.nonce,
                self.expires_at_sec.unwrap_or(0.0)
            )
            .into_bytes()
        } else {
            format!(
                "{}|{}|{}",
                safe_card_id, self.proposed_spend_usd, self.approved
            )
            .into_bytes()
        }
    }
}

#[derive(Debug, Clone)]
pub struct HumanStewardDriver {
    pub verifying_key: VerifyingKey,
}


impl HumanStewardDriver {
    pub fn new(verifying_key: VerifyingKey) -> Self {
        Self { verifying_key }
    }

    pub fn verify_decision(
        &self,
        card: &HumanDecisionCard,
        signature_bytes: &[u8; 64],
    ) -> Result<bool, DriverError> {
        let signature = Signature::from_bytes(signature_bytes);
        let payload = card.signing_payload();

        self.verifying_key
            .verify(&payload, &signature)
            .map_err(|e| DriverError::SignatureVerificationFailed(format!("Cryptographic signature verification failed: {}", e)))?;

        Ok(card.approved)
    }
}

#[derive(Debug, Clone)]
pub struct MultiSigHumanStewardDriver {
    pub verifying_keys: Vec<VerifyingKey>,
    pub threshold: usize,
}


impl MultiSigHumanStewardDriver {
    pub fn new(verifying_keys: Vec<VerifyingKey>, threshold: usize) -> Self {
        // Enforce uniqueness of all steward verifying keys to prevent Sybil attacks
        let unique_keys: std::collections::HashSet<[u8; 32]> =
            verifying_keys.iter().map(|k| k.to_bytes()).collect();
        assert_eq!(
            unique_keys.len(),
            verifying_keys.len(),
            "MultiSig keys must be unique: duplicate public keys detected!"
        );
        assert!(
            threshold <= verifying_keys.len(),
            "Threshold cannot exceed total keys"
        );
        assert!(threshold > 0, "Threshold must be at least 1");
        Self {
            verifying_keys,
            threshold,
        }
    }

    pub fn verify_decision(
        &self,
        card: &HumanDecisionCard,
        signatures: &[(usize, [u8; 64])],
    ) -> Result<bool, DriverError> {
        let payload = card.signing_payload();
        let mut verified_keys = std::collections::HashSet::new();

        for (key_idx, sig_bytes) in signatures {
            if *key_idx >= self.verifying_keys.len() {
                return Err(DriverError::General(format!("Key index {} out of range", key_idx)));
            }
            let key = &self.verifying_keys[*key_idx];
            let sig = Signature::from_bytes(sig_bytes);
            if key.verify(&payload, &sig).is_ok() {
                verified_keys.insert(key.to_bytes());
            }
        }

        if verified_keys.len() >= self.threshold {
            Ok(card.approved)
        } else {
            Err(DriverError::DualControlQuorumViolated(format!(
                "Multi-sig quorum not reached: {} valid signatures out of required {}",
                verified_keys.len(),
                self.threshold
            )))
        }
    }
}


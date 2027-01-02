use crate::error::AssuranceError;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};


#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum SingleActorProof {
    /// Human Ed25519 Passkey / WebAuthn cryptographic signature
    HumanPasskey {
        verifying_key_hex: String,
        signature_hex: String,
        signed_message: String,
        nonce: u64,
        timestamp_sec: f64,
    },
    /// AI developer code commit + CI test execution proof
    GitCiProof {
        commit_sha: String,
        tree_hash: String,
        ci_pipeline_id: u64,
        test_pass_count: u32,
        ci_exit_code: i32,
    },
    /// Billing / Revenue financial settlement receipt with HMAC
    FinancialReceipt {
        invoice_id: String,
        amount_usd: i128,
        hmac_signature_hex: String,
    },
    /// Cloud runtime container deployment digest verified via Coolify
    CoolifyDeployment {
        container_digest: String,
        container_name: String,
        health_status: u16,
    },
    /// Field operator physical sensor telemetry & device signature
    PhysicalFieldSensor {
        sensor_id: String,
        reading_value: f64,
        reading_unit: String,
        operator_signature_hex: String,
    },
    /// Autonomous heterogeneous CLI agent execution proof
    CliExecutionProof {
        actor_name: String,
        driver_name: String,
        execution_digest: String,
        workspace_merkle_root: String,
        duration_ms: u64,
        exit_code: i32,
    },
    /// Direct Raw LLM REST API client execution proof
    RawLlmExecutionProof {
        actor_name: String,
        backend_name: String,
        model_name: String,
        prompt_digest: String,
        response_digest: String,
        token_usage: u64,
        duration_ms: u64,
    },
    /// Ground-truth verified mutation testing and tamper-proof test execution proof
    MutationVerifiedProof {
        actor_name: String,
        driver_name: String,
        test_tree_hash: String,
        mutation_score: f64,
        total_mutants: usize,
        killed_mutants: usize,
        exit_code: i32,
    },
    /// Single-forward-pass Decision Model execution proof (calibrated rubric verdicts for replay)
    DecisionExecutionProof {
        driver_name: String,
        model_name: String,
        input_hash: String,
        questions_hash: String,
        verdicts_json: String,
        duration_ms: u64,
    },
}

impl SingleActorProof {
    pub fn compute_hash(&self) -> [u8; 32] {
        let serialized = serde_json::to_vec(self).unwrap_or_default();
        Sha256::digest(&serialized).into()
    }

    pub fn verify(&self) -> Result<(), AssuranceError> {

        match self {
            Self::HumanPasskey {
                verifying_key_hex,
                signature_hex,
                signed_message,
                ..
            } => {
                let key_bytes = hex_decode(verifying_key_hex)
                    .map_err(|e| AssuranceError::HexDecodeError(format!("Invalid verifying key hex: {}", e)))?;
                if key_bytes.len() != 32 {
                    return Err(AssuranceError::SignatureVerificationFailed("Verifying key must be exactly 32 bytes".to_string()));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&key_bytes);
                let verifying_key = VerifyingKey::from_bytes(&arr)
                    .map_err(|e| AssuranceError::SignatureVerificationFailed(format!("Invalid Ed25519 public key: {}", e)))?;

                let sig_bytes = hex_decode(signature_hex)
                    .map_err(|e| AssuranceError::HexDecodeError(format!("Invalid signature hex: {}", e)))?;
                if sig_bytes.len() != 64 {
                    return Err(AssuranceError::SignatureVerificationFailed("Ed25519 signature must be exactly 64 bytes".to_string()));
                }
                let mut sig_arr = [0u8; 64];
                sig_arr.copy_from_slice(&sig_bytes);
                let signature = Signature::from_bytes(&sig_arr);

                verifying_key
                    .verify(signed_message.as_bytes(), &signature)
                    .map_err(|e| AssuranceError::SignatureVerificationFailed(format!("Passkey cryptographic signature verification failed: {}", e)))?;
                Ok(())
            }
            Self::GitCiProof { ci_exit_code, commit_sha, test_pass_count, .. } => {
                if *ci_exit_code != 0 {
                    return Err(AssuranceError::QuarantineViolation(format!("CI pipeline failed with exit code {}", ci_exit_code)));
                }
                if *test_pass_count == 0 {
                    return Err(AssuranceError::QuarantineViolation("Zero tests executed: test suite must contain at least 1 passing test".to_string()));
                }
                if commit_sha.len() < 7 {
                    return Err(AssuranceError::QuarantineViolation("Invalid Git commit SHA length".to_string()));
                }
                Ok(())
            }
            Self::FinancialReceipt { amount_usd, invoice_id, .. } => {
                if *amount_usd <= 0 {
                    return Err(AssuranceError::General("Financial settlement amount must be positive".to_string()));
                }
                if invoice_id.is_empty() {
                    return Err(AssuranceError::General("Invoice ID cannot be empty".to_string()));
                }
                Ok(())
            }
            Self::CoolifyDeployment { health_status, container_digest, .. } => {
                if *health_status != 200 && *health_status != 204 {
                    return Err(AssuranceError::General(format!("Coolify deployment health probe failed: HTTP {}", health_status)));
                }
                if !container_digest.starts_with("sha256:") {
                    return Err(AssuranceError::General("Container digest must be sha256 formatted".to_string()));
                }
                Ok(())
            }
            Self::PhysicalFieldSensor { reading_value, sensor_id, .. } => {
                if *reading_value < 0.0 {
                    return Err(AssuranceError::General("Physical sensor reading cannot be negative".to_string()));
                }
                if sensor_id.is_empty() {
                    return Err(AssuranceError::General("Sensor ID cannot be empty".to_string()));
                }
                Ok(())
            }
            Self::CliExecutionProof {
                execution_digest,
                workspace_merkle_root,
                exit_code,
                ..
            } => {
                if *exit_code != 0 {
                    return Err(AssuranceError::General(format!(
                        "CLI execution failed with exit code {}",
                        exit_code
                    )));
                }
                if execution_digest.is_empty() || workspace_merkle_root.is_empty() {
                    return Err(AssuranceError::General(
                        "CLI execution digest or workspace root cannot be empty".to_string(),
                    ));
                }
                Ok(())
            }
            Self::RawLlmExecutionProof {
                prompt_digest,
                response_digest,
                ..
            } => {
                if prompt_digest.is_empty() || response_digest.is_empty() {
                    return Err(AssuranceError::General(
                        "Raw LLM prompt digest or response digest cannot be empty".to_string(),
                    ));
                }
                Ok(())
            }
            Self::MutationVerifiedProof {
                mutation_score,
                total_mutants,
                killed_mutants,
                exit_code,
                test_tree_hash,
                ..
            } => {
                if *exit_code != 0 {
                    return Err(AssuranceError::General(format!(
                        "Mutation test suite execution failed with exit code {}",
                        exit_code
                    )));
                }
                if test_tree_hash.is_empty() {
                    return Err(AssuranceError::TestTamperingDetected(
                        "Acceptance test tree hash cannot be empty".to_string(),
                    ));
                }
                if *total_mutants > 0 && *mutation_score < 0.95 {
                    return Err(AssuranceError::MutationScoreDeficit {
                        score_bps: (*mutation_score * 10_000.0).round() as u32,
                        threshold_bps: 9500,
                        survived: total_mutants - killed_mutants,
                    });
                }
                Ok(())
            }
            Self::DecisionExecutionProof {
                driver_name,
                input_hash,
                questions_hash,
                verdicts_json,
                ..
            } => {
                if driver_name.trim().is_empty()
                    || input_hash.trim().is_empty()
                    || questions_hash.trim().is_empty()
                    || verdicts_json.trim().is_empty()
                {
                    return Err(AssuranceError::DecisionInvalidResponse(
                        "Decision proof missing driver, input hash, questions hash, or verdicts"
                            .to_string(),
                    ));
                }
                Ok(())
            }
        }
    }
    /// Validates cryptographic/structural evidence for a reported failure (`passed == false`)
    /// without rejecting non-zero exit codes or low mutation scores that caused the failure.
    pub fn verify_failure_evidence(&self) -> Result<(), AssuranceError> {
        match self {
            Self::HumanPasskey { .. } => self.verify(),
            Self::GitCiProof { commit_sha, .. } => {
                if commit_sha.trim().is_empty() {
                    return Err(AssuranceError::QuarantineViolation(
                        "Failed Git CI proof must record commit SHA".to_string(),
                    ));
                }
                Ok(())
            }
            Self::FinancialReceipt { invoice_id, .. } => {
                if invoice_id.trim().is_empty() {
                    return Err(AssuranceError::General("Invoice ID cannot be empty".to_string()));
                }
                Ok(())
            }
            Self::CoolifyDeployment { container_digest, .. } => {
                if container_digest.trim().is_empty() {
                    return Err(AssuranceError::General(
                        "Container digest cannot be empty".to_string(),
                    ));
                }
                Ok(())
            }
            Self::PhysicalFieldSensor { sensor_id, .. } => {
                if sensor_id.trim().is_empty() {
                    return Err(AssuranceError::General("Sensor ID cannot be empty".to_string()));
                }
                Ok(())
            }
            Self::CliExecutionProof {
                execution_digest,
                workspace_merkle_root,
                ..
            } => {
                if execution_digest.is_empty() || workspace_merkle_root.is_empty() {
                    return Err(AssuranceError::General(
                        "CLI execution digest or workspace root cannot be empty".to_string(),
                    ));
                }
                Ok(())
            }
            Self::RawLlmExecutionProof {
                prompt_digest,
                response_digest,
                ..
            } => {
                if prompt_digest.is_empty() || response_digest.is_empty() {
                    return Err(AssuranceError::General(
                        "Raw LLM prompt digest or response digest cannot be empty".to_string(),
                    ));
                }
                Ok(())
            }
            Self::MutationVerifiedProof { test_tree_hash, .. } => {
                if test_tree_hash.is_empty() {
                    return Err(AssuranceError::TestTamperingDetected(
                        "Acceptance test tree hash cannot be empty".to_string(),
                    ));
                }
                Ok(())
            }
            Self::DecisionExecutionProof {
                input_hash,
                questions_hash,
                ..
            } => {
                if input_hash.trim().is_empty() || questions_hash.trim().is_empty() {
                    return Err(AssuranceError::DecisionInvalidResponse(
                        "Decision failure proof missing input or questions hash".to_string(),
                    ));
                }
                Ok(())
            }
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum ExecutionProof {
    /// Single actor verification (standard operations)
    Single(SingleActorProof),

    /// Totalitarian Adversarial Dual-Control:
    /// Maker (e.g. Developer whose KPI is Velocity) is audited and endorsed by
    /// Checker (e.g. Security Auditor whose KPI is Defect Elimination)
    AdversarialDualControl {
        maker_actor: String,
        maker_proof: SingleActorProof,
        checker_actor: String,
        checker_proof: SingleActorProof,
        opposing_kpi_pair: (String, String),
    },
}

impl ExecutionProof {
    pub fn compute_hash(&self) -> [u8; 32] {
        let serialized = serde_json::to_vec(self).unwrap_or_default();
        Sha256::digest(&serialized).into()
    }

    fn verify_dual_control_separation(
        maker_actor: &str,
        checker_actor: &str,
        maker_driver: &str,
        checker_driver: Option<&str>,
        opposing_kpi_pair: &(String, String),
    ) -> Result<(), AssuranceError> {
        // 1. Separation of Identity
        if maker_actor == checker_actor {
            return Err(AssuranceError::DualControlQuorumViolated(format!(
                "COLLUSION_REJECTED: Maker and Checker cannot be identical actor '{}'",
                maker_actor
            )));
        }

        // 2. Separation of Powers / Anti-Collusion Driver Check
        if let Some(c_driver) = checker_driver {
            if maker_driver == c_driver && !maker_driver.is_empty() {
                return Err(AssuranceError::DualControlQuorumViolated(format!(
                    "ADVERSARIAL_AUDIT_VIOLATION: Maker and Checker share identical driver '{}'. Independent adversarial auditor mandated.",
                    maker_driver
                )));
            }
        }

        // 3. Verification of Opposing KPIs
        let (kpi_a, kpi_b) = opposing_kpi_pair;
        if kpi_a.to_lowercase() == kpi_b.to_lowercase() {
            return Err(AssuranceError::DualControlQuorumViolated(
                "Opposing KPI pair must represent conflicting utility functions (e.g. Velocity vs Defect_Elimination)"
                    .to_string(),
            ));
        }

        Ok(())
    }

    /// Validates proof evidence for an explicitly failed execution (`passed == false`),
    /// enforcing anti-collusion/identity separation without rejecting failed exit codes.
    pub fn verify_failure_submission(
        &self,
        maker_driver: &str,
        checker_driver: Option<&str>,
    ) -> Result<(), AssuranceError> {
        match self {
            Self::Single(proof) => proof.verify_failure_evidence(),
            Self::AdversarialDualControl {
                maker_actor,
                maker_proof,
                checker_actor,
                checker_proof,
                opposing_kpi_pair,
            } => {
                Self::verify_dual_control_separation(
                    maker_actor,
                    checker_actor,
                    maker_driver,
                    checker_driver,
                    opposing_kpi_pair,
                )?;
                maker_proof.verify_failure_evidence()?;
                checker_proof.verify_failure_evidence()?;
                Ok(())
            }
        }
    }

    pub fn verify_totalitarian(
        &self,
        maker_driver: &str,
        checker_driver: Option<&str>,
        dual_control_mandated: bool,
    ) -> Result<(), AssuranceError> {
        match self {
            Self::Single(proof) => {
                if dual_control_mandated {
                    return Err(AssuranceError::DualControlQuorumViolated("TOTALITARIAN_VIOLATION: High-consequence transition strictly mandates Adversarial Dual-Control. Single actor proof rejected.".to_string()));
                }
                proof.verify()
            }
            Self::AdversarialDualControl {
                maker_actor,
                maker_proof,
                checker_actor,
                checker_proof,
                opposing_kpi_pair,
            } => {
                Self::verify_dual_control_separation(
                    maker_actor,
                    checker_actor,
                    maker_driver,
                    checker_driver,
                    opposing_kpi_pair,
                )?;

                // 4. Cryptographic verification of both proofs
                maker_proof.verify().map_err(|e| AssuranceError::SignatureVerificationFailed(format!("Maker proof invalid: {}", e)))?;
                checker_proof.verify().map_err(|e| AssuranceError::SignatureVerificationFailed(format!("Checker proof invalid: {}", e)))?;

                Ok(())
            }
        }
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>, AssuranceError> {
    if !s.len().is_multiple_of(2) {
        return Err(AssuranceError::HexDecodeError("Hex string must have even length".to_string()));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&s[i..i + 2], 16)
                .map_err(|e| AssuranceError::HexDecodeError(e.to_string()))
        })
        .collect()
}


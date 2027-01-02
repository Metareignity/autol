//! Single-forward-pass Decision Model driver (Gemini Decision 2, Mammoth-1, Jev-compatible APIs).
//!
//! Decision models evaluate a state against typed questions (boolean or multi-choice) and return
//! calibrated probabilities without autoregressive token generation or workspace edits.

use crate::error::DriverError;
use edl_assurance::proof::SingleActorProof;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;
use std::sync::Mutex;

/// Supported single-pass decision model backends.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DecisionBackendKind {
    GeminiDecision,
    Mammoth,
    Custom(String),
}

impl DecisionBackendKind {
    /// Returns true if a driver string declared in EDL names a decision-model backend.
    pub fn is_decision_driver_name(driver: &str) -> bool {
        let d = driver.trim().to_ascii_lowercase();
        d == "gemini-decision"
            || d == "gemini-decision-2"
            || d == "gemini-decision-1"
            || d == "mammoth"
            || d == "mammoth-1"
            || d.starts_with("decision:")
            || d.starts_with("jev:")
    }
}

impl fmt::Display for DecisionBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DecisionBackendKind::GeminiDecision => write!(f, "gemini-decision"),
            DecisionBackendKind::Mammoth => write!(f, "mammoth"),
            DecisionBackendKind::Custom(s) => write!(f, "{s}"),
        }
    }
}

impl FromStr for DecisionBackendKind {
    type Err = std::convert::Infallible;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let lower = s.trim().to_ascii_lowercase();
        Ok(match lower.as_str() {
            "gemini-decision" | "gemini-decision-1" | "gemini-decision-2" => {
                DecisionBackendKind::GeminiDecision
            }
            "mammoth" | "mammoth-1" => DecisionBackendKind::Mammoth,
            _ => DecisionBackendKind::Custom(lower),
        })
    }
}

/// Typed rubric question kind.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionQuestionKind {
    Bool,
    Choice(Vec<String>),
}

/// A single typed question evaluated in one forward pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionQuestion {
    pub key: String,
    pub prompt: String,
    pub kind: DecisionQuestionKind,
}

impl DecisionQuestion {
    pub fn bool(key: impl Into<String>, prompt: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            prompt: prompt.into(),
            kind: DecisionQuestionKind::Bool,
        }
    }

    pub fn choice(
        key: impl Into<String>,
        prompt: impl Into<String>,
        choices: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            key: key.into(),
            prompt: prompt.into(),
            kind: DecisionQuestionKind::Choice(choices.into_iter().map(Into::into).collect()),
        }
    }
}

/// Request sent to a Decision Model endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionRequest {
    pub context: String,
    pub questions: Vec<DecisionQuestion>,
    /// `(lo, hi)` probability band where `[lo < p < hi]` escalates to a CLI harness or human.
    pub escalate_band: (f64, f64),
}

impl DecisionRequest {
    pub fn input_hash(&self) -> String {
        format!("sha256:{:x}", Sha256::digest(self.context.as_bytes()))
    }

    pub fn questions_hash(&self) -> String {
        let bytes = serde_json::to_vec(&self.questions).unwrap_or_default();
        format!("sha256:{:x}", Sha256::digest(&bytes))
    }
}

/// Single calibrated verdict returned for one question.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionVerdict {
    pub key: String,
    pub answer: String,
    pub probability: f64,
}

/// Routing outcome computed deterministically from calibrated verdicts and `escalate_band`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DecisionOutcome {
    Pass,
    Reject,
    Escalate,
}

/// Response returned from a Decision Model endpoint.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DecisionResponse {
    pub verdicts: Vec<DecisionVerdict>,
    pub provider: String,
    pub model: String,
    pub input_hash: String,
    pub questions_hash: String,
    pub duration_ms: u64,
}

impl DecisionResponse {
    /// Evaluates verdicts deterministically against `escalate_band = (lo, hi)`.
    /// Any verdict inside `(lo, hi)` triggers `Escalate`; any confident negative (`"false"` or
    /// `"reject"`) triggers `Reject`; otherwise `Pass`.
    pub fn evaluate_outcome(&self, escalate_band: (f64, f64)) -> DecisionOutcome {
        let (lo, hi) = escalate_band;
        if self.verdicts.is_empty() {
            return DecisionOutcome::Escalate;
        }
        let mut any_reject = false;
        let mut any_uncertain = false;
        for v in &self.verdicts {
            if !v.probability.is_finite() || (v.probability > lo && v.probability < hi) {
                any_uncertain = true;
            } else {
                let ans = v.answer.trim().to_ascii_lowercase();
                if matches!(ans.as_str(), "false" | "no" | "reject" | "block") {
                    any_reject = true;
                }
            }
        }
        if any_reject {
            DecisionOutcome::Reject
        } else if any_uncertain {
            DecisionOutcome::Escalate
        } else {
            DecisionOutcome::Pass
        }
    }

    pub fn to_proof(&self) -> SingleActorProof {
        let verdicts_json = serde_json::to_string(&self.verdicts).unwrap_or_else(|_| "[]".into());
        SingleActorProof::DecisionExecutionProof {
            driver_name: self.provider.clone(),
            model_name: self.model.clone(),
            input_hash: self.input_hash.clone(),
            questions_hash: self.questions_hash.clone(),
            verdicts_json,
            duration_ms: self.duration_ms,
        }
    }
}

/// Endpoint configuration for a Decision Model backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionConfig {
    pub backend: DecisionBackendKind,
    pub api_key: Option<String>,
    pub endpoint_url: String,
    pub model: String,
    pub timeout_ms: u64,
}

impl DecisionConfig {
    pub fn gemini_decision(model: &str, api_key: &str) -> Self {
        Self {
            backend: DecisionBackendKind::GeminiDecision,
            api_key: Some(api_key.to_string()),
            endpoint_url: format!(
                "https://generativelanguage.googleapis.com/v1beta/models/{model}:decide"
            ),
            model: model.to_string(),
            timeout_ms: 15_000,
        }
    }

    pub fn mammoth(endpoint_url: &str, model: &str, api_key: &str) -> Self {
        Self {
            backend: DecisionBackendKind::Mammoth,
            api_key: Some(api_key.to_string()),
            endpoint_url: endpoint_url.to_string(),
            model: model.to_string(),
            timeout_ms: 10_000,
        }
    }

    pub fn custom(name: &str, endpoint_url: &str, model: &str, api_key: Option<&str>) -> Self {
        Self {
            backend: DecisionBackendKind::Custom(name.to_string()),
            api_key: api_key.map(str::to_string),
            endpoint_url: endpoint_url.to_string(),
            model: model.to_string(),
            timeout_ms: 15_000,
        }
    }

    pub fn auth_headers(&self) -> Vec<(String, String)> {
        let Some(ref key) = self.api_key else {
            return Vec::new();
        };
        match self.backend {
            DecisionBackendKind::GeminiDecision => {
                vec![("x-goog-api-key".to_string(), key.clone())]
            }
            DecisionBackendKind::Mammoth | DecisionBackendKind::Custom(_) => {
                vec![("Authorization".to_string(), format!("Bearer {key}"))]
            }
        }
    }
}

/// Formats a `DecisionRequest` into the JSON body expected by Decision APIs.
pub fn format_decision_payload(cfg: &DecisionConfig, req: &DecisionRequest) -> Value {
    let questions: Vec<Value> = req
        .questions
        .iter()
        .map(|q| match &q.kind {
            DecisionQuestionKind::Bool => json!({
                "key": q.key,
                "prompt": q.prompt,
                "type": "boolean"
            }),
            DecisionQuestionKind::Choice(choices) => json!({
                "key": q.key,
                "prompt": q.prompt,
                "type": "choice",
                "choices": choices
            }),
        })
        .collect();
    json!({
        "model": cfg.model,
        "state": req.context,
        "questions": questions
    })
}

/// Parses a Decision API JSON response containing `verdicts` (or `decisions`) array.
pub fn parse_decision_response(
    cfg: &DecisionConfig,
    req: &DecisionRequest,
    body: &str,
    duration_ms: u64,
) -> Result<DecisionResponse, DriverError> {
    let val: Value = serde_json::from_str(body)
        .map_err(|e| DriverError::DecisionInvalidResponse(format!("Invalid JSON: {e}")))?;
    let arr = val
        .get("verdicts")
        .or_else(|| val.get("decisions"))
        .and_then(|v| v.as_array())
        .ok_or_else(|| {
            DriverError::DecisionInvalidResponse("Missing 'verdicts' array in response".to_string())
        })?;
    let mut verdicts = Vec::with_capacity(arr.len());
    for item in arr {
        let key = item
            .get("key")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DriverError::DecisionInvalidResponse("Verdict missing 'key'".into()))?
            .to_string();
        let answer = match item.get("answer").or_else(|| item.get("value")) {
            Some(Value::String(s)) => s.clone(),
            Some(Value::Bool(b)) => b.to_string(),
            Some(other) => other.to_string(),
            None => {
                return Err(DriverError::DecisionInvalidResponse(format!(
                    "Verdict '{key}' missing 'answer'"
                )));
            }
        };
        let probability = item
            .get("probability")
            .or_else(|| item.get("confidence"))
            .and_then(|v| v.as_f64())
            .ok_or_else(|| {
                DriverError::DecisionInvalidResponse(format!(
                    "Verdict '{key}' missing numeric 'probability'"
                ))
            })?;
        verdicts.push(DecisionVerdict {
            key,
            answer,
            probability,
        });
    }
    Ok(DecisionResponse {
        verdicts,
        provider: cfg.backend.to_string(),
        model: val
            .get("model")
            .and_then(|v| v.as_str())
            .unwrap_or(&cfg.model)
            .to_string(),
        input_hash: req.input_hash(),
        questions_hash: req.questions_hash(),
        duration_ms,
    })
}

/// Transport abstraction so tests and `edsc sim-world` can inject deterministic mock drivers.
pub trait DecisionTransport: Send + Sync + fmt::Debug {
    fn evaluate(
        &self,
        cfg: &DecisionConfig,
        req: &DecisionRequest,
    ) -> Result<DecisionResponse, DriverError>;
}

/// Deterministic mock transport returning queued responses and recording requests.
#[derive(Debug, Default)]
pub struct MockDecisionTransport {
    pub recorded: Mutex<Vec<(DecisionConfig, DecisionRequest)>>,
    pub fixed_verdicts: Mutex<Vec<DecisionVerdict>>,
}

impl MockDecisionTransport {
    pub fn with_verdicts(verdicts: Vec<DecisionVerdict>) -> Self {
        Self {
            recorded: Mutex::new(Vec::new()),
            fixed_verdicts: Mutex::new(verdicts),
        }
    }
}

impl DecisionTransport for MockDecisionTransport {
    fn evaluate(
        &self,
        cfg: &DecisionConfig,
        req: &DecisionRequest,
    ) -> Result<DecisionResponse, DriverError> {
        if let Ok(mut rec) = self.recorded.lock() {
            rec.push((cfg.clone(), req.clone()));
        }
        let verdicts = self
            .fixed_verdicts
            .lock()
            .map(|v| v.clone())
            .unwrap_or_default();
        Ok(DecisionResponse {
            verdicts,
            provider: cfg.backend.to_string(),
            model: cfg.model.clone(),
            input_hash: req.input_hash(),
            questions_hash: req.questions_hash(),
            duration_ms: 5,
        })
    }
}

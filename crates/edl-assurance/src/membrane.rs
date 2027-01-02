use crate::error::AssuranceError;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;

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
    ) -> Result<VerifiedToken, AssuranceError> {
        let obj = self
            .0
            .as_object()
            .ok_or(AssuranceError::InvalidJsonObject)?;

        // Ingress hygiene: reject null bytes and a few blatant attack markers. This is a coarse
        // heuristic, not a security boundary: AutoL renders no HTML and runs no SQL, so the real
        // protection is that untrusted values are only ever treated as data.
        for (k, v) in obj {
            if k.contains('\0') {
                return Err(AssuranceError::QuarantineViolation(
                    "Untrusted payload key contains forbidden null byte".to_string(),
                ));
            }
            if let Some(s) = v.as_str() {
                if s.contains('\0') {
                    return Err(AssuranceError::QuarantineViolation(format!(
                        "Untrusted payload field '{}' contains forbidden null byte",
                        k
                    )));
                }
                let lower = s.to_lowercase();
                if lower.contains("<script")
                    || lower.contains("drop table")
                    || lower.contains("$(rm")
                {
                    return Err(AssuranceError::QuarantineViolation(format!(
                        "Untrusted payload field '{}' contains forbidden injection pattern",
                        k
                    )));
                }
            }
        }

        let mut fields = HashMap::new();
        for req in required_fields {
            let val = obj.get(*req).ok_or_else(|| {
                AssuranceError::MissingRequiredField(format!(
                    "Missing required entity field '{}'",
                    req
                ))
            })?;
            let val_str = val.as_str().unwrap_or(&val.to_string()).to_string();
            fields.insert(req.to_string(), val_str);
        }

        if let Some(passed) = obj.get("audit_passed") {
            match passed {
                Value::Bool(true) => {}
                Value::Bool(false) => {
                    return Err(AssuranceError::QuarantineViolation(
                        "Untrusted verification rejected: 'audit_passed' is false".to_string(),
                    ));
                }
                _ => {
                    return Err(AssuranceError::QuarantineViolation(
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

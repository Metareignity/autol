//! PII/PHI/CUI scrubbing for immutable WORM audit records.
//!
//! Replaces sensitive field values with opaque `subject_ref` + SHA-256 digests so
//! [`crate::worm::WormAuditJournal`] never stores plaintext personal or health data.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

/// Scrubs every key listed in `sensitive_fields` inside `payload_json` before writing to WORM.
/// Non-object payloads are hashed whole if `sensitive_fields` is non-empty.
pub fn scrub_sensitive_payload(
    payload_json: &str,
    sensitive_fields: &[&str],
    subject_ref: &str,
) -> String {
    if sensitive_fields.is_empty() {
        return payload_json.to_string();
    }
    let Ok(mut val) = serde_json::from_str::<Value>(payload_json) else {
        let digest = format!("{:x}", Sha256::digest(payload_json.as_bytes()));
        return json!({
            "redacted": true,
            "subject_ref": subject_ref,
            "sha256": digest,
        })
        .to_string();
    };
    scrub_value(&mut val, sensitive_fields, subject_ref);
    val.to_string()
}

fn scrub_value(val: &mut Value, sensitive_fields: &[&str], subject_ref: &str) {
    match val {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if sensitive_fields
                    .iter()
                    .any(|f| f.eq_ignore_ascii_case(k.as_str()))
                {
                    let raw = v.to_string();
                    let digest = format!("{:x}", Sha256::digest(raw.as_bytes()));
                    *v = json!({
                        "redacted": true,
                        "subject_ref": subject_ref,
                        "sha256": digest,
                    });
                } else {
                    scrub_value(v, sensitive_fields, subject_ref);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                scrub_value(item, sensitive_fields, subject_ref);
            }
        }
        _ => {}
    }
}

/// Validates a digit sequence with the Luhn checksum (ISO/IEC 7812) used by payment card PANs.
pub fn is_luhn_pan(digits: &str) -> bool {
    if !(13..=19).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let mut sum = 0u32;
    for (i, b) in digits.bytes().rev().enumerate() {
        let mut d = u32::from(b - b'0');
        if i % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum.is_multiple_of(10)
}

/// Checks whether `digits` matches both Luhn checksum and a major payment card IIN/length
/// (Visa `4`, Mastercard `5`/`2`, Amex/Diners/JCB `3`, Discover/UnionPay `6`), avoiding false
/// positives on 13-digit millisecond Unix timestamps or numeric IDs starting with `1`.
pub fn is_payment_card_pan(digits: &str) -> bool {
    if !is_luhn_pan(digits) {
        return false;
    }
    let len = digits.len();
    let b = digits.as_bytes();
    match b[0] {
        b'4' => matches!(len, 13 | 16 | 19),
        b'5' => len == 16 && (b'1'..=b'5').contains(&b[1]),
        b'2' => {
            len == 16
                && (digits.starts_with("22")
                    || digits.starts_with("23")
                    || digits.starts_with("24")
                    || digits.starts_with("25")
                    || digits.starts_with("26")
                    || digits.starts_with("27"))
        }
        b'3' => matches!(len, 14..=16) && matches!(b[1], b'0' | b'4' | b'5' | b'6' | b'7' | b'8'),
        b'6' => matches!(len, 16..=19) && (digits.starts_with("6011") || digits.starts_with("65") || digits.starts_with("64") || digits.starts_with("62")),
        _ => false,
    }
}

/// Returns `true` if `input` contains any raw payment card PAN (plain, dashed, or space-grouped).
pub fn contains_payment_card_pan(input: &str) -> bool {
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            let mut digits = String::new();
            let mut end = i;
            while end < chars.len() && (chars[end].is_ascii_digit() || chars[end] == '-' || chars[end] == ' ') {
                if chars[end].is_ascii_digit() {
                    digits.push(chars[end]);
                }
                end += 1;
            }
            while end > start && !chars[end - 1].is_ascii_digit() {
                end -= 1;
            }
            if is_payment_card_pan(&digits) {
                return true;
            }
            i = end;
        } else {
            i += 1;
        }
    }
    false
}

/// Redacts any Luhn-valid 13–19 digit payment card number (PAN) inside arbitrary text so
/// accidental PANs in webhooks or logs never land in immutable storage (PCI DSS scope defense).
pub fn redact_luhn_pans(input: &str) -> String {
    let chars: Vec<char> = input.chars().collect();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i].is_ascii_digit() {
            let start = i;
            let mut digits = String::new();
            let mut end = i;
            while end < chars.len() && (chars[end].is_ascii_digit() || chars[end] == '-' || chars[end] == ' ') {
                if chars[end].is_ascii_digit() {
                    digits.push(chars[end]);
                }
                end += 1;
            }
            while end > start && !chars[end - 1].is_ascii_digit() {
                end -= 1;
            }
            if is_luhn_pan(&digits) {
                out.push_str("[REDACTED_PAN]");
                i = end;
                continue;
            }
            for ch in &chars[start..end] {
                out.push(*ch);
            }
            i = end;
        } else {
            out.push(chars[i]);
            i += 1;
        }
    }
    out
}

fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.')
}

/// Redacts high-confidence credential tokens (AWS access keys, GitHub PATs, Stripe/OpenAI-style
/// API keys, and 3-part JWTs) before text is hashed into immutable WORM storage.
pub fn redact_common_secrets(input: &str) -> String {
    const PREFIXES: &[(&str, usize)] = &[
        ("github_pat_", 30),
        ("sk_live_", 16),
        ("rk_live_", 16),
        ("ghp_", 20),
        ("gho_", 20),
        ("AKIA", 20),
        ("ASIA", 20),
        ("sk-", 20),
        ("eyJ", 32),
    ];

    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;

    while i < bytes.len() {
        let matched = if i == 0 || !is_token_char(bytes[i - 1]) {
            PREFIXES.iter().find_map(|(prefix, min_len)| {
                if bytes[i..].starts_with(prefix.as_bytes()) {
                    let mut end = i;
                    while end < bytes.len() && is_token_char(bytes[end]) {
                        end += 1;
                    }
                    let token = &input[i..end];
                    let valid = match *prefix {
                        "eyJ" => token.len() >= *min_len && token.matches('.').count() == 2,
                        "AKIA" | "ASIA" => {
                            token.len() == 20 && token[4..].bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                        }
                        _ => token.len() >= *min_len,
                    };
                    if valid {
                        return Some(end);
                    }
                }
                None
            })
        } else {
            None
        };

        if let Some(end) = matched {
            out.push_str("[REDACTED_SECRET]");
            i = end;
        } else if let Some(ch) = input[i..].chars().next() {
            out.push(ch);
            i += ch.len_utf8();
        } else {
            break;
        }
    }

    out
}

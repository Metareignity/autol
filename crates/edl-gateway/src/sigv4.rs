#![forbid(unsafe_code)]

use crate::membrane::hex_encode;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Error)]
pub enum SigV4Error {
    #[error("SIGV4_INVALID_URL: {0}")]
    InvalidUrl(String),
    #[error("SIGV4_MISSING_CREDENTIALS: {0}")]
    MissingCredentials(String),
}

#[derive(Clone, PartialEq, Eq)]
pub struct AwsCredentials {
    pub access_key_id: String,
    pub secret_access_key: String,
    pub session_token: Option<String>,
    pub region: String,
    pub service: String,
}

impl std::fmt::Debug for AwsCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AwsCredentials")
            .field("access_key_id", &self.access_key_id)
            .field("has_secret_access_key", &(!self.secret_access_key.is_empty()))
            .field("has_session_token", &self.session_token.as_ref().is_some_and(|s| !s.is_empty()))
            .field("region", &self.region)
            .field("service", &self.service)
            .finish()
    }
}

/// Converts Unix epoch seconds into `(YYYYMMDD, YYYYMMDDTHHMMSSZ)` in UTC deterministically.
pub fn format_amz_timestamps(epoch_sec: u64) -> (String, String) {
    let days = (epoch_sec / 86_400) as i64;
    let rem = epoch_sec % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Howard Hinnant civil-from-days algorithm (valid for all proleptic Gregorian dates).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    let date = format!("{:04}{:02}{:02}", year, month, day);
    let ts = format!("{}T{:02}{:02}{:02}Z", date, hour, minute, second);
    (date, ts)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    hex_encode(&h.finalize())
}

fn hmac_sha256_raw(key: &[u8], data: &[u8]) -> Result<Vec<u8>, SigV4Error> {
    let mut mac = HmacSha256::new_from_slice(key)
        .map_err(|_| SigV4Error::MissingCredentials("Invalid HMAC key length".to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

fn aws_uri_encode(input: &str, encode_slash: bool) -> String {
    crate::membrane::percent_encode_rfc3986(input, encode_slash, false)
}

fn parse_url_parts(url: &str) -> Result<(String, String, String), SigV4Error> {
    let rest = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
        .ok_or_else(|| SigV4Error::InvalidUrl(format!("Expected http(s) URL, got '{}'", url)))?;
    let (host, path_and_query) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if host.trim().is_empty() {
        return Err(SigV4Error::InvalidUrl("Missing host in URL".to_string()));
    }
    let (raw_path, raw_query) = match path_and_query.split_once('?') {
        Some((p, q)) => (if p.is_empty() { "/" } else { p }, q),
        None => (path_and_query, ""),
    };
    Ok((host.to_string(), raw_path.to_string(), raw_query.to_string()))
}

fn canonical_query_string(raw_query: &str) -> String {
    if raw_query.is_empty() {
        return String::new();
    }
    let mut pairs: Vec<(String, String)> = raw_query
        .split('&')
        .filter(|s| !s.is_empty())
        .map(|part| match part.split_once('=') {
            Some((k, v)) => (aws_uri_encode(k, true), aws_uri_encode(v, true)),
            None => (aws_uri_encode(part, true), String::new()),
        })
        .collect();
    pairs.sort();
    pairs
        .into_iter()
        .map(|(k, v)| format!("{}={}", k, v))
        .collect::<Vec<_>>()
        .join("&")
}

/// Infers `(service, region)` from standard AWS URLs like `sts.us-east-1.amazonaws.com`
/// or `s3.eu-west-1.amazonaws.com`, defaulting to `("execute-api", "us-east-1")`.
pub fn infer_aws_service_region(url: &str) -> (String, String) {
    if let Ok((host, _, _)) = parse_url_parts(url) {
        let host_only = host.split(':').next().unwrap_or("");
        let labels: Vec<&str> = host_only.split('.').collect();
        if let Some(pos) = labels.iter().position(|&l| l == "amazonaws") {
            if pos >= 2 {
                let maybe_region = labels[pos - 1];
                let maybe_service = labels[0];
                if maybe_region.contains('-') {
                    return (maybe_service.to_string(), maybe_region.to_string());
                }
            }
            if pos == 1 {
                return (labels[0].to_string(), "us-east-1".to_string());
            }
        }
    }
    ("execute-api".to_string(), "us-east-1".to_string())
}

/// Signs an HTTP request using AWS Signature Version 4 (HMAC-SHA256 via RustCrypto).
/// Returns headers (`Authorization`, `x-amz-date`, optional `x-amz-security-token`, and optional
/// `x-amz-content-sha256` when `include_payload_hash_header` is true).
pub fn sign_aws_sigv4(
    method: &str,
    url: &str,
    extra_headers: &[(String, String)],
    body: &[u8],
    creds: &AwsCredentials,
    epoch_sec: u64,
    include_payload_hash_header: bool,
) -> Result<Vec<(String, String)>, SigV4Error> {
    if creds.access_key_id.trim().is_empty() || creds.secret_access_key.trim().is_empty() {
        return Err(SigV4Error::MissingCredentials(
            "Both aws_access_key_id and aws_secret_access_key are required".to_string(),
        ));
    }
    let region = if creds.region.trim().is_empty() {
        "us-east-1"
    } else {
        creds.region.trim()
    };
    let service = if creds.service.trim().is_empty() {
        "execute-api"
    } else {
        creds.service.trim()
    };

    let (host, raw_path, raw_query) = parse_url_parts(url)?;
    let (date_stamp, amz_date) = format_amz_timestamps(epoch_sec);
    let payload_hash = sha256_hex(body);

    let mut hdr_map: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    hdr_map.insert("host".to_string(), host.to_ascii_lowercase());
    hdr_map.insert("x-amz-date".to_string(), amz_date.clone());
    if include_payload_hash_header {
        hdr_map.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
    }
    if let Some(ref st) = creds.session_token {
        if !st.trim().is_empty() {
            hdr_map.insert("x-amz-security-token".to_string(), st.trim().to_string());
        }
    }
    for (k, v) in extra_headers {
        let kl = k.trim().to_ascii_lowercase();
        if matches!(kl.as_str(), "content-type" | "accept") || kl.starts_with("x-amz-") {
            let collapsed = v.split_whitespace().collect::<Vec<_>>().join(" ");
            hdr_map.insert(kl, collapsed);
        }
    }

    let mut canonical_headers = String::new();
    let mut signed_headers_vec = Vec::with_capacity(hdr_map.len());
    for (k, v) in &hdr_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_headers_vec.push(k.as_str());
    }
    let signed_headers = signed_headers_vec.join(";");

    let encoded_path = raw_path
        .split('/')
        .map(|seg| aws_uri_encode(seg, true))
        .collect::<Vec<_>>()
        .join("/");
    let canonical_uri = if encoded_path.is_empty() {
        "/".to_string()
    } else {
        encoded_path
    };
    let canonical_query = canonical_query_string(&raw_query);

    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        method.trim().to_ascii_uppercase(),
        canonical_uri,
        canonical_query,
        canonical_headers,
        signed_headers,
        payload_hash
    );

    let credential_scope = format!("{}/{}/{}/aws4_request", date_stamp, region, service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        credential_scope,
        sha256_hex(canonical_request.as_bytes())
    );

    let k_secret = format!("AWS4{}", creds.secret_access_key);
    let k_date = hmac_sha256_raw(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256_raw(&k_date, region.as_bytes())?;
    let k_service = hmac_sha256_raw(&k_region, service.as_bytes())?;
    let k_signing = hmac_sha256_raw(&k_service, b"aws4_request")?;
    let signature = hex_encode(&hmac_sha256_raw(&k_signing, string_to_sign.as_bytes())?);

    let auth_header = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        creds.access_key_id, credential_scope, signed_headers, signature
    );

    let mut out = vec![
        ("Authorization".to_string(), auth_header),
        ("x-amz-date".to_string(), amz_date),
    ];
    if include_payload_hash_header {
        out.push(("x-amz-content-sha256".to_string(), payload_hash));
    }
    if let Some(ref st) = creds.session_token {
        if !st.trim().is_empty() {
            out.push(("x-amz-security-token".to_string(), st.trim().to_string()));
        }
    }
    Ok(out)
}

fn sigv4_env_trimmed(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && !s.contains('\r') && !s.contains('\n'))
}

/// Resolves AWS SigV4 credentials for `tool_id` from `ConnectorVault` (first) or environment variables
/// (`EDSC_CONNECTOR_<TOOL>_AWS_*`, `EDSC_AWS_*`, `AWS_*`) and signs `(method, url, headers, body)` if
/// the connector uses `aws_sigv4` or carries AWS credentials in the vault.
#[allow(clippy::too_many_arguments)]
pub fn try_sign_aws_sigv4_for_tool(
    tool_id: &str,
    vault_opt: Option<&crate::vault::ConnectorVault>,
    def_opt: Option<&crate::connectors::ConnectorDef>,
    method: &str,
    url: &str,
    existing_headers: &[(String, String)],
    body: &[u8],
    epoch_sec: u64,
) -> Result<Option<Vec<(String, String)>>, SigV4Error> {
    let vault_binding = vault_opt.and_then(|v| v.get(tool_id));
    let is_sigv4 = def_opt
        .and_then(|d| d.auth_spec.as_deref())
        .is_some_and(|a| a.kind.eq_ignore_ascii_case("aws_sigv4"))
        || vault_binding
            .as_ref()
            .is_some_and(|b| b.aws_access_key_id.is_some() && b.aws_secret_access_key.is_some());
    if !is_sigv4 {
        return Ok(None);
    }

    let upper = tool_id.to_ascii_uppercase();
    let Some(access_key_id) = vault_binding
        .as_ref()
        .and_then(|b| b.aws_access_key_id.clone())
        .or_else(|| sigv4_env_trimmed(&format!("EDSC_CONNECTOR_{}_AWS_ACCESS_KEY_ID", upper)))
        .or_else(|| sigv4_env_trimmed("EDSC_AWS_ACCESS_KEY_ID"))
        .or_else(|| sigv4_env_trimmed("AWS_ACCESS_KEY_ID"))
    else {
        return Ok(None);
    };
    let Some(secret_access_key) = vault_binding
        .as_ref()
        .and_then(|b| b.aws_secret_access_key.clone())
        .or_else(|| sigv4_env_trimmed(&format!("EDSC_CONNECTOR_{}_AWS_SECRET_ACCESS_KEY", upper)))
        .or_else(|| sigv4_env_trimmed("EDSC_AWS_SECRET_ACCESS_KEY"))
        .or_else(|| sigv4_env_trimmed("AWS_SECRET_ACCESS_KEY"))
    else {
        return Ok(None);
    };
    let session_token = vault_binding
        .as_ref()
        .and_then(|b| b.aws_session_token.clone())
        .or_else(|| sigv4_env_trimmed(&format!("EDSC_CONNECTOR_{}_AWS_SESSION_TOKEN", upper)))
        .or_else(|| sigv4_env_trimmed("EDSC_AWS_SESSION_TOKEN"))
        .or_else(|| sigv4_env_trimmed("AWS_SESSION_TOKEN"));

    let (inferred_service, inferred_region) = infer_aws_service_region(url);
    let region = vault_binding
        .as_ref()
        .and_then(|b| b.aws_region.clone())
        .or_else(|| sigv4_env_trimmed(&format!("EDSC_CONNECTOR_{}_AWS_REGION", upper)))
        .or_else(|| sigv4_env_trimmed("AWS_REGION"))
        .unwrap_or(inferred_region);
    let service = vault_binding
        .as_ref()
        .and_then(|b| b.aws_service.clone())
        .or_else(|| sigv4_env_trimmed(&format!("EDSC_CONNECTOR_{}_AWS_SERVICE", upper)))
        .unwrap_or(inferred_service);
    let include_hash = service.eq_ignore_ascii_case("s3");
    let creds = AwsCredentials {
        access_key_id,
        secret_access_key,
        session_token,
        region,
        service,
    };
    sign_aws_sigv4(method, url, existing_headers, body, &creds, epoch_sec, include_hash).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_official_aws_sigv4_reference_vector() {
        // Official AWS Signature Version 4 test vector (2015-08-30T12:36:00Z = 1440938160)
        let creds = AwsCredentials {
            access_key_id: "AKIDEXAMPLE".to_string(),
            secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".to_string(),
            session_token: None,
            region: "us-east-1".to_string(),
            service: "iam".to_string(),
        };
        let hdrs = sign_aws_sigv4(
            "GET",
            "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
            &[(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded; charset=utf-8".to_string(),
            )],
            b"",
            &creds,
            1_440_938_160,
            false,
        )
        .unwrap();
        let auth = hdrs
            .iter()
            .find(|(k, _)| k == "Authorization")
            .map(|(_, v)| v.as_str())
            .unwrap();
        assert_eq!(
            auth,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/iam/aws4_request, SignedHeaders=content-type;host;x-amz-date, Signature=5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7"
        );
    }

    #[test]
    fn redacts_aws_secrets_in_debug_output() {
        let creds = AwsCredentials {
            access_key_id: "AKIA123".to_string(),
            secret_access_key: "super_secret_aws_key".to_string(),
            session_token: Some("session_tok_xyz".to_string()),
            region: "us-west-2".to_string(),
            service: "s3".to_string(),
        };
        let dbg = format!("{:?}", creds);
        assert!(!dbg.contains("super_secret_aws_key"));
        assert!(!dbg.contains("session_tok_xyz"));
        assert!(dbg.contains("AKIA123"));
    }
}

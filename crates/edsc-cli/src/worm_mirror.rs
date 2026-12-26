#![forbid(unsafe_code)]

//! S3 Object Lock (`COMPLIANCE` mode) WORM audit mirror for FINRA Rule 17a-4 / SEC compliance.
//!
//! Works with **any S3-compatible provider** supporting Object Lock (AWS S3, MinIO, Wasabi,
//! Backblaze B2, Ceph, etc.) via a configurable `endpoint` and `edl_gateway::sign_aws_sigv4`.

use edl_gateway::{format_amz_timestamps, sign_aws_sigv4, AwsCredentials};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum WormMirrorError {
    #[error("WORM_MIRROR_IO: {0}")]
    Io(String),
    #[error("WORM_MIRROR_SIGN: {0}")]
    Sign(String),
    #[error("WORM_MIRROR_UPLOAD: {0}")]
    Upload(String),
}

/// Configuration for mirroring sealed `worm_audit.jsonl` snapshots to S3 Object Lock.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormObjectLockConfig {
    pub bucket: String,
    pub region: String,
    /// Optional custom S3-compatible endpoint (e.g. `https://s3.wasabisys.com` or MinIO URL).
    pub endpoint: Option<String>,
    pub prefix: String,
    /// Retention period in days (default `2555` = ~7 years for FINRA 17a-4).
    pub retention_days: u64,
}

impl WormObjectLockConfig {
    pub fn new(bucket: impl Into<String>, region: impl Into<String>) -> Self {
        Self {
            bucket: bucket.into().trim().to_string(),
            region: region.into().trim().to_string(),
            endpoint: None,
            prefix: "autol-worm".to_string(),
            retention_days: 2555,
        }
    }

    pub fn object_url(&self, object_key: &str) -> String {
        let key = object_key.trim_start_matches('/');
        if let Some(ref ep) = self.endpoint {
            format!("{}/{}/{}", ep.trim_end_matches('/'), self.bucket, key)
        } else {
            format!("https://{}.s3.{}.amazonaws.com/{}", self.bucket, self.region, key)
        }
    }

    /// Loads S3 Object Lock mirror config from env (`EDSC_WORM_S3_BUCKET`, optional region,
    /// endpoint, prefix, retention days). Returns `None` unless a bucket is configured.
    pub fn from_env() -> Option<(Self, AwsCredentials, u64)> {
        let bucket = std::env::var("EDSC_WORM_S3_BUCKET")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let access_key_id = std::env::var("EDSC_WORM_S3_ACCESS_KEY_ID")
            .or_else(|_| std::env::var("EDSC_AWS_ACCESS_KEY_ID"))
            .or_else(|_| std::env::var("AWS_ACCESS_KEY_ID"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let secret_access_key = std::env::var("EDSC_WORM_S3_SECRET_ACCESS_KEY")
            .or_else(|_| std::env::var("EDSC_AWS_SECRET_ACCESS_KEY"))
            .or_else(|_| std::env::var("AWS_SECRET_ACCESS_KEY"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let session_token = std::env::var("EDSC_WORM_S3_SESSION_TOKEN")
            .or_else(|_| std::env::var("AWS_SESSION_TOKEN"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let region = std::env::var("EDSC_WORM_S3_REGION")
            .or_else(|_| std::env::var("AWS_REGION"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "us-east-1".to_string());
        let endpoint = std::env::var("EDSC_WORM_S3_ENDPOINT")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let prefix = std::env::var("EDSC_WORM_S3_PREFIX")
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "autol-worm".to_string());
        let retention_days = std::env::var("EDSC_WORM_S3_RETENTION_DAYS")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&d| d > 0)
            .unwrap_or(2555);
        let interval_sec = std::env::var("EDSC_WORM_MIRROR_INTERVAL_SEC")
            .ok()
            .and_then(|s| s.trim().parse::<u64>().ok())
            .filter(|&s| s >= 30)
            .unwrap_or(3600);
        let cfg = Self {
            bucket,
            region: region.clone(),
            endpoint,
            prefix,
            retention_days,
        };
        let creds = AwsCredentials {
            access_key_id,
            secret_access_key,
            session_token,
            region,
            service: "s3".to_string(),
        };
        Some((cfg, creds, interval_sec))
    }
}

/// Mirrors `worm_path` only when its SHA-256 differs from the previous receipt persisted in
/// `state_path`, saving the new [`WormMirrorReceipt`] atomically on success.
/// Returns `Ok(None)` if unchanged or missing/empty.
pub fn mirror_worm_if_changed(
    worm_path: &Path,
    state_path: &Path,
    cfg: &WormObjectLockConfig,
    creds: &AwsCredentials,
    now_unix: u64,
    transport: &dyn S3PutTransport,
) -> Result<Option<WormMirrorReceipt>, WormMirrorError> {
    if !worm_path.is_file() {
        return Ok(None);
    }
    let body = std::fs::read(worm_path).map_err(|e| WormMirrorError::Io(e.to_string()))?;
    if body.is_empty() {
        return Ok(None);
    }
    let sha256: String = Sha256::digest(&body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    if let Ok(raw_prev) = std::fs::read(state_path) {
        if let Ok(prev) = serde_json::from_slice::<WormMirrorReceipt>(&raw_prev) {
            if prev.sha256 == sha256 {
                return Ok(None);
            }
        }
    }
    let receipt = mirror_worm_file(worm_path, cfg, creds, now_unix, transport)?;
    let state_bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|e| WormMirrorError::Io(e.to_string()))?;
    edl_storage::write_atomic(state_path, &state_bytes)
        .map_err(|e| WormMirrorError::Io(e.to_string()))?;
    Ok(Some(receipt))
}

/// Receipt saved in `<data-dir>/worm_mirror_state.json` after each sealed Object Lock upload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WormMirrorReceipt {
    pub object_key: String,
    pub object_url: String,
    pub sha256: String,
    pub bytes: usize,
    pub retain_until_iso8601: String,
    pub uploaded_at_unix: u64,
}

/// Pluggable HTTP PUT transport for S3 Object Lock uploads.
pub trait S3PutTransport: Send + Sync + std::fmt::Debug {
    fn put_bytes(
        &self,
        url: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<u16, WormMirrorError>;
}

/// Formats `epoch_sec` as ISO-8601 UTC (`YYYY-MM-DDTHH:MM:SSZ`) for S3 Object Lock retention.
pub fn format_iso8601_utc(epoch_sec: u64) -> String {
    let (_date, amz) = format_amz_timestamps(epoch_sec);
    format!(
        "{}-{}-{}T{}:{}:{}Z",
        &amz[0..4],
        &amz[4..6],
        &amz[6..8],
        &amz[9..11],
        &amz[11..13],
        &amz[13..15]
    )
}

/// Signs and uploads a sealed `worm_audit.jsonl` file with `x-amz-object-lock-mode: COMPLIANCE`.
pub fn mirror_worm_file(
    worm_path: &Path,
    cfg: &WormObjectLockConfig,
    creds: &AwsCredentials,
    now_unix: u64,
    transport: &dyn S3PutTransport,
) -> Result<WormMirrorReceipt, WormMirrorError> {
    let body = std::fs::read(worm_path).map_err(|e| WormMirrorError::Io(e.to_string()))?;
    let sha256: String = Sha256::digest(&body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let object_key = format!(
        "{}/worm_audit_{}_{}.jsonl",
        cfg.prefix.trim_matches('/'),
        now_unix,
        &sha256[..12]
    );
    let url = cfg.object_url(&object_key);
    let retain_until = format_iso8601_utc(now_unix + cfg.retention_days.saturating_mul(86_400));

    let extra_headers = vec![
        ("Content-Type".to_string(), "application/x-ndjson".to_string()),
        ("x-amz-object-lock-mode".to_string(), "COMPLIANCE".to_string()),
        (
            "x-amz-object-lock-retain-until-date".to_string(),
            retain_until.clone(),
        ),
    ];
    let mut signed = sign_aws_sigv4("PUT", &url, &extra_headers, &body, creds, now_unix, true)
        .map_err(|e| WormMirrorError::Sign(e.to_string()))?;
    signed.extend(extra_headers);

    let status = transport.put_bytes(&url, &signed, &body)?;
    if !(200..300).contains(&status) {
        return Err(WormMirrorError::Upload(format!(
            "S3 Object Lock PUT {} returned HTTP {}",
            url, status
        )));
    }
    Ok(WormMirrorReceipt {
        object_key,
        object_url: url,
        sha256,
        bytes: body.len(),
        retain_until_iso8601: retain_until,
        uploaded_at_unix: now_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    type RecordedPut = (String, Vec<(String, String)>, usize);

    #[derive(Debug, Default)]
    struct MockS3(Mutex<Vec<RecordedPut>>);

    impl S3PutTransport for MockS3 {
        fn put_bytes(
            &self,
            url: &str,
            headers: &[(String, String)],
            body: &[u8],
        ) -> Result<u16, WormMirrorError> {
            self.0
                .lock()
                .unwrap()
                .push((url.to_string(), headers.to_vec(), body.len()));
            Ok(200)
        }
    }

    #[test]
    fn mirrors_worm_file_with_compliance_object_lock_headers() {
        let tmp = std::env::temp_dir().join(format!("autol_worm_mirror_{}.jsonl", std::process::id()));
        std::fs::write(&tmp, "{\"seq\":0}\n").unwrap();
        let cfg = WormObjectLockConfig {
            bucket: "autol-audit".into(),
            region: "us-east-1".into(),
            endpoint: Some("https://minio.internal:9000".into()),
            prefix: "prod".into(),
            retention_days: 365,
        };
        let creds = AwsCredentials {
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "SECRETEXAMPLE".into(),
            session_token: None,
            region: "us-east-1".into(),
            service: "s3".into(),
        };
        let mock = MockS3::default();
        let receipt = mirror_worm_file(&tmp, &cfg, &creds, 1_700_000_000, &mock).expect("upload");
        let _ = std::fs::remove_file(&tmp);

        assert!(receipt.object_url.starts_with("https://minio.internal:9000/autol-audit/prod/"));
        let calls = mock.0.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert!(calls[0]
            .1
            .iter()
            .any(|(k, v)| k == "x-amz-object-lock-mode" && v == "COMPLIANCE"));
        assert!(calls[0]
            .1
            .iter()
            .any(|(k, v)| k == "x-amz-object-lock-retain-until-date" && v.ends_with('Z')));
        assert!(calls[0]
            .1
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Authorization")));
    }

    #[test]
    fn mirror_worm_if_changed_skips_unchanged_and_reuploads_on_append() {
        let dir = std::env::temp_dir().join(format!("autol_worm_state_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let worm = dir.join("worm_audit.jsonl");
        let state = dir.join("worm_mirror_state.json");
        std::fs::write(&worm, "{\"seq\":0}\n").unwrap();
        let cfg = WormObjectLockConfig::new("autol-audit", "us-east-1");
        let creds = AwsCredentials {
            access_key_id: "AKIAEXAMPLE".into(),
            secret_access_key: "SECRETEXAMPLE".into(),
            session_token: None,
            region: "us-east-1".into(),
            service: "s3".into(),
        };
        let mock = MockS3::default();
        assert!(mirror_worm_if_changed(&worm, &state, &cfg, &creds, 1_700_000_000, &mock)
            .unwrap()
            .is_some());
        assert!(mirror_worm_if_changed(&worm, &state, &cfg, &creds, 1_700_000_060, &mock)
            .unwrap()
            .is_none());
        std::fs::write(&worm, "{\"seq\":0}\n{\"seq\":1}\n").unwrap();
        assert!(mirror_worm_if_changed(&worm, &state, &cfg, &creds, 1_700_000_120, &mock)
            .unwrap()
            .is_some());
        assert_eq!(mock.0.lock().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#![forbid(unsafe_code)]

//! Deterministic, fail-closed host compliance auditor (`edsc host-audit`).
//!
//! Verifies runtime infrastructure invariants that complement `.edl` compile-time rules:
//! pinned container images (no `:latest`), loopback-only internal ports (`127.0.0.1`),
//! WORM audit hash-chain integrity, valid non-expired `vendor_compliance.json`, KMS presence,
//! and optional encrypted backup freshness.

use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAuditCheck {
    pub id: String,
    pub passed: bool,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostAuditReport {
    pub generated_at_unix: u64,
    pub overall_pass: bool,
    /// Truthful observed continuity window (days between first and last verified WORM record).
    pub type2_window_days_observed: u64,
    /// Largest silent gap (in hours) between consecutive verified WORM records.
    pub type2_max_gap_hours: u64,
    /// `true` when >= 180 days observed with zero silent gaps exceeding 24 hours.
    pub type2_continuous_evidence_ready: bool,
    pub checks: Vec<HostAuditCheck>,
}

/// Computes truthful Type II continuity metrics from verified WORM record timestamps.
pub fn compute_type2_continuity(timestamps: &[u64]) -> (u64, u64, bool) {
    if timestamps.len() < 2 {
        return (0, 0, false);
    }
    let first = timestamps[0];
    let last = timestamps[timestamps.len() - 1];
    let observed_days = last.saturating_sub(first) / 86_400;
    let mut max_gap_sec = 0u64;
    for win in timestamps.windows(2) {
        let gap = win[1].saturating_sub(win[0]);
        if gap > max_gap_sec {
            max_gap_sec = gap;
        }
    }
    let max_gap_hours = max_gap_sec / 3_600;
    let ready = observed_days >= 180 && max_gap_hours <= 24;
    (observed_days, max_gap_hours, ready)
}

/// Verifies a Dockerfile switches to a non-root `USER` (SOC 2 CC6.1 / CIS Docker 4.1).
pub fn check_dockerfile_non_root(dockerfile: &str) -> HostAuditCheck {
    let mut last_user: Option<&str> = None;
    for line in dockerfile.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("USER ") {
            let u = rest.trim().split(':').next().unwrap_or("").trim();
            if !u.is_empty() {
                last_user = Some(u);
            }
        }
    }
    match last_user {
        Some(u) if !u.eq_ignore_ascii_case("root") && u != "0" => HostAuditCheck {
            id: "DOCKERFILE_NON_ROOT_USER".to_string(),
            passed: true,
            detail: format!("Container runs as non-root USER '{}'.", u),
        },
        Some(u) => HostAuditCheck {
            id: "DOCKERFILE_NON_ROOT_USER".to_string(),
            passed: false,
            detail: format!("Container runs as privileged USER '{}'.", u),
        },
        None => HostAuditCheck {
            id: "DOCKERFILE_NON_ROOT_USER".to_string(),
            passed: false,
            detail: "Dockerfile missing non-root USER directive.".to_string(),
        },
    }
}

/// Verifies a Dockerfile has no floating `=latest` `ARG *_VERSION=latest` defaults (SOC 2 CC8.1).
pub fn check_dockerfile_pinned_args(dockerfile: &str) -> HostAuditCheck {
    let mut offenders = Vec::new();
    for (idx, line) in dockerfile.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("ARG ") {
            if let Some((name, val)) = rest.trim().split_once('=') {
                if val.trim().eq_ignore_ascii_case("latest") {
                    offenders.push(format!("line {}: {}={}", idx + 1, name.trim(), val.trim()));
                }
            }
        }
    }
    if offenders.is_empty() {
        HostAuditCheck {
            id: "DOCKERFILE_PINNED_ARGS".to_string(),
            passed: true,
            detail: "All Dockerfile ARG defaults are pinned (no '=latest').".to_string(),
        }
    } else {
        HostAuditCheck {
            id: "DOCKERFILE_PINNED_ARGS".to_string(),
            passed: false,
            detail: format!("Floating ARG defaults found: {}", offenders.join(", ")),
        }
    }
}

/// Scans a `docker-compose` YAML text for floating `:latest` image tags.
pub fn check_compose_no_latest(yaml: &str) -> HostAuditCheck {
    let mut offenders = Vec::new();
    for (idx, line) in yaml.lines().enumerate() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("image:") {
            let img = rest.trim().trim_matches('"').trim_matches('\'');
            if img.ends_with(":latest") || (!img.contains(':') && !img.contains('@') && !img.is_empty()) {
                offenders.push(format!("line {}: {}", idx + 1, img));
            }
        }
    }
    if offenders.is_empty() {
        HostAuditCheck {
            id: "COMPOSE_NO_LATEST_TAG".to_string(),
            passed: true,
            detail: "All compose image references are pinned.".to_string(),
        }
    } else {
        HostAuditCheck {
            id: "COMPOSE_NO_LATEST_TAG".to_string(),
            passed: false,
            detail: format!("Floating image tags found: {}", offenders.join(", ")),
        }
    }
}

/// Scans a `docker-compose` YAML text for non-loopback port bindings (`0.0.0.0` or bare `H:C`).
pub fn check_compose_loopback_ports(yaml: &str) -> HostAuditCheck {
    let mut offenders = Vec::new();
    let mut in_ports = false;
    let mut ports_indent = 0usize;
    for (idx, line) in yaml.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start().len();
        if trimmed == "ports:" {
            in_ports = true;
            ports_indent = indent;
            continue;
        }
        if in_ports {
            if indent <= ports_indent && !trimmed.starts_with('-') {
                in_ports = false;
                continue;
            }
            if let Some(item) = trimmed.strip_prefix('-') {
                let spec = item.trim().trim_matches('"').trim_matches('\'');
                let is_loopback = spec.starts_with("127.0.0.1:") || spec.starts_with("[::1]:");
                let is_edge_https = spec.ends_with(":443")
                    || spec.ends_with(":80")
                    || spec.contains(":443/")
                    || spec.contains(":80/");
                if !is_loopback && !is_edge_https {
                    offenders.push(format!("line {}: {}", idx + 1, spec));
                }
            }
        }
    }
    if offenders.is_empty() {
        HostAuditCheck {
            id: "COMPOSE_LOOPBACK_PORTS".to_string(),
            passed: true,
            detail: "All internal compose ports are bound to loopback (127.0.0.1) or edge 80/443.".to_string(),
        }
    } else {
        HostAuditCheck {
            id: "COMPOSE_LOOPBACK_PORTS".to_string(),
            passed: false,
            detail: format!("Non-loopback bindings found: {}", offenders.join(", ")),
        }
    }
}

/// Verifies a quarterly (<= 90-day) `SOX404_ACCESS_RECERTIFICATION` receipt exists in the
/// verified WORM audit journal (SOX 404 ITGC-ACC-01 / SOC 2 CC6.2).
pub fn check_sox404_access_recertification(
    journal: &edl_compliance::WormAuditJournal,
    now_unix: u64,
) -> HostAuditCheck {
    const MAX_AGE_SEC: u64 = 90 * 86_400;
    let latest_ts = journal
        .records()
        .iter()
        .filter(|r| r.event_type == "SOX404_ACCESS_RECERTIFICATION")
        .map(|r| r.timestamp_sec)
        .max();
    match latest_ts {
        Some(ts) if now_unix.saturating_sub(ts) <= MAX_AGE_SEC => HostAuditCheck {
            id: "SOX404_ACCESS_RECERTIFICATION_90D".to_string(),
            passed: true,
            detail: format!(
                "Latest access recertification is {} day(s) old (max allowed: 90 days).",
                now_unix.saturating_sub(ts) / 86_400
            ),
        },
        Some(ts) => HostAuditCheck {
            id: "SOX404_ACCESS_RECERTIFICATION_90D".to_string(),
            passed: false,
            detail: format!(
                "Access recertification is stale ({} day(s) old; quarterly <= 90 days required).",
                now_unix.saturating_sub(ts) / 86_400
            ),
        },
        None => HostAuditCheck {
            id: "SOX404_ACCESS_RECERTIFICATION_90D".to_string(),
            passed: false,
            detail: "No SOX404_ACCESS_RECERTIFICATION record found in WORM journal (call POST /api/v1/compliance/access-recertification).".to_string(),
        },
    }
}

/// Runs the full deterministic host audit and returns a structured [`HostAuditReport`].
pub fn run_host_audit(
    compose_path: Option<&Path>,
    data_dir: &Path,
    vendor_registry_path: Option<&Path>,
    backup_marker: Option<&Path>,
    max_backup_age_hours: u64,
) -> HostAuditReport {
    run_host_audit_with_dockerfile(
        compose_path,
        None,
        data_dir,
        vendor_registry_path,
        backup_marker,
        max_backup_age_hours,
    )
}

/// Runs the full deterministic host audit including optional Dockerfile checks.
pub fn run_host_audit_with_dockerfile(
    compose_path: Option<&Path>,
    dockerfile_path: Option<&Path>,
    data_dir: &Path,
    vendor_registry_path: Option<&Path>,
    backup_marker: Option<&Path>,
    max_backup_age_hours: u64,
) -> HostAuditReport {
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut checks = Vec::new();

    if let Some(cp) = compose_path {
        match std::fs::read_to_string(cp) {
            Ok(yaml) => {
                checks.push(check_compose_no_latest(&yaml));
                checks.push(check_compose_loopback_ports(&yaml));
            }
            Err(e) => {
                checks.push(HostAuditCheck {
                    id: "COMPOSE_READ".to_string(),
                    passed: false,
                    detail: format!("Failed reading {}: {}", cp.display(), e),
                });
            }
        }
    }

    if let Some(df) = dockerfile_path {
        match std::fs::read_to_string(df) {
            Ok(text) => {
                checks.push(check_dockerfile_non_root(&text));
                checks.push(check_dockerfile_pinned_args(&text));
            }
            Err(e) => {
                checks.push(HostAuditCheck {
                    id: "DOCKERFILE_READ".to_string(),
                    passed: false,
                    detail: format!("Failed reading {}: {}", df.display(), e),
                });
            }
        }
    }

    // WORM audit journal hash-chain integrity + truthful Type II continuity calculation
    let worm_path = data_dir.join("worm_audit.jsonl");
    let (type2_window_days_observed, type2_max_gap_hours, type2_continuous_evidence_ready) =
        match edl_compliance::WormAuditJournal::with_persistence(&worm_path) {
            Ok(j) => {
                let ts: Vec<u64> = j.records().iter().map(|r| r.timestamp_sec).collect();
                let (days, max_gap_h, ready) = compute_type2_continuity(&ts);
                checks.push(HostAuditCheck {
                    id: "WORM_JOURNAL_INTEGRITY".to_string(),
                    passed: true,
                    detail: format!(
                        "Verified {} record(s) at {} ({} day(s) observed, max gap {}h, type2_ready={}).",
                        j.len(),
                        worm_path.display(),
                        days,
                        max_gap_h,
                        ready
                    ),
                });
                checks.push(check_sox404_access_recertification(&j, now_unix));
                (days, max_gap_h, ready)
            }
            Err(e) => {
                checks.push(HostAuditCheck {
                    id: "WORM_JOURNAL_INTEGRITY".to_string(),
                    passed: false,
                    detail: e.to_string(),
                });
                (0, 0, false)
            }
        };

    // Vendor compliance registry validity & non-expired entries
    let vpath = vendor_registry_path
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| data_dir.join("vendor_compliance.json"));
    let evidence_dir = data_dir.join("vendor_evidence");
    match edl_compliance::VendorComplianceRegistry::from_json_file(&vpath) {
        Ok(reg) => {
            let errs = reg.validate_all_entries_with_dir(now_unix, &evidence_dir);
            let expiring = reg.expiring_within(now_unix, 30 * 86_400);
            if errs.is_empty() {
                let expiry_note = if expiring.is_empty() {
                    String::new()
                } else {
                    let list = expiring
                        .iter()
                        .map(|a| format!("{}:{} ({}d)", a.tool, a.path, a.days_remaining))
                        .collect::<Vec<_>>()
                        .join(", ");
                    format!(" Expiring within 30d: {}.", list)
                };
                checks.push(HostAuditCheck {
                    id: "VENDOR_REGISTRY_VALID".to_string(),
                    passed: true,
                    detail: format!(
                        "Loaded and validated {} vendor approval(s) from {} (default-deny active).{}",
                        reg.len(),
                        vpath.display(),
                        expiry_note
                    ),
                });
            } else {
                let msg = errs
                    .iter()
                    .map(|e| e.to_string())
                    .collect::<Vec<_>>()
                    .join("; ");
                checks.push(HostAuditCheck {
                    id: "VENDOR_REGISTRY_VALID".to_string(),
                    passed: false,
                    detail: format!("Vendor registry validation failed: {}", msg),
                });
            }
        }
        Err(e) => checks.push(HostAuditCheck {
            id: "VENDOR_REGISTRY_VALID".to_string(),
            passed: false,
            detail: e.to_string(),
        }),
    }

    // KMS configuration check
    let kms_provider = std::env::var("EDSC_KMS_PROVIDER")
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    let kms_check = match kms_provider.as_str() {
        "local" => {
            let hex = std::env::var("EDSC_KMS_KEK_HEX").unwrap_or_default();
            let ok = hex.trim().len() == 64 && hex.trim().bytes().all(|b| b.is_ascii_hexdigit());
            HostAuditCheck {
                id: "KMS_CONFIGURED".to_string(),
                passed: ok,
                detail: if ok {
                    "EDSC_KMS_PROVIDER=local with valid 64-hex EDSC_KMS_KEK_HEX.".to_string()
                } else {
                    "EDSC_KMS_PROVIDER=local requires 64-hex EDSC_KMS_KEK_HEX.".to_string()
                },
            }
        }
        "vault" => {
            let has_addr = std::env::var("VAULT_ADDR").is_ok_and(|v| !v.trim().is_empty());
            let has_tok = std::env::var("VAULT_TOKEN").is_ok_and(|v| !v.trim().is_empty());
            let ok = has_addr && has_tok;
            HostAuditCheck {
                id: "KMS_CONFIGURED".to_string(),
                passed: ok,
                detail: if ok {
                    "EDSC_KMS_PROVIDER=vault with VAULT_ADDR and VAULT_TOKEN set.".to_string()
                } else {
                    "EDSC_KMS_PROVIDER=vault requires VAULT_ADDR and VAULT_TOKEN.".to_string()
                },
            }
        }
        "aws" => {
            let ok = std::env::var("AWS_ACCESS_KEY_ID").is_ok_and(|v| !v.trim().is_empty())
                && std::env::var("AWS_SECRET_ACCESS_KEY").is_ok_and(|v| !v.trim().is_empty());
            HostAuditCheck {
                id: "KMS_CONFIGURED".to_string(),
                passed: ok,
                detail: if ok {
                    "EDSC_KMS_PROVIDER=aws with AWS credentials configured.".to_string()
                } else {
                    "EDSC_KMS_PROVIDER=aws requires AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY.".to_string()
                },
            }
        }
        "gcp" => {
            let ok = std::env::var("EDSC_GCP_KMS_KEY_NAME").is_ok_and(|v| !v.trim().is_empty())
                && std::env::var("EDSC_GCP_ACCESS_TOKEN").is_ok_and(|v| !v.trim().is_empty());
            HostAuditCheck {
                id: "KMS_CONFIGURED".to_string(),
                passed: ok,
                detail: if ok {
                    "EDSC_KMS_PROVIDER=gcp with EDSC_GCP_KMS_KEY_NAME and token set.".to_string()
                } else {
                    "EDSC_KMS_PROVIDER=gcp requires EDSC_GCP_KMS_KEY_NAME and EDSC_GCP_ACCESS_TOKEN.".to_string()
                },
            }
        }
        "azure" => {
            let ok = std::env::var("EDSC_AZURE_VAULT_URL").is_ok_and(|v| !v.trim().is_empty())
                && std::env::var("EDSC_AZURE_ACCESS_TOKEN").is_ok_and(|v| !v.trim().is_empty());
            HostAuditCheck {
                id: "KMS_CONFIGURED".to_string(),
                passed: ok,
                detail: if ok {
                    "EDSC_KMS_PROVIDER=azure with EDSC_AZURE_VAULT_URL and token set.".to_string()
                } else {
                    "EDSC_KMS_PROVIDER=azure requires EDSC_AZURE_VAULT_URL and EDSC_AZURE_ACCESS_TOKEN.".to_string()
                },
            }
        }
        _ => HostAuditCheck {
            id: "KMS_CONFIGURED".to_string(),
            passed: false,
            detail: "EDSC_KMS_PROVIDER must be one of: local, vault, aws, gcp, azure.".to_string(),
        },
    };
    checks.push(kms_check);

    // Optional encrypted backup freshness marker
    if let Some(marker) = backup_marker {
        let res = std::fs::metadata(marker)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| SystemTime::now().duration_since(t).ok())
            .map(|d| d.as_secs() / 3600);
        match res {
            Some(age_h) => checks.push(HostAuditCheck {
                id: "BACKUP_FRESHNESS".to_string(),
                passed: age_h <= max_backup_age_hours,
                detail: format!(
                    "Backup marker age: {}h (max allowed: {}h).",
                    age_h, max_backup_age_hours
                ),
            }),
            None => checks.push(HostAuditCheck {
                id: "BACKUP_FRESHNESS".to_string(),
                passed: false,
                detail: format!("Backup marker missing or unreadable: {}", marker.display()),
            }),
        }
    }

    let overall_pass = checks.iter().all(|c| c.passed);
    HostAuditReport {
        generated_at_unix: now_unix,
        overall_pass,
        type2_window_days_observed,
        type2_max_gap_hours,
        type2_continuous_evidence_ready,
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compose_checks_catch_latest_and_public_ports() {
        let bad = r#"
services:
  app:
    image: foo/bar:latest
    ports:
      - "8080:8080"
"#;
        assert!(!check_compose_no_latest(bad).passed);
        assert!(!check_compose_loopback_ports(bad).passed);

        let good = r#"
services:
  app:
    image: foo/bar:1.2.3
    ports:
      - "127.0.0.1:8080:8080"
      - "443:443"
"#;
        assert!(check_compose_no_latest(good).passed);
        assert!(check_compose_loopback_ports(good).passed);

        assert!(!check_dockerfile_non_root("FROM debian:bookworm-slim\n").passed);
        assert!(!check_dockerfile_non_root("FROM debian:bookworm-slim\nUSER root\n").passed);
        assert!(check_dockerfile_non_root("FROM debian:bookworm-slim\nUSER autol\n").passed);

        assert!(!check_dockerfile_pinned_args("ARG CODEX_CLI_VERSION=latest\n").passed);
        assert!(check_dockerfile_pinned_args("ARG CODEX_CLI_VERSION=0.179.0\n").passed);

        let continuous: Vec<u64> = (0..=181).map(|d| d * 86_400).collect();
        let (days, max_gap, ready) = compute_type2_continuity(&continuous);
        assert_eq!(days, 181);
        assert_eq!(max_gap, 24);
        assert!(ready);

        let gapped = vec![0, 86_400, 86_400 * 5, 86_400 * 200];
        let (_days2, max_gap2, ready2) = compute_type2_continuity(&gapped);
        assert!(max_gap2 > 24);
        assert!(!ready2);
    }

    #[test]
    fn sox404_recertification_check_enforces_90_day_window() {
        let mut j = edl_compliance::WormAuditJournal::new();
        let now = 200 * 86_400;
        assert!(!check_sox404_access_recertification(&j, now).passed);

        j.append(50 * 86_400, "SOX404_ACCESS_RECERTIFICATION", "cfo", "{}", None);
        assert!(!check_sox404_access_recertification(&j, now).passed);

        j.append(180 * 86_400, "SOX404_ACCESS_RECERTIFICATION", "cfo", "{}", None);
        assert!(check_sox404_access_recertification(&j, now).passed);
    }

    #[test]
    fn repo_deploy_manifests_pass_hardening_checks() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(|p| p.parent())
            .expect("workspace root");
        let compose =
            std::fs::read_to_string(root.join("docker-compose.enterprise.yaml")).expect("compose");
        assert!(
            check_compose_no_latest(&compose).passed,
            "docker-compose.enterprise.yaml must have no :latest tags"
        );
        assert!(
            check_compose_loopback_ports(&compose).passed,
            "docker-compose.enterprise.yaml must bind internal ports to 127.0.0.1"
        );
        let dockerfile =
            std::fs::read_to_string(root.join("Dockerfile.enterprise")).expect("dockerfile");
        assert!(
            check_dockerfile_non_root(&dockerfile).passed,
            "Dockerfile.enterprise must run as non-root USER"
        );
        assert!(
            check_dockerfile_pinned_args(&dockerfile).passed,
            "Dockerfile.enterprise must pin ARG *_VERSION defaults"
        );
    }
}

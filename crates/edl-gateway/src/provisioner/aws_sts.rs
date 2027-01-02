#![forbid(unsafe_code)]

use super::auto::extract_xml_tag;
use super::types::{AutonomousProvisioner, AwsStsAssumeRoleRequest, ProvisionError, ProvisionReport};
use crate::membrane::encode_form_pairs as url_encode_form;
use crate::sigv4::{sign_aws_sigv4, AwsCredentials};
use crate::vault::ConnectorBinding;

impl AutonomousProvisioner {
    /// Exchanges an anchor AWS IAM identity (or OIDC web identity token) for short-lived AWS STS
    /// credentials via `AssumeRole` / `AssumeRoleWithWebIdentity` and stores them in KMS `ConnectorVault`.
    pub fn provision_aws_sts(
        &self,
        req: &AwsStsAssumeRoleRequest,
    ) -> Result<ProvisionReport, ProvisionError> {
        if req.role_arn.trim().is_empty() {
            return Err(ProvisionError::InvalidInput("Missing 'role_arn'".to_string()));
        }
        let region = req
            .region
            .clone()
            .or_else(|| std::env::var("AWS_REGION").ok().filter(|s| !s.trim().is_empty()))
            .unwrap_or_else(|| "us-east-1".to_string());
        let sts_url = req
            .sts_endpoint
            .clone()
            .unwrap_or_else(|| format!("https://sts.{}.amazonaws.com/", region));
        let session_name = req
            .role_session_name
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| format!("autol-{}", req.tool_id));
        let duration_str = req.duration_seconds.unwrap_or(3600).to_string();

        let (body, mut headers) = if let Some(ref oidc) = req.web_identity_token {
            let pairs = vec![
                ("Action", "AssumeRoleWithWebIdentity"),
                ("Version", "2011-06-15"),
                ("RoleArn", req.role_arn.trim()),
                ("RoleSessionName", session_name.as_str()),
                ("WebIdentityToken", oidc.trim()),
                ("DurationSeconds", duration_str.as_str()),
            ];
            (
                url_encode_form(&pairs),
                vec![(
                    "Content-Type".to_string(),
                    "application/x-www-form-urlencoded".to_string(),
                )],
            )
        } else {
            let anchor_binding = req
                .anchor_tool_id
                .as_deref()
                .and_then(|id| self.vault.get(id));
            let ak = req
                .anchor_access_key_id
                .clone()
                .or_else(|| anchor_binding.as_ref().and_then(|b| b.aws_access_key_id.clone()))
                .or_else(|| std::env::var("EDSC_AWS_ACCESS_KEY_ID").ok())
                .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ProvisionError::AwsSts(
                        "Missing anchor AWS AccessKeyId (set anchor_access_key_id, anchor_tool_id, or AWS_ACCESS_KEY_ID)".to_string(),
                    )
                })?;
            let sk = req
                .anchor_secret_access_key
                .clone()
                .or_else(|| anchor_binding.as_ref().and_then(|b| b.aws_secret_access_key.clone()))
                .or_else(|| std::env::var("EDSC_AWS_SECRET_ACCESS_KEY").ok())
                .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok())
                .filter(|s| !s.trim().is_empty())
                .ok_or_else(|| {
                    ProvisionError::AwsSts(
                        "Missing anchor AWS SecretAccessKey (set anchor_secret_access_key, anchor_tool_id, or AWS_SECRET_ACCESS_KEY)".to_string(),
                    )
                })?;
            let st = anchor_binding.and_then(|b| b.aws_session_token);
            let mut pairs = vec![
                ("Action", "AssumeRole"),
                ("Version", "2011-06-15"),
                ("RoleArn", req.role_arn.trim()),
                ("RoleSessionName", session_name.as_str()),
                ("DurationSeconds", duration_str.as_str()),
            ];
            if let Some(ref ext) = req.external_id {
                if !ext.trim().is_empty() {
                    pairs.push(("ExternalId", ext.trim()));
                }
            }
            let body = url_encode_form(&pairs);
            let mut hdrs = vec![(
                "Content-Type".to_string(),
                "application/x-www-form-urlencoded".to_string(),
            )];
            let sig = sign_aws_sigv4(
                "POST",
                &sts_url,
                &hdrs,
                &body,
                &AwsCredentials {
                    access_key_id: ak,
                    secret_access_key: sk,
                    session_token: st,
                    region: region.clone(),
                    service: "sts".to_string(),
                },
                req.timestamp_sec,
                false,
            )
            .map_err(|e| ProvisionError::AwsSts(e.to_string()))?;
            hdrs.extend(sig);
            (body, hdrs)
        };
        headers.push(("Accept".to_string(), "application/xml".to_string()));
        let resp = self
            .transport
            .execute(&sts_url, "POST", &headers, &body, 12_000)
            .map_err(ProvisionError::Http)?;
        if !(200..300).contains(&resp.status_code) {
            return Err(ProvisionError::AwsSts(format!(
                "STS {} failed -> HTTP {}: {}",
                sts_url,
                resp.status_code,
                resp.body.chars().take(240).collect::<String>()
            )));
        }

        let access_key = extract_xml_tag(&resp.body, "AccessKeyId").ok_or_else(|| {
            ProvisionError::AwsSts("STS XML response missing <AccessKeyId>".to_string())
        })?;
        let secret_key = extract_xml_tag(&resp.body, "SecretAccessKey").ok_or_else(|| {
            ProvisionError::AwsSts("STS XML response missing <SecretAccessKey>".to_string())
        })?;
        let session_tok = extract_xml_tag(&resp.body, "SessionToken");
        let service = req
            .aws_service
            .clone()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| {
                self.catalog
                    .get(&req.tool_id)
                    .and_then(|d| d.resolve_base_url().map(|u| crate::sigv4::infer_aws_service_region(&u).0))
            })
            .unwrap_or_else(|| "sts".to_string());

        let status = self.vault.upsert_merge(ConnectorBinding {
            tool_id: req.tool_id.clone(),
            aws_access_key_id: Some(access_key),
            aws_secret_access_key: Some(secret_key),
            aws_session_token: session_tok,
            aws_region: Some(region),
            aws_service: Some(service),
            aws_role_arn: Some(req.role_arn.clone()),
            provisioned_via: "aws_sts_assume_role".to_string(),
            updated_at_epoch_sec: req.timestamp_sec,
            ..Default::default()
        })?;

        Ok(ProvisionReport {
            tool_id: status.tool_id.clone(),
            mode: "aws_sts_assume_role".to_string(),
            status,
            authorize_url: None,
            pkce_state: None,
            registration_endpoint: Some(sts_url),
            onboarding_plan: None,
            notes: vec![format!("Assumed AWS IAM role {} into KMS ConnectorVault", req.role_arn)],
        })
    }

}

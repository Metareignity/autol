#![forbid(unsafe_code)]

use super::spec::SaasDeliveryRecord;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Default)]
pub(super) struct MockSaasState {
    pub(super) request_counter: u32,
    pub(super) chaos_every_n: u32,
    pub(super) chaos_injected: usize,
    pub(super) sigv4_headers_observed: usize,
    pub(super) deliveries: Vec<SaasDeliveryRecord>,
    pub(super) paths_hit: HashMap<String, usize>,
}

pub(super) fn is_saas_control_probe_path(path: &str) -> bool {
    path.starts_with("/deployments/")
        || path.starts_with("/.well-known/")
        || matches!(
            path,
            "/register" | "/token" | "/sts" | "/webhooks/register"
        )
}

pub(super) async fn handle_mock_saas_conn(
    mut stream: tokio::net::TcpStream,
    state: Arc<Mutex<MockSaasState>>,
) {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let mut header_end = None;
    while header_end.is_none() && buf.len() < 65_536 {
        let Ok(n) = stream.read(&mut tmp).await else { return; };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        header_end = buf.windows(4).position(|w| w == b"\r\n\r\n");
    }
    let Some(hdr_end) = header_end else { return; };
    let hdr_str = String::from_utf8_lossy(&buf[..hdr_end]);
    let mut lines = hdr_str.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("POST").to_string();
    let raw_target = parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/").to_string();

    let remaining_hdrs: Vec<&str> = lines.collect();
    let host_hdr = remaining_hdrs
        .iter()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("host").then(|| v.trim().to_string())
        })
        .unwrap_or_else(|| "127.0.0.1".to_string());
    let has_sigv4 = remaining_hdrs.iter().any(|l| {
        l.split_once(':').is_some_and(|(k, v)| {
            k.trim().eq_ignore_ascii_case("authorization")
                && v.trim().starts_with("AWS4-HMAC-SHA256 ")
        })
    }) && remaining_hdrs.iter().any(|l| {
        l.split_once(':')
            .is_some_and(|(k, _)| k.trim().eq_ignore_ascii_case("x-amz-date"))
    });
    let content_len: usize = remaining_hdrs
        .iter()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0)
        .min(1_048_576);

    let body_start = hdr_end + 4;
    while buf.len() < body_start + content_len {
        let Ok(n) = stream.read(&mut tmp).await else { return; };
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_slice = &buf[body_start..buf.len().min(body_start + content_len)];
    let preview: String = String::from_utf8_lossy(body_slice).chars().take(240).collect();

    let is_control_probe = is_saas_control_probe_path(&path);

    let (status_line, content_type, resp_bytes) = {
        let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
        if has_sigv4 {
            guard.sigv4_headers_observed += 1;
        }
        let seq = if is_control_probe {
            0
        } else {
            guard.request_counter += 1;
            guard.request_counter
        };
        let fail_now = !is_control_probe
            && guard.chaos_every_n > 0
            && seq.is_multiple_of(guard.chaos_every_n)
            && guard.chaos_injected == 0;
        if fail_now {
            guard.chaos_injected += 1;
            guard.deliveries.push(SaasDeliveryRecord {
                method,
                path: path.clone(),
                status_code: 503,
                body_preview: preview,
            });
            let body = serde_json::to_vec(&json!({
                "error": "SIMULATED_TRANSIENT_SAAS_OUTAGE",
                "retryable": true,
                "seq": seq
            }))
            .unwrap_or_default();
            ("503 Service Unavailable", "application/json", body)
        } else {
            *guard.paths_hit.entry(path.clone()).or_insert(0) += 1;
            guard.deliveries.push(SaasDeliveryRecord {
                method,
                path: path.clone(),
                status_code: 200,
                body_preview: preview,
            });
            if path == "/sts" {
                let xml = b"<AssumeRoleResponse xmlns=\"https://sts.amazonaws.com/doc/2011-06-15/\"><AssumeRoleResult><Credentials><AccessKeyId>ASIASIMKEY123</AccessKeyId><SecretAccessKey>SimStsSecret</SecretAccessKey><SessionToken>SimStsSession</SessionToken></Credentials></AssumeRoleResult></AssumeRoleResponse>".to_vec();
                ("200 OK", "application/xml", xml)
            } else {
                let val = if path.starts_with("/.well-known/") {
                    json!({
                        "issuer": format!("http://{}", host_hdr),
                        "registration_endpoint": format!("http://{}/register", host_hdr),
                        "token_endpoint": format!("http://{}/token", host_hdr)
                    })
                } else if path == "/register" {
                    json!({ "client_id": "sim_dcr_cid", "client_secret": "sim_dcr_csec" })
                } else if path == "/token" {
                    json!({ "access_token": "sim_oauth_tok_2", "refresh_token": "sim_oauth_rt_2", "expires_in": 3600 })
                } else if path == "/webhooks/register" {
                    json!({ "id": "wh_sim_auto_1", "secret": "whsec_sim_auto_1234567890abcdef" })
                } else {
                    json!({
                        "ok": true,
                        "simulated": true,
                        "path": path,
                        "seq": seq
                    })
                };
                (
                    "200 OK",
                    "application/json",
                    serde_json::to_vec(&val).unwrap_or_default(),
                )
            }
        }
    };

    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status_line,
        content_type,
        resp_bytes.len()
    );
    let _ = stream.write_all(resp.as_bytes()).await;
    let _ = stream.write_all(&resp_bytes).await;
    let _ = stream.flush().await;
}


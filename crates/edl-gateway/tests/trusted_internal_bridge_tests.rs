#![forbid(unsafe_code)]

use edl_gateway::outbox::{
    is_cloud_metadata_or_unspecified_host, matches_trusted_endpoint_list, parse_endpoint_origin,
    DnsPinnedCurlTransport, RecordingOutboxTransport, TransactionalOutbox,
};
use edl_gateway::{EgressDispatchRequest, EgressDispatcher};
use serde_json::{json, Value};
use std::sync::{Mutex, MutexGuard};

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvGuard {
    _lock: MutexGuard<'static, ()>,
    saved: Vec<(String, Option<String>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&str, Option<&str>)]) -> Self {
        let lock = ENV_LOCK.lock().unwrap_or_else(|p| p.into_inner());
        let mut saved = Vec::new();
        for &(key, val) in pairs {
            saved.push((key.to_string(), std::env::var(key).ok()));
            match val {
                Some(v) => std::env::set_var(key, v),
                None => std::env::remove_var(key),
            }
        }
        Self { _lock: lock, saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (k, prev) in self.saved.drain(..).rev() {
            match prev {
                Some(v) => std::env::set_var(&k, v),
                None => std::env::remove_var(&k),
            }
        }
    }
}

#[test]
fn test_trusted_internal_bridge_allowlist_and_ssrf_invariants() {
    let _guard = EnvGuard::set(&[("EDSC_TRUSTED_INTERNAL_ENDPOINTS", None)]);

    let default_tx = DnsPinnedCurlTransport::default();
    assert!(default_tx
        .validate_and_resolve("http://127.0.0.1:8000/api/v1/deploy")
        .is_err());
    assert!(default_tx
        .validate_and_resolve("https://127.0.0.1:8000/api/v1/deploy")
        .is_err());
    assert!(default_tx
        .validate_and_resolve("http://localhost:3000/webhook")
        .is_err());
    assert!(default_tx
        .validate_and_resolve("http://192.168.1.25:8000/api/v1/deploy")
        .is_err());

    let local_tx = DnsPinnedCurlTransport::default().with_trusted_endpoints(vec![
        "http://127.0.0.1:8000".to_string(),
        "http://localhost:8025/api/v1/send".to_string(),
        "http://169.254.169.254".to_string(),
        "http://metadata.google.internal".to_string(),
    ]);

    let (_, _, sock_coolify) = local_tx
        .validate_and_resolve("http://127.0.0.1:8000/api/v1/deploy?uuid=abc")
        .expect("Trusted local Coolify endpoint must resolve");
    assert_eq!(sock_coolify.port(), 8000);

    // Untrusted port or different path outside prefix stays blocked
    assert!(local_tx
        .validate_and_resolve("http://127.0.0.1:9999/api/v1/deploy")
        .is_err());
    assert!(local_tx
        .validate_and_resolve("http://localhost:8025/admin")
        .is_err());

    // Cloud metadata targets are ALWAYS blocked even if put in trusted list
    assert!(is_cloud_metadata_or_unspecified_host("169.254.169.254"));
    assert!(is_cloud_metadata_or_unspecified_host(
        "metadata.google.internal"
    ));
    assert!(!matches_trusted_endpoint_list(
        "http://169.254.169.254/latest/meta-data",
        &["http://169.254.169.254".to_string()]
    ));
    assert!(local_tx
        .validate_and_resolve("http://169.254.169.254/latest/meta-data")
        .is_err());
    assert!(parse_endpoint_origin("https://user:pass@127.0.0.1:8000/x").is_err());
}

#[test]
fn test_env_trusted_internal_dispatch_and_mailpit_resend_wire_formats() {
    let _guard = EnvGuard::set(&[
        (
            "EDSC_TRUSTED_INTERNAL_ENDPOINTS",
            Some("http://127.0.0.1:8000,http://127.0.0.1:8025"),
        ),
        ("EDSC_EMAIL_FROM", Some("ops@autol.local")),
        ("EDSC_COOLIFY_DEPLOY_URL", Some("http://127.0.0.1:8000/api/v1/deploy")),
        ("EDSC_COOLIFY_APP_UUID", Some("env_app_uuid_xyz")),
    ]);

    let coolify_env_res = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 700,
        target_tool: "coolify".to_string(),
        action: "deploy".to_string(),
        payload: json!({ "force": false }),
        max_spend_usd: Some(5),
        actor_name: Some("sre_commander".to_string()),
    })
    .expect("Coolify env fallback URL and UUID must pass EgressDispatcher");
    assert_eq!(coolify_env_res.outbound_payload["uuid"], "env_app_uuid_xyz");
    assert_eq!(coolify_env_res.outbound_payload["force"], false);
    assert_eq!(
        coolify_env_res.outbound_payload["endpoint"],
        "http://127.0.0.1:8000/api/v1/deploy"
    );

    let coolify_res = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 701,
        target_tool: "coolify".to_string(),
        action: "deploy".to_string(),
        payload: json!({
            "app_uuid": "app_local_wsl2",
            "endpoint": "http://127.0.0.1:8000/api/v1/deploy"
        }),
        max_spend_usd: Some(5),
        actor_name: Some("devops_fabric".to_string()),
    })
    .expect("Trusted local Coolify URL must pass EgressDispatcher");
    assert_eq!(
        coolify_res.outbound_payload["endpoint"],
        "http://127.0.0.1:8000/api/v1/deploy"
    );

    let mailpit_res = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 702,
        target_tool: "email".to_string(),
        action: "dispatch_offer".to_string(),
        payload: json!({
            "endpoint": "http://127.0.0.1:8025/api/v1/send",
            "to": "candidate@example.com",
            "unsubscribe_url": "https://autol.example.com/unsubscribe",
            "body": "Contract offer verified."
        }),
        max_spend_usd: Some(5),
        actor_name: Some("recruiting_director".to_string()),
    })
    .expect("Trusted local Mailpit URL must pass EgressDispatcher");

    let resend_res = EgressDispatcher::dispatch(&EgressDispatchRequest {
        transition_id: 703,
        target_tool: "email".to_string(),
        action: "dispatch_offer".to_string(),
        payload: json!({
            "endpoint": "https://api.resend.com/emails",
            "to": "candidate@example.com",
            "unsubscribe_url": "https://autol.example.com/unsubscribe",
            "body": "Resend offer verified."
        }),
        max_spend_usd: Some(5),
        actor_name: Some("recruiting_director".to_string()),
    })
    .unwrap();

    let outbox = TransactionalOutbox::new();
    outbox.enqueue_dispatch(&mailpit_res, 10.0, 2).unwrap();
    outbox.enqueue_dispatch(&resend_res, 10.0, 2).unwrap();

    let rec = RecordingOutboxTransport::ok(200);
    let rep = outbox.drain_ready(&rec, 20.0).unwrap();
    assert_eq!(rep.succeeded, 2);

    let calls = rec.recorded_calls();
    let mailpit_wire: Value = serde_json::from_slice(&calls[0].2).unwrap();
    assert_eq!(mailpit_wire["From"]["Email"], "ops@autol.local");
    assert_eq!(mailpit_wire["To"][0]["Email"], "candidate@example.com");
    assert_eq!(mailpit_wire["Text"], "Contract offer verified.");

    let resend_wire: Value = serde_json::from_slice(&calls[1].2).unwrap();
    assert_eq!(resend_wire["from"], "ops@autol.local");
    assert_eq!(resend_wire["to"][0], "candidate@example.com");
    assert_eq!(resend_wire["text"], "Resend offer verified.");
}

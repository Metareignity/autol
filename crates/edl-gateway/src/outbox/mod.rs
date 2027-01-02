#![forbid(unsafe_code)]

mod dns_curl;
mod queue;
mod recording;
mod transport;

pub use dns_curl::{
    compute_retry_backoff_sec, is_cloud_metadata_or_unspecified_host,
    is_env_trusted_internal_endpoint, is_retryable_status, matches_trusted_endpoint_list,
    parse_retry_after_secs, DnsPinnedCurlTransport,
};
pub use queue::{OutboxDrainReport, OutboxEntry, TransactionalOutbox};
pub use recording::RecordingOutboxTransport;
pub(crate) use transport::{execute_with_oauth_retry, HttpDispatchCtx};
pub use transport::{
    parse_endpoint_origin, resolve_auth_headers_for, resolve_egress_auth_headers,
    EgressHttpTransport, OutboxHttpResponse, OutboxStatus,
};

#[cfg(test)]
mod svix_hardening_tests {
    use super::dns_curl::MAX_RETRY_AFTER_SECS;
    use super::*;
    use crate::egress::EgressDispatchResult;
    use std::net::IpAddr;
    use crate::membrane::verify_webhook_timestamp_window;

    #[test]
    fn blocks_svix_ipv4_and_ipv6_ssrf_ranges_and_zone_ids() {
        let forbidden_ips = [
            "192.0.2.1",
            "198.51.100.1",
            "203.0.113.1",
            "192.0.0.1",
            "192.88.99.1",
            "240.0.0.1",
            "2002:a00:1::1",
            "64:ff9b::169.254.169.254",
            "64:ff9b:1::1",
            "100::1",
            "2001:db8::1",
            "3fff::1",
            "5f00::1",
            "fd00:ec2::254",
        ];
        for raw in forbidden_ips {
            let ip: IpAddr = raw.parse().expect("valid IP");
            assert!(
                DnsPinnedCurlTransport::is_forbidden_ip(ip),
                "expected SSRF IP {raw} to be blocked"
            );
        }
        assert!(is_cloud_metadata_or_unspecified_host("fd00:ec2::254"));
        assert!(is_cloud_metadata_or_unspecified_host("fe80::1%eth0"));
        assert!(is_cloud_metadata_or_unspecified_host("fe80::1%25eth0"));

        let transport = DnsPinnedCurlTransport::new(false);
        assert!(transport.validate_and_resolve("https://[fe80::1%25eth0]/hook").is_err());
        assert!(transport.validate_and_resolve("https://[64:ff9b::169.254.169.254]/hook").is_err());
        assert!(transport.validate_and_resolve("https://[fd00:ec2::254]/latest/meta-data").is_err());
        assert!(transport.validate_and_resolve("https://192.0.2.1/hook").is_err());
    }

    #[test]
    fn retry_after_parsing_and_jitter_match_svix_invariants() {
        assert_eq!(parse_retry_after_secs("120"), Some(120));
        assert_eq!(parse_retry_after_secs("120.1"), Some(121));
        assert_eq!(parse_retry_after_secs("120.0"), Some(120));
        assert_eq!(parse_retry_after_secs("-120.0"), None);
        assert_eq!(parse_retry_after_secs("invalid"), None);
        assert_eq!(parse_retry_after_secs("9223372036854776"), Some(MAX_RETRY_AFTER_SECS));
        assert_eq!(parse_retry_after_secs("1e999"), Some(MAX_RETRY_AFTER_SECS));

        let b1 = compute_retry_backoff_sec("outbox-1-stripe-charge", 1);
        let b2 = compute_retry_backoff_sec("outbox-1-stripe-charge", 1);
        assert_eq!(b1, b2, "jitter must be deterministic for replay");
        assert!((8.0..=12.0).contains(&b1), "attempt 1 base=10s ±20%: got {b1}");

        assert!(verify_webhook_timestamp_window(i64::MIN, 0, 300).is_err());
        assert!(verify_webhook_timestamp_window(1000, 1200, 300).is_ok());
    }

    #[test]
    fn permanent_4xx_dead_letters_immediately_and_5xx_trips_circuit_breaker() {
        let outbox = TransactionalOutbox::new();
        let make_dispatch = |tid: u32, tool: &str| EgressDispatchResult {
            transition_id: tid,
            target_tool: tool.to_string(),
            action: "send".to_string(),
            outbound_payload: serde_json::json!({
                "endpoint": "https://example.com/webhook",
                "method": "POST",
                "tid": tid,
            }),
            status: "QUEUED".to_string(),
        };

        // 400 dead-letters immediately on attempt 1 without tripping circuit breaker.
        outbox.enqueue_dispatch(&make_dispatch(1, "stripe"), 0.0, 5).unwrap();
        let t400 = RecordingOutboxTransport::ok(400);
        let r = outbox.drain_ready(&t400, 0.0).unwrap();
        assert_eq!(r.dead_lettered, 1);
        assert_eq!(r.rescheduled, 0);

        // 429 is retryable.
        outbox.enqueue_dispatch(&make_dispatch(2, "stripe"), 0.0, 5).unwrap();
        let t429 = RecordingOutboxTransport::ok(429);
        let r = outbox.drain_ready(&t429, 0.0).unwrap();
        assert_eq!(r.rescheduled, 1);
        assert_eq!(r.dead_lettered, 0);

        // 5 consecutive 503 failures open the circuit breaker for `slack` (fresh outbox).
        let slack_outbox = TransactionalOutbox::new();
        let t503 = RecordingOutboxTransport::ok(503);
        for tid in 10..15u32 {
            slack_outbox.enqueue_dispatch(&make_dispatch(tid, "slack"), 100.0, 5).unwrap();
        }
        let r_open = slack_outbox.drain_ready(&t503, 100.0).unwrap();
        assert_eq!(r_open.attempted, 5);
        assert_eq!(r_open.rescheduled, 5);

        // All 6 ready entries while open are skipped cleanly.
        slack_outbox.enqueue_dispatch(&make_dispatch(15, "slack"), 100.0, 5).unwrap();
        let r_skip = slack_outbox.drain_ready(&t503, 120.0).unwrap();
        assert_eq!(r_skip.attempted, 0);
        assert_eq!(r_skip.skipped_circuit_open, 6);

        // After 60s cooldown, half-open probe succeeds, closes the circuit, and drains all 6 items.
        let t200 = RecordingOutboxTransport::ok(200);
        let r_probe = slack_outbox.drain_ready(&t200, 170.0).unwrap();
        assert_eq!(r_probe.succeeded, 6);
        assert_eq!(r_probe.skipped_circuit_open, 0);
    }
}

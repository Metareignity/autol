use edl_telemetry::{export_otlp_json, Span, SpanBuffer, SpanStatus, W3cTraceContext};

#[test]
fn test_w3c_traceparent_parse_and_format() {
    let header = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let ctx = W3cTraceContext::parse(header).expect("Parse valid W3C traceparent");
    assert_eq!(ctx.version, "00");
    assert_eq!(ctx.trace_id, "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(ctx.parent_id, "00f067aa0ba902b7");
    assert_eq!(ctx.trace_flags, "01");
    assert!(ctx.is_sampled());

    assert_eq!(ctx.to_traceparent(), header);

    // Child context should retain trace_id but have a distinct span parent_id
    let child = ctx.create_child_context();
    assert_eq!(child.trace_id, ctx.trace_id);
    assert_ne!(child.parent_id, ctx.parent_id);
}

#[test]
fn test_w3c_traceparent_rejects_spec_violations() {
    for bad in [
        // Version ff forbidden
        "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        // Uppercase hex forbidden
        "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
        // Non-hex chars forbidden
        "00-zzzz2f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
        // All-zero trace_id forbidden
        "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
        // All-zero parent_id forbidden
        "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
        // Extra trailing field forbidden on version 00
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra",
        // Non-hex flags
        "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-gg",
    ] {
        assert!(W3cTraceContext::parse(bad).is_none(), "must reject {bad}");
    }
}

#[test]
fn test_span_buffer_bounds_and_drops_oldest() {
    let ctx = W3cTraceContext::new_root(7);
    let mut buf = SpanBuffer::new(2);
    for name in ["s1", "s2", "s3"] {
        let mut s = Span::start(name, &ctx, None);
        s.finish(SpanStatus::Ok);
        buf.push(s);
    }
    assert_eq!(buf.len(), 2);
    assert_eq!(buf.dropped_spans(), 1);
    let batch = buf.drain_batch(10);
    assert_eq!(batch[0].name, "s2");
    assert_eq!(batch[1].name, "s3");
    assert!(buf.is_empty());
}

#[test]
fn test_otlp_json_trace_export() {
    let ctx = W3cTraceContext::new_root(12345);
    let mut span = Span::start("PetriTransitionFiring", &ctx, None);
    span.set_attribute("transition.name", "DeploySoftware");
    span.set_attribute("holon", "CoreEngineering");
    span.finish(SpanStatus::Ok);

    let otlp = export_otlp_json("edsc-control-plane", &[span]);
    assert_eq!(
        otlp["resourceSpans"][0]["resource"]["attributes"][0]["value"]["stringValue"],
        "edsc-control-plane"
    );

    let span_json = &otlp["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span_json["name"], "PetriTransitionFiring");
    assert_eq!(span_json["traceId"], ctx.trace_id);
    assert_eq!(span_json["status"]["code"], 1); // Ok
}

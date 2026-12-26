use edl_proto::*;

#[test]
fn test_grpc_framing_encode_decode() {
    let payload = b"Hello, Enterprise gRPC Engine!";
    let frame = encode_grpc_frame(payload);

    assert_eq!(frame.len(), 5 + payload.len());
    assert_eq!(frame[0], 0x00); // uncompressed

    let (compressed, decoded) = decode_grpc_frame(&frame).expect("Valid frame decode");
    assert!(!compressed);
    assert_eq!(decoded, payload);
}

#[test]
fn test_verify_enterprise_request_json_roundtrip() {
    let req = VerifyEnterpriseRequest {
        edl_source: "@enterprise Test {}".to_string(),
    };
    let json_bytes = serde_json::to_vec(&req).expect("serialize");
    let req2: VerifyEnterpriseRequest = serde_json::from_slice(&json_bytes).expect("deserialize");
    assert_eq!(req, req2);
}

#[test]
fn test_transition_event_grpc_framing() {
    let event = TransitionEvent {
        sequence_number: 101,
        transition_id: 5,
        transition_name: "SprintCommit".to_string(),
        state_root_hash: "0xabcdef1234567890".to_string(),
        timestamp_ns: 1700000000000000000,
        trace_id: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string(),
        spend_summary: "$Treasury => 5000".to_string(),
    };

    let payload = serde_json::to_vec(&event).expect("serialize");
    let frame = encode_grpc_frame(&payload);
    let (_, decoded) = decode_grpc_frame(&frame).expect("decode");
    let event2: TransitionEvent = serde_json::from_slice(&decoded).expect("deserialize");

    assert_eq!(event, event2);
}

#[test]
fn test_grpc_frame_rejects_bad_flag_oversized_and_truncated() {
    assert_eq!(
        decode_grpc_frame(&[0, 0, 0]),
        Err(ProtoError::BufferTooShort(3))
    );
    assert_eq!(
        decode_grpc_frame(&[0x02, 0, 0, 0, 0]),
        Err(ProtoError::InvalidCompressionFlag(0x02))
    );
    let too_big = (MAX_GRPC_FRAME_BYTES as u32) + 1;
    let mut header = vec![0x00];
    header.extend_from_slice(&too_big.to_be_bytes());
    assert!(matches!(
        decode_grpc_frame(&header),
        Err(ProtoError::MessageTooLarge { .. })
    ));
    assert!(matches!(
        decode_grpc_frame(&[0x00, 0, 0, 0, 10, 1, 2]),
        Err(ProtoError::LengthMismatch {
            declared: 10,
            actual: 2
        })
    ));
    let oversized_payload = vec![0u8; MAX_GRPC_FRAME_BYTES + 1];
    assert!(matches!(
        try_encode_grpc_frame(&oversized_payload),
        Err(ProtoError::MessageTooLarge { .. })
    ));
}

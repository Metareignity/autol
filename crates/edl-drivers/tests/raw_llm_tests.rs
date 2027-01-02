use edl_assurance::proof::SingleActorProof;
use edl_drivers::raw_llm::{
    ChatMessage, LlmBackendKind, RawLlmConfig, RawLlmDriver, RawLlmRequest,
};

#[test]
fn test_chat_message_and_backend_kind_variants() {
    let msg = ChatMessage::user("Hello CTSPN");
    assert_eq!(msg.role, "user");
    assert_eq!(msg.content, "Hello CTSPN");

    let backends = vec![
        LlmBackendKind::OpenAi,
        LlmBackendKind::DeepSeek,
        LlmBackendKind::Anthropic,
        LlmBackendKind::Gemini,
        LlmBackendKind::Groq,
        LlmBackendKind::Ollama,
        LlmBackendKind::Mistral,
        LlmBackendKind::Custom("local-vllm".to_string()),
    ];

    for b in backends {
        let s = format!("{}", b);
        assert!(!s.is_empty());
    }
}

#[test]
fn test_format_openai_compatible_payload() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::deepseek("deepseek-chat", "sk-fake-deepseek");
    let req = RawLlmRequest::new()
        .with_system("You are an expert compiler engineer.")
        .add_message("user", "Verify CTSPN transition invariants");

    let payload = driver.format_request_payload(&config, &req).unwrap();
    assert!(payload.contains("\"model\":\"deepseek-chat\""));
    assert!(payload.contains("\"role\":\"system\""));
    assert!(payload.contains("expert compiler engineer"));
    assert!(payload.contains("Verify CTSPN transition invariants"));
}

#[test]
fn test_format_anthropic_payload() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::anthropic("claude-3-5-sonnet", "sk-fake-ant");
    let req = RawLlmRequest::user("Write a Petri Net transition")
        .with_system("Strict formal methods only.");

    let payload = driver.format_request_payload(&config, &req).unwrap();
    assert!(payload.contains("\"model\":\"claude-3-5-sonnet\""));
    assert!(payload.contains("\"system\":\"Strict formal methods only.\""));
    assert!(payload.contains("\"max_tokens\":4096"));
}

#[test]
fn test_format_gemini_payload() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::gemini("gemini-2.5-pro", "fake-gemini-key");
    let req = RawLlmRequest::user("Check conservation of resources");

    let payload = driver.format_request_payload(&config, &req).unwrap();
    assert!(payload.contains("\"role\":\"user\""));
    assert!(payload.contains("\"text\":\"Check conservation of resources\""));
}

#[test]
fn test_format_ollama_payload() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::ollama("qwen2.5-coder:32b", None);
    let req = RawLlmRequest::user("Generate Rust AST").with_system("Headless only");

    let payload = driver.format_request_payload(&config, &req).unwrap();
    assert!(payload.contains("\"model\":\"qwen2.5-coder:32b\""));
    assert!(payload.contains("\"stream\":false"));
}

#[test]
fn test_parse_openai_compatible_response() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::openai("gpt-4o", "fake-key");
    let mock_json = r#"{
        "id": "chatcmpl-123",
        "choices": [
            {
                "index": 0,
                "message": {
                    "role": "assistant",
                    "content": "CTSPN invariant holds: M(p1) + M(p2) == 100"
                },
                "finish_reason": "stop"
            }
        ],
        "usage": {
            "prompt_tokens": 50,
            "completion_tokens": 15,
            "total_tokens": 65
        }
    }"#;

    let res = driver.parse_response_payload(&config, mock_json, 120).unwrap();
    assert_eq!(res.content, "CTSPN invariant holds: M(p1) + M(p2) == 100");
    assert_eq!(res.role, "assistant");
    assert_eq!(res.total_tokens, 65);
    assert_eq!(res.duration_ms, 120);
    assert!(!res.output_hash.is_empty());
}

#[test]
fn test_parse_anthropic_response() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::anthropic("claude-3-5-sonnet", "fake-key");
    let mock_json = r#"{
        "id": "msg_01",
        "type": "message",
        "role": "assistant",
        "content": [
            {
                "type": "text",
                "text": "Formal verification proof certificate emitted."
            }
        ],
        "usage": {
            "input_tokens": 80,
            "output_tokens": 20
        }
    }"#;

    let res = driver.parse_response_payload(&config, mock_json, 95).unwrap();
    assert_eq!(res.content, "Formal verification proof certificate emitted.");
    assert_eq!(res.prompt_tokens, 80);
    assert_eq!(res.completion_tokens, 20);
    assert_eq!(res.total_tokens, 100);
}

#[test]
fn test_parse_gemini_response() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::gemini("gemini-2.5-pro", "fake-key");
    let mock_json = r#"{
        "candidates": [
            {
                "content": {
                    "parts": [
                        {
                            "text": "Gemini verification passed."
                        }
                    ],
                    "role": "model"
                },
                "finishReason": "STOP"
            }
        ],
        "usageMetadata": {
            "promptTokenCount": 42,
            "candidatesTokenCount": 8,
            "totalTokenCount": 50
        }
    }"#;

    let res = driver.parse_response_payload(&config, mock_json, 80).unwrap();
    assert_eq!(res.content, "Gemini verification passed.");
    assert_eq!(res.total_tokens, 50);
}

#[test]
fn test_parse_ollama_response() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::ollama("llama3.3", None);
    let mock_json = r#"{
        "model": "llama3.3",
        "message": {
            "role": "assistant",
            "content": "Local Ollama execution complete."
        },
        "prompt_eval_count": 30,
        "eval_count": 12
    }"#;

    let res = driver.parse_response_payload(&config, mock_json, 40).unwrap();
    assert_eq!(res.content, "Local Ollama execution complete.");
    assert_eq!(res.total_tokens, 42);
}

#[test]
fn test_execute_mock_and_proof_generation() {
    let driver = RawLlmDriver::new();
    let config = RawLlmConfig::deepseek("deepseek-coder", "sk-fake");
    let req = RawLlmRequest::user("Synthesize Petri Net transition");

    let res = driver
        .execute_mock(&config, &req, "pub fn transition_fired() -> bool { true }")
        .unwrap();

    let proof = driver.generate_execution_proof("ai_architect", &config, &req, &res);

    assert!(matches!(
        &proof,
        SingleActorProof::RawLlmExecutionProof {
            actor_name,
            backend_name,
            model_name,
            token_usage,
            ..
        } if actor_name == "ai_architect" && backend_name == "deepseek" && model_name == "deepseek-coder" && *token_usage == 165
    ));

    // Verify formal proof invariant
    proof.verify().unwrap();
}

#[test]
fn test_validate_target_and_headers_blocks_injection_and_bad_schemes() {
    let driver = RawLlmDriver::new();

    let bad_key = RawLlmConfig::openai("gpt-4o", "sk-valid\r\nX-Injected: evil");
    assert!(driver.validate_target_and_headers(&bad_key).is_err());

    let mut bad_scheme = RawLlmConfig::openai("gpt-4o", "sk-valid");
    bad_scheme.base_url = "file:///etc/passwd".to_string();
    assert!(driver.validate_target_and_headers(&bad_scheme).is_err());

    let mut bad_url = RawLlmConfig::openai("gpt-4o", "sk-valid");
    bad_url.base_url = "https://api.openai.com/v1\nheader = evil".to_string();
    assert!(driver.validate_target_and_headers(&bad_url).is_err());

    let good = RawLlmConfig::anthropic("claude-3-5-sonnet", "sk-ant-\"quote\"\\slash");
    let (url, headers) = driver.validate_target_and_headers(&good).expect("valid");
    let cfg = RawLlmDriver::format_curl_config(&url, &headers);
    assert!(cfg.contains("url = \"https://"));
    assert!(cfg.contains("sk-ant-\\\"quote\\\"\\\\slash"));
}

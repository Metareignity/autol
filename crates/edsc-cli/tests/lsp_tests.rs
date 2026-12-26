use edsc_cli::lsp::LspServer;
use serde_json::json;
use std::io::Cursor;

#[test]
fn test_lsp_initialize_and_hover() {
    let mut server = LspServer::new();

    // 1. Initialize
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {}
    });
    let res = server.handle_message(&init_req).expect("Expected response");
    assert_eq!(res["id"], 1);
    assert_eq!(res["result"]["serverInfo"]["name"], "edsc-lsp");
    assert!(res["result"]["capabilities"]["hoverProvider"].as_bool().unwrap());

    // 2. Hover
    let hover_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "textDocument/hover",
        "params": {
            "textDocument": { "uri": "file:///test.edl" },
            "position": { "line": 0, "character": 0 }
        }
    });
    let res_hover = server.handle_message(&hover_req).expect("Expected hover response");
    assert_eq!(res_hover["id"], 2);
    let markdown = res_hover["result"]["contents"]["value"].as_str().unwrap();
    assert!(markdown.contains("CTSPN"));

    // 3. Completion
    let comp_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "textDocument/completion",
        "params": {
            "textDocument": { "uri": "file:///test.edl" },
            "position": { "line": 1, "character": 4 }
        }
    });
    let res_comp = server.handle_message(&comp_req).expect("Expected completion response");
    assert_eq!(res_comp["id"], 3);
    let items = res_comp["result"].as_array().unwrap();
    assert!(items.iter().any(|i| i["label"] == "@enterprise"));
    assert!(items.iter().any(|i| i["label"] == "$ledger"));
}

#[test]
fn test_lsp_diagnostics_on_open_valid_and_invalid() {
    let mut server = LspServer::new();

    // Valid EDL
    let valid_source = include_str!("../../../templates/saas_company.edl");
    let open_valid = json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": "file:///saas.edl",
                "text": valid_source
            }
        }
    });
    let diag_valid = server.handle_message(&open_valid).expect("Expected diagnostics notification");
    assert_eq!(diag_valid["method"], "textDocument/publishDiagnostics");
    let diagnostics = diag_valid["params"]["diagnostics"].as_array().unwrap();
    assert!(diagnostics.is_empty(), "Valid template should produce 0 errors");

    // Invalid syntax EDL
    let invalid_source = "@enterprise Broken { $ledger MissingClosingBracket<USD> { init: 100 }";
    let open_invalid = json!({
        "jsonrpc": "2.0",
        "method": "textDocument/didOpen",
        "params": {
            "textDocument": {
                "uri": "file:///broken.edl",
                "text": invalid_source
            }
        }
    });
    let diag_invalid = server.handle_message(&open_invalid).expect("Expected diagnostics notification");
    let diagnostics_inv = diag_invalid["params"]["diagnostics"].as_array().unwrap();
    assert!(!diagnostics_inv.is_empty(), "Invalid syntax must produce diagnostic error");
    assert_eq!(diagnostics_inv[0]["severity"], 1);
}

#[test]
fn test_lsp_stream_roundtrip() {
    let mut server = LspServer::new();

    let init_json = json!({
        "jsonrpc": "2.0",
        "id": 42,
        "method": "initialize",
        "params": {}
    }).to_string();

    let input_bytes = format!("Content-Length: {}\r\n\r\n{}", init_json.len(), init_json);
    let mut reader = Cursor::new(input_bytes.into_bytes());
    let mut writer = Vec::new();

    server.run_loop(&mut reader, &mut writer).expect("Loop should process input");

    let output_str = String::from_utf8(writer).expect("Valid UTF8");
    assert!(output_str.starts_with("Content-Length:"));
    assert!(output_str.contains("\"id\":42"));
    assert!(output_str.contains("\"name\":\"edsc-lsp\""));
}

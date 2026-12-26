use edl_checker::check_ast;
use edl_parser::parse_edl;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{self, BufRead, BufReader, Write};

/// Headless Language Server Protocol (LSP) Server for Enterprise Design Language (.edl).
#[derive(Debug, Default)]
pub struct LspServer {
    documents: HashMap<String, String>,
}

impl LspServer {
    pub fn new() -> Self {
        Self::default()
    }

    /// Runs the LSP server event loop over stdio.
    pub fn run_stdio(&mut self) -> io::Result<()> {
        let stdin = io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut stdout = io::stdout();

        self.run_loop(&mut reader, &mut stdout)
    }

    /// Generic message loop over any Reader and Writer (allows headless unit testing).
    pub fn run_loop<R: BufRead, W: Write>(&mut self, reader: &mut R, writer: &mut W) -> io::Result<()> {
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                break; // EOF
            }

            let line_trimmed = line.trim();
            if line_trimmed.is_empty() {
                continue;
            }

            if line_trimmed.to_lowercase().starts_with("content-length:") {
                let parts: Vec<&str> = line_trimmed.split(':').collect();
                if parts.len() < 2 {
                    continue;
                }
                let len: usize = match parts[1].trim().parse() {
                    Ok(l) => l,
                    Err(_) => continue,
                };

                // Read empty separator line
                let mut sep = String::new();
                reader.read_line(&mut sep)?;

                // Read exactly `len` bytes for payload
                let mut body_buf = vec![0u8; len];
                reader.read_exact(&mut body_buf)?;

                let request: Value = match serde_json::from_slice(&body_buf) {
                    Ok(v) => v,
                    Err(_) => continue,
                };

                if let Some(response) = self.handle_message(&request) {
                    Self::send_message(writer, &response)?;
                }

                // If shutdown/exit requested
                if request.get("method").and_then(|m| m.as_str()) == Some("exit") {
                    break;
                }
            }
        }
        Ok(())
    }

    /// Handles a single incoming JSON-RPC message.
    pub fn handle_message(&mut self, req: &Value) -> Option<Value> {
        let id = req.get("id").cloned();
        let method = req.get("method").and_then(|m| m.as_str())?;
        let params = req.get("params").cloned().unwrap_or(json!({}));

        match method {
            "initialize" => {
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "capabilities": {
                            "textDocumentSync": 1, // Full document sync
                            "hoverProvider": true,
                            "completionProvider": {
                                "resolveProvider": false,
                                "triggerCharacters": [".", "<", "$", "#", "@", "*", "^", "!"]
                            },
                            "documentSymbolProvider": true
                        },
                        "serverInfo": {
                            "name": "edsc-lsp",
                            "version": "1.0.0"
                        }
                    }
                }))
            }

            "initialized" => None,

            "textDocument/didOpen" => {
                if let (Some(uri), Some(text)) = (
                    params.pointer("/textDocument/uri").and_then(|u| u.as_str()),
                    params.pointer("/textDocument/text").and_then(|t| t.as_str()),
                ) {
                    self.documents.insert(uri.to_string(), text.to_string());
                    return self.generate_diagnostics_notification(uri, text);
                }
                None
            }

            "textDocument/didChange" => {
                if let (Some(uri), Some(changes)) = (
                    params.pointer("/textDocument/uri").and_then(|u| u.as_str()),
                    params.pointer("/contentChanges").and_then(|c| c.as_array()),
                ) {
                    if let Some(first_change) = changes.first() {
                        if let Some(text) = first_change.get("text").and_then(|t| t.as_str()) {
                            self.documents.insert(uri.to_string(), text.to_string());
                            return self.generate_diagnostics_notification(uri, text);
                        }
                    }
                }
                None
            }

            "textDocument/didSave" => {
                if let Some(uri) = params.pointer("/textDocument/uri").and_then(|u| u.as_str()) {
                    if let Some(text) = self.documents.get(uri) {
                        return self.generate_diagnostics_notification(uri, text);
                    }
                }
                None
            }

            "textDocument/hover" => {
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "contents": {
                            "kind": "markdown",
                            "value": "**AutoL Enterprise Design Language (EDL)**\n\n*Colored Timed Stochastic Petri Net (CTSPN)* formal model.\n- `@enterprise`: Top-level organizational root\n- `@holon`: Recursive self-similar department\n- `$ledger`: Linear resource stock (conserved)\n- `*actor`: Discrete workforce unit (AI/Human/Machine)\n- `~fsm`: Entity lifecycle state machine"
                        }
                    }
                }))
            }

            "textDocument/completion" => {
                let items = vec![
                    json!({ "label": "@enterprise", "kind": 14, "detail": "Define root enterprise" }),
                    json!({ "label": "@holon", "kind": 14, "detail": "Define nested holon department" }),
                    json!({ "label": "$ledger", "kind": 6, "detail": "Conserved financial ledger" }),
                    json!({ "label": "#entity", "kind": 7, "detail": "Typed entity declaration" }),
                    json!({ "label": "~fsm", "kind": 13, "detail": "Entity state machine" }),
                    json!({ "label": "!constitution", "kind": 9, "detail": "Constitutional invariant guard" }),
                    json!({ "label": "^register", "kind": 6, "detail": "Cybernetic control register" }),
                    json!({ "label": "^probe", "kind": 10, "detail": "Telemetry observation probe" }),
                    json!({ "label": "^controller", "kind": 10, "detail": "Closed-loop feedback controller [PID/Kelly/AIMD]" }),
                    json!({ "label": "*ai", "kind": 12, "detail": "Autonomous AI agent actor" }),
                    json!({ "label": "*human", "kind": 12, "detail": "Human-in-the-loop steward actor" }),
                    json!({ "label": "*machine", "kind": 12, "detail": "Deterministic machine actor" }),
                    json!({ "label": "spend:", "kind": 15, "detail": "Linear ledger spend clause" }),
                    json!({ "label": "guard:", "kind": 15, "detail": "Constitutional guard clause" }),
                    json!({ "label": "ok:", "kind": 15, "detail": "Successful transition target" }),
                    json!({ "label": "err: ?escalate ->", "kind": 15, "detail": "Deterministic escalation error clause" }),
                    json!({ "label": "inhibited_by:", "kind": 15, "detail": "Petri Net inhibitor arc" }),
                    json!({ "label": "when:", "kind": 15, "detail": "Conditional value-based branch" }),
                ];
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": items
                }))
            }

            "textDocument/documentSymbol" => {
                let mut symbols = Vec::new();
                if let Some(uri) = params.pointer("/textDocument/uri").and_then(|u| u.as_str()) {
                    if let Some(text) = self.documents.get(uri) {
                        if let Ok(ast) = parse_edl(text) {
                            symbols.push(json!({
                                "name": ast.name,
                                "kind": 5, // Class
                                "range": { "start": { "line": 0, "character": 0 }, "end": { "line": 1000, "character": 0 } },
                                "selectionRange": { "start": { "line": 0, "character": 0 }, "end": { "line": 0, "character": 10 } }
                            }));
                            for h in &ast.holons {
                                symbols.push(json!({
                                    "name": format!("@holon {}", h.name),
                                    "kind": 2, // Module
                                    "range": { "start": { "line": h.line.saturating_sub(1), "character": 0 }, "end": { "line": h.line, "character": 0 } },
                                    "selectionRange": { "start": { "line": h.line.saturating_sub(1), "character": 0 }, "end": { "line": h.line, "character": 10 } }
                                }));
                            }
                        }
                    }
                }
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": symbols
                }))
            }

            "shutdown" => {
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": serde_json::Value::Null
                }))
            }

            _ => None,
        }
    }

    /// Validates an EDL document through both `edl-parser` and `edl-checker` and publishes LSP diagnostics.
    pub fn generate_diagnostics_notification(&self, uri: &str, text: &str) -> Option<Value> {
        let mut diagnostics = Vec::new();

        match parse_edl(text) {
            Err(e) => {
                // Syntax error (Pass 1)
                let line = 0; // Pest error formatted
                diagnostics.push(json!({
                    "range": {
                        "start": { "line": line, "character": 0 },
                        "end": { "line": line, "character": 100 }
                    },
                    "severity": 1, // Error
                    "source": "edl-parser",
                    "message": format!("Syntax Error: {}", e)
                }));
            }
            Ok(ast) => {
                // Semantic verification (Pass 2, 3, 4)
                if let Err(compile_errors) = check_ast(&ast) {
                    for err in compile_errors {
                        diagnostics.push(json!({
                            "range": {
                                "start": { "line": 0, "character": 0 },
                                "end": { "line": 0, "character": 100 }
                            },
                            "severity": 1,
                            "source": "edl-checker",
                            "message": err.to_string()
                        }));
                    }
                }
            }
        }

        Some(json!({
            "jsonrpc": "2.0",
            "method": "textDocument/publishDiagnostics",
            "params": {
                "uri": uri,
                "diagnostics": diagnostics
            }
        }))
    }

    /// Writes an LSP JSON-RPC message with HTTP-style Content-Length framing.
    fn send_message<W: Write>(writer: &mut W, msg: &Value) -> io::Result<()> {
        let body = serde_json::to_vec(msg)?;
        write!(writer, "Content-Length: {}\r\n\r\n", body.len())?;
        writer.write_all(&body)?;
        writer.flush()
    }
}

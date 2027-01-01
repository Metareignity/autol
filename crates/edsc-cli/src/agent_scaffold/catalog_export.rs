#![forbid(unsafe_code)]

use super::{is_valid_lower_ident, validate_compiled_edl, AgentScaffoldError};
use edl_gateway::{ConnectorCatalog, ConnectorDef};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectorEdlExportSummary {
    pub output_dir: PathBuf,
    pub total_connectors: usize,
    pub exported: usize,
}

fn to_pascal_ident(raw: &str) -> String {
    let mut out = String::new();
    for seg in raw.split(|c: char| !c.is_ascii_alphanumeric()) {
        if seg.is_empty() {
            continue;
        }
        let mut chars = seg.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            for c in chars {
                out.push(c.to_ascii_lowercase());
            }
        }
    }
    if out.is_empty() || !out.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        format!("C{}", out)
    } else {
        out
    }
}

fn escape_edl_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' | '\t' => out.push(' '),
            c if !c.is_control() => out.push(c),
            _ => {}
        }
    }
    out
}

/// Converts any catalog connector into a verified, circuit-safe `.edl` enterprise module
/// including its triggers (`@ingress`), primary action (`@egress`), least-privilege
/// permissions (`allow_tools`), and steward fallback.
pub fn connector_to_edl(def: &ConnectorDef) -> Result<String, AgentScaffoldError> {
    if !is_valid_lower_ident(&def.id) {
        return Err(AgentScaffoldError::InvalidInput(format!(
            "Connector id '{}' is not a valid lowercase EDL tool identifier",
            def.id
        )));
    }
    let stem = to_pascal_ident(&def.id);
    let ent_name = format!("{}ConnectorEnterprise", stem);
    let entity_name = format!("{}Event", stem);
    let upper = def.id.to_ascii_uppercase();

    let mut edl = String::new();
    edl.push_str(&format!(
        "// Connector: {} ({})\n",
        escape_edl_string(&def.display_name),
        def.id
    ));
    edl.push_str(&format!(
        "// Protocol: {} | Endpoint Configured: {} | Auth: {} {}<token>\n",
        def.effective_protocol().as_str(),
        def.configured_endpoint(),
        escape_edl_string(&def.auth_header),
        escape_edl_string(&def.auth_prefix)
    ));
    edl.push_str(&format!(
        "// Env Wiring: EDSC_WEBHOOK_SECRET_{}, EDSC_CONNECTOR_{}_URL, EDSC_CONNECTOR_{}_TOKEN\n",
        upper, upper, upper
    ));
    for a in def.actions.iter().take(12) {
        edl.push_str(&format!(
            "// Action: {} [{} {}]\n",
            escape_edl_string(&a.name),
            a.method,
            escape_edl_string(a.path.as_deref().unwrap_or("/"))
        ));
    }

    edl.push_str(&format!("@enterprise {} {{\n", ent_name));
    edl.push_str("    $ledger Vault<USD> { init: 25000, floor: 5000, burn_rate_daily: 100, role: operating }\n");
    edl.push_str(&format!("    #entity {} {{ id: string }}\n", entity_name));
    edl.push_str(&format!(
        "    ~fsm #{}: [RECEIVED -> EXECUTED | ESCALATED | FAILED] end: [EXECUTED, FAILED]\n",
        entity_name
    ));
    let worker_allow = if def.id == "treasury" {
        "[\"mcp:*\", \"filesystem:*\"]".to_string()
    } else {
        format!("[\"{}:*\", \"mcp:*\", \"filesystem:*\"]", def.id)
    };
    edl.push_str(&format!(
        "    *ai ConnectorWorker {{\n        driver: \"claude-3-7-sonnet\"\n        allow_tools: {}\n        deny_tools: [\"treasury:*\"]\n        ~dist {{ latency: LogNormal(1.0, 0.2), pass: Beta(9.5, 0.5), cost: Gamma(5.0, 1.0) }}\n    }}\n",
        worker_allow
    ));
    edl.push_str(&format!(
        "    *human ConnectorSteward {{\n        driver: \"human-steward-chief\"\n        allow_tools: [\"{}:*\", \"treasury:*\"]\n        ~dist {{ latency: LogNormal(2.0, 0.4), pass: Beta(19.0, 1.0), cost: Gamma(10.0, 2.0) }}\n    }}\n",
        def.id
    ));
    let worker_ok_state = if def.id == "treasury" {
        "ESCALATED"
    } else {
        "EXECUTED"
    };
    let worker_err_state = if def.id == "treasury" {
        "FAILED"
    } else {
        "ESCALATED"
    };
    edl.push_str(&format!(
        "    #{}<RECEIVED> -> *ConnectorWorker\n        spend: $Vault => 10\n        ok: -> #{}<{}>\n        err: ?escalate -> #{}<{}>\n",
        entity_name, entity_name, worker_ok_state, entity_name, worker_err_state
    ));
    edl.push_str(&format!(
        "    #{}<ESCALATED> -> *ConnectorSteward\n        spend: $Vault => 25\n        ok: -> #{}<EXECUTED>\n        err: ?escalate -> #{}<FAILED>\n",
        entity_name, entity_name, entity_name
    ));

    let mut seen_triggers = BTreeSet::new();
    for tr in &def.triggers {
        let clean = escape_edl_string(&tr.name);
        if !clean.is_empty() && seen_triggers.insert(clean.clone()) {
            edl.push_str(&format!(
                "    @ingress {} \"{}\" -> #{}<RECEIVED>\n",
                def.id, clean, entity_name
            ));
        }
    }

    if let Some(primary) = def.actions.first() {
        let act = escape_edl_string(&primary.name);
        if !act.is_empty() {
            edl.push_str(&format!(
                "    @egress #{}<EXECUTED> -> {} \"{}\" {{ task_id: task_id, transition: transition, actor: actor }}\n",
                entity_name, def.id, act
            ));
        }
    }

    edl.push_str("    #entity TerminationWorkflow { id: string }\n");
    edl.push_str("    ~fsm #TerminationWorkflow: [INITIATED -> CREDS_REVOKED] end: [CREDS_REVOKED]\n");
    edl.push_str("    #TerminationWorkflow<INITIATED> -> *ConnectorSteward\n");
    edl.push_str("        task: \"revoke_terminated_actor\" { difficulty: D2_Scoped, accuracy: Critical, risk: high, domain: SecurityAndAssurance, category: CryptographicAudit, sla_seconds: 900 }\n");
    edl.push_str("        ok: -> #TerminationWorkflow<CREDS_REVOKED>\n");
    edl.push_str("        err: ?escalate -> #TerminationWorkflow<INITIATED>\n");
    edl.push_str("    !revoke_on #TerminationWorkflow<CREDS_REVOKED> performer\n");
    edl.push_str("}\n");
    validate_compiled_edl(&edl)?;
    Ok(edl)
}

/// Converts and compiles every connector in [`ConnectorCatalog`] into `<output_dir>/<id>.edl`.
pub fn export_all_connectors_edl(
    output_dir: &Path,
) -> Result<ConnectorEdlExportSummary, AgentScaffoldError> {
    use rayon::prelude::*;
    use std::io::{BufRead, BufReader};
    std::fs::create_dir_all(output_dir)?;
    let cat = ConnectorCatalog::global();
    if let Some(shards) = cat.shard_paths() {
        shards.par_iter().try_for_each(|shard_path| {
            let sf = std::fs::File::open(shard_path)?;
            for line_res in BufReader::new(sf).lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let conn: ConnectorDef = serde_json::from_str(trimmed)?;
                let edl = connector_to_edl(&conn)?;
                let out_file = output_dir.join(format!("{}.edl", conn.id));
                std::fs::write(out_file, edl)?;
            }
            Ok::<(), AgentScaffoldError>(())
        })?;
    } else if let Some(conns) = cat.in_memory_connectors() {
        conns.par_iter().try_for_each(|conn| {
            let edl = connector_to_edl(conn)?;
            let out_file = output_dir.join(format!("{}.edl", conn.id));
            std::fs::write(out_file, edl)?;
            Ok::<(), AgentScaffoldError>(())
        })?;
    }
    Ok(ConnectorEdlExportSummary {
        output_dir: output_dir.to_path_buf(),
        total_connectors: cat.len(),
        exported: cat.len(),
    })
}

/// Validates and compiles every connector's `.edl` in memory by streaming shards in parallel.
pub fn verify_all_connectors_compile_in_memory() -> Result<usize, AgentScaffoldError> {
    use rayon::prelude::*;
    use std::io::{BufRead, BufReader};
    let cat = ConnectorCatalog::global();
    if let Some(shards) = cat.shard_paths() {
        shards.par_iter().try_for_each(|shard_path| {
            let sf = std::fs::File::open(shard_path)?;
            for line_res in BufReader::new(sf).lines() {
                let line = line_res?;
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let conn: ConnectorDef = serde_json::from_str(trimmed)?;
                connector_to_edl(&conn)?;
            }
            Ok::<(), AgentScaffoldError>(())
        })?;
    } else if let Some(conns) = cat.in_memory_connectors() {
        conns
            .par_iter()
            .try_for_each(|conn| connector_to_edl(conn).map(|_| ()))?;
    }
    Ok(cat.len())
}

#![forbid(unsafe_code)]

use edl_drivers::TargetResolver;
use edl_gateway::connectors::{
    ConnectorCatalog, ConnectorDef, CANONICAL_AUTH_KINDS, CANONICAL_CATEGORIES,
};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;

fn is_valid_snake_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    if !bytes[0].is_ascii_lowercase() {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
}

fn load_optional_blocklist() -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut compounds = Vec::new();
    let mut shorts = Vec::new();
    let mut prefixes = Vec::new();
    let Some(path) = std::env::var_os("EDSC_CATALOG_BLOCKLIST_FILE") else {
        return (compounds, shorts, prefixes);
    };
    let Ok(text) = std::fs::read_to_string(path) else {
        return (compounds, shorts, prefixes);
    };
    let mut section = "compounds";
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match line {
            "[compounds]" => section = "compounds",
            "[shorts]" => section = "shorts",
            "[prefixes]" => section = "prefixes",
            term => {
                let lowered = term.to_ascii_lowercase();
                match section {
                    "shorts" => shorts.push(lowered),
                    "prefixes" => prefixes.push(lowered),
                    _ => compounds.push(lowered),
                }
            }
        }
    }
    (compounds, shorts, prefixes)
}

fn contains_word_ci(haystack: &str, needle: &str) -> bool {
    let hb = haystack.as_bytes();
    let nb = needle.as_bytes();
    if nb.is_empty() || nb.len() > hb.len() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric();
    let mut i = 0;
    while i + nb.len() <= hb.len() {
        let matched = hb[i..i + nb.len()]
            .iter()
            .zip(nb.iter())
            .all(|(a, b)| a.to_ascii_lowercase() == *b);
        if matched {
            let left_ok = i == 0 || !is_word(hb[i - 1]);
            let right_ok = i + nb.len() == hb.len() || !is_word(hb[i + nb.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn first_banned_hit<'a>(text: &str, compounds: &'a [String], shorts: &'a [String]) -> Option<&'a str> {
    let low = text.to_ascii_lowercase();
    for term in compounds {
        if low.contains(term.as_str()) {
            return Some(term.as_str());
        }
    }
    for word in shorts {
        if contains_word_ci(&low, word) {
            return Some(word.as_str());
        }
    }
    None
}

fn first_compound_hit<'a>(text: &str, compounds: &'a [String]) -> Option<&'a str> {
    let low = text.to_ascii_lowercase();
    for term in compounds {
        if low.contains(term.as_str()) {
            return Some(term.as_str());
        }
    }
    None
}

fn is_slash_only_ref(s: &str) -> bool {
    let trimmed = s.trim();
    if !trimmed.contains('/') || trimmed.contains(' ') {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('/').collect();
    (2..=3).contains(&parts.len())
        && parts.iter().all(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-' | b'@'))
        })
}

fn catalog_dir() -> PathBuf {
    if let Some(raw) = std::env::var_os("EDSC_CONNECTORS_CATALOG") {
        let p = PathBuf::from(raw);
        if p.is_file() {
            if let Some(parent) = p.parent() {
                return parent.to_path_buf();
            }
        } else if p.is_dir() {
            return p;
        }
    }
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("data/catalog")
}

#[test]
fn curated_catalog_passes_schema_and_resolver_gate() {
    let dir = catalog_dir();
    let manifest_path = dir.join("manifest.json");
    if !manifest_path.is_file() {
        eprintln!(
            "[SKIP] curated_catalog_passes_schema_and_resolver_gate: external catalog not found at {}",
            manifest_path.display()
        );
        return;
    }
    let manifest_bytes = std::fs::read(&manifest_path).expect("read manifest.json");
    let manifest: Value = serde_json::from_slice(&manifest_bytes).expect("parse manifest.json");
    let version = manifest["version"].as_u64().expect("manifest version");
    assert_eq!(version, 7, "expected catalog manifest version 7");
    let expected_total = manifest["total_connectors"].as_u64().expect("total_connectors") as usize;
    assert!(
        expected_total >= 20_000,
        "expected curated catalog >= 20,000 connectors, got {}",
        expected_total
    );
    let shards = manifest["shards"].as_array().expect("shards array");

    let canonical_cats: HashSet<&str> = CANONICAL_CATEGORIES.iter().copied().collect();
    let canonical_auth: HashSet<&str> = CANONICAL_AUTH_KINDS.iter().copied().collect();
    let (compounds, shorts, bad_prefixes) = load_optional_blocklist();

    let has_resolver = TargetResolver::resolve_data_dir().is_some();
    let resolver = TargetResolver::global();
    let mut seen_ids = HashSet::with_capacity(expected_total);
    let mut header_casing: HashMap<String, String> = HashMap::new();
    let mut violations = Vec::new();
    let mut total_actions = 0usize;
    let mut total_triggers = 0usize;
    let mut oauth_checked = 0usize;

    for shard_val in shards {
        let sname = shard_val.as_str().expect("shard name");
        let file = File::open(dir.join(sname)).expect("open shard");
        for line_res in BufReader::new(file).lines() {
            let line = line_res.expect("read shard line");
            if line.trim().is_empty() {
                continue;
            }
            let raw_val: Value = serde_json::from_str(&line).expect("parse raw shard JSON");
            let raw_obj = raw_val.as_object().expect("shard line is JSON object");
            for forbidden_key in [
                "upstream_piece",
                "base_url",
                "token_url",
                "authorize_url",
                "source_repo",
                "source_license",
            ] {
                if raw_obj.contains_key(forbidden_key) {
                    violations.push(format!("forbidden top-level JSON key '{}' in {}", forbidden_key, &line[..line.len().min(80)]));
                }
            }
            if let Some(auth_obj) = raw_obj.get("auth_spec").and_then(Value::as_object) {
                for forbidden_key in ["token_url", "authorize_url"] {
                    if auth_obj.contains_key(forbidden_key) {
                        violations.push(format!("forbidden auth_spec key '{}' in {}", forbidden_key, &line[..line.len().min(80)]));
                    }
                }
            }

            let def: ConnectorDef = serde_json::from_value(raw_val).expect("deserialize ConnectorDef");
            let cid = &def.id;
            if !is_valid_snake_ident(cid) {
                violations.push(format!("invalid id: {}", cid));
            }
            if bad_prefixes.iter().any(|p| cid.starts_with(p.as_str())) {
                violations.push(format!("banned origin prefix on id: {}", cid));
            }
            if !seen_ids.insert(cid.clone()) {
                violations.push(format!("duplicate id: {}", cid));
            }

            if def.categories.is_empty() {
                violations.push(format!("empty categories: {}", cid));
            }
            let mut cat_set = HashSet::new();
            for c in &def.categories {
                if !canonical_cats.contains(c.as_str()) {
                    violations.push(format!("non-canonical category '{}' on {}", c, cid));
                }
                if !cat_set.insert(c.as_str()) {
                    violations.push(format!("duplicate category '{}' on {}", c, cid));
                }
            }

            if !matches!(def.auth_prefix.as_str(), "" | "Bearer " | "Basic ") {
                violations.push(format!("non-canonical auth_prefix {:?} on {}", def.auth_prefix, cid));
            }
            let h_low = def.auth_header.to_ascii_lowercase();
            if let Some(prev) = header_casing.insert(h_low.clone(), def.auth_header.clone()) {
                if prev != def.auth_header {
                    violations.push(format!(
                        "auth_header casing mismatch for {}: '{}' vs '{}'",
                        h_low, prev, def.auth_header
                    ));
                }
            }

            let auth_spec = def.auth_spec.as_deref().expect("auth_spec present");
            if !canonical_auth.contains(auth_spec.kind.as_str()) {
                violations.push(format!("non-canonical auth_spec.kind '{}' on {}", auth_spec.kind, cid));
            }
            if def.auth_header.eq_ignore_ascii_case("authorization") {
                if auth_spec.kind == "basic" && def.auth_prefix != "Basic " {
                    violations.push(format!("basic auth missing 'Basic ' prefix on {}", cid));
                }
                if auth_spec.kind == "bearer" && def.auth_prefix != "Bearer " {
                    violations.push(format!("bearer auth missing 'Bearer ' prefix on {}", cid));
                }
            }
            if auth_spec.token_url.is_some() || auth_spec.authorize_url.is_some() {
                violations.push(format!("inline oauth URL leaked in shard for {}", cid));
            }
            for sc in &auth_spec.scopes {
                if let Some(hit) = first_banned_hit(sc, &compounds, &shorts) {
                    violations.push(format!("banned scope term '{}' on {}", hit, cid));
                }
            }

            for (field, val) in [
                ("id", def.id.as_str()),
                ("display_name", def.display_name.as_str()),
                ("description", def.description.as_str()),
            ] {
                if let Some(hit) = first_banned_hit(val, &compounds, &shorts) {
                    violations.push(format!("banned term '{}' in {}.{}", hit, cid, field));
                }
                if field != "id" {
                    let vl = val.to_ascii_lowercase();
                    if vl.contains("http://") || vl.contains("https://") || vl.contains("img.shields.io") {
                        violations.push(format!("URL/badge in {}.{}: {}", cid, field, val));
                    }
                    if field == "description" && is_slash_only_ref(val) {
                        violations.push(format!("slash-only description in {}: {}", cid, val));
                    }
                }
            }

            let mut act_names = HashSet::new();
            let mut seen_routes = HashSet::new();
            for a in &def.actions {
                total_actions += 1;
                if !is_valid_snake_ident(&a.name) {
                    violations.push(format!("invalid action name '{}' on {}", a.name, cid));
                }
                if !act_names.insert(a.name.as_str()) {
                    violations.push(format!("duplicate action '{}' on {}", a.name, cid));
                }
                if a.display_name.contains('[')
                    || a.display_name.contains(']')
                    || a.display_name.contains('(')
                    || a.display_name.contains(')')
                    || a.display_name.to_ascii_lowercase().contains("custom api call")
                {
                    violations.push(format!(
                        "non-canonical action display_name '{}' on {}.{}",
                        a.display_name, cid, a.name
                    ));
                }
                if let Some(ref p) = a.path {
                    if !seen_routes.insert((a.method.as_str(), p.as_str())) {
                        violations.push(format!(
                            "duplicate (method, path) route {} {} on {}",
                            a.method, p, cid
                        ));
                    }
                }
                for (field, val) in [
                    ("name", a.name.as_str()),
                    ("display_name", a.display_name.as_str()),
                    ("description", a.description.as_str()),
                ] {
                    if let Some(hit) = first_banned_hit(val, &compounds, &shorts) {
                        violations.push(format!("banned term '{}' in {}.{}.{}", hit, cid, a.name, field));
                    }
                    if field != "name" {
                        let vl = val.to_ascii_lowercase();
                        if vl.contains("http://") || vl.contains("https://") || vl.contains("img.shields.io") {
                            violations.push(format!("URL/badge in {}.{}.{}: {}", cid, a.name, field, val));
                        }
                    }
                }
                if let Some(ref p) = a.path {
                    if !p.starts_with('/')
                        || p.contains("//")
                        || p.contains(' ')
                        || p.contains("{{")
                        || p.contains("}}")
                        || p.matches('{').count() != p.matches('}').count()
                    {
                        violations.push(format!("malformed path '{}' on {}.{}", p, cid, a.name));
                    }
                    if let Some(hit) = first_compound_hit(p, &compounds) {
                        violations.push(format!("banned term '{}' in {}.{}.path: {}", hit, cid, a.name, p));
                    }
                }
                if let Some(ref schema) = a.input_schema {
                    let mut prose_hits = Vec::new();
                    collect_schema_prose_keys(schema, &mut prose_hits);
                    if !prose_hits.is_empty() {
                        violations.push(format!(
                            "copied schema prose keys {:?} in {}.{}",
                            prose_hits, cid, a.name
                        ));
                    }
                    if let Some(req) = schema.get("required").and_then(Value::as_array) {
                        let req_strs: Vec<&str> = req.iter().filter_map(Value::as_str).collect();
                        let mut sorted_req = req_strs.clone();
                        sorted_req.sort_unstable();
                        sorted_req.dedup();
                        if req_strs != sorted_req {
                            violations.push(format!(
                                "unsorted or duplicate required[] in {}.{}",
                                cid, a.name
                            ));
                        }
                    }
                    let sj = serde_json::to_string(schema).unwrap_or_default();
                    if let Some(hit) = first_compound_hit(&sj, &compounds) {
                        violations.push(format!("banned term '{}' in {}.{}.input_schema", hit, cid, a.name));
                    }
                }
            }

            let mut trig_keys = HashSet::new();
            for t in &def.triggers {
                total_triggers += 1;
                if !is_valid_snake_ident(&t.name) {
                    violations.push(format!("invalid trigger name '{}' on {}", t.name, cid));
                }
                if matches!(t.name.as_str(), "test_event" | "common" | "trigger") {
                    violations.push(format!("placeholder trigger '{}' on {}", t.name, cid));
                }
                if !matches!(t.kind.as_str(), "webhook" | "poll") {
                    violations.push(format!("non-canonical trigger kind '{}' on {}.{}", t.kind, cid, t.name));
                }
                if !trig_keys.insert((t.name.as_str(), t.kind.as_str())) {
                    violations.push(format!("duplicate trigger ({}, {}) on {}", t.name, t.kind, cid));
                }
                for (field, val) in [("name", t.name.as_str()), ("display_name", t.display_name.as_str())] {
                    if let Some(hit) = first_banned_hit(val, &compounds, &shorts) {
                        violations.push(format!("banned term '{}' in {}.trig.{}.{}", hit, cid, t.name, field));
                    }
                }
            }

            // Re-serialize through ConnectorDef and confirm no private top-level or auth_spec fields appear
            let reser_val = serde_json::to_value(&def).expect("reserialize ConnectorDef");
            let reser_obj = reser_val.as_object().expect("reserialized object");
            for forbidden_key in [
                "upstream_piece",
                "base_url",
                "token_url",
                "authorize_url",
                "source_repo",
                "source_license",
            ] {
                if reser_obj.contains_key(forbidden_key) {
                    violations.push(format!("reserialized top-level leak '{}' on {}", forbidden_key, cid));
                }
            }
            if let Some(auth_obj) = reser_obj.get("auth_spec").and_then(Value::as_object) {
                for forbidden_key in ["token_url", "authorize_url"] {
                    if auth_obj.contains_key(forbidden_key) {
                        violations.push(format!("reserialized auth_spec leak '{}' on {}", forbidden_key, cid));
                    }
                }
            }

            // Verify 1:1 TargetResolver v2 coverage, clean URLs, and flag parity when mounted
            if has_resolver {
                match resolver.resolve(cid) {
                    None => violations.push(format!("missing TargetResolver entry for {}", cid)),
                    Some(res) => {
                        for (label, u_opt) in [
                            ("base_url", res.base_url.as_deref()),
                            ("token_url", res.token_url.as_deref()),
                            ("authorize_url", res.authorize_url.as_deref()),
                        ] {
                            if let Some(u) = u_opt {
                                if u.contains('{')
                                    || u.contains('}')
                                    || u.contains('[')
                                    || u.contains(']')
                                    || u.contains("${")
                                    || u.chars().any(char::is_whitespace)
                                    || !(u.starts_with("https://") || u.starts_with("http://"))
                                {
                                    violations.push(format!("malformed resolver {} '{}' on {}", label, u, cid));
                                }
                            }
                        }
                        if res.base_url.is_some() != def.has_endpoint {
                            violations.push(format!("has_endpoint mismatch with resolver on {}", cid));
                        }
                        let has_oauth = res.token_url.is_some() || res.authorize_url.is_some();
                        if has_oauth != def.oauth_endpoints_configured {
                            violations.push(format!("oauth_endpoints_configured mismatch on {}", cid));
                        }
                        if def.protocol == edl_gateway::ConnectorProtocol::Container
                            && !res.target_ref.starts_with("docker:")
                            && res.base_url.is_none()
                        {
                            violations.push(format!("container connector '{}' lacks docker: target or base_url", cid));
                        }
                        if def.protocol == edl_gateway::ConnectorProtocol::Cli
                            && !res.target_ref.starts_with("bin:")
                            && !res.target_ref.starts_with("cli:")
                            && res.base_url.is_none()
                        {
                            violations.push(format!("cli connector '{}' lacks bin:/cli: target or base_url", cid));
                        }
                        if def.protocol == edl_gateway::ConnectorProtocol::Mcp
                            && def.has_endpoint
                            && !res.base_url.as_deref().is_some_and(|u| u.starts_with("https://"))
                        {
                            violations.push(format!("mcp connector '{}' has_endpoint without https:// URL", cid));
                        }
                        if def.oauth_endpoints_configured {
                            oauth_checked += 1;
                        }
                    }
                }
            }

            if violations.len() >= 30 {
                break;
            }
        }
        if violations.len() >= 30 {
            break;
        }
    }

    assert!(
        violations.is_empty(),
        "catalog standardization gate failed ({} violations, showing up to 30):\n{}",
        violations.len(),
        violations.join("\n")
    );
    assert_eq!(seen_ids.len(), expected_total);
    assert_eq!(ConnectorCatalog::global().len(), expected_total);
    assert!(total_actions >= 200_000, "unexpected action count: {}", total_actions);
    assert!(total_triggers >= 7_000, "unexpected trigger count: {}", total_triggers);
    if has_resolver {
        assert!(oauth_checked >= 1_800, "unexpected concrete oauth endpoint count: {}", oauth_checked);
    } else {
        eprintln!("skipping external resolver parity checks: EDSC_CONNECTOR_RESOLVER_DIR not mounted");
    }
}

fn collect_schema_prose_keys(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (k, val) in map {
                if matches!(
                    k.as_str(),
                    "description" | "title" | "examples" | "example" | "$comment" | "deprecated_reason" | "summary"
                ) || k.starts_with("x-")
                {
                    if out.len() < 4 {
                        out.push(k.clone());
                    }
                } else if k == "properties" {
                    // Keys inside "properties" are API payload field names (e.g. "title", "description").
                    if let Value::Object(props) = val {
                        for pv in props.values() {
                            collect_schema_prose_keys(pv, out);
                        }
                    }
                } else {
                    collect_schema_prose_keys(val, out);
                }
            }
        }
        Value::Array(arr) => {
            for item in arr {
                collect_schema_prose_keys(item, out);
            }
        }
        _ => {}
    }
}

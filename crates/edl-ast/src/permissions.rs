//! Tool permissions of a seat (`allow_tools` / `deny_tools`), one definition for the compiler
//! and the gateway: a design whose declared outbound action its performer may not invoke is
//! refused at compile time with the same rule the gateway enforces at run time.

/// `*` matches anything; a trailing or leading `*` matches by prefix or suffix (`:` is literal).
pub fn tool_glob_match(pattern: &str, target: &str) -> bool {
    let p = pattern.replace(':', "__");
    let t = target.replace(':', "__");
    if p == "*" || p == t {
        return true;
    }
    if let Some(prefix) = p.strip_suffix('*') {
        if t.starts_with(prefix) {
            return true;
        }
    }
    if let Some(suffix) = p.strip_prefix('*') {
        if t.ends_with(suffix) {
            return true;
        }
    }
    false
}

/// Whether a tool name is permitted: deny wins; core `autol_*` tools are allowed unless denied;
/// an empty allow list allows everything not denied; otherwise an allow pattern must match.
pub fn tool_permitted(allow: &[String], deny: &[String], tool_name: &str) -> bool {
    if deny.iter().any(|p| tool_glob_match(p, tool_name)) {
        return false;
    }
    if tool_name.starts_with("autol_") || tool_name == "mcp_tool_search" {
        return true;
    }
    allow.is_empty() || allow.iter().any(|p| tool_glob_match(p, tool_name))
}

/// Whether `tool` + `action` is permitted (`tool:action`, `tool:mcp:action` or `tool`), with any
/// deny pattern on those names winning.
pub fn tool_action_permitted(allow: &[String], deny: &[String], tool: &str, action: &str) -> bool {
    let qualified = format!("{tool}:{action}");
    let mcp_qualified = format!("{tool}:mcp:{action}");
    let candidates = [qualified.as_str(), mcp_qualified.as_str(), tool];
    if deny.iter().any(|p| candidates.iter().any(|c| tool_glob_match(p, c))) {
        return false;
    }
    candidates.iter().any(|c| tool_permitted(allow, deny, c))
}

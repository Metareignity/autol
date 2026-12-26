use crate::multiplexer::ToolDefinition;
use edl_ast::{ActorDecl, EnterpriseAst};
use std::collections::HashMap;

/// Evaluates wildcard glob patterns against tool identifiers.
/// Supports wildcards `*`, and normalizes `:` and `__` separators.
pub fn glob_match(pattern: &str, target: &str) -> bool {
    edl_ast::permissions::tool_glob_match(pattern, target)
}

/// Zero-Trust RBAC Capability Matrix for an autonomous agent role
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapabilityMatrix {
    pub actor_name: String,
    pub allow_patterns: Vec<String>,
    pub deny_patterns: Vec<String>,
}

impl CapabilityMatrix {
    pub fn new(actor_name: &str, allow: Vec<String>, deny: Vec<String>) -> Self {
        Self {
            actor_name: actor_name.to_string(),
            allow_patterns: allow,
            deny_patterns: deny,
        }
    }

    pub fn from_actor(actor: &ActorDecl) -> Self {
        Self {
            actor_name: actor.name.clone(),
            allow_patterns: actor.allow_tools.clone(),
            deny_patterns: actor.deny_tools.clone(),
        }
    }

    /// Determines whether a tool name is permitted under this actor's capability scope (one
    /// rule with the compiler: `edl_ast::permissions`).
    pub fn is_allowed(&self, tool_name: &str) -> bool {
        edl_ast::permissions::tool_permitted(&self.allow_patterns, &self.deny_patterns, tool_name)
    }

    /// Evaluates tool + action together (`tool:action` / `tool:mcp:action`), deny first.
    pub fn is_tool_action_allowed(&self, target_tool: &str, action: &str) -> bool {
        edl_ast::permissions::tool_action_permitted(&self.allow_patterns, &self.deny_patterns, target_tool, action)
    }

    /// Filters a list of tool definitions according to capability permissions
    pub fn filter_tools(&self, tools: &[ToolDefinition]) -> Vec<ToolDefinition> {
        tools
            .iter()
            .filter(|t| self.is_allowed(&t.name))
            .cloned()
            .collect()
    }
}

/// Registry mapping actor names to their declared capability matrices
#[derive(Debug, Clone, Default)]
pub struct ActorCapabilityRegistry {
    matrix_by_actor: HashMap<String, CapabilityMatrix>,
    spend_cap_by_actor: HashMap<String, (String, i128)>,
}

impl ActorCapabilityRegistry {
    pub fn new() -> Self {
        Self {
            matrix_by_actor: HashMap::new(),
            spend_cap_by_actor: HashMap::new(),
        }
    }

    pub fn from_enterprise_ast(ast: &EnterpriseAst) -> Self {
        let mut registry = Self::new();
        for actor in ast.all_actors() {
            registry.register_actor(actor);
        }
        registry
    }

    pub fn from_bundle_specs(specs: &[edl_linker::ActorCapabilitySpec]) -> Self {
        let mut registry = Self::new();
        for spec in specs {
            registry.register_capability_spec(
                spec.actor_name.clone(),
                spec.allow_tools.clone(),
                spec.deny_tools.clone(),
                spec.spend_cap.clone(),
            );
        }
        registry
    }

    pub fn register_actor(&mut self, actor: &ActorDecl) {
        self.register_capability_spec(
            actor.name.clone(),
            actor.allow_tools.clone(),
            actor.deny_tools.clone(),
            actor.spend_cap.clone(),
        );
    }

    fn register_capability_spec(
        &mut self,
        actor_name: String,
        allow_tools: Vec<String>,
        deny_tools: Vec<String>,
        spend_cap: Option<(String, i128)>,
    ) {
        let matrix = CapabilityMatrix::new(&actor_name, allow_tools, deny_tools);
        self.matrix_by_actor.insert(actor_name.clone(), matrix);
        if let Some(cap) = spend_cap {
            self.spend_cap_by_actor.insert(actor_name, cap);
        }
    }

    pub fn get_matrix(&self, actor_name: &str) -> Option<&CapabilityMatrix> {
        self.matrix_by_actor.get(actor_name)
    }

    pub fn get_spend_cap(&self, actor_name: &str) -> Option<&(String, i128)> {
        self.spend_cap_by_actor.get(actor_name)
    }

    pub fn has_actor(&self, actor_name: &str) -> bool {
        self.matrix_by_actor.contains_key(actor_name)
    }

    pub fn is_tool_allowed_for(&self, actor_name: &str, tool_name: &str) -> bool {
        if let Some(matrix) = self.matrix_by_actor.get(actor_name) {
            matrix.is_allowed(tool_name)
        } else {
            // Fail closed: undeclared/unknown actors have zero tool permissions.
            false
        }
    }

    pub fn is_tool_action_allowed_for(
        &self,
        actor_name: &str,
        target_tool: &str,
        action: &str,
    ) -> bool {
        if let Some(matrix) = self.matrix_by_actor.get(actor_name) {
            matrix.is_tool_action_allowed(target_tool, action)
        } else {
            // Fail closed: undeclared/unknown actors have zero tool permissions.
            false
        }
    }
}

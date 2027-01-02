#![forbid(unsafe_code)]

use edl_assurance::Untrusted;
use serde_json::Value;

pub mod cli;
pub mod cli_installer;
pub mod decision;
pub mod discovery;
pub mod error;
pub mod raw_llm;
pub mod target_resolver;

pub use cli::{
    parse_cli_usage_metrics, AccountLease, AccountPool, AccountProfile, CliAgentDriver,
    CliCommandConfig, CliExecutionResult, CliProviderKind, CliUsageMetrics, PromptInjectionMode,
};
pub use cli_installer::{
    auto_install_enabled, build_install_args, cli_tools_bin_dir, cli_tools_root,
    ensure_installed_if_enabled, ensure_installed_with_runner, find_in_tools_dir,
    lookup_install_spec, CliInstallSpec, InstallRunner, SystemInstallRunner, CLI_INSTALL_SPECS,
};
pub use decision::{
    format_decision_payload, parse_decision_response, DecisionBackendKind, DecisionConfig,
    DecisionOutcome, DecisionQuestion, DecisionQuestionKind, DecisionRequest, DecisionResponse,
    DecisionTransport, DecisionVerdict, MockDecisionTransport,
};
pub use discovery::HostCredentialScanner;
pub use error::DriverError;
pub use raw_llm::{
    ChatMessage, LlmBackendKind, RawLlmConfig, RawLlmDriver, RawLlmRequest, RawLlmResponse,
};
pub use target_resolver::{ResolvedConnectorTarget, TargetResolver};

#[derive(Debug, Clone)]
pub struct McpAgentDriver {
    pub agent_id: String,
    pub max_spend_usd: i128,
}

impl McpAgentDriver {
    pub fn new(agent_id: &str, max_spend_usd: i128) -> Self {
        Self {
            agent_id: agent_id.to_string(),
            max_spend_usd,
        }
    }

    pub fn build_tool_call_payload(&self, tool_name: &str, arguments: Value) -> Value {
        serde_json::json!({
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {
                "name": tool_name,
                "arguments": arguments,
                "_meta": {
                    "max_spend_usd": self.max_spend_usd,
                    "agent_id": self.agent_id
                }
            },
            "id": 1
        })
    }

    pub fn wrap_raw_response(&self, response: Value) -> Untrusted<Value> {
        Untrusted::new(response)
    }
}

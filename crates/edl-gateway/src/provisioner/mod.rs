#![forbid(unsafe_code)]

mod auto;
mod aws_sts;
mod browser_copilot;
mod dcr_webhook;
mod oauth;
mod self_hosted_anchor;
mod types;

pub use auto::dispatch_provision_json;
pub use browser_copilot::{BrowserCopilotDriver, SubprocessBrowserCopilotDriver};
pub use types::{
    AutonomousProvisioner, AwsStsAssumeRoleRequest, BrowserCopilotCaptured,
    BrowserCopilotCompleteRequest, BrowserCopilotOutcome, BrowserCopilotStartRequest,
    McpDcrRequest, OAuthBrokerRegisterRequest, OAuthPkceStartRequest, OnboardingPlan,
    OnboardingTier, ProvisionError, ProvisionReport, RootAnchorProvisionRequest,
    SelfHostedBootstrapRequest, WebhookAutoRequest,
};

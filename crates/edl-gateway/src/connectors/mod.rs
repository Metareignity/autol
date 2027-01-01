#![forbid(unsafe_code)]

mod catalog;
mod index;
mod oauth;
mod process_runner;
mod schema;
mod transport;

pub use catalog::{register_builtin_connectors_lazily, ConnectorCatalog};
pub use oauth::{
    clear_oauth2_token_cache, resolve_connector_base_url_override,
    resolve_oauth2_access_token_in_catalog, resolve_oauth2_access_token_with_transport,
};
pub(crate) use oauth::resolve_oauth2_access_token_with_vault;
pub(crate) use process_runner::is_secret_env_key;
pub use process_runner::{
    ConnectorProcessRunner, ProcessRunnerOutput, ProcessRunnerRequest, RecordingProcessRunner,
    SandboxedProcessRunner,
};
pub use schema::{
    is_placeholder_base_url, validate_arguments_against_schema, ConnectorActionDef,
    ConnectorAuthSpec, ConnectorDef, ConnectorProtocol, ConnectorSearchHit, ConnectorTriggerDef,
    CANONICAL_AUTH_KINDS, CANONICAL_CATEGORIES,
};
pub(crate) use schema::validate_outbound_url;
pub use transport::BuiltinConnectorTransport;

pub(super) const CATALOG_ENV_VAR: &str = "EDSC_CONNECTORS_CATALOG";
pub(super) const PROXY_ENV_VAR: &str = "EDSC_CONNECTOR_PROXY_URL";

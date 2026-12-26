#![forbid(unsafe_code)]

use crate::membrane::hex_encode;
use edl_kms::{EncryptedEnvelopeFooter, EnvelopeEngine, KmsError, KmsProvider, LocalKekProvider};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use thiserror::Error;

const VAULT_AAD: &[u8] = b"autol-connector-vault-v1";
const MAGIC_HEADER: &[u8; 4] = b"EDCV";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("VAULT_IO_ERROR: {0}")]
    Io(#[from] std::io::Error),
    #[error("VAULT_JSON_ERROR: {0}")]
    Json(#[from] serde_json::Error),
    #[error("VAULT_KMS_ERROR: {0}")]
    Kms(#[from] KmsError),
    #[error("VAULT_CORRUPT_FILE: {0}")]
    CorruptFile(String),
    #[error("VAULT_INVALID_TOOL: {0}")]
    InvalidTool(String),
    #[error("VAULT_NO_PERSISTENCE_KMS: {0}")]
    MissingKek(String),
}

/// Encrypted-at-rest runtime credentials & endpoints for a provisioned connector.
/// Custom `Debug` ensures no plaintext token, client_secret, refresh_token, or webhook_secret
/// is ever leaked into logs or panic traces.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectorBinding {
    pub tool_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_header: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auth_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bearer_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_access_key_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_secret_access_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_session_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_region: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_role_arn: Option<String>,
    #[serde(default)]
    pub provisioned_via: String,
    #[serde(default)]
    pub updated_at_epoch_sec: u64,
}

impl std::fmt::Debug for ConnectorBinding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnectorBinding")
            .field("tool_id", &self.tool_id)
            .field("base_url", &self.base_url)
            .field("auth_header", &self.auth_header)
            .field("has_bearer_token", &self.bearer_token.is_some())
            .field("has_client_id", &self.client_id.is_some())
            .field("has_client_secret", &self.client_secret.is_some())
            .field("has_refresh_token", &self.refresh_token.is_some())
            .field("token_url", &self.token_url)
            .field("has_webhook_secret", &self.webhook_secret.is_some())
            .field("webhook_id", &self.webhook_id)
            .field("has_aws_credentials", &(self.aws_access_key_id.is_some() && self.aws_secret_access_key.is_some()))
            .field("aws_region", &self.aws_region)
            .field("aws_service", &self.aws_service)
            .field("provisioned_via", &self.provisioned_via)
            .field("updated_at_epoch_sec", &self.updated_at_epoch_sec)
            .finish()
    }
}

/// Safe public status view returned by `/api/v1/connectors/vault` and CLI inspection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ConnectorBindingStatus {
    pub tool_id: String,
    pub base_url: Option<String>,
    pub has_token: bool,
    pub has_oauth_client: bool,
    pub has_refresh_token: bool,
    pub token_url: Option<String>,
    pub has_webhook_secret: bool,
    pub webhook_id: Option<String>,
    #[serde(default)]
    pub has_aws_credentials: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub aws_region: Option<String>,
    pub provisioned_via: String,
    pub updated_at_epoch_sec: u64,
}

impl ConnectorBinding {
    pub fn to_status(&self) -> ConnectorBindingStatus {
        ConnectorBindingStatus {
            tool_id: self.tool_id.clone(),
            base_url: self.base_url.clone(),
            has_token: self.bearer_token.as_ref().is_some_and(|s| !s.is_empty()),
            has_oauth_client: self.client_id.as_ref().is_some_and(|s| !s.is_empty())
                && self.client_secret.as_ref().is_some_and(|s| !s.is_empty()),
            has_refresh_token: self.refresh_token.as_ref().is_some_and(|s| !s.is_empty()),
            token_url: self.token_url.clone(),
            has_webhook_secret: self.webhook_secret.as_ref().is_some_and(|s| !s.is_empty()),
            webhook_id: self.webhook_id.clone(),
            has_aws_credentials: self.aws_access_key_id.as_ref().is_some_and(|s| !s.is_empty())
                && self.aws_secret_access_key.as_ref().is_some_and(|s| !s.is_empty()),
            aws_region: self.aws_region.clone(),
            provisioned_via: self.provisioned_via.clone(),
            updated_at_epoch_sec: self.updated_at_epoch_sec,
        }
    }
}

/// Pre-registered platform OAuth2 application (broker entry) enabling 1-click user consent
/// without requiring every user/enterprise to register a custom developer app.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthBrokerApp {
    pub tool_id: String,
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authorize_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_url: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webhook_register_url: Option<String>,
    #[serde(default)]
    pub updated_at_epoch_sec: u64,
}

impl std::fmt::Debug for OAuthBrokerApp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OAuthBrokerApp")
            .field("tool_id", &self.tool_id)
            .field("client_id", &self.client_id)
            .field("has_client_secret", &self.client_secret.is_some())
            .field("authorize_url", &self.authorize_url)
            .field("token_url", &self.token_url)
            .field("scopes", &self.scopes)
            .finish()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct OAuthBrokerAppStatus {
    pub tool_id: String,
    pub client_id: String,
    pub has_client_secret: bool,
    pub authorize_url: Option<String>,
    pub token_url: Option<String>,
    pub scopes: Vec<String>,
    pub updated_at_epoch_sec: u64,
}

impl OAuthBrokerApp {
    pub fn to_status(&self) -> OAuthBrokerAppStatus {
        OAuthBrokerAppStatus {
            tool_id: self.tool_id.clone(),
            client_id: self.client_id.clone(),
            has_client_secret: self.client_secret.as_ref().is_some_and(|s| !s.is_empty()),
            authorize_url: self.authorize_url.clone(),
            token_url: self.token_url.clone(),
            scopes: self.scopes.clone(),
            updated_at_epoch_sec: self.updated_at_epoch_sec,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct PersistedVaultPayload {
    version: u32,
    bindings: BTreeMap<String, ConnectorBinding>,
    #[serde(default)]
    oauth_brokers: BTreeMap<String, OAuthBrokerApp>,
}

/// Ephemeral supervised browser co-pilot session state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PendingBrowserCopilotSession {
    pub session_id: String,
    pub tool_id: String,
    pub portal_url: String,
    pub status: String,
    pub human_action_required: Option<String>,
    pub webhook_register_url: Option<String>,
    pub public_webhook_callback_url: Option<String>,
    pub updated_at_epoch_sec: u64,
}

/// In-flight PKCE authorization state retained until `/api/v1/connectors/oauth/callback` fires.
#[derive(Clone)]
pub struct PendingOAuthPkce {
    pub tool_id: String,
    pub redirect_uri: String,
    pub code_verifier: String,
    pub token_url: String,
    pub client_id: String,
    pub client_secret: Option<String>,
    pub scopes: Vec<String>,
    pub webhook_register_url: Option<String>,
    pub public_webhook_callback_url: Option<String>,
}

impl std::fmt::Debug for PendingOAuthPkce {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PendingOAuthPkce")
            .field("tool_id", &self.tool_id)
            .field("redirect_uri", &self.redirect_uri)
            .field("token_url", &self.token_url)
            .field("code_verifier", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug)]
pub struct ConnectorVault {
    bindings: RwLock<BTreeMap<String, ConnectorBinding>>,
    oauth_brokers: RwLock<BTreeMap<String, OAuthBrokerApp>>,
    pending_pkce: RwLock<BTreeMap<String, PendingOAuthPkce>>,
    pending_copilot: RwLock<BTreeMap<String, PendingBrowserCopilotSession>>,
    persistence: Option<(PathBuf, EnvelopeEngine)>,
    entropy: EnvelopeEngine,
}

impl Default for ConnectorVault {
    fn default() -> Self {
        Self::in_memory()
    }
}

fn canonical_tool_key(tool_id: &str) -> Result<String, VaultError> {
    let clean = tool_id.trim().to_ascii_lowercase();
    let valid = !clean.is_empty()
        && clean.len() <= 64
        && clean
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !valid {
        return Err(VaultError::InvalidTool(format!(
            "tool_id '{}' must be 1..=64 [a-z0-9_]",
            tool_id
        )));
    }
    Ok(clean)
}

impl ConnectorVault {
    /// Creates a non-persisted in-memory vault with an ephemeral random KEK (for unit tests).
    pub fn in_memory() -> Self {
        let kek_prov = Arc::new(LocalKekProvider::new());
        let mut seed_key = [0u8; 32];
        // Generate ephemeral key cleanly through LocalKekProvider + EnvelopeEngine's OsRng helper.
        // We seed key "tmp", generate_data_key, then bind "vault-ephemeral".
        let tmp_prov = LocalKekProvider::new();
        tmp_prov.register_kek("seed", [0x42u8; 32]);
        if let Ok(dk) = tmp_prov.generate_data_key("seed") {
            seed_key.copy_from_slice(&dk.plaintext);
        }
        kek_prov.register_kek("vault-ephemeral", seed_key);
        seed_key.fill(0);
        let engine = EnvelopeEngine::new(kek_prov, "vault-ephemeral");
        Self {
            bindings: RwLock::new(BTreeMap::new()),
            oauth_brokers: RwLock::new(BTreeMap::new()),
            pending_pkce: RwLock::new(BTreeMap::new()),
            pending_copilot: RwLock::new(BTreeMap::new()),
            persistence: None,
            entropy: engine,
        }
    }

    /// Opens or initializes an encrypted `connector_vault.edlk` backed by `envelope`.
    pub fn with_persistence<P: AsRef<Path>>(
        vault_path: P,
        envelope: EnvelopeEngine,
    ) -> Result<Self, VaultError> {
        let path = vault_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let payload = if path.is_file() {
            let raw = std::fs::read(&path)?;
            Self::decrypt_file_bytes(&raw, &envelope)?
        } else {
            PersistedVaultPayload::default()
        };
        Ok(Self {
            bindings: RwLock::new(payload.bindings),
            oauth_brokers: RwLock::new(payload.oauth_brokers),
            pending_pkce: RwLock::new(BTreeMap::new()),
            pending_copilot: RwLock::new(BTreeMap::new()),
            persistence: Some((path, envelope.clone())),
            entropy: envelope,
        })
    }

    /// Opens a persistent vault inside `data_dir` using `EDSC_KMS_KEK_HEX`, or in non-strict dev
    /// mode auto-generates and stores a random KEK at `<data_dir>/vault.local.kek`.
    pub fn open_for_data_dir(
        data_dir: &Path,
        strict_production: bool,
    ) -> Result<Self, VaultError> {
        let key_id = "connector-vault-kek";
        let provider = match std::env::var("EDSC_KMS_KEK_HEX") {
            Ok(hex) if !hex.trim().is_empty() => LocalKekProvider::from_hex(key_id, &hex)?,
            _ => {
                if strict_production {
                    return Err(VaultError::MissingKek(
                        "Production ConnectorVault requires EDSC_KMS_KEK_HEX (64 hex chars)".to_string(),
                    ));
                }
                let kek_file = data_dir.join("vault.local.kek");
                if kek_file.is_file() {
                    let hex = std::fs::read_to_string(&kek_file)?;
                    LocalKekProvider::from_hex(key_id, &hex)?
                } else {
                    std::fs::create_dir_all(data_dir)?;
                    let temp = Self::in_memory();
                    let dk = temp.entropy.provider().generate_data_key(temp.entropy.default_key_id())?;
                    let hex = hex_encode(&dk.plaintext);
                    std::fs::write(&kek_file, format!("{}\n", hex))?;
                    LocalKekProvider::from_hex(key_id, &hex)?
                }
            }
        };
        let engine = EnvelopeEngine::new(Arc::new(provider), key_id);
        Self::with_persistence(data_dir.join("connector_vault.edlk"), engine)
    }

    fn decrypt_file_bytes(
        raw: &[u8],
        envelope: &EnvelopeEngine,
    ) -> Result<PersistedVaultPayload, VaultError> {
        if raw.len() < 8 || &raw[..4] != MAGIC_HEADER {
            return Err(VaultError::CorruptFile("Invalid connector vault magic header".to_string()));
        }
        let ct_len = u32::from_be_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
        if 8 + ct_len >= raw.len() {
            return Err(VaultError::CorruptFile("Truncated ciphertext in connector vault".to_string()));
        }
        let ct = &raw[8..8 + ct_len];
        let footer = EncryptedEnvelopeFooter::decode(&raw[8 + ct_len..])?;
        let plain = envelope.decrypt_payload(ct, &footer, VAULT_AAD)?;
        let payload: PersistedVaultPayload = serde_json::from_slice(&plain)?;
        Ok(payload)
    }

    fn persist_state(
        &self,
        bindings: &BTreeMap<String, ConnectorBinding>,
        brokers: &BTreeMap<String, OAuthBrokerApp>,
    ) -> Result<(), VaultError> {
        let Some((ref path, ref envelope)) = self.persistence else {
            return Ok(());
        };
        let payload = PersistedVaultPayload {
            version: 1,
            bindings: bindings.clone(),
            oauth_brokers: brokers.clone(),
        };
        let plain = serde_json::to_vec(&payload)?;
        let (ct, footer) = envelope.encrypt_payload(&plain, VAULT_AAD)?;
        let footer_bytes = footer.encode();
        let mut out = Vec::with_capacity(8 + ct.len() + footer_bytes.len());
        out.extend_from_slice(MAGIC_HEADER);
        out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
        out.extend_from_slice(&ct);
        out.extend_from_slice(&footer_bytes);

        edl_storage::write_atomic(path, &out)
            .map_err(|e| VaultError::Io(std::io::Error::other(e.to_string())))?;
        Ok(())
    }

    /// Inserts or merges credentials for `binding.tool_id` and flushes encrypted disk state.
    pub fn upsert_merge(&self, incoming: ConnectorBinding) -> Result<ConnectorBindingStatus, VaultError> {
        let key = canonical_tool_key(&incoming.tool_id)?;
        let mut guard = self.bindings.write().unwrap_or_else(|e| e.into_inner());
        let mut merged = guard.get(&key).cloned().unwrap_or_default();
        merged.tool_id = key.clone();
        if incoming.base_url.is_some() {
            merged.base_url = incoming.base_url;
        }
        if incoming.auth_header.is_some() {
            merged.auth_header = incoming.auth_header;
        }
        if incoming.auth_prefix.is_some() {
            merged.auth_prefix = incoming.auth_prefix;
        }
        if incoming.bearer_token.is_some() {
            merged.bearer_token = incoming.bearer_token;
        }
        if incoming.client_id.is_some() {
            merged.client_id = incoming.client_id;
        }
        if incoming.client_secret.is_some() {
            merged.client_secret = incoming.client_secret;
        }
        if incoming.refresh_token.is_some() {
            merged.refresh_token = incoming.refresh_token;
        }
        if incoming.token_url.is_some() {
            merged.token_url = incoming.token_url;
        }
        if !incoming.scopes.is_empty() {
            merged.scopes = incoming.scopes;
        }
        if incoming.webhook_secret.is_some() {
            merged.webhook_secret = incoming.webhook_secret;
        }
        if incoming.webhook_id.is_some() {
            merged.webhook_id = incoming.webhook_id;
        }
        if incoming.aws_access_key_id.is_some() {
            merged.aws_access_key_id = incoming.aws_access_key_id;
        }
        if incoming.aws_secret_access_key.is_some() {
            merged.aws_secret_access_key = incoming.aws_secret_access_key;
        }
        if incoming.aws_session_token.is_some() {
            merged.aws_session_token = incoming.aws_session_token;
        }
        if incoming.aws_region.is_some() {
            merged.aws_region = incoming.aws_region;
        }
        if incoming.aws_service.is_some() {
            merged.aws_service = incoming.aws_service;
        }
        if incoming.aws_role_arn.is_some() {
            merged.aws_role_arn = incoming.aws_role_arn;
        }
        if !incoming.provisioned_via.is_empty() {
            merged.provisioned_via = incoming.provisioned_via;
        }
        merged.updated_at_epoch_sec = incoming.updated_at_epoch_sec;

        let status = merged.to_status();
        guard.insert(key, merged);
        let brokers = self.oauth_brokers.read().unwrap_or_else(|e| e.into_inner());
        self.persist_state(&guard, &brokers)?;
        Ok(status)
    }

    pub fn get(&self, tool_id: &str) -> Option<ConnectorBinding> {
        let key = tool_id.trim().to_ascii_lowercase();
        self.bindings
            .read()
            .ok()
            .and_then(|g| g.get(&key).cloned())
    }

    pub fn remove(&self, tool_id: &str) -> Result<bool, VaultError> {
        let key = canonical_tool_key(tool_id)?;
        let mut guard = self.bindings.write().unwrap_or_else(|e| e.into_inner());
        let removed = guard.remove(&key).is_some();
        if removed {
            let brokers = self.oauth_brokers.read().unwrap_or_else(|e| e.into_inner());
            self.persist_state(&guard, &brokers)?;
        }
        Ok(removed)
    }

    pub fn list_statuses(&self) -> Vec<ConnectorBindingStatus> {
        self.bindings
            .read()
            .map(|g| g.values().map(ConnectorBinding::to_status).collect())
            .unwrap_or_default()
    }

    /// Registers or updates a central OAuth broker app (`client_id` / optional `client_secret`)
    /// encrypted inside the KMS vault for 1-click user consent across tenants/operators.
    pub fn register_oauth_broker(&self, app: OAuthBrokerApp) -> Result<OAuthBrokerAppStatus, VaultError> {
        let key = canonical_tool_key(&app.tool_id)?;
        if app.client_id.trim().is_empty() {
            return Err(VaultError::InvalidTool("OAuth broker app requires non-empty client_id".to_string()));
        }
        let bindings = self.bindings.read().unwrap_or_else(|e| e.into_inner());
        let mut brokers = self.oauth_brokers.write().unwrap_or_else(|e| e.into_inner());
        let mut merged = brokers.get(&key).cloned().unwrap_or_default();
        merged.tool_id = key.clone();
        merged.client_id = app.client_id;
        if app.client_secret.is_some() {
            merged.client_secret = app.client_secret;
        }
        if app.authorize_url.is_some() {
            merged.authorize_url = app.authorize_url;
        }
        if app.token_url.is_some() {
            merged.token_url = app.token_url;
        }
        if !app.scopes.is_empty() {
            merged.scopes = app.scopes;
        }
        if app.webhook_register_url.is_some() {
            merged.webhook_register_url = app.webhook_register_url;
        }
        merged.updated_at_epoch_sec = app.updated_at_epoch_sec;
        let status = merged.to_status();
        brokers.insert(key, merged);
        self.persist_state(&bindings, &brokers)?;
        Ok(status)
    }

    /// Resolves a pre-registered OAuth broker app from KMS vault first, then
    /// `EDSC_OAUTH_<TOOL>_CLIENT_ID` / `EDSC_OAUTH_<TOOL>_CLIENT_SECRET` or
    /// `EDSC_OAUTH_BROKER_APPS_JSON`.
    pub fn resolve_oauth_broker(&self, tool_id: &str) -> Option<OAuthBrokerApp> {
        let key = tool_id.trim().to_ascii_lowercase();
        if let Some(app) = self.oauth_brokers.read().ok().and_then(|g| g.get(&key).cloned()) {
            return Some(app);
        }
        if let Ok(raw) = std::env::var("EDSC_OAUTH_BROKER_APPS_JSON") {
            if let Ok(map) = serde_json::from_str::<BTreeMap<String, OAuthBrokerApp>>(&raw) {
                if let Some(mut app) = map.get(&key).or_else(|| map.get(tool_id)).cloned() {
                    app.tool_id = key;
                    return Some(app);
                }
            }
        }
        let upper = key.to_ascii_uppercase();
        let cid = std::env::var(format!("EDSC_OAUTH_{}_CLIENT_ID", upper))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let csec = std::env::var(format!("EDSC_OAUTH_{}_CLIENT_SECRET", upper))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        Some(OAuthBrokerApp {
            tool_id: key,
            client_id: cid,
            client_secret: csec,
            authorize_url: std::env::var(format!("EDSC_OAUTH_{}_AUTHORIZE_URL", upper)).ok(),
            token_url: std::env::var(format!("EDSC_OAUTH_{}_TOKEN_URL", upper)).ok(),
            scopes: Vec::new(),
            webhook_register_url: None,
            updated_at_epoch_sec: 0,
        })
    }

    pub fn list_oauth_broker_statuses(&self) -> Vec<OAuthBrokerAppStatus> {
        self.oauth_brokers
            .read()
            .map(|g| g.values().map(OAuthBrokerApp::to_status).collect())
            .unwrap_or_default()
    }

    /// Generates 32 CSPRNG bytes encoded as 64 lowercase hex characters via `EnvelopeEngine`'s KMS RNG.
    pub fn generate_random_hex_secret(&self) -> Result<String, VaultError> {
        let dk = self
            .entropy
            .provider()
            .generate_data_key(self.entropy.default_key_id())?;
        Ok(hex_encode(&dk.plaintext))
    }

    /// Generates an RFC 7636 PKCE `(code_verifier, code_challenge_s256, state)` tuple.
    pub fn generate_pkce_pair(&self) -> Result<(String, String, String), VaultError> {
        let verifier = self.generate_random_hex_secret()?;
        let state = self.generate_random_hex_secret()?;
        let digest = Sha256::digest(verifier.as_bytes());
        let challenge = base64_url_nopad(&digest);
        Ok((verifier, challenge, state))
    }

    pub fn store_pending_pkce(&self, state: String, pending: PendingOAuthPkce) {
        if let Ok(mut guard) = self.pending_pkce.write() {
            guard.insert(state, pending);
        }
    }

    pub fn take_pending_pkce(&self, state: &str) -> Option<PendingOAuthPkce> {
        self.pending_pkce
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(state))
    }

    pub fn upsert_pending_copilot(&self, sess: PendingBrowserCopilotSession) {
        if let Ok(mut guard) = self.pending_copilot.write() {
            guard.insert(sess.session_id.clone(), sess);
        }
    }

    pub fn get_pending_copilot(&self, session_id: &str) -> Option<PendingBrowserCopilotSession> {
        self.pending_copilot
            .read()
            .ok()
            .and_then(|g| g.get(session_id).cloned())
    }

    pub fn take_pending_copilot(&self, session_id: &str) -> Option<PendingBrowserCopilotSession> {
        self.pending_copilot
            .write()
            .ok()
            .and_then(|mut guard| guard.remove(session_id))
    }
}

fn base64_url_nopad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity((bytes.len() * 4).div_ceil(3));
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        let b1 = if i + 1 < bytes.len() { bytes[i + 1] } else { 0 };
        let b2 = if i + 2 < bytes.len() { bytes[i + 2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if i + 1 < bytes.len() {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if i + 2 < bytes.len() {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
        i += 3;
    }
    out
}

static GLOBAL_VAULT: RwLock<Option<Arc<ConnectorVault>>> = RwLock::new(None);

pub fn set_global_connector_vault(vault: Option<Arc<ConnectorVault>>) {
    if let Ok(mut guard) = GLOBAL_VAULT.write() {
        *guard = vault;
    }
}

pub fn global_connector_vault() -> Option<Arc<ConnectorVault>> {
    GLOBAL_VAULT.read().ok().and_then(|g| g.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kms_connector_vault_encrypts_at_rest_and_reloads_secrets() {
        let dir = std::env::temp_dir().join(format!("autol-vault-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let kek_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let prov = Arc::new(LocalKekProvider::from_hex("k1", kek_hex).unwrap());
        let engine = EnvelopeEngine::new(prov, "k1");
        let vault_path = dir.join("connector_vault.edlk");

        let v1 = ConnectorVault::with_persistence(&vault_path, engine.clone()).unwrap();
        let binding = ConnectorBinding {
            tool_id: "stripe".to_string(),
            base_url: Some("https://api.stripe.com".to_string()),
            bearer_token: Some("sk_live_secret_do_not_leak".to_string()),
            webhook_secret: Some("whsec_top_secret_99".to_string()),
            provisioned_via: "webhook_auto".to_string(),
            updated_at_epoch_sec: 1700000000,
            ..Default::default()
        };
        let dbg = format!("{:?}", binding);
        assert!(!dbg.contains("sk_live_secret"), "Debug must redact token: {}", dbg);
        assert!(!dbg.contains("whsec_top_secret"), "Debug must redact webhook secret: {}", dbg);

        let status = v1.upsert_merge(binding).unwrap();
        assert!(status.has_token && status.has_webhook_secret);

        let disk_bytes = std::fs::read(&vault_path).unwrap();
        assert!(!disk_bytes.windows(14).any(|w| w == b"sk_live_secret"));
        assert!(!disk_bytes.windows(16).any(|w| w == b"whsec_top_secret"));

        // Reopen with same KEK succeeds
        let v2 = ConnectorVault::with_persistence(&vault_path, engine).unwrap();
        let got = v2.get("stripe").unwrap();
        assert_eq!(got.bearer_token.as_deref(), Some("sk_live_secret_do_not_leak"));
        assert_eq!(got.webhook_secret.as_deref(), Some("whsec_top_secret_99"));

        // Wrong KEK fails closed
        let bad_prov = Arc::new(
            LocalKekProvider::from_hex(
                "k1",
                "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
            )
            .unwrap(),
        );
        assert!(ConnectorVault::with_persistence(&vault_path, EnvelopeEngine::new(bad_prov, "k1")).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

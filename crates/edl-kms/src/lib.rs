#![forbid(unsafe_code)]

//! Enterprise Key Management Service (KMS) and Envelope Encryption engine for AutoL.

pub mod aws_kms;
pub mod azure_kv;
pub mod cipher;
pub mod envelope;
pub mod error;
pub mod gcp_kms;
pub mod provider;
pub mod subject_vault;
pub mod vault;

pub use aws_kms::{AwsKmsConfig, AwsKmsProvider, AwsKmsTransport};
pub use azure_kv::{AzureKvConfig, AzureKvProvider};
pub use cipher::{constant_time_eq, hmac_sha256, EnvelopeCipher};
pub use envelope::{EncryptedEnvelopeFooter, EnvelopeEngine, ENVELOPE_MAGIC, ENVELOPE_VERSION};
pub use error::KmsError;
pub use gcp_kms::{BearerJsonTransport, GcpKmsConfig, GcpKmsProvider};
pub use provider::{DataKey, KmsProvider, LocalKekProvider, MockKmsProvider};
pub use subject_vault::{EncryptedSubjectField, SubjectVault};
pub use vault::{VaultHttpTransport, VaultTransitConfig, VaultTransitKmsProvider};

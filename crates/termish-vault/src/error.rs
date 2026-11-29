use thiserror::Error;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, VaultError>;

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault provider not found: {0}")]
    ProviderNotFound(Uuid),

    #[error("vault has not been initialized yet")]
    NotInitialized,

    #[error("vault is already initialized")]
    AlreadyInitialized,

    #[error("vault provider '{provider}' is locked or unauthenticated")]
    Locked { provider: String },

    #[error("authentication failed for provider '{provider}': {reason}")]
    AuthFailed { provider: String, reason: String },

    #[error("secret not found at '{path}'")]
    SecretNotFound { path: String },

    #[error("provider '{provider}' does not support capability '{capability}'")]
    CapabilityUnsupported {
        provider: String,
        capability: &'static str,
    },

    #[error("provider '{provider}' is read-only")]
    ReadOnly { provider: String },

    #[error("invalid secret payload or field mapping: {0}")]
    InvalidPayload(String),

    #[error("cryptographic operation failed: {0}")]
    Crypto(String),

    #[error("local vault storage error: {0}")]
    Storage(String),

    #[error("OS keychain error: {0}")]
    Keychain(String),

    #[error("provider transport/backend error: {0}")]
    Backend(String),
}

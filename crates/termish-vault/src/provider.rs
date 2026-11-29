use async_trait::async_trait;
use chrono::{DateTime, Utc};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use termish_core::{ProviderKind, SecretRef};
use uuid::Uuid;

use crate::error::{Result, VaultError};
use crate::secret::{
    ListFilter, OtpRequest, ResolvedSecret, SecretEntrySummary, SignKeyRequest, SignedSshCert,
};

/// Declares which operations a vault provider implementation supports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProviderCapabilities {
    pub read_secrets: bool,
    pub write_secrets: bool,
    pub list_secrets: bool,
    pub ssh_cert_signing: bool,
    pub dynamic_otp: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum AuthStatus {
    Locked,
    Authenticated { expires_at: Option<DateTime<Utc>> },
    RequiresAuth { reason: String },
}

/// Provider-agnostic authentication input passed from the UI or CLI.
#[derive(Clone)]
pub enum AuthInput {
    MasterPassword {
        password: SecretString,
    },
    Token {
        token: SecretString,
    },
    Userpass {
        username: String,
        password: SecretString,
        totp: Option<String>,
    },
    AppRole {
        role_id: String,
        secret_id: SecretString,
    },
    ApiKey {
        client_id: String,
        client_secret: SecretString,
        master_password: SecretString,
    },
    OidcCallback {
        code: String,
        state: String,
    },
}

impl std::fmt::Debug for AuthInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MasterPassword { .. } => f.write_str("AuthInput::MasterPassword([REDACTED])"),
            Self::Token { .. } => f.write_str("AuthInput::Token([REDACTED])"),
            Self::Userpass { username, .. } => f
                .debug_struct("AuthInput::Userpass")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::AppRole { role_id, .. } => f
                .debug_struct("AuthInput::AppRole")
                .field("role_id", role_id)
                .field("secret_id", &"[REDACTED]")
                .finish(),
            Self::ApiKey { client_id, .. } => f
                .debug_struct("AuthInput::ApiKey")
                .field("client_id", client_id)
                .field("client_secret", &"[REDACTED]")
                .finish(),
            Self::OidcCallback { state, .. } => f
                .debug_struct("AuthInput::OidcCallback")
                .field("state", state)
                .field("code", &"[REDACTED]")
                .finish(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthReport {
    pub healthy: bool,
    pub latency_ms: u64,
    pub message: String,
}

/// Base trait implemented by every built-in and external vault provider.
#[async_trait]
pub trait VaultProvider: Send + Sync {
    fn id(&self) -> Uuid;
    fn kind(&self) -> ProviderKind;
    fn display_name(&self) -> &str;
    fn capabilities(&self) -> ProviderCapabilities;

    async fn auth_status(&self) -> AuthStatus;
    async fn authenticate(&self, input: AuthInput) -> Result<AuthStatus>;
    async fn lock(&self) -> Result<()>;
    async fn health_check(&self) -> Result<HealthReport>;

    /// Capability downcast for KV / static secret retrieval & browsing.
    fn as_secret_store(&self) -> Option<&dyn SecretStore> {
        None
    }

    /// Capability downcast for dynamic OpenSSH CA certificate signing.
    fn as_ssh_cert_signer(&self) -> Option<&dyn SshCertSigner> {
        None
    }

    /// Capability downcast for dynamic one-time passwords.
    fn as_dynamic_cred_issuer(&self) -> Option<&dyn DynamicCredIssuer> {
        None
    }
}

/// Capability trait for providers that store static secrets (Local Vault, HC Vault KV, Bitwarden, etc.).
#[async_trait]
pub trait SecretStore: Send + Sync {
    async fn get_secret(&self, reference: &SecretRef) -> Result<ResolvedSecret>;

    async fn list_entries(&self, filter: &ListFilter) -> Result<Vec<SecretEntrySummary>>;

    async fn put_secret(&self, _reference: &SecretRef, _secret: &ResolvedSecret) -> Result<()> {
        Err(VaultError::ReadOnly {
            provider: "unknown".into(),
        })
    }
}

/// Capability trait for dynamic OpenSSH CA certificate signing (e.g. HashiCorp Vault SSH CA).
#[async_trait]
pub trait SshCertSigner: Send + Sync {
    async fn sign_public_key(&self, request: &SignKeyRequest) -> Result<SignedSshCert>;
}

/// Capability trait for dynamic ephemeral passwords / OTPs.
#[async_trait]
pub trait DynamicCredIssuer: Send + Sync {
    async fn issue_otp(&self, request: &OtpRequest) -> Result<SecretString>;
}

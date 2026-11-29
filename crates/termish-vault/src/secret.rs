use chrono::{DateTime, Utc};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};

/// Non-sensitive summary returned when browsing a vault provider in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretEntrySummary {
    pub path: String,
    pub display_name: String,
    pub mount: Option<String>,
    pub kind: SecretEntryKind,
    pub updated_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretEntryKind {
    Directory,
    SshKey,
    Login,
    Note,
    KvSecret,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ListFilter {
    pub mount: Option<String>,
    pub prefix: Option<String>,
    pub query: Option<String>,
}

/// Decrypted SSH secret material kept exclusively in zeroized memory.
#[derive(Clone)]
pub enum SecretPayload {
    Password {
        username: Option<String>,
        password: SecretString,
    },
    PrivateKey {
        username: Option<String>,
        private_key_pem: SecretString,
        passphrase: Option<SecretString>,
    },
    SignedCertificate {
        username: Option<String>,
        private_key_pem: SecretString,
        certificate_openssh: String,
        expires_at: DateTime<Utc>,
    },
}

impl std::fmt::Debug for SecretPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password { username, .. } => f
                .debug_struct("SecretPayload::Password")
                .field("username", username)
                .field("password", &"[REDACTED]")
                .finish(),
            Self::PrivateKey {
                username,
                passphrase,
                ..
            } => f
                .debug_struct("SecretPayload::PrivateKey")
                .field("username", username)
                .field("private_key_pem", &"[REDACTED]")
                .field("has_passphrase", &passphrase.is_some())
                .finish(),
            Self::SignedCertificate {
                username,
                expires_at,
                ..
            } => f
                .debug_struct("SecretPayload::SignedCertificate")
                .field("username", username)
                .field("private_key_pem", &"[REDACTED]")
                .field("expires_at", expires_at)
                .finish(),
        }
    }
}

/// Resolved secret together with optional expiry metadata for RAM caching.
#[derive(Debug, Clone)]
pub struct ResolvedSecret {
    pub payload: SecretPayload,
    pub expires_at: Option<DateTime<Utc>>,
}

impl ResolvedSecret {
    pub fn password(username: Option<String>, password: impl Into<SecretString>) -> Self {
        Self {
            payload: SecretPayload::Password {
                username,
                password: password.into(),
            },
            expires_at: None,
        }
    }

    pub fn private_key(
        username: Option<String>,
        private_key_pem: impl Into<SecretString>,
        passphrase: Option<SecretString>,
    ) -> Self {
        Self {
            payload: SecretPayload::PrivateKey {
                username,
                private_key_pem: private_key_pem.into(),
                passphrase,
            },
            expires_at: None,
        }
    }

    /// Helper primarily for diagnostics/tests to verify non-empty secret material without logging it.
    pub fn is_non_empty(&self) -> bool {
        match &self.payload {
            SecretPayload::Password { password, .. } => !password.expose_secret().is_empty(),
            SecretPayload::PrivateKey {
                private_key_pem, ..
            } => !private_key_pem.expose_secret().is_empty(),
            SecretPayload::SignedCertificate {
                private_key_pem,
                certificate_openssh,
                ..
            } => !private_key_pem.expose_secret().is_empty() && !certificate_openssh.is_empty(),
        }
    }
}

/// Request payload for `SshCertSigner` (e.g. HashiCorp Vault SSH CA engine).
#[derive(Debug, Clone)]
pub struct SignKeyRequest {
    pub mount: String,
    pub role: String,
    pub public_key_openssh: String,
    pub valid_principals: Vec<String>,
    pub ttl_secs: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SignedSshCert {
    pub certificate_openssh: String,
    pub serial_number: Option<String>,
    pub expires_at: DateTime<Utc>,
}

/// Request payload for `DynamicCredIssuer` (e.g. HashiCorp Vault SSH OTP engine).
#[derive(Debug, Clone)]
pub struct OtpRequest {
    pub mount: String,
    pub role: String,
    pub ip: String,
    pub username: String,
}

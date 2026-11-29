pub mod cache;
pub mod crypto;
pub mod error;
pub mod keychain;
pub mod local;
pub mod provider;
pub mod registry;
pub mod secret;

pub use cache::EphemeralSecretCache;
pub use crypto::{EncryptedBlob, KdfParams, VaultKey};
pub use error::{Result, VaultError};
pub use keychain::{InMemoryKeychainStore, KeychainStore, OsKeychainStore};
pub use local::{
    CredentialSummary, LOCAL_VAULT_PROVIDER_ID, LocalVault, LocalVaultStatus, StoredCredential,
    StoredCredentialKind, StoredProviderConfig, VaultEnvelope, VaultImportReport,
};
pub use provider::{
    AuthInput, AuthStatus, DynamicCredIssuer, HealthReport, ProviderCapabilities, SecretStore,
    SshCertSigner, VaultProvider,
};
pub use registry::{ProviderRegistry, ProviderSummary};
pub use secret::{
    ListFilter, OtpRequest, ResolvedSecret, SecretEntryKind, SecretEntrySummary, SecretPayload,
    SignKeyRequest, SignedSshCert,
};

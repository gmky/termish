use std::collections::HashMap;
use std::sync::Mutex;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

use crate::crypto::{DEK_LEN, VaultKey};
use crate::error::{Result, VaultError};

const KEYCHAIN_SERVICE: &str = "dev.termish.vault";

/// Abstraction over OS credential stores (macOS Keychain, Windows Credential Manager,
/// Linux Secret Service) enabling deterministic in-memory mocking during tests.
pub trait KeychainStore: Send + Sync {
    fn store_dek(&self, vault_id: &str, dek: &VaultKey) -> Result<()>;
    fn load_dek(&self, vault_id: &str) -> Result<Option<VaultKey>>;
    fn delete_dek(&self, vault_id: &str) -> Result<()>;
}

/// Production OS keychain adapter backed by `keyring`.
#[derive(Debug, Default)]
pub struct OsKeychainStore;

impl KeychainStore for OsKeychainStore {
    fn store_dek(&self, vault_id: &str, dek: &VaultKey) -> Result<()> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, vault_id)
            .map_err(|e| VaultError::Keychain(e.to_string()))?;
        let encoded = STANDARD.encode(dek.as_bytes());
        entry
            .set_password(&encoded)
            .map_err(|e| VaultError::Keychain(e.to_string()))
    }

    fn load_dek(&self, vault_id: &str) -> Result<Option<VaultKey>> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, vault_id)
            .map_err(|e| VaultError::Keychain(e.to_string()))?;
        match entry.get_password() {
            Ok(encoded) => {
                let raw = STANDARD
                    .decode(encoded.trim())
                    .map_err(|e| VaultError::Keychain(format!("corrupt keychain entry: {e}")))?;
                if raw.len() != DEK_LEN {
                    return Err(VaultError::Keychain(
                        "unexpected DEK length in keychain".into(),
                    ));
                }
                let mut arr = [0u8; DEK_LEN];
                arr.copy_from_slice(&raw);
                Ok(Some(VaultKey::from_bytes(arr)))
            }
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(err) => Err(VaultError::Keychain(err.to_string())),
        }
    }

    fn delete_dek(&self, vault_id: &str) -> Result<()> {
        let entry = keyring::Entry::new(KEYCHAIN_SERVICE, vault_id)
            .map_err(|e| VaultError::Keychain(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(err) => Err(VaultError::Keychain(err.to_string())),
        }
    }
}

/// Ephemeral in-memory keychain double for unit tests.
#[derive(Default)]
pub struct InMemoryKeychainStore {
    entries: Mutex<HashMap<String, VaultKey>>,
}

impl KeychainStore for InMemoryKeychainStore {
    fn store_dek(&self, vault_id: &str, dek: &VaultKey) -> Result<()> {
        self.entries
            .lock()
            .expect("keychain mutex poisoned")
            .insert(vault_id.to_owned(), dek.clone());
        Ok(())
    }

    fn load_dek(&self, vault_id: &str) -> Result<Option<VaultKey>> {
        Ok(self
            .entries
            .lock()
            .expect("keychain mutex poisoned")
            .get(vault_id)
            .cloned())
    }

    fn delete_dek(&self, vault_id: &str) -> Result<()> {
        self.entries
            .lock()
            .expect("keychain mutex poisoned")
            .remove(vault_id);
        Ok(())
    }
}

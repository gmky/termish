use std::path::Path;
use std::sync::{Arc, Mutex, RwLock};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use termish_core::{Host, HostGroup, ProviderKind, SecretRef, Snippet, Tunnel};
use uuid::Uuid;

use crate::crypto::{
    EncryptedBlob, KdfParams, NONCE_LEN, SALT_LEN, VaultKey, decrypt_record, derive_kek,
    encrypt_record, generate_random_bytes, unwrap_dek, wrap_dek,
};
use crate::error::{Result, VaultError};
use crate::keychain::{KeychainStore, OsKeychainStore};
use crate::provider::{
    AuthInput, AuthStatus, HealthReport, ProviderCapabilities, SecretStore, VaultProvider,
};
use crate::secret::{ListFilter, ResolvedSecret, SecretEntryKind, SecretEntrySummary};

pub const CURRENT_SCHEMA_VERSION: u32 = 1;
pub const LOCAL_VAULT_PROVIDER_ID: Uuid =
    Uuid::from_u128(0x0000_0000_0000_4000_8000_7e2a_1500_0001);

const ITEM_HOST: &str = "host";
const ITEM_GROUP: &str = "host_group";
const ITEM_CREDENTIAL: &str = "credential";
const ITEM_SNIPPET: &str = "snippet";
const ITEM_TUNNEL: &str = "tunnel";
const ITEM_PROVIDER_CONFIG: &str = "provider_config";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum LocalVaultStatus {
    Uninitialized,
    Locked { has_keychain_unlock: bool },
    Unlocked { vault_id: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StoredCredentialKind {
    Password {
        password: String,
    },
    PrivateKey {
        private_key_pem: String,
        passphrase: Option<String>,
    },
}

/// Encrypted credential item persisted inside the local vault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredential {
    pub id: Uuid,
    pub name: String,
    pub username: Option<String>,
    pub kind: StoredCredentialKind,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Non-secret metadata safe to list in the UI.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CredentialSummary {
    pub id: Uuid,
    pub name: String,
    pub username: Option<String>,
    pub kind: String,
    pub updated_at: DateTime<Utc>,
}

/// Encrypted external vault provider definition (e.g. HashiCorp Vault or Bitwarden config).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredProviderConfig {
    pub id: Uuid,
    pub kind: ProviderKind,
    pub display_name: String,
    pub config_json: serde_json::Value,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Opaque encrypted vault item record safe to exchange with zero-knowledge sync backends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultEnvelope {
    pub id: Uuid,
    pub item_type: String,
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
    pub deleted: bool,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Summary of an encrypted envelope import operation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultImportReport {
    pub applied: usize,
    pub skipped: usize,
}

struct VaultMetaRow {
    vault_id: String,
    kdf_salt: Vec<u8>,
    kdf_params: KdfParams,
    wrapped_dek: EncryptedBlob,
    schema_version: u32,
}

/// Local-first SQLite vault encrypted with Argon2id + per-record XChaCha20-Poly1305 AEAD.
pub struct LocalVault {
    conn: Mutex<Connection>,
    dek: RwLock<Option<VaultKey>>,
    kdf_params: KdfParams,
    keychain: Arc<dyn KeychainStore>,
}

impl LocalVault {
    /// Opens or creates the SQLite vault database at `path` using OS keychain integration.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_options(
            path,
            KdfParams::interactive_default(),
            Arc::new(OsKeychainStore),
        )
    }

    pub fn open_with_options(
        path: impl AsRef<Path>,
        kdf_params: KdfParams,
        keychain: Arc<dyn KeychainStore>,
    ) -> Result<Self> {
        if let Some(parent) = path.as_ref().parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent).map_err(|e| {
                VaultError::Storage(format!("failed creating vault directory: {e}"))
            })?;
        }

        let conn = Connection::open(path)
            .map_err(|e| VaultError::Storage(format!("failed opening sqlite vault: {e}")))?;
        init_schema(&conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
            dek: RwLock::new(None),
            kdf_params,
            keychain,
        })
    }

    pub fn status(&self) -> Result<LocalVaultStatus> {
        let meta = self.read_meta()?;
        let Some(meta) = meta else {
            return Ok(LocalVaultStatus::Uninitialized);
        };

        if self.dek.read().expect("dek rwlock poisoned").is_some() {
            return Ok(LocalVaultStatus::Unlocked {
                vault_id: meta.vault_id,
            });
        }

        let has_keychain_unlock = self
            .keychain
            .load_dek(&meta.vault_id)
            .ok()
            .flatten()
            .is_some();

        Ok(LocalVaultStatus::Locked {
            has_keychain_unlock,
        })
    }

    /// Initializes a brand new vault with `master_password`, generating a random 256-bit DEK
    /// and leaving the vault unlocked.
    pub fn initialize(
        &self,
        master_password: &SecretString,
        save_to_keychain: bool,
    ) -> Result<String> {
        if self.read_meta()?.is_some() {
            return Err(VaultError::AlreadyInitialized);
        }

        let vault_id = Uuid::new_v4().to_string();
        let salt = generate_random_bytes::<SALT_LEN>()?;
        let dek = VaultKey::generate()?;
        let kek = derive_kek(master_password, &salt, self.kdf_params)?;
        let wrapped = wrap_dek(&kek, &dek)?;

        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO vault_meta (
                id, vault_id, kdf_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism,
                wrapped_dek_nonce, wrapped_dek_ciphertext, schema_version
            ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                vault_id,
                salt.as_slice(),
                self.kdf_params.memory_kib,
                self.kdf_params.iterations,
                self.kdf_params.parallelism,
                wrapped.nonce.as_slice(),
                wrapped.ciphertext.as_slice(),
                CURRENT_SCHEMA_VERSION,
            ],
        )
        .map_err(|e| VaultError::Storage(format!("failed inserting vault_meta: {e}")))?;
        drop(conn);

        if save_to_keychain {
            self.keychain.store_dek(&vault_id, &dek)?;
        }

        *self.dek.write().expect("dek rwlock poisoned") = Some(dek);
        Ok(vault_id)
    }

    /// Unlocks the vault by deriving the KEK from `master_password` and unwrapping the DEK.
    pub fn unlock(&self, master_password: &SecretString, save_to_keychain: bool) -> Result<String> {
        let meta = self.read_meta()?.ok_or(VaultError::NotInitialized)?;
        let kek = derive_kek(master_password, &meta.kdf_salt, meta.kdf_params)?;
        let dek = unwrap_dek(&kek, &meta.wrapped_dek).map_err(|_| VaultError::AuthFailed {
            provider: "Local Vault".into(),
            reason: "incorrect master password".into(),
        })?;

        if save_to_keychain {
            self.keychain.store_dek(&meta.vault_id, &dek)?;
        }

        *self.dek.write().expect("dek rwlock poisoned") = Some(dek);
        Ok(meta.vault_id)
    }

    /// Unlocks the vault using a DEK previously saved in the OS keychain (Touch ID / biometric).
    pub fn unlock_with_keychain(&self) -> Result<String> {
        let meta = self.read_meta()?.ok_or(VaultError::NotInitialized)?;
        let dek =
            self.keychain
                .load_dek(&meta.vault_id)?
                .ok_or_else(|| VaultError::AuthFailed {
                    provider: "Local Vault".into(),
                    reason: "no unlock key saved in OS keychain".into(),
                })?;

        *self.dek.write().expect("dek rwlock poisoned") = Some(dek);
        Ok(meta.vault_id)
    }

    /// Rotates the master password in O(1) by re-wrapping the existing DEK with a fresh salt & KEK.
    pub fn change_master_password(
        &self,
        current_password: &SecretString,
        new_password: &SecretString,
    ) -> Result<()> {
        let meta = self.read_meta()?.ok_or(VaultError::NotInitialized)?;
        let current_kek = derive_kek(current_password, &meta.kdf_salt, meta.kdf_params)?;
        let dek =
            unwrap_dek(&current_kek, &meta.wrapped_dek).map_err(|_| VaultError::AuthFailed {
                provider: "Local Vault".into(),
                reason: "current master password is incorrect".into(),
            })?;

        let new_salt = generate_random_bytes::<SALT_LEN>()?;
        let new_kek = derive_kek(new_password, &new_salt, self.kdf_params)?;
        let new_wrapped = wrap_dek(&new_kek, &dek)?;

        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "UPDATE vault_meta SET
                kdf_salt = ?1,
                kdf_memory_kib = ?2,
                kdf_iterations = ?3,
                kdf_parallelism = ?4,
                wrapped_dek_nonce = ?5,
                wrapped_dek_ciphertext = ?6
             WHERE id = 1",
            params![
                new_salt.as_slice(),
                self.kdf_params.memory_kib,
                self.kdf_params.iterations,
                self.kdf_params.parallelism,
                new_wrapped.nonce.as_slice(),
                new_wrapped.ciphertext.as_slice(),
            ],
        )
        .map_err(|e| VaultError::Storage(format!("failed rotating master password: {e}")))?;
        Ok(())
    }

    /// Immediately locks the vault, dropping and zeroizing the DEK in memory.
    pub fn lock_sync(&self) {
        *self.dek.write().expect("dek rwlock poisoned") = None;
    }

    pub fn forget_keychain_unlock(&self) -> Result<()> {
        if let Some(meta) = self.read_meta()? {
            self.keychain.delete_dek(&meta.vault_id)?;
        }
        Ok(())
    }

    pub fn list_hosts(&self) -> Result<Vec<Host>> {
        self.list_entities(ITEM_HOST)
    }

    pub fn get_host(&self, id: Uuid) -> Result<Option<Host>> {
        self.get_entity(ITEM_HOST, id)
    }

    pub fn upsert_host(&self, host: &Host) -> Result<()> {
        self.upsert_entity(ITEM_HOST, host.id, host)
    }

    pub fn delete_host(&self, id: Uuid) -> Result<()> {
        self.soft_delete_entity(ITEM_HOST, id)
    }

    pub fn list_groups(&self) -> Result<Vec<HostGroup>> {
        self.list_entities(ITEM_GROUP)
    }

    pub fn get_group(&self, id: Uuid) -> Result<Option<HostGroup>> {
        self.get_entity(ITEM_GROUP, id)
    }

    pub fn upsert_group(&self, group: &HostGroup) -> Result<()> {
        self.upsert_entity(ITEM_GROUP, group.id, group)
    }

    pub fn delete_group(&self, id: Uuid) -> Result<()> {
        self.soft_delete_entity(ITEM_GROUP, id)
    }

    pub fn list_credentials(&self) -> Result<Vec<CredentialSummary>> {
        let creds: Vec<StoredCredential> = self.list_entities(ITEM_CREDENTIAL)?;
        Ok(creds
            .into_iter()
            .map(|c| CredentialSummary {
                id: c.id,
                name: c.name,
                username: c.username,
                kind: match c.kind {
                    StoredCredentialKind::Password { .. } => "password".into(),
                    StoredCredentialKind::PrivateKey { .. } => "private_key".into(),
                },
                updated_at: c.updated_at,
            })
            .collect())
    }

    pub fn get_credential(&self, id: Uuid) -> Result<Option<StoredCredential>> {
        self.get_entity(ITEM_CREDENTIAL, id)
    }

    pub fn upsert_credential(&self, cred: &StoredCredential) -> Result<()> {
        self.upsert_entity(ITEM_CREDENTIAL, cred.id, cred)
    }

    pub fn delete_credential(&self, id: Uuid) -> Result<()> {
        self.soft_delete_entity(ITEM_CREDENTIAL, id)
    }

    pub fn list_snippets(&self) -> Result<Vec<Snippet>> {
        self.list_entities(ITEM_SNIPPET)
    }

    pub fn upsert_snippet(&self, snippet: &Snippet) -> Result<()> {
        self.upsert_entity(ITEM_SNIPPET, snippet.id, snippet)
    }

    pub fn delete_snippet(&self, id: Uuid) -> Result<()> {
        self.soft_delete_entity(ITEM_SNIPPET, id)
    }

    pub fn list_tunnels(&self) -> Result<Vec<Tunnel>> {
        self.list_entities(ITEM_TUNNEL)
    }

    pub fn upsert_tunnel(&self, tunnel: &Tunnel) -> Result<()> {
        self.upsert_entity(ITEM_TUNNEL, tunnel.id, tunnel)
    }

    pub fn delete_tunnel(&self, id: Uuid) -> Result<()> {
        self.soft_delete_entity(ITEM_TUNNEL, id)
    }

    pub fn list_provider_configs(&self) -> Result<Vec<StoredProviderConfig>> {
        self.list_entities(ITEM_PROVIDER_CONFIG)
    }

    pub fn upsert_provider_config(&self, cfg: &StoredProviderConfig) -> Result<()> {
        self.upsert_entity(ITEM_PROVIDER_CONFIG, cfg.id, cfg)
    }

    pub fn delete_provider_config(&self, id: Uuid) -> Result<()> {
        self.soft_delete_entity(ITEM_PROVIDER_CONFIG, id)
    }

    /// Exports all encrypted item envelopes (including tombstones) for zero-knowledge sync.
    /// Does not expose any plaintext.
    pub fn export_envelopes(&self) -> Result<Vec<VaultEnvelope>> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn
            .prepare(
                "SELECT id, item_type, revision, updated_at, deleted, nonce, ciphertext
                 FROM vault_items",
            )
            .map_err(|e| VaultError::Storage(format!("failed preparing export query: {e}")))?;

        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, u64>(2)?,
                    r.get::<_, i64>(3)?,
                    r.get::<_, i64>(4)? != 0,
                    r.get::<_, Vec<u8>>(5)?,
                    r.get::<_, Vec<u8>>(6)?,
                ))
            })
            .map_err(|e| VaultError::Storage(format!("failed exporting envelopes: {e}")))?;

        let mut envelopes = Vec::new();
        for row in rows {
            let (id_str, item_type, revision, updated_ts, deleted, nonce, ciphertext) =
                row.map_err(|e| VaultError::Storage(format!("export row error: {e}")))?;
            let id = Uuid::parse_str(&id_str)
                .map_err(|e| VaultError::Storage(format!("invalid uuid '{id_str}': {e}")))?;
            let updated_at = DateTime::from_timestamp(updated_ts, 0).unwrap_or_else(Utc::now);
            envelopes.push(VaultEnvelope {
                id,
                item_type,
                revision,
                updated_at,
                deleted,
                nonce,
                ciphertext,
            });
        }
        Ok(envelopes)
    }

    /// Applies incoming encrypted envelopes using deterministic LWW conflict resolution
    /// (`revision` first, then `updated_at`).
    pub fn import_envelopes(&self, incoming: &[VaultEnvelope]) -> Result<VaultImportReport> {
        let mut conn = self.conn.lock().expect("sqlite mutex poisoned");
        let tx = conn
            .transaction()
            .map_err(|e| VaultError::Storage(format!("failed starting import tx: {e}")))?;

        let mut report = VaultImportReport::default();

        for env in incoming {
            let existing: Option<(u64, i64)> = tx
                .query_row(
                    "SELECT revision, updated_at FROM vault_items WHERE id = ?1",
                    params![env.id.to_string()],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| VaultError::Storage(format!("import lookup failed: {e}")))?;

            let incoming_ts = env.updated_at.timestamp();
            let should_apply = match existing {
                None => true,
                Some((local_rev, local_ts)) => {
                    env.revision > local_rev
                        || (env.revision == local_rev && incoming_ts > local_ts)
                }
            };

            if should_apply {
                tx.execute(
                    "INSERT INTO vault_items (id, item_type, revision, updated_at, deleted, nonce, ciphertext)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                     ON CONFLICT(id) DO UPDATE SET
                         item_type = excluded.item_type,
                         revision = excluded.revision,
                         updated_at = excluded.updated_at,
                         deleted = excluded.deleted,
                         nonce = excluded.nonce,
                         ciphertext = excluded.ciphertext",
                    params![
                        env.id.to_string(),
                        env.item_type,
                        env.revision,
                        incoming_ts,
                        i64::from(env.deleted),
                        env.nonce.as_slice(),
                        env.ciphertext.as_slice(),
                    ],
                )
                .map_err(|e| VaultError::Storage(format!("import upsert failed: {e}")))?;
                report.applied += 1;
            } else {
                report.skipped += 1;
            }
        }

        tx.commit()
            .map_err(|e| VaultError::Storage(format!("failed committing import tx: {e}")))?;
        Ok(report)
    }

    fn active_dek(&self) -> Result<VaultKey> {
        self.dek
            .read()
            .expect("dek rwlock poisoned")
            .clone()
            .ok_or_else(|| VaultError::Locked {
                provider: "Local Vault".into(),
            })
    }

    fn read_meta(&self) -> Result<Option<VaultMetaRow>> {
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let row = conn
            .query_row(
                "SELECT vault_id, kdf_salt, kdf_memory_kib, kdf_iterations, kdf_parallelism,
                        wrapped_dek_nonce, wrapped_dek_ciphertext, schema_version
                 FROM vault_meta WHERE id = 1",
                [],
                |r| {
                    let nonce_vec: Vec<u8> = r.get(5)?;
                    let ciphertext: Vec<u8> = r.get(6)?;
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, u32>(2)?,
                        r.get::<_, u32>(3)?,
                        r.get::<_, u32>(4)?,
                        nonce_vec,
                        ciphertext,
                        r.get::<_, u32>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(|e| VaultError::Storage(format!("failed reading vault_meta: {e}")))?;

        let Some((vault_id, kdf_salt, mem, iter, par, nonce_vec, ciphertext, schema_version)) = row
        else {
            return Ok(None);
        };

        if nonce_vec.len() != NONCE_LEN {
            return Err(VaultError::Crypto(
                "corrupt wrapped DEK nonce length".into(),
            ));
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&nonce_vec);

        Ok(Some(VaultMetaRow {
            vault_id,
            kdf_salt,
            kdf_params: KdfParams {
                memory_kib: mem,
                iterations: iter,
                parallelism: par,
            },
            wrapped_dek: EncryptedBlob { nonce, ciphertext },
            schema_version,
        }))
    }

    fn upsert_entity<T: Serialize>(&self, item_type: &str, id: Uuid, value: &T) -> Result<()> {
        let dek = self.active_dek()?;
        let plaintext = serde_json::to_vec(value)
            .map_err(|e| VaultError::InvalidPayload(format!("serialize failed: {e}")))?;
        let blob = encrypt_record(&dek, id, item_type, CURRENT_SCHEMA_VERSION, &plaintext)?;
        let now = Utc::now().timestamp();

        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "INSERT INTO vault_items (id, item_type, revision, updated_at, deleted, nonce, ciphertext)
             VALUES (?1, ?2, 1, ?3, 0, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                 item_type = excluded.item_type,
                 revision = vault_items.revision + 1,
                 updated_at = excluded.updated_at,
                 deleted = 0,
                 nonce = excluded.nonce,
                 ciphertext = excluded.ciphertext",
            params![
                id.to_string(),
                item_type,
                now,
                blob.nonce.as_slice(),
                blob.ciphertext.as_slice(),
            ],
        )
        .map_err(|e| VaultError::Storage(format!("failed writing vault item: {e}")))?;
        Ok(())
    }

    fn soft_delete_entity(&self, item_type: &str, id: Uuid) -> Result<()> {
        let _dek = self.active_dek()?;
        let now = Utc::now().timestamp();
        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        conn.execute(
            "UPDATE vault_items
             SET deleted = 1, revision = revision + 1, updated_at = ?1, ciphertext = X''
             WHERE id = ?2 AND item_type = ?3",
            params![now, id.to_string(), item_type],
        )
        .map_err(|e| VaultError::Storage(format!("failed deleting vault item: {e}")))?;
        Ok(())
    }

    fn get_entity<T: for<'de> Deserialize<'de>>(
        &self,
        item_type: &str,
        id: Uuid,
    ) -> Result<Option<T>> {
        let dek = self.active_dek()?;
        let schema_version = self
            .read_meta()?
            .map_or(CURRENT_SCHEMA_VERSION, |m| m.schema_version);

        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let row = conn
            .query_row(
                "SELECT nonce, ciphertext FROM vault_items
                 WHERE id = ?1 AND item_type = ?2 AND deleted = 0",
                params![id.to_string(), item_type],
                |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
            )
            .optional()
            .map_err(|e| VaultError::Storage(format!("failed reading vault item: {e}")))?;

        let Some((nonce_vec, ciphertext)) = row else {
            return Ok(None);
        };
        let blob = blob_from_db(nonce_vec, ciphertext)?;
        let plaintext = decrypt_record(&dek, id, item_type, schema_version, &blob)?;
        let decoded = serde_json::from_slice(&plaintext)
            .map_err(|e| VaultError::InvalidPayload(format!("deserialize failed: {e}")))?;
        Ok(Some(decoded))
    }

    fn list_entities<T: for<'de> Deserialize<'de>>(&self, item_type: &str) -> Result<Vec<T>> {
        let dek = self.active_dek()?;
        let schema_version = self
            .read_meta()?
            .map_or(CURRENT_SCHEMA_VERSION, |m| m.schema_version);

        let conn = self.conn.lock().expect("sqlite mutex poisoned");
        let mut stmt = conn
            .prepare(
                "SELECT id, nonce, ciphertext FROM vault_items
                 WHERE item_type = ?1 AND deleted = 0
                 ORDER BY updated_at DESC",
            )
            .map_err(|e| VaultError::Storage(format!("failed preparing list query: {e}")))?;

        let rows = stmt
            .query_map(params![item_type], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })
            .map_err(|e| VaultError::Storage(format!("failed querying vault items: {e}")))?;

        let mut items = Vec::new();
        for row in rows {
            let (id_str, nonce_vec, ciphertext) =
                row.map_err(|e| VaultError::Storage(format!("row read error: {e}")))?;
            let id = Uuid::parse_str(&id_str)
                .map_err(|e| VaultError::Storage(format!("invalid uuid '{id_str}': {e}")))?;
            let blob = blob_from_db(nonce_vec, ciphertext)?;
            let plaintext = decrypt_record(&dek, id, item_type, schema_version, &blob)?;
            let decoded: T = serde_json::from_slice(&plaintext)
                .map_err(|e| VaultError::InvalidPayload(format!("deserialize failed: {e}")))?;
            items.push(decoded);
        }

        Ok(items)
    }
}

fn blob_from_db(nonce_vec: Vec<u8>, ciphertext: Vec<u8>) -> Result<EncryptedBlob> {
    if nonce_vec.len() != NONCE_LEN {
        return Err(VaultError::Crypto("invalid stored nonce length".into()));
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&nonce_vec);
    Ok(EncryptedBlob { nonce, ciphertext })
}

fn init_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA foreign_keys = ON;

         CREATE TABLE IF NOT EXISTS vault_meta (
             id INTEGER PRIMARY KEY CHECK (id = 1),
             vault_id TEXT NOT NULL,
             kdf_salt BLOB NOT NULL,
             kdf_memory_kib INTEGER NOT NULL,
             kdf_iterations INTEGER NOT NULL,
             kdf_parallelism INTEGER NOT NULL,
             wrapped_dek_nonce BLOB NOT NULL,
             wrapped_dek_ciphertext BLOB NOT NULL,
             schema_version INTEGER NOT NULL
         );

         CREATE TABLE IF NOT EXISTS vault_items (
             id TEXT PRIMARY KEY,
             item_type TEXT NOT NULL,
             revision INTEGER NOT NULL DEFAULT 1,
             updated_at INTEGER NOT NULL,
             deleted INTEGER NOT NULL DEFAULT 0,
             nonce BLOB NOT NULL,
             ciphertext BLOB NOT NULL
         );

         CREATE INDEX IF NOT EXISTS idx_vault_items_type_deleted
             ON vault_items (item_type, deleted);",
    )
    .map_err(|e| VaultError::Storage(format!("failed initializing vault schema: {e}")))
}

#[async_trait]
impl VaultProvider for LocalVault {
    fn id(&self) -> Uuid {
        LOCAL_VAULT_PROVIDER_ID
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::LocalVault
    }

    fn display_name(&self) -> &str {
        "Local Encrypted Vault"
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            read_secrets: true,
            write_secrets: true,
            list_secrets: true,
            ssh_cert_signing: false,
            dynamic_otp: false,
        }
    }

    async fn auth_status(&self) -> AuthStatus {
        match self.status() {
            Ok(LocalVaultStatus::Unlocked { .. }) => AuthStatus::Authenticated { expires_at: None },
            Ok(LocalVaultStatus::Uninitialized) => AuthStatus::RequiresAuth {
                reason: "vault not initialized".into(),
            },
            Ok(LocalVaultStatus::Locked { .. }) | Err(_) => AuthStatus::Locked,
        }
    }

    async fn authenticate(&self, input: AuthInput) -> Result<AuthStatus> {
        match input {
            AuthInput::MasterPassword { password } => {
                if matches!(self.status()?, LocalVaultStatus::Uninitialized) {
                    self.initialize(&password, false)?;
                } else {
                    self.unlock(&password, false)?;
                }
                Ok(AuthStatus::Authenticated { expires_at: None })
            }
            _ => Err(VaultError::AuthFailed {
                provider: self.display_name().into(),
                reason: "Local Vault expects a master password".into(),
            }),
        }
    }

    async fn lock(&self) -> Result<()> {
        self.lock_sync();
        Ok(())
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let status = self.status()?;
        Ok(HealthReport {
            healthy: matches!(status, LocalVaultStatus::Unlocked { .. }),
            latency_ms: 0,
            message: format!("{status:?}"),
        })
    }

    fn as_secret_store(&self) -> Option<&dyn SecretStore> {
        Some(self)
    }
}

#[async_trait]
impl SecretStore for LocalVault {
    async fn get_secret(&self, reference: &SecretRef) -> Result<ResolvedSecret> {
        let id = Uuid::parse_str(&reference.path).map_err(|_| VaultError::SecretNotFound {
            path: reference.path.clone(),
        })?;
        let cred = self
            .get_credential(id)?
            .ok_or_else(|| VaultError::SecretNotFound {
                path: reference.path.clone(),
            })?;

        Ok(match cred.kind {
            StoredCredentialKind::Password { password } => {
                ResolvedSecret::password(cred.username, password)
            }
            StoredCredentialKind::PrivateKey {
                private_key_pem,
                passphrase,
            } => ResolvedSecret::private_key(
                cred.username,
                private_key_pem,
                passphrase.map(SecretString::from),
            ),
        })
    }

    async fn list_entries(&self, filter: &ListFilter) -> Result<Vec<SecretEntrySummary>> {
        let creds = self.list_credentials()?;
        let query = filter.query.as_deref().map(str::to_ascii_lowercase);
        Ok(creds
            .into_iter()
            .filter(|c| {
                query
                    .as_ref()
                    .is_none_or(|q| c.name.to_ascii_lowercase().contains(q))
            })
            .map(|c| SecretEntrySummary {
                path: c.id.to_string(),
                display_name: c.name,
                mount: Some("local".into()),
                kind: if c.kind == "private_key" {
                    SecretEntryKind::SshKey
                } else {
                    SecretEntryKind::Login
                },
                updated_at: Some(c.updated_at),
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use secrecy::ExposeSecret;
    use tempfile::tempdir;
    use termish_core::{JumpChain, JumpChainSetting, JumpHop};

    use super::*;
    use crate::keychain::InMemoryKeychainStore;
    use crate::registry::ProviderRegistry;
    use crate::secret::SecretPayload;

    #[test]
    fn initializes_encrypts_persists_locks_and_rotates_password() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("vault.db");
        let keychain = Arc::new(InMemoryKeychainStore::default());

        let vault =
            LocalVault::open_with_options(&db_path, KdfParams::fast_for_tests(), keychain.clone())
                .unwrap();
        assert_eq!(vault.status().unwrap(), LocalVaultStatus::Uninitialized);

        let pw1 = SecretString::from("my-master-password-1");
        vault.initialize(&pw1, true).unwrap();
        assert!(matches!(
            vault.status().unwrap(),
            LocalVaultStatus::Unlocked { .. }
        ));

        let bastion = Host::new("dmz-bastion", "bastion.example.com");
        let mut group = HostGroup::new("Prod VPC");
        group.default_jump_chain = Some(JumpChain::new(vec![JumpHop::HostRef {
            host_id: bastion.id,
        }]));

        let mut db_host = Host::new("prod-db", "10.0.12.40");
        db_host.group_id = Some(group.id);
        db_host.jump_chain = JumpChainSetting::InheritFromGroup;

        vault.upsert_group(&group).unwrap();
        vault.upsert_host(&bastion).unwrap();
        vault.upsert_host(&db_host).unwrap();

        assert_eq!(vault.list_groups().unwrap().len(), 1);
        assert_eq!(vault.list_hosts().unwrap().len(), 2);

        // Lock vault -> reads must fail
        vault.lock_sync();
        assert!(matches!(
            vault.status().unwrap(),
            LocalVaultStatus::Locked {
                has_keychain_unlock: true
            }
        ));
        assert!(matches!(vault.list_hosts(), Err(VaultError::Locked { .. })));

        // Reopen from disk -> wrong password rejected, keychain unlock works
        drop(vault);
        let reopened =
            LocalVault::open_with_options(&db_path, KdfParams::fast_for_tests(), keychain.clone())
                .unwrap();
        assert!(matches!(
            reopened.unlock(&SecretString::from("wrong"), false),
            Err(VaultError::AuthFailed { .. })
        ));
        reopened.unlock_with_keychain().unwrap();
        assert_eq!(reopened.list_hosts().unwrap().len(), 2);

        // Rotate master password
        let pw2 = SecretString::from("rotated-master-password-2");
        reopened.change_master_password(&pw1, &pw2).unwrap();
        reopened.lock_sync();
        assert!(reopened.unlock(&pw1, false).is_err());
        reopened.unlock(&pw2, false).unwrap();

        // Soft delete removes host from active listing
        reopened.delete_host(db_host.id).unwrap();
        assert_eq!(reopened.list_hosts().unwrap().len(), 1);
    }

    #[test]
    fn detects_direct_sqlite_ciphertext_tampering() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("tamper.db");
        let keychain = Arc::new(InMemoryKeychainStore::default());

        let vault =
            LocalVault::open_with_options(&db_path, KdfParams::fast_for_tests(), keychain).unwrap();
        vault.initialize(&SecretString::from("pw"), false).unwrap();

        let host = Host::new("app-1", "10.0.0.10");
        vault.upsert_host(&host).unwrap();

        // Directly tamper with stored ciphertext byte in SQLite
        let raw_conn = Connection::open(&db_path).unwrap();
        let mut ct: Vec<u8> = raw_conn
            .query_row(
                "SELECT ciphertext FROM vault_items WHERE id = ?1",
                params![host.id.to_string()],
                |r| r.get(0),
            )
            .unwrap();
        ct[0] ^= 0xFF;
        raw_conn
            .execute(
                "UPDATE vault_items SET ciphertext = ?1 WHERE id = ?2",
                params![ct, host.id.to_string()],
            )
            .unwrap();
        drop(raw_conn);

        assert!(matches!(
            vault.get_host(host.id),
            Err(VaultError::Crypto(_))
        ));
    }

    #[tokio::test]
    async fn local_vault_integrates_with_provider_registry_and_purges_on_lock_all() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("registry.db");
        let keychain = Arc::new(InMemoryKeychainStore::default());

        let vault = Arc::new(
            LocalVault::open_with_options(&db_path, KdfParams::fast_for_tests(), keychain).unwrap(),
        );
        vault
            .initialize(&SecretString::from("master"), false)
            .unwrap();

        let now = Utc::now();
        let cred = StoredCredential {
            id: Uuid::new_v4(),
            name: "prod-ssh-pass".into(),
            username: Some("deploy".into()),
            kind: StoredCredentialKind::Password {
                password: "ultra-secret-password".into(),
            },
            created_at: now,
            updated_at: now,
        };
        vault.upsert_credential(&cred).unwrap();

        let registry = ProviderRegistry::new(Duration::from_secs(60));
        registry.register(vault.clone());

        let resolved = registry
            .resolve_secret(
                LOCAL_VAULT_PROVIDER_ID,
                &SecretRef::new(cred.id.to_string()),
            )
            .await
            .unwrap();
        match resolved.payload {
            SecretPayload::Password { username, password } => {
                assert_eq!(username.as_deref(), Some("deploy"));
                assert_eq!(password.expose_secret(), "ultra-secret-password");
            }
            _ => panic!("expected password payload"),
        }

        registry.lock_all().await.unwrap();
        assert_eq!(registry.cached_secret_count(), 0);
        assert!(matches!(
            vault.status().unwrap(),
            LocalVaultStatus::Locked { .. }
        ));
    }
}

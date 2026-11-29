pub mod crypto;

use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::Client;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use termish_core::{ProviderKind, SecretRef};
use termish_vault::{
    AuthInput, AuthStatus, HealthReport, ListFilter, ProviderCapabilities, ResolvedSecret, Result,
    SecretEntryKind, SecretEntrySummary, SecretStore, VaultError, VaultProvider,
};
use tokio::process::Command;
use tokio::sync::RwLock;
use uuid::Uuid;

use crate::crypto::{
    BitwardenKdf, SymmetricKey, decrypt_protected_symmetric_key, decrypt_string, derive_master_key,
    derive_master_password_hash, stretch_master_key,
};

/// Bitwarden server endpoint (official US/EU Cloud or self-hosted Vaultwarden/Bitwarden).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "region", rename_all = "snake_case")]
pub enum BitwardenServer {
    UsCloud,
    EuCloud,
    SelfHosted { base_url: String },
}

impl BitwardenServer {
    pub fn identity_url(&self) -> String {
        match self {
            Self::UsCloud => "https://identity.bitwarden.com".into(),
            Self::EuCloud => "https://identity.bitwarden.eu".into(),
            Self::SelfHosted { base_url } => {
                format!("{}/identity", base_url.trim_end_matches('/'))
            }
        }
    }

    pub fn api_url(&self) -> String {
        match self {
            Self::UsCloud => "https://api.bitwarden.com".into(),
            Self::EuCloud => "https://api.bitwarden.eu".into(),
            Self::SelfHosted { base_url } => format!("{}/api", base_url.trim_end_matches('/')),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum BitwardenConnectionMode {
    /// Direct native Rust API + client-side decryption (supports Bitwarden Cloud & Vaultwarden).
    NativeApi {
        server: BitwardenServer,
        email: String,
    },
    /// Delegates to a local `bw` CLI session and/or Bitwarden Desktop's SSH Agent socket.
    LocalBridge {
        bw_cli_path: Option<PathBuf>,
        ssh_agent_socket: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BitwardenConfig {
    pub id: Uuid,
    pub display_name: String,
    pub mode: BitwardenConnectionMode,
}

impl BitwardenConfig {
    pub fn new_native(
        display_name: impl Into<String>,
        server: BitwardenServer,
        email: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::new_v4(),
            display_name: display_name.into(),
            mode: BitwardenConnectionMode::NativeApi {
                server,
                email: email.into(),
            },
        }
    }

    pub fn new_local_bridge(display_name: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            display_name: display_name.into(),
            mode: BitwardenConnectionMode::LocalBridge {
                bw_cli_path: None,
                ssh_agent_socket: default_bitwarden_ssh_agent_socket(),
            },
        }
    }
}

/// Returns the conventional Bitwarden Desktop SSH Agent socket path for the current OS.
pub fn default_bitwarden_ssh_agent_socket() -> Option<PathBuf> {
    let home = std::env::var_os("HOME").map(PathBuf::from)?;
    Some(home.join(".bitwarden-ssh-agent.sock"))
}

#[derive(Debug, Clone, Deserialize)]
struct PreloginResponse {
    #[serde(rename = "kdf")]
    kdf_type: u8,
    #[serde(rename = "kdfIterations")]
    kdf_iterations: u32,
    #[serde(rename = "kdfMemory")]
    kdf_memory: Option<u32>,
    #[serde(rename = "kdfParallelism")]
    kdf_parallelism: Option<u32>,
}

#[derive(Debug, Clone, Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(rename = "Key")]
    key: String,
}

#[derive(Debug, Clone, Deserialize)]
struct RawSyncCipher {
    #[serde(alias = "Id", alias = "id")]
    id: String,
    #[serde(alias = "Type", alias = "type")]
    item_type: u8,
    #[serde(alias = "Name", alias = "name")]
    name: String,
    #[serde(alias = "FolderId", alias = "folderId")]
    folder_id: Option<String>,
    #[serde(alias = "DeletedDate", alias = "deletedDate")]
    deleted_date: Option<String>,
    #[serde(alias = "Login", alias = "login")]
    login: Option<RawLogin>,
    #[serde(alias = "SshKey", alias = "sshKey")]
    ssh_key: Option<RawSshKey>,
    #[serde(alias = "Notes", alias = "notes")]
    notes: Option<String>,
    #[serde(default, alias = "Fields", alias = "fields")]
    fields: Vec<RawCustomField>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawLogin {
    #[serde(alias = "Username", alias = "username")]
    username: Option<String>,
    #[serde(alias = "Password", alias = "password")]
    password: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawSshKey {
    #[serde(alias = "PrivateKey", alias = "privateKey")]
    private_key: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawCustomField {
    #[serde(alias = "Name", alias = "name")]
    name: Option<String>,
    #[serde(alias = "Value", alias = "value")]
    value: Option<String>,
}

enum ActiveSession {
    Native {
        _access_token: SecretString,
        user_key: SymmetricKey,
        ciphers: Vec<RawSyncCipher>,
    },
    LocalCli {
        session_key: SecretString,
    },
}

/// Bitwarden / Vaultwarden provider supporting Password Manager items (SSH Key, Login, Note)
/// via native client-side decryption OR local `bw` CLI / SSH Agent bridge.
pub struct BitwardenProvider {
    config: BitwardenConfig,
    http: Client,
    session: RwLock<Option<ActiveSession>>,
}

impl BitwardenProvider {
    pub fn new(config: BitwardenConfig) -> Result<Self> {
        let http = Client::builder()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| VaultError::Backend(format!("failed building HTTP client: {e}")))?;

        Ok(Self {
            config,
            http,
            session: RwLock::new(None),
        })
    }

    pub fn config(&self) -> &BitwardenConfig {
        &self.config
    }

    async fn authenticate_native(
        &self,
        server: &BitwardenServer,
        email: &str,
        password: SecretString,
        totp: Option<String>,
    ) -> Result<AuthStatus> {
        // 1. Prelogin to fetch account KDF settings
        let prelogin_url = format!("{}/accounts/prelogin", server.api_url());
        let prelogin_resp = self
            .http
            .post(&prelogin_url)
            .json(&serde_json::json!({ "email": email }))
            .send()
            .await
            .map_err(|e| VaultError::Backend(format!("Bitwarden prelogin failed: {e}")))?;

        if !prelogin_resp.status().is_success() {
            return Err(VaultError::AuthFailed {
                provider: self.config.display_name.clone(),
                reason: format!("prelogin failed ({})", prelogin_resp.status()),
            });
        }

        let prelogin: PreloginResponse = prelogin_resp
            .json()
            .await
            .map_err(|e| VaultError::InvalidPayload(format!("invalid prelogin JSON: {e}")))?;

        let kdf = match prelogin.kdf_type {
            0 => BitwardenKdf::Pbkdf2Sha256 {
                iterations: prelogin.kdf_iterations,
            },
            1 => BitwardenKdf::Argon2id {
                iterations: prelogin.kdf_iterations,
                memory_mb: prelogin.kdf_memory.unwrap_or(64),
                parallelism: prelogin.kdf_parallelism.unwrap_or(4),
            },
            other => {
                return Err(VaultError::Crypto(format!(
                    "unsupported Bitwarden KDF type {other}"
                )));
            }
        };

        // 2. Derive Master Key, Master Password Hash, and Stretched Key locally
        let master_key = derive_master_key(email, &password, kdf)?;
        let password_hash = derive_master_password_hash(&master_key, &password);
        let stretched_key = stretch_master_key(&master_key)?;

        // 3. Authenticate against Identity endpoint
        let token_url = format!("{}/connect/token", server.identity_url());
        let mut form: Vec<(&str, String)> = vec![
            ("grant_type", "password".into()),
            ("username", email.to_owned()),
            ("password", password_hash),
            ("scope", "api offline_access".into()),
            ("client_id", "cli".into()),
            ("deviceType", "21".into()),
            ("deviceIdentifier", self.config.id.to_string()),
            ("deviceName", "termish".into()),
        ];
        if let Some(code) = totp.filter(|c| !c.trim().is_empty()) {
            form.push(("twoFactorToken", code));
            form.push(("twoFactorProvider", "0".into()));
            form.push(("twoFactorRemember", "0".into()));
        }

        let token_resp = self
            .http
            .post(&token_url)
            .form(&form)
            .send()
            .await
            .map_err(|e| VaultError::Backend(format!("Bitwarden token request failed: {e}")))?;

        if !token_resp.status().is_success() {
            return Err(VaultError::AuthFailed {
                provider: self.config.display_name.clone(),
                reason: format!("Bitwarden login rejected ({})", token_resp.status()),
            });
        }

        let token_data: TokenResponse = token_resp
            .json()
            .await
            .map_err(|e| VaultError::InvalidPayload(format!("invalid token JSON: {e}")))?;

        let user_key = decrypt_protected_symmetric_key(&token_data.key, &stretched_key)?;

        // 4. Sync encrypted ciphers into RAM (decrypted on-demand only)
        let sync_url = format!("{}/sync", server.api_url());
        let sync_resp = self
            .http
            .get(&sync_url)
            .bearer_auth(&token_data.access_token)
            .send()
            .await
            .map_err(|e| VaultError::Backend(format!("Bitwarden sync failed: {e}")))?;

        if !sync_resp.status().is_success() {
            return Err(VaultError::Backend(format!(
                "Bitwarden sync returned HTTP {}",
                sync_resp.status()
            )));
        }

        let sync_json: Value = sync_resp
            .json()
            .await
            .map_err(|e| VaultError::InvalidPayload(format!("invalid sync JSON: {e}")))?;
        let ciphers_val = sync_json
            .get("ciphers")
            .or_else(|| sync_json.get("Ciphers"))
            .cloned()
            .unwrap_or(Value::Array(Vec::new()));
        let ciphers: Vec<RawSyncCipher> = serde_json::from_value(ciphers_val).map_err(|e| {
            VaultError::InvalidPayload(format!("failed parsing Bitwarden ciphers: {e}"))
        })?;

        *self.session.write().await = Some(ActiveSession::Native {
            _access_token: SecretString::from(token_data.access_token),
            user_key,
            ciphers,
        });

        Ok(AuthStatus::Authenticated { expires_at: None })
    }

    fn bw_binary(&self) -> PathBuf {
        match &self.config.mode {
            BitwardenConnectionMode::LocalBridge {
                bw_cli_path: Some(path),
                ..
            } => path.clone(),
            _ => PathBuf::from("bw"),
        }
    }
}

/// Parses decrypted JSON output from `bw list items` into `SecretEntrySummary` entries.
pub fn parse_bw_cli_items_json(raw_json: &str) -> Result<Vec<SecretEntrySummary>> {
    let items: Vec<Value> = serde_json::from_str(raw_json)
        .map_err(|e| VaultError::InvalidPayload(format!("invalid bw CLI JSON: {e}")))?;

    Ok(items
        .into_iter()
        .filter_map(|item| {
            let id = item.get("id")?.as_str()?.to_owned();
            let name = item.get("name")?.as_str()?.to_owned();
            let item_type = item.get("type")?.as_u64()?;
            let kind = match item_type {
                5 => SecretEntryKind::SshKey,
                1 => SecretEntryKind::Login,
                2 => SecretEntryKind::Note,
                _ => return None,
            };
            Some(SecretEntrySummary {
                path: id,
                display_name: name,
                mount: item
                    .get("folderId")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned),
                kind,
                updated_at: None,
            })
        })
        .collect())
}

/// Extracts an SSH `ResolvedSecret` from a decrypted `bw get item` JSON payload.
pub fn parse_bw_cli_secret_json(raw_json: &str) -> Result<ResolvedSecret> {
    let item: Value = serde_json::from_str(raw_json)
        .map_err(|e| VaultError::InvalidPayload(format!("invalid bw item JSON: {e}")))?;
    let item_type = item.get("type").and_then(Value::as_u64).unwrap_or(0);

    let custom_field = |name: &str| -> Option<String> {
        item.get("fields")?
            .as_array()?
            .iter()
            .find(|f| {
                f.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| n.eq_ignore_ascii_case(name))
            })
            .and_then(|f| f.get("value"))
            .and_then(Value::as_str)
            .map(ToOwned::to_owned)
    };

    if item_type == 5
        && let Some(private_key) = item
            .get("sshKey")
            .and_then(|k| k.get("privateKey"))
            .and_then(Value::as_str)
    {
        return Ok(ResolvedSecret::private_key(
            custom_field("username"),
            private_key.to_owned(),
            custom_field("passphrase").map(SecretString::from),
        ));
    }

    if item_type == 1
        && let Some(login) = item.get("login")
    {
        let username = login
            .get("username")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned);
        if let Some(pem) = custom_field("private_key") {
            return Ok(ResolvedSecret::private_key(
                username,
                pem,
                custom_field("passphrase").map(SecretString::from),
            ));
        }
        if let Some(password) = login.get("password").and_then(Value::as_str) {
            return Ok(ResolvedSecret::password(username, password.to_owned()));
        }
    }

    if let Some(notes) = item.get("notes").and_then(Value::as_str)
        && !notes.trim().is_empty()
    {
        if notes.contains("PRIVATE KEY") {
            return Ok(ResolvedSecret::private_key(
                custom_field("username"),
                notes.to_owned(),
                custom_field("passphrase").map(SecretString::from),
            ));
        }
        return Ok(ResolvedSecret::password(
            custom_field("username"),
            notes.to_owned(),
        ));
    }

    Err(VaultError::InvalidPayload(
        "Bitwarden item does not contain an SSH key, password, or note".into(),
    ))
}

fn decrypt_native_cipher(cipher: &RawSyncCipher, key: &SymmetricKey) -> Result<ResolvedSecret> {
    let mut custom_fields: Vec<(String, String)> = Vec::new();
    for field in &cipher.fields {
        if let (Some(n), Some(v)) = (&field.name, &field.value)
            && let (Ok(dn), Ok(dv)) = (decrypt_string(n, key), decrypt_string(v, key))
        {
            custom_fields.push((dn.to_string(), dv.to_string()));
        }
    }
    let find_custom = |target: &str| -> Option<String> {
        custom_fields
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(target))
            .map(|(_, v)| v.clone())
    };

    // Bitwarden Item Type 5 = Native SSH Key
    if cipher.item_type == 5
        && let Some(ssh) = &cipher.ssh_key
        && let Some(enc_pk) = &ssh.private_key
    {
        let pem = decrypt_string(enc_pk, key)?;
        return Ok(ResolvedSecret::private_key(
            find_custom("username"),
            pem.to_string(),
            find_custom("passphrase").map(SecretString::from),
        ));
    }

    // Bitwarden Item Type 1 = Login
    if cipher.item_type == 1
        && let Some(login) = &cipher.login
    {
        let username = login
            .username
            .as_deref()
            .and_then(|u| decrypt_string(u, key).ok())
            .map(|s| s.to_string());
        if let Some(pem) = find_custom("private_key") {
            return Ok(ResolvedSecret::private_key(
                username,
                pem,
                find_custom("passphrase").map(SecretString::from),
            ));
        }
        if let Some(enc_pw) = &login.password {
            let pw = decrypt_string(enc_pw, key)?;
            return Ok(ResolvedSecret::password(username, pw.to_string()));
        }
    }

    // Bitwarden Item Type 2 = Secure Note
    if let Some(enc_notes) = &cipher.notes {
        let notes = decrypt_string(enc_notes, key)?;
        if notes.contains("PRIVATE KEY") {
            return Ok(ResolvedSecret::private_key(
                find_custom("username"),
                notes.to_string(),
                find_custom("passphrase").map(SecretString::from),
            ));
        }
        return Ok(ResolvedSecret::password(
            find_custom("username"),
            notes.to_string(),
        ));
    }

    Err(VaultError::InvalidPayload(
        "Bitwarden cipher did not contain SSH key, login password, or note".into(),
    ))
}

#[async_trait]
impl VaultProvider for BitwardenProvider {
    fn id(&self) -> Uuid {
        self.config.id
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::Bitwarden
    }

    fn display_name(&self) -> &str {
        &self.config.display_name
    }

    fn capabilities(&self) -> ProviderCapabilities {
        ProviderCapabilities {
            read_secrets: true,
            write_secrets: false,
            list_secrets: true,
            ssh_cert_signing: false,
            dynamic_otp: false,
        }
    }

    async fn auth_status(&self) -> AuthStatus {
        if self.session.read().await.is_some() {
            AuthStatus::Authenticated { expires_at: None }
        } else {
            AuthStatus::Locked
        }
    }

    async fn authenticate(&self, input: AuthInput) -> Result<AuthStatus> {
        match (&self.config.mode, input) {
            (
                BitwardenConnectionMode::NativeApi { server, email },
                AuthInput::Userpass {
                    username,
                    password,
                    totp,
                },
            ) => {
                let effective_email = if username.trim().is_empty() {
                    email.as_str()
                } else {
                    username.as_str()
                };
                self.authenticate_native(server, effective_email, password, totp)
                    .await
            }
            (
                BitwardenConnectionMode::NativeApi { server, email },
                AuthInput::MasterPassword { password },
            ) => {
                self.authenticate_native(server, email, password, None)
                    .await
            }
            (BitwardenConnectionMode::LocalBridge { .. }, AuthInput::Token { token }) => {
                *self.session.write().await = Some(ActiveSession::LocalCli { session_key: token });
                Ok(AuthStatus::Authenticated { expires_at: None })
            }
            _ => Err(VaultError::AuthFailed {
                provider: self.config.display_name.clone(),
                reason: "invalid authentication input for configured Bitwarden mode".into(),
            }),
        }
    }

    async fn lock(&self) -> Result<()> {
        *self.session.write().await = None;
        Ok(())
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let start = Instant::now();
        match &self.config.mode {
            BitwardenConnectionMode::NativeApi { server, .. } => {
                let url = format!("{}/alive", server.api_url());
                let ok = self
                    .http
                    .get(&url)
                    .send()
                    .await
                    .is_ok_and(|r| r.status().is_success() || r.status().as_u16() == 404);
                Ok(HealthReport {
                    healthy: ok,
                    latency_ms: start.elapsed().as_millis() as u64,
                    message: if ok {
                        "Bitwarden server reachable".into()
                    } else {
                        "Bitwarden server unreachable".into()
                    },
                })
            }
            BitwardenConnectionMode::LocalBridge {
                ssh_agent_socket, ..
            } => {
                let agent_exists = ssh_agent_socket.as_ref().is_some_and(|p| p.exists());
                Ok(HealthReport {
                    healthy: self.session.read().await.is_some() || agent_exists,
                    latency_ms: start.elapsed().as_millis() as u64,
                    message: if agent_exists {
                        "Bitwarden SSH agent socket detected".into()
                    } else {
                        "Local bw CLI bridge configured".into()
                    },
                })
            }
        }
    }

    fn as_secret_store(&self) -> Option<&dyn SecretStore> {
        Some(self)
    }
}

#[async_trait]
impl SecretStore for BitwardenProvider {
    async fn get_secret(&self, reference: &SecretRef) -> Result<ResolvedSecret> {
        let guard = self.session.read().await;
        match guard.as_ref() {
            None => Err(VaultError::Locked {
                provider: self.config.display_name.clone(),
            }),
            Some(ActiveSession::Native {
                user_key, ciphers, ..
            }) => {
                let cipher = ciphers
                    .iter()
                    .find(|c| c.deleted_date.is_none() && c.id == reference.path)
                    .ok_or_else(|| VaultError::SecretNotFound {
                        path: reference.path.clone(),
                    })?;
                decrypt_native_cipher(cipher, user_key)
            }
            Some(ActiveSession::LocalCli { session_key }) => {
                let output = Command::new(self.bw_binary())
                    .args(["get", "item", &reference.path, "--session"])
                    .arg(session_key.expose_secret())
                    .output()
                    .await
                    .map_err(|e| VaultError::Backend(format!("failed running bw CLI: {e}")))?;

                if !output.status.success() {
                    return Err(VaultError::Backend(format!(
                        "bw get item failed: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
                let stdout = String::from_utf8_lossy(&output.stdout);
                parse_bw_cli_secret_json(&stdout)
            }
        }
    }

    async fn list_entries(&self, filter: &ListFilter) -> Result<Vec<SecretEntrySummary>> {
        let guard = self.session.read().await;
        let query = filter.query.as_deref().map(str::to_ascii_lowercase);

        match guard.as_ref() {
            None => Err(VaultError::Locked {
                provider: self.config.display_name.clone(),
            }),
            Some(ActiveSession::Native {
                user_key, ciphers, ..
            }) => {
                let mut results = Vec::new();
                for cipher in ciphers {
                    if cipher.deleted_date.is_some() {
                        continue;
                    }
                    let kind = match cipher.item_type {
                        5 => SecretEntryKind::SshKey,
                        1 => SecretEntryKind::Login,
                        2 => SecretEntryKind::Note,
                        _ => continue,
                    };
                    let Ok(name) = decrypt_string(&cipher.name, user_key) else {
                        continue;
                    };
                    if let Some(q) = &query
                        && !name.to_ascii_lowercase().contains(q)
                    {
                        continue;
                    }
                    results.push(SecretEntrySummary {
                        path: cipher.id.clone(),
                        display_name: name.to_string(),
                        mount: cipher.folder_id.clone(),
                        kind,
                        updated_at: None,
                    });
                }
                Ok(results)
            }
            Some(ActiveSession::LocalCli { session_key }) => {
                let output = Command::new(self.bw_binary())
                    .args(["list", "items", "--session"])
                    .arg(session_key.expose_secret())
                    .output()
                    .await
                    .map_err(|e| VaultError::Backend(format!("failed running bw CLI: {e}")))?;

                if !output.status.success() {
                    return Err(VaultError::Backend(format!(
                        "bw list items failed: {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
                let mut entries =
                    parse_bw_cli_items_json(&String::from_utf8_lossy(&output.stdout))?;
                if let Some(q) = &query {
                    entries.retain(|e| e.display_name.to_ascii_lowercase().contains(q));
                }
                Ok(entries)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use termish_vault::SecretPayload;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;
    use crate::crypto::encrypt_type2;

    #[test]
    fn resolves_cloud_and_vaultwarden_endpoints() {
        assert_eq!(
            BitwardenServer::UsCloud.identity_url(),
            "https://identity.bitwarden.com"
        );
        assert_eq!(
            BitwardenServer::EuCloud.api_url(),
            "https://api.bitwarden.eu"
        );

        let vw = BitwardenServer::SelfHosted {
            base_url: "https://vault.internal.example.com/".into(),
        };
        assert_eq!(
            vw.identity_url(),
            "https://vault.internal.example.com/identity"
        );
        assert_eq!(vw.api_url(), "https://vault.internal.example.com/api");
    }

    #[test]
    fn parses_bw_cli_ssh_key_and_login_json() {
        let list_json = r#"[
            {"id": "item-1", "type": 5, "name": "Prod Ed25519 Key", "folderId": "f1"},
            {"id": "item-2", "type": 1, "name": "Bastion Login"},
            {"id": "item-3", "type": 3, "name": "Credit Card Ignored"}
        ]"#;
        let summaries = parse_bw_cli_items_json(list_json).unwrap();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].kind, SecretEntryKind::SshKey);
        assert_eq!(summaries[1].kind, SecretEntryKind::Login);

        let ssh_item = r#"{
            "id": "item-1",
            "type": 5,
            "name": "Prod Ed25519 Key",
            "sshKey": {"privateKey": "-----BEGIN OPENSSH PRIVATE KEY-----\nBWKEY\n"},
            "fields": [{"name": "username", "value": "ubuntu"}]
        }"#;
        let resolved = parse_bw_cli_secret_json(ssh_item).unwrap();
        match resolved.payload {
            SecretPayload::PrivateKey {
                username,
                private_key_pem,
                ..
            } => {
                assert_eq!(username.as_deref(), Some("ubuntu"));
                assert!(private_key_pem.expose_secret().contains("BWKEY"));
            }
            _ => panic!("expected SSH private key"),
        }
    }

    #[tokio::test]
    async fn wiremock_vaultwarden_native_login_sync_list_and_decrypt_ssh_key() {
        let server = MockServer::start().await;
        let email = "dev@example.com";
        let master_pw = SecretString::from("my-vaultwarden-master-pw");

        // Pre-compute encrypted Vaultwarden test payload using real Bitwarden crypto
        let mk = derive_master_key(
            email,
            &master_pw,
            BitwardenKdf::Pbkdf2Sha256 { iterations: 1000 },
        )
        .unwrap();
        let stretched = stretch_master_key(&mk).unwrap();
        let user_key = SymmetricKey {
            enc_key: [0x55; 32],
            mac_key: [0x66; 32],
        };
        let mut raw_user_key = [0u8; 64];
        raw_user_key[..32].copy_from_slice(&user_key.enc_key);
        raw_user_key[32..].copy_from_slice(&user_key.mac_key);
        let protected_key = encrypt_type2(&raw_user_key, &[0x12; 16], &stretched).unwrap();

        let enc_name = encrypt_type2(b"Prod Bastion SSH Key", &[0x13; 16], &user_key).unwrap();
        let enc_pem = encrypt_type2(
            b"-----BEGIN OPENSSH PRIVATE KEY-----\nVW_SECRET\n",
            &[0x14; 16],
            &user_key,
        )
        .unwrap();
        let enc_field_name = encrypt_type2(b"username", &[0x15; 16], &user_key).unwrap();
        let enc_field_val = encrypt_type2(b"ops", &[0x16; 16], &user_key).unwrap();

        Mock::given(method("POST"))
            .and(path("/api/accounts/prelogin"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "kdf": 0,
                "kdfIterations": 1000
            })))
            .mount(&server)
            .await;

        Mock::given(method("POST"))
            .and(path("/identity/connect/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": "bw.jwt.token",
                "Key": protected_key
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/api/sync"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "ciphers": [{
                    "id": "cipher-ssh-1",
                    "type": 5,
                    "name": enc_name,
                    "sshKey": { "privateKey": enc_pem },
                    "fields": [{ "name": enc_field_name, "value": enc_field_val }]
                }]
            })))
            .mount(&server)
            .await;

        let provider = BitwardenProvider::new(BitwardenConfig::new_native(
            "Self-Hosted Vaultwarden",
            BitwardenServer::SelfHosted {
                base_url: server.uri(),
            },
            email,
        ))
        .unwrap();

        provider
            .authenticate(AuthInput::MasterPassword {
                password: master_pw,
            })
            .await
            .unwrap();

        let entries = provider.list_entries(&ListFilter::default()).await.unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].display_name, "Prod Bastion SSH Key");
        assert_eq!(entries[0].kind, SecretEntryKind::SshKey);

        let resolved = provider
            .get_secret(&SecretRef::new("cipher-ssh-1"))
            .await
            .unwrap();
        match resolved.payload {
            SecretPayload::PrivateKey {
                username,
                private_key_pem,
                ..
            } => {
                assert_eq!(username.as_deref(), Some("ops"));
                assert!(private_key_pem.expose_secret().contains("VW_SECRET"));
            }
            _ => panic!("expected decrypted SSH private key"),
        }

        provider.lock().await.unwrap();
        assert_eq!(provider.auth_status().await, AuthStatus::Locked);
    }
}

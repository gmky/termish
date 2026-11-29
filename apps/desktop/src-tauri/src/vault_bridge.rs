use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;

use chrono::Utc;
use secrecy::SecretString;
use serde::Deserialize;
use termish_core::{
    CredentialSource, Host, HostGroup, ProviderKind, ResolvedJumpHop, SecretRef,
    resolve_effective_credential, resolve_effective_jump_chain,
};
use termish_ssh::{KnownHostsStore, SshAuth, SshConnectRequest, SshHopConfig};
use termish_vault::{
    AuthInput, CredentialSummary, LOCAL_VAULT_PROVIDER_ID, LocalVault, ProviderRegistry,
    SecretPayload, StoredCredential, StoredCredentialKind, StoredProviderConfig, VaultProvider,
};
use termish_vault_bitwarden::{BitwardenConfig, BitwardenProvider};
use termish_vault_hashicorp::{HashiCorpVaultConfig, HashiCorpVaultProvider};
use uuid::Uuid;

#[derive(Debug, Clone, Deserialize)]
pub struct CredentialUpsertInput {
    pub id: Option<Uuid>,
    pub name: String,
    pub username: Option<String>,
    pub kind: StoredCredentialKind,
}

impl CredentialUpsertInput {
    pub fn into_stored(self) -> StoredCredential {
        let now = Utc::now();
        StoredCredential {
            id: self.id.unwrap_or_else(Uuid::new_v4),
            name: self.name,
            username: self.username.filter(|u| !u.trim().is_empty()),
            kind: self.kind,
            created_at: now,
            updated_at: now,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub enum ProviderUpsertInput {
    HashiCorpVault { config: HashiCorpVaultConfig },
    Bitwarden { config: BitwardenConfig },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum ProviderAuthInput {
    Token {
        token: String,
    },
    AppRole {
        role_id: String,
        secret_id: String,
    },
    Userpass {
        username: String,
        password: String,
        totp: Option<String>,
    },
    MasterPassword {
        password: String,
    },
}

impl From<ProviderAuthInput> for AuthInput {
    fn from(input: ProviderAuthInput) -> Self {
        match input {
            ProviderAuthInput::Token { token } => AuthInput::Token {
                token: SecretString::from(token),
            },
            ProviderAuthInput::AppRole { role_id, secret_id } => AuthInput::AppRole {
                role_id,
                secret_id: SecretString::from(secret_id),
            },
            ProviderAuthInput::Userpass {
                username,
                password,
                totp,
            } => AuthInput::Userpass {
                username,
                password: SecretString::from(password),
                totp,
            },
            ProviderAuthInput::MasterPassword { password } => AuthInput::MasterPassword {
                password: SecretString::from(password),
            },
        }
    }
}

pub fn default_vault_db_path() -> PathBuf {
    if let Ok(explicit) = std::env::var("TERMISH_VAULT_PATH")
        && !explicit.trim().is_empty()
    {
        return PathBuf::from(explicit);
    }

    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from) {
        return home.join(".termish").join("vault.db");
    }

    PathBuf::from("termish-vault.db")
}

pub fn summarize_credential(cred: &StoredCredential) -> CredentialSummary {
    CredentialSummary {
        id: cred.id,
        name: cred.name.clone(),
        username: cred.username.clone(),
        kind: match cred.kind {
            StoredCredentialKind::Password { .. } => "password".into(),
            StoredCredentialKind::PrivateKey { .. } => "private_key".into(),
        },
        updated_at: cred.updated_at,
    }
}

/// Builds a live `VaultProvider` instance from an encrypted `StoredProviderConfig`.
pub fn instantiate_provider(
    stored: &StoredProviderConfig,
) -> Result<Arc<dyn VaultProvider>, String> {
    match stored.kind {
        ProviderKind::HashiCorpVault => {
            let cfg: HashiCorpVaultConfig = serde_json::from_value(stored.config_json.clone())
                .map_err(|e| format!("invalid HashiCorp Vault config: {e}"))?;
            let provider = HashiCorpVaultProvider::new(cfg).map_err(|e| e.to_string())?;
            Ok(Arc::new(provider))
        }
        ProviderKind::Bitwarden => {
            let cfg: BitwardenConfig = serde_json::from_value(stored.config_json.clone())
                .map_err(|e| format!("invalid Bitwarden config: {e}"))?;
            let provider = BitwardenProvider::new(cfg).map_err(|e| e.to_string())?;
            Ok(Arc::new(provider))
        }
        ref other => Err(format!("unsupported external provider kind: {other:?}")),
    }
}

/// Loads all saved external vault provider configs from `LocalVault` and registers them in `ProviderRegistry`.
pub fn hydrate_external_providers(
    local_vault: &LocalVault,
    providers: &ProviderRegistry,
) -> Result<usize, String> {
    let configs = local_vault
        .list_provider_configs()
        .map_err(|e| e.to_string())?;
    let mut loaded = 0;
    for cfg in &configs {
        if let Ok(instance) = instantiate_provider(cfg) {
            providers.register(instance);
            loaded += 1;
        }
    }
    Ok(loaded)
}

pub fn save_and_register_provider(
    input: ProviderUpsertInput,
    local_vault: &LocalVault,
    providers: &ProviderRegistry,
) -> Result<StoredProviderConfig, String> {
    let now = Utc::now();
    let stored = match input {
        ProviderUpsertInput::HashiCorpVault { config } => StoredProviderConfig {
            id: config.id,
            kind: ProviderKind::HashiCorpVault,
            display_name: config.display_name.clone(),
            config_json: serde_json::to_value(&config).map_err(|e| e.to_string())?,
            created_at: now,
            updated_at: now,
        },
        ProviderUpsertInput::Bitwarden { config } => StoredProviderConfig {
            id: config.id,
            kind: ProviderKind::Bitwarden,
            display_name: config.display_name.clone(),
            config_json: serde_json::to_value(&config).map_err(|e| e.to_string())?,
            created_at: now,
            updated_at: now,
        },
    };

    let instance = instantiate_provider(&stored)?;
    local_vault
        .upsert_provider_config(&stored)
        .map_err(|e| e.to_string())?;
    providers.register(instance);
    Ok(stored)
}

/// Resolves a saved `Host` (including group-inherited bastion chains, `ProxyCommand`, and
/// Local/External Vault credentials for every hop) into a ready-to-connect `SshConnectRequest`.
pub async fn build_saved_host_connect_request(
    host_id: Uuid,
    session_id: Uuid,
    local_vault: &LocalVault,
    providers: &ProviderRegistry,
    cols: u16,
    rows: u16,
) -> Result<SshConnectRequest, String> {
    let hosts_vec = local_vault.list_hosts().map_err(|e| e.to_string())?;
    let groups_vec = local_vault.list_groups().map_err(|e| e.to_string())?;

    let hosts: HashMap<Uuid, Host> = hosts_vec.into_iter().map(|h| (h.id, h)).collect();
    let groups: HashMap<Uuid, HostGroup> = groups_vec.into_iter().map(|g| (g.id, g)).collect();

    let target_host = hosts
        .get(&host_id)
        .ok_or_else(|| format!("host not found: {host_id}"))?;

    let resolved_hops =
        resolve_effective_jump_chain(host_id, &hosts, &groups).map_err(|e| e.to_string())?;

    let mut jump_hops = Vec::with_capacity(resolved_hops.len());
    let mut pending_proxy_command: Option<String> = None;

    for hop in resolved_hops {
        match hop {
            ResolvedJumpHop::Host {
                host_id: bastion_id,
            } => {
                let bastion = hosts
                    .get(&bastion_id)
                    .ok_or_else(|| format!("bastion host not found: {bastion_id}"))?;
                let mut hop_cfg = resolve_hop_config(bastion, &groups, providers).await?;
                if hop_cfg.proxy_command.is_none() {
                    hop_cfg.proxy_command = pending_proxy_command.take();
                }
                jump_hops.push(hop_cfg);
            }
            ResolvedJumpHop::InlineHost {
                hostname,
                port,
                username,
            } => {
                jump_hops.push(SshHopConfig {
                    host_id: None,
                    hostname,
                    port,
                    username: username.unwrap_or_else(default_username),
                    auth: SshAuth::SshAgent {
                        socket_override: None,
                    },
                    keepalive_interval_secs: 30,
                    proxy_command: pending_proxy_command.take(),
                });
            }
            ResolvedJumpHop::ProxyCommand { command } => {
                pending_proxy_command = Some(command);
            }
        }
    }

    let mut target = resolve_hop_config(target_host, &groups, providers).await?;
    if target.proxy_command.is_none() {
        target.proxy_command = pending_proxy_command;
    }

    Ok(SshConnectRequest {
        session_id,
        target,
        jump_hops,
        cols,
        rows,
        term: "xterm-256color".into(),
        known_hosts_path: KnownHostsStore::default_path(),
    })
}

async fn resolve_hop_config(
    host: &Host,
    groups: &HashMap<Uuid, HostGroup>,
    providers: &ProviderRegistry,
) -> Result<SshHopConfig, String> {
    let effective_cred = resolve_effective_credential(host, groups).map_err(|e| e.to_string())?;
    let (cred_username, auth) = resolve_auth(&effective_cred, providers).await?;

    let username = host
        .username
        .clone()
        .or(cred_username)
        .unwrap_or_else(default_username);

    Ok(SshHopConfig {
        host_id: Some(host.id),
        hostname: host.hostname.clone(),
        port: host.port,
        username,
        auth,
        keepalive_interval_secs: host.keepalive_interval_secs,
        proxy_command: None,
    })
}

async fn resolve_auth(
    source: &CredentialSource,
    providers: &ProviderRegistry,
) -> Result<(Option<String>, SshAuth), String> {
    match source {
        CredentialSource::LocalVault { item_id } => {
            let resolved = providers
                .resolve_secret(
                    LOCAL_VAULT_PROVIDER_ID,
                    &SecretRef::new(item_id.to_string()),
                )
                .await
                .map_err(|e| e.to_string())?;
            Ok(payload_to_auth(resolved.payload))
        }
        CredentialSource::ExternalSecret {
            provider_id,
            reference,
        } => {
            let resolved = providers
                .resolve_secret(*provider_id, reference)
                .await
                .map_err(|e| e.to_string())?;
            Ok(payload_to_auth(resolved.payload))
        }
        CredentialSource::KeyFile { path, passphrase } => {
            let resolved_pass = match passphrase {
                Some(pass_src) => {
                    let (_, auth) = Box::pin(resolve_auth(pass_src, providers)).await?;
                    match auth {
                        SshAuth::Password(pw) => Some(pw),
                        _ => None,
                    }
                }
                None => None,
            };
            Ok((
                None,
                SshAuth::PrivateKeyFile {
                    path: path.clone(),
                    passphrase: resolved_pass,
                },
            ))
        }
        CredentialSource::SshAgent { socket_override } => Ok((
            None,
            SshAuth::SshAgent {
                socket_override: socket_override.clone(),
            },
        )),
        CredentialSource::Prompt | CredentialSource::InheritFromGroup => Ok((
            None,
            SshAuth::SshAgent {
                socket_override: None,
            },
        )),
        CredentialSource::DynamicSshCert { .. } | CredentialSource::DynamicSshOtp { .. } => Err(
            "dynamic SSH certificate/OTP vault engines are reserved for a future milestone"
                .to_owned(),
        ),
    }
}

fn payload_to_auth(payload: SecretPayload) -> (Option<String>, SshAuth) {
    match payload {
        SecretPayload::Password { username, password } => (username, SshAuth::Password(password)),
        SecretPayload::PrivateKey {
            username,
            private_key_pem,
            passphrase,
        } => (
            username,
            SshAuth::PrivateKeyPem {
                pem: private_key_pem,
                passphrase,
            },
        ),
        SecretPayload::SignedCertificate {
            username,
            private_key_pem,
            certificate_openssh,
            ..
        } => (
            username,
            SshAuth::SignedCertificate {
                private_key_pem,
                passphrase: None,
                certificate_openssh,
            },
        ),
    }
}

fn default_username() -> String {
    std::env::var("USER")
        .or_else(|_| std::env::var("USERNAME"))
        .unwrap_or_else(|_| "root".into())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use secrecy::ExposeSecret;
    use tempfile::tempdir;
    use termish_core::{JumpChain, JumpChainSetting, JumpHop};
    use termish_vault::{InMemoryKeychainStore, KdfParams};
    use termish_vault_bitwarden::BitwardenServer;

    use super::*;

    fn test_vault(dir: &tempfile::TempDir) -> Arc<LocalVault> {
        let vault = Arc::new(
            LocalVault::open_with_options(
                dir.path().join("vault.db"),
                KdfParams {
                    memory_kib: 1024,
                    iterations: 1,
                    parallelism: 1,
                },
                Arc::new(InMemoryKeychainStore::default()),
            )
            .unwrap(),
        );
        vault
            .initialize(&SecretString::from("test-master"), false)
            .unwrap();
        vault
    }

    #[tokio::test]
    async fn resolves_saved_host_with_group_bastion_and_local_vault_credentials() {
        let dir = tempdir().unwrap();
        let vault = test_vault(&dir);

        let providers = ProviderRegistry::new(Duration::from_secs(60));
        providers.register(vault.clone());

        let bastion_cred = CredentialUpsertInput {
            id: None,
            name: "bastion-pass".into(),
            username: Some("jumpuser".into()),
            kind: StoredCredentialKind::Password {
                password: "bastion-secret".into(),
            },
        }
        .into_stored();
        vault.upsert_credential(&bastion_cred).unwrap();

        let target_cred = CredentialUpsertInput {
            id: None,
            name: "db-key".into(),
            username: Some("postgres".into()),
            kind: StoredCredentialKind::PrivateKey {
                private_key_pem: "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE\n".into(),
                passphrase: None,
            },
        }
        .into_stored();
        vault.upsert_credential(&target_cred).unwrap();

        let mut bastion = Host::new("dmz-bastion", "bastion.example.com");
        bastion.port = 2222;
        bastion.credential = CredentialSource::LocalVault {
            item_id: bastion_cred.id,
        };
        vault.upsert_host(&bastion).unwrap();

        let mut prod_group = HostGroup::new("Prod VPC");
        prod_group.default_jump_chain = Some(JumpChain::new(vec![JumpHop::HostRef {
            host_id: bastion.id,
        }]));
        vault.upsert_group(&prod_group).unwrap();

        let mut target = Host::new("prod-db", "10.0.12.40");
        target.group_id = Some(prod_group.id);
        target.jump_chain = JumpChainSetting::InheritFromGroup;
        target.credential = CredentialSource::LocalVault {
            item_id: target_cred.id,
        };
        vault.upsert_host(&target).unwrap();

        let req = build_saved_host_connect_request(
            target.id,
            Uuid::new_v4(),
            &vault,
            &providers,
            120,
            36,
        )
        .await
        .expect("build saved host connect request");

        assert_eq!(req.target.hostname, "10.0.12.40");
        assert_eq!(req.target.username, "postgres");
        assert!(matches!(req.target.auth, SshAuth::PrivateKeyPem { .. }));

        assert_eq!(req.jump_hops.len(), 1);
        assert_eq!(req.jump_hops[0].hostname, "bastion.example.com");
        assert_eq!(req.jump_hops[0].port, 2222);
        assert_eq!(req.jump_hops[0].username, "jumpuser");
        match &req.jump_hops[0].auth {
            SshAuth::Password(pw) => assert_eq!(pw.expose_secret(), "bastion-secret"),
            _ => panic!("expected password auth on bastion"),
        }
    }

    #[tokio::test]
    async fn persists_and_rehydrates_hashicorp_and_bitwarden_providers() {
        let dir = tempdir().unwrap();
        let vault = test_vault(&dir);
        let registry = ProviderRegistry::new(Duration::from_secs(60));

        let hc = HashiCorpVaultConfig::new("Prod HC Vault", "https://vault.example.com");
        let bw = BitwardenConfig::new_native(
            "Work Vaultwarden",
            BitwardenServer::SelfHosted {
                base_url: "https://bw.example.com".into(),
            },
            "ops@example.com",
        );

        save_and_register_provider(
            ProviderUpsertInput::HashiCorpVault { config: hc.clone() },
            &vault,
            &registry,
        )
        .unwrap();
        save_and_register_provider(
            ProviderUpsertInput::Bitwarden { config: bw.clone() },
            &vault,
            &registry,
        )
        .unwrap();

        // Simulate app restart with a fresh registry
        let fresh_registry = ProviderRegistry::new(Duration::from_secs(60));
        let count = hydrate_external_providers(&vault, &fresh_registry).unwrap();
        assert_eq!(count, 2);
        assert!(fresh_registry.get(hc.id).is_ok());
        assert!(fresh_registry.get(bw.id).is_ok());
    }
}

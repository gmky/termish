use std::path::PathBuf;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Identifies which vault provider implementation owns a secret or dynamic credential.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    LocalVault,
    HashiCorpVault,
    Bitwarden,
    /// Extensible escape hatch for third-party / future vault providers.
    Custom(String),
}

/// Maps fields inside a structured external secret (e.g. HashiCorp Vault KV or Bitwarden item)
/// to SSH credential attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretFieldMapping {
    pub username_field: Option<String>,
    pub password_field: Option<String>,
    pub private_key_field: Option<String>,
    pub passphrase_field: Option<String>,
}

/// Pointer to a secret living inside an external vault provider.
/// Only this reference metadata is persisted/synced — never the secret value itself.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SecretRef {
    /// Logical mount/collection/folder (e.g. HashiCorp Vault mount `"secret"` or Bitwarden collection ID).
    pub mount: Option<String>,
    /// Secret path or item UUID (e.g. `"infra/prod/bastion"` or Bitwarden cipher UUID).
    pub path: String,
    /// Optional secret version (e.g. HashiCorp Vault KV v2 version).
    pub version: Option<u64>,
    /// Optional explicit field mapping overrides.
    #[serde(default)]
    pub fields: SecretFieldMapping,
}

impl SecretRef {
    pub fn new(path: impl Into<String>) -> Self {
        Self {
            mount: None,
            path: path.into(),
            version: None,
            fields: SecretFieldMapping::default(),
        }
    }

    pub fn with_mount(mut self, mount: impl Into<String>) -> Self {
        self.mount = Some(mount.into());
        self
    }
}

/// Describes where credentials for an SSH host or bastion hop should be obtained.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum CredentialSource {
    /// Inherit credential from parent group (falls back to interactive prompt if unset).
    InheritFromGroup,
    /// Secret stored inside the local encrypted SQLite vault.
    LocalVault { item_id: Uuid },
    /// Secret stored in a configured external vault provider (HashiCorp Vault, Bitwarden, etc.).
    ExternalSecret {
        provider_id: Uuid,
        reference: SecretRef,
    },
    /// Local private key file on disk, optionally protected by a passphrase from any credential source.
    KeyFile {
        path: PathBuf,
        passphrase: Option<Box<CredentialSource>>,
    },
    /// Authenticate using the OS SSH agent (or an explicit agent socket such as Bitwarden Desktop SSH Agent).
    SshAgent { socket_override: Option<PathBuf> },
    /// Reserved capability variant for HashiCorp Vault SSH CA signed certificates.
    DynamicSshCert {
        provider_id: Uuid,
        mount: String,
        role: String,
        principal: String,
        key_source: Box<CredentialSource>,
    },
    /// Reserved capability variant for HashiCorp Vault SSH One-Time Passwords.
    DynamicSshOtp {
        provider_id: Uuid,
        mount: String,
        role: String,
    },
    /// Prompt the user interactively at connection time.
    #[default]
    Prompt,
}

/// A single hop in an SSH bastion / jump proxy chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum JumpHop {
    /// Native SSH `ProxyJump` (`direct-tcpip`) through another saved `Host`.
    HostRef { host_id: Uuid },
    /// Ad-hoc `ProxyJump` target (e.g. imported from `~/.ssh/config` before linking to a saved host).
    InlineHost {
        hostname: String,
        port: u16,
        username: Option<String>,
    },
    /// Subprocess transport (`ProxyCommand`), e.g. `aws ssm start-session ...` or `cloudflared access ssh ...`.
    ProxyCommand { command: String },
}

/// Ordered sequence of hops from closest to the client to closest to the target.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JumpChain {
    pub hops: Vec<JumpHop>,
}

impl JumpChain {
    pub fn new(hops: Vec<JumpHop>) -> Self {
        Self { hops }
    }

    pub fn is_empty(&self) -> bool {
        self.hops.is_empty()
    }
}

/// Controls how a host determines its bastion / jump chain.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum JumpChainSetting {
    /// Inherit the nearest ancestor `HostGroup::default_jump_chain`, if any.
    #[default]
    InheritFromGroup,
    /// Connect directly without any jump host, overriding any group bastion.
    Direct,
    /// Use an explicit custom jump chain for this host.
    Custom { chain: JumpChain },
}

/// Hierarchical folder/group for organizing hosts and sharing default bastion/credential settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGroup {
    pub id: Uuid,
    pub name: String,
    pub parent_id: Option<Uuid>,
    pub default_jump_chain: Option<JumpChain>,
    pub default_credential: Option<CredentialSource>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl HostGroup {
    pub fn new(name: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            parent_id: None,
            default_jump_chain: None,
            default_credential: None,
            created_at: now,
            updated_at: now,
        }
    }
}

/// Saved SSH host definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Host {
    pub id: Uuid,
    pub name: String,
    pub hostname: String,
    pub port: u16,
    pub username: Option<String>,
    pub group_id: Option<Uuid>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub credential: CredentialSource,
    #[serde(default)]
    pub jump_chain: JumpChainSetting,
    #[serde(default)]
    pub forward_agent: bool,
    pub keepalive_interval_secs: u64,
    pub startup_command: Option<String>,
    pub notes: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

impl Host {
    pub fn new(name: impl Into<String>, hostname: impl Into<String>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            name: name.into(),
            hostname: hostname.into(),
            port: 22,
            username: None,
            group_id: None,
            tags: Vec::new(),
            credential: CredentialSource::Prompt,
            jump_chain: JumpChainSetting::InheritFromGroup,
            forward_agent: false,
            keepalive_interval_secs: 30,
            startup_command: None,
            notes: None,
            created_at: now,
            updated_at: now,
        }
    }
}

/// Reusable command snippet with optional `{{variable}}` placeholders.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Snippet {
    pub id: Uuid,
    pub name: String,
    pub command: String,
    #[serde(default)]
    pub tags: Vec<String>,
    pub description: Option<String>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TunnelKind {
    Local {
        bind_address: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    },
    Remote {
        bind_address: String,
        bind_port: u16,
        target_host: String,
        target_port: u16,
    },
    DynamicSocks5 {
        bind_address: String,
        bind_port: u16,
    },
}

/// Port forwarding rule bound to a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tunnel {
    pub id: Uuid,
    pub name: String,
    pub host_id: Uuid,
    pub spec: TunnelKind,
    pub auto_start: bool,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_serde_roundtrip_with_external_vault_and_jump_chain() {
        let provider_id = Uuid::new_v4();
        let bastion_id = Uuid::new_v4();

        let mut host = Host::new("prod-db-01", "10.0.12.40");
        host.port = 2222;
        host.username = Some("ubuntu".into());
        host.tags = vec!["prod".into(), "postgres".into()];
        host.credential = CredentialSource::ExternalSecret {
            provider_id,
            reference: SecretRef::new("infra/prod/db").with_mount("kv"),
        };
        host.jump_chain = JumpChainSetting::Custom {
            chain: JumpChain::new(vec![JumpHop::HostRef {
                host_id: bastion_id,
            }]),
        };

        let json = serde_json::to_string(&host).expect("serialize host");
        let decoded: Host = serde_json::from_str(&json).expect("deserialize host");
        assert_eq!(host, decoded);
    }

    #[test]
    fn provider_kind_custom_roundtrip() {
        let kind = ProviderKind::Custom("onepassword".into());
        let json = serde_json::to_string(&kind).expect("serialize provider kind");
        let decoded: ProviderKind = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(kind, decoded);
    }
}

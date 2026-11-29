use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use reqwest::{Client, StatusCode};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use termish_core::{ProviderKind, SecretFieldMapping, SecretRef};
use termish_vault::{
    AuthInput, AuthStatus, HealthReport, ListFilter, ProviderCapabilities, ResolvedSecret, Result,
    SecretEntryKind, SecretEntrySummary, SecretStore, VaultError, VaultProvider,
};
use tokio::sync::RwLock;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KvVersion {
    #[default]
    Auto,
    V1,
    V2,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
pub enum HashiCorpAuthMethod {
    Token,
    EnvOrFileToken,
    AppRole { mount: String, role_id: String },
    Userpass { mount: String, username: String },
    Oidc { mount: String, role: Option<String> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashiCorpVaultConfig {
    pub id: Uuid,
    pub display_name: String,
    pub address: String,
    pub namespace: Option<String>,
    pub default_mount: String,
    #[serde(default)]
    pub kv_version: KvVersion,
    pub auth_method: HashiCorpAuthMethod,
    #[serde(default)]
    pub ca_cert_pem: Option<String>,
}

impl HashiCorpVaultConfig {
    pub fn new(display_name: impl Into<String>, address: impl Into<String>) -> Self {
        Self {
            id: Uuid::new_v4(),
            display_name: display_name.into(),
            address: address.into(),
            namespace: None,
            default_mount: "secret".into(),
            kv_version: KvVersion::Auto,
            auth_method: HashiCorpAuthMethod::Token,
            ca_cert_pem: None,
        }
    }

    pub fn build_kv_read_url(&self, reference: &SecretRef, kv_version: KvVersion) -> String {
        let base = self.address.trim_end_matches('/');
        let mount = reference
            .mount
            .as_deref()
            .unwrap_or(&self.default_mount)
            .trim_matches('/');
        let path = reference.path.trim_start_matches('/');

        match kv_version {
            KvVersion::V1 => format!("{base}/v1/{mount}/{path}"),
            KvVersion::V2 | KvVersion::Auto => {
                let mut url = format!("{base}/v1/{mount}/data/{path}");
                if let Some(version) = reference.version {
                    url.push_str(&format!("?version={version}"));
                }
                url
            }
        }
    }

    pub fn build_kv_list_url(
        &self,
        mount: Option<&str>,
        prefix: Option<&str>,
        kv_version: KvVersion,
    ) -> String {
        let base = self.address.trim_end_matches('/');
        let mount = mount.unwrap_or(&self.default_mount).trim_matches('/');
        let prefix = prefix.unwrap_or("").trim_matches('/');
        let suffix = if prefix.is_empty() {
            String::new()
        } else {
            format!("/{prefix}")
        };

        match kv_version {
            KvVersion::V1 => format!("{base}/v1/{mount}{suffix}?list=true"),
            KvVersion::V2 | KvVersion::Auto => {
                format!("{base}/v1/{mount}/metadata{suffix}?list=true")
            }
        }
    }
}

struct ActiveToken {
    token: SecretString,
    expires_at: Option<DateTime<Utc>>,
}

/// HashiCorp Vault provider implementing KV v1/v2 secret retrieval, listing,
/// Enterprise/HCP namespaces, and Token / Env / AppRole / Userpass authentication.
pub struct HashiCorpVaultProvider {
    config: HashiCorpVaultConfig,
    http: Client,
    session: RwLock<Option<ActiveToken>>,
}

impl HashiCorpVaultProvider {
    pub fn new(config: HashiCorpVaultConfig) -> Result<Self> {
        let mut builder = Client::builder().timeout(Duration::from_secs(15));
        if let Some(pem) = &config.ca_cert_pem
            && !pem.trim().is_empty()
        {
            let cert = reqwest::Certificate::from_pem(pem.as_bytes())
                .map_err(|e| VaultError::Backend(format!("invalid HashiCorp Vault CA PEM: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }

        let http = builder
            .build()
            .map_err(|e| VaultError::Backend(format!("failed building HTTP client: {e}")))?;

        Ok(Self {
            config,
            http,
            session: RwLock::new(None),
        })
    }

    pub fn config(&self) -> &HashiCorpVaultConfig {
        &self.config
    }

    /// Reads `VAULT_TOKEN` environment variable or `~/.vault-token` file when configured.
    pub fn load_env_or_file_token() -> Option<SecretString> {
        if let Ok(tok) = std::env::var("VAULT_TOKEN")
            && !tok.trim().is_empty()
        {
            return Some(SecretString::from(tok.trim().to_owned()));
        }
        let home = std::env::var_os("HOME").map(PathBuf::from)?;
        let content = std::fs::read_to_string(home.join(".vault-token")).ok()?;
        let trimmed = content.trim();
        (!trimmed.is_empty()).then(|| SecretString::from(trimmed.to_owned()))
    }

    fn apply_headers(
        &self,
        mut req: reqwest::RequestBuilder,
        token: Option<&SecretString>,
    ) -> reqwest::RequestBuilder {
        if let Some(tok) = token {
            req = req.header("X-Vault-Token", tok.expose_secret());
        }
        if let Some(ns) = &self.config.namespace
            && !ns.trim().is_empty()
        {
            req = req.header("X-Vault-Namespace", ns.trim());
        }
        req
    }

    async fn current_token(&self) -> Result<SecretString> {
        let guard = self.session.read().await;
        let active = guard.as_ref().ok_or_else(|| VaultError::Locked {
            provider: self.config.display_name.clone(),
        })?;
        if let Some(exp) = active.expires_at
            && exp <= Utc::now()
        {
            return Err(VaultError::Locked {
                provider: self.config.display_name.clone(),
            });
        }
        Ok(active.token.clone())
    }

    async fn fetch_kv_raw(&self, url: &str, token: &SecretString) -> Result<Option<Value>> {
        let resp = self
            .apply_headers(self.http.get(url), Some(token))
            .send()
            .await
            .map_err(|e| VaultError::Backend(format!("Vault HTTP error: {e}")))?;

        match resp.status() {
            StatusCode::OK => {
                let body = resp
                    .json::<Value>()
                    .await
                    .map_err(|e| VaultError::InvalidPayload(format!("invalid JSON: {e}")))?;
                Ok(Some(body))
            }
            StatusCode::NOT_FOUND => Ok(None),
            StatusCode::FORBIDDEN => Err(VaultError::AuthFailed {
                provider: self.config.display_name.clone(),
                reason: "Vault permission denied (403) or expired token".into(),
            }),
            StatusCode::SERVICE_UNAVAILABLE => Err(VaultError::Backend(
                "HashiCorp Vault is sealed or in standby mode (503)".into(),
            )),
            other => Err(VaultError::Backend(format!(
                "HashiCorp Vault returned unexpected HTTP status {other}"
            ))),
        }
    }
}

/// Extracts flat key-value string pairs from a HashiCorp Vault KV v1 or KV v2 JSON response.
pub fn extract_kv_map(body: &Value, kv_version: KvVersion) -> Result<HashMap<String, String>> {
    let obj = match kv_version {
        KvVersion::V2 => body
            .get("data")
            .and_then(|d| d.get("data"))
            .and_then(Value::as_object),
        KvVersion::V1 => body.get("data").and_then(Value::as_object),
        KvVersion::Auto => body
            .get("data")
            .and_then(|d| d.get("data"))
            .and_then(Value::as_object)
            .or_else(|| body.get("data").and_then(Value::as_object)),
    }
    .ok_or_else(|| VaultError::InvalidPayload("Vault response missing secret data map".into()))?;

    let mut map = HashMap::with_capacity(obj.len());
    for (k, v) in obj {
        if let Some(s) = v.as_str() {
            map.insert(k.clone(), s.to_owned());
        }
    }
    Ok(map)
}

/// Converts a Vault KV string map into a zeroized `ResolvedSecret` using explicit or default field names.
pub fn kv_map_to_resolved_secret(
    map: &HashMap<String, String>,
    fields: &SecretFieldMapping,
) -> Result<ResolvedSecret> {
    let pick = |override_key: &Option<String>, defaults: &[&str]| -> Option<String> {
        if let Some(key) = override_key {
            return map.get(key).cloned();
        }
        for name in defaults {
            if let Some(val) = map.get(*name)
                && !val.is_empty()
            {
                return Some(val.clone());
            }
        }
        None
    };

    let username = pick(&fields.username_field, &["username", "user", "ssh_user"]);
    let private_key = pick(
        &fields.private_key_field,
        &["private_key", "ssh_private_key", "key", "pem"],
    );
    let passphrase = pick(&fields.passphrase_field, &["passphrase", "key_passphrase"]);
    let password = pick(&fields.password_field, &["password", "pass", "secret"]);

    if let Some(pem) = private_key {
        return Ok(ResolvedSecret::private_key(
            username,
            pem,
            passphrase.map(SecretString::from),
        ));
    }

    if let Some(pw) = password {
        return Ok(ResolvedSecret::password(username, pw));
    }

    Err(VaultError::InvalidPayload(
        "secret did not contain a recognized private_key or password field".into(),
    ))
}

/// Parses Vault `?list=true` response into UI-browsable entries.
pub fn parse_kv_list_response(
    body: &Value,
    mount: &str,
    prefix: Option<&str>,
) -> Vec<SecretEntrySummary> {
    let Some(keys) = body
        .get("data")
        .and_then(|d| d.get("keys"))
        .and_then(Value::as_array)
    else {
        return Vec::new();
    };

    let clean_prefix = prefix.unwrap_or("").trim_matches('/');
    keys.iter()
        .filter_map(Value::as_str)
        .map(|raw_key| {
            let is_dir = raw_key.ends_with('/');
            let display = raw_key.trim_end_matches('/').to_owned();
            let full_path = if clean_prefix.is_empty() {
                display.clone()
            } else {
                format!("{clean_prefix}/{display}")
            };
            SecretEntrySummary {
                path: full_path,
                display_name: display,
                mount: Some(mount.to_owned()),
                kind: if is_dir {
                    SecretEntryKind::Directory
                } else {
                    SecretEntryKind::KvSecret
                },
                updated_at: None,
            }
        })
        .collect()
}

#[async_trait]
impl VaultProvider for HashiCorpVaultProvider {
    fn id(&self) -> Uuid {
        self.config.id
    }

    fn kind(&self) -> ProviderKind {
        ProviderKind::HashiCorpVault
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
        let guard = self.session.read().await;
        match guard.as_ref() {
            Some(active) => {
                if let Some(exp) = active.expires_at
                    && exp <= Utc::now()
                {
                    AuthStatus::RequiresAuth {
                        reason: "Vault token expired".into(),
                    }
                } else {
                    AuthStatus::Authenticated {
                        expires_at: active.expires_at,
                    }
                }
            }
            None => AuthStatus::Locked,
        }
    }

    async fn authenticate(&self, input: AuthInput) -> Result<AuthStatus> {
        let base = self.config.address.trim_end_matches('/');

        match input {
            AuthInput::Token { token } => {
                let effective_token = if token.expose_secret().is_empty()
                    && matches!(self.config.auth_method, HashiCorpAuthMethod::EnvOrFileToken)
                {
                    Self::load_env_or_file_token().ok_or_else(|| VaultError::AuthFailed {
                        provider: self.config.display_name.clone(),
                        reason: "VAULT_TOKEN and ~/.vault-token are unset or empty".into(),
                    })?
                } else {
                    token
                };

                // Attempt token lookup-self for expiry metadata if reachable.
                let lookup_url = format!("{base}/v1/auth/token/lookup-self");
                let mut expires_at = None;
                if let Ok(resp) = self
                    .apply_headers(self.http.get(&lookup_url), Some(&effective_token))
                    .send()
                    .await
                {
                    if resp.status() == StatusCode::FORBIDDEN {
                        return Err(VaultError::AuthFailed {
                            provider: self.config.display_name.clone(),
                            reason: "Vault rejected token (403)".into(),
                        });
                    }
                    if resp.status().is_success()
                        && let Ok(body) = resp.json::<Value>().await
                        && let Some(ttl) = body
                            .get("data")
                            .and_then(|d| d.get("ttl"))
                            .and_then(Value::as_i64)
                        && ttl > 0
                    {
                        expires_at = Some(Utc::now() + chrono::Duration::seconds(ttl));
                    }
                }

                *self.session.write().await = Some(ActiveToken {
                    token: effective_token,
                    expires_at,
                });
                Ok(AuthStatus::Authenticated { expires_at })
            }
            AuthInput::AppRole { role_id, secret_id } => {
                let mount = match &self.config.auth_method {
                    HashiCorpAuthMethod::AppRole { mount, .. } => mount.trim_matches('/'),
                    _ => "approle",
                };
                let url = format!("{base}/v1/auth/{mount}/login");
                let resp = self
                    .apply_headers(
                        self.http.post(&url).json(&serde_json::json!({
                            "role_id": role_id,
                            "secret_id": secret_id.expose_secret(),
                        })),
                        None,
                    )
                    .send()
                    .await
                    .map_err(|e| {
                        VaultError::Backend(format!("AppRole login request failed: {e}"))
                    })?;

                if !resp.status().is_success() {
                    return Err(VaultError::AuthFailed {
                        provider: self.config.display_name.clone(),
                        reason: format!("AppRole login rejected ({})", resp.status()),
                    });
                }

                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| VaultError::InvalidPayload(e.to_string()))?;
                let client_token = body
                    .get("auth")
                    .and_then(|a| a.get("client_token"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        VaultError::InvalidPayload(
                            "Vault auth response missing client_token".into(),
                        )
                    })?;
                let lease = body
                    .get("auth")
                    .and_then(|a| a.get("lease_duration"))
                    .and_then(Value::as_i64);
                let expires_at = lease.and_then(|secs| {
                    (secs > 0).then(|| Utc::now() + chrono::Duration::seconds(secs))
                });

                *self.session.write().await = Some(ActiveToken {
                    token: SecretString::from(client_token.to_owned()),
                    expires_at,
                });
                Ok(AuthStatus::Authenticated { expires_at })
            }
            AuthInput::Userpass {
                username, password, ..
            } => {
                let mount = match &self.config.auth_method {
                    HashiCorpAuthMethod::Userpass { mount, .. } => mount.trim_matches('/'),
                    _ => "userpass",
                };
                let url = format!("{base}/v1/auth/{mount}/login/{username}");
                let resp = self
                    .apply_headers(
                        self.http.post(&url).json(&serde_json::json!({
                            "password": password.expose_secret(),
                        })),
                        None,
                    )
                    .send()
                    .await
                    .map_err(|e| {
                        VaultError::Backend(format!("Userpass login request failed: {e}"))
                    })?;

                if !resp.status().is_success() {
                    return Err(VaultError::AuthFailed {
                        provider: self.config.display_name.clone(),
                        reason: format!("Userpass login rejected ({})", resp.status()),
                    });
                }

                let body: Value = resp
                    .json()
                    .await
                    .map_err(|e| VaultError::InvalidPayload(e.to_string()))?;
                let client_token = body
                    .get("auth")
                    .and_then(|a| a.get("client_token"))
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        VaultError::InvalidPayload(
                            "Vault auth response missing client_token".into(),
                        )
                    })?;
                let lease = body
                    .get("auth")
                    .and_then(|a| a.get("lease_duration"))
                    .and_then(Value::as_i64);
                let expires_at = lease.and_then(|secs| {
                    (secs > 0).then(|| Utc::now() + chrono::Duration::seconds(secs))
                });

                *self.session.write().await = Some(ActiveToken {
                    token: SecretString::from(client_token.to_owned()),
                    expires_at,
                });
                Ok(AuthStatus::Authenticated { expires_at })
            }
            _ => Err(VaultError::AuthFailed {
                provider: self.config.display_name.clone(),
                reason: "unsupported auth input for HashiCorp Vault".into(),
            }),
        }
    }

    async fn lock(&self) -> Result<()> {
        *self.session.write().await = None;
        Ok(())
    }

    async fn health_check(&self) -> Result<HealthReport> {
        let start = Instant::now();
        let url = format!(
            "{}/v1/sys/health",
            self.config.address.trim_end_matches('/')
        );
        let resp = self
            .apply_headers(self.http.get(&url), None)
            .send()
            .await
            .map_err(|e| VaultError::Backend(format!("Vault health check failed: {e}")))?;

        let latency_ms = start.elapsed().as_millis() as u64;
        let status = resp.status();
        // Vault returns 200 (active), 429 (standby), 472/473 (DR/perf standby), 501 (uninit), 503 (sealed)
        let healthy = status == StatusCode::OK || status == StatusCode::TOO_MANY_REQUESTS;
        let message = match status.as_u16() {
            200 => "Active & unsealed".into(),
            429 => "Unsealed (standby)".into(),
            501 => "Vault not initialized".into(),
            503 => "Vault is sealed".into(),
            code => format!("HTTP {code}"),
        };

        Ok(HealthReport {
            healthy,
            latency_ms,
            message,
        })
    }

    fn as_secret_store(&self) -> Option<&dyn SecretStore> {
        Some(self)
    }
}

#[async_trait]
impl SecretStore for HashiCorpVaultProvider {
    async fn get_secret(&self, reference: &SecretRef) -> Result<ResolvedSecret> {
        let token = self.current_token().await?;

        let (body, resolved_version) = match self.config.kv_version {
            KvVersion::V1 => {
                let url = self.config.build_kv_read_url(reference, KvVersion::V1);
                let body = self.fetch_kv_raw(&url, &token).await?.ok_or_else(|| {
                    VaultError::SecretNotFound {
                        path: reference.path.clone(),
                    }
                })?;
                (body, KvVersion::V1)
            }
            KvVersion::V2 => {
                let url = self.config.build_kv_read_url(reference, KvVersion::V2);
                let body = self.fetch_kv_raw(&url, &token).await?.ok_or_else(|| {
                    VaultError::SecretNotFound {
                        path: reference.path.clone(),
                    }
                })?;
                (body, KvVersion::V2)
            }
            KvVersion::Auto => {
                let v2_url = self.config.build_kv_read_url(reference, KvVersion::V2);
                if let Some(body) = self.fetch_kv_raw(&v2_url, &token).await?
                    && body.get("data").and_then(|d| d.get("data")).is_some()
                {
                    (body, KvVersion::V2)
                } else {
                    let v1_url = self.config.build_kv_read_url(reference, KvVersion::V1);
                    let body = self.fetch_kv_raw(&v1_url, &token).await?.ok_or_else(|| {
                        VaultError::SecretNotFound {
                            path: reference.path.clone(),
                        }
                    })?;
                    (body, KvVersion::V1)
                }
            }
        };

        let map = extract_kv_map(&body, resolved_version)?;
        kv_map_to_resolved_secret(&map, &reference.fields)
    }

    async fn list_entries(&self, filter: &ListFilter) -> Result<Vec<SecretEntrySummary>> {
        let token = self.current_token().await?;
        let mount = filter
            .mount
            .as_deref()
            .unwrap_or(&self.config.default_mount)
            .trim_matches('/');

        let try_versions = match self.config.kv_version {
            KvVersion::V1 => vec![KvVersion::V1],
            KvVersion::V2 => vec![KvVersion::V2],
            KvVersion::Auto => vec![KvVersion::V2, KvVersion::V1],
        };

        for ver in try_versions {
            let url = self
                .config
                .build_kv_list_url(Some(mount), filter.prefix.as_deref(), ver);
            if let Some(body) = self.fetch_kv_raw(&url, &token).await? {
                let mut entries = parse_kv_list_response(&body, mount, filter.prefix.as_deref());
                if let Some(q) = filter.query.as_deref().map(str::to_ascii_lowercase) {
                    entries.retain(|e| e.display_name.to_ascii_lowercase().contains(&q));
                }
                return Ok(entries);
            }
        }

        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use secrecy::ExposeSecret;
    use termish_vault::SecretPayload;
    use wiremock::matchers::{header, method, path, query_param};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::*;

    #[test]
    fn builds_kv_v1_and_v2_urls_correctly() {
        let cfg = HashiCorpVaultConfig::new("prod-vault", "https://vault.example.com/");
        let mut r = SecretRef::new("/infra/prod/bastion").with_mount("kv");
        r.version = Some(3);

        assert_eq!(
            cfg.build_kv_read_url(&r, KvVersion::V2),
            "https://vault.example.com/v1/kv/data/infra/prod/bastion?version=3"
        );
        assert_eq!(
            cfg.build_kv_read_url(&r, KvVersion::V1),
            "https://vault.example.com/v1/kv/infra/prod/bastion"
        );
        assert_eq!(
            cfg.build_kv_list_url(Some("kv"), Some("infra/prod"), KvVersion::V2),
            "https://vault.example.com/v1/kv/metadata/infra/prod?list=true"
        );
    }

    #[test]
    fn extracts_kv_v1_and_v2_maps_and_custom_field_mappings() {
        let v2_json = serde_json::json!({
            "data": {
                "data": {
                    "ssh_user": "ops",
                    "pem": "-----BEGIN OPENSSH PRIVATE KEY-----\nABC\n",
                    "key_passphrase": "pass"
                },
                "metadata": { "version": 2 }
            }
        });

        let map = extract_kv_map(&v2_json, KvVersion::V2).unwrap();
        let resolved = kv_map_to_resolved_secret(&map, &SecretFieldMapping::default()).unwrap();
        match resolved.payload {
            SecretPayload::PrivateKey {
                username,
                private_key_pem,
                passphrase,
            } => {
                assert_eq!(username.as_deref(), Some("ops"));
                assert!(private_key_pem.expose_secret().contains("BEGIN OPENSSH"));
                assert_eq!(passphrase.unwrap().expose_secret(), "pass");
            }
            _ => panic!("expected private key"),
        }

        let v1_json = serde_json::json!({
            "data": {
                "login_name": "dbadmin",
                "db_pass": "p@ssword!"
            }
        });
        let map1 = extract_kv_map(&v1_json, KvVersion::V1).unwrap();
        let mapping = SecretFieldMapping {
            username_field: Some("login_name".into()),
            password_field: Some("db_pass".into()),
            ..Default::default()
        };
        let resolved1 = kv_map_to_resolved_secret(&map1, &mapping).unwrap();
        match resolved1.payload {
            SecretPayload::Password { username, password } => {
                assert_eq!(username.as_deref(), Some("dbadmin"));
                assert_eq!(password.expose_secret(), "p@ssword!");
            }
            _ => panic!("expected password"),
        }
    }

    #[test]
    fn parses_kv_list_directories_and_secrets() {
        let list_json = serde_json::json!({
            "data": { "keys": ["bastions/", "db-primary", "app-01"] }
        });
        let entries = parse_kv_list_response(&list_json, "kv", Some("prod"));
        assert_eq!(entries.len(), 3);
        assert_eq!(entries[0].kind, SecretEntryKind::Directory);
        assert_eq!(entries[0].path, "prod/bastions");
        assert_eq!(entries[1].kind, SecretEntryKind::KvSecret);
        assert_eq!(entries[1].path, "prod/db-primary");
    }

    #[tokio::test]
    async fn wiremock_approle_login_namespace_kv2_read_and_list() {
        let server = MockServer::start().await;

        Mock::given(method("POST"))
            .and(path("/v1/auth/approle/login"))
            .and(header("X-Vault-Namespace", "eng/prod"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "auth": { "client_token": "hvs.approle-token", "lease_duration": 3600 }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/kv/data/infra/db"))
            .and(header("X-Vault-Token", "hvs.approle-token"))
            .and(header("X-Vault-Namespace", "eng/prod"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": {
                    "data": { "username": "postgres", "password": "vault-db-password" }
                }
            })))
            .mount(&server)
            .await;

        Mock::given(method("GET"))
            .and(path("/v1/kv/metadata/infra"))
            .and(query_param("list", "true"))
            .and(header("X-Vault-Token", "hvs.approle-token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "data": { "keys": ["db", "bastions/"] }
            })))
            .mount(&server)
            .await;

        let mut cfg = HashiCorpVaultConfig::new("prod-vault", server.uri());
        cfg.namespace = Some("eng/prod".into());
        cfg.default_mount = "kv".into();
        cfg.auth_method = HashiCorpAuthMethod::AppRole {
            mount: "approle".into(),
            role_id: "role-1".into(),
        };

        let provider = HashiCorpVaultProvider::new(cfg).unwrap();
        let status = provider
            .authenticate(AuthInput::AppRole {
                role_id: "role-1".into(),
                secret_id: SecretString::from("sec-1"),
            })
            .await
            .unwrap();
        assert!(matches!(
            status,
            AuthStatus::Authenticated {
                expires_at: Some(_)
            }
        ));

        let secret = provider
            .get_secret(&SecretRef::new("infra/db").with_mount("kv"))
            .await
            .unwrap();
        match secret.payload {
            SecretPayload::Password { username, password } => {
                assert_eq!(username.as_deref(), Some("postgres"));
                assert_eq!(password.expose_secret(), "vault-db-password");
            }
            _ => panic!("expected password"),
        }

        let entries = provider
            .list_entries(&ListFilter {
                mount: Some("kv".into()),
                prefix: Some("infra".into()),
                query: None,
            })
            .await
            .unwrap();
        assert_eq!(entries.len(), 2);

        provider.lock().await.unwrap();
        assert_eq!(provider.auth_status().await, AuthStatus::Locked);
    }
}

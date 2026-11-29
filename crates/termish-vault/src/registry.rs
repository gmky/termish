use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use termish_core::{ProviderKind, SecretRef};
use uuid::Uuid;

use crate::cache::EphemeralSecretCache;
use crate::error::{Result, VaultError};
use crate::provider::{AuthStatus, ProviderCapabilities, VaultProvider};
use crate::secret::{ListFilter, ResolvedSecret, SecretEntrySummary};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderSummary {
    pub id: Uuid,
    pub kind: ProviderKind,
    pub display_name: String,
    pub capabilities: ProviderCapabilities,
    pub auth_status: AuthStatus,
}

/// Central registry managing all configured local & external vault providers
/// along with a shared ephemeral RAM secret cache.
pub struct ProviderRegistry {
    providers: RwLock<HashMap<Uuid, Arc<dyn VaultProvider>>>,
    cache: EphemeralSecretCache,
}

impl ProviderRegistry {
    pub fn new(cache_ttl: Duration) -> Self {
        Self {
            providers: RwLock::new(HashMap::new()),
            cache: EphemeralSecretCache::new(cache_ttl),
        }
    }

    pub fn register(&self, provider: Arc<dyn VaultProvider>) {
        let id = provider.id();
        self.providers
            .write()
            .expect("providers rwlock poisoned")
            .insert(id, provider);
    }

    pub fn unregister(&self, provider_id: Uuid) -> Option<Arc<dyn VaultProvider>> {
        self.cache.invalidate_provider(provider_id);
        self.providers
            .write()
            .expect("providers rwlock poisoned")
            .remove(&provider_id)
    }

    pub fn get(&self, provider_id: Uuid) -> Result<Arc<dyn VaultProvider>> {
        self.providers
            .read()
            .expect("providers rwlock poisoned")
            .get(&provider_id)
            .cloned()
            .ok_or(VaultError::ProviderNotFound(provider_id))
    }

    pub async fn list_summaries(&self) -> Vec<ProviderSummary> {
        let snapshot: Vec<Arc<dyn VaultProvider>> = self
            .providers
            .read()
            .expect("providers rwlock poisoned")
            .values()
            .cloned()
            .collect();

        let mut summaries = Vec::with_capacity(snapshot.len());
        for provider in snapshot {
            summaries.push(ProviderSummary {
                id: provider.id(),
                kind: provider.kind(),
                display_name: provider.display_name().to_owned(),
                capabilities: provider.capabilities(),
                auth_status: provider.auth_status().await,
            });
        }
        summaries
    }

    /// Resolves a secret from the target provider, transparently using the ephemeral RAM cache.
    pub async fn resolve_secret(
        &self,
        provider_id: Uuid,
        reference: &SecretRef,
    ) -> Result<ResolvedSecret> {
        if let Some(cached) = self.cache.get(provider_id, reference) {
            return Ok(cached);
        }

        let provider = self.get(provider_id)?;
        let store = provider
            .as_secret_store()
            .ok_or(VaultError::CapabilityUnsupported {
                provider: provider.display_name().to_owned(),
                capability: "secret_store",
            })?;

        let secret = store.get_secret(reference).await?;
        self.cache
            .insert(provider_id, reference.clone(), secret.clone());
        Ok(secret)
    }

    pub async fn list_secrets(
        &self,
        provider_id: Uuid,
        filter: &ListFilter,
    ) -> Result<Vec<SecretEntrySummary>> {
        let provider = self.get(provider_id)?;
        let store = provider
            .as_secret_store()
            .ok_or(VaultError::CapabilityUnsupported {
                provider: provider.display_name().to_owned(),
                capability: "secret_store",
            })?;
        store.list_entries(filter).await
    }

    /// Locks every registered provider and immediately purges all cached secrets from RAM.
    pub async fn lock_all(&self) -> Result<()> {
        self.cache.purge_all();
        let snapshot: Vec<Arc<dyn VaultProvider>> = self
            .providers
            .read()
            .expect("providers rwlock poisoned")
            .values()
            .cloned()
            .collect();

        for provider in snapshot {
            provider.lock().await?;
        }
        Ok(())
    }

    pub fn cached_secret_count(&self) -> usize {
        self.cache.len()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use async_trait::async_trait;
    use secrecy::ExposeSecret;

    use super::*;
    use crate::provider::{AuthInput, HealthReport, SecretStore};
    use crate::secret::{SecretEntryKind, SecretPayload};

    struct MockKvProvider {
        id: Uuid,
        name: String,
        unlocked: AtomicBool,
        fetch_count: AtomicUsize,
    }

    impl MockKvProvider {
        fn new(name: &str) -> Self {
            Self {
                id: Uuid::new_v4(),
                name: name.into(),
                unlocked: AtomicBool::new(true),
                fetch_count: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl VaultProvider for MockKvProvider {
        fn id(&self) -> Uuid {
            self.id
        }

        fn kind(&self) -> ProviderKind {
            ProviderKind::HashiCorpVault
        }

        fn display_name(&self) -> &str {
            &self.name
        }

        fn capabilities(&self) -> ProviderCapabilities {
            ProviderCapabilities {
                read_secrets: true,
                list_secrets: true,
                ..Default::default()
            }
        }

        async fn auth_status(&self) -> AuthStatus {
            if self.unlocked.load(Ordering::SeqCst) {
                AuthStatus::Authenticated { expires_at: None }
            } else {
                AuthStatus::Locked
            }
        }

        async fn authenticate(&self, _input: AuthInput) -> Result<AuthStatus> {
            self.unlocked.store(true, Ordering::SeqCst);
            Ok(AuthStatus::Authenticated { expires_at: None })
        }

        async fn lock(&self) -> Result<()> {
            self.unlocked.store(false, Ordering::SeqCst);
            Ok(())
        }

        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport {
                healthy: true,
                latency_ms: 1,
                message: "ok".into(),
            })
        }

        fn as_secret_store(&self) -> Option<&dyn SecretStore> {
            Some(self)
        }
    }

    #[async_trait]
    impl SecretStore for MockKvProvider {
        async fn get_secret(&self, reference: &SecretRef) -> Result<ResolvedSecret> {
            if !self.unlocked.load(Ordering::SeqCst) {
                return Err(VaultError::Locked {
                    provider: self.name.clone(),
                });
            }
            self.fetch_count.fetch_add(1, Ordering::SeqCst);
            Ok(ResolvedSecret::password(
                Some("deploy".into()),
                format!("secret-for-{}", reference.path),
            ))
        }

        async fn list_entries(&self, _filter: &ListFilter) -> Result<Vec<SecretEntrySummary>> {
            Ok(vec![SecretEntrySummary {
                path: "prod/bastion".into(),
                display_name: "bastion".into(),
                mount: Some("kv".into()),
                kind: SecretEntryKind::KvSecret,
                updated_at: None,
            }])
        }
    }

    struct NoKvProvider {
        id: Uuid,
    }

    #[async_trait]
    impl VaultProvider for NoKvProvider {
        fn id(&self) -> Uuid {
            self.id
        }
        fn kind(&self) -> ProviderKind {
            ProviderKind::Custom("dummy".into())
        }
        fn display_name(&self) -> &str {
            "dummy"
        }
        fn capabilities(&self) -> ProviderCapabilities {
            ProviderCapabilities::default()
        }
        async fn auth_status(&self) -> AuthStatus {
            AuthStatus::Locked
        }
        async fn authenticate(&self, _input: AuthInput) -> Result<AuthStatus> {
            Ok(AuthStatus::Locked)
        }
        async fn lock(&self) -> Result<()> {
            Ok(())
        }
        async fn health_check(&self) -> Result<HealthReport> {
            Ok(HealthReport {
                healthy: true,
                latency_ms: 0,
                message: "ok".into(),
            })
        }
    }

    #[tokio::test]
    async fn resolves_with_cache_and_purges_on_lock_all() {
        let registry = ProviderRegistry::new(Duration::from_secs(300));
        let provider = Arc::new(MockKvProvider::new("prod-hcvault"));
        let pid = provider.id();
        registry.register(provider.clone());

        let reference = SecretRef::new("infra/bastion").with_mount("kv");

        // First call hits backend
        let first = registry.resolve_secret(pid, &reference).await.unwrap();
        // Second call hits RAM cache
        let second = registry.resolve_secret(pid, &reference).await.unwrap();

        assert_eq!(provider.fetch_count.load(Ordering::SeqCst), 1);
        assert_eq!(registry.cached_secret_count(), 1);

        match (&first.payload, &second.payload) {
            (
                SecretPayload::Password { password: p1, .. },
                SecretPayload::Password { password: p2, .. },
            ) => {
                assert_eq!(p1.expose_secret(), "secret-for-infra/bastion");
                assert_eq!(p2.expose_secret(), "secret-for-infra/bastion");
            }
            _ => panic!("expected password payload"),
        }

        // Locking all must clear RAM cache and lock provider
        registry.lock_all().await.unwrap();
        assert_eq!(registry.cached_secret_count(), 0);
        assert_eq!(provider.auth_status().await, AuthStatus::Locked);

        let err = registry.resolve_secret(pid, &reference).await.unwrap_err();
        assert!(matches!(err, VaultError::Locked { .. }));
    }

    #[tokio::test]
    async fn rejects_missing_capability_cleanly() {
        let registry = ProviderRegistry::new(Duration::from_secs(60));
        let pid = Uuid::new_v4();
        registry.register(Arc::new(NoKvProvider { id: pid }));

        let err = registry
            .resolve_secret(pid, &SecretRef::new("any"))
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            VaultError::CapabilityUnsupported {
                capability: "secret_store",
                ..
            }
        ));
    }
}

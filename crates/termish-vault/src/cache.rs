use std::collections::HashMap;
use std::sync::RwLock;
use std::time::{Duration, Instant};

use termish_core::SecretRef;
use uuid::Uuid;

use crate::secret::ResolvedSecret;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    provider_id: Uuid,
    reference: SecretRef,
}

struct CachedEntry {
    secret: ResolvedSecret,
    expires_at: Instant,
}

/// Ephemeral in-memory secret cache.
/// Secrets are never written to disk and are dropped (zeroized via `secrecy`) on expiry or lock.
pub struct EphemeralSecretCache {
    default_ttl: Duration,
    entries: RwLock<HashMap<CacheKey, CachedEntry>>,
}

impl EphemeralSecretCache {
    pub fn new(default_ttl: Duration) -> Self {
        Self {
            default_ttl,
            entries: RwLock::new(HashMap::new()),
        }
    }

    pub fn get(&self, provider_id: Uuid, reference: &SecretRef) -> Option<ResolvedSecret> {
        let key = CacheKey {
            provider_id,
            reference: reference.clone(),
        };

        let now = Instant::now();
        {
            let guard = self.entries.read().expect("cache rwlock poisoned");
            let entry = guard.get(&key)?;
            if entry.expires_at > now {
                return Some(entry.secret.clone());
            }
        }

        // Entry expired; remove it lazily.
        let mut guard = self.entries.write().expect("cache rwlock poisoned");
        if let Some(entry) = guard.get(&key)
            && entry.expires_at <= now
        {
            guard.remove(&key);
        }
        None
    }

    pub fn insert(&self, provider_id: Uuid, reference: SecretRef, secret: ResolvedSecret) {
        self.insert_with_ttl(provider_id, reference, secret, self.default_ttl);
    }

    pub fn insert_with_ttl(
        &self,
        provider_id: Uuid,
        reference: SecretRef,
        secret: ResolvedSecret,
        ttl: Duration,
    ) {
        if ttl.is_zero() {
            return;
        }
        let key = CacheKey {
            provider_id,
            reference,
        };
        let entry = CachedEntry {
            secret,
            expires_at: Instant::now() + ttl,
        };
        self.entries
            .write()
            .expect("cache rwlock poisoned")
            .insert(key, entry);
    }

    pub fn invalidate_provider(&self, provider_id: Uuid) {
        self.entries
            .write()
            .expect("cache rwlock poisoned")
            .retain(|k, _| k.provider_id != provider_id);
    }

    /// Immediately drops all cached secrets (triggering `ZeroizeOnDrop` on every `SecretString`).
    pub fn purge_all(&self) {
        self.entries.write().expect("cache rwlock poisoned").clear();
    }

    pub fn len(&self) -> usize {
        self.entries.read().expect("cache rwlock poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn caches_and_expires_secrets_cleanly() {
        let cache = EphemeralSecretCache::new(Duration::from_millis(40));
        let pid = Uuid::new_v4();
        let secret_ref = SecretRef::new("prod/db").with_mount("kv");

        cache.insert(
            pid,
            secret_ref.clone(),
            ResolvedSecret::password(Some("root".into()), "super-secret"),
        );

        assert!(cache.get(pid, &secret_ref).is_some());
        std::thread::sleep(Duration::from_millis(60));
        assert!(cache.get(pid, &secret_ref).is_none());
        assert!(cache.is_empty());
    }

    #[test]
    fn purge_and_provider_invalidation_clear_entries() {
        let cache = EphemeralSecretCache::new(Duration::from_secs(60));
        let p1 = Uuid::new_v4();
        let p2 = Uuid::new_v4();
        let r1 = SecretRef::new("a");
        let r2 = SecretRef::new("b");

        cache.insert(p1, r1.clone(), ResolvedSecret::password(None, "p1"));
        cache.insert(p2, r2.clone(), ResolvedSecret::password(None, "p2"));
        assert_eq!(cache.len(), 2);

        cache.invalidate_provider(p1);
        assert!(cache.get(p1, &r1).is_none());
        assert!(cache.get(p2, &r2).is_some());

        cache.purge_all();
        assert!(cache.is_empty());
    }
}

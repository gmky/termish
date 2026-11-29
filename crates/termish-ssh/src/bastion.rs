use std::collections::HashMap;
use std::sync::RwLock;

use uuid::Uuid;

/// Identifies a pooled bastion connection so multiple downstream targets & SFTP sessions
/// reuse the same authenticated bastion handle.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BastionPoolKey {
    pub host_id: Uuid,
    pub upstream_chain_ids: Vec<Uuid>,
}

struct PooledEntry<T> {
    handle: T,
    ref_count: usize,
}

/// Reference-counted pool for multiplexed bastion connections.
pub struct BastionPool<T> {
    entries: RwLock<HashMap<BastionPoolKey, PooledEntry<T>>>,
}

impl<T: Clone> Default for BastionPool<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone> BastionPool<T> {
    pub fn new() -> Self {
        Self {
            entries: RwLock::new(HashMap::new()),
        }
    }

    /// Acquires an existing pooled bastion handle, incrementing its reference count.
    pub fn acquire(&self, key: &BastionPoolKey) -> Option<T> {
        let mut guard = self.entries.write().expect("bastion pool rwlock poisoned");
        let entry = guard.get_mut(key)?;
        entry.ref_count += 1;
        Some(entry.handle.clone())
    }

    /// Inserts a newly established bastion handle with an initial reference count of 1.
    pub fn insert(&self, key: BastionPoolKey, handle: T) {
        let mut guard = self.entries.write().expect("bastion pool rwlock poisoned");
        guard.insert(
            key,
            PooledEntry {
                handle,
                ref_count: 1,
            },
        );
    }

    /// Releases a reference; returns `Some(handle)` when the last dependent session disconnects
    /// so the caller can close the underlying SSH transport cleanly.
    pub fn release(&self, key: &BastionPoolKey) -> Option<T> {
        let mut guard = self.entries.write().expect("bastion pool rwlock poisoned");
        let should_remove = if let Some(entry) = guard.get_mut(key) {
            entry.ref_count = entry.ref_count.saturating_sub(1);
            entry.ref_count == 0
        } else {
            false
        };

        if should_remove {
            guard.remove(key).map(|e| e.handle)
        } else {
            None
        }
    }

    pub fn active_count(&self) -> usize {
        self.entries
            .read()
            .expect("bastion pool rwlock poisoned")
            .len()
    }

    pub fn ref_count(&self, key: &BastionPoolKey) -> usize {
        self.entries
            .read()
            .expect("bastion pool rwlock poisoned")
            .get(key)
            .map_or(0, |e| e.ref_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bastion_pool_multiplexes_and_evicts_when_last_session_closes() {
        let pool: BastionPool<&'static str> = BastionPool::new();
        let key = BastionPoolKey {
            host_id: Uuid::new_v4(),
            upstream_chain_ids: vec![],
        };

        assert!(pool.acquire(&key).is_none());
        pool.insert(key.clone(), "bastion-handle-1");
        assert_eq!(pool.active_count(), 1);
        assert_eq!(pool.ref_count(&key), 1);

        // Second downstream target reuses same bastion handle
        assert_eq!(pool.acquire(&key), Some("bastion-handle-1"));
        assert_eq!(pool.ref_count(&key), 2);

        // First target disconnects: handle must stay alive
        assert!(pool.release(&key).is_none());
        assert_eq!(pool.active_count(), 1);
        assert_eq!(pool.ref_count(&key), 1);

        // Second target disconnects: handle evicted and returned for teardown
        assert_eq!(pool.release(&key), Some("bastion-handle-1"));
        assert_eq!(pool.active_count(), 0);
    }
}

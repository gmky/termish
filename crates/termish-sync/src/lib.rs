use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("sync I/O error: {0}")]
    Io(String),

    #[error("sync serialization error: {0}")]
    Serialization(String),

    #[error("sync backend error: {0}")]
    Backend(String),
}

/// Zero-knowledge encrypted vault record exchanged with pluggable sync backends.
/// Backends only ever observe non-sensitive envelope metadata and AEAD ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncEnvelope {
    pub id: Uuid,
    pub item_type: String,
    pub revision: u64,
    pub updated_at: DateTime<Utc>,
    pub deleted: bool,
    pub nonce: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Deterministic conflict resolution between local and remote encrypted envelopes.
pub fn resolve_lww<'a>(local: &'a SyncEnvelope, remote: &'a SyncEnvelope) -> &'a SyncEnvelope {
    if remote.revision > local.revision
        || (remote.revision == local.revision && remote.updated_at > local.updated_at)
    {
        remote
    } else {
        local
    }
}

#[async_trait]
pub trait SyncAdapter: Send + Sync {
    fn adapter_name(&self) -> &str;
    async fn pull_since(&self, since_revision: u64) -> Result<Vec<SyncEnvelope>, SyncError>;
    async fn push(&self, envelopes: &[SyncEnvelope]) -> Result<(), SyncError>;
}

/// Zero-server folder sync adapter suitable for iCloud Drive, Dropbox, OneDrive, or Syncthing.
/// Persists each encrypted envelope atomically under `<root>/envelopes/<uuid>.json`.
#[derive(Debug, Clone)]
pub struct FolderSyncAdapter {
    root: PathBuf,
}

impl FolderSyncAdapter {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn envelopes_dir(&self) -> PathBuf {
        self.root.join("envelopes")
    }
}

#[async_trait]
impl SyncAdapter for FolderSyncAdapter {
    fn adapter_name(&self) -> &str {
        "folder"
    }

    async fn pull_since(&self, since_revision: u64) -> Result<Vec<SyncEnvelope>, SyncError> {
        let dir = self.envelopes_dir();
        if !dir.exists() {
            return Ok(Vec::new());
        }

        let entries = fs::read_dir(&dir).map_err(|e| {
            SyncError::Io(format!(
                "failed reading sync folder '{}': {e}",
                dir.display()
            ))
        })?;

        let mut envelopes = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let content = fs::read_to_string(&path).map_err(|e| {
                SyncError::Io(format!("failed reading envelope '{}': {e}", path.display()))
            })?;
            let env: SyncEnvelope = serde_json::from_str(&content)
                .map_err(|e| SyncError::Serialization(format!("invalid envelope JSON: {e}")))?;
            if env.revision >= since_revision {
                envelopes.push(env);
            }
        }

        Ok(envelopes)
    }

    async fn push(&self, envelopes: &[SyncEnvelope]) -> Result<(), SyncError> {
        let dir = self.envelopes_dir();
        fs::create_dir_all(&dir).map_err(|e| {
            SyncError::Io(format!(
                "failed creating sync folder '{}': {e}",
                dir.display()
            ))
        })?;

        for env in envelopes {
            let target = dir.join(format!("{}.json", env.id));
            let tmp = dir.join(format!(".{}.tmp", env.id));
            let payload = serde_json::to_vec_pretty(env)
                .map_err(|e| SyncError::Serialization(e.to_string()))?;
            fs::write(&tmp, payload)
                .map_err(|e| SyncError::Io(format!("failed writing temp envelope: {e}")))?;
            fs::rename(&tmp, &target)
                .map_err(|e| SyncError::Io(format!("failed committing envelope: {e}")))?;
        }
        Ok(())
    }
}

/// Outcome of a bidirectional zero-knowledge sync pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoWaySyncPlan {
    pub to_apply_locally: Vec<SyncEnvelope>,
    pub to_push_remotely: Vec<SyncEnvelope>,
}

/// Computes the bidirectional delta between local and remote encrypted envelopes using LWW.
pub fn compute_two_way_plan(local: &[SyncEnvelope], remote: &[SyncEnvelope]) -> TwoWaySyncPlan {
    let local_map: HashMap<Uuid, &SyncEnvelope> = local.iter().map(|e| (e.id, e)).collect();
    let remote_map: HashMap<Uuid, &SyncEnvelope> = remote.iter().map(|e| (e.id, e)).collect();

    let mut to_apply_locally = Vec::new();
    let mut to_push_remotely = Vec::new();

    for (&id, &r_env) in &remote_map {
        match local_map.get(&id) {
            None => to_apply_locally.push(r_env.clone()),
            Some(&l_env) => {
                if l_env != r_env {
                    let winner = resolve_lww(l_env, r_env);
                    if winner == r_env {
                        to_apply_locally.push(r_env.clone());
                    } else {
                        to_push_remotely.push(l_env.clone());
                    }
                }
            }
        }
    }

    for (&id, &l_env) in &local_map {
        if !remote_map.contains_key(&id) {
            to_push_remotely.push(l_env.clone());
        }
    }

    TwoWaySyncPlan {
        to_apply_locally,
        to_push_remotely,
    }
}

/// Executes a full bidirectional sync against any `SyncAdapter`, pushing newer local envelopes
/// and returning newer remote envelopes ready to apply locally.
pub async fn run_two_way_sync(
    local: &[SyncEnvelope],
    adapter: &dyn SyncAdapter,
) -> Result<TwoWaySyncPlan, SyncError> {
    let remote = adapter.pull_since(0).await?;
    let plan = compute_two_way_plan(local, &remote);
    if !plan.to_push_remotely.is_empty() {
        adapter.push(&plan.to_push_remotely).await?;
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use chrono::Duration;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn lww_prefers_higher_revision_then_newer_timestamp() {
        let now = Utc::now();
        let id = Uuid::new_v4();

        let local = SyncEnvelope {
            id,
            item_type: "host".into(),
            revision: 2,
            updated_at: now,
            deleted: false,
            nonce: vec![1; 24],
            ciphertext: vec![0xAA; 16],
        };
        let remote_higher_rev = SyncEnvelope {
            revision: 3,
            updated_at: now - Duration::seconds(10),
            ..local.clone()
        };
        assert_eq!(resolve_lww(&local, &remote_higher_rev).revision, 3);

        let remote_same_rev_newer = SyncEnvelope {
            revision: 2,
            updated_at: now + Duration::seconds(5),
            ..local.clone()
        };
        assert_eq!(
            resolve_lww(&local, &remote_same_rev_newer).updated_at,
            remote_same_rev_newer.updated_at
        );
    }

    #[tokio::test]
    async fn folder_sync_adapter_converges_two_devices_with_lww() {
        let dir = tempdir().unwrap();
        let adapter = FolderSyncAdapter::new(dir.path().join("icloud-termish"));
        let now = Utc::now();

        let shared_id = Uuid::new_v4();
        let dev_a_only = Uuid::new_v4();
        let dev_b_only = Uuid::new_v4();

        let device_a_envelopes = vec![
            SyncEnvelope {
                id: shared_id,
                item_type: "host".into(),
                revision: 1,
                updated_at: now,
                deleted: false,
                nonce: vec![1; 24],
                ciphertext: b"ciphertext-v1".to_vec(),
            },
            SyncEnvelope {
                id: dev_a_only,
                item_type: "snippet".into(),
                revision: 1,
                updated_at: now,
                deleted: false,
                nonce: vec![2; 24],
                ciphertext: b"ciphertext-a".to_vec(),
            },
        ];

        // Device A pushes first
        let plan_a1 = run_two_way_sync(&device_a_envelopes, &adapter)
            .await
            .unwrap();
        assert!(plan_a1.to_apply_locally.is_empty());
        assert_eq!(plan_a1.to_push_remotely.len(), 2);

        // Device B has a newer revision of shared_id plus its own item
        let device_b_envelopes = vec![
            SyncEnvelope {
                id: shared_id,
                item_type: "host".into(),
                revision: 2,
                updated_at: now + Duration::seconds(10),
                deleted: false,
                nonce: vec![3; 24],
                ciphertext: b"ciphertext-v2-winner".to_vec(),
            },
            SyncEnvelope {
                id: dev_b_only,
                item_type: "host".into(),
                revision: 1,
                updated_at: now,
                deleted: false,
                nonce: vec![4; 24],
                ciphertext: b"ciphertext-b".to_vec(),
            },
        ];

        let plan_b = run_two_way_sync(&device_b_envelopes, &adapter)
            .await
            .unwrap();
        // Device B pulls dev_a_only and pushes shared_id(v2) + dev_b_only
        assert_eq!(plan_b.to_apply_locally.len(), 1);
        assert_eq!(plan_b.to_apply_locally[0].id, dev_a_only);
        assert_eq!(plan_b.to_push_remotely.len(), 2);

        // Device A syncs again -> pulls shared_id(v2) and dev_b_only
        let plan_a2 = run_two_way_sync(&device_a_envelopes, &adapter)
            .await
            .unwrap();
        assert_eq!(plan_a2.to_apply_locally.len(), 2);
        let updated_shared = plan_a2
            .to_apply_locally
            .iter()
            .find(|e| e.id == shared_id)
            .unwrap();
        assert_eq!(updated_shared.revision, 2);
        assert_eq!(updated_shared.ciphertext, b"ciphertext-v2-winner");
    }
}

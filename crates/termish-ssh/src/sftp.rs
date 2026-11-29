use std::path::Path;

use russh::client;
use russh_sftp::client::SftpSession;
use serde::{Deserialize, Serialize};

use crate::client::TermishClientHandler;
use crate::error::{Result, SshError};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: Option<u64>,
}

/// High-level SFTP client multiplexed over an active `russh` session (including bastion-proxied sessions).
pub struct SftpClient {
    session: SftpSession,
}

impl SftpClient {
    /// Opens an SFTP subsystem channel on an existing authenticated SSH handle (zero re-authentication).
    pub async fn open_on_handle(handle: &client::Handle<TermishClientHandler>) -> Result<Self> {
        let channel = handle
            .channel_open_session()
            .await
            .map_err(|e| SshError::Transport(format!("failed opening SFTP channel: {e}")))?;

        channel
            .request_subsystem(true, "sftp")
            .await
            .map_err(|e| SshError::Transport(format!("failed requesting SFTP subsystem: {e}")))?;

        let session = SftpSession::new(channel.into_stream())
            .await
            .map_err(|e| SshError::Transport(format!("SFTP handshake failed: {e}")))?;

        Ok(Self { session })
    }

    pub async fn canonicalize(&self, path: &str) -> Result<String> {
        let resolved =
            self.session.canonicalize(path).await.map_err(|e| {
                SshError::Transport(format!("SFTP canonicalize '{path}' failed: {e}"))
            })?;
        Ok(resolved.to_string())
    }

    pub async fn list_dir(&self, path: &str) -> Result<Vec<SftpEntry>> {
        let entries = self
            .session
            .read_dir(path)
            .await
            .map_err(|e| SshError::Transport(format!("SFTP list_dir '{path}' failed: {e}")))?;

        let base = path.trim_end_matches('/');
        let mut out = Vec::new();
        for entry in entries {
            let name = entry.file_name();
            if name == "." || name == ".." {
                continue;
            }
            let meta = entry.metadata();
            let full_path = if base.is_empty() {
                format!("/{name}")
            } else {
                format!("{base}/{name}")
            };
            out.push(SftpEntry {
                name,
                path: full_path,
                is_dir: meta.is_dir(),
                size: meta.size.unwrap_or(0),
                modified_unix: meta.mtime.map(u64::from),
            });
        }

        out.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok(out)
    }

    pub async fn read_bytes(&self, remote_path: &str) -> Result<Vec<u8>> {
        self.session
            .read(remote_path)
            .await
            .map_err(|e| SshError::Transport(format!("SFTP read '{remote_path}' failed: {e}")))
    }

    pub async fn write_bytes(&self, remote_path: &str, data: &[u8]) -> Result<()> {
        self.session
            .write(remote_path, data)
            .await
            .map_err(|e| SshError::Transport(format!("SFTP write '{remote_path}' failed: {e}")))
    }

    pub async fn upload_file(&self, local_path: &Path, remote_path: &str) -> Result<u64> {
        let bytes = tokio::fs::read(local_path).await.map_err(|e| {
            SshError::Transport(format!(
                "failed reading local file '{}': {e}",
                local_path.display()
            ))
        })?;
        let len = bytes.len() as u64;
        self.write_bytes(remote_path, &bytes).await?;
        Ok(len)
    }

    pub async fn download_file(&self, remote_path: &str, local_path: &Path) -> Result<u64> {
        let bytes = self.read_bytes(remote_path).await?;
        let len = bytes.len() as u64;
        if let Some(parent) = local_path.parent()
            && !parent.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(parent).await.map_err(|e| {
                SshError::Transport(format!(
                    "failed creating local directory '{}': {e}",
                    parent.display()
                ))
            })?;
        }
        tokio::fs::write(local_path, &bytes).await.map_err(|e| {
            SshError::Transport(format!(
                "failed writing local file '{}': {e}",
                local_path.display()
            ))
        })?;
        Ok(len)
    }

    pub async fn create_dir(&self, remote_path: &str) -> Result<()> {
        self.session
            .create_dir(remote_path)
            .await
            .map_err(|e| SshError::Transport(format!("SFTP mkdir '{remote_path}' failed: {e}")))
    }

    pub async fn remove_file(&self, remote_path: &str) -> Result<()> {
        self.session
            .remove_file(remote_path)
            .await
            .map_err(|e| SshError::Transport(format!("SFTP remove '{remote_path}' failed: {e}")))
    }

    pub async fn rename(&self, old_path: &str, new_path: &str) -> Result<()> {
        self.session
            .rename(old_path, new_path)
            .await
            .map_err(|e| SshError::Transport(format!("SFTP rename failed: {e}")))
    }

    pub async fn close(self) -> Result<()> {
        self.session
            .close()
            .await
            .map_err(|e| SshError::Transport(format!("SFTP close failed: {e}")))
    }
}

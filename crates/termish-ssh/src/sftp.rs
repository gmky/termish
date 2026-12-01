use std::path::Path;
use std::time::{Duration, Instant};

use russh::client;
use russh_sftp::client::SftpSession;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::client::TermishClientHandler;
use crate::error::{Result, SshError};

const TRANSFER_CHUNK_BYTES: usize = 64 * 1024;
const PROGRESS_EMIT_INTERVAL: Duration = Duration::from_millis(50);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SftpEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
    pub modified_unix: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SftpTransferProgress {
    pub transferred_bytes: u64,
    pub total_bytes: u64,
    pub percent: f64,
}

impl SftpTransferProgress {
    pub fn new(transferred_bytes: u64, total_bytes: u64) -> Self {
        Self {
            transferred_bytes,
            total_bytes,
            percent: calc_percent(transferred_bytes, total_bytes),
        }
    }
}

pub fn calc_percent(transferred_bytes: u64, total_bytes: u64) -> f64 {
    if total_bytes == 0 {
        return 100.0;
    }
    ((transferred_bytes as f64 / total_bytes as f64) * 100.0).clamp(0.0, 100.0)
}

async fn copy_with_progress<R, W, F>(
    reader: &mut R,
    writer: &mut W,
    total_bytes: u64,
    mut on_progress: F,
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    F: FnMut(SftpTransferProgress),
{
    on_progress(SftpTransferProgress {
        transferred_bytes: 0,
        total_bytes,
        percent: if total_bytes == 0 { 100.0 } else { 0.0 },
    });

    let mut buf = vec![0u8; TRANSFER_CHUNK_BYTES];
    let mut transferred: u64 = 0;
    let mut last_emit = Instant::now();
    let mut last_percent: f64 = 0.0;

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        transferred = transferred.saturating_add(n as u64);

        let effective_total = total_bytes.max(transferred);
        let pct = calc_percent(transferred, effective_total);
        if last_emit.elapsed() >= PROGRESS_EMIT_INTERVAL || (pct - last_percent) >= 5.0 {
            on_progress(SftpTransferProgress {
                transferred_bytes: transferred,
                total_bytes: effective_total,
                percent: pct,
            });
            last_emit = Instant::now();
            last_percent = pct;
        }
    }

    writer.flush().await?;

    let final_total = total_bytes.max(transferred);
    on_progress(SftpTransferProgress {
        transferred_bytes: transferred,
        total_bytes: final_total,
        percent: 100.0,
    });

    Ok(transferred)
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
        self.upload_file_with_progress(local_path, remote_path, |_| {})
            .await
    }

    pub async fn upload_file_with_progress<F>(
        &self,
        local_path: &Path,
        remote_path: &str,
        on_progress: F,
    ) -> Result<u64>
    where
        F: FnMut(SftpTransferProgress),
    {
        let mut local_file = tokio::fs::File::open(local_path).await.map_err(|e| {
            SshError::Transport(format!(
                "failed opening local file '{}': {e}",
                local_path.display()
            ))
        })?;
        let total_bytes = local_file
            .metadata()
            .await
            .map_err(|e| {
                SshError::Transport(format!(
                    "failed reading metadata for '{}': {e}",
                    local_path.display()
                ))
            })?
            .len();

        let mut remote_file =
            self.session.create(remote_path).await.map_err(|e| {
                SshError::Transport(format!("SFTP create '{remote_path}' failed: {e}"))
            })?;

        let transferred =
            copy_with_progress(&mut local_file, &mut remote_file, total_bytes, on_progress)
                .await
                .map_err(|e| {
                    SshError::Transport(format!("SFTP upload '{remote_path}' failed: {e}"))
                })?;

        remote_file
            .close()
            .await
            .map_err(|e| SshError::Transport(format!("SFTP close '{remote_path}' failed: {e}")))?;

        Ok(transferred)
    }

    pub async fn download_file(&self, remote_path: &str, local_path: &Path) -> Result<u64> {
        self.download_file_with_progress(remote_path, local_path, |_| {})
            .await
    }

    pub async fn download_file_with_progress<F>(
        &self,
        remote_path: &str,
        local_path: &Path,
        on_progress: F,
    ) -> Result<u64>
    where
        F: FnMut(SftpTransferProgress),
    {
        let mut remote_file =
            self.session.open(remote_path).await.map_err(|e| {
                SshError::Transport(format!("SFTP open '{remote_path}' failed: {e}"))
            })?;
        let total_bytes = remote_file
            .metadata()
            .await
            .ok()
            .and_then(|meta| meta.size)
            .unwrap_or(0);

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

        let mut local_file = tokio::fs::File::create(local_path).await.map_err(|e| {
            SshError::Transport(format!(
                "failed creating local file '{}': {e}",
                local_path.display()
            ))
        })?;

        let transferred =
            copy_with_progress(&mut remote_file, &mut local_file, total_bytes, on_progress)
                .await
                .map_err(|e| {
                    SshError::Transport(format!("SFTP download '{remote_path}' failed: {e}"))
                })?;

        let _ = remote_file.close().await;

        Ok(transferred)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn calc_percent_handles_zero_partial_and_overflow() {
        assert_eq!(calc_percent(0, 0), 100.0);
        assert_eq!(calc_percent(0, 1000), 0.0);
        assert_eq!(calc_percent(250, 1000), 25.0);
        assert_eq!(calc_percent(1000, 1000), 100.0);
        assert_eq!(calc_percent(1500, 1000), 100.0);
    }

    #[tokio::test]
    async fn copy_with_progress_streams_multiple_chunks_and_reports_percentages() {
        let payload = vec![0xABu8; TRANSFER_CHUNK_BYTES * 4 + 123];
        let total = payload.len() as u64;
        let mut src = std::io::Cursor::new(payload.clone());
        let mut dst = Vec::new();
        let mut events = Vec::new();

        let written = copy_with_progress(&mut src, &mut dst, total, |p| events.push(p))
            .await
            .unwrap();

        assert_eq!(written, total);
        assert_eq!(dst, payload);
        assert!(events.len() >= 3);
        assert_eq!(events.first().unwrap().transferred_bytes, 0);
        assert_eq!(events.first().unwrap().percent, 0.0);
        assert_eq!(events.last().unwrap().transferred_bytes, total);
        assert_eq!(events.last().unwrap().percent, 100.0);
        for window in events.windows(2) {
            assert!(window[1].transferred_bytes >= window[0].transferred_bytes);
            assert!(window[1].percent >= window[0].percent);
        }
    }

    #[tokio::test]
    async fn copy_with_progress_handles_empty_file() {
        let mut src = std::io::Cursor::new(Vec::<u8>::new());
        let mut dst = Vec::new();
        let mut events = Vec::new();

        let written = copy_with_progress(&mut src, &mut dst, 0, |p| events.push(p))
            .await
            .unwrap();

        assert_eq!(written, 0);
        assert!(dst.is_empty());
        assert_eq!(events.last().unwrap().percent, 100.0);
    }
}

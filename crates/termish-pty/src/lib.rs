use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use portable_pty::{CommandBuilder, MasterPty, PtySize as NativePtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tokio::sync::mpsc;
use tracing::{debug, warn};
use uuid::Uuid;

#[derive(Debug, Error)]
pub enum PtyError {
    #[error("failed to open PTY pair: {0}")]
    OpenPairFailed(String),

    #[error("failed to spawn local shell '{shell}': {reason}")]
    SpawnFailed { shell: String, reason: String },

    #[error("failed to write to PTY: {0}")]
    WriteFailed(String),

    #[error("failed to resize PTY: {0}")]
    ResizeFailed(String),

    #[error("invalid terminal dimensions: {cols}x{rows}")]
    InvalidSize { cols: u16, rows: u16 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct PtySize {
    pub cols: u16,
    pub rows: u16,
}

impl PtySize {
    pub fn validated(cols: u16, rows: u16) -> Result<Self, PtyError> {
        if cols == 0 || rows == 0 {
            return Err(PtyError::InvalidSize { cols, rows });
        }
        Ok(Self { cols, rows })
    }

    fn to_native(self) -> NativePtySize {
        NativePtySize {
            rows: self.rows,
            cols: self.cols,
            pixel_width: 0,
            pixel_height: 0,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LocalShellConfig {
    pub shell: String,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub size: PtySize,
}

impl Default for LocalShellConfig {
    fn default() -> Self {
        Self {
            shell: detect_default_shell(),
            args: Vec::new(),
            cwd: None,
            size: PtySize {
                cols: 120,
                rows: 36,
            },
        }
    }
}

/// Detects the user's preferred interactive shell across Unix and Windows platforms.
pub fn detect_default_shell() -> String {
    #[cfg(windows)]
    {
        std::env::var("COMSPEC").unwrap_or_else(|_| "powershell.exe".into())
    }
    #[cfg(not(windows))]
    {
        std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into())
    }
}

/// Events emitted by an active local PTY session.
#[derive(Debug, Clone)]
pub enum PtyEvent {
    Output(Vec<u8>),
    Exited,
}

/// Handle to a running local PTY process with thread-safe write/resize/kill controls.
pub struct PtySession {
    id: Uuid,
    master: Mutex<Box<dyn MasterPty + Send>>,
    writer: Mutex<Box<dyn Write + Send>>,
    child: Arc<Mutex<Box<dyn portable_pty::Child + Send + Sync>>>,
}

impl PtySession {
    /// Spawns a new local shell PTY and returns both the control handle and a bounded event stream.
    pub fn spawn(config: LocalShellConfig) -> Result<(Self, mpsc::Receiver<PtyEvent>), PtyError> {
        let size = PtySize::validated(config.size.cols, config.size.rows)?;
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(size.to_native())
            .map_err(|e| PtyError::OpenPairFailed(e.to_string()))?;

        let mut cmd = CommandBuilder::new(&config.shell);
        for arg in &config.args {
            cmd.arg(arg);
        }
        cmd.env("TERM", "xterm-256color");
        if let Some(cwd) = &config.cwd {
            cmd.cwd(cwd);
        }

        let child = pair
            .slave
            .spawn_command(cmd)
            .map_err(|e| PtyError::SpawnFailed {
                shell: config.shell.clone(),
                reason: e.to_string(),
            })?;

        // Drop slave side in parent so EOF propagates cleanly when child exits.
        drop(pair.slave);

        let mut reader = pair
            .master
            .try_clone_reader()
            .map_err(|e| PtyError::OpenPairFailed(e.to_string()))?;
        let writer = pair
            .master
            .take_writer()
            .map_err(|e| PtyError::OpenPairFailed(e.to_string()))?;

        let id = Uuid::new_v4();
        let child = Arc::new(Mutex::new(child));
        let (tx, rx) = mpsc::channel::<PtyEvent>(256);

        let reader_id = id;
        std::thread::Builder::new()
            .name(format!("termish-pty-{reader_id}"))
            .spawn(move || {
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            if tx
                                .blocking_send(PtyEvent::Output(buf[..n].to_vec()))
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(err) => {
                            debug!(session_id = %reader_id, error = %err, "PTY reader stopped");
                            break;
                        }
                    }
                }
                let _ = tx.blocking_send(PtyEvent::Exited);
            })
            .map_err(|e| PtyError::SpawnFailed {
                shell: config.shell.clone(),
                reason: e.to_string(),
            })?;

        Ok((
            Self {
                id,
                master: Mutex::new(pair.master),
                writer: Mutex::new(writer),
                child,
            },
            rx,
        ))
    }

    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn write(&self, data: &[u8]) -> Result<(), PtyError> {
        let mut writer = self.writer.lock().expect("pty writer mutex poisoned");
        writer
            .write_all(data)
            .and_then(|()| writer.flush())
            .map_err(|e| PtyError::WriteFailed(e.to_string()))
    }

    pub fn resize(&self, size: PtySize) -> Result<(), PtyError> {
        let validated = PtySize::validated(size.cols, size.rows)?;
        self.master
            .lock()
            .expect("pty master mutex poisoned")
            .resize(validated.to_native())
            .map_err(|e| PtyError::ResizeFailed(e.to_string()))
    }

    pub fn close(&self) {
        if let Ok(mut child) = self.child.lock()
            && let Err(err) = child.kill()
        {
            warn!(session_id = %self.id, error = %err, "failed to kill PTY child");
        }
    }
}

impl Drop for PtySession {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[test]
    fn validates_pty_dimensions() {
        assert!(PtySize::validated(80, 24).is_ok());
        assert!(PtySize::validated(0, 24).is_err());
        assert!(PtySize::validated(80, 0).is_err());
    }

    #[test]
    fn detects_non_empty_default_shell() {
        assert!(!detect_default_shell().is_empty());
    }

    #[tokio::test]
    async fn spawns_local_pty_streams_output_and_resizes() {
        let cfg = LocalShellConfig {
            shell: if cfg!(windows) {
                "cmd.exe".into()
            } else {
                "/bin/sh".into()
            },
            args: Vec::new(),
            cwd: None,
            size: PtySize { cols: 80, rows: 24 },
        };

        let (session, mut rx) = PtySession::spawn(cfg).expect("spawn local pty");
        session
            .resize(PtySize {
                cols: 110,
                rows: 32,
            })
            .expect("resize pty");
        session
            .write(b"echo termish_pty_marker\nexit\n")
            .expect("write command");

        let mut collected = String::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

        while tokio::time::Instant::now() < deadline {
            match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                Ok(Some(PtyEvent::Output(bytes))) => {
                    collected.push_str(&String::from_utf8_lossy(&bytes));
                }
                Ok(Some(PtyEvent::Exited)) | Ok(None) => {
                    break;
                }
                Err(_) => {
                    if collected.contains("termish_pty_marker") {
                        break;
                    }
                }
            }
        }

        session.close();
        assert!(
            collected.contains("termish_pty_marker"),
            "expected marker in PTY output, got: {collected:?}"
        );
    }
}

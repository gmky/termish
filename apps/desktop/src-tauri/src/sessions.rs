use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use secrecy::SecretString;
use serde::{Deserialize, Serialize};
use tauri::async_runtime;
use termish_core::TunnelKind;
use termish_pty::{LocalShellConfig, PtyEvent, PtySession, PtySize};
use termish_ssh::{
    ActiveTunnelInfo, HostKeyCallback, HostKeyDecision, HostKeyPrompt, KnownHostsStore,
    RunningTunnel, SessionState, SftpClient, SftpEntry, SshAuth, SshConnectRequest, SshEvent,
    SshHopConfig, SshManager, SshSession,
};
use tokio::sync::{RwLock, oneshot};
use uuid::Uuid;

/// Structured lifecycle events streamed over a session's status channel.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionStatusEvent {
    StateChanged {
        session_id: Uuid,
        state: SessionState,
    },
    HostKeyPrompt {
        prompt_id: Uuid,
        prompt: HostKeyPrompt,
    },
    Closed {
        session_id: Uuid,
        exit_status: Option<u32>,
    },
    Error {
        session_id: Uuid,
        message: String,
    },
}

#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SshAuthInput {
    Password {
        password: String,
    },
    KeyFile {
        path: String,
        passphrase: Option<String>,
    },
    PrivateKeyPem {
        pem: String,
        passphrase: Option<String>,
    },
    SshAgent {
        socket_override: Option<String>,
    },
}

impl From<SshAuthInput> for SshAuth {
    fn from(input: SshAuthInput) -> Self {
        match input {
            SshAuthInput::Password { password } => SshAuth::Password(SecretString::from(password)),
            SshAuthInput::KeyFile { path, passphrase } => SshAuth::PrivateKeyFile {
                path: PathBuf::from(path),
                passphrase: passphrase.filter(|p| !p.is_empty()).map(SecretString::from),
            },
            SshAuthInput::PrivateKeyPem { pem, passphrase } => SshAuth::PrivateKeyPem {
                pem: SecretString::from(pem),
                passphrase: passphrase.filter(|p| !p.is_empty()).map(SecretString::from),
            },
            SshAuthInput::SshAgent { socket_override } => SshAuth::SshAgent {
                socket_override: socket_override.filter(|s| !s.is_empty()).map(PathBuf::from),
            },
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct SshHopInput {
    pub host_id: Option<Uuid>,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuthInput,
    #[serde(default = "default_keepalive")]
    pub keepalive_interval_secs: u64,
    #[serde(default)]
    pub proxy_command: Option<String>,
}

fn default_keepalive() -> u64 {
    30
}

impl From<SshHopInput> for SshHopConfig {
    fn from(input: SshHopInput) -> Self {
        Self {
            host_id: input.host_id,
            hostname: input.hostname,
            port: input.port,
            username: input.username,
            auth: input.auth.into(),
            keepalive_interval_secs: input.keepalive_interval_secs,
            proxy_command: input.proxy_command.filter(|c| !c.trim().is_empty()),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct ConnectSshInput {
    pub target: SshHopInput,
    #[serde(default)]
    pub jump_hops: Vec<SshHopInput>,
    #[serde(default = "default_cols")]
    pub cols: u16,
    #[serde(default = "default_rows")]
    pub rows: u16,
}

fn default_cols() -> u16 {
    120
}

fn default_rows() -> u16 {
    36
}

impl ConnectSshInput {
    pub fn into_request(self, session_id: Uuid) -> SshConnectRequest {
        SshConnectRequest {
            session_id,
            target: self.target.into(),
            jump_hops: self.jump_hops.into_iter().map(Into::into).collect(),
            cols: self.cols,
            rows: self.rows,
            term: "xterm-256color".into(),
            known_hosts_path: KnownHostsStore::default_path(),
        }
    }
}

pub enum ActiveSession {
    Local(Arc<PtySession>),
    Ssh(SshSession),
}

/// Coordinates all live local PTY and SSH sessions, SFTP clients, tunnels, and TOFU prompts.
#[derive(Default)]
pub struct SessionManager {
    sessions: Arc<RwLock<HashMap<Uuid, ActiveSession>>>,
    sftp_clients: Arc<RwLock<HashMap<Uuid, Arc<SftpClient>>>>,
    tunnels: Arc<RwLock<HashMap<Uuid, RunningTunnel>>>,
    pending_host_keys: Arc<Mutex<HashMap<Uuid, oneshot::Sender<HostKeyDecision>>>>,
    ssh: SshManager,
}

impl SessionManager {
    pub fn new() -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            sftp_clients: Arc::new(RwLock::new(HashMap::new())),
            tunnels: Arc::new(RwLock::new(HashMap::new())),
            pending_host_keys: Arc::new(Mutex::new(HashMap::new())),
            ssh: SshManager::new(),
        }
    }

    pub fn active_bastion_count(&self) -> usize {
        self.ssh.active_bastion_count()
    }

    pub async fn active_session_count(&self) -> usize {
        self.sessions.read().await.len()
    }

    /// Spawns a local PTY shell session and streams raw output + lifecycle events to callbacks.
    pub async fn spawn_local<FOut, FStatus>(
        &self,
        config: LocalShellConfig,
        on_output: FOut,
        on_status: FStatus,
    ) -> Result<Uuid, String>
    where
        FOut: Fn(Vec<u8>) + Send + Sync + 'static,
        FStatus: Fn(SessionStatusEvent) + Send + Sync + 'static,
    {
        let (pty, mut rx) = PtySession::spawn(config).map_err(|e| e.to_string())?;
        let session_id = pty.id();
        self.sessions
            .write()
            .await
            .insert(session_id, ActiveSession::Local(Arc::new(pty)));

        on_status(SessionStatusEvent::StateChanged {
            session_id,
            state: SessionState::Connected,
        });

        let sessions = self.sessions.clone();
        async_runtime::spawn(async move {
            while let Some(event) = rx.recv().await {
                match event {
                    PtyEvent::Output(bytes) => on_output(bytes),
                    PtyEvent::Exited => break,
                }
            }
            sessions.write().await.remove(&session_id);
            on_status(SessionStatusEvent::Closed {
                session_id,
                exit_status: None,
            });
        });

        Ok(session_id)
    }

    /// Initiates an SSH connection (direct or via bastion jump hops) in the background so TOFU
    /// prompts can be answered interactively while the session connects.
    pub fn connect_ssh<FOut, FStatus>(
        &self,
        input: ConnectSshInput,
        on_output: FOut,
        on_status: FStatus,
    ) -> Uuid
    where
        FOut: Fn(Vec<u8>) + Send + Sync + 'static,
        FStatus: Fn(SessionStatusEvent) + Send + Sync + 'static,
    {
        let session_id = Uuid::new_v4();
        let request = input.into_request(session_id);
        self.connect_ssh_request(request, on_output, on_status)
    }

    pub fn connect_ssh_request<FOut, FStatus>(
        &self,
        request: SshConnectRequest,
        on_output: FOut,
        on_status: FStatus,
    ) -> Uuid
    where
        FOut: Fn(Vec<u8>) + Send + Sync + 'static,
        FStatus: Fn(SessionStatusEvent) + Send + Sync + 'static,
    {
        let session_id = request.session_id;
        let ssh = self.ssh.clone();
        let sessions = self.sessions.clone();
        let pending_host_keys = self.pending_host_keys.clone();
        let on_status = Arc::new(on_status);

        let status_for_cb = on_status.clone();
        let host_key_cb: HostKeyCallback = Arc::new(move |prompt| {
            let pending = pending_host_keys.clone();
            let emit = status_for_cb.clone();
            Box::pin(async move {
                let prompt_id = Uuid::new_v4();
                let (tx, rx) = oneshot::channel();
                pending
                    .lock()
                    .expect("pending host keys mutex poisoned")
                    .insert(prompt_id, tx);

                emit(SessionStatusEvent::HostKeyPrompt { prompt_id, prompt });

                rx.await.unwrap_or(HostKeyDecision::Reject)
            })
        });

        on_status(SessionStatusEvent::StateChanged {
            session_id,
            state: SessionState::ResolvingCredentials,
        });

        async_runtime::spawn(async move {
            match ssh.connect_interactive(request, host_key_cb).await {
                Ok((session, mut rx)) => {
                    sessions
                        .write()
                        .await
                        .insert(session_id, ActiveSession::Ssh(session));

                    while let Some(event) = rx.recv().await {
                        match event {
                            SshEvent::StateChanged(state) => {
                                on_status(SessionStatusEvent::StateChanged { session_id, state });
                            }
                            SshEvent::Output(bytes) => on_output(bytes),
                            SshEvent::Closed { exit_status } => {
                                sessions.write().await.remove(&session_id);
                                on_status(SessionStatusEvent::Closed {
                                    session_id,
                                    exit_status,
                                });
                                return;
                            }
                        }
                    }

                    sessions.write().await.remove(&session_id);
                    on_status(SessionStatusEvent::Closed {
                        session_id,
                        exit_status: None,
                    });
                }
                Err(err) => {
                    on_status(SessionStatusEvent::Error {
                        session_id,
                        message: err.to_string(),
                    });
                    on_status(SessionStatusEvent::StateChanged {
                        session_id,
                        state: SessionState::Failed {
                            message: err.to_string(),
                        },
                    });
                }
            }
        });

        session_id
    }

    pub async fn write(&self, session_id: Uuid, data: Vec<u8>) -> Result<(), String> {
        let guard = self.sessions.read().await;
        match guard.get(&session_id) {
            Some(ActiveSession::Local(pty)) => pty.write(&data).map_err(|e| e.to_string()),
            Some(ActiveSession::Ssh(ssh)) => ssh.write(data).await.map_err(|e| e.to_string()),
            None => Err(format!("session not found: {session_id}")),
        }
    }

    pub async fn resize(&self, session_id: Uuid, cols: u16, rows: u16) -> Result<(), String> {
        let guard = self.sessions.read().await;
        match guard.get(&session_id) {
            Some(ActiveSession::Local(pty)) => pty
                .resize(PtySize { cols, rows })
                .map_err(|e| e.to_string()),
            Some(ActiveSession::Ssh(ssh)) => {
                ssh.resize(cols, rows).await.map_err(|e| e.to_string())
            }
            None => Err(format!("session not found: {session_id}")),
        }
    }

    pub async fn close(&self, session_id: Uuid) -> Result<(), String> {
        self.sftp_clients.write().await.remove(&session_id);
        let removed = self.sessions.write().await.remove(&session_id);
        match removed {
            Some(ActiveSession::Local(pty)) => {
                pty.close();
                Ok(())
            }
            Some(ActiveSession::Ssh(ssh)) => {
                ssh.close().await;
                Ok(())
            }
            None => Ok(()),
        }
    }

    /// Returns (or lazily opens) a multiplexed SFTP client bound to an active SSH session.
    pub async fn get_or_open_sftp(&self, session_id: Uuid) -> Result<Arc<SftpClient>, String> {
        if let Some(existing) = self.sftp_clients.read().await.get(&session_id).cloned() {
            return Ok(existing);
        }

        let ssh = {
            let guard = self.sessions.read().await;
            match guard.get(&session_id) {
                Some(ActiveSession::Ssh(ssh)) => ssh.clone(),
                Some(ActiveSession::Local(_)) => {
                    return Err("SFTP is only available on SSH sessions".into());
                }
                None => return Err(format!("SSH session not found: {session_id}")),
            }
        };

        let client = Arc::new(ssh.open_sftp().await.map_err(|e| e.to_string())?);
        self.sftp_clients
            .write()
            .await
            .insert(session_id, client.clone());
        Ok(client)
    }

    pub async fn start_tunnel(
        &self,
        session_id: Uuid,
        spec: TunnelKind,
    ) -> Result<ActiveTunnelInfo, String> {
        let ssh = {
            let guard = self.sessions.read().await;
            match guard.get(&session_id) {
                Some(ActiveSession::Ssh(ssh)) => ssh.clone(),
                Some(ActiveSession::Local(_)) => {
                    return Err("Port forwarding is only available on SSH sessions".into());
                }
                None => return Err(format!("SSH session not found: {session_id}")),
            }
        };

        let running = ssh.start_tunnel(spec).await.map_err(|e| e.to_string())?;
        let info = running.info.clone();
        self.tunnels.write().await.insert(info.id, running);
        Ok(info)
    }

    pub async fn stop_tunnel(&self, tunnel_id: Uuid) -> Result<(), String> {
        if let Some(running) = self.tunnels.write().await.remove(&tunnel_id) {
            running.stop();
        }
        Ok(())
    }

    pub async fn list_active_tunnels(&self) -> Vec<ActiveTunnelInfo> {
        self.tunnels
            .read()
            .await
            .values()
            .map(|t| t.info.clone())
            .collect()
    }

    /// Lists entries in a local filesystem directory for the left pane of the dual-pane SFTP browser.
    pub fn list_local_dir(path: Option<String>) -> Result<(String, Vec<SftpEntry>), String> {
        let dir = match path.filter(|p| !p.trim().is_empty()) {
            Some(p) => PathBuf::from(p),
            None => std::env::var_os("HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(".")),
        };

        let canonical = dir.canonicalize().unwrap_or(dir);
        let read_dir = std::fs::read_dir(&canonical)
            .map_err(|e| format!("failed reading local dir '{}': {e}", canonical.display()))?;

        let mut entries = Vec::new();
        for item in read_dir.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            let path_str = item.path().to_string_lossy().to_string();
            let meta = item.metadata().ok();
            let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
            let size = meta.as_ref().map_or(0, |m| m.len());
            let modified_unix = meta
                .as_ref()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs());

            entries.push(SftpEntry {
                name,
                path: path_str,
                is_dir,
                size,
                modified_unix,
            });
        }

        entries.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
        Ok((canonical.to_string_lossy().to_string(), entries))
    }

    pub fn resolve_host_key(
        &self,
        prompt_id: Uuid,
        decision: HostKeyDecision,
    ) -> Result<(), String> {
        let sender = self
            .pending_host_keys
            .lock()
            .expect("pending host keys mutex poisoned")
            .remove(&prompt_id)
            .ok_or_else(|| format!("host key prompt not found or already resolved: {prompt_id}"))?;

        sender
            .send(decision)
            .map_err(|_| "session cancelled before host key decision was delivered".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    #[tokio::test]
    async fn local_session_lifecycle_write_resize_and_close() {
        let manager = SessionManager::new();
        let output = Arc::new(Mutex::new(String::new()));
        let output_clone = output.clone();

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

        let sid = manager
            .spawn_local(
                cfg,
                move |bytes| {
                    output_clone
                        .lock()
                        .unwrap()
                        .push_str(&String::from_utf8_lossy(&bytes));
                },
                |_status| {},
            )
            .await
            .expect("spawn local session");

        assert_eq!(manager.active_session_count().await, 1);
        manager.resize(sid, 100, 30).await.expect("resize");
        manager
            .write(sid, b"echo tauri_session_ok\n".to_vec())
            .await
            .expect("write");

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while tokio::time::Instant::now() < deadline {
            if output.lock().unwrap().contains("tauri_session_ok") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        assert!(output.lock().unwrap().contains("tauri_session_ok"));

        manager.close(sid).await.expect("close");
        assert_eq!(manager.active_session_count().await, 0);
    }

    #[tokio::test]
    async fn resolves_pending_host_key_prompt_and_rejects_unknown_id() {
        let manager = SessionManager::new();
        let prompt_id = Uuid::new_v4();
        let (tx, rx) = oneshot::channel();
        manager
            .pending_host_keys
            .lock()
            .unwrap()
            .insert(prompt_id, tx);

        manager
            .resolve_host_key(prompt_id, HostKeyDecision::TrustAndSave)
            .expect("resolve prompt");
        assert_eq!(rx.await.unwrap(), HostKeyDecision::TrustAndSave);

        assert!(
            manager
                .resolve_host_key(prompt_id, HostKeyDecision::Reject)
                .is_err()
        );
    }

    #[test]
    fn converts_connect_ssh_input_with_bastion_hops() {
        let input = ConnectSshInput {
            target: SshHopInput {
                host_id: None,
                hostname: "10.0.1.50".into(),
                port: 22,
                username: "ubuntu".into(),
                auth: SshAuthInput::SshAgent {
                    socket_override: None,
                },
                keepalive_interval_secs: 30,
                proxy_command: None,
            },
            jump_hops: vec![SshHopInput {
                host_id: Some(Uuid::new_v4()),
                hostname: "bastion.example.com".into(),
                port: 2222,
                username: "ops".into(),
                auth: SshAuthInput::Password {
                    password: "secret".into(),
                },
                keepalive_interval_secs: 15,
                proxy_command: None,
            }],
            cols: 120,
            rows: 36,
        };

        let sid = Uuid::new_v4();
        let req = input.into_request(sid);
        assert_eq!(req.session_id, sid);
        assert_eq!(req.target.hostname, "10.0.1.50");
        assert_eq!(req.jump_hops.len(), 1);
        assert_eq!(req.jump_hops[0].port, 2222);
    }
}

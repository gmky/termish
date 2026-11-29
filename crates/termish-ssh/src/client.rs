use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use russh::keys::{
    Certificate, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key, load_secret_key,
};
use russh::{ChannelMsg, Disconnect, client};
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tracing::{debug, warn};
use uuid::Uuid;

use crate::bastion::{BastionPool, BastionPoolKey};
use crate::error::{Result, SshError};
use crate::known_hosts::{KnownHostsStatus, KnownHostsStore};
use crate::proxy_command::{ProxyCommandStream, expand_proxy_command};
use crate::sftp::SftpClient;
use crate::tunnel::{
    RunningTunnel, start_local_forward, start_remote_forward, start_socks5_forward,
};
use termish_core::TunnelKind;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum SessionState {
    Disconnected,
    ResolvingCredentials,
    ConnectingJumpChain { hop_index: usize, total_hops: usize },
    VerifyingHostKey { fingerprint_sha256: String },
    Authenticating,
    Connected,
    Reconnecting { attempt: u32 },
    Failed { message: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostKeyPrompt {
    pub session_id: Uuid,
    pub hostname: String,
    pub port: u16,
    pub key_type: String,
    pub fingerprint_sha256: String,
    pub is_key_changed: bool,
    pub expected_fingerprint_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HostKeyDecision {
    TrustOnce,
    TrustAndSave,
    Reject,
}

/// Async callback invoked whenever a server presents an unknown or changed SSH host key.
pub type HostKeyCallback = Arc<
    dyn Fn(HostKeyPrompt) -> Pin<Box<dyn Future<Output = HostKeyDecision> + Send>> + Send + Sync,
>;

/// Resolved authentication material for a single SSH hop or target host.
#[derive(Clone)]
pub enum SshAuth {
    Password(SecretString),
    PrivateKeyPem {
        pem: SecretString,
        passphrase: Option<SecretString>,
    },
    PrivateKeyFile {
        path: PathBuf,
        passphrase: Option<SecretString>,
    },
    SignedCertificate {
        private_key_pem: SecretString,
        passphrase: Option<SecretString>,
        certificate_openssh: String,
    },
    SshAgent {
        socket_override: Option<PathBuf>,
    },
}

/// Connection and authentication configuration for one SSH hop (bastion or target).
#[derive(Clone)]
pub struct SshHopConfig {
    /// Optional saved host UUID used as the pooling key for reusable bastion connections.
    pub host_id: Option<Uuid>,
    pub hostname: String,
    pub port: u16,
    pub username: String,
    pub auth: SshAuth,
    pub keepalive_interval_secs: u64,
    /// Optional `ProxyCommand` template (e.g. `aws ssm start-session --target %h`).
    pub proxy_command: Option<String>,
}

/// Parameters for opening an interactive SSH terminal session (direct or via multi-hop bastions).
#[derive(Clone)]
pub struct SshConnectRequest {
    pub session_id: Uuid,
    pub target: SshHopConfig,
    /// Ordered bastion hops from closest to client to closest to target.
    pub jump_hops: Vec<SshHopConfig>,
    pub cols: u16,
    pub rows: u16,
    pub term: String,
    pub known_hosts_path: Option<PathBuf>,
}

impl SshConnectRequest {
    pub fn direct(target: SshHopConfig) -> Self {
        Self {
            session_id: Uuid::new_v4(),
            target,
            jump_hops: Vec::new(),
            cols: 120,
            rows: 36,
            term: "xterm-256color".into(),
            known_hosts_path: KnownHostsStore::default_path(),
        }
    }
}

/// Events emitted by an active SSH session back to the presentation layer.
#[derive(Debug, Clone)]
pub enum SshEvent {
    StateChanged(SessionState),
    Output(Vec<u8>),
    Closed { exit_status: Option<u32> },
}

enum SessionCommand {
    Write(Vec<u8>),
    Resize { cols: u16, rows: u16 },
    Close,
}

/// Handle to a live interactive SSH terminal session.
/// Also supports multiplexing SFTP and port forwarding over the exact same SSH connection.
#[derive(Clone)]
pub struct SshSession {
    id: Uuid,
    cmd_tx: mpsc::Sender<SessionCommand>,
    handle: SharedHandle,
}

impl SshSession {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub async fn write(&self, data: Vec<u8>) -> Result<()> {
        self.cmd_tx
            .send(SessionCommand::Write(data))
            .await
            .map_err(|_| SshError::ChannelClosed)
    }

    pub async fn resize(&self, cols: u16, rows: u16) -> Result<()> {
        self.cmd_tx
            .send(SessionCommand::Resize { cols, rows })
            .await
            .map_err(|_| SshError::ChannelClosed)
    }

    pub async fn close(&self) {
        let _ = self.cmd_tx.send(SessionCommand::Close).await;
    }

    /// Opens a multiplexed SFTP subsystem channel on this active SSH/bastion session.
    pub async fn open_sftp(&self) -> Result<SftpClient> {
        SftpClient::open_on_handle(&self.handle).await
    }

    /// Starts a Local (`-L`), Remote (`-R`), or Dynamic SOCKS5 (`-D`) tunnel on this active session.
    pub async fn start_tunnel(&self, spec: TunnelKind) -> Result<RunningTunnel> {
        match spec {
            TunnelKind::Local {
                bind_address,
                bind_port,
                target_host,
                target_port,
            } => {
                start_local_forward(
                    self.handle.clone(),
                    bind_address,
                    bind_port,
                    target_host,
                    target_port,
                )
                .await
            }
            TunnelKind::Remote {
                bind_address,
                bind_port,
                target_host,
                target_port,
            } => {
                start_remote_forward(
                    self.handle.clone(),
                    bind_address,
                    bind_port,
                    target_host,
                    target_port,
                )
                .await
            }
            TunnelKind::DynamicSocks5 {
                bind_address,
                bind_port,
            } => start_socks5_forward(self.handle.clone(), bind_address, bind_port).await,
        }
    }
}

pub struct TermishClientHandler {
    session_id: Uuid,
    hostname: String,
    port: u16,
    known_hosts: Option<KnownHostsStore>,
    host_key_cb: HostKeyCallback,
}

impl client::Handler for TermishClientHandler {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> std::result::Result<bool, Self::Error> {
        let presented = match crate::known_hosts::HostKeyInfo::from_presented(server_public_key) {
            Ok(info) => info,
            Err(err) => {
                warn!(error = %err, "failed to inspect presented server public key");
                return Ok(false);
            }
        };

        let status = match &self.known_hosts {
            Some(store) => match store.verify_key_info(&self.hostname, self.port, &presented) {
                Ok(status) => status,
                Err(err) => {
                    warn!(error = %err, "failed reading known_hosts");
                    KnownHostsStatus::Unknown(presented.clone())
                }
            },
            None => KnownHostsStatus::Unknown(presented.clone()),
        };

        match status {
            KnownHostsStatus::Trusted => Ok(true),
            KnownHostsStatus::Unknown(info) => {
                let prompt = HostKeyPrompt {
                    session_id: self.session_id,
                    hostname: self.hostname.clone(),
                    port: self.port,
                    key_type: info.key_type.clone(),
                    fingerprint_sha256: info.fingerprint_sha256.clone(),
                    is_key_changed: false,
                    expected_fingerprint_sha256: None,
                };
                match (self.host_key_cb)(prompt).await {
                    HostKeyDecision::TrustOnce => Ok(true),
                    HostKeyDecision::TrustAndSave => {
                        if let Some(store) = &self.known_hosts
                            && let Err(err) = store.trust_and_save(&self.hostname, self.port, &info)
                        {
                            warn!(error = %err, "failed saving host key to known_hosts");
                        }
                        Ok(true)
                    }
                    HostKeyDecision::Reject => Ok(false),
                }
            }
            KnownHostsStatus::Changed {
                expected_fingerprint_sha256,
                presented: info,
            } => {
                let prompt = HostKeyPrompt {
                    session_id: self.session_id,
                    hostname: self.hostname.clone(),
                    port: self.port,
                    key_type: info.key_type.clone(),
                    fingerprint_sha256: info.fingerprint_sha256.clone(),
                    is_key_changed: true,
                    expected_fingerprint_sha256: Some(expected_fingerprint_sha256),
                };
                match (self.host_key_cb)(prompt).await {
                    HostKeyDecision::TrustOnce => Ok(true),
                    HostKeyDecision::TrustAndSave => {
                        if let Some(store) = &self.known_hosts
                            && let Err(err) = store.trust_and_save(&self.hostname, self.port, &info)
                        {
                            warn!(error = %err, "failed saving updated host key to known_hosts");
                        }
                        Ok(true)
                    }
                    HostKeyDecision::Reject => Ok(false),
                }
            }
        }
    }
}

type SharedHandle = Arc<client::Handle<TermishClientHandler>>;

/// Coordinates direct SSH connections and multiplexed multi-hop bastion chains.
#[derive(Clone, Default)]
pub struct SshManager {
    bastion_pool: Arc<BastionPool<SharedHandle>>,
}

impl SshManager {
    pub fn new() -> Self {
        Self {
            bastion_pool: Arc::new(BastionPool::new()),
        }
    }

    pub fn active_bastion_count(&self) -> usize {
        self.bastion_pool.active_count()
    }

    /// Establishes an SSH session (directly or through `request.jump_hops`), requests a PTY and
    /// interactive shell, and streams I/O via bounded async channels.
    pub async fn connect_interactive(
        &self,
        request: SshConnectRequest,
        host_key_cb: HostKeyCallback,
    ) -> Result<(SshSession, mpsc::Receiver<SshEvent>)> {
        let session_id = request.session_id;
        let known_hosts = request.known_hosts_path.clone().map(KnownHostsStore::new);
        let (event_tx, event_rx) = mpsc::channel::<SshEvent>(256);

        let mut acquired_bastion_keys: Vec<BastionPoolKey> = Vec::new();
        let mut owned_unpooled_bastions: Vec<SharedHandle> = Vec::new();
        let mut upstream_handle: Option<SharedHandle> = None;
        let mut upstream_chain_ids: Vec<Uuid> = Vec::new();

        let total_hops = request.jump_hops.len();
        for (idx, hop) in request.jump_hops.iter().enumerate() {
            let _ = event_tx
                .send(SshEvent::StateChanged(SessionState::ConnectingJumpChain {
                    hop_index: idx + 1,
                    total_hops,
                }))
                .await;

            let pool_key = hop.host_id.map(|host_id| BastionPoolKey {
                host_id,
                upstream_chain_ids: upstream_chain_ids.clone(),
            });

            let hop_handle = if let Some(key) = &pool_key
                && let Some(pooled) = self.bastion_pool.acquire(key)
            {
                debug!(hop_host = %hop.hostname, "reusing pooled bastion connection");
                acquired_bastion_keys.push(key.clone());
                pooled
            } else {
                let connected = match connect_hop(
                    session_id,
                    hop,
                    upstream_handle.as_deref(),
                    known_hosts.clone(),
                    host_key_cb.clone(),
                )
                .await
                {
                    Ok(h) => Arc::new(h),
                    Err(err) => {
                        self.release_bastions(&acquired_bastion_keys, &owned_unpooled_bastions)
                            .await;
                        return Err(SshError::JumpHopFailed {
                            hop_index: idx,
                            hostname: hop.hostname.clone(),
                            port: hop.port,
                            reason: err.to_string(),
                        });
                    }
                };

                if let Some(key) = pool_key {
                    self.bastion_pool.insert(key.clone(), connected.clone());
                    acquired_bastion_keys.push(key);
                } else {
                    owned_unpooled_bastions.push(connected.clone());
                }
                connected
            };

            if let Some(host_id) = hop.host_id {
                upstream_chain_ids.push(host_id);
            }
            upstream_handle = Some(hop_handle);
        }

        let _ = event_tx
            .send(SshEvent::StateChanged(SessionState::Authenticating))
            .await;

        let target_handle = Arc::new(
            match connect_hop(
                session_id,
                &request.target,
                upstream_handle.as_deref(),
                known_hosts,
                host_key_cb,
            )
            .await
            {
                Ok(h) => h,
                Err(err) => {
                    self.release_bastions(&acquired_bastion_keys, &owned_unpooled_bastions)
                        .await;
                    return Err(err);
                }
            },
        );

        let mut channel = match target_handle.channel_open_session().await {
            Ok(ch) => ch,
            Err(err) => {
                let _ = target_handle
                    .disconnect(Disconnect::ByApplication, "", "en")
                    .await;
                self.release_bastions(&acquired_bastion_keys, &owned_unpooled_bastions)
                    .await;
                return Err(SshError::Transport(format!(
                    "failed opening SSH session channel: {err}"
                )));
            }
        };

        if let Err(err) = channel
            .request_pty(
                true,
                &request.term,
                u32::from(request.cols),
                u32::from(request.rows),
                0,
                0,
                &[],
            )
            .await
        {
            self.release_bastions(&acquired_bastion_keys, &owned_unpooled_bastions)
                .await;
            return Err(SshError::Transport(format!("PTY request failed: {err}")));
        }

        if let Err(err) = channel.request_shell(true).await {
            self.release_bastions(&acquired_bastion_keys, &owned_unpooled_bastions)
                .await;
            return Err(SshError::Transport(format!("shell request failed: {err}")));
        }

        let _ = event_tx
            .send(SshEvent::StateChanged(SessionState::Connected))
            .await;

        let (cmd_tx, mut cmd_rx) = mpsc::channel::<SessionCommand>(256);
        let manager = self.clone();
        let session_handle = target_handle.clone();

        tokio::spawn(async move {
            let mut exit_status: Option<u32> = None;

            loop {
                tokio::select! {
                    maybe_cmd = cmd_rx.recv() => {
                        match maybe_cmd {
                            Some(SessionCommand::Write(bytes)) => {
                                if let Err(err) = channel.data(&bytes[..]).await {
                                    debug!(session_id = %session_id, error = %err, "ssh channel write failed");
                                    break;
                                }
                            }
                            Some(SessionCommand::Resize { cols, rows }) => {
                                if let Err(err) = channel
                                    .window_change(u32::from(cols), u32::from(rows), 0, 0)
                                    .await
                                {
                                    debug!(session_id = %session_id, error = %err, "ssh resize failed");
                                }
                            }
                            Some(SessionCommand::Close) | None => {
                                let _ = channel.eof().await;
                                let _ = channel.close().await;
                                break;
                            }
                        }
                    }
                    maybe_msg = channel.wait() => {
                        match maybe_msg {
                            Some(ChannelMsg::Data { data }) => {
                                if event_tx.send(SshEvent::Output(data.to_vec())).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExtendedData { data, .. }) => {
                                if event_tx.send(SshEvent::Output(data.to_vec())).await.is_err() {
                                    break;
                                }
                            }
                            Some(ChannelMsg::ExitStatus { exit_status: code }) => {
                                exit_status = Some(code);
                            }
                            Some(ChannelMsg::Eof | ChannelMsg::Close) | None => {
                                break;
                            }
                            Some(_) => {}
                        }
                    }
                }
            }

            let _ = target_handle
                .disconnect(Disconnect::ByApplication, "closed", "en")
                .await;
            manager
                .release_bastions(&acquired_bastion_keys, &owned_unpooled_bastions)
                .await;
            let _ = event_tx.send(SshEvent::Closed { exit_status }).await;
        });

        Ok((
            SshSession {
                id: session_id,
                cmd_tx,
                handle: session_handle,
            },
            event_rx,
        ))
    }

    async fn release_bastions(&self, pooled_keys: &[BastionPoolKey], unpooled: &[SharedHandle]) {
        for handle in unpooled.iter().rev() {
            let _ = handle
                .disconnect(Disconnect::ByApplication, "bastion closed", "en")
                .await;
        }
        // Release innermost bastion first so upstream channels close cleanly.
        for key in pooled_keys.iter().rev() {
            if let Some(evicted) = self.bastion_pool.release(key) {
                let _ = evicted
                    .disconnect(Disconnect::ByApplication, "bastion idle", "en")
                    .await;
            }
        }
    }
}

async fn connect_hop(
    session_id: Uuid,
    hop: &SshHopConfig,
    upstream: Option<&client::Handle<TermishClientHandler>>,
    known_hosts: Option<KnownHostsStore>,
    host_key_cb: HostKeyCallback,
) -> Result<client::Handle<TermishClientHandler>> {
    let keepalive =
        (hop.keepalive_interval_secs > 0).then(|| Duration::from_secs(hop.keepalive_interval_secs));

    let config = Arc::new(client::Config {
        keepalive_interval: keepalive,
        keepalive_max: 3,
        ..Default::default()
    });

    let handler = TermishClientHandler {
        session_id,
        hostname: hop.hostname.clone(),
        port: hop.port,
        known_hosts,
        host_key_cb,
    };

    let mut handle = match (upstream, &hop.proxy_command) {
        (None, Some(cmd_template)) if !cmd_template.trim().is_empty() => {
            let expanded =
                expand_proxy_command(cmd_template, &hop.hostname, hop.port, &hop.username);
            let proxy_stream = ProxyCommandStream::spawn(&expanded)?;
            client::connect_stream(config, proxy_stream, handler)
                .await
                .map_err(|err| map_connect_err(err, &hop.hostname, hop.port))?
        }
        (None, _) => client::connect(config, (hop.hostname.as_str(), hop.port), handler)
            .await
            .map_err(|err| map_connect_err(err, &hop.hostname, hop.port))?,
        (Some(bastion), _) => {
            let channel = bastion
                .channel_open_direct_tcpip(
                    hop.hostname.clone(),
                    u32::from(hop.port),
                    "127.0.0.1",
                    0,
                )
                .await
                .map_err(|err| {
                    SshError::Transport(format!(
                        "bastion direct-tcpip to {}:{} failed: {err}",
                        hop.hostname, hop.port
                    ))
                })?;
            client::connect_stream(config, channel.into_stream(), handler)
                .await
                .map_err(|err| map_connect_err(err, &hop.hostname, hop.port))?
        }
    };

    authenticate_handle(&mut handle, hop).await?;
    Ok(handle)
}

fn map_connect_err(err: russh::Error, hostname: &str, port: u16) -> SshError {
    if matches!(err, russh::Error::UnknownKey) {
        SshError::HostKeyRejected {
            hostname: hostname.to_owned(),
            port,
        }
    } else {
        SshError::Transport(format!("connect to {hostname}:{port} failed: {err}"))
    }
}

async fn authenticate_handle(
    handle: &mut client::Handle<TermishClientHandler>,
    hop: &SshHopConfig,
) -> Result<()> {
    match &hop.auth {
        SshAuth::Password(secret) => {
            let res = handle
                .authenticate_password(hop.username.clone(), secret.expose_secret())
                .await
                .map_err(|e| SshError::AuthFailed {
                    hostname: hop.hostname.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    reason: e.to_string(),
                })?;
            if !res.success() {
                return Err(SshError::AuthFailed {
                    hostname: hop.hostname.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    reason: "password rejected by server".into(),
                });
            }
        }
        SshAuth::PrivateKeyPem { pem, passphrase } => {
            let key = decode_secret_key(
                pem.expose_secret(),
                passphrase.as_ref().map(|p| p.expose_secret()),
            )
            .map_err(|e| SshError::InvalidKey(e.to_string()))?;
            let hash_alg = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| SshError::Transport(e.to_string()))?
                .flatten();
            let res = handle
                .authenticate_publickey(
                    hop.username.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .map_err(|e| SshError::AuthFailed {
                    hostname: hop.hostname.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    reason: e.to_string(),
                })?;
            if !res.success() {
                return Err(SshError::AuthFailed {
                    hostname: hop.hostname.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    reason: "public key rejected by server".into(),
                });
            }
        }
        SshAuth::PrivateKeyFile { path, passphrase } => {
            let key = load_secret_key(path, passphrase.as_ref().map(|p| p.expose_secret()))
                .map_err(|e| SshError::InvalidKey(e.to_string()))?;
            let hash_alg = handle
                .best_supported_rsa_hash()
                .await
                .map_err(|e| SshError::Transport(e.to_string()))?
                .flatten();
            let res = handle
                .authenticate_publickey(
                    hop.username.clone(),
                    PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                )
                .await
                .map_err(|e| SshError::AuthFailed {
                    hostname: hop.hostname.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    reason: e.to_string(),
                })?;
            if !res.success() {
                return Err(SshError::AuthFailed {
                    hostname: hop.hostname.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    reason: "keyfile rejected by server".into(),
                });
            }
        }
        SshAuth::SignedCertificate {
            private_key_pem,
            passphrase,
            certificate_openssh,
        } => {
            let key = decode_secret_key(
                private_key_pem.expose_secret(),
                passphrase.as_ref().map(|p| p.expose_secret()),
            )
            .map_err(|e| SshError::InvalidKey(e.to_string()))?;
            let cert = Certificate::from_openssh(certificate_openssh)
                .map_err(|e| SshError::InvalidKey(e.to_string()))?;
            let res = handle
                .authenticate_openssh_cert(hop.username.clone(), Arc::new(key), cert)
                .await
                .map_err(|e| SshError::AuthFailed {
                    hostname: hop.hostname.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    reason: e.to_string(),
                })?;
            if !res.success() {
                return Err(SshError::AuthFailed {
                    hostname: hop.hostname.clone(),
                    port: hop.port,
                    username: hop.username.clone(),
                    reason: "signed OpenSSH certificate rejected by server".into(),
                });
            }
        }
        SshAuth::SshAgent { socket_override } => {
            authenticate_via_agent(handle, hop, socket_override.as_ref()).await?;
        }
    }

    Ok(())
}

#[cfg(unix)]
async fn authenticate_via_agent(
    handle: &mut client::Handle<TermishClientHandler>,
    hop: &SshHopConfig,
    socket_override: Option<&PathBuf>,
) -> Result<()> {
    use russh::keys::agent::client::AgentClient;

    let mut agent = match socket_override {
        Some(path) => AgentClient::connect_uds(path).await.map_err(|e| {
            SshError::Agent(format!(
                "failed connecting to agent '{}': {e}",
                path.display()
            ))
        })?,
        None => AgentClient::connect_env()
            .await
            .map_err(|e| SshError::Agent(format!("failed connecting to SSH_AUTH_SOCK: {e}")))?,
    };

    let identities = agent
        .request_identities()
        .await
        .map_err(|e| SshError::Agent(format!("failed listing SSH agent identities: {e}")))?;

    if identities.is_empty() {
        return Err(SshError::Agent("SSH agent has no loaded identities".into()));
    }

    let hash_alg = handle
        .best_supported_rsa_hash()
        .await
        .map_err(|e| SshError::Transport(e.to_string()))?
        .flatten();

    for identity in identities {
        let public_key = identity.public_key().into_owned();
        let res = handle
            .authenticate_publickey_with(hop.username.clone(), public_key, hash_alg, &mut agent)
            .await
            .map_err(|e| SshError::Agent(e.to_string()))?;
        if res.success() {
            return Ok(());
        }
    }

    Err(SshError::AuthFailed {
        hostname: hop.hostname.clone(),
        port: hop.port,
        username: hop.username.clone(),
        reason: "no SSH agent identity accepted by server".into(),
    })
}

#[cfg(not(unix))]
async fn authenticate_via_agent(
    _handle: &mut client::Handle<TermishClientHandler>,
    hop: &SshHopConfig,
    _socket_override: Option<&PathBuf>,
) -> Result<()> {
    Err(SshError::AuthFailed {
        hostname: hop.hostname.clone(),
        port: hop.port,
        username: hop.username.clone(),
        reason: "SSH agent named-pipe support not yet enabled on non-Unix targets".into(),
    })
}

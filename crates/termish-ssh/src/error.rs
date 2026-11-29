use thiserror::Error;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, SshError>;

#[derive(Debug, Error)]
pub enum SshError {
    #[error("session not found: {0}")]
    SessionNotFound(Uuid),

    #[error("host key rejected for {hostname}:{port}")]
    HostKeyRejected { hostname: String, port: u16 },

    #[error("authentication failed for {username}@{hostname}:{port}: {reason}")]
    AuthFailed {
        hostname: String,
        port: u16,
        username: String,
        reason: String,
    },

    #[error("invalid private key or certificate: {0}")]
    InvalidKey(String),

    #[error("ssh agent error: {0}")]
    Agent(String),

    #[error("known_hosts error: {0}")]
    KnownHosts(String),

    #[error("bastion hop {hop_index} ({hostname}:{port}) failed: {reason}")]
    JumpHopFailed {
        hop_index: usize,
        hostname: String,
        port: u16,
        reason: String,
    },

    #[error("ssh transport error: {0}")]
    Transport(String),

    #[error("ssh channel closed")]
    ChannelClosed,
}

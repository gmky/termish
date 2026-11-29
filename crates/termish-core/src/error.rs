use thiserror::Error;
use uuid::Uuid;

pub type Result<T> = std::result::Result<T, CoreError>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("host not found: {0}")]
    HostNotFound(Uuid),

    #[error("group not found: {0}")]
    GroupNotFound(Uuid),

    #[error("cycle detected in jump chain involving host {0}")]
    JumpChainCycle(Uuid),

    #[error("cycle detected in host group hierarchy involving group {0}")]
    GroupHierarchyCycle(Uuid),

    #[error("jump chain exceeded maximum hop depth ({max_hops})")]
    JumpChainTooDeep { max_hops: usize },

    #[error("failed to read ssh config file '{path}': {message}")]
    SshConfigIo { path: String, message: String },
}

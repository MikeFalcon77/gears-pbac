use chat_sdk::SessionId;
use pbac::{CheckError, Denied, PdpError};

/// Failures of the chat domain.
#[toolkit::domain_model]
#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    /// No such session for this caller.
    #[error("session {0} not found")]
    SessionNotFound(SessionId),
    #[error("account locked")]
    Locked,
    /// A policy said no.
    #[error(transparent)]
    Denied(Box<Denied>),
    /// No decision could be taken: fail closed.
    #[error("policy decision unavailable: {0}")]
    PolicyUnavailable(PdpError),
}

impl From<CheckError> for DomainError {
    fn from(error: CheckError) -> Self {
        match error {
            CheckError::Denied(denied) => Self::Denied(denied),
            CheckError::Undecided(error) => Self::PolicyUnavailable(error),
        }
    }
}

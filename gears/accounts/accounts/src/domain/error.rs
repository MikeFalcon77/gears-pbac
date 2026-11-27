use accounts_sdk::UserId;

/// Failures of the accounts domain.
#[toolkit::domain_model]
#[derive(Debug, thiserror::Error)]
pub enum DomainError {
    #[error("account administration denied")]
    Forbidden,
    #[error("tenant must retain an active administrator")]
    LastAdmin,
    /// No such user.
    #[error("user {0} not found")]
    UserNotFound(UserId),
}

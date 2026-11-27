//! Public contract of the `chat` gear.

#![forbid(unsafe_code)]

use std::fmt;

use async_trait::async_trait;
use models_sdk::ModelId;
use serde::{Deserialize, Serialize};
use toolkit_canonical_errors::CanonicalError;
use toolkit_security::SecurityContext;
use uuid::Uuid;

/// A chat session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub Uuid);

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// One message to a model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendMessage {
    /// Session it belongs to.
    pub session: SessionId,
    /// Model to call.
    pub model: ModelId,
    /// The prompt.
    pub prompt: String,
    /// Output tokens asked for.
    pub max_tokens: u32,
}

/// The model's answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    /// Generated text.
    pub text: String,
    /// Output tokens the policy granted.
    pub tokens_granted: u32,
}

/// The `chat` client.
#[async_trait]
pub trait ChatClientV1: Send + Sync {
    /// Opens a session for the caller.
    async fn open_session(&self, ctx: &SecurityContext) -> Result<SessionId, CanonicalError>;

    /// Sends a message to a model (the hot path).
    async fn send_message(
        &self,
        ctx: &SecurityContext,
        message: SendMessage,
    ) -> Result<Reply, CanonicalError>;
}

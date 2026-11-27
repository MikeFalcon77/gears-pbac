use std::sync::Arc;

use async_trait::async_trait;
use chat_sdk::{ChatClientV1, Reply, SendMessage, SessionId};
use toolkit_canonical_errors::CanonicalError;
use toolkit_security::SecurityContext;

use super::service::ChatService;

/// In-process [`ChatClientV1`].
#[toolkit::domain_model]
pub struct LocalClient {
    service: Arc<ChatService>,
}

impl LocalClient {
    pub const fn new(service: Arc<ChatService>) -> Self {
        Self { service }
    }
}

#[async_trait]
impl ChatClientV1 for LocalClient {
    async fn open_session(&self, ctx: &SecurityContext) -> Result<SessionId, CanonicalError> {
        self.service
            .open_session(ctx)
            .await
            .map_err(CanonicalError::from)
    }

    async fn send_message(
        &self,
        ctx: &SecurityContext,
        message: SendMessage,
    ) -> Result<Reply, CanonicalError> {
        self.service
            .send_message(ctx, message)
            .await
            .map_err(CanonicalError::from)
    }
}

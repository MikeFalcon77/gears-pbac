use std::collections::HashMap;
use std::sync::{Arc, PoisonError, RwLock};

use accounts_sdk::OpenSession;
use chat_sdk::{Reply, SendMessage, SessionId};
use models_sdk::UseModel;
use pbac::PolicyRuntime;
use toolkit_security::SecurityContext;
use uuid::Uuid;

use super::error::DomainError;

/// Chat sessions and messages.
#[toolkit::domain_model]
pub struct ChatService {
    pdp: Arc<PolicyRuntime>,
    guard: Arc<accounts_sdk::SessionGuard>,
    sessions: RwLock<HashMap<SessionId, (Uuid, Uuid)>>,
}

impl ChatService {
    pub fn new(pdp: Arc<PolicyRuntime>, guard: Arc<accounts_sdk::SessionGuard>) -> Self {
        Self {
            pdp,
            guard,
            sessions: RwLock::new(HashMap::new()),
        }
    }

    /// `accounts.open_session` reads the live lockout flag, so this check
    /// always waits on a provider: it can only be `.await`ed.
    pub async fn open_session(&self, ctx: &SecurityContext) -> Result<SessionId, DomainError> {
        self.pdp.check(ctx, &OpenSession).await?;

        let id = SessionId(Uuid::new_v4());
        self.sessions
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id, (ctx.subject_id(), ctx.subject_tenant_id()));
        Ok(id)
    }

    /// Reads mandatory lockout live and enforces the model-specific grant.
    pub async fn send_message(
        &self,
        ctx: &SecurityContext,
        message: SendMessage,
    ) -> Result<Reply, DomainError> {
        self.ensure_owner(ctx, message.session)?;

        let locked = self
            .guard
            .locked(ctx)
            .await
            .map_err(DomainError::PolicyUnavailable)?;
        if locked {
            return Err(DomainError::Locked);
        }
        let permit = self
            .pdp
            .check(
                ctx,
                &UseModel {
                    model_id: message.model.clone(),
                    requested_tokens: message.max_tokens,
                },
            )
            .await?;

        Ok(Reply {
            text: format!("[{}] {}", message.model, message.prompt),
            tokens_granted: permit
                .max_output_tokens
                .ok_or_else(|| {
                    DomainError::PolicyUnavailable(pbac::PdpError::Input(
                        "missing token ceiling".to_owned(),
                    ))
                })?
                .min(message.max_tokens),
        })
    }

    fn ensure_owner(&self, ctx: &SecurityContext, session: SessionId) -> Result<(), DomainError> {
        let sessions = self.sessions.read().unwrap_or_else(PoisonError::into_inner);
        match sessions.get(&session) {
            Some(owner) if *owner == (ctx.subject_id(), ctx.subject_tenant_id()) => Ok(()),
            _ => Err(DomainError::SessionNotFound(session)),
        }
    }
}

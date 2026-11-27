use std::sync::Arc;

use accounts_sdk::{AccountsClientV1, Role, UserId};
use async_trait::async_trait;
use pbac::ConsistencyToken;
use toolkit_canonical_errors::CanonicalError;
use toolkit_security::SecurityContext;

use super::service::AccountsService;

/// In-process [`AccountsClientV1`].
#[toolkit::domain_model]
pub struct LocalClient {
    service: Arc<AccountsService>,
}

impl LocalClient {
    pub const fn new(service: Arc<AccountsService>) -> Self {
        Self { service }
    }
}

#[async_trait]
impl AccountsClientV1 for LocalClient {
    async fn grant_role(
        &self,
        ctx: &SecurityContext,
        user: UserId,
        role: Role,
    ) -> Result<ConsistencyToken, CanonicalError> {
        self.service
            .grant_role(ctx, user, role)
            .map_err(CanonicalError::from)
    }

    async fn revoke_role(
        &self,
        ctx: &SecurityContext,
        user: UserId,
        role: Role,
    ) -> Result<ConsistencyToken, CanonicalError> {
        self.service
            .revoke_role(ctx, user, role)
            .map_err(CanonicalError::from)
    }

    async fn set_locked(
        &self,
        ctx: &SecurityContext,
        user: UserId,
        locked: bool,
    ) -> Result<ConsistencyToken, CanonicalError> {
        self.service
            .set_locked(ctx, user, locked)
            .map_err(CanonicalError::from)
    }
}

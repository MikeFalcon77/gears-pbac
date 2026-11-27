use std::sync::Arc;
use std::time::Duration;

use accounts_sdk::{Role, SOURCE, UserId, UserProfile, UserProfileV2};
use pbac::{ConsistencyToken, FactSink};

use super::error::DomainError;
use super::store::{UserRecord, UserStore};

/// Tenant-scoped user administration.
#[toolkit::domain_model]
pub struct AccountsService {
    store: Arc<UserStore>,
    profiles: FactSink<UserProfile>,
    profiles_v2: FactSink<UserProfileV2>,
    event_delay: Duration,
    pending: Arc<tokio::sync::Semaphore>,
}

impl AccountsService {
    pub fn new(
        store: Arc<UserStore>,
        profiles: FactSink<UserProfile>,
        profiles_v2: FactSink<UserProfileV2>,
        event_delay: Duration,
    ) -> Self {
        Self {
            store,
            profiles,
            profiles_v2,
            event_delay,
            pending: Arc::new(tokio::sync::Semaphore::new(256)),
        }
    }

    pub fn grant_role(
        &self,
        ctx: &toolkit_security::SecurityContext,
        user: UserId,
        role: Role,
    ) -> Result<ConsistencyToken, DomainError> {
        let record = self.store.update(user, ctx, |r| {
            r.roles.insert(role);
        })?;
        Ok(self.changed(user, &record))
    }

    pub fn revoke_role(
        &self,
        ctx: &toolkit_security::SecurityContext,
        user: UserId,
        role: Role,
    ) -> Result<ConsistencyToken, DomainError> {
        let record = self.store.update(user, ctx, |r| {
            r.roles.remove(&role);
        })?;
        Ok(self.changed(user, &record))
    }

    pub fn set_locked(
        &self,
        ctx: &toolkit_security::SecurityContext,
        user: UserId,
        locked: bool,
    ) -> Result<ConsistencyToken, DomainError> {
        let record = self.store.update(user, ctx, |r| r.locked = locked)?;
        // The profile shares the directory revision with the live lockout fact.
        Ok(self.changed(user, &record))
    }

    /// Emits the change event and returns the token for read-your-writes.
    fn changed(&self, user: UserId, record: &UserRecord) -> ConsistencyToken {
        let revision = record.revision;
        let token = ConsistencyToken::of(SOURCE, revision);
        if self.event_delay.is_zero() {
            self.profiles.invalidate_at(user, revision);
            self.profiles_v2.invalidate_at(user, revision);
        } else {
            // An asynchronous bus: the write is visible at the source now,
            // in caches only later. The token covers the gap.
            let Ok(permit) = self.pending.clone().try_acquire_owned() else {
                self.profiles.invalidate_at(user, revision);
                self.profiles_v2.invalidate_at(user, revision);
                return token;
            };
            let (v1, v2) = (self.profiles.clone(), self.profiles_v2.clone());
            let delay = self.event_delay;
            tokio::spawn(async move {
                tokio::time::sleep(delay).await;
                v1.invalidate_at(user, revision);
                v2.invalidate_at(user, revision);
                drop(permit);
            });
        }
        token
    }
}

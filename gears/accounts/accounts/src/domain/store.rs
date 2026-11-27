use std::collections::{BTreeSet, HashMap};
use std::sync::{PoisonError, RwLock};

use accounts_sdk::{Role, TenantId, UserId, UserLockout, UserProfile, UserProfileV2};
use pbac::{Revision, Versioned};

use super::error::DomainError;

/// One user as stored, with a source revision (see [`UserStore::get`]).
#[toolkit::domain_model]
#[derive(Debug, Clone)]
pub struct UserRecord {
    pub tenant_id: TenantId,
    pub roles: BTreeSet<Role>,
    pub locked: bool,
    pub revision: Revision,
}

impl UserRecord {
    pub fn profile(&self) -> Versioned<UserProfile> {
        Versioned::new(
            UserProfile {
                tenant_id: self.tenant_id,
                roles: self.roles.clone(),
            },
            self.revision,
        )
    }

    pub fn profile_v2(&self) -> Versioned<UserProfileV2> {
        Versioned::new(
            UserProfileV2 {
                tenant_id: self.tenant_id,
                role_ids: self.roles.clone(),
            },
            self.revision,
        )
    }

    pub const fn lockout(&self) -> Versioned<UserLockout> {
        Versioned::new(
            UserLockout {
                locked: self.locked,
            },
            self.revision,
        )
    }
}

#[derive(Default)]
struct Directory {
    users: HashMap<UserId, UserRecord>,
    revision: Revision,
}

/// The source of truth for users. Its revision is the source revision of
/// every fact the gear serves: it grows by one per write.
#[toolkit::domain_model]
pub struct UserStore {
    inner: RwLock<Directory>,
}

impl UserStore {
    pub fn seeded(users: Vec<(UserId, TenantId, BTreeSet<Role>)>) -> Self {
        let revision = Revision::new(1);
        let users = users
            .into_iter()
            .map(|(id, tenant_id, roles)| {
                (
                    id,
                    UserRecord {
                        tenant_id,
                        roles,
                        locked: false,
                        revision,
                    },
                )
            })
            .collect();
        Self {
            inner: RwLock::new(Directory { users, revision }),
        }
    }

    /// `id` as of the store's current revision. The revision is the
    /// snapshot the value was read at, not the record's last change: a
    /// token from any write to this source can be satisfied by any read
    /// that comes after it.
    pub fn get(&self, id: UserId) -> Option<UserRecord> {
        let dir = self.inner.read().unwrap_or_else(PoisonError::into_inner);
        let mut record = dir.users.get(&id).cloned()?;
        record.revision = dir.revision;
        Some(record)
    }

    /// Applies `change` to `id` and stamps it with the next revision.
    pub fn update(
        &self,
        id: UserId,
        ctx: &toolkit_security::SecurityContext,
        change: impl FnOnce(&mut UserRecord),
    ) -> Result<UserRecord, DomainError> {
        let mut dir = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let tenant = TenantId(ctx.subject_tenant_id());
        let authorized = !ctx.is_anonymous()
            && ctx.subject_type() == Some("user")
            && dir
                .users
                .get(&UserId(ctx.subject_id()))
                .is_some_and(|actor| {
                    actor.tenant_id == tenant && !actor.locked && actor.roles.contains(&Role::Admin)
                });
        if !authorized {
            return Err(DomainError::Forbidden);
        }
        let record = dir
            .users
            .get(&id)
            .filter(|record| record.tenant_id == tenant)
            .ok_or(DomainError::UserNotFound(id))?;
        let active_admin = |r: &UserRecord| !r.locked && r.roles.contains(&Role::Admin);
        let mut updated = record.clone();
        change(&mut updated);
        if active_admin(record)
            && !active_admin(&updated)
            && !dir
                .users
                .iter()
                .any(|(other, r)| *other != id && r.tenant_id == tenant && active_admin(r))
        {
            return Err(DomainError::LastAdmin);
        }
        updated.revision = dir.revision.next();
        dir.revision = updated.revision;
        dir.users.insert(id, updated.clone());
        Ok(updated)
    }
}

//! Demo directory contents.

use std::collections::BTreeSet;

use accounts_sdk::{Role, TenantId, UserId};
use uuid::Uuid;

/// Acme Corp.
pub const TENANT_ACME: TenantId = TenantId(Uuid::from_u128(0xac3e));
/// Globex.
pub const TENANT_GLOBEX: TenantId = TenantId(Uuid::from_u128(0x610b));

/// Tenant administrator used for directory writes.
pub const ADMIN: UserId = UserId(Uuid::from_u128(0xad31));
/// Acme developer: may use premium models.
pub const ALICE: UserId = UserId(Uuid::from_u128(0xa11ce));
/// Acme member: standard models only.
pub const BOB: UserId = UserId(Uuid::from_u128(0xb0b));
/// Acme member who has never called anything (cold cache).
pub const CAROL: UserId = UserId(Uuid::from_u128(0xca401));
/// Globex developer.
pub const MALLORY: UserId = UserId(Uuid::from_u128(0x3a11));

/// Distinct synthetic subjects for the cold-cache benchmark.
pub fn load_users() -> impl Iterator<Item = UserId> {
    (0x10000..0x10080).map(|id| UserId(Uuid::from_u128(id)))
}

/// `(user, tenant, roles)` of every seeded user.
#[must_use]
pub fn users() -> Vec<(UserId, TenantId, BTreeSet<Role>)> {
    let mut users = vec![
        (ADMIN, TENANT_ACME, BTreeSet::from([Role::Admin])),
        (
            ALICE,
            TENANT_ACME,
            BTreeSet::from([Role::Member, Role::Developer]),
        ),
        (BOB, TENANT_ACME, BTreeSet::from([Role::Member])),
        (CAROL, TENANT_ACME, BTreeSet::from([Role::Member])),
        (
            MALLORY,
            TENANT_GLOBEX,
            BTreeSet::from([Role::Member, Role::Developer]),
        ),
    ];
    users.extend(load_users().map(|id| (id, TENANT_ACME, BTreeSet::from([Role::Member]))));
    users
}

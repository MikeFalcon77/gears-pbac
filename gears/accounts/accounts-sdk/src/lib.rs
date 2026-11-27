//! Public contract of the `accounts` gear: its ids, the facts it serves,
//! the policy it owns and its client.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

use async_trait::async_trait;
use pbac::{ConsistencyToken, Fact, Policy};
use serde::{Deserialize, Serialize};
use toolkit_canonical_errors::CanonicalError;
use toolkit_security::SecurityContext;
use uuid::Uuid;

/// The source name of every fact this gear serves; scopes its revisions.
pub const SOURCE: &str = "accounts";

/// A user.
#[derive(
    Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, schemars::JsonSchema, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct UserId(pub Uuid);

impl From<Uuid> for UserId {
    fn from(id: Uuid) -> Self {
        Self(id)
    }
}

impl fmt::Display for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for UserId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "user:{:x}", self.0.as_u128())
    }
}

/// A tenant.
#[derive(
    Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, schemars::JsonSchema, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct TenantId(pub Uuid);

impl From<Uuid> for TenantId {
    fn from(id: Uuid) -> Self {
        Self(id)
    }
}

impl fmt::Display for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl fmt::Debug for TenantId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "tenant:{:x}", self.0.as_u128())
    }
}

/// A role a user holds within their tenant.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    schemars::JsonSchema,
    Serialize,
    Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Ordinary member.
    Member,
    /// Builds with the platform.
    Developer,
    /// Administers the tenant.
    Admin,
}

/// Who a user is, for authorization: tenant and roles.
///
/// Cacheable for 30s; the gear also invalidates on every change, so the bound only
/// matters when an event is lost.
///
/// Published as `gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~`; other
/// gears' policies reference it by that id, not by this type.
#[derive(Debug, Clone, PartialEq, Eq, schemars::JsonSchema, Serialize, Deserialize, Fact)]
#[fact(id = "cf.accounts._.user_profile.v1", key = UserId, max_staleness = "30s")]
pub struct UserProfile {
    /// Home tenant.
    pub tenant_id: TenantId,
    /// Roles in the home tenant.
    pub roles: BTreeSet<Role>,
}

/// The second major of the profile: `roles` became `role_ids`. Removing a
/// field is not a compatible revision, so it is a new GTS type
/// (`…user_profile.v2~`), served next to v1 until no contract references
/// v1 (types-registry refuses to delete it before that).
#[derive(Debug, Clone, PartialEq, Eq, schemars::JsonSchema, Serialize, Deserialize, Fact)]
#[fact(id = "cf.accounts._.user_profile.v2", key = UserId, max_staleness = "30s")]
pub struct UserProfileV2 {
    /// Home tenant.
    pub tenant_id: TenantId,
    /// Roles in the home tenant.
    pub role_ids: BTreeSet<Role>,
}

/// Whether a user is locked out. Security-critical, so never cached: every
/// policy that reads it pays a live read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, schemars::JsonSchema, Serialize, Deserialize, Fact)]
#[fact(id = "cf.accounts._.user_lockout.v1", key = UserId, strong)]
pub struct UserLockout {
    /// Locked out.
    pub locked: bool,
}

/// Mandatory live session guard provided by the accounts gear.
pub struct SessionGuard(pbac::FactSink<UserLockout>);

impl SessionGuard {
    #[must_use]
    pub const fn new(owner: pbac::FactSink<UserLockout>) -> Self {
        Self(owner)
    }

    /// Whether the authenticated subject is currently locked.
    ///
    /// # Errors
    /// An anonymous subject or a failed live read cannot proceed.
    pub async fn locked(&self, ctx: &SecurityContext) -> Result<bool, pbac::PdpError> {
        if ctx.is_anonymous() {
            return Err(pbac::PdpError::AnonymousSubject);
        }
        Ok(self.0.read_live(&UserId(ctx.subject_id())).await?.locked)
    }
}

/// May the subject open a chat session?
///
/// Reads the live lockout flag, so it is deliberately not `local`:
/// `pdp.check(ctx, &OpenSession).local()` does not compile.
#[derive(Debug, Clone, Copy, Default, schemars::JsonSchema, Serialize, Policy)]
#[policy(
    contract = "cf.accounts._.open_session.v1",
    description = "May a subject open a chat session",
    guard = constrain_open_session,
    action = "open",
    resource = "accounts.session",
    examples = "policies/open_session.examples.json"
)]
#[policy(fact(user = UserProfile, key = subject))]
#[policy(fact(lockout = UserLockout, key = subject))]
pub struct OpenSession;

pbac::implementation! {
    pub const OPEN_SESSION_DEFAULT =
        "gts.cf.pbac._.policy.v1~cf.accounts._.open_session.v1~cf.accounts._.default.v1",
    contract: "gts.cf.pbac._.policy.v1~cf.accounts._.open_session.v1~",
    rego: include_str!("../policies/open_session.rego"),
    tests: include_str!("../policies/open_session_test.rego"),
}

/// The `accounts` client. Every write returns the [`ConsistencyToken`] a
/// later check passes to read that write back.
#[async_trait]
pub trait AccountsClientV1: Send + Sync {
    /// Grants `role` to `user`.
    async fn grant_role(
        &self,
        ctx: &SecurityContext,
        user: UserId,
        role: Role,
    ) -> Result<ConsistencyToken, CanonicalError>;

    /// Revokes `role` from `user`.
    async fn revoke_role(
        &self,
        ctx: &SecurityContext,
        user: UserId,
        role: Role,
    ) -> Result<ConsistencyToken, CanonicalError>;

    /// Locks `user` out, or lets them back in.
    async fn set_locked(
        &self,
        ctx: &SecurityContext,
        user: UserId,
        locked: bool,
    ) -> Result<ConsistencyToken, CanonicalError>;
}

fn constrain_open_session(input: &serde_json::Value, decision: &mut pbac::Decision) {
    if input["facts"]["lockout"]["locked"].as_bool() != Some(false) {
        decision.allow = false;
        decision.reasons = vec!["locked_out".into()];
    }
}

#[cfg(test)]
mod tests {
    use super::{OpenSession, Policy};

    #[test]
    fn locked_snapshot_vetoes_a_typed_permit() {
        let mut input = pbac::gts::contract_spec::<OpenSession>().examples[0]
            .input
            .clone();
        input["facts"]["lockout"]["locked"] = serde_json::json!(true);
        let mut decision = pbac::Decision {
            allow: true,
            reasons: Vec::new(),
        };
        OpenSession::constrain_permit(&input, &mut decision);
        assert!(!decision.allow);
        assert_eq!(decision.reasons, ["locked_out"]);
    }
}

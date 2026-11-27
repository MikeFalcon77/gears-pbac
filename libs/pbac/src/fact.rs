//! Facts (policy information) and the providers that own them.

use std::any::TypeId;
use std::fmt;
use std::hash::Hash;

use async_trait::async_trait;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::consistency::{Consistency, Requirement, Revision};

/// A piece of data a policy reads that the request does not carry: a user's
/// roles, a model's tier. Owned and served by exactly one [`FactProvider`].
///
/// Usually derived:
///
/// ```ignore
/// #[derive(Debug, Clone, Serialize, Deserialize, pbac::Fact)]
/// #[fact(source = "accounts", name = "user_profile", key = UserId, max_staleness = "30s")]
/// pub struct UserProfile { pub tenant_id: TenantId, pub roles: BTreeSet<Role> }
/// ```
pub trait Fact: Serialize + DeserializeOwned + Clone + Send + Sync + 'static {
    /// What identifies one value of this fact.
    type Key: Clone + Eq + Hash + fmt::Debug + Send + Sync + 'static;
    /// The owning source; scopes revisions.
    const SOURCE: &'static str;
    /// Name within the source.
    const NAME: &'static str;
    /// The loosest freshness the provider allows anyone to read with.
    const DEFAULT: Consistency;
    /// Top-level field names of the serialized value, used to check that a
    /// policy reads only fields that exist. Empty means unknown (no check).
    const FIELDS: &'static [&'static str] = &[];
}

/// A fact that may be served from the local cache, so a `local` policy may
/// read it. Every fact that is not `strong` gets this from the derive.
#[diagnostic::on_unimplemented(
    message = "`{Self}` is a live (`strong`) fact, so a `local` policy cannot read it",
    note = "drop `local` from the policy, or relax the fact's consistency"
)]
pub trait CachedFact: Fact {}

/// `source.name` of a fact type.
#[must_use]
pub fn fact_name<F: Fact>() -> String {
    format!("{}.{}", F::SOURCE, F::NAME)
}

#[doc(hidden)]
#[must_use]
pub fn fact_type_id<F: 'static>() -> TypeId {
    TypeId::of::<F>()
}

/// A fact value with the source revision it was read at.
///
/// The revision is a snapshot position of the whole source (like a
/// Zanzibar zookie), not the value's last-modified revision: a check that
/// demands `AtLeastRevision(r)` after a write anywhere in the source is
/// satisfied by any read taken at or after `r`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Versioned<F> {
    /// The value.
    pub value: F,
    /// The source's revision of it.
    pub revision: Revision,
}

impl<F> Versioned<F> {
    /// Pairs `value` with `revision`.
    #[must_use]
    pub const fn new(value: F, revision: Revision) -> Self {
        Self { value, revision }
    }
}

/// Why a provider could not answer.
#[derive(Debug, Clone, thiserror::Error)]
pub enum ProviderError {
    /// The source cannot be reached or refused the read.
    #[error("source unavailable: {0}")]
    Unavailable(String),
}

/// Serves one fact type from its owning gear. Registered with
/// [`crate::PolicyRuntime::register_provider`] in the gear's `init`.
///
/// A provider is only ever called by the runtime's resolve phase, never
/// from inside a policy evaluation.
#[async_trait]
pub trait FactProvider<F: Fact>: Send + Sync {
    /// Reads `keys` from the source. Keys the source does not know are left
    /// out of the result. With [`Requirement::is_strong`] the provider must
    /// bypass any cache of its own.
    ///
    /// # Errors
    ///
    /// [`ProviderError`] when the source cannot answer.
    async fn fetch(
        &self,
        keys: &[F::Key],
        requirement: &Requirement,
    ) -> Result<Vec<(F::Key, Versioned<F>)>, ProviderError>;
}

/// One fact a policy declares: under which alias it reads which fact type,
/// and any demand it adds on top of the provider default.
#[derive(Clone, Copy)]
pub struct FactDecl {
    /// `input.facts.<alias>` in the Rego.
    pub alias: &'static str,
    /// [`Fact::SOURCE`].
    pub source: &'static str,
    /// [`Fact::NAME`].
    pub name: &'static str,
    /// The policy's own demand, if any.
    pub consistency: Option<Consistency>,
    /// [`Fact::DEFAULT`].
    pub default: Consistency,
    /// [`Fact::FIELDS`].
    pub fields: &'static [&'static str],
    type_id: fn() -> TypeId,
}

impl FactDecl {
    /// Declares that a policy reads `F` as `input.facts.<alias>`.
    #[must_use]
    pub const fn of<F: Fact>(alias: &'static str, consistency: Option<Consistency>) -> Self {
        Self {
            alias,
            source: F::SOURCE,
            name: F::NAME,
            consistency,
            default: F::DEFAULT,
            fields: F::FIELDS,
            type_id: fact_type_id::<F>,
        }
    }

    /// `source.name`.
    #[must_use]
    pub fn full_name(&self) -> String {
        format!("{}.{}", self.source, self.name)
    }

    /// The effective requirement before the caller adds anything.
    #[must_use]
    pub const fn requirement(&self) -> Requirement {
        let base = Requirement::of(self.default);
        match self.consistency {
            Some(c) => base.tighten(c),
            None => base,
        }
    }

    #[must_use]
    pub fn type_id(&self) -> TypeId {
        (self.type_id)()
    }
}

impl fmt::Debug for FactDecl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FactDecl")
            .field("alias", &self.alias)
            .field("source", &self.source)
            .field("name", &self.name)
            .field("consistency", &self.consistency)
            .field("default", &self.default)
            .field("fields", &self.fields)
            .finish_non_exhaustive()
    }
}

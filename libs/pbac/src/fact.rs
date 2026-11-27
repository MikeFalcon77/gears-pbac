//! Facts (policy information) and the providers that own them.
//!
//! A fact is a GTS type derived from `gts.cf.pbac._.fact.v1~`: the schema
//! of its value, its key and its freshness live in types-registry. The
//! Rust type exists only on the owner's side, to type its provider; a
//! policy that reads the fact names it by GTS id.

use std::fmt;
use std::hash::Hash;
use std::sync::Arc;

use async_trait::async_trait;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::consistency::{Consistency, Requirement, Revision};

/// A piece of data a policy reads that the request does not carry: a user's
/// roles, a model's tier. Owned and served by exactly one [`FactProvider`].
///
/// Usually derived:
///
/// ```ignore
/// #[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, pbac::Fact)]
/// #[fact(id = "cf.accounts._.user_profile.v1", key = UserId, max_staleness = "30s")]
/// pub struct UserProfile { pub tenant_id: TenantId, pub roles: BTreeSet<Role> }
/// ```
pub trait Fact: Serialize + DeserializeOwned + Clone + Send + Sync + 'static {
    /// What identifies one value of this fact. Travels as JSON.
    type Key: Serialize + DeserializeOwned + Clone + Eq + Hash + fmt::Debug + Send + Sync + 'static;
    /// GTS type id, e.g. `gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~`.
    const TYPE_ID: &'static str;
    /// The owning source (the id's package); scopes revisions.
    const SOURCE: &'static str;
    /// Name within the source (`.v<major>` appended from major 2 on).
    const NAME: &'static str;
    /// The loosest freshness the provider allows anyone to read with.
    const DEFAULT: Consistency;

    /// JSON Schema of the value. Object levels are closed, so a new
    /// optional field is a compatible revision.
    #[must_use]
    fn value_schema() -> Value {
        Value::Bool(true)
    }

    /// JSON Schema of the key.
    #[must_use]
    fn key_schema() -> Value {
        Value::Bool(true)
    }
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

/// The canonical text of a key: compact JSON with sorted object keys. The
/// fact cache is keyed by it.
#[must_use]
pub fn canonical_key(key: &Value) -> String {
    fn sorted(value: &Value) -> Value {
        match value {
            // Sorted explicitly: with `serde_json/preserve_order` enabled
            // anywhere in a binary, map order would follow field order.
            Value::Object(map) => {
                let mut entries: Vec<_> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                Value::Object(
                    entries
                        .into_iter()
                        .map(|(k, v)| (k.clone(), sorted(v)))
                        .collect(),
                )
            }
            Value::Array(items) => Value::Array(items.iter().map(sorted).collect()),
            other => other.clone(),
        }
    }
    match key {
        Value::Object(_) | Value::Array(_) => sorted(key).to_string(),
        scalar => scalar.to_string(),
    }
}

/// A canonical key, for humans: a JSON string without its quotes.
#[must_use]
pub fn key_repr(canonical: &str) -> String {
    serde_json::from_str::<String>(canonical).unwrap_or_else(|_| canonical.to_owned())
}

/// A provider with its key and value types erased to JSON, so the runtime
/// can serve facts it has no Rust type for.
#[async_trait]
pub trait ErasedProvider: Send + Sync {
    /// Reads canonical `keys`; answers with canonical keys and JSON values.
    async fn fetch(
        &self,
        keys: &[String],
        requirement: &Requirement,
    ) -> Result<Vec<(String, Versioned<Value>)>, ProviderError>;
}

/// [`ErasedProvider`] over a typed provider.
pub struct Erased<F: Fact>(pub Arc<dyn FactProvider<F>>);

#[async_trait]
impl<F: Fact> ErasedProvider for Erased<F> {
    async fn fetch(
        &self,
        keys: &[String],
        requirement: &Requirement,
    ) -> Result<Vec<(String, Versioned<Value>)>, ProviderError> {
        // A key that does not decode as `F::Key` names no value: not found.
        let typed: Vec<F::Key> = keys
            .iter()
            .filter_map(|k| serde_json::from_str(k).ok())
            .collect();
        if typed.is_empty() {
            return Ok(Vec::new());
        }
        let rows = self.0.fetch(&typed, requirement).await?;
        rows.into_iter()
            .map(|(key, fact)| {
                let encode = |e: serde_json::Error| ProviderError::Unavailable(e.to_string());
                let key = canonical_key(&serde_json::to_value(&key).map_err(encode)?);
                let value = serde_json::to_value(&fact.value).map_err(encode)?;
                Ok((key, Versioned::new(value, fact.revision)))
            })
            .collect()
    }
}

/// One fact a contract declares: the alias Rego reads it under, its GTS
/// type, where its key comes from and any demand on top of the fact's own
/// freshness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FactDecl {
    /// `input.facts.<alias>` in the Rego.
    pub alias: &'static str,
    /// GTS type id of the fact.
    pub fact: &'static str,
    /// Dotted input path of the key: `subject.id`,
    /// `subject.properties.tenant_id` or `resource.properties.<field>`.
    pub key: &'static str,
    /// The policy's own demand, if any.
    pub consistency: Option<Consistency>,
}

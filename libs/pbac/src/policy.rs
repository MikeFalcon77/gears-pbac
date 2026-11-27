//! Policies as Rust types.

use std::any::TypeId;
use std::fmt;
use std::sync::Arc;

use futures::future::BoxFuture;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use toolkit_security::SecurityContext;

use crate::cache::{Cached, FactRegistry};
use crate::consistency::Requirement;
use crate::error::{MissReason, PdpError};
use crate::evidence::FactSource;
use crate::fact::{Fact, FactDecl, fact_name};

/// The value a policy's entrypoint rule produces, deserialized from JSON.
pub trait PolicyDecision: DeserializeOwned + Send + 'static {
    /// Whether the action is permitted.
    fn is_allowed(&self) -> bool;

    /// Why not, when it is not.
    fn reasons(&self) -> Vec<String> {
        Vec::new()
    }
}

/// The default decision shape: `{"allow": bool, "reasons": [string]}`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
pub struct Decision {
    /// Whether the action is permitted.
    pub allow: bool,
    /// Why not.
    #[serde(default)]
    pub reasons: Vec<String>,
}

impl PolicyDecision for Decision {
    fn is_allowed(&self) -> bool {
        self.allow
    }

    fn reasons(&self) -> Vec<String> {
        self.reasons.clone()
    }
}

/// A policy contract: the request type is the policy. Its fields become
/// `input.resource.properties`; the facts it declares become
/// `input.facts.<alias>`.
///
/// The Rego that implements the contract is not part of the type: it is a
/// GTS instance of the contract's type in types-registry, loaded and
/// swapped at runtime. Usually derived, see
/// [`crate::Policy`](macro@crate::Policy).
pub trait Policy: Serialize + Send + Sync + 'static {
    /// What the entrypoint rule evaluates to.
    type Decision: PolicyDecision;
    /// GTS type id of the contract, e.g.
    /// `gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~`.
    const CONTRACT: &'static str;
    /// SDK-defined schemas and admission examples.
    #[must_use]
    fn contract_document() -> ContractDocument;

    /// A contract-owned guard may tighten a permit using the same resolved input as Rego.
    fn constrain_permit(_input: &serde_json::Value, _permit: &mut Self::Decision) {}

    /// AuthZEN `action.name`.
    const ACTION: &'static str;
    /// AuthZEN `resource.type`.
    const RESOURCE_TYPE: &'static str;
    /// Every fact an implementation may read, in the order
    /// [`Policy::facts`] asks for them.
    const DECLARED_FACTS: &'static [FactDecl];

    /// AuthZEN `resource.id`, if the request targets one resource.
    fn resource_id(&self) -> Option<String> {
        None
    }

    /// Names the keys of the declared facts for this request, in
    /// [`Policy::DECLARED_FACTS`] order.
    fn facts(&self, ctx: &SecurityContext, need: &mut FactNeeds);
}

/// A policy that has promised never to need I/O: every fact it reads is a
/// [`crate::CachedFact`]. Only these can be checked with `.local()`.
///
/// Implement it through `#[policy(local)]`, which checks the promise at
/// compile time. A hand-written impl cannot make `.local()` do I/O either:
/// a live fact then fails the call at runtime (`RequiresLive`).
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a `local` policy, so it cannot be checked without I/O",
    label = "`.local()` needs a policy declared with `#[policy(local)]`",
    note = "use `.await` instead, which may call fact providers"
)]
pub trait LocalPolicy: Policy {}

/// Machine-readable SDK contract, including full evaluation inputs.
#[derive(Debug, serde::Serialize)]
pub struct ContractDocument {
    pub request: serde_json::Value,
    pub facts: serde_json::Value,
    pub decision: serde_json::Value,
    pub allow_input: serde_json::Value,
    pub deny_inputs: Vec<serde_json::Value>,
}

/// Link-time registration of a policy contract, so the runtime knows which
/// contracts this process enforces before any implementation is loaded.
#[derive(Debug)]
pub struct PolicyDescriptor {
    /// [`Policy::CONTRACT`].
    pub contract: &'static str,
    /// [`Policy::DECLARED_FACTS`].
    pub facts: &'static [FactDecl],
    /// Whether the policy is a [`LocalPolicy`].
    pub local: bool,
    pub document: fn() -> ContractDocument,
    pub decode: fn(serde_json::Value) -> Result<bool, serde_json::Error>,
}

impl PolicyDescriptor {
    /// The descriptor of `P`.
    #[must_use]
    pub const fn of<P: Policy>(local: bool) -> Self {
        Self {
            contract: P::CONTRACT,
            facts: P::DECLARED_FACTS,
            local,
            document: P::contract_document,
            decode: |value| {
                serde_json::from_value::<P::Decision>(value).map(|decision| decision.is_allowed())
            },
        }
    }
}

inventory::collect!(PolicyDescriptor);

/// The fact keys one request needs, filled in by [`Policy::facts`].
#[derive(Default)]
pub struct FactNeeds {
    pub(crate) items: Vec<Need>,
}

impl FactNeeds {
    /// Asks for fact `F` at `key`, read by the policy as
    /// `input.facts.<alias>`.
    pub fn fact<F: Fact>(&mut self, alias: &'static str, key: F::Key) -> &mut Self {
        self.items.push(Need {
            alias,
            request: Box::new(Typed::<F> { key }),
        });
        self
    }
}

impl fmt::Debug for FactNeeds {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list()
            .entries(self.items.iter().map(|n| (n.alias, n.request.key_repr())))
            .finish()
    }
}

pub struct Need {
    pub(crate) alias: &'static str,
    pub(crate) request: Box<dyn ErasedRequest>,
}

/// A fact request with its type erased, so one policy can need facts of
/// several types.
pub trait ErasedRequest: Send + Sync {
    fn fact_type(&self) -> TypeId;
    fn fact_name(&self) -> String;
    fn key_repr(&self) -> String;
    fn lookup(
        &self,
        registry: &FactRegistry,
        requirement: &Requirement,
        now: Instant,
    ) -> Result<Arc<Cached>, LookupError>;
    fn resolve<'a>(
        &'a self,
        registry: &'a FactRegistry,
        requirement: Requirement,
    ) -> BoxFuture<'a, Result<Resolved, PdpError>>;
}

/// A resolved fact and where it came from.
pub type Resolved = (Arc<Cached>, FactSource);

pub enum LookupError {
    NoProvider,
    Miss(MissReason),
}

struct Typed<F: Fact> {
    key: F::Key,
}

impl<F: Fact> ErasedRequest for Typed<F> {
    fn fact_type(&self) -> TypeId {
        TypeId::of::<F>()
    }

    fn fact_name(&self) -> String {
        fact_name::<F>()
    }

    fn key_repr(&self) -> String {
        format!("{:?}", self.key)
    }

    fn lookup(
        &self,
        registry: &FactRegistry,
        requirement: &Requirement,
        now: Instant,
    ) -> Result<Arc<Cached>, LookupError> {
        let cache = registry.get::<F>().ok_or(LookupError::NoProvider)?;
        cache
            .lookup(&self.key, requirement, now)
            .map_err(LookupError::Miss)
    }

    fn resolve<'a>(
        &'a self,
        registry: &'a FactRegistry,
        requirement: Requirement,
    ) -> BoxFuture<'a, Result<Resolved, PdpError>> {
        Box::pin(async move {
            let cache = registry.get::<F>().ok_or_else(|| PdpError::NoProvider {
                fact: fact_name::<F>(),
            })?;
            cache.resolve(&self.key, &requirement).await
        })
    }
}

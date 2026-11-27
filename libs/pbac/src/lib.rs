//! A local policy decision point whose facts come from data providers owned
//! by other gears, each with an explicit freshness requirement.
//!
//! A check runs in two phases:
//! 1. **resolve**: collect the facts the policy declares, from cache when
//!    the cached value meets the fact's [`Requirement`], otherwise from the
//!    fact's [`FactProvider`] (single-flight, with a deadline);
//! 2. **evaluate**: run the Rego synchronously and in-process
//!    (`toolkit-policy-evaluation`). Evaluation sees only its `input`, so it
//!    cannot do I/O of its own.
//!
//! The call site:
//!
//! ```ignore
//! let permit = pdp.check(ctx, &UseModel { model_id, requested_tokens }).await?; // may fetch
//! let permit = pdp.check(ctx, &request).local()?;   // sync, cache only, `local` policies only
//! let verdict = pdp.evaluate(ctx, &request).await?; // the decision as a value, not enforced
//! ```
//!
//! `check` returns a [`Permit`] or a [`CheckError`] (`Denied` or
//! `Undecided`); `evaluate` returns a [`Verdict`]. `.local()` is a plain
//! `fn`: it never calls a provider. A fact that is not cached fresh enough
//! fails it with [`PdpError::NotLocallySatisfiable`] (wrapped in
//! [`CheckError::Undecided`] for `check`).

#![forbid(unsafe_code)]

toolkit_gts::declare_gts_inventory!();

mod cache;
mod consistency;
mod error;
mod evidence;
mod fact;
pub mod gts;
mod policy;
mod runtime;

pub use cache::{FactSink, FactStats};
pub use consistency::{Consistency, ConsistencyToken, Requirement, Revision};
pub use error::{CheckError, Miss, MissReason, PdpError, WiringError};
pub use evidence::{Denied, Evidence, FactSource, FactUse, Permit, Verdict};
pub use fact::{CachedFact, Fact, FactDecl, FactProvider, ProviderError, Versioned, fact_name};
pub use policy::{
    ContractDocument, Decision, FactNeeds, LocalPolicy, Policy, PolicyDecision, PolicyDescriptor,
};
pub use runtime::{
    ActiveImplementation, Check, CheckOptions, Enforce, Evaluate, Implementation, Inspect, Intent,
    PolicyAdmin, PolicyCall, PolicyRuntime, Prepared, RuntimeConfig, RuntimeStats, policy_digest,
};

/// Derives [`Fact`] (and [`CachedFact`] unless the fact is `strong`).
///
/// ```ignore
/// #[derive(Debug, Clone, Serialize, Deserialize, pbac::Fact)]
/// #[fact(source = "accounts", name = "user_profile", key = UserId, max_staleness = "30s")]
/// pub struct UserProfile { /* ... */ }
///
/// #[derive(Debug, Clone, Serialize, Deserialize, pbac::Fact)]
/// #[fact(source = "accounts", name = "user_lockout", key = UserId, strong)]
/// pub struct UserLockout { pub locked: bool }
/// ```
pub use pbac_macros::Fact;

/// Derives [`Policy`] for a request type and registers its contract with
/// the runtime.
///
/// ```ignore
/// #[derive(Debug, Serialize, pbac::Policy)]
/// #[policy(contract = UseModelPolicyV1, action = "use", resource = "models.model",
///          decision = UseModelDecision, document = contract_document, local)]
/// #[policy(fact(user: UserProfile = subject))]
/// #[policy(fact(model: ModelCard = model_id))]
/// pub struct UseModel { #[policy(resource_id)] pub model_id: ModelId, pub requested_tokens: u32 }
/// ```
///
/// - `contract` is the GTS contract type (derived from [`gts::PolicyV1`]), or
///   its id as a string literal. The Rego lives in instances of that type.
/// - `decision` defaults to [`Decision`].
/// - `fact(alias: Type = subject | tenant | field [, consistency = strong | "5s"])`
///   declares a fact and how its key is derived.
/// - `local` claims the policy never needs I/O: it implements
///   [`LocalPolicy`], and naming a live fact becomes a compile error.
pub use pbac_macros::Policy;

pub use toolkit_security::SecurityContext;

#[doc(hidden)]
pub mod __private {
    pub use ::gts;
    pub use inventory;
    pub use serde_json::Value;
    pub use toolkit_security::SecurityContext;
}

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

mod cache;
mod consistency;
mod error;
mod evidence;
mod fact;
pub mod gts;
mod linked;
mod policy;
mod runtime;

pub use cache::{FactSink, FactStats};
pub use consistency::{Consistency, ConsistencyToken, Requirement, Revision};
pub use error::{CheckError, Miss, MissReason, PdpError, WiringError};
pub use evidence::{Denied, Evidence, FactSource, FactUse, Permit, Verdict};
pub use fact::{
    CachedFact, ErasedProvider, Fact, FactDecl, FactProvider, ProviderError, Versioned,
    canonical_key, fact_name,
};
pub use pbac_verify as verify;
pub use policy::{Decision, LocalPolicy, Policy, PolicyDecision, PolicyDescriptor};
pub use runtime::{
    ActiveImplementation, Check, CheckOptions, Enforce, Evaluate, Implementation, Inspect, Intent,
    PolicyAdmin, PolicyCall, PolicyRuntime, Prepared, RuntimeConfig, RuntimeStats, policy_digest,
};

/// Derives [`Fact`] (and [`CachedFact`] unless the fact is `strong`), and
/// publishes the fact's GTS type: its value schema (object levels closed),
/// key schema and freshness.
///
/// ```ignore
/// #[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, pbac::Fact)]
/// #[fact(id = "cf.accounts._.user_profile.v1", key = UserId, max_staleness = "30s")]
/// pub struct UserProfile { /* ... */ }
///
/// #[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, pbac::Fact)]
/// #[fact(id = "cf.accounts._.user_lockout.v1", key = UserId, strong)]
/// pub struct UserLockout { pub locked: bool }
/// ```
///
/// `id` is the fact's own GTS segment, major-only: a compatible change is a
/// new revision of the same id, an incompatible one a new major.
pub use pbac_macros::Fact;

/// Derives [`Policy`] for a request type, registers it with the runtime and
/// publishes the contract's GTS type.
///
/// ```ignore
/// #[derive(Debug, Serialize, JsonSchema, pbac::Policy)]
/// #[policy(contract = "cf.models._.use_model.v1", action = "use", resource = "models.model",
///          decision = UseModelDecision, local, examples = "policies/use_model.examples.json")]
/// #[policy(fact(user = "cf.accounts._.user_profile.v1", key = subject))]   // another gear's fact: by GTS id
/// #[policy(fact(model = ModelCard, key = model_id))]                        // own fact: by Rust type
/// pub struct UseModel { #[policy(resource_id)] pub model_id: ModelId, pub requested_tokens: u32 }
/// ```
///
/// - `contract` is the contract's own GTS segment, major-only.
/// - `decision` defaults to [`Decision`].
/// - `fact(alias = "gts segment" | Type, key = subject | tenant | field
///   [, consistency = strong | "5s"])` declares a fact and where its key
///   comes from. A fact named by type is checked at compile time; one named
///   by id at load time.
/// - `examples` is a JSON file next to the Rego, relative to the crate.
/// - `local` claims the policy never needs I/O: it implements
///   [`LocalPolicy`]; naming a live fact by type is a compile error, by id a
///   load error (V6).
pub use pbac_macros::Policy;

/// Ships a default implementation of a contract as a GTS instance.
///
/// ```ignore
/// pbac::implementation! {
///     pub const USE_MODEL_DEFAULT = "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.models._.default.v1",
///     contract: "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~",
///     rego: include_str!("../policies/use_model.rego"),
///     tests: include_str!("../policies/use_model_test.rego"),
/// }
/// ```
#[macro_export]
macro_rules! implementation {
    (
        $vis:vis const $name:ident = $id:literal,
        contract: $contract:literal,
        rego: $rego:expr,
        tests: $tests:expr $(,)?
    ) => {
        $vis const $name: &str = $id;
        const _: () = {
            fn payload() -> $crate::__private::Value {
                $crate::gts::implementation_payload($id, $contract, $rego, ::core::option::Option::Some($tests))
            }
            $crate::__private::toolkit_gts::inventory::submit! {
                $crate::__private::toolkit_gts::InventoryInstance {
                    type_id: $contract,
                    instance_id: $id,
                    payload_fn: payload,
                }
            }
        };
    };
}

pub use toolkit_security::SecurityContext;

#[doc(hidden)]
pub mod __private {
    pub use ::gts;
    pub use inventory;
    pub use schemars;
    pub use serde_json::Value;
    pub use toolkit_gts;
    pub use toolkit_security::SecurityContext;
}

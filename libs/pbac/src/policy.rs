//! Policies as Rust types, on the consumer's side: a typed request, a typed
//! decision and `.local()`. What the request reads lives in types-registry.

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::fact::FactDecl;

/// The value a policy's entrypoint rule produces, deserialized from JSON.
pub trait PolicyDecision: DeserializeOwned + schemars::JsonSchema + Send + 'static {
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
/// The contract is also a GTS type in types-registry (published from this
/// trait by the derive), which references every fact it reads by GTS id.
/// The Rego that implements it is a GTS instance of that type, loaded and
/// swapped at runtime. Usually derived, see
/// [`crate::Policy`](macro@crate::Policy).
pub trait Policy: Serialize + schemars::JsonSchema + Send + Sync + 'static {
    /// What the entrypoint rule evaluates to.
    type Decision: PolicyDecision;
    /// GTS type id of the contract, e.g.
    /// `gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~`.
    const CONTRACT: &'static str;
    /// AuthZEN `action.name`.
    const ACTION: &'static str;
    /// AuthZEN `resource.type`.
    const RESOURCE_TYPE: &'static str;
    /// Whether it promises never to need I/O ([`LocalPolicy`]).
    const LOCAL: bool;
    /// Every fact an implementation may read, by alias.
    const DECLARED_FACTS: &'static [FactDecl];
    /// Examples as authored (JSON array; see `pbac_verify::catalog::examples`).
    const EXAMPLES: &'static str;
    /// One line for the registry.
    const DESCRIPTION: &'static str;

    /// A contract-owned guard may tighten a permit using the same resolved input as Rego.
    fn constrain_permit(_input: &serde_json::Value, _permit: &mut Self::Decision) {}

    /// AuthZEN `resource.id`, if the request targets one resource.
    fn resource_id(&self) -> Option<String> {
        None
    }
}

/// A policy that has promised never to need I/O: every fact it reads is
/// cacheable. Only these can be checked with `.local()`.
///
/// Implement it through `#[policy(local)]`, which checks the promise at
/// compile time for facts named by Rust type, and at load time (V6) for
/// facts named by GTS id. A hand-written impl cannot make `.local()` do I/O
/// either: a live fact then fails the call at runtime (`RequiresLive`).
#[diagnostic::on_unimplemented(
    message = "`{Self}` is not a `local` policy, so it cannot be checked without I/O",
    label = "`.local()` needs a policy declared with `#[policy(local)]`",
    note = "use `.await` instead, which may call fact providers"
)]
pub trait LocalPolicy: Policy {}

/// Link-time registration of a policy contract, so the runtime knows which
/// contracts this process enforces and what its Rust types expect.
#[derive(Debug)]
pub struct PolicyDescriptor {
    /// [`Policy::CONTRACT`].
    pub contract: &'static str,
    /// [`Policy::LOCAL`].
    pub local: bool,
    /// The contract as the SDK defines it.
    pub spec: fn() -> pbac_verify::ContractSpec,
    /// Decodes a decision with the SDK type: whether it allows.
    pub decode: fn(serde_json::Value) -> Result<bool, serde_json::Error>,
}

impl PolicyDescriptor {
    /// The descriptor of `P`.
    #[must_use]
    pub const fn of<P: Policy>() -> Self {
        Self {
            contract: P::CONTRACT,
            local: P::LOCAL,
            spec: crate::gts::contract_spec::<P>,
            decode: |value| {
                serde_json::from_value::<P::Decision>(value).map(|decision| decision.is_allowed())
            },
        }
    }
}

inventory::collect!(PolicyDescriptor);

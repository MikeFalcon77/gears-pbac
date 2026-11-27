//! Public contract of the `models` gear: model ids, the fact it serves and
//! the policy it owns.
//!
//! `UseModel` reads a fact of this gear (`models.model_card`) and one of the
//! `accounts` gear (`accounts.user_profile`): a policy can combine facts of
//! several owners, and each owner keeps its own freshness rules.
//!
//! The `accounts` fact is referenced by its GTS id, so this crate does not
//! depend on `accounts-sdk`: a change to that fact is checked against this
//! contract's implementations in types-registry, not by rebuilding this SDK.

#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::fmt;

use pbac::{Fact, Policy, PolicyDecision};
use serde::{Deserialize, Serialize};

/// The source name of every fact this gear serves.
pub const SOURCE: &str = "models";

/// A model in the catalog.
#[derive(
    Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, schemars::JsonSchema, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct ModelId(pub String);

impl From<&str> for ModelId {
    fn from(id: &str) -> Self {
        Self(id.to_owned())
    }
}

impl fmt::Display for ModelId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Commercial tier of a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, schemars::JsonSchema, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModelTier {
    /// Available to every member.
    Standard,
    /// Restricted to some roles.
    Premium,
}

/// Who may use a model and how much. Changes rarely: cacheable for 60s,
/// and the whole catalog is pushed to the cache at startup.
#[derive(Debug, Clone, PartialEq, Eq, schemars::JsonSchema, Serialize, Deserialize, Fact)]
#[fact(id = "cf.models._.model_card.v1", key = ModelId, max_staleness = "60s")]
pub struct ModelCard {
    /// Tier.
    pub tier: ModelTier,
    /// Whether the model is serving at all.
    pub enabled: bool,
    /// Account roles allowed to call it, as `accounts` spells them
    /// (`member`, `developer`, `admin`).
    pub allowed_roles: BTreeSet<String>,
    /// Usage limits.
    pub limits: ModelLimits,
}

/// Per-call limits of a model.
#[derive(Debug, Clone, Copy, PartialEq, Eq, schemars::JsonSchema, Serialize, Deserialize)]
pub struct ModelLimits {
    /// Ceiling on output tokens per call.
    pub max_output_tokens: u32,
}

/// May the subject call `model_id`, asking for up to `requested_tokens`?
///
/// `local`: every fact it reads is cacheable, so it can be checked on the
/// hot path with `.local()`, which never does I/O.
#[derive(Debug, Clone, PartialEq, Eq, schemars::JsonSchema, Serialize, Policy)]
#[policy(
    contract = "cf.models._.use_model.v1",
    description = "May a subject call a model, and with how many output tokens",
    action = "use",
    resource = "models.model",
    decision = UseModelDecision,
    examples = "policies/use_model.examples.json",
    local
)]
#[policy(fact(user = "cf.accounts._.user_profile.v1", key = subject))]
#[policy(fact(model = ModelCard, key = model_id))]
pub struct UseModel {
    /// The model.
    #[policy(resource_id)]
    pub model_id: ModelId,
    /// Output tokens the caller asks for.
    pub requested_tokens: u32,
}

/// [`UseModel`] against the second major of the accounts profile
/// (`role_ids`). Both contracts run side by side while callers migrate; the
/// operator pins an implementation for each.
#[derive(Debug, Clone, PartialEq, Eq, schemars::JsonSchema, Serialize, Policy)]
#[policy(
    contract = "cf.models._.use_model.v2",
    description = "May a subject call a model (accounts profile v2)",
    action = "use",
    resource = "models.model",
    decision = UseModelDecision,
    examples = "policies/use_model_v2.examples.json",
    local
)]
#[policy(fact(user = "cf.accounts._.user_profile.v2", key = subject))]
#[policy(fact(model = ModelCard, key = model_id))]
pub struct UseModelV2 {
    /// The model.
    #[policy(resource_id)]
    pub model_id: ModelId,
    /// Output tokens the caller asks for.
    pub requested_tokens: u32,
}

/// What `models.use_model` decides: a permit carries the token ceiling the
/// caller must enforce (an obligation, in XACML terms).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, schemars::JsonSchema)]
#[serde(try_from = "DecisionFields")]
#[schemars(extend("allOf" = [{"if":{"properties":{"allow":{"const":true}}},"then":{"required":["max_output_tokens"],"properties":{"max_output_tokens":{"type":"integer"}}}}]))]
pub struct UseModelDecision {
    /// Whether the call is permitted.
    pub allow: bool,
    /// Why not.
    #[serde(default)]
    pub reasons: Vec<String>,
    /// Output tokens granted, when permitted.
    #[serde(default)]
    pub max_output_tokens: Option<u32>,
}

impl PolicyDecision for UseModelDecision {
    fn is_allowed(&self) -> bool {
        self.allow
    }

    fn reasons(&self) -> Vec<String> {
        self.reasons.clone()
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
struct DecisionFields {
    allow: bool,
    #[serde(default)]
    reasons: Vec<String>,
    max_output_tokens: Option<u32>,
}

impl TryFrom<DecisionFields> for UseModelDecision {
    type Error = &'static str;
    fn try_from(fields: DecisionFields) -> Result<Self, Self::Error> {
        if fields.allow && fields.max_output_tokens.is_none() {
            return Err("allow requires max_output_tokens");
        }
        Ok(Self {
            allow: fields.allow,
            reasons: fields.reasons,
            max_output_tokens: fields.max_output_tokens,
        })
    }
}

pbac::implementation! {
    pub const USE_MODEL_DEFAULT =
        "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.models._.default.v1",
    contract: "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~",
    rego: include_str!("../policies/use_model.rego"),
    tests: include_str!("../policies/use_model_test.rego"),
}

pbac::implementation! {
    pub const USE_MODEL_V2_DEFAULT =
        "gts.cf.pbac._.policy.v1~cf.models._.use_model.v2~cf.models._.default.v1",
    contract: "gts.cf.pbac._.policy.v1~cf.models._.use_model.v2~",
    rego: include_str!("../policies/use_model_v2.rego"),
    tests: include_str!("../policies/use_model_v2_test.rego"),
}

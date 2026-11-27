//! Public contract of the `models` gear: model ids, the fact it serves and
//! the policy it owns.
//!
//! `UseModel` reads a fact of this gear (`models.model_card`) and one of the
//! `accounts` gear (`accounts.user_profile`): a policy can combine facts of
//! several owners, and each owner keeps its own freshness rules.

#![forbid(unsafe_code)]

toolkit_gts::declare_gts_inventory!();

pub mod gts;

pub use gts::{USE_MODEL_DEFAULT, UseModelPolicyV1};

use std::collections::BTreeSet;
use std::fmt;

use accounts_sdk::{Role, UserProfile};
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
#[fact(source = "models", name = "model_card", key = ModelId, max_staleness = "60s")]
pub struct ModelCard {
    /// Tier.
    pub tier: ModelTier,
    /// Whether the model is serving at all.
    pub enabled: bool,
    /// Roles allowed to call it.
    pub allowed_roles: BTreeSet<Role>,
    /// Ceiling on output tokens per call.
    pub max_output_tokens: u32,
}

/// May the subject call `model_id`, asking for up to `requested_tokens`?
///
/// `local`: every fact it reads is cacheable, so it can be checked on the
/// hot path with `.local()`, which never does I/O.
#[derive(Debug, Clone, PartialEq, Eq, schemars::JsonSchema, Serialize, Policy)]
#[policy(
    contract = UseModelPolicyV1,
    document = contract_document,
    action = "use",
    resource = "models.model",
    decision = UseModelDecision,
    local
)]
#[policy(fact(user: UserProfile = subject))]
#[policy(fact(model: ModelCard = model_id))]
pub struct UseModel {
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

fn contract_document() -> pbac::ContractDocument {
    use serde_json::json;
    let tenant = "00000000-0000-0000-0000-000000000001";
    let profile = json!({"tenant_id":tenant,"roles":["developer"]});
    let model = json!({"tier":"premium","enabled":true,"allowed_roles":["developer"],"max_output_tokens":8192});
    let allow_input = json!({"subject":{"type":"user","id":"00000000-0000-0000-0000-000000000002","properties":{"tenant_id":tenant}},
        "action":{"name":UseModel::ACTION},"resource":{"type":UseModel::RESOURCE_TYPE,"id":"pro","properties":{"model_id":"pro","requested_tokens":128}},
        "facts":{"user":profile,"model":model}});
    let mut deny_input = allow_input.clone();
    deny_input["facts"]["model"]["enabled"] = json!(false);
    let mut foreign = allow_input.clone();
    foreign["facts"]["user"]["tenant_id"] = json!("00000000-0000-0000-0000-000000000003");
    let mut no_role = allow_input.clone();
    no_role["facts"]["user"]["roles"] = json!([]);
    pbac::ContractDocument {
        request: json!(schemars::schema_for!(UseModel)),
        facts: json!({"user":schemars::schema_for!(UserProfile),"model":schemars::schema_for!(ModelCard)}),
        decision: json!(schemars::schema_for!(UseModelDecision)),
        allow_input,
        deny_inputs: vec![deny_input, foreign, no_role],
    }
}

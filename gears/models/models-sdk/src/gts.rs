//! GTS declarations of the `models` policy contracts and their default
//! implementations. Ids are examples and may change.
//!
//! types-registry admits these at startup (they are in the linked GTS
//! inventory). Other implementations of the same contract can be registered
//! at runtime. The operator manifest pins the enforced artifact.

use pbac::gts::PolicyV1;
use toolkit_gts::gts_id;
use toolkit_gts::local::{gts_instance, gts_type_schema};

/// Contract of the `models.use_model` policy. Its semantics (request,
/// decision, facts) live in [`crate::UseModel`].
#[derive(Debug, Default)]
#[gts_type_schema(
    dir_path = "schemas",
    base = PolicyV1,
    type_id = gts_id!("cf.pbac._.policy.v1~cf.models._.use_model.v1~"),
    description = "Contract: may a subject call a model, and with how many output tokens",
    properties = ""
)]
pub struct UseModelPolicyV1;

/// Default implementation shipped with the SDK.
pub const USE_MODEL_DEFAULT: &str =
    gts_id!("cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.models._.default.v1");

const USE_MODEL_REGO: &str = include_str!("../policies/use_model.rego");

gts_instance! {
    PolicyV1::<UseModelPolicyV1> {
        id: gts_id!("cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.models._.default.v1"),
        rego: USE_MODEL_REGO.to_owned(),
        entrypoint: "decision".to_owned(),
        priority: 0,
        contract: UseModelPolicyV1,
    }
}

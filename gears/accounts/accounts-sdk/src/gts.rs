//! GTS declarations of the `accounts` policy contracts and their default
//! implementations. Ids are examples and may change.

use pbac::gts::PolicyV1;
use toolkit_gts::gts_id;
use toolkit_gts::local::{gts_instance, gts_type_schema};

/// Contract of the `accounts.open_session` policy. Its semantics live in
/// [`crate::OpenSession`].
#[derive(Debug, Default)]
#[gts_type_schema(
    dir_path = "schemas",
    base = PolicyV1,
    type_id = gts_id!("cf.pbac._.policy.v1~cf.accounts._.open_session.v1~"),
    description = "Contract: may a subject open a chat session",
    properties = ""
)]
pub struct OpenSessionPolicyV1;

/// Default implementation shipped with the SDK.
pub const OPEN_SESSION_DEFAULT: &str =
    gts_id!("cf.pbac._.policy.v1~cf.accounts._.open_session.v1~cf.accounts._.default.v1");

const OPEN_SESSION_REGO: &str = include_str!("../policies/open_session.rego");

gts_instance! {
    PolicyV1::<OpenSessionPolicyV1> {
        id: gts_id!("cf.pbac._.policy.v1~cf.accounts._.open_session.v1~cf.accounts._.default.v1"),
        rego: OPEN_SESSION_REGO.to_owned(),
        entrypoint: "decision".to_owned(),
        priority: 0,
        contract: OpenSessionPolicyV1,
    }
}

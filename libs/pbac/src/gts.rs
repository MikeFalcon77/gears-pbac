//! GTS base type of every policy implementation.
//!
//! The ids and names here are examples; they may change once agreed with
//! the types-registry owners.
//!
//! - this base type: `gts.cf.pbac._.policy.v1~`;
//! - a contract is a type derived from it in the owning gear's SDK, e.g.
//!   `gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~`;
//! - an implementation is an instance of a contract, e.g.
//!   `gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.models._.default.v1`.

use toolkit_gts::{GtsInstanceId, gts_id};

/// A policy implementation: the Rego for one contract `C`.
#[derive(Debug)]
#[toolkit_gts::local::gts_type_schema(
    dir_path = "schemas",
    base = true,
    type_id = gts_id!("cf.pbac._.policy.v1~"),
    description = "A policy implementation: Rego source for one policy contract",
    properties = "id,rego,entrypoint,priority,contract"
)]
pub struct PolicyV1<C: ::gts::GtsSchema> {
    /// GTS instance id of this implementation.
    pub id: GtsInstanceId,
    /// Rego source.
    pub rego: String,
    /// Rule the decision is read from.
    pub entrypoint: String,
    /// Legacy candidate metadata. Activation uses the operator manifest.
    pub priority: i32,
    /// Contract-specific fields (the derived type's own properties).
    pub contract: C,
}

/// The base type id, as a pattern prefix for discovery.
pub const POLICY_BASE_TYPE: &str = gts_id!("cf.pbac._.policy.v1~");

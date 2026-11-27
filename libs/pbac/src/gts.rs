//! GTS shapes of PBAC: the two abstract base types, and the documents the
//! derives publish for facts, contracts and default implementations.
//!
//! The ids and names here are examples; they may change once agreed with
//! the types-registry owners.
//!
//! | Entity | GTS id | Published by |
//! | --- | --- | --- |
//! | fact base | `gts.cf.pbac._.fact.v1~` (traits schema: `key`, `consistency`) | `pbac` |
//! | fact | `…fact.v1~cf.accounts._.user_profile.v1~` (value schema + traits) | the owner's SDK |
//! | contract base | `gts.cf.pbac._.policy.v1~` (implementation fields + traits schema) | `pbac` |
//! | contract | `…policy.v1~cf.models._.use_model.v1~` (`$defs` with `$ref` to facts + traits) | the owner's SDK |
//! | implementation | `…use_model.v1~cf.models._.default.v1` (`rego`, `entrypoint`, `tests`) | owner or control plane |
//!
//! Facts are major-only, as every `gts.cf.*` type: a compatible change (a
//! new optional field; fact objects are closed) is a new revision of the
//! same id, checked by the registry. An incompatible one is a new major.

use schemars::JsonSchema;
use serde_json::{Value, json};

use pbac_verify::catalog::{
    self, Catalog, CatalogError, ContractSpec, DIALECT, FactBinding, FactSpec, Freshness,
    ImplementationDoc,
};

use crate::consistency::Consistency;
use crate::fact::Fact;
use crate::policy::Policy;

/// Abstract base of every fact type.
pub const FACT_BASE_TYPE: &str = catalog::FACT_BASE;
/// Base of every contract type; implementations are instances of contracts.
pub const POLICY_BASE_TYPE: &str = catalog::POLICY_BASE;

fn fact_base() -> String {
    json!({
        "$id": format!("gts://{FACT_BASE_TYPE}"),
        "$schema": DIALECT,
        "description": "A fact: data a policy reads that the request does not carry, owned by one gear",
        "type": "object",
        "x-gts-abstract": true,
        "x-gts-traits-schema": {
            "type": "object",
            "properties": {
                "key": {"type": "object", "description": "JSON Schema of the key"},
                "consistency": {
                    "type": "string",
                    "pattern": "^(strong|[0-9]+(ms|s|m|h))$",
                    "description": "`strong` (read live) or the longest a cached value may be used"
                }
            },
            "required": ["key", "consistency"],
            "additionalProperties": false
        }
    })
    .to_string()
}

fn policy_base() -> String {
    json!({
        "$id": format!("gts://{POLICY_BASE_TYPE}"),
        "$schema": DIALECT,
        "description": "A policy contract; its instances are implementations (Rego)",
        "type": "object",
        "x-gts-abstract": true,
        "properties": {
            "id": {"type": "string", "x-gts-instance-ref": "gts.*", "description": "GTS instance id"},
            "rego": {"type": "string", "description": "Rego source"},
            "entrypoint": {"type": "string", "description": "Rule the decision is read from"},
            "priority": {"type": "integer", "description": "Legacy metadata; activation uses the operator manifest"},
            "contract": {"type": "object", "description": "Contract-specific fields"},
            "tests": {"type": "string", "description": "Rego module of `test_*` rules"}
        },
        "required": ["id", "rego", "entrypoint", "priority", "contract"],
        "additionalProperties": false,
        "x-gts-traits-schema": {
            "type": "object",
            "properties": {
                "action": {"type": "string"},
                "resource_type": {"type": "string"},
                "local": {"type": "boolean", "default": false},
                "fact_keys": {"type": "object", "additionalProperties": {"type": "string"}},
                "fact_consistency": {"type": "object", "additionalProperties": {"type": "string"}},
                "examples": {"type": "array", "items": {"type": "object"}}
            },
            "required": ["action", "resource_type", "fact_keys"],
            "additionalProperties": false
        }
    })
    .to_string()
}

toolkit_gts::inventory::submit! {
    toolkit_gts::InventoryTypeSchema { type_id: FACT_BASE_TYPE, schema_fn: fact_base }
}

toolkit_gts::inventory::submit! {
    toolkit_gts::InventoryTypeSchema { type_id: POLICY_BASE_TYPE, schema_fn: policy_base }
}

/// The JSON Schema of `T` (draft-07, every subschema inlined, no title).
#[must_use]
pub fn schema_of<T: JsonSchema>() -> Value {
    let generator = schemars::generate::SchemaSettings::draft07()
        .with(|s| s.inline_subschemas = true)
        .into_generator();
    let mut schema = generator.into_root_schema_for::<T>().to_value();
    if let Some(object) = schema.as_object_mut() {
        for key in ["$schema", "title", "definitions", "$defs"] {
            object.remove(key);
        }
    }
    schema
}

/// [`schema_of`] with every object level closed, so a new optional field
/// is a backward-compatible revision (GTS §4.4).
#[must_use]
pub fn closed_schema_of<T: JsonSchema>() -> Value {
    let mut schema = schema_of::<T>();
    pbac_verify::schema::close_objects(&mut schema);
    schema
}

/// The registry form of a freshness demand; revision demands have none.
#[must_use]
pub const fn freshness(consistency: Consistency) -> Option<Freshness> {
    match consistency {
        Consistency::Strong => Some(Freshness::Strong),
        Consistency::BoundedStaleness(d) => Some(Freshness::MaxStaleness(d)),
        Consistency::AtLeastRevision(_) => None,
    }
}

/// The runtime form of a registry freshness.
#[must_use]
pub const fn consistency(freshness: Freshness) -> Consistency {
    match freshness {
        Freshness::Strong => Consistency::Strong,
        Freshness::MaxStaleness(d) => Consistency::BoundedStaleness(d),
    }
}

/// Fact `F` as the registry holds it.
#[must_use]
pub fn fact_spec<F: Fact>() -> FactSpec {
    FactSpec {
        id: F::TYPE_ID.to_owned(),
        value: F::value_schema(),
        key: F::key_schema(),
        freshness: freshness(F::DEFAULT).unwrap_or(Freshness::Strong),
    }
}

/// The GTS type document of fact `F`, as text (an inventory `schema_fn`).
#[must_use]
pub fn fact_type_schema_text<F: Fact>() -> String {
    catalog::fact_document(&fact_spec::<F>(), F::NAME).to_string()
}

/// Contract `P` as its SDK defines it.
#[must_use]
pub fn contract_spec<P: Policy>() -> ContractSpec {
    let mut facts: Vec<FactBinding> = P::DECLARED_FACTS
        .iter()
        .map(|decl| FactBinding {
            alias: decl.alias.to_owned(),
            fact: decl.fact.to_owned(),
            key: decl.key.to_owned(),
            demand: decl.consistency.and_then(freshness),
        })
        .collect();
    facts.sort_by(|a, b| a.alias.cmp(&b.alias));
    ContractSpec {
        id: P::CONTRACT.to_owned(),
        action: P::ACTION.to_owned(),
        resource_type: P::RESOURCE_TYPE.to_owned(),
        local: P::LOCAL,
        request: schema_of::<P>(),
        decision: schema_of::<P::Decision>(),
        facts,
        // The derive checks at compile time that the file is a JSON array;
        // malformed entries leave the contract without examples, which V2
        // then refuses.
        examples: catalog::examples(&authored_examples::<P>()).unwrap_or_default(),
    }
}

fn authored_examples<P: Policy>() -> Value {
    serde_json::from_str(P::EXAMPLES).unwrap_or(Value::Null)
}

/// The GTS type document of contract `P`, as text (an inventory `schema_fn`).
#[must_use]
pub fn contract_type_schema_text<P: Policy>() -> String {
    catalog::contract_document(
        &contract_spec::<P>(),
        P::DESCRIPTION,
        &authored_examples::<P>(),
    )
    .to_string()
}

/// The GTS instance document of an implementation (an inventory `payload_fn`).
#[must_use]
pub fn implementation_payload(id: &str, contract: &str, rego: &str, tests: Option<&str>) -> Value {
    catalog::implementation_document(&ImplementationDoc {
        id: id.to_owned(),
        contract: contract.to_owned(),
        rego: rego.to_owned(),
        entrypoint: "decision".to_owned(),
        tests: tests.map(str::to_owned),
    })
}

/// Every fact, contract and implementation linked into this process, read
/// from the GTS inventory exactly as an embedded types-registry seeds it.
///
/// # Errors
///
/// A linked declaration is malformed.
pub fn linked_catalog() -> Result<Catalog, CatalogError> {
    let mut catalog = Catalog::default();
    let ours = |id: &str| id.starts_with(FACT_BASE_TYPE) || id.starts_with(POLICY_BASE_TYPE);
    for entry in toolkit_gts::inventory::iter::<toolkit_gts::InventoryTypeSchema> {
        if ours(entry.type_id) {
            let content: Value =
                serde_json::from_str(&(entry.schema_fn)()).map_err(|e| CatalogError {
                    id: entry.type_id.to_owned(),
                    message: e.to_string(),
                })?;
            catalog.insert(entry.type_id, &content)?;
        }
    }
    for entry in toolkit_gts::inventory::iter::<toolkit_gts::InventoryInstance> {
        if ours(entry.instance_id) {
            catalog.insert(entry.instance_id, &(entry.payload_fn)())?;
        }
    }
    Ok(catalog)
}

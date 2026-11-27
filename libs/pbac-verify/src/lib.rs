//! Checks a PBAC policy implementation (Rego) against the schemas of its
//! contract and of the facts the contract references, as types-registry
//! holds them.
//!
//! One library, three callers:
//! - the runtime, before activating an implementation and again when a fact
//!   it reads gets a new revision;
//! - the `pbac-check` CLI, in the CI of a fact owner (`impact`) and of a
//!   policy author (`verify`);
//! - SDK tests.
//!
//! It has no gears dependencies: it reads [`Catalog`]s built from GTS
//! documents.

#![forbid(unsafe_code)]

pub mod catalog;
mod coverage;
mod impact;
pub mod schema;
mod verify;

pub use catalog::{
    Catalog, CatalogError, ContractSpec, Example, FactBinding, FactSpec, Freshness,
    ImplementationDoc, Kind, fact_name, fact_source,
};
pub use impact::{Impact, Readers, impact, readers};
pub use verify::{
    Check, CompileError, Coverage, Decode, FactRead, Finding, Options, Report, Severity, Verified,
    check, verify,
};

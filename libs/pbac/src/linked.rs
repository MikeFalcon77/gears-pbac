//! Does each contract linked into this process (its Rust request and
//! decision types, its `local` promise, its facts) agree with the contract
//! types-registry holds? A mismatch fails startup, so an SDK out of step
//! with the registry shows up at deploy time and not on traffic.

use std::collections::HashMap;

use gts::{CompatibilityVerdict, check_backward_diagnostics};
use pbac_verify::Catalog;
use serde_json::Value;

use crate::cache::FactRegistry;
use crate::error::WiringError;
use crate::policy::PolicyDescriptor;

/// `Valid(narrow) ⊆ Valid(wide)`, as the registry's evolution check reads
/// it. Equal schemas need no proof.
fn includes(narrow: &Value, wide: &Value) -> CompatibilityVerdict {
    if narrow == wide {
        return CompatibilityVerdict::Compatible;
    }
    check_backward_diagnostics(narrow, wide).0
}

/// Every contract mismatch as an error; compatibility the checker could
/// not prove, and facts this process serves in a shape the registry does
/// not accept, as warnings.
pub fn check(
    contracts: &HashMap<&'static str, &'static PolicyDescriptor>,
    facts: &FactRegistry,
    catalog: &Catalog,
) -> Result<Vec<String>, WiringError> {
    let mut problems = Vec::new();
    let mut warnings = Vec::new();
    for (id, cache) in facts.provided() {
        let Some(registered) = catalog.facts.get(id) else {
            warnings.push(format!("{id}: served here but not in the registry"));
            continue;
        };
        // What this process serves must be accepted by the registry schema
        // that implementations are checked against.
        if includes(cache.value_schema(), &registered.value) == CompatibilityVerdict::Incompatible {
            warnings.push(format!(
                "{id}: the values served here do not match the registry schema; \
                 implementations are checked against the registry"
            ));
        }
    }
    let mut linked: Vec<_> = contracts.values().collect();
    linked.sort_by_key(|d| d.contract);
    for descriptor in linked {
        let id = descriptor.contract;
        let mismatch = |message: String| WiringError::ContractMismatch {
            contract: id.to_owned(),
            message,
        };
        let Some(registered) = catalog.contracts.get(id) else {
            problems.push(mismatch("not in the registry".to_owned()));
            continue;
        };
        let ours = (descriptor.spec)();
        if ours.local != registered.local {
            problems.push(mismatch(format!(
                "`local` is {} here and {} in the registry",
                ours.local, registered.local
            )));
        }
        if ours.facts != registered.facts {
            problems.push(mismatch(format!(
                "facts differ: here {:?}, in the registry {:?}",
                ours.facts, registered.facts
            )));
        }
        // Every request this binary sends must be one the registry accepts,
        // and every decision the registry allows one this binary decodes.
        for (what, narrow, wide) in [
            ("request", &ours.request, &registered.request),
            ("decision", &registered.decision, &ours.decision),
        ] {
            match includes(narrow, wide) {
                CompatibilityVerdict::Compatible => {}
                CompatibilityVerdict::Incompatible => problems.push(mismatch(format!(
                    "the {what} schema here is incompatible with the registry's"
                ))),
                CompatibilityVerdict::Unknown => warnings.push(format!(
                    "{id}: compatibility of the {what} schema with the registry's is not provable"
                )),
            }
        }
    }
    WiringError::collect(problems)?;
    Ok(warnings)
}

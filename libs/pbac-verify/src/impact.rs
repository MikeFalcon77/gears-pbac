//! Consumer-driven contract tests of a fact: which implementations read
//! which of its fields, and which of them a new schema would break.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::catalog::Catalog;
use crate::verify::{Options, Report, verify};

/// Who reads each field of a fact.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Readers {
    /// GTS type id of the fact.
    pub fact: String,
    /// Every declared field path, with the implementations reading it (a
    /// read of a parent or a child counts).
    pub fields: BTreeMap<String, BTreeSet<String>>,
    /// Implementations that read the whole value.
    pub whole: BTreeSet<String>,
    /// Implementations that do not compile, with the reason.
    pub unreadable: BTreeMap<String, String>,
}

/// Field reads of every implementation of every contract that references
/// `fact`.
#[must_use]
pub fn readers(catalog: &Catalog, fact: &str, options: &Options) -> Readers {
    let mut out = Readers {
        fact: fact.to_owned(),
        ..Readers::default()
    };
    let declared = catalog
        .facts
        .get(fact)
        .map(|f| crate::schema::Resolver::new(&catalog.facts).fields(&f.value))
        .unwrap_or_default();
    for field in &declared {
        out.fields.insert(field.clone(), BTreeSet::new());
    }
    for implementation in catalog.readers_of(fact) {
        let report = match verify(catalog, implementation, options, None) {
            Ok(verified) => verified.report,
            Err(e) => {
                out.unreadable.insert(implementation.id.clone(), e.message);
                continue;
            }
        };
        for read in report.reads.iter().filter(|r| r.fact == fact) {
            if read.path.is_empty() {
                out.whole.insert(implementation.id.clone());
                continue;
            }
            for (field, readers) in &mut out.fields {
                let related = *field == read.path
                    || field.starts_with(&format!("{}.", read.path))
                    || read.path.starts_with(&format!("{field}."));
                if related {
                    readers.insert(implementation.id.clone());
                }
            }
        }
    }
    out
}

/// One implementation checked against a proposed fact schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impact {
    /// GTS instance id.
    pub implementation: String,
    /// Its contract.
    pub contract: String,
    /// V1–V6 with the proposed schema.
    pub report: Report,
}

impl Impact {
    /// Whether the implementation would be refused.
    #[must_use]
    pub fn breaks(&self) -> bool {
        !self.report.is_ok()
    }
}

/// Runs V1–V6 for every implementation that reads `fact`, as if the fact
/// had value schema `schema`.
#[must_use]
pub fn impact(catalog: &Catalog, fact: &str, schema: Value, options: &Options) -> Vec<Impact> {
    let mut proposed = catalog.clone();
    if let Some(spec) = proposed.facts.get_mut(fact) {
        spec.value = schema;
    }
    catalog
        .readers_of(fact)
        .into_iter()
        .map(|implementation| {
            let report = match verify(&proposed, implementation, options, None) {
                Ok(verified) => verified.report,
                Err(e) => {
                    let mut report = Report::default();
                    report.findings.push(crate::verify::Finding {
                        severity: crate::verify::Severity::Error,
                        check: crate::verify::Check::Contract,
                        message: e.to_string(),
                    });
                    report
                }
            };
            Impact {
                implementation: implementation.id.clone(),
                contract: implementation.contract.clone(),
                report,
            }
        })
        .collect()
}

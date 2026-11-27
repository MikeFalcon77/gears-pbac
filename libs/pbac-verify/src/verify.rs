//! V1–V6: what an implementation must pass against the schemas of its
//! contract and of the facts the contract references.
//!
//! | Check | What it catches |
//! | --- | --- |
//! | V1 paths | a read of a field the fact, request or envelope does not have, at any depth |
//! | V2 examples | the contract's allow/deny examples decide differently or produce a malformed decision |
//! | V3 tests | a failing `test_*` rule of the implementation's test module |
//! | V4 generated | a fact value with only required, or with every, field crashes or leaves the decision undefined |
//! | V5 coverage | rules no example or test exercises (warning unless a threshold is set) |
//! | V6 local | a `local` contract that reads a `strong` fact |

use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use time::OffsetDateTime;
use toolkit_policy_evaluation::{
    CompiledDocument, EvaluationBudget, EvaluationContext, RegoBackend, compile_screened,
};

use crate::catalog::{Catalog, ContractSpec, ImplementationDoc};
use crate::schema::{Resolver, Sample};

/// Which check produced a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Check {
    /// The contract itself (unknown fact, bad key path).
    Contract,
    /// V1.
    Paths,
    /// V2.
    Examples,
    /// V3.
    Tests,
    /// V4.
    Generated,
    /// V5.
    Coverage,
    /// V6.
    Local,
}

impl fmt::Display for Check {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Contract => "contract",
            Self::Paths => "V1 paths",
            Self::Examples => "V2 examples",
            Self::Tests => "V3 tests",
            Self::Generated => "V4 generated",
            Self::Coverage => "V5 coverage",
            Self::Local => "V6 local",
        })
    }
}

/// How bad a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Blocks activation.
    Error,
    /// Reported only.
    Warning,
}

/// One problem.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// Severity.
    pub severity: Severity,
    /// Which check.
    pub check: Check,
    /// What is wrong.
    pub message: String,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let level = match self.severity {
            Severity::Error => "error",
            Severity::Warning => "warning",
        };
        write!(f, "{level} [{}]: {}", self.check, self.message)
    }
}

/// A field of a fact an implementation reads.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct FactRead {
    /// GTS type id of the fact.
    pub fact: String,
    /// `input.facts.<alias>`.
    pub alias: String,
    /// Dotted path within the fact value; empty for the whole value.
    pub path: String,
}

/// Line coverage of the implementation module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Coverage {
    /// Lines evaluated.
    pub covered: usize,
    /// Lines with rule bodies that were never evaluated.
    pub uncovered: Vec<u32>,
}

impl Coverage {
    /// Covered share, 0–100.
    #[must_use]
    pub fn percent(&self) -> u8 {
        let total = self.covered + self.uncovered.len();
        if total == 0 {
            return 100;
        }
        u8::try_from((self.covered * 100).div_euclid(total)).unwrap_or(100)
    }
}

/// Everything the checks found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Problems, errors first.
    pub findings: Vec<Finding>,
    /// Fact fields the implementation reads.
    pub reads: BTreeSet<FactRead>,
    /// Coverage of the implementation module, when measured.
    pub coverage: Option<Coverage>,
    /// `test_*` rules run.
    pub tests_run: usize,
}

impl Report {
    /// Whether nothing blocks activation.
    #[must_use]
    pub fn is_ok(&self) -> bool {
        self.errors().next().is_none()
    }

    /// Blocking findings.
    pub fn errors(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
    }

    /// Non-blocking findings.
    pub fn warnings(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|f| f.severity == Severity::Warning)
    }

    fn error(&mut self, check: Check, message: impl Into<String>) {
        self.findings.push(Finding {
            severity: Severity::Error,
            check,
            message: message.into(),
        });
    }

    fn warn(&mut self, check: Check, message: impl Into<String>) {
        self.findings.push(Finding {
            severity: Severity::Warning,
            check,
            message: message.into(),
        });
    }

    /// Every error on one line (` | `-separated), for a rejection reason.
    #[must_use]
    pub fn summary(&self) -> String {
        self.errors()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(" | ")
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for finding in &self.findings {
            writeln!(f, "  {finding}")?;
        }
        if let Some(coverage) = &self.coverage {
            writeln!(
                f,
                "  coverage {}% ({} tests)",
                coverage.percent(),
                self.tests_run
            )?;
        }
        Ok(())
    }
}

/// Knobs of a verification run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Wall-clock bound on one evaluation.
    pub eval_budget: Duration,
    /// Coverage below this fails the run; `None` only warns.
    pub min_coverage: Option<u8>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            eval_budget: Duration::from_millis(50),
            min_coverage: None,
        }
    }
}

/// Decodes a decision the way the linked SDK type does: `Ok(allowed)`.
pub type Decode<'a> = &'a dyn Fn(Value) -> Result<bool, String>;

/// A compiled implementation and what the checks found.
#[derive(Debug, Clone)]
pub struct Verified {
    /// The compiled document, ready to activate if `report.is_ok()`.
    pub document: Arc<dyn CompiledDocument>,
    /// Findings.
    pub report: Report,
}

/// The implementation does not compile or passes no screen.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{implementation}` does not compile: {message}")]
pub struct CompileError {
    /// GTS instance id.
    pub implementation: String,
    /// Compiler detail.
    pub message: String,
}

/// Compiles `implementation` (with the builtin screens) and runs V1–V6
/// against `catalog`.
///
/// # Errors
///
/// [`CompileError`] when there is nothing to check.
pub fn verify(
    catalog: &Catalog,
    implementation: &ImplementationDoc,
    options: &Options,
    decode: Option<Decode<'_>>,
) -> Result<Verified, CompileError> {
    let document = compile_screened(
        &RegoBackend::new(),
        &implementation.id,
        &implementation.rego,
        &implementation.entrypoint,
    )
    .map_err(|e| CompileError {
        implementation: implementation.id.clone(),
        message: e.to_string(),
    })?;
    let report = check(catalog, implementation, document.as_ref(), options, decode);
    Ok(Verified { document, report })
}

/// V1–V6 for an already compiled `document` of `implementation`, e.g. again
/// after a fact schema changed.
#[must_use]
pub fn check(
    catalog: &Catalog,
    implementation: &ImplementationDoc,
    document: &dyn CompiledDocument,
    options: &Options,
    decode: Option<Decode<'_>>,
) -> Report {
    let mut report = Report::default();
    let Some(contract) = catalog.contracts.get(&implementation.contract) else {
        report.error(
            Check::Contract,
            format!(
                "contract `{}` is not in the registry",
                implementation.contract
            ),
        );
        return report;
    };
    let resolver = Resolver::new(&catalog.facts);
    check_contract(catalog, contract, resolver, &mut report);
    check_paths(
        contract,
        resolver,
        document.referenced_input_paths(),
        &mut report,
    );
    check_local(catalog, contract, &mut report);
    let eval = Evaluator {
        document,
        budget: options.eval_budget,
        decision: contract.decision.clone(),
        decode,
    };
    let mut inputs = check_examples(contract, &eval, &mut report);
    inputs.extend(check_generated(
        catalog,
        contract,
        resolver,
        &eval,
        &mut report,
    ));
    inputs.extend(check_missing(contract, &eval, &mut report));
    crate::coverage::run(implementation, &inputs, options, &mut report);
    report.findings.sort();
    report
}

/// The contract's own soundness: known facts, resolvable keys.
fn check_contract(
    catalog: &Catalog,
    contract: &ContractSpec,
    resolver: Resolver<'_>,
    report: &mut Report,
) {
    for binding in &contract.facts {
        if !catalog.facts.contains_key(&binding.fact) {
            report.error(
                Check::Contract,
                format!(
                    "fact `{}` ({}) is not in the registry",
                    binding.alias, binding.fact
                ),
            );
        }
        if let Err(e) = resolve_input(contract, resolver, &binding.key) {
            report.error(
                Check::Contract,
                format!("key of `{}` at `{}`: {e}", binding.alias, binding.key),
            );
            continue;
        }
        // The key travels as JSON: a request field of another JSON type
        // never names a value (every check would fail with "not found").
        let given = resolver.types_at(&envelope(contract), &binding.key);
        let wanted = catalog
            .facts
            .get(&binding.fact)
            .and_then(|f| resolver.types_at(&f.key, ""));
        if let (Some(given), Some(wanted)) = (given, wanted) {
            let widen = |t: &String| {
                if t == "integer" {
                    "number".to_owned()
                } else {
                    t.clone()
                }
            };
            let fits = given
                .iter()
                .filter(|t| *t != "null")
                .all(|t| wanted.contains(t) || wanted.contains(&widen(t)));
            if !fits {
                report.error(
                    Check::Contract,
                    format!(
                        "key of `{}` at `{}` is {}, but the fact's key is {}",
                        binding.alias,
                        binding.key,
                        given.into_iter().collect::<Vec<_>>().join("|"),
                        wanted.into_iter().collect::<Vec<_>>().join("|")
                    ),
                );
            }
        }
    }
    if contract.examples.iter().all(|e| e.allow) {
        report.error(Check::Examples, "the contract has no deny example");
    }
    if !contract.examples.iter().any(|e| e.allow) {
        report.error(Check::Examples, "the contract has no allow example");
    }
}

/// AuthZEN envelope the runtime builds around the request.
fn envelope(contract: &ContractSpec) -> Value {
    let id = json!({"type": ["string", "null"]});
    json!({
        "type": "object",
        "properties": {
            "subject": {"type": "object", "properties": {
                "type": {"type": "string"},
                "id": {"type": "string", "format": "uuid"},
                "properties": {"type": "object", "properties": {
                    "tenant_id": {"type": "string", "format": "uuid"}
                }, "additionalProperties": false}
            }, "additionalProperties": false},
            "action": {"type": "object", "properties": {"name": {"type": "string"}}, "additionalProperties": false},
            "resource": {"type": "object", "properties": {
                "type": {"type": "string"},
                "id": id,
                "properties": contract.request
            }, "additionalProperties": false}
        },
        "additionalProperties": false
    })
}

fn resolve_input(
    contract: &ContractSpec,
    resolver: Resolver<'_>,
    path: &str,
) -> Result<(), crate::schema::PathError> {
    resolver.resolve(&envelope(contract), path)
}

/// V1: every statically visible input path exists.
fn check_paths(
    contract: &ContractSpec,
    resolver: Resolver<'_>,
    paths: &BTreeSet<String>,
    report: &mut Report,
) {
    for path in paths {
        let mut segments = path.splitn(3, '.');
        let root = segments.next().unwrap_or_default();
        if root != "facts" {
            if let Err(e) = resolve_input(contract, resolver, path) {
                report.error(Check::Paths, format!("`input.{path}`: {e}"));
            }
            continue;
        }
        let Some(alias) = segments.next() else {
            report.error(
                Check::Paths,
                "`input.facts` is indexed dynamically; name each fact".to_owned(),
            );
            continue;
        };
        let rest = segments.next().unwrap_or_default();
        let Some(binding) = contract.fact(alias) else {
            let aliases: Vec<String> = contract.facts.iter().map(|f| f.alias.clone()).collect();
            let hint = crate::schema::closest(alias, &aliases)
                .map(|s| format!("; did you mean `{s}`?"))
                .unwrap_or_default();
            report.error(
                Check::Paths,
                format!("`input.facts.{alias}` is not a fact of the contract{hint}"),
            );
            continue;
        };
        report.reads.insert(crate::verify::FactRead {
            fact: binding.fact.clone(),
            alias: alias.to_owned(),
            path: rest.to_owned(),
        });
        if rest.is_empty() {
            report.warn(
                Check::Paths,
                format!(
                    "`input.facts.{alias}` is read as a whole value (e.g. bound to a variable); \
                     fields read through it are not checked"
                ),
            );
            continue;
        }
        let fact = json!({"$ref": format!("{}{}", crate::catalog::GTS_REF, binding.fact)});
        if let Err(e) = resolver.resolve(&fact, rest) {
            report.error(Check::Paths, format!("`input.{path}`: {e}"));
        }
    }
    let read: BTreeSet<String> = report.reads.iter().map(|r| r.alias.clone()).collect();
    for binding in &contract.facts {
        if !read.contains(&binding.alias) {
            report.warn(
                Check::Paths,
                format!(
                    "fact `{}` is declared but never read; every check still resolves it",
                    binding.alias
                ),
            );
        }
    }
}

/// V6.
fn check_local(catalog: &Catalog, contract: &ContractSpec, report: &mut Report) {
    if !contract.local {
        return;
    }
    for binding in &contract.facts {
        let strong = binding.demand.is_some_and(crate::Freshness::is_strong)
            || catalog
                .facts
                .get(&binding.fact)
                .is_some_and(|f| f.freshness.is_strong());
        if strong {
            report.error(
                Check::Local,
                format!(
                    "`local` contract reads `{}` ({}), which is `strong`: it would always need I/O",
                    binding.alias, binding.fact
                ),
            );
        }
    }
}

struct Evaluator<'a> {
    document: &'a dyn CompiledDocument,
    budget: Duration,
    decision: Value,
    decode: Option<Decode<'a>>,
}

impl Evaluator<'_> {
    /// The decision for `input`: `Ok(allowed)`, or why there is none.
    fn decide(&self, input: Value) -> Result<bool, String> {
        let ctx =
            EvaluationContext::new(input, OffsetDateTime::now_utc()).map_err(|e| e.to_string())?;
        let value = EvaluationBudget::new(self.budget)
            .evaluate(self.document, &ctx)
            .map_err(|e| e.to_string())?
            .ok_or("the decision is undefined")?;
        let validator = jsonschema::draft7::new(&self.decision)
            .map_err(|e| format!("the contract's decision schema does not compile: {e}"))?;
        if let Some(error) = validator.iter_errors(&value).next() {
            return Err(format!(
                "decision {value} does not match the contract's decision schema: {error}"
            ));
        }
        match self.decode {
            Some(decode) => decode(value),
            None => value
                .get("allow")
                .and_then(Value::as_bool)
                .ok_or_else(|| format!("decision {value} has no boolean `allow`")),
        }
    }
}

/// V2. Returns the inputs, for coverage.
fn check_examples(
    contract: &ContractSpec,
    eval: &Evaluator<'_>,
    report: &mut Report,
) -> Vec<Value> {
    let mut inputs = Vec::with_capacity(contract.examples.len());
    for example in &contract.examples {
        match eval.decide(example.input.clone()) {
            Ok(allowed) if allowed == example.allow => {}
            Ok(allowed) => report.error(
                Check::Examples,
                format!(
                    "example `{}` expects allow={}, got allow={allowed}",
                    example.name, example.allow
                ),
            ),
            Err(e) => report.error(Check::Examples, format!("example `{}`: {e}", example.name)),
        }
        inputs.push(example.input.clone());
    }
    inputs
}

/// V4: per fact, a value with only required fields and one with every
/// field, on top of the first example. Returns the inputs, for coverage.
fn check_generated(
    catalog: &Catalog,
    contract: &ContractSpec,
    resolver: Resolver<'_>,
    eval: &Evaluator<'_>,
    report: &mut Report,
) -> Vec<Value> {
    let Some(base) = contract.examples.first() else {
        return Vec::new();
    };
    let mut inputs = Vec::new();
    for binding in &contract.facts {
        let Some(fact) = catalog.facts.get(&binding.fact) else {
            continue;
        };
        for (mode, label) in [
            (Sample::Min, "required fields only"),
            (Sample::Max, "every field"),
        ] {
            let mut input = base.input.clone();
            input["facts"][&binding.alias] = resolver.sample(&fact.value, mode);
            if let Err(e) = eval.decide(input.clone()) {
                report.error(
                    Check::Generated,
                    format!("`{}` with {label}: {e}", binding.alias),
                );
            }
            inputs.push(input);
        }
    }
    inputs
}

/// Removes the dotted `path` from `target`; whether it was there.
fn remove_path(target: &mut Value, path: &str) -> bool {
    let (parent, last) = match path.rsplit_once('.') {
        Some((parent, last)) => (crate::catalog::get_path_mut(target, parent), last),
        None => (Some(target), path),
    };
    parent
        .and_then(Value::as_object_mut)
        .is_some_and(|object| object.remove(last).is_some())
}

/// V4, second half: each fact field the implementation reads is removed
/// from every example. A deny example that becomes allow is an error: the
/// Rego treats a missing field as permission (`not input.facts.user.suspended`),
/// so renaming the field would fail open. An allow example that stays allow
/// is a warning only: another rule may legitimately grant without it.
fn check_missing(contract: &ContractSpec, eval: &Evaluator<'_>, report: &mut Report) -> Vec<Value> {
    let reads: Vec<FactRead> = report
        .reads
        .iter()
        .filter(|r| !r.path.is_empty())
        .cloned()
        .collect();
    let mut inputs = Vec::new();
    for example in &contract.examples {
        for read in &reads {
            let field = format!("facts.{}.{}", read.alias, read.path);
            let mut input = example.input.clone();
            if !remove_path(&mut input, &field) {
                continue;
            }
            if eval.decide(input.clone()) == Ok(true) {
                if example.allow {
                    report.warn(
                        Check::Generated,
                        format!(
                            "example `{}` is still allowed without `{field}`",
                            example.name
                        ),
                    );
                } else {
                    report.error(
                        Check::Generated,
                        format!(
                            "deny example `{}` becomes allow without `{field}`: a rename of that field would fail open",
                            example.name
                        ),
                    );
                }
            }
            inputs.push(input);
        }
    }
    inputs
}

//! The local policy decision point.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::IntoFuture;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use futures::future::{BoxFuture, try_join_all};
use pbac_verify::{Catalog, ContractSpec, ImplementationDoc, Report};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use toolkit_policy_evaluation::{CompiledDocument, EvaluationBudget, EvaluationContext};
use toolkit_security::SecurityContext;

use crate::cache::{Cached, FactRegistry, FactSink, FactStats};
use crate::consistency::{Consistency, ConsistencyToken, Requirement};
use crate::error::{CheckError, Miss, PdpError, WiringError};
use crate::evidence::{Evidence, FactSource, FactUse, Permit, Verdict};
use crate::fact::{Fact, FactProvider, canonical_key, key_repr};
use crate::policy::{LocalPolicy, Policy, PolicyDecision, PolicyDescriptor};

type Resolved = (Arc<Cached>, FactSource);
/// The active implementation and the input without facts.
type Begun = (Arc<Prepared>, Map<String, Value>);

/// Runtime limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Wall-clock bound on one policy evaluation.
    pub eval_budget: Duration,
    /// Deadline of one provider call, separate from the evaluation budget.
    pub provider_timeout: Duration,
    /// Implementation coverage (V5) below this refuses activation; `None`
    /// only warns.
    pub min_coverage: Option<u8>,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            eval_budget: Duration::from_millis(5),
            provider_timeout: Duration::from_millis(250),
            min_coverage: None,
        }
    }
}

/// Extra freshness demands a caller adds to one check. They can only
/// tighten what the provider and the policy already require.
#[derive(Debug, Clone, Default)]
pub struct CheckOptions {
    demands: Vec<Consistency>,
    token: ConsistencyToken,
}

impl CheckOptions {
    /// No extra demands.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Every fact must reflect at least the revisions in `token`, per
    /// source (read-your-writes).
    #[must_use]
    pub fn at_least(mut self, token: &ConsistencyToken) -> Self {
        self.token.merge(token);
        self
    }

    /// Applies `consistency` to every fact of the check.
    #[must_use]
    pub fn consistency(mut self, consistency: Consistency) -> Self {
        self.demands.push(consistency);
        self
    }

    fn apply(&self, entry: &PlanEntry) -> Requirement {
        let mut req = entry.base;
        for demand in &self.demands {
            req = req.tighten(*demand);
        }
        if let Some(rev) = self.token.get(&entry.source) {
            req = req.tighten(Consistency::AtLeastRevision(rev));
        }
        req
    }
}

/// One implementation of a contract, as read from the policy store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Implementation {
    /// GTS instance id.
    pub instance: String,
    /// Store version of the instance (types-registry `resource_version`).
    pub version: u64,
    /// Rego source.
    pub rego: String,
    /// Name of the rule the decision is read from.
    pub entrypoint: String,
    /// Rego module of `test_*` rules, if any.
    pub tests: Option<String>,
}

/// Identity of the executable policy bytes (entrypoint, NUL, UTF-8 Rego).
#[must_use]
pub fn policy_digest(entrypoint: &str, rego: &str) -> String {
    use sha2::{Digest, Sha256};
    hex::encode(
        Sha256::new()
            .chain_update(entrypoint)
            .chain_update([0])
            .chain_update(rego)
            .finalize(),
    )
}

/// The capability to commit a complete prepared set to its own PDP.
pub struct PolicyAdmin(Arc<PolicyRuntime>);

impl PolicyAdmin {
    /// Creates a fresh runtime and its private activation handle.
    ///
    /// # Errors
    /// Duplicate linked contracts prevent startup.
    pub fn new(config: RuntimeConfig) -> Result<Self, WiringError> {
        Ok(Self(Arc::new(PolicyRuntime::new(config)?)))
    }

    /// Decision handle shared with consumers.
    #[must_use]
    pub fn runtime(&self) -> Arc<PolicyRuntime> {
        Arc::clone(&self.0)
    }

    /// Publishes the complete validated set atomically.
    pub fn commit(&self, policies: Vec<Arc<Prepared>>) {
        self.0.active.store(Arc::new(
            policies.into_iter().map(|p| (p.contract(), p)).collect(),
        ));
    }

    /// Replaces the fact and contract schemas later `prepare` calls check
    /// against, after checking that every linked Rust contract agrees with
    /// its registry definition. Returns warnings (compatibility the checker
    /// could not prove).
    ///
    /// # Errors
    ///
    /// [`WiringError::ContractMismatch`] for every linked contract the
    /// registry defines differently; nothing is replaced then.
    pub fn install_catalog(&self, catalog: Catalog) -> Result<Vec<String>, WiringError> {
        let warnings = crate::linked::check(&self.0.contracts, &self.0.facts, &catalog)?;
        self.0.catalog.store(Arc::new(catalog));
        Ok(warnings)
    }
}

/// Precomputed per fact of a contract: everything about it that does not
/// depend on the request.
#[derive(Debug, Clone)]
struct PlanEntry {
    alias: Arc<str>,
    /// GTS type id.
    fact: Arc<str>,
    /// `source.name`, for evidence.
    name: Arc<str>,
    /// Scopes the revisions of a consistency token.
    source: String,
    /// Dotted input path of the key.
    key: Vec<String>,
    /// Fact freshness ∧ contract demand.
    base: Requirement,
}

/// The plan of `contract` under `catalog`. A fact served in this process
/// is never read looser than its owner's own default, whatever the registry
/// says.
fn plan_of(contract: &ContractSpec, catalog: &Catalog, facts: &FactRegistry) -> Arc<[PlanEntry]> {
    contract
        .facts
        .iter()
        .map(|binding| {
            let mut base = catalog
                .facts
                .get(&binding.fact)
                .map_or(Requirement::of(Consistency::Strong), |f| {
                    Requirement::of(crate::gts::consistency(f.freshness))
                });
            if let Some(demand) = binding.demand {
                base = base.tighten(crate::gts::consistency(demand));
            }
            if let Some(cache) = facts.get(&binding.fact) {
                base = base.tighten(cache.default_consistency());
            }
            PlanEntry {
                alias: Arc::from(binding.alias.as_str()),
                fact: Arc::from(binding.fact.as_str()),
                name: Arc::from(pbac_verify::fact_name(&binding.fact).as_str()),
                source: pbac_verify::fact_source(&binding.fact),
                key: binding.key.split('.').map(str::to_owned).collect(),
                base,
            }
        })
        .collect()
}

/// A compiled, validated implementation, ready to activate. Compiling is
/// the expensive part, so it happens here, off the hot path, once per
/// implementation version.
pub struct Prepared {
    descriptor: &'static PolicyDescriptor,
    implementation: Arc<str>,
    digest: String,
    version: u64,
    document: Arc<dyn CompiledDocument>,
    plan: Arc<[PlanEntry]>,
    report: Arc<Report>,
    source: Arc<ImplementationDoc>,
}

impl Prepared {
    /// Contract it implements.
    #[must_use]
    pub const fn contract(&self) -> &'static str {
        self.descriptor.contract
    }

    /// GTS instance id.
    #[must_use]
    pub fn implementation(&self) -> &str {
        &self.implementation
    }

    /// Executable content digest.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// Store version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// What V1–V6 found when it was last verified.
    #[must_use]
    pub fn report(&self) -> &Report {
        &self.report
    }

    /// GTS type ids of the facts it reads.
    pub fn facts(&self) -> impl Iterator<Item = &str> {
        self.plan.iter().map(|e| &*e.fact)
    }

    /// The same compiled implementation under a new store version: for a
    /// new version whose Rego did not change, so nothing is recompiled.
    #[must_use]
    pub fn with_version(&self, version: u64) -> Self {
        Self {
            descriptor: self.descriptor,
            implementation: Arc::clone(&self.implementation),
            digest: self.digest.clone(),
            version,
            document: Arc::clone(&self.document),
            plan: Arc::clone(&self.plan),
            report: Arc::clone(&self.report),
            source: Arc::clone(&self.source),
        }
    }
}

impl fmt::Debug for Prepared {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Prepared")
            .field("contract", &self.descriptor.contract)
            .field("implementation", &self.implementation)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

/// The implementation a contract currently enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveImplementation {
    /// Contract (GTS type id).
    pub contract: &'static str,
    /// Implementation (GTS instance id).
    pub implementation: String,
    /// SHA-256 of the executable policy.
    pub digest: String,
    /// Store version.
    pub version: u64,
}

type ActiveSet = HashMap<&'static str, Arc<Prepared>>;

struct Planned<'p> {
    entry: &'p PlanEntry,
    /// Canonical key.
    key: String,
    requirement: Requirement,
}

/// Cache counters per fact type.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeStats {
    /// Keyed by full fact name.
    pub facts: BTreeMap<String, FactStats>,
}

impl RuntimeStats {
    /// Counters of one fact (zero if it has no provider).
    #[must_use]
    pub fn fact(&self, name: &str) -> FactStats {
        self.facts.get(name).copied().unwrap_or_default()
    }

    /// Provider calls across all facts.
    #[must_use]
    pub fn provider_calls(&self) -> u64 {
        self.facts.values().map(|s| s.provider_calls).sum()
    }
}

impl fmt::Display for RuntimeStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (name, stats) in &self.facts {
            writeln!(f, "    {name:<22} {stats}")?;
        }
        Ok(())
    }
}

/// One per process. Knows every policy contract linked into the process,
/// owns the fact caches and evaluates calls in-process. Implementations of
/// the contracts are installed from outside (see `pbac-runtime`).
///
/// Call it with [`check`](Self::check) (enforce) or
/// [`evaluate`](Self::evaluate) (report), then a terminal:
/// - `.await` may call fact providers to meet the freshness every fact
///   requires;
/// - `.local()` is synchronous, so it cannot do I/O. It answers from cached
///   facts or fails with [`PdpError::NotLocallySatisfiable`].
pub struct PolicyRuntime {
    config: RuntimeConfig,
    facts: FactRegistry,
    contracts: HashMap<&'static str, &'static PolicyDescriptor>,
    catalog: ArcSwap<Catalog>,
    active: ArcSwap<ActiveSet>,
}

impl fmt::Debug for PolicyRuntime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut contracts: Vec<_> = self.contracts.keys().collect();
        contracts.sort();
        f.debug_struct("PolicyRuntime")
            .field("config", &self.config)
            .field("contracts", &contracts)
            .finish_non_exhaustive()
    }
}

impl PolicyRuntime {
    /// Collects every policy contract linked into the process. No
    /// implementation is active until one is activated by its operator.
    ///
    /// # Errors
    ///
    /// [`WiringError::DuplicatePolicy`] if two linked types claim one
    /// contract; [`WiringError::Catalog`] if a linked GTS declaration is
    /// malformed.
    pub fn new(config: RuntimeConfig) -> Result<Self, WiringError> {
        let mut contracts = HashMap::new();
        let mut problems = Vec::new();
        for descriptor in inventory::iter::<PolicyDescriptor> {
            if contracts.insert(descriptor.contract, descriptor).is_some() {
                problems.push(WiringError::DuplicatePolicy(descriptor.contract.to_owned()));
            }
        }
        WiringError::collect(problems)?;
        let catalog =
            crate::gts::linked_catalog().map_err(|e| WiringError::Catalog(e.to_string()))?;
        Ok(Self {
            config,
            facts: FactRegistry::default(),
            contracts,
            catalog: ArcSwap::from_pointee(catalog),
            active: ArcSwap::from_pointee(HashMap::new()),
        })
    }

    /// Registers the provider of fact `F` and returns its push channel.
    /// Register before implementations are prepared (in the owning gear's
    /// `init`): a plan reads a locally served fact no looser than its
    /// provider's default only if the provider was there when it was built.
    ///
    /// # Errors
    ///
    /// [`WiringError::DuplicateProvider`] if `F` already has a provider.
    pub fn register_provider<F: Fact>(
        &self,
        provider: Arc<dyn FactProvider<F>>,
    ) -> Result<FactSink<F>, WiringError> {
        self.facts.register(provider, self.config.provider_timeout)
    }

    /// Contracts linked into this process, sorted.
    #[must_use]
    pub fn contracts(&self) -> Vec<&'static str> {
        let mut contracts: Vec<_> = self.contracts.keys().copied().collect();
        contracts.sort_unstable();
        contracts
    }

    /// Whether `contract` is linked into this process.
    #[must_use]
    pub fn is_linked(&self, contract: &str) -> bool {
        self.contracts.contains_key(contract)
    }

    /// The fact and contract schemas implementations are checked against:
    /// the linked ones until `pbac-runtime` installs the registry's.
    #[must_use]
    pub fn catalog(&self) -> Arc<Catalog> {
        self.catalog.load_full()
    }

    fn verify_options(&self) -> pbac_verify::Options {
        pbac_verify::Options {
            // Verification runs off the hot path, in debug builds too.
            eval_budget: self.config.eval_budget.max(Duration::from_millis(100)),
            min_coverage: self.config.min_coverage,
        }
    }

    /// Compiles `implementation` of `contract` and runs V1–V6 against the
    /// current catalog: it must compile, pass the builtin screens, read only
    /// fields the fact and request schemas have, reproduce the contract's
    /// examples, pass its own tests and stay defined on generated fact
    /// values. Nothing becomes active.
    ///
    /// # Errors
    ///
    /// - [`WiringError::UnknownContract`] if `contract` is not linked;
    /// - [`WiringError::Compile`] or [`WiringError::Verification`] for a bad
    ///   implementation.
    pub fn prepare(
        &self,
        contract: &str,
        implementation: &Implementation,
    ) -> Result<Prepared, WiringError> {
        let descriptor = *self
            .contracts
            .get(contract)
            .ok_or_else(|| WiringError::UnknownContract(contract.to_owned()))?;
        let catalog = self.catalog.load();
        let source = ImplementationDoc {
            id: implementation.instance.clone(),
            contract: descriptor.contract.to_owned(),
            rego: implementation.rego.clone(),
            entrypoint: implementation.entrypoint.clone(),
            tests: implementation.tests.clone(),
        };
        let decode = |value: Value| (descriptor.decode)(value).map_err(|e| e.to_string());
        let verified =
            pbac_verify::verify(&catalog, &source, &self.verify_options(), Some(&decode)).map_err(
                |e| WiringError::Compile {
                    policy: implementation.instance.clone(),
                    message: e.message,
                },
            )?;
        self.finish(
            descriptor,
            &catalog,
            Arc::new(source),
            verified.document,
            verified.report,
            implementation.version,
        )
    }

    /// Runs V1–V6 for an already prepared implementation against `catalog`
    /// (e.g. after a fact it reads got a new revision), without compiling
    /// it again. On success the result carries the new plan.
    ///
    /// # Errors
    ///
    /// [`WiringError::Verification`] with every finding that blocks it.
    pub fn reverify(
        &self,
        prepared: &Prepared,
        catalog: &Catalog,
    ) -> Result<Prepared, WiringError> {
        let descriptor = prepared.descriptor;
        let decode = |value: Value| (descriptor.decode)(value).map_err(|e| e.to_string());
        let report = pbac_verify::check(
            catalog,
            &prepared.source,
            prepared.document.as_ref(),
            &self.verify_options(),
            Some(&decode),
        );
        self.finish(
            descriptor,
            catalog,
            Arc::clone(&prepared.source),
            Arc::clone(&prepared.document),
            report,
            prepared.version,
        )
    }

    fn finish(
        &self,
        descriptor: &'static PolicyDescriptor,
        catalog: &Catalog,
        source: Arc<ImplementationDoc>,
        document: Arc<dyn CompiledDocument>,
        report: Report,
        version: u64,
    ) -> Result<Prepared, WiringError> {
        if !report.is_ok() {
            return Err(WiringError::Verification {
                policy: source.id.clone(),
                message: report.summary(),
            });
        }
        for warning in report.warnings() {
            tracing::warn!(implementation = %source.id, %warning, "policy implementation verified with a warning");
        }
        let contract = catalog
            .contracts
            .get(descriptor.contract)
            .ok_or_else(|| WiringError::UnknownContract(descriptor.contract.to_owned()))?;
        Ok(Prepared {
            descriptor,
            implementation: Arc::from(source.id.as_str()),
            digest: policy_digest(&source.entrypoint, &source.rego),
            version,
            document,
            plan: plan_of(contract, catalog, &self.facts),
            report: Arc::new(report),
            source,
        })
    }

    /// `prepared` with its plan rebuilt from `catalog`, without verifying it:
    /// for an implementation that stays enforced although it fails its
    /// checks, so that at least its facts are read as fresh as the registry
    /// now demands.
    #[must_use]
    pub fn replan(&self, prepared: &Prepared, catalog: &Catalog) -> Prepared {
        let mut replanned = prepared.with_version(prepared.version);
        if let Some(contract) = catalog.contracts.get(prepared.contract()) {
            replanned.plan = plan_of(contract, catalog, &self.facts);
        }
        replanned
    }

    /// Current compiled artifact, for reuse during manifest verification.
    #[must_use]
    pub fn active_prepared(&self, contract: &str) -> Option<Arc<Prepared>> {
        self.active.load().get(contract).cloned()
    }

    /// What every contract currently enforces, sorted by contract.
    #[must_use]
    pub fn active(&self) -> Vec<ActiveImplementation> {
        let mut active: Vec<_> = self
            .active
            .load()
            .values()
            .map(|p| ActiveImplementation {
                contract: p.contract(),
                implementation: p.implementation.to_string(),
                digest: p.digest.clone(),
                version: p.version,
            })
            .collect();
        active.sort_by(|a, b| a.contract.cmp(b.contract));
        active
    }

    /// Checks the wiring: every fact every contract reads has a provider,
    /// and every contract has an active implementation. Call once every
    /// gear has registered its providers and implementations are loaded.
    ///
    /// # Errors
    ///
    /// Every problem, as one [`WiringError`].
    pub fn validate(&self) -> Result<(), WiringError> {
        let active = self.active.load();
        let mut problems = Vec::new();
        for descriptor in self.contracts.values() {
            if !active.contains_key(descriptor.contract) {
                problems.push(WiringError::NoImplementation {
                    contract: descriptor.contract.to_owned(),
                });
            }
            let catalog = self.catalog.load();
            let Some(contract) = catalog.contracts.get(descriptor.contract) else {
                problems.push(WiringError::UnknownContract(descriptor.contract.to_owned()));
                continue;
            };
            for binding in &contract.facts {
                if !self.facts.contains(&binding.fact) {
                    problems.push(WiringError::MissingProvider {
                        policy: descriptor.contract.to_owned(),
                        fact: pbac_verify::fact_name(&binding.fact),
                    });
                }
            }
        }
        problems.sort_by_key(ToString::to_string);
        WiringError::collect(problems)
    }

    /// Checks `request` for `ctx` and enforces the result: a permit, or
    /// [`CheckError::Denied`]. Returns a builder:
    ///
    /// - `.await` uses cached facts that are fresh enough and fetches the
    ///   rest from their providers;
    /// - `.local()` (only for [`LocalPolicy`] types) is synchronous and uses
    ///   cached facts only, so it cannot do I/O.
    ///
    /// Add freshness demands with [`PolicyCall::at_least`] or
    /// [`PolicyCall::consistency`] before either terminal.
    pub fn check<'a, P: Policy>(
        &'a self,
        ctx: &'a SecurityContext,
        request: &'a P,
    ) -> Check<'a, P> {
        PolicyCall::new(self, ctx, request)
    }

    /// Evaluates `request` for `ctx` and reports the decision as a value,
    /// allowed or not, without enforcing it. Same builder and terminals as
    /// [`check`](Self::check).
    pub fn evaluate<'a, P: Policy>(
        &'a self,
        ctx: &'a SecurityContext,
        request: &'a P,
    ) -> Evaluate<'a, P> {
        PolicyCall::new(self, ctx, request)
    }

    /// Decides from cached facts only. Never does I/O.
    fn decide_local<P: Policy>(
        &self,
        ctx: &SecurityContext,
        request: &P,
        options: &CheckOptions,
    ) -> Result<Verdict<P::Decision>, PdpError> {
        let started = std::time::Instant::now();
        let (policy, input) = self.begin(ctx, request)?;
        let plan = plan(&policy, &input, options)?;
        let now = tokio::time::Instant::now();
        let resolved = plan
            .iter()
            .map(|p| {
                let cache = self
                    .facts
                    .get(&p.entry.fact)
                    .ok_or_else(|| PdpError::NoProvider {
                        fact: p.entry.name.to_string(),
                    })?;
                let cached = cache
                    .lookup(&p.key, &p.requirement, now)
                    .map_err(|reason| {
                        PdpError::NotLocallySatisfiable(Miss {
                            fact: p.entry.name.to_string(),
                            alias: p.entry.alias.to_string(),
                            key: key_repr(&p.key),
                            reason,
                        })
                    })?;
                let source = cached.hit_source();
                Ok((cached, source))
            })
            .collect::<Result<Vec<_>, PdpError>>()?;
        self.decide::<P>(&policy, input, &plan, resolved, started.elapsed())
    }

    /// Resolves the facts `request` needs, warming the cache for a later
    /// `.local()` check. Evaluates nothing.
    ///
    /// # Errors
    ///
    /// Any [`PdpError`] of fact resolution.
    pub async fn prefetch<P: Policy>(
        &self,
        ctx: &SecurityContext,
        request: &P,
    ) -> Result<(), PdpError> {
        let (policy, input) = self.begin(ctx, request)?;
        let plan = plan(&policy, &input, &CheckOptions::new())?;
        self.resolve_all(&plan).await?;
        Ok(())
    }

    /// Cache counters per fact type.
    #[must_use]
    pub fn stats(&self) -> RuntimeStats {
        RuntimeStats {
            facts: self.facts.stats(),
        }
    }

    async fn resolve_all(&self, plan: &[Planned<'_>]) -> Result<Vec<Resolved>, PdpError> {
        try_join_all(plan.iter().map(|p| async move {
            let cache = self
                .facts
                .get(&p.entry.fact)
                .ok_or_else(|| PdpError::NoProvider {
                    fact: p.entry.name.to_string(),
                })?;
            cache.resolve(&p.key, &p.requirement).await
        }))
        .await
    }

    async fn decide_resolving<P: Policy>(
        &self,
        ctx: &SecurityContext,
        request: &P,
        options: &CheckOptions,
    ) -> Result<Verdict<P::Decision>, PdpError> {
        let started = std::time::Instant::now();
        let (policy, input) = self.begin(ctx, request)?;
        let plan = plan(&policy, &input, options)?;
        let resolved = self.resolve_all(&plan).await?;
        self.decide::<P>(&policy, input, &plan, resolved, started.elapsed())
    }

    /// The active implementation of `P` and the input without facts.
    fn begin<P: Policy>(&self, ctx: &SecurityContext, request: &P) -> Result<Begun, PdpError> {
        if ctx.is_anonymous() {
            return Err(PdpError::AnonymousSubject);
        }
        let policy = self
            .active
            .load()
            .get(P::CONTRACT)
            .cloned()
            .ok_or(PdpError::NoActiveImplementation(P::CONTRACT))?;
        Ok((policy, authzen_input(ctx, request)?))
    }

    fn decide<P: Policy>(
        &self,
        policy: &Prepared,
        mut input: Map<String, Value>,
        plan: &[Planned<'_>],
        resolved: Vec<Resolved>,
        resolve_time: Duration,
    ) -> Result<Verdict<P::Decision>, PdpError> {
        let now = tokio::time::Instant::now();
        let mut facts = Map::new();
        let mut uses = Vec::with_capacity(plan.len());
        for (planned, (cached, source)) in plan.iter().zip(resolved) {
            if source != FactSource::Fetch
                && let Err(reason) = planned.requirement.admits(cached.age(now), cached.revision)
            {
                return Err(Miss {
                    fact: planned.entry.name.to_string(),
                    alias: planned.entry.alias.to_string(),
                    key: key_repr(&planned.key),
                    reason,
                }
                .into());
            }
            facts.insert(planned.entry.alias.to_string(), cached.json.clone());
            uses.push(FactUse {
                alias: planned.entry.alias.to_string(),
                fact: planned.entry.name.to_string(),
                key: key_repr(&planned.key),
                revision: cached.revision,
                age: cached.age(now),
                source,
                requirement: planned.requirement,
            });
        }
        input.insert("facts".to_owned(), Value::Object(facts));

        let eval_ctx = EvaluationContext::new(Value::Object(input), OffsetDateTime::now_utc())
            .map_err(|e| PdpError::Input(e.to_string()))?;
        let eval_started = std::time::Instant::now();
        let mut budget = EvaluationBudget::new(self.config.eval_budget);
        let value = budget
            .evaluate(policy.document.as_ref(), &eval_ctx)
            .map_err(|source| PdpError::Evaluation {
                policy: P::CONTRACT,
                source,
            })?
            .ok_or(PdpError::UndefinedDecision(P::CONTRACT))?;
        let eval_time = eval_started.elapsed();

        let mut decision = serde_json::from_value::<P::Decision>(value).map_err(|e| {
            PdpError::MalformedDecision {
                policy: P::CONTRACT,
                message: e.to_string(),
            }
        })?;
        if decision.is_allowed() {
            P::constrain_permit(eval_ctx.document(), &mut decision);
        }
        Ok(Verdict {
            decision,
            evidence: Evidence {
                policy: P::CONTRACT,
                implementation: Arc::clone(&policy.implementation),
                implementation_version: policy.version,
                facts: uses,
                resolve_time,
                eval_time,
            },
        })
    }
}

/// Pairs the contract's precomputed plan with this request's keys, read
/// from the input by path; only the caller's demands are added per check.
fn plan<'p>(
    policy: &'p Prepared,
    input: &Map<String, Value>,
    options: &CheckOptions,
) -> Result<Vec<Planned<'p>>, PdpError> {
    policy
        .plan
        .iter()
        .map(|entry| {
            let mut segments = entry.key.iter();
            let first = segments.next().and_then(|s| input.get(s));
            let key = segments
                .try_fold(first, |node, segment| Some(node?.get(segment)))
                .flatten()
                .filter(|v| !v.is_null())
                .ok_or_else(|| {
                    PdpError::Input(format!(
                        "no key for fact `{}` at `{}`",
                        entry.alias,
                        entry.key.join(".")
                    ))
                })?;
            Ok(Planned {
                entry,
                key: canonical_key(key),
                requirement: options.apply(entry),
            })
        })
        .collect()
}

/// `input` shaped like an AuthZEN evaluation request; the resolved facts
/// (what an AuthZEN PDP would look up through its PIPs) are added under
/// `facts` once resolved.
fn authzen_input<P: Policy>(
    ctx: &SecurityContext,
    request: &P,
) -> Result<Map<String, Value>, PdpError> {
    let properties = serde_json::to_value(request).map_err(|e| PdpError::Input(e.to_string()))?;
    let mut input = Map::new();
    input.insert(
        "subject".to_owned(),
        json!({
            "type": ctx.subject_type().unwrap_or("unknown"),
            "id": ctx.subject_id().to_string(),
            "properties": { "tenant_id": ctx.subject_tenant_id().to_string() },
        }),
    );
    input.insert("action".to_owned(), json!({ "name": P::ACTION }));
    input.insert(
        "resource".to_owned(),
        json!({
            "type": P::RESOURCE_TYPE,
            "id": request.resource_id(),
            "properties": properties,
        }),
    );
    Ok(input)
}

/// What a [`PolicyCall`] turns its verdict into. Sealed: the intents are
/// [`Enforce`] and [`Inspect`].
pub trait Intent<D: PolicyDecision>: sealed::Sealed + Send + Sync + 'static {
    /// The terminal's result.
    type Output: Send + 'static;
    #[doc(hidden)]
    fn finish(verdict: Result<Verdict<D>, PdpError>, token: sealed::Token) -> Self::Output;
}

mod sealed {
    pub trait Sealed {}
    impl Sealed for super::Enforce {}
    impl Sealed for super::Inspect {}

    /// Only this crate can call [`super::Intent::finish`].
    #[derive(Debug)]
    pub struct Token(pub(super) ());
}

/// Intent of [`PolicyRuntime::check`]: a permit, or an error that says
/// whether the policy denied or no decision could be taken.
#[derive(Debug, Clone, Copy)]
pub struct Enforce;

/// Intent of [`PolicyRuntime::evaluate`]: the decision as a value.
#[derive(Debug, Clone, Copy)]
pub struct Inspect;

impl<D: PolicyDecision> Intent<D> for Enforce {
    type Output = Result<Permit<D>, CheckError>;

    fn finish(verdict: Result<Verdict<D>, PdpError>, _: sealed::Token) -> Self::Output {
        let verdict = verdict.map_err(CheckError::Undecided)?;
        verdict
            .into_permit()
            .map_err(|denied| CheckError::Denied(Box::new(denied)))
    }
}

impl<D: PolicyDecision> Intent<D> for Inspect {
    type Output = Result<Verdict<D>, PdpError>;

    fn finish(verdict: Result<Verdict<D>, PdpError>, _: sealed::Token) -> Self::Output {
        verdict
    }
}

/// Builder returned by [`PolicyRuntime::check`].
pub type Check<'a, P> = PolicyCall<'a, P, Enforce>;

/// Builder returned by [`PolicyRuntime::evaluate`].
pub type Evaluate<'a, P> = PolicyCall<'a, P, Inspect>;

/// A pending policy call. Does nothing until `.await` or `.local()`.
#[must_use = "a policy call does nothing until `.await` or `.local()`"]
pub struct PolicyCall<'a, P: Policy, I> {
    runtime: &'a PolicyRuntime,
    ctx: &'a SecurityContext,
    request: &'a P,
    options: CheckOptions,
    intent: PhantomData<I>,
}

impl<'a, P: Policy, I> PolicyCall<'a, P, I> {
    fn new(runtime: &'a PolicyRuntime, ctx: &'a SecurityContext, request: &'a P) -> Self {
        Self {
            runtime,
            ctx,
            request,
            options: CheckOptions::new(),
            intent: PhantomData,
        }
    }

    /// Every fact must reflect at least the revisions in `token`.
    pub fn at_least(mut self, token: &ConsistencyToken) -> Self {
        self.options = self.options.at_least(token);
        self
    }

    /// Applies `consistency` to every fact of this call.
    pub fn consistency(mut self, consistency: Consistency) -> Self {
        self.options = self.options.consistency(consistency);
        self
    }

    /// Adds every demand in `options` (never replaces earlier ones).
    pub fn with_options(mut self, options: &CheckOptions) -> Self {
        self.options.demands.extend(options.demands.iter().copied());
        self.options.token.merge(&options.token);
        self
    }
}

impl<P: Policy, I: Intent<P::Decision>> PolicyCall<'_, P, I> {
    /// Decides now, from cached facts only. Synchronous, so it cannot do
    /// I/O. A fact that is not cached fresh enough fails the call with
    /// [`PdpError::NotLocallySatisfiable`] (inside
    /// [`CheckError::Undecided`] for `check`). Only for [`LocalPolicy`]
    /// types: a policy that reads a live fact does not compile here.
    #[must_use = "the outcome says whether the action is permitted"]
    pub fn local(self) -> I::Output
    where
        P: LocalPolicy,
    {
        I::finish(
            self.runtime
                .decide_local(self.ctx, self.request, &self.options),
            sealed::Token(()),
        )
    }
}

impl<'a, P: Policy, I: Intent<P::Decision>> IntoFuture for PolicyCall<'a, P, I> {
    type Output = I::Output;
    type IntoFuture = BoxFuture<'a, Self::Output>;

    /// Uses cached facts that are fresh enough and fetches the rest.
    fn into_future(self) -> Self::IntoFuture {
        Box::pin(async move {
            I::finish(
                self.runtime
                    .decide_resolving(self.ctx, self.request, &self.options)
                    .await,
                sealed::Token(()),
            )
        })
    }
}

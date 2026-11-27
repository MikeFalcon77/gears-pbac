//! The local policy decision point.

use std::any::TypeId;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::future::IntoFuture;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use futures::future::{BoxFuture, try_join_all};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use toolkit_policy_evaluation::{
    CompiledDocument, EvaluationBudget, EvaluationContext, RegoBackend, compile_screened,
};
use toolkit_security::SecurityContext;

use crate::cache::{FactRegistry, FactSink, FactStats};
use crate::consistency::{Consistency, ConsistencyToken, Requirement};
use crate::error::{CheckError, Miss, PdpError, WiringError};
use crate::evidence::{Evidence, FactUse, Permit, Verdict};
use crate::fact::{Fact, FactProvider};
use crate::policy::{
    FactNeeds, LocalPolicy, LookupError, Need, Policy, PolicyDecision, PolicyDescriptor, Resolved,
};

/// Runtime limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RuntimeConfig {
    /// Wall-clock bound on one policy evaluation.
    pub eval_budget: Duration,
    /// Deadline of one provider call, separate from the evaluation budget.
    pub provider_timeout: Duration,
}

impl Default for RuntimeConfig {
    fn default() -> Self {
        Self {
            eval_budget: Duration::from_millis(5),
            provider_timeout: Duration::from_millis(250),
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
        if let Some(rev) = self.token.get(entry.source) {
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
}

/// Precomputed per fact of a contract: everything about it that does not
/// depend on the request.
#[derive(Debug, Clone, Copy)]
struct PlanEntry {
    alias: &'static str,
    fact_type: TypeId,
    source: &'static str,
    /// Provider default ∧ policy demand.
    base: Requirement,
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

struct Planned {
    alias: &'static str,
    requirement: Requirement,
    need: Need,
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
    /// contract.
    pub fn new(config: RuntimeConfig) -> Result<Self, WiringError> {
        let mut contracts = HashMap::new();
        let mut problems = Vec::new();
        for descriptor in inventory::iter::<PolicyDescriptor> {
            if contracts.insert(descriptor.contract, descriptor).is_some() {
                problems.push(WiringError::DuplicatePolicy(descriptor.contract.to_owned()));
            }
        }
        WiringError::collect(problems)?;
        Ok(Self {
            config,
            facts: FactRegistry::default(),
            contracts,
            active: ArcSwap::from_pointee(HashMap::new()),
        })
    }

    /// Registers the provider of fact `F` and returns its push channel.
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

    /// Compiles and validates `implementation` of `contract`: the Rego must
    /// compile, pass the builtin screens, and read only the facts the
    /// contract declares. Nothing becomes active.
    ///
    /// # Errors
    ///
    /// - [`WiringError::UnknownContract`] if `contract` is not linked;
    /// - [`WiringError::Compile`], [`WiringError::UndeclaredFact`],
    ///   [`WiringError::DynamicFactAccess`] for a bad implementation.
    pub fn prepare(
        &self,
        contract: &str,
        implementation: &Implementation,
    ) -> Result<Prepared, WiringError> {
        let descriptor = *self
            .contracts
            .get(contract)
            .ok_or_else(|| WiringError::UnknownContract(contract.to_owned()))?;
        let document = compile_screened(
            &RegoBackend::new(),
            &implementation.instance,
            &implementation.rego,
            &implementation.entrypoint,
        )
        .map_err(|e| WiringError::Compile {
            policy: implementation.instance.clone(),
            message: e.to_string(),
        })?;
        check_fact_reads(
            descriptor,
            &implementation.instance,
            document.referenced_input_paths(),
        )?;
        let validate = || -> Result<(), String> {
            let doc = (descriptor.document)();
            if doc.deny_inputs.is_empty() {
                return Err("missing SDK deny examples".into());
            }
            for (input, expected) in std::iter::once((doc.allow_input, true))
                .chain(doc.deny_inputs.into_iter().map(|v| (v, false)))
            {
                let ctx = EvaluationContext::new(input, OffsetDateTime::now_utc())
                    .map_err(|e| e.to_string())?;
                let value = EvaluationBudget::new(self.config.eval_budget)
                    .evaluate(document.as_ref(), &ctx)
                    .map_err(|e| e.to_string())?
                    .ok_or("undefined decision")?;
                let allowed = (descriptor.decode)(value).map_err(|e| e.to_string())?;
                if allowed != expected {
                    return Err(format!("contract example expected allow={expected}"));
                }
            }
            Ok(())
        };
        validate().map_err(|message| WiringError::Compile {
            policy: implementation.instance.clone(),
            message,
        })?;
        let plan = descriptor
            .facts
            .iter()
            .map(|decl| PlanEntry {
                alias: decl.alias,
                fact_type: decl.type_id(),
                source: decl.source,
                base: decl.requirement(),
            })
            .collect();
        Ok(Prepared {
            descriptor,
            implementation: Arc::from(implementation.instance.as_str()),
            digest: policy_digest(&implementation.entrypoint, &implementation.rego),
            version: implementation.version,
            document,
            plan,
        })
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
            for decl in descriptor.facts {
                if !self.facts.contains(decl.type_id()) {
                    problems.push(WiringError::MissingProvider {
                        policy: descriptor.contract.to_owned(),
                        fact: decl.full_name(),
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
        let (policy, plan) = self.plan(ctx, request, options)?;
        let now = tokio::time::Instant::now();
        let resolved = plan
            .iter()
            .map(
                |p| match p.need.request.lookup(&self.facts, &p.requirement, now) {
                    Ok(cached) => {
                        let source = cached.hit_source();
                        Ok((cached, source))
                    }
                    Err(LookupError::NoProvider) => Err(PdpError::NoProvider {
                        fact: p.need.request.fact_name(),
                    }),
                    Err(LookupError::Miss(reason)) => Err(PdpError::NotLocallySatisfiable(Miss {
                        fact: p.need.request.fact_name(),
                        alias: p.alias,
                        key: p.need.request.key_repr(),
                        reason,
                    })),
                },
            )
            .collect::<Result<Vec<_>, _>>()?;
        self.decide(ctx, request, &policy, &plan, resolved, started.elapsed())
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
        let (_, plan) = self.plan(ctx, request, &CheckOptions::new())?;
        try_join_all(
            plan.iter()
                .map(|p| p.need.request.resolve(&self.facts, p.requirement)),
        )
        .await?;
        Ok(())
    }

    /// Cache counters per fact type.
    #[must_use]
    pub fn stats(&self) -> RuntimeStats {
        RuntimeStats {
            facts: self.facts.stats(),
        }
    }

    async fn decide_resolving<P: Policy>(
        &self,
        ctx: &SecurityContext,
        request: &P,
        options: &CheckOptions,
    ) -> Result<Verdict<P::Decision>, PdpError> {
        let started = std::time::Instant::now();
        let (policy, plan) = self.plan(ctx, request, options)?;
        let resolved = try_join_all(
            plan.iter()
                .map(|p| p.need.request.resolve(&self.facts, p.requirement)),
        )
        .await?;
        self.decide(ctx, request, &policy, &plan, resolved, started.elapsed())
    }

    /// Pairs the facts the request names with the contract's precomputed
    /// plan; only the caller's demands are added per check.
    fn plan<P: Policy>(
        &self,
        ctx: &SecurityContext,
        request: &P,
        options: &CheckOptions,
    ) -> Result<(Arc<Prepared>, Vec<Planned>), PdpError> {
        if ctx.is_anonymous() {
            return Err(PdpError::AnonymousSubject);
        }
        let policy = self
            .active
            .load()
            .get(P::CONTRACT)
            .cloned()
            .ok_or(PdpError::NoActiveImplementation(P::CONTRACT))?;

        let mut needs = FactNeeds::default();
        request.facts(ctx, &mut needs);
        if needs.items.len() != policy.plan.len() {
            return Err(PdpError::Input(format!(
                "`{}` named {} facts but declares {}",
                P::CONTRACT,
                needs.items.len(),
                policy.plan.len()
            )));
        }
        let planned = needs
            .items
            .into_iter()
            .zip(policy.plan.iter())
            .map(|(need, entry)| {
                if need.alias != entry.alias || need.request.fact_type() != entry.fact_type {
                    return Err(PdpError::Input(format!(
                        "`{}` named fact `{}` as `{}`, out of declaration order",
                        P::CONTRACT,
                        need.request.fact_name(),
                        need.alias
                    )));
                }
                Ok(Planned {
                    alias: entry.alias,
                    requirement: options.apply(entry),
                    need,
                })
            })
            .collect::<Result<Vec<_>, PdpError>>()?;
        Ok((policy, planned))
    }

    fn decide<P: Policy>(
        &self,
        ctx: &SecurityContext,
        request: &P,
        policy: &Prepared,
        plan: &[Planned],
        resolved: Vec<Resolved>,
        resolve_time: Duration,
    ) -> Result<Verdict<P::Decision>, PdpError> {
        let now = tokio::time::Instant::now();
        let mut facts = Map::with_capacity(plan.len());
        let mut uses = Vec::with_capacity(plan.len());
        for (planned, (cached, source)) in plan.iter().zip(resolved) {
            if source != crate::FactSource::Fetch
                && let Err(reason) = planned.requirement.admits(cached.age(now), cached.revision)
            {
                return Err(Miss {
                    fact: planned.need.request.fact_name(),
                    alias: planned.alias,
                    key: planned.need.request.key_repr(),
                    reason,
                }
                .into());
            }
            facts.insert(planned.alias.to_owned(), cached.json.clone());
            uses.push(FactUse {
                alias: planned.alias,
                fact: planned.need.request.fact_name(),
                key: planned.need.request.key_repr(),
                revision: cached.revision,
                age: cached.age(now),
                source,
                requirement: planned.requirement,
            });
        }

        let input = authzen_input(ctx, request, facts)?;
        let eval_ctx = EvaluationContext::new(input, OffsetDateTime::now_utc())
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

/// `input` shaped like an AuthZEN evaluation request, plus the resolved
/// facts (what an AuthZEN PDP would look up through its PIPs).
fn authzen_input<P: Policy>(
    ctx: &SecurityContext,
    request: &P,
    facts: Map<String, Value>,
) -> Result<Value, PdpError> {
    let properties = serde_json::to_value(request).map_err(|e| PdpError::Input(e.to_string()))?;
    let mut input = Map::with_capacity(4);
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
    // Moved, not cloned: `json!` would serialize the map a second time.
    input.insert("facts".to_owned(), Value::Object(facts));
    Ok(Value::Object(input))
}

fn check_fact_reads(
    descriptor: &PolicyDescriptor,
    implementation: &str,
    paths: &std::collections::BTreeSet<String>,
) -> Result<(), WiringError> {
    let mut read = std::collections::BTreeSet::new();
    for path in paths {
        let mut segments = path.split('.');
        if segments.next() != Some("facts") {
            continue;
        }
        let Some(alias) = segments.next() else {
            return Err(WiringError::DynamicFactAccess {
                policy: implementation.to_owned(),
            });
        };
        let Some(decl) = descriptor.facts.iter().find(|d| d.alias == alias) else {
            return Err(WiringError::UndeclaredFact {
                policy: implementation.to_owned(),
                alias: alias.to_owned(),
            });
        };
        if let Some(field) = segments.next()
            && !decl.fields.is_empty()
            && !decl.fields.contains(&field)
        {
            return Err(WiringError::UnknownFactField {
                policy: implementation.to_owned(),
                alias: alias.to_owned(),
                field: field.to_owned(),
            });
        }
        read.insert(alias);
    }
    for decl in descriptor.facts {
        if !read.contains(decl.alias) {
            tracing::warn!(
                contract = descriptor.contract,
                implementation,
                alias = decl.alias,
                "declared fact is never read by this implementation; every check still resolves it"
            );
        }
    }
    Ok(())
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

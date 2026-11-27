//! Validates registry candidates and applies operator-pinned manifests atomically.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt;
use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use gts::{GtsId, GtsIdPattern};
use pbac::gts::{FACT_BASE_TYPE, POLICY_BASE_TYPE};
use pbac::verify::Catalog;
use pbac::{Implementation, PolicyRuntime, Prepared};
use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_util::sync::CancellationToken;
use toolkit_canonical_errors::CanonicalError;
use toolkit_security::PlatformSecurityContext;
use types_registry_sdk::{
    BatchGetEntitiesRequest, BatchGetItem, Entity, EntityField, EntityKey, EntityKind,
    EntityLookup, FieldSelection, LifecycleStatus, ListEntitiesRequest, Origin,
    PlatformTypesRegistryApi, Projection, Validator,
};

use crate::feed::{Delivery, PolicyChange, PolicyChangeReceiver, PositionStore};

/// Keys per `batch_get_entities` call (the registry's limit).
const BATCH: usize = 100;
/// Entities per list page.
const PAGE: u32 = 100;

/// The fields of an implementation instance the runtime reads.
#[derive(Deserialize)]
struct PolicyDocument {
    rego: String,
    entrypoint: String,
    #[serde(default)]
    tests: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReleaseSnapshot {
    entrypoint: String,
    rego: String,
    resource_version: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    instance: String,
    sha256: String,
    snapshot: Option<ReleaseSnapshot>,
}

#[derive(Deserialize)]
struct Manifest(
    #[serde(with = "serde_with::rust::maps_duplicate_key_is_error")] BTreeMap<String, Pin>,
);

struct Good {
    prepared: Arc<Prepared>,
    rego: String,
    entrypoint: String,
}

struct Known {
    contract: String,
    etag: Validator,
    /// Most recent candidate that passed SDK admission.
    good: Option<Good>,
    rejected: Option<Rejection>,
    /// The refused version, kept to try again after a schema change (a fact
    /// revision may add the field it reads).
    candidate: Option<Implementation>,
}

/// Why an implementation that was admitted fails its checks now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Degradation {
    /// Every blocking finding.
    pub reason: String,
    /// When it was first observed.
    pub since: std::time::SystemTime,
}

/// Status of what one contract enforces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractHealth {
    /// Contract (GTS type id).
    pub contract: String,
    /// Active implementation.
    pub implementation: String,
    /// Set while the active implementation fails its checks against the
    /// current fact schemas (`degraded`); `None` is `ok`.
    pub degraded: Option<Degradation>,
}

/// A version of an implementation the runtime refused to activate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// GTS instance id.
    pub instance: String,
    /// Store version that was refused.
    pub version: u64,
    /// Why.
    pub reason: String,
}

/// Current activation failure, cleared on the next successful activation check.
#[derive(Debug, Clone)]
pub struct ActivationFailure {
    pub observed_at: std::time::SystemTime,
    pub reason: String,
}

/// What one sync operation did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncReport {
    /// Versions compiled and accepted.
    pub applied: u32,
    /// Instances the registry answered `Unchanged` for (`ETag` match).
    pub unchanged: u32,
    /// New versions whose Rego was unchanged, so nothing was recompiled.
    pub recompile_skipped: u32,
    /// Versions refused (compile error, undeclared fact, bad document).
    pub rejected: u32,
    /// Instances gone from the registry.
    pub removed: u32,
    /// Contracts whose active implementation changed.
    pub activated: u32,
    /// Notices skipped as already processed.
    pub duplicate: u32,
    /// Implementations checked again because a fact or contract they
    /// depend on changed.
    pub reverified: u32,
    /// Of those, the ones that now fail (`degraded`).
    pub degraded: u32,
}

impl SyncReport {
    /// Whether anything was compiled, refused, removed or (de)activated.
    #[must_use]
    pub const fn changed_anything(&self) -> bool {
        self.applied + self.rejected + self.removed + self.activated + self.reverified > 0
    }
}

impl fmt::Display for SyncReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "applied={} unchanged={} recompile_skipped={} rejected={} removed={} activated={} duplicate={} reverified={} degraded={}",
            self.applied,
            self.unchanged,
            self.recompile_skipped,
            self.rejected,
            self.removed,
            self.activated,
            self.duplicate,
            self.reverified,
            self.degraded
        )
    }
}

/// Totals since startup.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SyncStats {
    /// Full reconciles run.
    pub reconciles: u64,
    /// Targeted refreshes run.
    pub refreshes: u64,
    /// Notices received.
    pub notices: u64,
    /// Notices skipped as duplicates by stream position.
    pub duplicate_notices: u64,
    /// Fact or contract schema changes applied.
    pub schema_changes: u64,
    /// Implementations checked again after a schema change.
    pub reverifications: u64,
    /// Re-checks that failed (an implementation became `degraded`).
    pub degradations: u64,
    /// Registry contract changes refused because a linked contract no longer
    /// matches them (the previous definitions stay in use).
    pub schema_mismatches: u64,
}

#[derive(Default)]
struct Counters {
    reconciles: AtomicU64,
    refreshes: AtomicU64,
    notices: AtomicU64,
    duplicate_notices: AtomicU64,
    schema_changes: AtomicU64,
    reverifications: AtomicU64,
    degradations: AtomicU64,
    schema_mismatches: AtomicU64,
}

/// Why a sync operation failed. The state and the active implementations
/// are untouched.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    /// The operator-selected set could not be loaded.
    #[error("activation rejected: {0}")]
    Activation(String),
    /// types-registry refused or failed the read.
    #[error("types-registry: {0}")]
    Registry(Box<CanonicalError>),
    /// types-registry did not answer in time.
    #[error("types-registry did not answer within {}ms", .0.as_millis())]
    Timeout(Duration),
    /// An id that is not a valid GTS id.
    #[error("invalid GTS id `{id}`: {message}")]
    InvalidId {
        /// The id.
        id: String,
        /// Parser detail.
        message: String,
    },
}

impl From<CanonicalError> for SyncError {
    fn from(error: CanonicalError) -> Self {
        Self::Registry(Box::new(error))
    }
}

/// How a full reconcile reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Read {
    /// May be served by a client cache (the periodic safety net).
    Cached,
    /// Bypasses any client cache (after a notice said something changed).
    Fresh,
}

/// Reads policy implementations from types-registry into a
/// [`PolicyRuntime`]. Operations are serialized: one slow registry call
/// delays the others by up to the registry timeout.
pub struct PolicySync {
    registry: Arc<dyn PlatformTypesRegistryApi>,
    runtime: Arc<PolicyRuntime>,
    admin: Arc<pbac::PolicyAdmin>,
    manifest: std::path::PathBuf,
    last_rejection: std::sync::RwLock<Option<ActivationFailure>>,
    /// `degraded` status by executable digest: what is enforced, whether it
    /// came from a registry candidate or an operator snapshot.
    degraded: std::sync::Mutex<HashMap<String, Degradation>>,
    /// Registry schemas a running process refused (a linked contract no
    /// longer matches); cleared once the registry's schemas are installed.
    schema_mismatch: std::sync::RwLock<Option<ActivationFailure>>,
    /// Set after the first successful sync; from then on a registry contract
    /// that no longer matches the binary is refused without stopping sync.
    started: std::sync::atomic::AtomicBool,
    timeout: Duration,
    state: Mutex<HashMap<String, Known>>,
    positions: PositionStore,
    counters: Counters,
}

impl fmt::Debug for PolicySync {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicySync")
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// `gts.A~B~C` → `gts.A~B~`: the contract an implementation instance
/// belongs to.
fn contract_of(instance: &str) -> Option<&str> {
    let end = instance.rfind('~')?;
    Some(&instance[..=end])
}

fn gts_id(id: &str) -> Result<GtsId, SyncError> {
    GtsId::try_new(id).map_err(|e| SyncError::InvalidId {
        id: id.to_owned(),
        message: e.to_string(),
    })
}

impl PolicySync {
    /// A sync with nothing read yet. Every registry call is bounded by
    /// `timeout`.
    #[must_use]
    pub fn new(
        registry: Arc<dyn PlatformTypesRegistryApi>,
        admin: Arc<pbac::PolicyAdmin>,
        timeout: Duration,
        manifest: std::path::PathBuf,
    ) -> Self {
        Self {
            registry,
            runtime: admin.runtime(),
            admin,
            manifest,
            last_rejection: std::sync::RwLock::default(),
            degraded: std::sync::Mutex::default(),
            schema_mismatch: std::sync::RwLock::default(),
            started: std::sync::atomic::AtomicBool::new(false),
            timeout,
            state: Mutex::new(HashMap::new()),
            positions: PositionStore::default(),
            counters: Counters::default(),
        }
    }

    /// Totals since startup.
    #[must_use]
    pub fn stats(&self) -> SyncStats {
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        SyncStats {
            reconciles: load(&self.counters.reconciles),
            refreshes: load(&self.counters.refreshes),
            notices: load(&self.counters.notices),
            duplicate_notices: load(&self.counters.duplicate_notices),
            schema_changes: load(&self.counters.schema_changes),
            reverifications: load(&self.counters.reverifications),
            degradations: load(&self.counters.degradations),
            schema_mismatches: load(&self.counters.schema_mismatches),
        }
    }

    /// What every contract enforces and whether it is `degraded`, sorted by
    /// contract.
    pub async fn health(&self) -> Vec<ContractHealth> {
        let _state = self.state.lock().await;
        let degraded = self
            .degraded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        self.runtime
            .active()
            .into_iter()
            .map(|active| {
                let degraded = degraded.get(&active.digest).cloned();
                ContractHealth {
                    contract: active.contract.to_owned(),
                    implementation: active.implementation,
                    degraded,
                }
            })
            .collect()
    }

    /// Versions currently refused, sorted by instance.
    pub async fn rejected(&self) -> Vec<Rejection> {
        let state = self.state.lock().await;
        let mut rejected: Vec<_> = state.values().filter_map(|k| k.rejected.clone()).collect();
        rejected.sort_by(|a, b| a.instance.cmp(&b.instance));
        rejected
    }

    /// Lists every implementation and brings the runtime in step with it.
    ///
    /// # Errors
    ///
    /// [`SyncError`] if the registry cannot be read; nothing changes then.
    pub async fn reconcile_all(&self) -> Result<SyncReport, SyncError> {
        self.reconcile(Read::Cached).await
    }

    async fn reconcile(&self, read: Read) -> Result<SyncReport, SyncError> {
        bump(&self.counters.reconciles);
        // Held across the listing too: a concurrent refresh cannot add an
        // instance that this (older) listing would then drop as gone.
        let mut state = self.state.lock().await;
        let manifest = self.load_manifest().await?;
        let catalog = self.load_catalog(read == Read::Fresh).await?;
        let ids = self.list_ids().await?;
        let mut lookups = Vec::with_capacity(ids.len());
        for chunk in ids.chunks(BATCH) {
            lookups.extend(self.read(&state, chunk, read == Read::Fresh).await?);
        }

        let mut report = SyncReport::default();
        self.apply_catalog(&mut state, catalog, &mut report)?;
        self.apply_all(&mut state, lookups, &mut report);
        let listed: HashSet<&str> = ids.iter().map(String::as_str).collect();
        let gone: Vec<String> = state
            .keys()
            .filter(|id| !listed.contains(id.as_str()))
            .cloned()
            .collect();
        for id in gone {
            state.remove(&id);
            report.removed += 1;
        }
        self.select(&state, &mut report, &manifest)?;
        Ok(report)
    }

    /// Re-reads one instance (fresh, with `If-None-Match`).
    ///
    /// # Errors
    ///
    /// [`SyncError`] if the registry cannot be read; nothing changes then.
    pub async fn refresh(&self, instance: &str) -> Result<SyncReport, SyncError> {
        bump(&self.counters.refreshes);
        let mut state = self.state.lock().await;
        let manifest = self.load_manifest().await?;
        let mut ids: BTreeSet<_> = manifest.0.values().map(|p| p.instance.clone()).collect();
        ids.insert(instance.to_owned());
        let ids: Vec<_> = ids.into_iter().collect();
        let mut rows = Vec::new();
        for chunk in ids.chunks(BATCH) {
            rows.extend(self.read(&state, chunk, true).await?);
        }
        let mut report = SyncReport::default();
        self.apply_all(&mut state, rows, &mut report);
        self.select(&state, &mut report, &manifest)?;
        Ok(report)
    }

    /// Re-reads the fact and contract types (fresh) and checks the known
    /// implementations that depend on what changed.
    ///
    /// # Errors
    ///
    /// [`SyncError`] if the registry cannot be read or a linked contract no
    /// longer matches its registry definition; nothing changes then.
    pub async fn refresh_schemas(&self) -> Result<SyncReport, SyncError> {
        bump(&self.counters.refreshes);
        let mut state = self.state.lock().await;
        let manifest = self.load_manifest().await?;
        let catalog = self.load_catalog(true).await?;
        let mut report = SyncReport::default();
        self.apply_catalog(&mut state, catalog, &mut report)?;
        self.select(&state, &mut report, &manifest)?;
        Ok(report)
    }

    /// Processes one change notice.
    ///
    /// # Errors
    ///
    /// [`SyncError`] if the registry cannot be read. The position is not
    /// committed then. The sync loop answers a failure with fresh full
    /// reconciles until one succeeds, which covers the notice's change.
    pub async fn handle(&self, change: &PolicyChange) -> Result<SyncReport, SyncError> {
        bump(&self.counters.notices);
        let gap = match change.position.as_ref().map(|p| self.positions.classify(p)) {
            Some(Delivery::Duplicate) => {
                bump(&self.counters.duplicate_notices);
                return Ok(SyncReport {
                    duplicate: 1,
                    ..SyncReport::default()
                });
            }
            Some(Delivery::Gap) => true,
            Some(Delivery::Next) | None => false,
        };
        // An unparsable id must not wedge an ordered stream: fall back to a
        // full reconcile, which covers whatever the notice meant.
        let target = change.entity.as_deref().filter(|id| {
            let valid = GtsId::try_new(id).is_ok();
            if !valid {
                tracing::warn!(
                    id,
                    "change notice names an invalid GTS id; reconciling everything"
                );
            }
            valid
        });
        let report = match (target, gap) {
            (Some(ty), false) if ty.ends_with('~') => self.refresh_schemas().await?,
            (Some(instance), false) => self.refresh(instance).await?,
            _ => self.reconcile(Read::Fresh).await?,
        };
        if let Some(position) = &change.position {
            self.positions.commit(position);
        }
        Ok(report)
    }

    /// Full reconcile that bypasses any client cache (after dropped or
    /// failed notices).
    ///
    /// # Errors
    ///
    /// [`SyncError`] if the registry cannot be read; nothing changes then.
    pub async fn reconcile_fresh(&self) -> Result<SyncReport, SyncError> {
        self.reconcile(Read::Fresh).await
    }

    async fn bounded<T>(
        &self,
        call: impl Future<Output = Result<T, CanonicalError>>,
    ) -> Result<T, SyncError> {
        tokio::time::timeout(self.timeout, call)
            .await
            .map_err(|_elapsed| SyncError::Timeout(self.timeout))?
            .map_err(SyncError::from)
    }

    async fn list_ids(&self) -> Result<Vec<String>, SyncError> {
        self.list(POLICY_BASE_TYPE, EntityKind::Instance).await
    }

    /// Ids of active entities of `kind` under `base`.
    async fn list(&self, base: &str, kind: EntityKind) -> Result<Vec<String>, SyncError> {
        let pattern_text = format!("{base}*");
        let pattern = GtsIdPattern::try_new(&pattern_text).map_err(|e| SyncError::InvalidId {
            id: pattern_text.clone(),
            message: e.to_string(),
        })?;
        let ctx = PlatformSecurityContext::outbound_marker();
        let mut request = ListEntitiesRequest::matching(pattern)
            .with_kind(kind)
            .with_limit(PAGE);
        let mut ids = Vec::new();
        loop {
            let page = self
                .bounded(self.registry.list_entities(&ctx, request.clone()))
                .await?;
            ids.extend(
                page.items
                    .iter()
                    .filter(|e| e.lifecycle_status == LifecycleStatus::Active)
                    .map(|e| e.gts_id.as_ref().to_owned()),
            );
            match page.next {
                Some(cursor) => request = request.with_cursor(cursor),
                None => return Ok(ids),
            }
        }
    }

    /// Every fact and contract type in the registry, as a [`Catalog`].
    async fn load_catalog(&self, fresh: bool) -> Result<Catalog, SyncError> {
        let mut ids = self.list(FACT_BASE_TYPE, EntityKind::TypeSchema).await?;
        ids.extend(self.list(POLICY_BASE_TYPE, EntityKind::TypeSchema).await?);
        let empty = HashMap::new();
        let mut catalog = Catalog::default();
        for chunk in ids.chunks(BATCH) {
            for (id, lookup) in self.read(&empty, chunk, fresh).await? {
                let EntityLookup::Found { entity, .. } = lookup else {
                    continue;
                };
                let Some(content) = entity.content else {
                    continue;
                };
                // A malformed type cannot be used; the contracts that
                // reference it fail their checks instead of the whole sync.
                if let Err(error) = catalog.insert(&id, &content) {
                    tracing::warn!(%error, "registry type is not a valid PBAC fact or contract");
                }
            }
        }
        Ok(catalog)
    }

    /// Installs `catalog` if it differs from the current one, and checks
    /// again every known implementation of a contract that changed or that
    /// reads a fact that changed.
    fn apply_catalog(
        &self,
        state: &mut HashMap<String, Known>,
        catalog: Catalog,
        report: &mut SyncReport,
    ) -> Result<(), SyncError> {
        let old = self.runtime.catalog();
        if old.facts == catalog.facts && old.contracts == catalog.contracts {
            return Ok(());
        }
        let affected = affected_contracts(&old, &catalog);
        let warnings = match self.admin.install_catalog(catalog) {
            Ok(warnings) => warnings,
            Err(error) if self.started.load(Ordering::Acquire) => {
                // A running process keeps the definitions it verified against
                // and goes on applying everything else.
                bump(&self.counters.schema_mismatches);
                tracing::error!(%error, "registry schemas refused; the previous ones stay in use");
                *self
                    .schema_mismatch
                    .write()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ActivationFailure {
                    observed_at: std::time::SystemTime::now(),
                    reason: error.to_string(),
                });
                return Ok(());
            }
            Err(error) => return Err(SyncError::Activation(error.to_string())),
        };
        *self
            .schema_mismatch
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let catalog = self.runtime.catalog();
        for warning in warnings {
            tracing::warn!(%warning, "linked contracts and facts vs registry");
        }
        bump(&self.counters.schema_changes);

        self.recheck_all(state, &affected, &catalog, report);
        self.retry_rejected(state, report);
        Ok(())
    }

    /// Re-checks every known candidate and every snapshot-backed active
    /// implementation of the `affected` contracts.
    fn recheck_all(
        &self,
        state: &mut HashMap<String, Known>,
        affected: &BTreeSet<String>,
        catalog: &Catalog,
        report: &mut SyncReport,
    ) {
        // What is enforced from an operator snapshot is not a known `good`.
        let from_snapshot: Vec<Arc<Prepared>> = self
            .runtime
            .active()
            .iter()
            .filter(|a| affected.contains(a.contract))
            .filter_map(|a| self.runtime.active_prepared(a.contract))
            .filter(|p| {
                !state
                    .values()
                    .any(|k| k.good.as_ref().is_some_and(|g| Arc::ptr_eq(&g.prepared, p)))
            })
            .collect();
        for known in state.values_mut() {
            if !affected.contains(&known.contract) {
                continue;
            }
            if let Some(good) = known.good.as_mut() {
                good.prepared = self.recheck(&good.prepared, catalog, report);
            }
        }
        if !from_snapshot.is_empty() {
            let mut active: Vec<Arc<Prepared>> = self
                .runtime
                .active()
                .iter()
                .filter_map(|a| self.runtime.active_prepared(a.contract))
                .collect();
            for old in &from_snapshot {
                let new = self.recheck(old, catalog, report);
                for slot in &mut active {
                    if Arc::ptr_eq(slot, old) {
                        *slot = Arc::clone(&new);
                    }
                }
            }
            self.admin.commit(active);
        }
    }

    /// V1–V6 for `prepared` against `catalog`. Either way the result reads
    /// its facts as the new catalog says; a failure marks it `degraded`.
    fn recheck(
        &self,
        prepared: &Arc<Prepared>,
        catalog: &Catalog,
        report: &mut SyncReport,
    ) -> Arc<Prepared> {
        bump(&self.counters.reverifications);
        report.reverified += 1;
        let mut degraded = self
            .degraded
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match self.runtime.reverify(prepared, catalog) {
            Ok(checked) => {
                degraded.remove(checked.digest());
                Arc::new(checked)
            }
            Err(error) => {
                bump(&self.counters.degradations);
                report.degraded += 1;
                let reason = error.to_string();
                tracing::error!(
                    implementation = prepared.implementation(),
                    %reason,
                    "a fact or contract change breaks this implementation; it stays enforced (allow-list, fails closed) and is degraded"
                );
                if degraded
                    .get(prepared.digest())
                    .is_none_or(|d| d.reason != reason)
                {
                    degraded.insert(
                        prepared.digest().to_owned(),
                        Degradation {
                            reason,
                            since: std::time::SystemTime::now(),
                        },
                    );
                }
                Arc::new(self.runtime.replan(prepared, catalog))
            }
        }
    }

    /// Tries refused candidates again after a schema change.
    fn retry_rejected(&self, state: &mut HashMap<String, Known>, report: &mut SyncReport) {
        for (id, known) in state.iter_mut() {
            let Some(candidate) = known.candidate.clone() else {
                continue;
            };
            match self.runtime.prepare(&known.contract, &candidate) {
                Ok(prepared) => {
                    known.good = Some(Good {
                        prepared: Arc::new(prepared),
                        rego: candidate.rego,
                        entrypoint: candidate.entrypoint,
                    });
                    known.rejected = None;
                    known.candidate = None;
                    report.applied += 1;
                }
                Err(e) => {
                    if let Some(rejection) = known.rejected.as_mut() {
                        rejection.reason = e.to_string();
                    }
                    tracing::debug!(instance = id.as_str(), "refused candidate still refused");
                }
            }
        }
    }

    /// Reads `ids` with `If-None-Match`. Applies nothing.
    async fn read(
        &self,
        state: &HashMap<String, Known>,
        ids: &[String],
        fresh: bool,
    ) -> Result<Vec<(String, EntityLookup)>, SyncError> {
        let mut items = Vec::with_capacity(ids.len());
        for id in ids {
            let mut item = BatchGetItem::new(EntityKey::GtsId(gts_id(id)?));
            if let Some(known) = state.get(id) {
                item = item.with_if_none_match(known.etag.clone());
            }
            items.push(item);
        }
        let request = BatchGetEntitiesRequest::new(items)
            .with_projection(Projection::Select(FieldSelection::with(&[
                EntityField::Content,
                EntityField::Origin,
            ])))
            .with_fresh(fresh);
        let ctx = PlatformSecurityContext::outbound_marker();
        let response = self
            .bounded(self.registry.batch_get_entities(&ctx, request))
            .await?;
        let mut rows = response.0;
        ids.iter()
            .map(|id| {
                let key = EntityKey::GtsId(gts_id(id)?);
                let lookup = rows
                    .remove(&key)
                    .ok_or_else(|| SyncError::Activation(format!("registry omitted {id}")))?;
                Ok((id.clone(), lookup))
            })
            .collect()
    }

    fn apply_all(
        &self,
        state: &mut HashMap<String, Known>,
        lookups: Vec<(String, EntityLookup)>,
        report: &mut SyncReport,
    ) {
        for (id, lookup) in lookups {
            match lookup {
                EntityLookup::Found { entity, etag }
                    if entity.lifecycle_status == LifecycleStatus::Active =>
                {
                    self.apply(state, &id, &entity, etag, report);
                }
                EntityLookup::Unchanged { .. } => report.unchanged += 1,
                _ => {
                    if state.remove(&id).is_some() {
                        report.removed += 1;
                    }
                }
            }
        }
    }

    fn apply(
        &self,
        state: &mut HashMap<String, Known>,
        id: &str,
        entity: &Entity,
        etag: Validator,
        report: &mut SyncReport,
    ) {
        let Some(contract) = contract_of(id).map(str::to_owned) else {
            return;
        };
        let linked = self.runtime.is_linked(&contract);
        let known = state.entry(id.to_owned()).or_insert_with(|| Known {
            contract: contract.clone(),
            etag: etag.clone(),
            good: None,
            rejected: None,
            candidate: None,
        });
        known.etag = etag;
        if !linked {
            tracing::debug!(id, %contract, "implementation of a contract this process does not enforce");
            return;
        }

        let version = match entity.origin {
            Some(Origin::Managed {
                resource_version, ..
            }) => resource_version,
            _ => 0,
        };
        let document = match entity
            .content
            .clone()
            .map(serde_json::from_value::<PolicyDocument>)
        {
            Some(Ok(document)) => document,
            Some(Err(e)) => {
                return reject(known, id, version, format!("bad document: {e}"), report);
            }
            None => return reject(known, id, version, "no content".to_owned(), report),
        };

        if let Some(good) = known.good.as_mut()
            && good.rego == document.rego
            && good.entrypoint == document.entrypoint
        {
            good.prepared = Arc::new(good.prepared.with_version(version));
            known.rejected = None;
            known.candidate = None;
            report.recompile_skipped += 1;
            return;
        }

        let implementation = Implementation {
            instance: id.to_owned(),
            version,
            rego: document.rego,
            entrypoint: document.entrypoint,
            tests: document.tests,
        };
        match self.runtime.prepare(&contract, &implementation) {
            Ok(prepared) => {
                known.good = Some(Good {
                    prepared: Arc::new(prepared),
                    rego: implementation.rego,
                    entrypoint: implementation.entrypoint,
                });
                known.rejected = None;
                known.candidate = None;
                report.applied += 1;
            }
            Err(e) => {
                reject(known, id, version, e.to_string(), report);
                known.candidate = Some(implementation);
            }
        }
    }

    /// Registry fact and contract types this running process refused
    /// because a linked contract no longer matches them; the previous ones
    /// stay in use until the registry or the binary is fixed.
    #[must_use]
    pub fn schema_mismatch(&self) -> Option<ActivationFailure> {
        self.schema_mismatch
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Last failed attempt to activate the operator manifest.
    #[must_use]
    pub fn last_rejection(&self) -> Option<ActivationFailure> {
        self.last_rejection
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn select(
        &self,
        state: &HashMap<String, Known>,
        report: &mut SyncReport,
        manifest: &Manifest,
    ) -> Result<(), SyncError> {
        let result = self.selected(state, manifest);
        if let Err(err) = &result {
            *self
                .last_rejection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ActivationFailure {
                observed_at: std::time::SystemTime::now(),
                reason: err.to_string(),
            });
        }
        let selected = result?;
        // A new plan of the same implementation is a different object.
        let replaced = selected.iter().any(|p| {
            self.runtime
                .active_prepared(p.contract())
                .is_none_or(|active| !Arc::ptr_eq(&active, p))
        });
        let active = self.runtime.active();
        report.activated = selected
            .iter()
            .filter(|p| {
                !active.iter().any(|old| {
                    old.contract == p.contract()
                        && old.implementation == p.implementation()
                        && old.version == p.version()
                        && old.digest == p.digest()
                })
            })
            .count()
            .try_into()
            .unwrap_or(u32::MAX);
        if replaced {
            self.admin.commit(selected);
        }
        self.started.store(true, Ordering::Release);
        *self
            .last_rejection
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        Ok(())
    }

    async fn load_manifest(&self) -> Result<Manifest, SyncError> {
        let result = async {
            let bytes = tokio::fs::read(&self.manifest).await.map_err(|err| {
                SyncError::Activation(format!("{}: {err}", self.manifest.display()))
            })?;
            serde_json::from_slice(&bytes).map_err(|err| SyncError::Activation(err.to_string()))
        }
        .await;
        if let Err(err) = &result {
            *self
                .last_rejection
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(ActivationFailure {
                observed_at: std::time::SystemTime::now(),
                reason: err.to_string(),
            });
        }
        result
    }

    fn selected(
        &self,
        state: &HashMap<String, Known>,
        manifest: &Manifest,
    ) -> Result<Vec<Arc<Prepared>>, SyncError> {
        let pins = &manifest.0;
        let contracts = self.runtime.contracts();
        if pins.len() != contracts.len() {
            return Err(SyncError::Activation(
                "manifest must cover exactly the linked contracts".into(),
            ));
        }
        contracts
            .into_iter()
            .map(|contract| {
                let pin = pins
                    .get(contract)
                    .ok_or_else(|| SyncError::Activation(format!("missing pin for {contract}")))?;
                let known = state
                    .get(&pin.instance)
                    .filter(|k| k.contract == contract)
                    .ok_or_else(|| {
                        SyncError::Activation(format!(
                            "{contract} has no active implementation matching {}",
                            pin.instance
                        ))
                    })?;
                if let Some(snapshot) = &pin.snapshot
                    && pbac::policy_digest(&snapshot.entrypoint, &snapshot.rego) != pin.sha256
                {
                    return Err(SyncError::Activation(format!(
                        "invalid release snapshot digest for {}",
                        pin.instance
                    )));
                }
                if let Some(good) = &known.good
                    && known.rejected.is_none()
                    && good.prepared.digest() == pin.sha256
                {
                    return Ok(Arc::clone(&good.prepared));
                }
                let snapshot = pin.snapshot.as_ref().ok_or_else(|| {
                    let reason = known
                        .rejected
                        .as_ref()
                        .map_or("digest mismatch", |r| r.reason.as_str());
                    SyncError::Activation(format!(
                        "{}: {reason}; no approved snapshot",
                        pin.instance
                    ))
                })?;
                if let Some(active) = self.runtime.active_prepared(contract)
                    && active.implementation() == pin.instance
                    && active.digest() == pin.sha256
                    && active.version() == snapshot.resource_version
                {
                    return Ok(active);
                }
                let saved = Implementation {
                    instance: pin.instance.clone(),
                    version: snapshot.resource_version,
                    entrypoint: snapshot.entrypoint.clone(),
                    rego: snapshot.rego.clone(),
                    tests: None,
                };
                self.runtime
                    .prepare(contract, &saved)
                    .map(Arc::new)
                    .map_err(|err| {
                        SyncError::Activation(format!("invalid release snapshot: {err}"))
                    })
            })
            .collect()
    }
}

/// Contracts that changed, or that read a fact that changed.
fn affected_contracts(old: &Catalog, new: &Catalog) -> BTreeSet<String> {
    let changed_facts: BTreeSet<&String> = old
        .facts
        .iter()
        .filter(|(id, spec)| new.facts.get(*id) != Some(spec))
        .map(|(id, _)| id)
        .chain(new.facts.keys().filter(|id| !old.facts.contains_key(*id)))
        .collect();
    new.contracts
        .values()
        .filter(|c| {
            old.contracts.get(&c.id) != Some(c)
                || c.facts.iter().any(|f| changed_facts.contains(&f.fact))
        })
        .map(|c| c.id.clone())
        .collect()
}

fn reject(known: &mut Known, id: &str, version: u64, reason: String, report: &mut SyncReport) {
    tracing::warn!(instance = id, version, %reason, "policy implementation rejected; last good version stays");
    known.candidate = None;
    known.rejected = Some(Rejection {
        instance: id.to_owned(),
        version,
        reason,
    });
    report.rejected += 1;
}

enum Operation {
    Notice(PolicyChange),
    Reconcile,
    /// Fresh full reconcile after a failure or dropped notices.
    Recover,
}

/// Delay before retrying after a failed sync operation.
const RETRY: Duration = Duration::from_secs(1);

/// Runs until `cancel`: processes notices as they come, and reconciles
/// everything every `every` as a safety net for lost notices. After a
/// failed operation it retries with fresh full reconciles
/// with capped exponential backoff. Every operation is abandoned as soon as `cancel`
/// fires.
pub async fn run(
    sync: &PolicySync,
    mut receiver: PolicyChangeReceiver,
    every: Duration,
    cancel: &CancellationToken,
) {
    let mut tick = tokio::time::interval_at(Instant::now() + every, every);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut retry_delay = RETRY;
    let mut dirty = false;
    loop {
        let operation = if !dirty && receiver.take_overflow() {
            Operation::Recover
        } else {
            tokio::select! {
                () = cancel.cancelled() => return,
                change = receiver.rx.recv(), if !dirty => match change {
                    Some(change) => Operation::Notice(change),
                    None => return,
                },
                _ = tick.tick(), if !dirty => Operation::Reconcile,
                () = tokio::time::sleep(retry_delay), if dirty => Operation::Recover,
            }
        };
        let work = async {
            match &operation {
                Operation::Notice(change) => sync.handle(change).await,
                Operation::Reconcile if !dirty => sync.reconcile_all().await,
                Operation::Reconcile | Operation::Recover => sync.reconcile_fresh().await,
            }
        };
        let outcome = tokio::select! {
            () = cancel.cancelled() => return,
            outcome = work => outcome,
        };
        match (&operation, &outcome) {
            (_, Err(_)) => {
                retry_delay = if dirty {
                    (retry_delay * 2).min(Duration::from_secs(60))
                } else {
                    RETRY
                };
                dirty = true;
            }
            (Operation::Reconcile | Operation::Recover, Ok(_)) => {
                dirty = false;
                tick.reset();
            }
            (Operation::Notice(_), Ok(_)) => {}
        }
        log(outcome);
    }
}

fn log(outcome: Result<SyncReport, SyncError>) {
    match outcome {
        Ok(report) if !report.changed_anything() => {}
        Ok(report) => tracing::info!(%report, "policy sync"),
        Err(error) => {
            tracing::warn!(%error, "policy sync failed; active implementations unchanged");
        }
    }
}

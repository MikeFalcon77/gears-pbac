//! Per-fact-type cache: the only place a fact is read from or fetched into.

use std::any::{Any, TypeId};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, RwLock, Weak};
use std::time::Duration;

use tokio::sync::{OnceCell, Semaphore};
use tokio::time::Instant;

use crate::consistency::{Requirement, Revision};
use crate::error::{MissReason, PdpError, WiringError};
use crate::evidence::FactSource;
use crate::fact::{Fact, FactProvider, Versioned, fact_name};

/// How a cache entry got there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    Fetched,
    Pushed,
}

/// One cached fact value, already encoded as the JSON the policy reads.
#[derive(Debug)]
pub struct Cached {
    pub(crate) json: serde_json::Value,
    pub(crate) revision: Revision,
    /// When the source last vouched for the value: the start of the fetch
    /// that read it or the observation time carried by its snapshot.
    pub(crate) validated_at: Instant,
    pub(crate) origin: Origin,
}

impl Cached {
    fn encode<F: Fact>(
        fact: &Versioned<F>,
        validated_at: Instant,
        origin: Origin,
    ) -> Result<Self, serde_json::Error> {
        Ok(Self {
            json: serde_json::to_value(&fact.value)?,
            revision: fact.revision,
            validated_at,
            origin,
        })
    }

    pub fn age(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.validated_at)
    }

    pub const fn hit_source(&self) -> FactSource {
        match self.origin {
            Origin::Fetched => FactSource::Cache,
            Origin::Pushed => FactSource::Push,
        }
    }

    /// Whether `self` may replace `current`: a higher revision, or the same
    /// revision confirmed no earlier.
    fn supersedes(&self, current: &Self) -> bool {
        self.revision > current.revision
            || (self.revision == current.revision
                && self.origin == Origin::Fetched
                && self.validated_at >= current.validated_at)
    }
}

enum Slot {
    Value(Arc<Cached>),
    /// A change detached the previous generation. Reads in this generation
    /// must return at least the inclusive source revision floor.
    Tombstone {
        epoch: u64,
        floor: Revision,
    },
}

/// Outcome of trying to cache a value.
enum Stored {
    /// Cached.
    Yes,
    /// Not cached: a newer value is already there (returned instead).
    Superseded(Arc<Cached>),
    /// Not cached: read before an invalidation of this key; hand it to the
    /// callers that were concurrent with the change only.
    Concurrent,
    /// Refused: at or below what an invalidation said is outdated.
    Outdated(Revision),
}

#[derive(Debug, Clone)]
enum FetchFailure {
    Overloaded,
    Provider(String),
    Timeout(Duration),
    NotFound,
    Encode(String),
    /// The provider answered at or below a revision already known to be
    /// outdated (a lagging replica after an invalidation).
    Outdated {
        have: Revision,
        floor: Revision,
    },
}

/// A value from a provider read, and whether it is that read's own value
/// (`false`: the cache already held a newer revision, which is returned).
type FetchResult = Result<(Arc<Cached>, bool), FetchFailure>;
const SLOT_LIMIT: usize = 4096;
const ACTIVE_LIMIT: usize = 256;
const BATCH_LIMIT: usize = 32;

type Rows<F> = HashMap<<F as Fact>::Key, Versioned<F>>;

struct Batch<F: Fact> {
    requirement: Requirement,
    keys: Mutex<Vec<F::Key>>,
    result: OnceCell<Result<Rows<F>, FetchFailure>>,
}

type InFlight<K> = Mutex<HashMap<K, Arc<OnceCell<FetchResult>>>>;

struct Flight<'a, K: Eq + std::hash::Hash> {
    map: &'a InFlight<K>,
    key: K,
    cell: Arc<OnceCell<FetchResult>>,
}

impl<K: Eq + std::hash::Hash> Drop for Flight<'_, K> {
    fn drop(&mut self) {
        let mut map = self.map.lock().unwrap_or_else(PoisonError::into_inner);
        if (self.cell.initialized() || Arc::strong_count(&self.cell) == 2)
            && map
                .get(&self.key)
                .is_some_and(|cell| Arc::ptr_eq(cell, &self.cell))
        {
            map.remove(&self.key);
        }
    }
}

#[derive(Default)]
struct Counters {
    evictions: AtomicU64,
    overloads: AtomicU64,
    provider_keys: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    provider_calls: AtomicU64,
    joins: AtomicU64,
    pushes: AtomicU64,
    stale_writes_dropped: AtomicU64,
}

fn bump(counter: &AtomicU64) {
    counter.fetch_add(1, Ordering::Relaxed);
}

/// Cache counters of one fact type.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FactStats {
    /// Values or revision floors evicted at capacity.
    pub evictions: u64,
    /// Reads refused at capacity.
    pub overloads: u64,
    /// Total keys requested from providers.
    pub provider_keys: u64,
    /// Checks served from cache.
    pub hits: u64,
    /// Checks the cache could not serve.
    pub misses: u64,
    /// Calls made to the provider.
    pub provider_calls: u64,
    /// Checks that waited on another check's in-flight fetch.
    pub joins: u64,
    /// Values pushed through a [`FactSink`].
    pub pushes: u64,
    /// Writes refused because a newer value was already cached.
    pub stale_writes_dropped: u64,
}

impl fmt::Display for FactStats {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "hits={} misses={} provider_calls={} joins={} pushes={} stale_dropped={} evictions={} overloads={} provider_keys={}",
            self.hits,
            self.misses,
            self.provider_calls,
            self.joins,
            self.pushes,
            self.stale_writes_dropped,
            self.evictions,
            self.overloads,
            self.provider_keys
        )
    }
}

pub struct FactCache<F: Fact> {
    name: String,
    provider: Arc<dyn FactProvider<F>>,
    timeout: Duration,
    slots: RwLock<HashMap<F::Key, Slot>>,
    inflight: InFlight<F::Key>,
    active: Semaphore,
    pending: Mutex<Weak<Batch<F>>>,
    evicted_min: AtomicU64,
    /// Number of invalidations so far; orders fetches against them.
    invalidations: AtomicU64,
    counters: Counters,
}

impl<F: Fact> FactCache<F> {
    pub fn new(provider: Arc<dyn FactProvider<F>>, timeout: Duration) -> Self {
        Self {
            name: fact_name::<F>(),
            provider,
            timeout,
            slots: RwLock::new(HashMap::new()),
            inflight: Mutex::new(HashMap::new()),
            active: Semaphore::new(ACTIVE_LIMIT),
            pending: Mutex::new(Weak::new()),
            evicted_min: AtomicU64::new(0),
            invalidations: AtomicU64::new(0),
            counters: Counters::default(),
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Serves `key` from cache if `requirement` admits the cached value.
    /// Never does I/O.
    pub fn lookup(
        &self,
        key: &F::Key,
        requirement: &Requirement,
        now: Instant,
    ) -> Result<Arc<Cached>, MissReason> {
        let result = self.peek(key, requirement, now);
        bump(if result.is_ok() {
            &self.counters.hits
        } else {
            &self.counters.misses
        });
        result
    }

    fn peek(
        &self,
        key: &F::Key,
        requirement: &Requirement,
        now: Instant,
    ) -> Result<Arc<Cached>, MissReason> {
        if requirement.is_strong() {
            return Err(MissReason::RequiresLive);
        }
        let slots = self.slots.read().unwrap_or_else(PoisonError::into_inner);
        match slots.get(key) {
            Some(Slot::Value(cached)) => {
                requirement.admits(cached.age(now), cached.revision)?;
                Ok(Arc::clone(cached))
            }
            Some(Slot::Tombstone { .. }) | None => Err(MissReason::Missing),
        }
    }

    /// Serves `key` from cache or, failing that, from the provider.
    /// Concurrent misses on one key share one provider call, except `Strong`
    /// reads, which always do their own. A provider answer below the
    /// required revision is an error, never a value.
    pub async fn resolve(
        &self,
        key: &F::Key,
        requirement: &Requirement,
    ) -> Result<(Arc<Cached>, FactSource), PdpError> {
        if let Ok(cached) = self.lookup(key, requirement, Instant::now()) {
            let source = cached.hit_source();
            return Ok((cached, source));
        }
        if requirement.is_strong() {
            let (cached, _) = self
                .fetch(key.clone(), *requirement)
                .await
                .map_err(|f| self.failure(key, f))?;
            return self.checked(key, requirement, cached, FactSource::Fetch);
        }

        let (cached, _, led) = self
            .fetch_shared(key, requirement)
            .await
            .map_err(|f| self.failure(key, f))?;
        if led {
            return self.checked(key, requirement, cached, FactSource::Fetch);
        }
        bump(&self.counters.joins);
        // The shared fetch may have started before a revision this caller
        // already observed; only then is a second read needed.
        if requirement
            .admits(cached.age(Instant::now()), cached.revision)
            .is_ok()
        {
            return self.checked(key, requirement, cached, FactSource::Join);
        }
        let (cached, _) = self
            .fetch(key.clone(), *requirement)
            .await
            .map_err(|f| self.failure(key, f))?;
        self.checked(key, requirement, cached, FactSource::Fetch)
    }

    /// Labels a provider answer and refuses it when it is below the
    /// revision the caller demands (a lagging replica, say).
    fn checked(
        &self,
        key: &F::Key,
        requirement: &Requirement,
        cached: Arc<Cached>,
        read: FactSource,
    ) -> Result<(Arc<Cached>, FactSource), PdpError> {
        if let Some(need) = requirement.min_revision()
            && cached.revision < need
        {
            return Err(PdpError::BelowRevision {
                fact: self.name.clone(),
                key: format!("{key:?}"),
                have: cached.revision,
                need,
            });
        }
        // This path waited on a provider, so it says so, even when the cache
        // already held a newer value that is returned instead.
        Ok((cached, read))
    }

    /// Single-flight: the first caller fetches, the rest wait for its result.
    async fn fetch_shared(
        &self,
        key: &F::Key,
        requirement: &Requirement,
    ) -> Result<(Arc<Cached>, bool, bool), FetchFailure> {
        let cell = {
            let mut inflight = self.inflight.lock().unwrap_or_else(PoisonError::into_inner);
            match inflight.get(key) {
                // An initialised cell is a finished fetch whose owner was
                // dropped before removing it: never serve it again.
                Some(cell) if !cell.initialized() => Arc::clone(cell),
                _ => {
                    let cell = Arc::new(OnceCell::new());
                    inflight.insert(key.clone(), Arc::clone(&cell));
                    cell
                }
            }
        };

        let flight = Flight {
            map: &self.inflight,
            key: key.clone(),
            cell,
        };
        let led = AtomicBool::new(false);
        let result = flight
            .cell
            .get_or_init(|| {
                led.store(true, Ordering::Relaxed);
                self.fetch(key.clone(), *requirement)
            })
            .await
            .clone();

        result.map(|(cached, own)| (cached, own, led.into_inner()))
    }

    async fn fetch(&self, key: F::Key, requirement: Requirement) -> FetchResult {
        let _permit = self.active.try_acquire().map_err(|_| {
            bump(&self.counters.overloads);
            FetchFailure::Overloaded
        })?;
        let started = Instant::now();
        let epoch = self.invalidations.load(Ordering::Acquire);
        let minimum = {
            let slots = self.slots.read().unwrap_or_else(PoisonError::into_inner);
            match slots.get(&key) {
                Some(Slot::Tombstone { floor, .. }) => Some(*floor),
                None => Some(Revision::new(self.evicted_min.load(Ordering::Relaxed))),
                Some(Slot::Value(_)) => None,
            }
        };
        let requirement = minimum.map_or(requirement, |min| {
            requirement.tighten(crate::Consistency::AtLeastRevision(min))
        });
        let fact = if requirement.is_strong() {
            self.read_rows(std::slice::from_ref(&key), &requirement)
                .await?
                .remove(&key)
        } else {
            self.batched(&key, requirement).await?
        }
        .ok_or(FetchFailure::NotFound)?;
        let cached = Cached::encode(&fact, started, Origin::Fetched)
            .map_err(|e| FetchFailure::Encode(e.to_string()))?;
        let cached = Arc::new(cached);
        match self.store(key, Arc::clone(&cached), Some(epoch)) {
            Stored::Yes | Stored::Concurrent => Ok((cached, true)),
            Stored::Superseded(newer) => Ok((newer, false)),
            Stored::Outdated(floor) => Err(FetchFailure::Outdated {
                have: cached.revision,
                floor,
            }),
        }
    }

    async fn read_rows(
        &self,
        keys: &[F::Key],
        requirement: &Requirement,
    ) -> Result<HashMap<F::Key, Versioned<F>>, FetchFailure> {
        bump(&self.counters.provider_calls);
        self.counters
            .provider_keys
            .fetch_add(keys.len() as u64, Ordering::Relaxed);
        let rows = tokio::time::timeout(self.timeout, self.provider.fetch(keys, requirement))
            .await
            .map_err(|_| FetchFailure::Timeout(self.timeout))?
            .map_err(|err| FetchFailure::Provider(err.to_string()))?;
        Ok(rows.into_iter().collect())
    }

    async fn batched(
        &self,
        key: &F::Key,
        requirement: Requirement,
    ) -> Result<Option<Versioned<F>>, FetchFailure> {
        let batch = {
            let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
            let batch = pending
                .upgrade()
                .filter(|b| {
                    b.requirement == requirement
                        && b.keys.lock().unwrap_or_else(PoisonError::into_inner).len() < BATCH_LIMIT
                })
                .unwrap_or_else(|| {
                    let new = Arc::new(Batch {
                        requirement,
                        keys: Mutex::new(Vec::new()),
                        result: OnceCell::new(),
                    });
                    *pending = Arc::downgrade(&new);
                    new
                });
            batch
                .keys
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(key.clone());
            batch
        };
        let rows = batch
            .result
            .get_or_init(|| async {
                tokio::task::yield_now().await;
                let keys = {
                    let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
                    if pending.ptr_eq(&Arc::downgrade(&batch)) {
                        *pending = Weak::new();
                    }
                    batch
                        .keys
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone()
                };
                self.read_rows(&keys, &requirement).await
            })
            .await;
        rows.as_ref()
            .map(|rows| rows.get(key).cloned())
            .map_err(Clone::clone)
    }

    fn make_room(&self, slots: &mut HashMap<F::Key, Slot>, key: &F::Key) {
        if slots.len() >= SLOT_LIMIT
            && !slots.contains_key(key)
            && let Some(victim) = slots.keys().next().cloned()
            && let Some(slot) = slots.remove(&victim)
        {
            let min = match slot {
                Slot::Value(value) => value.revision,
                Slot::Tombstone { floor, .. } => floor,
            };
            self.evicted_min.fetch_max(min.get(), Ordering::Relaxed);
            bump(&self.counters.evictions);
        }
    }

    /// Tries to cache `cached`. `epoch` is the invalidation count when the
    /// read started (`None` for a push, which is never concurrent with an
    /// invalidation of its own key in a way that matters: the floor decides).
    fn store(&self, key: F::Key, cached: Arc<Cached>, epoch: Option<u64>) -> Stored {
        let mut slots = self.slots.write().unwrap_or_else(PoisonError::into_inner);
        if !F::DEFAULT.is_live() {
            self.make_room(&mut slots, &key);
        }
        let min = Revision::new(self.evicted_min.load(Ordering::Relaxed));
        if !slots.contains_key(&key) && cached.revision < min {
            return Stored::Outdated(min);
        }
        match slots.get(&key) {
            Some(Slot::Value(current)) if !cached.supersedes(current) => {
                bump(&self.counters.stale_writes_dropped);
                return Stored::Superseded(Arc::clone(current));
            }
            Some(Slot::Tombstone {
                epoch: invalidated,
                floor,
            }) => {
                if epoch.is_some_and(|started| started < *invalidated) {
                    bump(&self.counters.stale_writes_dropped);
                    return Stored::Concurrent;
                }
                if cached.revision < *floor {
                    bump(&self.counters.stale_writes_dropped);
                    return Stored::Outdated(*floor);
                }
            }
            _ => {}
        }
        if !F::DEFAULT.is_live() {
            slots.insert(key, Slot::Value(cached));
        }
        Stored::Yes
    }

    fn push(
        &self,
        key: F::Key,
        fact: &Versioned<F>,
        confirmed: Instant,
    ) -> Result<bool, serde_json::Error> {
        bump(&self.counters.pushes);
        if F::DEFAULT.is_live() {
            return Ok(false);
        }
        let cached = Arc::new(Cached::encode(fact, confirmed, Origin::Pushed)?);
        Ok(matches!(self.store(key, cached, None), Stored::Yes))
    }

    fn invalidate(&self, key: F::Key, minimum: Option<Revision>) {
        let mut slots = self.slots.write().unwrap_or_else(PoisonError::into_inner);
        self.make_room(&mut slots, &key);
        let floor = match (slots.get(&key), minimum) {
            (Some(Slot::Value(value)), Some(min)) if value.revision >= min => return,
            (Some(Slot::Tombstone { floor, .. }), Some(min)) if *floor >= min => return,
            (_, Some(min)) => min,
            (Some(Slot::Value(value)), None) => value.revision.next(),
            (Some(Slot::Tombstone { floor, .. }), None) => *floor,
            (None, None) => Revision::new(1),
        }
        .max(Revision::new(self.evicted_min.load(Ordering::Relaxed)));
        let epoch = self.invalidations.fetch_add(1, Ordering::AcqRel) + 1;
        // Detach the old generation before readers can observe the tombstone.
        self.inflight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&key);
        // A read after this event must not share a batch sealed before it.
        *self.pending.lock().unwrap_or_else(PoisonError::into_inner) = Weak::new();
        slots.insert(key, Slot::Tombstone { epoch, floor });
    }

    fn stats(&self) -> FactStats {
        let c = &self.counters;
        let load = |a: &AtomicU64| a.load(Ordering::Relaxed);
        FactStats {
            evictions: load(&c.evictions),
            overloads: load(&c.overloads),
            provider_keys: load(&c.provider_keys),
            hits: load(&c.hits),
            misses: load(&c.misses),
            provider_calls: load(&c.provider_calls),
            joins: load(&c.joins),
            pushes: load(&c.pushes),
            stale_writes_dropped: load(&c.stale_writes_dropped),
        }
    }

    fn failure(&self, key: &F::Key, failure: FetchFailure) -> PdpError {
        let fact = self.name.clone();
        match failure {
            FetchFailure::Overloaded => PdpError::Overloaded { fact },
            FetchFailure::Provider(message) | FetchFailure::Encode(message) => {
                PdpError::Provider { fact, message }
            }
            FetchFailure::Timeout(timeout) => PdpError::ProviderTimeout { fact, timeout },
            FetchFailure::NotFound => PdpError::FactNotFound {
                fact,
                key: format!("{key:?}"),
            },
            FetchFailure::Outdated { have, floor } => PdpError::BelowRevision {
                fact,
                key: format!("{key:?}"),
                have,
                need: floor,
            },
        }
    }
}

/// Push channel for one fact type, handed to the owning gear when it
/// registers its provider: the event-driven half of freshness.
///
/// Pushed values are revision-checked: an event that arrives after a newer
/// value is ignored, so out-of-order delivery cannot roll a fact back.
pub struct FactSink<F: Fact> {
    cache: Arc<FactCache<F>>,
}

impl<F: Fact> Clone for FactSink<F> {
    fn clone(&self) -> Self {
        Self {
            cache: Arc::clone(&self.cache),
        }
    }
}

impl<F: Fact> fmt::Debug for FactSink<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FactSink")
            .field("fact", &self.cache.name())
            .finish()
    }
}

impl<F: Fact> FactSink<F> {
    /// Reads an owned fact through its provider with Strong consistency.
    ///
    /// # Errors
    /// Returns a resolution or decoding error when a live read is unavailable.
    pub async fn read_live(&self, key: &F::Key) -> Result<F, PdpError> {
        let (value, _) = self
            .cache
            .resolve(key, &Requirement::of(crate::Consistency::Strong))
            .await?;
        serde_json::from_value(value.json.clone()).map_err(|e| PdpError::Input(e.to_string()))
    }

    /// Caches a snapshot at its source observation time.
    ///
    /// Returns true when the value was stored. Live-only facts ignore pushes,
    /// and revision checks can discard stale or repeated snapshots.
    ///
    /// # Errors
    ///
    /// The value cannot be encoded as JSON.
    pub fn publish(
        &self,
        key: F::Key,
        fact: &Versioned<F>,
        confirmed: Instant,
    ) -> Result<bool, serde_json::Error> {
        self.cache.push(key, fact, confirmed)
    }

    /// Publishes every item; returns how many were applied.
    ///
    /// # Errors
    ///
    /// The first value that cannot be encoded as JSON.
    pub fn publish_all<I>(&self, confirmed: Instant, items: I) -> Result<usize, serde_json::Error>
    where
        I: IntoIterator<Item = (F::Key, Versioned<F>)>,
    {
        let mut applied = 0;
        for (key, fact) in items {
            if self.cache.push(key, &fact, confirmed)? {
                applied += 1;
            }
        }
        Ok(applied)
    }

    /// Says the source has moved past the cached value of `key`: the next
    /// check fetches it, a fetch that started before this call does not
    /// write its result back, and an answer at or below the invalidated
    /// revision is refused (the check fails with `BelowRevision`). For a
    /// change without a new revision, [`publish`](Self::publish) the value.
    pub fn invalidate(&self, key: F::Key) {
        self.cache.invalidate(key, None);
    }

    /// Marks snapshots below the event revision as obsolete.
    pub fn invalidate_at(&self, key: F::Key, minimum: Revision) {
        self.cache.invalidate(key, Some(minimum));
    }
}

/// What the registry keeps per fact type: a typed handle for resolution and
/// an untyped one for stats.
struct Registered {
    typed: Arc<dyn Any + Send + Sync>,
    stats: Arc<dyn StatsSource>,
}

trait StatsSource: Send + Sync {
    fn name(&self) -> &str;
    fn stats(&self) -> FactStats;
}

impl<F: Fact> StatsSource for FactCache<F> {
    fn name(&self) -> &str {
        FactCache::name(self)
    }

    fn stats(&self) -> FactStats {
        FactCache::stats(self)
    }
}

#[derive(Default)]
pub struct FactRegistry {
    caches: RwLock<HashMap<TypeId, Registered>>,
}

impl FactRegistry {
    pub fn register<F: Fact>(
        &self,
        provider: Arc<dyn FactProvider<F>>,
        timeout: Duration,
    ) -> Result<FactSink<F>, WiringError> {
        let mut caches = self.caches.write().unwrap_or_else(PoisonError::into_inner);
        let id = TypeId::of::<F>();
        if caches.contains_key(&id) {
            return Err(WiringError::DuplicateProvider(fact_name::<F>()));
        }
        let cache = Arc::new(FactCache::new(provider, timeout));
        caches.insert(
            id,
            Registered {
                typed: Arc::clone(&cache) as Arc<dyn Any + Send + Sync>,
                stats: Arc::clone(&cache) as Arc<dyn StatsSource>,
            },
        );
        Ok(FactSink { cache })
    }

    pub fn get<F: Fact>(&self) -> Option<Arc<FactCache<F>>> {
        let caches = self.caches.read().unwrap_or_else(PoisonError::into_inner);
        let typed = Arc::clone(&caches.get(&TypeId::of::<F>())?.typed);
        drop(caches);
        typed.downcast::<FactCache<F>>().ok()
    }

    pub fn contains(&self, id: TypeId) -> bool {
        self.caches
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .contains_key(&id)
    }

    pub fn stats(&self) -> BTreeMap<String, FactStats> {
        self.caches
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(|r| (r.stats.name().to_owned(), r.stats.stats()))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    use async_trait::async_trait;
    use serde::{Deserialize, Serialize};

    use super::FactRegistry;
    use crate::consistency::{Consistency, Requirement, Revision};
    use crate::error::MissReason;
    use crate::evidence::FactSource;
    use crate::fact::{Fact, FactProvider, ProviderError, Versioned};

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    struct Color(String);

    impl Fact for Color {
        type Key = u32;
        const SOURCE: &'static str = "test";
        const NAME: &'static str = "color";
        const DEFAULT: Consistency = Consistency::BoundedStaleness(Duration::from_secs(10));
    }

    /// Reads the current revision, then takes 10ms to deliver it (a read
    /// that is already stale when it arrives).
    struct SlowSource {
        revision: AtomicU64,
    }

    #[async_trait]
    impl FactProvider<Color> for SlowSource {
        async fn fetch(
            &self,
            keys: &[u32],
            _requirement: &Requirement,
        ) -> Result<Vec<(u32, Versioned<Color>)>, ProviderError> {
            let rev = Revision::new(self.revision.load(Ordering::SeqCst));
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok(keys
                .iter()
                .map(|k| (*k, Versioned::new(Color("red".to_owned()), rev)))
                .collect())
        }
    }

    fn registry(rev: u64) -> (FactRegistry, Arc<SlowSource>) {
        let source = Arc::new(SlowSource {
            revision: AtomicU64::new(rev),
        });
        let reg = FactRegistry::default();
        reg.register::<Color>(source.clone(), Duration::from_secs(1))
            .unwrap();
        (reg, source)
    }

    const BOUNDED: Requirement =
        Requirement::of(Consistency::BoundedStaleness(Duration::from_secs(10)));

    #[tokio::test(start_paused = true)]
    async fn concurrent_misses_share_one_provider_call() {
        let (reg, _) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let results =
            futures::future::join_all((0..100).map(|_| cache.resolve(&7, &BOUNDED))).await;
        let sources: Vec<_> = results.into_iter().map(|r| r.unwrap().1).collect();
        assert_eq!(
            sources.iter().filter(|s| **s == FactSource::Fetch).count(),
            1
        );
        assert_eq!(
            sources.iter().filter(|s| **s == FactSource::Join).count(),
            99
        );
        assert_eq!(cache.stats().provider_calls, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn bounded_staleness_expires_and_refetches() {
        let (reg, _) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        cache.resolve(&1, &BOUNDED).await.unwrap();
        assert!(
            cache
                .lookup(&1, &BOUNDED, tokio::time::Instant::now())
                .is_ok()
        );

        tokio::time::advance(Duration::from_secs(11)).await;
        let miss = cache
            .lookup(&1, &BOUNDED, tokio::time::Instant::now())
            .unwrap_err();
        assert!(matches!(miss, MissReason::TooOld { .. }));

        let (_, source) = cache.resolve(&1, &BOUNDED).await.unwrap();
        assert_eq!(source, FactSource::Fetch);
        assert_eq!(cache.stats().provider_calls, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn pushes_are_revision_checked() {
        let (reg, _) = registry(1);
        let sink = reg.register::<Color>(
            Arc::new(SlowSource {
                revision: AtomicU64::new(0),
            }),
            Duration::from_secs(1),
        );
        assert!(
            sink.is_err(),
            "second provider for one fact must be refused"
        );

        let cache = reg.get::<Color>().unwrap();
        let sink = super::FactSink {
            cache: cache.clone(),
        };
        assert!(
            sink.publish(
                1,
                &Versioned::new(Color("blue".to_owned()), Revision::new(5)),
                tokio::time::Instant::now()
            )
            .unwrap()
        );
        assert!(
            !sink
                .publish(
                    1,
                    &Versioned::new(Color("old".to_owned()), Revision::new(4)),
                    tokio::time::Instant::now()
                )
                .unwrap()
        );
        let cached = cache
            .lookup(&1, &BOUNDED, tokio::time::Instant::now())
            .unwrap();
        assert_eq!(cached.json, serde_json::json!("blue"));
        assert_eq!(cache.stats().stale_writes_dropped, 1);
    }

    #[tokio::test(start_paused = true)]
    async fn fetch_racing_an_invalidation_is_not_cached() {
        let (reg, source) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let sink = super::FactSink {
            cache: cache.clone(),
        };

        // Fetch starts at t=0 and returns r1 at t=10ms; the source changes
        // and invalidates at t=5ms.
        let fetch = cache.resolve(&1, &BOUNDED);
        let change = async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            source.revision.store(2, Ordering::SeqCst);
            sink.invalidate(1);
        };
        let ((cached, _), ()) = futures::future::join(async { fetch.await.unwrap() }, change).await;
        assert_eq!(cached.revision, Revision::new(1));
        assert_eq!(
            cache
                .lookup(&1, &BOUNDED, tokio::time::Instant::now())
                .unwrap_err(),
            MissReason::Missing
        );
    }

    #[tokio::test(start_paused = true)]
    async fn joined_result_below_callers_revision_is_refetched() {
        let (reg, source) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let need_r2 = BOUNDED.tighten(Consistency::AtLeastRevision(Revision::new(2)));

        let leader = cache.resolve(&1, &BOUNDED);
        let follower = async {
            tokio::time::sleep(Duration::from_millis(1)).await;
            source.revision.store(2, Ordering::SeqCst);
            cache.resolve(&1, &need_r2).await
        };
        let (lead, follow) = futures::future::join(leader, follower).await;
        assert_eq!(lead.unwrap().0.revision, Revision::new(1));
        let (cached, src) = follow.unwrap();
        assert_eq!(cached.revision, Revision::new(2));
        assert_eq!(src, FactSource::Fetch);
    }

    #[tokio::test(start_paused = true)]
    async fn provider_answer_below_the_required_revision_is_refused() {
        let (reg, _) = registry(3);
        let cache = reg.get::<Color>().unwrap();
        let need_r5 = BOUNDED.tighten(Consistency::AtLeastRevision(Revision::new(5)));
        let err = cache.resolve(&1, &need_r5).await.unwrap_err();
        assert!(matches!(
            err,
            crate::PdpError::BelowRevision { have, need, .. }
                if have == Revision::new(3) && need == Revision::new(5)
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn invalidation_keeps_the_revision_floor() {
        let (reg, _) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let sink = super::FactSink { cache };
        let at = |r| Versioned::new(Color("c".to_owned()), Revision::new(r));
        assert!(
            sink.publish(1, &at(5), tokio::time::Instant::now())
                .unwrap()
        );
        sink.invalidate(1);
        assert!(
            !sink
                .publish(1, &at(4), tokio::time::Instant::now())
                .unwrap(),
            "older than what was cached"
        );
        assert!(
            sink.publish(1, &at(6), tokio::time::Instant::now())
                .unwrap()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_cancelled_leader_hands_the_fetch_over() {
        let (reg, source) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let leader = {
            let cache = cache.clone();
            tokio::spawn(async move { cache.resolve(&1, &BOUNDED).await.map(|_| ()) })
        };
        tokio::time::sleep(Duration::from_millis(2)).await;
        leader.abort();
        source.revision.store(2, Ordering::SeqCst);
        let (cached, src) = cache.resolve(&1, &BOUNDED).await.unwrap();
        assert_eq!(src, FactSource::Fetch, "the follower ran its own read");
        assert_eq!(cached.revision, Revision::new(2));
    }

    #[tokio::test(start_paused = true)]
    async fn a_lagging_answer_after_an_invalidation_fails_closed() {
        let (reg, source) = registry(5);
        let cache = reg.get::<Color>().unwrap();
        cache.resolve(&1, &BOUNDED).await.unwrap();
        let sink = super::FactSink {
            cache: cache.clone(),
        };
        sink.invalidate(1);
        // The source is still at r5 (a lagging replica): refuse, don't serve.
        let err = cache.resolve(&1, &BOUNDED).await.unwrap_err();
        assert!(matches!(
            err,
            crate::PdpError::BelowRevision { have, need, .. }
                if have == Revision::new(5) && need == Revision::new(6)
        ));
        source.revision.store(6, Ordering::SeqCst);
        assert_eq!(
            cache.resolve(&1, &BOUNDED).await.unwrap().0.revision,
            Revision::new(6)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn reader_after_event_gets_new_generation() {
        let (reg, source) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let old = cache.resolve(&1, &BOUNDED);
        let next = async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            source.revision.store(2, Ordering::SeqCst);
            cache.invalidate(1, Some(Revision::new(2)));
            cache.resolve(&1, &BOUNDED).await.unwrap()
        };
        let (old, next) = tokio::join!(old, next);
        assert_eq!(old.unwrap().0.revision, Revision::new(1));
        assert_eq!(next.0.revision, Revision::new(2));
        assert_eq!(cache.stats().provider_calls, 2);
    }

    #[tokio::test(start_paused = true)]
    async fn replayed_snapshot_does_not_extend_ttl() {
        let (reg, _) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let observed = tokio::time::Instant::now();
        let value = Versioned::new(Color("red".into()), Revision::new(1));
        tokio::time::advance(Duration::from_secs(8)).await;
        assert!(cache.push(1, &value, observed).unwrap());
        assert!(!cache.push(1, &value, tokio::time::Instant::now()).unwrap());
        tokio::time::advance(Duration::from_secs(3)).await;
        assert!(matches!(
            cache.lookup(&1, &BOUNDED, tokio::time::Instant::now()),
            Err(MissReason::TooOld { .. })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn evicted_floors_reject_lagging_reads() {
        let (reg, _) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        for key in 0..=u32::try_from(super::SLOT_LIMIT).unwrap() {
            cache.invalidate(key, Some(Revision::new(2)));
        }
        assert_eq!(cache.stats().evictions, 1);
        assert!(matches!(
            cache.resolve(&99999, &BOUNDED).await,
            Err(crate::PdpError::BelowRevision { .. })
        ));
    }

    #[tokio::test(start_paused = true)]
    async fn cold_reads_batch_and_reject_overload() {
        let (reg, _) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let keys: Vec<_> = (0..=u32::try_from(super::ACTIVE_LIMIT).unwrap()).collect();
        let results =
            futures::future::join_all(keys.iter().map(|key| cache.resolve(key, &BOUNDED))).await;
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            super::ACTIVE_LIMIT
        );
        assert_eq!(cache.stats().overloads, 1);
        assert_eq!(cache.stats().provider_keys, super::ACTIVE_LIMIT as u64);
        assert!(cache.stats().provider_calls < cache.stats().provider_keys);
        assert!(cache.inflight.lock().unwrap().is_empty());
    }

    #[tokio::test(start_paused = true)]
    async fn invalidation_during_a_multi_key_batch_splits_generations() {
        let (reg, source) = registry(1);
        let cache = reg.get::<Color>().unwrap();
        let now = tokio::time::Instant::now;

        // Keys 1..=3 share one batch that reads r1 at t=0 and returns at
        // t=10ms. At t=5ms the source moves to r2 and key 1 is invalidated;
        // reads started after that must not ride the sealed batch.
        let old = futures::future::join_all([1, 2, 3].map(|key| {
            let cache = &cache;
            async move { (key, cache.resolve(&key, &BOUNDED).await) }
        }));
        let after = async {
            tokio::time::sleep(Duration::from_millis(5)).await;
            assert_eq!(cache.stats().provider_calls, 1, "one sealed batch");
            assert_eq!(cache.stats().provider_keys, 3);
            source.revision.store(2, Ordering::SeqCst);
            cache.invalidate(1, Some(Revision::new(2)));
            tokio::join!(
                cache.resolve(&1, &BOUNDED),
                cache.resolve(&4, &BOUNDED),
                cache.resolve(&2, &BOUNDED),
            )
        };
        let (old, (new1, new4, joined2)) = futures::future::join(old, after).await;

        // The batch that started before the event answers its own callers.
        for (key, result) in old {
            let (cached, src) = result.unwrap();
            assert_eq!(cached.revision, Revision::new(1), "key {key}");
            assert_eq!(src, FactSource::Fetch, "key {key}");
        }
        // The invalidated key, read after the event, sees the new revision.
        let (cached, src) = new1.unwrap();
        assert_eq!(cached.revision, Revision::new(2));
        assert_eq!(src, FactSource::Fetch);
        let (cached, _) = new4.unwrap();
        assert_eq!(cached.revision, Revision::new(2));
        // An unaffected key may still join its in-flight read.
        let (cached, src) = joined2.unwrap();
        assert_eq!(cached.revision, Revision::new(1));
        assert_eq!(src, FactSource::Join);

        // Key 1 was fetched twice; nobody joined the sealed batch late.
        assert_eq!(cache.stats().provider_calls, 3);
        assert_eq!(cache.stats().provider_keys, 5);
        assert_eq!(cache.stats().joins, 1);
        assert!(cache.inflight.lock().unwrap().is_empty());

        // The pre-event r1 for key 1 was not written back; r2 was.
        assert_eq!(
            cache.lookup(&1, &BOUNDED, now()).unwrap().revision,
            Revision::new(2)
        );
        for key in [2, 3] {
            assert_eq!(
                cache.lookup(&key, &BOUNDED, now()).unwrap().revision,
                Revision::new(1),
                "key {key}"
            );
        }
        assert_eq!(
            cache.lookup(&4, &BOUNDED, now()).unwrap().revision,
            Revision::new(2)
        );
    }

    #[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
    struct Live(String);

    impl Fact for Live {
        type Key = u32;
        const SOURCE: &'static str = "test";
        const NAME: &'static str = "live";
        const DEFAULT: Consistency = Consistency::Strong;
    }

    /// [`SlowSource`] for a fact that is never cacheable.
    struct LiveSource {
        revision: AtomicU64,
    }

    #[async_trait]
    impl FactProvider<Live> for LiveSource {
        async fn fetch(
            &self,
            keys: &[u32],
            _requirement: &Requirement,
        ) -> Result<Vec<(u32, Versioned<Live>)>, ProviderError> {
            let rev = Revision::new(self.revision.load(Ordering::SeqCst));
            tokio::time::sleep(Duration::from_millis(10)).await;
            Ok(keys
                .iter()
                .map(|k| (*k, Versioned::new(Live("on".to_owned()), rev)))
                .collect())
        }
    }

    #[tokio::test(start_paused = true)]
    async fn strong_fact_never_caches_but_keeps_floors_and_overloads() {
        let source = Arc::new(LiveSource {
            revision: AtomicU64::new(2),
        });
        let reg = FactRegistry::default();
        let sink = reg
            .register::<Live>(source.clone(), Duration::from_secs(1))
            .unwrap();
        let cache = reg.get::<Live>().unwrap();
        let strong = Requirement::of(Consistency::Strong);
        let no_values = || {
            cache
                .slots
                .read()
                .unwrap()
                .values()
                .all(|slot| matches!(slot, super::Slot::Tombstone { .. }))
        };

        let (cached, src) = cache.resolve(&1, &strong).await.unwrap();
        assert_eq!(cached.revision, Revision::new(2));
        assert_eq!(src, FactSource::Fetch);
        assert!(cache.slots.read().unwrap().is_empty(), "fetch not cached");
        assert!(
            !sink
                .publish(
                    1,
                    &Versioned::new(Live("on".to_owned()), Revision::new(9)),
                    tokio::time::Instant::now(),
                )
                .unwrap()
        );
        assert!(cache.slots.read().unwrap().is_empty(), "push not cached");
        assert_eq!(
            cache
                .lookup(&1, &strong, tokio::time::Instant::now())
                .unwrap_err(),
            MissReason::RequiresLive
        );

        // An invalidation floor still applies to live reads.
        sink.invalidate_at(1, Revision::new(3));
        assert!(no_values());
        let err = cache.resolve(&1, &strong).await.unwrap_err();
        assert!(matches!(
            err,
            crate::PdpError::BelowRevision { have, need, .. }
                if have == Revision::new(2) && need == Revision::new(3)
        ));
        source.revision.store(3, Ordering::SeqCst);
        assert_eq!(
            cache.resolve(&1, &strong).await.unwrap().0.revision,
            Revision::new(3)
        );
        // So does the caller's own minimum.
        let need_r5 = strong.tighten(Consistency::AtLeastRevision(Revision::new(5)));
        let err = cache.resolve(&1, &need_r5).await.unwrap_err();
        assert!(matches!(
            err,
            crate::PdpError::BelowRevision { have, need, .. }
                if have == Revision::new(3) && need == Revision::new(5)
        ));
        assert!(no_values());

        // Live reads never share, so capacity is reached on one key.
        let calls = cache.stats().provider_calls;
        let results = futures::future::join_all(
            (0..=super::ACTIVE_LIMIT).map(|_| cache.resolve(&1, &strong)),
        )
        .await;
        assert_eq!(
            results.iter().filter(|r| r.is_ok()).count(),
            super::ACTIVE_LIMIT
        );
        assert_eq!(
            results
                .iter()
                .filter(|r| matches!(
                    r,
                    Err(crate::PdpError::Overloaded { fact }) if fact == "test.live"
                ))
                .count(),
            1
        );
        assert_eq!(cache.stats().overloads, 1);
        assert_eq!(
            cache.stats().provider_calls - calls,
            super::ACTIVE_LIMIT as u64
        );
        assert!(no_values());
        assert!(cache.inflight.lock().unwrap().is_empty());
    }
}

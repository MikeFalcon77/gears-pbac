//! How fresh a fact must be: [`Consistency`] (what someone asks for),
//! [`Requirement`] (what applies once every ask is combined) and
//! [`ConsistencyToken`] (read-your-writes across sources).

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::MissReason;

/// Version of a fact as its source reports it.
///
/// Monotonic within one source and meaningless across sources: revision 43
/// of `accounts` says nothing about revision 43 of `models`.
#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(transparent)]
pub struct Revision(u64);

impl Revision {
    /// The revision before anything was written.
    pub const ZERO: Self = Self(0);

    /// Wraps a source-reported revision number.
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw revision number.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// The revision after this one.
    #[must_use]
    pub const fn next(self) -> Self {
        Self(self.0.saturating_add(1))
    }
}

impl fmt::Display for Revision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "r{}", self.0)
    }
}

/// A freshness demand on a fact, made by its provider (the default), by the
/// policy that reads it, or by the caller of a check.
///
/// Demands only ever tighten: see [`Requirement::tighten`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Consistency {
    /// A cached value is fine if it was confirmed by the source at most this
    /// long ago (SpiceDB `minimize_latency` with an explicit bound).
    ///
    /// Age is measured from the *start* of the read that produced the value,
    /// so it includes the provider's latency. A value read by the check
    /// itself always satisfies the bound: it is the freshest the source can
    /// give, and its true age is reported in the evidence.
    #[doc(alias = "minimize_latency")]
    #[doc(alias = "max_staleness")]
    BoundedStaleness(Duration),
    /// The value must reflect at least this revision of its source
    /// (Zanzibar zookie, SpiceDB `at_least_as_fresh`).
    #[doc(alias = "at_least_as_fresh")]
    #[doc(alias = "zookie")]
    AtLeastRevision(Revision),
    /// Read from the source on every check; never served from cache
    /// (SpiceDB `fully_consistent`, OpenFGA `HIGHER_CONSISTENCY`).
    #[doc(alias = "fully_consistent")]
    Strong,
}

impl Consistency {
    /// Whether this demand can never be met from a cache.
    #[must_use]
    pub const fn is_live(&self) -> bool {
        matches!(self, Self::Strong)
    }
}

impl fmt::Display for Consistency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BoundedStaleness(d) => write!(f, "max_age={}ms", d.as_millis()),
            Self::AtLeastRevision(r) => write!(f, "at_least={r}"),
            Self::Strong => f.write_str("strong"),
        }
    }
}

/// The freshness one fact must have in one check: the meet of the provider
/// default, the policy's demand and the caller's demand.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Requirement {
    max_age: Option<Duration>,
    min_revision: Option<Revision>,
    strong: bool,
}

impl Requirement {
    /// No demand at all.
    pub const ANY: Self = Self {
        max_age: None,
        min_revision: None,
        strong: false,
    };

    /// The requirement that is exactly `consistency`.
    #[must_use]
    pub const fn of(consistency: Consistency) -> Self {
        Self::ANY.tighten(consistency)
    }

    /// Adds `consistency` to this requirement. The result is never weaker
    /// than either side: ages take the minimum, revisions the maximum, and
    /// `Strong` is sticky.
    #[must_use]
    pub const fn tighten(self, consistency: Consistency) -> Self {
        let mut out = self;
        match consistency {
            Consistency::BoundedStaleness(age) => {
                out.max_age = match self.max_age {
                    Some(current) if current.as_nanos() <= age.as_nanos() => Some(current),
                    _ => Some(age),
                };
            }
            Consistency::AtLeastRevision(rev) => {
                out.min_revision = match self.min_revision {
                    Some(current) if current.get() >= rev.get() => Some(current),
                    _ => Some(rev),
                };
            }
            Consistency::Strong => out.strong = true,
        }
        out
    }

    /// Oldest acceptable confirmation, if bounded.
    #[must_use]
    pub const fn max_age(&self) -> Option<Duration> {
        self.max_age
    }

    /// Lowest acceptable revision, if any.
    #[must_use]
    pub const fn min_revision(&self) -> Option<Revision> {
        self.min_revision
    }

    /// Whether only a fresh read from the source will do.
    #[must_use]
    pub const fn is_strong(&self) -> bool {
        self.strong
    }

    /// Whether a cached value confirmed `age` ago at `revision` satisfies
    /// this requirement.
    ///
    /// # Errors
    ///
    /// The [`MissReason`] that rules the cached value out.
    pub fn admits(&self, age: Duration, revision: Revision) -> Result<(), MissReason> {
        if self.strong {
            return Err(MissReason::RequiresLive);
        }
        if let Some(max_age) = self.max_age
            && age > max_age
        {
            return Err(MissReason::TooOld { age, max_age });
        }
        if let Some(need) = self.min_revision
            && revision < need
        {
            return Err(MissReason::BelowRevision {
                have: revision,
                need,
            });
        }
        Ok(())
    }
}

impl fmt::Display for Requirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.strong {
            return f.write_str("strong");
        }
        let mut parts = Vec::new();
        if let Some(age) = self.max_age {
            parts.push(format!("max_age={}ms", age.as_millis()));
        }
        if let Some(rev) = self.min_revision {
            parts.push(format!("at_least={rev}"));
        }
        if parts.is_empty() {
            f.write_str("any")
        } else {
            f.write_str(&parts.join(","))
        }
    }
}

/// Revisions a caller has observed, per source: what a write returns and a
/// later check passes back to read its own writes (Zanzibar zookie,
/// SpiceDB `ZedToken`, but per source rather than global).
///
/// Gives causal consistency per source, not one atomic snapshot across
/// independent sources.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConsistencyToken(BTreeMap<String, Revision>);

impl ConsistencyToken {
    /// A token that demands nothing.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A token for one source at `revision`.
    #[must_use]
    pub fn of(source: &str, revision: Revision) -> Self {
        Self::new().with(source, revision)
    }

    /// Adds `source@revision`, keeping the higher revision if the source is
    /// already present.
    #[must_use]
    pub fn with(mut self, source: &str, revision: Revision) -> Self {
        self.observe(source, revision);
        self
    }

    /// Records `source@revision` in place, keeping the higher revision.
    pub fn observe(&mut self, source: &str, revision: Revision) {
        let slot = self.0.entry(source.to_owned()).or_default();
        *slot = (*slot).max(revision);
    }

    /// Folds another token into this one.
    pub fn merge(&mut self, other: &Self) {
        for (source, rev) in &other.0 {
            self.observe(source, *rev);
        }
    }

    /// The revision this token demands of `source`, if any.
    #[must_use]
    pub fn get(&self, source: &str) -> Option<Revision> {
        self.0.get(source).copied()
    }
}

impl fmt::Display for ConsistencyToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("{")?;
        for (i, (source, rev)) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(", ")?;
            }
            write!(f, "{source}: {rev}")?;
        }
        f.write_str("}")
    }
}

#[cfg(test)]
mod tests {
    use super::{Consistency, ConsistencyToken, Requirement, Revision};
    use crate::error::MissReason;
    use std::time::Duration;

    const S30: Duration = Duration::from_secs(30);
    const S5: Duration = Duration::from_secs(5);

    #[test]
    fn tighten_takes_the_stricter_bound() {
        let r = Requirement::of(Consistency::BoundedStaleness(S30))
            .tighten(Consistency::BoundedStaleness(S5))
            .tighten(Consistency::BoundedStaleness(S30));
        assert_eq!(r.max_age(), Some(S5));

        let r = Requirement::of(Consistency::AtLeastRevision(Revision::new(7)))
            .tighten(Consistency::AtLeastRevision(Revision::new(3)));
        assert_eq!(r.min_revision(), Some(Revision::new(7)));
    }

    #[test]
    fn tighten_combines_age_and_revision_and_strong_is_sticky() {
        let r = Requirement::of(Consistency::BoundedStaleness(S30))
            .tighten(Consistency::AtLeastRevision(Revision::new(2)));
        assert_eq!(r.max_age(), Some(S30));
        assert_eq!(r.min_revision(), Some(Revision::new(2)));
        assert!(!r.is_strong());

        let r = r
            .tighten(Consistency::Strong)
            .tighten(Consistency::BoundedStaleness(S5));
        assert!(r.is_strong());
    }

    #[test]
    fn admits_checks_every_dimension() {
        let r = Requirement::of(Consistency::BoundedStaleness(S30))
            .tighten(Consistency::AtLeastRevision(Revision::new(5)));
        assert_eq!(r.admits(S5, Revision::new(5)), Ok(()));
        assert_eq!(
            r.admits(Duration::from_secs(31), Revision::new(9)),
            Err(MissReason::TooOld {
                age: Duration::from_secs(31),
                max_age: S30
            })
        );
        assert_eq!(
            r.admits(S5, Revision::new(4)),
            Err(MissReason::BelowRevision {
                have: Revision::new(4),
                need: Revision::new(5)
            })
        );
        assert_eq!(
            Requirement::of(Consistency::Strong).admits(Duration::ZERO, Revision::new(99)),
            Err(MissReason::RequiresLive)
        );
    }

    #[test]
    fn token_keeps_the_highest_revision_per_source() {
        let mut t =
            ConsistencyToken::of("accounts", Revision::new(4)).with("models", Revision::new(1));
        t.merge(&ConsistencyToken::of("accounts", Revision::new(2)));
        t.observe("models", Revision::new(9));
        assert_eq!(t.get("accounts"), Some(Revision::new(4)));
        assert_eq!(t.get("models"), Some(Revision::new(9)));
        assert_eq!(t.get("billing"), None);
        assert_eq!(t.to_string(), "{accounts: r4, models: r9}");
    }
}

//! What a check returns: the typed decision plus the evidence it was taken on.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use crate::consistency::{Requirement, Revision};
use crate::policy::PolicyDecision;

/// Where a fact value used by a decision came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FactSource {
    /// Local cache, filled by an earlier fetch.
    Cache,
    /// Local cache, filled by a push from the owning gear.
    Push,
    /// Read from the provider by this check.
    Fetch,
    /// Read from the provider by a concurrent check this one waited on.
    Join,
}

impl FactSource {
    /// Whether obtaining the value involved a provider call on this check's
    /// path (its own or one it waited on).
    #[must_use]
    pub const fn waited_on_provider(self) -> bool {
        matches!(self, Self::Fetch | Self::Join)
    }
}

impl fmt::Display for FactSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Cache => "cache",
            Self::Push => "push",
            Self::Fetch => "FETCH",
            Self::Join => "JOIN",
        })
    }
}

/// One fact a decision read.
#[derive(Debug, Clone)]
pub struct FactUse {
    /// `input.facts.<alias>`.
    pub alias: &'static str,
    /// Full fact name, `source.name`.
    pub fact: String,
    /// Debug rendering of the key.
    pub key: String,
    /// Source revision of the value used.
    pub revision: Revision,
    /// Time since the source last confirmed the value.
    pub age: Duration,
    /// Where the value came from.
    pub source: FactSource,
    /// The requirement it had to meet.
    pub requirement: Requirement,
}

/// The snapshot a decision was taken on (cf. SpiceDB `checked_at`, the
/// AuthZEN response `context`).
#[derive(Debug, Clone)]
pub struct Evidence {
    /// Policy contract (GTS type id).
    pub policy: &'static str,
    /// Implementation that decided (GTS instance id).
    pub implementation: Arc<str>,
    /// Store version of that implementation.
    pub implementation_version: u64,
    /// Every fact read.
    pub facts: Vec<FactUse>,
    /// Wall-clock time spent resolving facts.
    pub resolve_time: Duration,
    /// Wall-clock time spent evaluating the policy.
    pub eval_time: Duration,
}

impl Evidence {
    /// How many facts this check had to wait for a provider for.
    #[must_use]
    pub fn provider_waits(&self) -> usize {
        self.facts
            .iter()
            .filter(|f| f.source.waited_on_provider())
            .count()
    }
}

impl fmt::Display for Evidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(
            f,
            "policy {} by {}@v{}: resolve {}us, eval {}us, provider waits {}",
            last_segment(self.policy),
            last_segment(&self.implementation),
            self.implementation_version,
            self.resolve_time.as_micros(),
            self.eval_time.as_micros(),
            self.provider_waits()
        )?;
        for fact in &self.facts {
            writeln!(
                f,
                "    {:<8} {}[{}] {} age {}ms via {} (required {})",
                fact.alias,
                fact.fact,
                fact.key,
                fact.revision,
                fact.age.as_millis(),
                fact.source,
                fact.requirement
            )?;
        }
        Ok(())
    }
}

/// The last segment of a GTS id, for compact display.
fn last_segment(id: &str) -> &str {
    id.trim_end_matches('~').rsplit('~').next().unwrap_or(id)
}

/// A typed decision and the evidence behind it, returned by `evaluate`.
/// Not enforced: check [`Verdict::is_allowed`], or use `check` instead.
#[derive(Debug, Clone)]
#[must_use = "a Verdict is not enforced; check is_allowed() or use check()"]
pub struct Verdict<D> {
    /// What the policy decided.
    pub decision: D,
    /// What it decided on.
    pub evidence: Evidence,
}

impl<D: PolicyDecision> Verdict<D> {
    /// Whether the decision permits the action.
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        self.decision.is_allowed()
    }

    /// A [`Permit`] if the decision permits the action, otherwise [`Denied`].
    /// Crate-private: a permit only ever comes out of `check`.
    pub(crate) fn into_permit(self) -> Result<Permit<D>, Denied> {
        if self.decision.is_allowed() {
            Ok(Permit {
                decision: self.decision,
                evidence: self.evidence,
            })
        } else {
            Err(Denied {
                policy: self.evidence.policy,
                reasons: self.decision.reasons(),
                evidence: Box::new(self.evidence),
            })
        }
    }
}

/// What `check` returns when the policy permits the action: the typed
/// decision (for obligations such as a token limit) and the evidence it was
/// taken on. Only `check` creates one. Dereferences to the decision.
#[derive(Debug, Clone)]
pub struct Permit<D> {
    decision: D,
    evidence: Evidence,
}

impl<D> Permit<D> {
    /// What the decision was taken on.
    #[must_use]
    pub const fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    /// The typed decision.
    #[must_use]
    pub fn into_decision(self) -> D {
        self.decision
    }
}

impl<D> std::ops::Deref for Permit<D> {
    type Target = D;

    fn deref(&self) -> &D {
        &self.decision
    }
}

/// A policy decided against the action.
#[derive(Debug, Clone, thiserror::Error)]
#[error("denied by `{policy}`: {}", if reasons.is_empty() { "no reason given".to_owned() } else { reasons.join(", ") })]
pub struct Denied {
    /// Policy id.
    pub policy: &'static str,
    /// Reasons the policy gave.
    pub reasons: Vec<String>,
    /// What it decided on.
    pub evidence: Box<Evidence>,
}

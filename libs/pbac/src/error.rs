//! Errors. Every one of them is a refusal to decide: callers must fail
//! closed on all of them.

use std::fmt;
use std::time::Duration;

use toolkit_policy_evaluation::EvaluationError;

use crate::consistency::Revision;
use crate::evidence::Denied;

/// Why a cached fact cannot serve a check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MissReason {
    /// Nothing cached for the key.
    Missing,
    /// Cached, but confirmed by the source longer ago than allowed.
    TooOld {
        /// Time since the source last confirmed the value.
        age: Duration,
        /// The bound in force.
        max_age: Duration,
    },
    /// Cached, but older than a revision the caller has already observed.
    BelowRevision {
        /// Revision in cache.
        have: Revision,
        /// Revision demanded.
        need: Revision,
    },
    /// The fact is `Strong`: a cache can never serve it.
    RequiresLive,
}

impl fmt::Display for MissReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Missing => f.write_str("not cached"),
            Self::TooOld { age, max_age } => write!(
                f,
                "too old ({}ms > {}ms)",
                age.as_millis(),
                max_age.as_millis()
            ),
            Self::BelowRevision { have, need } => write!(f, "below revision ({have} < {need})"),
            Self::RequiresLive => f.write_str("requires a live read"),
        }
    }
}

/// A fact a `.local()` call could not take from the local cache.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("fact `{fact}` ({alias}) for {key} is not locally satisfiable: {reason}")]
pub struct Miss {
    /// Full fact name, `source.name`.
    pub fact: String,
    /// Alias the policy reads it under.
    pub alias: &'static str,
    /// Debug rendering of the key.
    pub key: String,
    /// Why the cache could not serve it.
    pub reason: MissReason,
}

/// Why a check produced no verdict.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PdpError {
    /// The local cache has reached its concurrent read limit.
    #[error("active read capacity exhausted for {fact}")]
    Overloaded { fact: String },
    /// Decisions are never taken for an anonymous subject.
    #[error("anonymous subject")]
    AnonymousSubject,
    /// A `.local()` call would have needed I/O.
    #[error(transparent)]
    NotLocallySatisfiable(#[from] Miss),
    /// No gear registered a provider for a fact the policy reads.
    #[error("no provider registered for fact `{fact}`")]
    NoProvider {
        /// Full fact name.
        fact: String,
    },
    /// The provider failed.
    #[error("provider for `{fact}` failed: {message}")]
    Provider {
        /// Full fact name.
        fact: String,
        /// Provider-reported detail.
        message: String,
    },
    /// The provider did not answer within its deadline.
    #[error("provider for `{fact}` timed out after {}ms", timeout.as_millis())]
    ProviderTimeout {
        /// Full fact name.
        fact: String,
        /// The deadline.
        timeout: Duration,
    },
    /// The provider answered with a revision older than the check demands
    /// (for example a lagging replica after a write the caller observed).
    #[error("fact `{fact}` for {key} is at {have}, below the required {need}")]
    BelowRevision {
        /// Full fact name.
        fact: String,
        /// Debug rendering of the key.
        key: String,
        /// Revision the provider returned.
        have: Revision,
        /// Revision demanded.
        need: Revision,
    },
    /// The provider does not know the key.
    #[error("fact `{fact}` not found for {key}")]
    FactNotFound {
        /// Full fact name.
        fact: String,
        /// Debug rendering of the key.
        key: String,
    },
    /// The contract has no active implementation (none loaded, or every
    /// loaded one was rejected).
    #[error("policy contract `{0}` has no active implementation")]
    NoActiveImplementation(&'static str),
    /// The evaluation input could not be built.
    #[error("cannot build evaluation input: {0}")]
    Input(String),
    /// The Rego evaluation failed or ran out of budget.
    #[error("policy `{policy}` evaluation failed: {source}")]
    Evaluation {
        /// Policy id.
        policy: &'static str,
        /// Backend failure.
        #[source]
        source: EvaluationError,
    },
    /// The entrypoint rule is undefined for this input.
    #[error("policy `{0}` produced no decision")]
    UndefinedDecision(&'static str),
    /// The entrypoint value does not deserialize into the decision type.
    #[error("policy `{policy}` produced a malformed decision: {message}")]
    MalformedDecision {
        /// Policy id.
        policy: &'static str,
        /// Deserialization detail.
        message: String,
    },
}

impl PdpError {
    /// The miss, when this is a [`PdpError::NotLocallySatisfiable`].
    #[must_use]
    pub const fn as_miss(&self) -> Option<&Miss> {
        match self {
            Self::NotLocallySatisfiable(miss) => Some(miss),
            _ => None,
        }
    }
}

/// Why [`check`](crate::PolicyRuntime::check) did not return a permit.
/// The split is complete: the policy said no, or there is no decision.
#[derive(Debug, thiserror::Error)]
pub enum CheckError {
    /// The policy decided against the action (typically 403).
    #[error(transparent)]
    Denied(Box<Denied>),
    /// No decision could be taken; fail closed (typically 503 or 500).
    #[error(transparent)]
    Undecided(#[from] PdpError),
}

impl CheckError {
    /// Whether the policy itself said no.
    #[must_use]
    pub const fn is_denied(&self) -> bool {
        matches!(self, Self::Denied(_))
    }

    /// The miss, when a `.local()` call found a fact not cached fresh enough.
    #[must_use]
    pub const fn as_miss(&self) -> Option<&Miss> {
        match self {
            Self::Undecided(error) => error.as_miss(),
            Self::Denied(_) => None,
        }
    }
}

/// A policy set or provider wiring that must not go live.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum WiringError {
    /// The Rego does not compile, or uses a refused builtin.
    #[error("policy `{policy}` does not compile: {message}")]
    Compile {
        /// Policy id.
        policy: String,
        /// Compiler detail.
        message: String,
    },
    /// The Rego reads `input.facts.<alias>` the Rust type does not declare.
    #[error("policy `{policy}` reads undeclared fact `input.facts.{alias}`")]
    UndeclaredFact {
        /// Policy id.
        policy: String,
        /// The alias read.
        alias: String,
    },
    /// The Rego reads a field the fact does not have (a typo, or a field
    /// renamed in Rust). In a deny-list policy that would fail open.
    #[error("policy `{policy}` reads `input.facts.{alias}.{field}`, which the fact does not have")]
    UnknownFactField {
        /// Policy id.
        policy: String,
        /// The alias read.
        alias: String,
        /// The missing field.
        field: String,
    },
    /// The Rego indexes `input.facts` dynamically, so what it reads cannot
    /// be checked.
    #[error("policy `{policy}` indexes `input.facts` dynamically")]
    DynamicFactAccess {
        /// Policy id.
        policy: String,
    },
    /// Two linked policy types claim one contract.
    #[error("policy contract `{0}` is claimed twice")]
    DuplicatePolicy(String),
    /// An implementation names a contract that is not linked into this
    /// process.
    #[error("policy contract `{0}` is not linked into this process")]
    UnknownContract(String),
    /// A linked contract has no active implementation.
    #[error("policy contract `{contract}` has no active implementation")]
    NoImplementation {
        /// Contract (GTS type id).
        contract: String,
    },
    /// Two providers registered for one fact.
    #[error("fact `{0}` already has a provider")]
    DuplicateProvider(String),
    /// A linked policy reads a fact nobody provides.
    #[error("policy `{policy}` reads fact `{fact}`, which has no provider")]
    MissingProvider {
        /// Policy id.
        policy: String,
        /// Full fact name.
        fact: String,
    },
    /// Several problems at once.
    #[error("{} wiring problems: {}", .0.len(), .0.iter().map(ToString::to_string).collect::<Vec<_>>().join("; "))]
    Many(Vec<WiringError>),
}

impl WiringError {
    /// `Ok` for no problems.
    ///
    /// # Errors
    ///
    /// The single problem, or [`WiringError::Many`].
    pub fn collect(mut problems: Vec<Self>) -> Result<(), Self> {
        match problems.len() {
            0 => Ok(()),
            1 => Err(problems.remove(0)),
            _ => Err(Self::Many(problems)),
        }
    }
}

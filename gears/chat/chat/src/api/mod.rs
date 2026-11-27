//! `DomainError` → `CanonicalError` at the SDK boundary. A denial is 403.
//! No decision is never a permit: an unknown fact key is 404, an anonymous
//! caller 401, everything else 503.

use toolkit_canonical_errors::{CanonicalError, resource_error};

use pbac::PdpError;

use crate::domain::error::DomainError;

#[resource_error(gts_id!("cf.pbac.chat.session.v1~"))]
struct SessionResourceError;

#[resource_error(gts_id!("cf.pbac.chat.policy_fact.v1~"))]
struct FactResourceError;

impl From<DomainError> for CanonicalError {
    fn from(e: DomainError) -> Self {
        match e {
            DomainError::Locked => SessionResourceError::permission_denied()
                .with_reason("ACCOUNT_LOCKED")
                .create(),
            DomainError::SessionNotFound(id) => {
                SessionResourceError::not_found(format!("session {id} not found"))
                    .with_resource(id.to_string())
                    .create()
            }
            DomainError::Denied(denied) => SessionResourceError::permission_denied()
                .with_reason(format!(
                    "POLICY_DENIED {}: {}",
                    denied.policy,
                    denied.reasons.join(",")
                ))
                .create(),
            DomainError::PolicyUnavailable(PdpError::FactNotFound { fact, .. })
                if fact == pbac::fact_name::<accounts_sdk::UserLockout>()
                    || fact == pbac::fact_name::<accounts_sdk::UserProfile>() =>
            {
                SessionResourceError::permission_denied()
                    .with_reason("ACCOUNT_UNAVAILABLE")
                    .create()
            }
            DomainError::PolicyUnavailable(PdpError::FactNotFound { fact, key }) => {
                FactResourceError::not_found(format!("{fact} {key} not found"))
                    .with_resource(key)
                    .create()
            }
            DomainError::PolicyUnavailable(PdpError::AnonymousSubject) => {
                CanonicalError::unauthenticated()
                    .with_reason("ANONYMOUS_SUBJECT")
                    .create()
            }
            DomainError::PolicyUnavailable(PdpError::Overloaded { .. }) => {
                CanonicalError::service_unavailable()
                    .with_reason("FACT_READ_CAPACITY")
                    .with_retry_after_seconds(1)
                    .with_detail("fact read capacity exhausted")
                    .create()
            }
            DomainError::PolicyUnavailable(err) => {
                tracing::warn!(error = %err, "no policy decision; failing closed");
                CanonicalError::service_unavailable()
                    .with_detail("policy decision unavailable")
                    .create()
            }
        }
    }
}

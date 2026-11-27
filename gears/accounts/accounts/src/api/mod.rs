//! `DomainError` → `CanonicalError` at the SDK boundary.

use toolkit_canonical_errors::{CanonicalError, resource_error};

use crate::domain::error::DomainError;

#[resource_error(gts_id!("cf.pbac.accounts.user.v1~"))]
struct UserResourceError;

impl From<DomainError> for CanonicalError {
    fn from(e: DomainError) -> Self {
        match e {
            DomainError::Forbidden => UserResourceError::permission_denied()
                .with_reason("ACCOUNT_ADMIN_REQUIRED")
                .create(),
            DomainError::LastAdmin => UserResourceError::permission_denied()
                .with_reason("LAST_TENANT_ADMIN")
                .create(),
            DomainError::UserNotFound(id) => {
                UserResourceError::not_found(format!("user {id} not found"))
                    .with_resource(id.to_string())
                    .create()
            }
        }
    }
}

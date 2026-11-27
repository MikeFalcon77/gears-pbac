//! The facts this gear serves to the policy runtime.

use std::sync::Arc;
use std::time::Duration;

use accounts_sdk::{UserId, UserLockout, UserProfile, UserProfileV2};
use async_trait::async_trait;
use pbac::{FactProvider, ProviderError, Requirement, Versioned};

use super::store::{UserRecord, UserStore};

/// Reads the store, then pays a simulated network round trip: the value is
/// already a little stale when it arrives, like any remote read.
async fn read<F>(
    store: &UserStore,
    latency: Duration,
    keys: &[UserId],
    project: impl Fn(&UserRecord) -> Versioned<F>,
) -> Vec<(UserId, Versioned<F>)> {
    let rows = keys
        .iter()
        .filter_map(|id| store.get(*id).map(|r| (*id, project(&r))))
        .collect();
    tokio::time::sleep(latency).await;
    rows
}

/// Serves [`UserProfile`].
#[toolkit::domain_model]
pub struct ProfileProvider {
    store: Arc<UserStore>,
    latency: Duration,
}

impl ProfileProvider {
    pub const fn new(store: Arc<UserStore>, latency: Duration) -> Self {
        Self { store, latency }
    }
}

#[async_trait]
impl FactProvider<UserProfile> for ProfileProvider {
    async fn fetch(
        &self,
        keys: &[UserId],
        _requirement: &Requirement,
    ) -> Result<Vec<(UserId, Versioned<UserProfile>)>, ProviderError> {
        Ok(read(&self.store, self.latency, keys, UserRecord::profile).await)
    }
}

/// Serves [`UserProfileV2`], the second major of the profile.
#[toolkit::domain_model]
pub struct ProfileV2Provider {
    store: Arc<UserStore>,
    latency: Duration,
}

impl ProfileV2Provider {
    pub const fn new(store: Arc<UserStore>, latency: Duration) -> Self {
        Self { store, latency }
    }
}

#[async_trait]
impl FactProvider<UserProfileV2> for ProfileV2Provider {
    async fn fetch(
        &self,
        keys: &[UserId],
        _requirement: &Requirement,
    ) -> Result<Vec<(UserId, Versioned<UserProfileV2>)>, ProviderError> {
        Ok(read(&self.store, self.latency, keys, UserRecord::profile_v2).await)
    }
}

/// Serves [`UserLockout`]. The fact is `strong`, so every check that reads
/// it lands here.
#[toolkit::domain_model]
pub struct LockoutProvider {
    store: Arc<UserStore>,
    latency: Duration,
}

impl LockoutProvider {
    pub const fn new(store: Arc<UserStore>, latency: Duration) -> Self {
        Self { store, latency }
    }
}

#[async_trait]
impl FactProvider<UserLockout> for LockoutProvider {
    async fn fetch(
        &self,
        keys: &[UserId],
        _requirement: &Requirement,
    ) -> Result<Vec<(UserId, Versioned<UserLockout>)>, ProviderError> {
        Ok(read(&self.store, self.latency, keys, UserRecord::lockout).await)
    }
}

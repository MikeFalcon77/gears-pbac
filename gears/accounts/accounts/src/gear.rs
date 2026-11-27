use std::sync::{Arc, OnceLock};

use accounts_sdk::{AccountsClientV1, UserLockout, UserProfile, UserProfileV2};
use pbac::PolicyRuntime;
use toolkit::{Gear, GearCtx};

use crate::config::AccountsConfig;
use crate::domain::local_client::LocalClient;
use crate::domain::providers::{LockoutProvider, ProfileProvider, ProfileV2Provider};
use crate::domain::service::AccountsService;
use crate::domain::store::UserStore;
use crate::seed;

/// Gear A.
#[toolkit::gear(name = "accounts", deps = [pbac_runtime])]
#[derive(Default)]
pub struct AccountsGear {
    service: OnceLock<Arc<AccountsService>>,
}

#[async_trait::async_trait]
impl Gear for AccountsGear {
    async fn init(&self, ctx: &GearCtx) -> anyhow::Result<()> {
        let config: AccountsConfig = ctx.config_or_default()?;
        let pdp = ctx.client_hub().get::<PolicyRuntime>()?;
        let store = Arc::new(UserStore::seeded(seed::users()));

        // The facts this gear owns, and the push channel for the cached one.
        let latency = config.provider_latency();
        let profiles = pdp.register_provider::<UserProfile>(Arc::new(ProfileProvider::new(
            Arc::clone(&store),
            latency,
        )))?;
        // Both majors of the profile are served while any contract reads v1.
        let profiles_v2 = pdp.register_provider::<UserProfileV2>(Arc::new(
            ProfileV2Provider::new(Arc::clone(&store), latency),
        ))?;
        let lockout = pdp.register_provider::<UserLockout>(Arc::new(LockoutProvider::new(
            Arc::clone(&store),
            latency,
        )))?;

        ctx.client_hub()
            .register::<accounts_sdk::SessionGuard>(Arc::new(accounts_sdk::SessionGuard::new(
                lockout,
            )));
        let service = Arc::new(AccountsService::new(
            store,
            profiles,
            profiles_v2,
            config.event_delay(),
        ));
        ctx.client_hub()
            .register::<dyn AccountsClientV1>(Arc::new(LocalClient::new(Arc::clone(&service))));
        self.service
            .set(service)
            .map_err(|_| anyhow::anyhow!("accounts initialised twice"))?;
        Ok(())
    }
}

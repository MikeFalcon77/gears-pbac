use std::sync::Arc;

use models_sdk::ModelCard;
use pbac::PolicyRuntime;
use toolkit::{Gear, GearCtx};

use crate::config::ModelsConfig;
use crate::domain::catalog::{Catalog, ModelCardProvider};
use crate::seed;

/// Gear B.
#[toolkit::gear(name = "models", deps = [pbac_runtime])]
#[derive(Default)]
pub struct ModelsGear;

#[async_trait::async_trait]
impl Gear for ModelsGear {
    async fn init(&self, ctx: &GearCtx) -> anyhow::Result<()> {
        let config: ModelsConfig = ctx.config_or_default()?;
        let pdp = ctx.client_hub().get::<PolicyRuntime>()?;
        let catalog = Arc::new(Catalog::new(seed::catalog()));

        let sink = pdp.register_provider::<ModelCard>(Arc::new(ModelCardProvider::new(
            Arc::clone(&catalog),
            config.provider_latency(),
        )))?;
        if config.warm_cache {
            let pushed = sink.publish_all(tokio::time::Instant::now(), catalog.snapshot())?;
            tracing::info!(pushed, "model catalog pushed into the policy cache");
        }
        Ok(())
    }
}

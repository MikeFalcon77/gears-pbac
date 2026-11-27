use std::sync::Arc;

use chat_sdk::ChatClientV1;
use pbac::PolicyRuntime;
use toolkit::{Gear, GearCtx};

use crate::domain::local_client::LocalClient;
use crate::domain::service::ChatService;

/// Gear C.
#[toolkit::gear(name = "chat", deps = [pbac_runtime])]
#[derive(Default)]
pub struct ChatGear;

#[async_trait::async_trait]
impl Gear for ChatGear {
    async fn init(&self, _ctx: &GearCtx) -> anyhow::Result<()> {
        Ok(())
    }

    // Accounts publishes the SDK guard during init. Resolving it after all init
    // callbacks preserves the SDK-only dependency and checks required wiring at startup.
    async fn post_init(&self, ctx: &GearCtx) -> anyhow::Result<()> {
        let pdp = ctx.client_hub().get::<PolicyRuntime>()?;
        let service = Arc::new(ChatService::new(
            pdp,
            ctx.client_hub().get::<accounts_sdk::SessionGuard>()?,
        ));
        ctx.client_hub()
            .register::<dyn ChatClientV1>(Arc::new(LocalClient::new(service)));
        Ok(())
    }
}

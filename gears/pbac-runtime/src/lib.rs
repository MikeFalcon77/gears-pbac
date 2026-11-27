//! System gear that owns the process-wide [`PolicyRuntime`] and keeps its
//! policy implementations in step with types-registry.
//!
//! - `init`: collects the policy contracts linked into the process and
//!   publishes the runtime and the [`PolicyChanges`] sender in the
//!   `ClientHub`, so gears that `deps = [pbac_runtime]` can register their
//!   fact providers in their own `init`;
//! - `post_init` (after every gear's `init`): reads the fact and contract
//!   types from types-registry and checks every linked Rust contract against
//!   its registry definition; reads every implementation, runs V1–V6 on it,
//!   verifies the operator manifest and atomically activates its pins; then
//!   checks the wiring (providers for every fact, an implementation for
//!   every contract) and refuses to start otherwise;
//! - `serve`: applies change notices as they come (a notice about a fact or
//!   contract type re-checks the implementations that depend on it) and
//!   reconciles everything periodically, in case a notice was lost.

#![forbid(unsafe_code)]

pub mod feed;
pub mod sync;

use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use toolkit::{Gear, GearCtx};
use types_registry_sdk::PlatformTypesRegistryApi;

pub use feed::{FeedPosition, PolicyChange, PolicyChanges};
pub use pbac::PolicyRuntime;
use pbac::RuntimeConfig;
pub use sync::{
    ActivationFailure, ContractHealth, Degradation, PolicySync, Rejection, SyncError, SyncReport,
    SyncStats,
};

use crate::feed::PolicyChangeReceiver;

/// `gears.pbac-runtime.config`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_field_names, reason = "config keys carry their unit")]
pub struct PbacRuntimeConfig {
    /// Operator-owned activation manifest.
    pub manifest: std::path::PathBuf,
    /// Wall-clock bound on one policy evaluation.
    pub eval_budget_ms: u64,
    /// Deadline of one fact provider call.
    pub provider_timeout_ms: u64,
    /// Full reconcile with types-registry this often (catches lost notices).
    pub reconcile_interval_ms: u64,
    /// Deadline of one types-registry call.
    pub registry_timeout_ms: u64,
    /// Implementation coverage (V5) below this percentage refuses
    /// activation; unset only warns.
    pub min_coverage_percent: Option<u8>,
}

impl Default for PbacRuntimeConfig {
    fn default() -> Self {
        Self {
            manifest: std::path::PathBuf::default(),
            eval_budget_ms: 5,
            provider_timeout_ms: 250,
            reconcile_interval_ms: 30_000,
            registry_timeout_ms: 5_000,
            min_coverage_percent: None,
        }
    }
}

impl PbacRuntimeConfig {
    /// As the library's config type.
    #[must_use]
    pub const fn runtime_config(&self) -> RuntimeConfig {
        RuntimeConfig {
            eval_budget: Duration::from_millis(self.eval_budget_ms),
            provider_timeout: Duration::from_millis(self.provider_timeout_ms),
            min_coverage: self.min_coverage_percent,
        }
    }

    /// Period of the safety-net reconcile.
    #[must_use]
    pub const fn reconcile_interval(&self) -> Duration {
        Duration::from_millis(self.reconcile_interval_ms)
    }

    /// Deadline of one types-registry call.
    #[must_use]
    pub const fn registry_timeout(&self) -> Duration {
        Duration::from_millis(self.registry_timeout_ms)
    }

    /// Every setting must be positive.
    ///
    /// # Errors
    ///
    /// The first setting that is zero.
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.manifest.is_absolute(),
            "pbac-runtime config requires an absolute manifest path"
        );
        for (name, value) in [
            ("eval_budget_ms", self.eval_budget_ms),
            ("provider_timeout_ms", self.provider_timeout_ms),
            ("reconcile_interval_ms", self.reconcile_interval_ms),
            ("registry_timeout_ms", self.registry_timeout_ms),
        ] {
            anyhow::ensure!(
                value > 0,
                "pbac-runtime config `{name}` must be greater than 0"
            );
        }
        Ok(())
    }
}

/// The gear.
#[toolkit::gear(name = "pbac-runtime", lifecycle(entry = "serve", stop_timeout = "5s"))]
#[derive(Default)]
pub struct PbacRuntimeGear {
    config: OnceLock<PbacRuntimeConfig>,
    admin: OnceLock<Arc<pbac::PolicyAdmin>>,
    sync: OnceLock<Arc<PolicySync>>,
    receiver: Mutex<Option<PolicyChangeReceiver>>,
}

impl PbacRuntimeGear {
    /// The sync, once `post_init` has run.
    #[must_use]
    pub fn sync(&self) -> Option<Arc<PolicySync>> {
        self.sync.get().cloned()
    }

    /// Applies change notices and reconciles periodically until `cancel`.
    ///
    /// # Errors
    ///
    /// The gear was not initialised, or `serve` runs twice.
    pub async fn serve(self: Arc<Self>, cancel: CancellationToken) -> anyhow::Result<()> {
        let sync = self
            .sync()
            .ok_or_else(|| anyhow::anyhow!("pbac-runtime serve before post_init"))?;
        let receiver = self
            .receiver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            .ok_or_else(|| anyhow::anyhow!("pbac-runtime serve started twice"))?;
        let every = self
            .config
            .get()
            .cloned()
            .unwrap_or_default()
            .reconcile_interval();
        sync::run(&sync, receiver, every, &cancel).await;
        Ok(())
    }
}

#[async_trait::async_trait]
impl Gear for PbacRuntimeGear {
    async fn init(&self, ctx: &GearCtx) -> anyhow::Result<()> {
        let config: PbacRuntimeConfig = ctx.config_or_default()?;
        config.validate()?;
        let admin = Arc::new(pbac::PolicyAdmin::new(config.runtime_config())?);
        let runtime = admin.runtime();
        tracing::info!(
            contracts = runtime.contracts().join(","),
            "policy contracts linked"
        );

        let (changes, receiver) = PolicyChanges::channel();
        ctx.client_hub()
            .register::<PolicyRuntime>(Arc::clone(&runtime));
        ctx.client_hub()
            .register::<PolicyChanges>(Arc::new(changes));

        *self.receiver.lock().unwrap_or_else(PoisonError::into_inner) = Some(receiver);
        self.config
            .set(config)
            .map_err(|_| anyhow::anyhow!("pbac-runtime initialised twice"))?;
        self.admin
            .set(admin)
            .map_err(|_| anyhow::anyhow!("pbac-runtime initialised twice"))?;
        Ok(())
    }

    async fn post_init(&self, ctx: &GearCtx) -> anyhow::Result<()> {
        let admin = self
            .admin
            .get()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("pbac-runtime post_init before init"))?;
        let registry = ctx.client_hub().get::<dyn PlatformTypesRegistryApi>()?;
        let config = self.config.get().cloned().unwrap_or_default();
        let runtime = admin.runtime();
        let sync = Arc::new(PolicySync::new(
            registry,
            admin,
            config.registry_timeout(),
            config.manifest,
        ));
        let report = sync.reconcile_fresh().await?;
        tracing::info!(%report, "policy implementations loaded from types-registry");
        runtime.validate()?;
        ctx.client_hub().register::<PolicySync>(Arc::clone(&sync));
        self.sync
            .set(sync)
            .map_err(|_| anyhow::anyhow!("pbac-runtime post_init ran twice"))?;
        tracing::info!("policy wiring validated");
        Ok(())
    }
}

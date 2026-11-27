//! Boots the gears in-process in the order `HostRuntime` uses (system gears
//! first, every `init`, then every `post_init`), step by step so tests
//! control config, time and the policy store.
//!
//! Two policy stores:
//! - [`Store::Registry`]: the real types-registry gear on in-memory `SQLite`.
//!   It validates instances against their GTS schema and accepts writes at
//!   runtime. Use it on a real clock.
//! - [`Store::Mock`]: `MockTypesRegistry`, seeded from the GTS inventory.
//!   No schema validation, but it works on a paused tokio clock, which the
//!   fact tests (TTLs) need.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use accounts::AccountsGear;
use accounts_sdk::{AccountsClientV1, TenantId, UserId};
use chat::ChatGear;
use chat_sdk::ChatClientV1;
use gts::{GtsId, GtsInstanceId};
use models::ModelsGear;
use pbac::PolicyRuntime;
use pbac_runtime::{PbacRuntimeGear, PolicyChanges, PolicySync};
use serde_json::{Value, json};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use toolkit::config::ConfigProvider;
use toolkit::{ClientHub, DatabaseCapability, Gear, GearCtx};
use toolkit_security::{PlatformSecurityContext, SecurityContext};
use types_registry::TypesRegistryGear;
use types_registry_sdk::testing_platform::MockTypesRegistry;
use types_registry_sdk::{
    AdmissionFailure, DeleteEntitiesRequest, DeleteItem, DeletionOutcome, EntityField, EntityKey,
    FieldSelection, IdempotencyKey, Operation, OperationStatus, PlatformTypesRegistryApi,
    PlatformTypesRegistryApiExt, Projection, PublisherContext, ReadOptions,
    RegisterEntitiesRequest, RegisterItem, RegistrationOutcome,
};
use uuid::Uuid;

/// Gear configs keyed by gear name, in the `{ "config": ... }` shape the
/// toolkit reads.
#[derive(Debug, Clone, Default)]
pub struct MapConfig(HashMap<String, Value>);

impl MapConfig {
    /// `configs` maps gear name to that gear's `config` section.
    #[must_use]
    pub fn new(configs: &[(&str, Value)]) -> Self {
        Self(
            configs
                .iter()
                .map(|(name, config)| ((*name).to_owned(), json!({ "config": config })))
                .collect(),
        )
    }
}

impl ConfigProvider for MapConfig {
    fn get_gear_config(&self, gear_name: &str) -> Option<&Value> {
        self.0.get(gear_name)
    }
}

/// The demo's config. `event_delay_ms` is how long a fact change event
/// takes to reach the fact cache; `reconcile_ms` is the period of the
/// policy safety-net reconcile.
#[must_use]
pub fn demo_config(provider_latency_ms: u64, event_delay_ms: u64, reconcile_ms: u64) -> MapConfig {
    MapConfig::new(&[
        (
            "pbac-runtime",
            json!({ "eval_budget_ms": 5, "provider_timeout_ms": 500, "reconcile_interval_ms": reconcile_ms }),
        ),
        (
            "accounts",
            json!({ "provider_latency_ms": provider_latency_ms, "event_delay_ms": event_delay_ms }),
        ),
        (
            "models",
            json!({ "provider_latency_ms": provider_latency_ms, "warm_cache": true }),
        ),
    ])
}

/// Which policy store to boot against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    /// The real types-registry on in-memory `SQLite`; `pbac-runtime`'s sync
    /// loop runs.
    Registry,
    /// `MockTypesRegistry`; no sync loop (drive [`PolicySync`] directly).
    Mock,
    /// A `MockTypesRegistry` with every fact and contract type but no
    /// implementation of any contract, so startup must refuse.
    EmptyMock,
}

/// Clients of a booted process. Dropping it stops the background tasks.
pub struct Harness {
    /// The process-wide policy runtime.
    pub pdp: Arc<PolicyRuntime>,
    /// Policy sync with the store.
    pub sync: Arc<PolicySync>,
    /// Where change notices go (what types-registry events will do later).
    pub changes: Arc<PolicyChanges>,
    /// The policy store.
    pub registry: Arc<dyn PlatformTypesRegistryApi>,
    /// Gear A's client.
    pub accounts: Arc<dyn AccountsClientV1>,
    /// Gear C's client.
    pub chat: Arc<dyn ChatClientV1>,
    /// The mock registry, for fault injection ([`Store::Mock`] only).
    pub mock: Option<Arc<MockTypesRegistry>>,
    manifest_dir: tempfile::TempDir,
    cancel: CancellationToken,
    tasks: Vec<JoinHandle<anyhow::Result<()>>>,
    /// Owns the registry's admission worker: dropping the gear stops it.
    _registry_gear: Option<Arc<TypesRegistryGear>>,
}

impl Drop for Harness {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Harness {
    /// Boots every gear against `store`.
    ///
    /// # Errors
    ///
    /// Any gear's lifecycle error, including a wiring gap.
    pub async fn boot(config: MapConfig, store: Store) -> anyhow::Result<Self> {
        boot(config, store, true).await
    }

    /// Path read by the demo runtime, also usable by a second cold process.
    #[must_use]
    pub fn manifest_path(&self) -> std::path::PathBuf {
        self.manifest_dir.path().join("manifest.json")
    }

    /// Demo operator action. Atomically pins one published version.
    ///
    /// # Errors
    /// Reading or replacing the manifest failed.
    pub async fn pin(&self, contract: &str, instance: &str, rego: &str) -> anyhow::Result<()> {
        let path = self.manifest_path();
        let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path)?)?;
        let id = GtsInstanceId::try_new(instance).map_err(|err| anyhow::anyhow!("{err}"))?;
        let entity = self
            .registry
            .get_instance(
                &PlatformSecurityContext::outbound_marker(),
                &id,
                full_read(),
            )
            .await?;
        let Some(types_registry_sdk::Origin::Managed {
            resource_version, ..
        }) = entity.origin
        else {
            anyhow::bail!("missing registry version for {instance}");
        };
        let doc = entity
            .content
            .ok_or_else(|| anyhow::anyhow!("missing content for {instance}"))?;
        anyhow::ensure!(
            doc["rego"].as_str() == Some(rego),
            "candidate content changed before pinning"
        );
        let entrypoint = doc["entrypoint"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing entrypoint"))?;
        manifest[contract] = json!({"instance": instance, "sha256": pbac::policy_digest(entrypoint, rego),
            "snapshot":{"entrypoint":entrypoint,"rego":rego,"resource_version":resource_version}});
        let tmp = tempfile::NamedTempFile::new_in(self.manifest_dir.path())?;
        serde_json::to_writer(tmp.as_file(), &manifest)?;
        tmp.persist(path)?;
        Ok(())
    }

    /// Stops the background tasks and waits for them.
    ///
    /// # Errors
    ///
    /// A task failed.
    pub async fn shutdown(mut self) -> anyhow::Result<()> {
        self.cancel.cancel();
        for task in std::mem::take(&mut self.tasks) {
            task.await??;
        }
        Ok(())
    }
}

/// Boots the gears; `with_models: false` leaves a contract's facts without
/// a provider, to show startup refusing a wiring gap.
///
/// # Errors
///
/// Any gear's lifecycle error.
pub async fn boot(config: MapConfig, store: Store, with_models: bool) -> anyhow::Result<Harness> {
    boot_with(config, store, with_models, |_| {}).await
}

/// [`boot`], with `tamper` applied to a mock registry after it is seeded
/// (e.g. to make its contract disagree with the linked SDK).
///
/// # Errors
///
/// Any gear's lifecycle error.
pub async fn boot_with(
    mut config: MapConfig,
    store: Store,
    with_models: bool,
    tamper: impl FnOnce(&MockTypesRegistry),
) -> anyhow::Result<Harness> {
    let manifest_dir = tempfile::tempdir()?;
    let path = manifest_dir.path().join("manifest.json");
    std::fs::write(&path, include_bytes!("../manifest.json"))?;
    config
        .0
        .entry("pbac-runtime".into())
        .or_insert_with(|| json!({"config":{}}))["config"]["manifest"] = json!(path);
    let hub = Arc::new(ClientHub::new());
    let config: Arc<dyn ConfigProvider> = Arc::new(config);
    let cancel = CancellationToken::new();
    let ctx = |name: &str| {
        GearCtx::new(
            name,
            Uuid::new_v4(),
            Arc::clone(&config),
            Arc::clone(&hub),
            cancel.child_token(),
        )
    };

    // System gear first: the policy store, seeded with every linked GTS
    // declaration (base type, contracts, default implementations).
    let mut mock_registry = None;
    let registry_gear = match store {
        Store::Registry => {
            let dsn = format!(
                "sqlite:file:pbac-{}?mode=memory&cache=shared",
                Uuid::new_v4()
            );
            let db = toolkit_db::connect_db(
                &dsn,
                toolkit_db::ConnectOpts {
                    max_conns: Some(4),
                    min_conns: Some(1),
                    ..toolkit_db::ConnectOpts::default()
                },
            )
            .await?;
            let registry = Arc::new(TypesRegistryGear::default());
            toolkit_db::migration_runner::run_migrations_for_gear(
                &db,
                "types-registry",
                registry.migrations(),
            )
            .await?;
            registry
                .init(&ctx("types-registry").with_db(toolkit_db::DBProvider::new(db)))
                .await?;
            Some(registry)
        }
        Store::Mock | Store::EmptyMock => {
            let mock = Arc::new(MockTypesRegistry::new());
            if store == Store::Mock {
                mock.seed_inventory();
            } else {
                // Every type (facts, contracts), no implementation.
                for entry in toolkit_gts::inventory::iter::<toolkit_gts::InventoryTypeSchema> {
                    mock.seed(entry.type_id, serde_json::from_str(&(entry.schema_fn)())?);
                }
            }
            tamper(&mock);
            mock.install(&hub);
            mock_registry = Some(mock);
            None
        }
    };

    let runtime = Arc::new(PbacRuntimeGear::default());
    runtime.init(&ctx("pbac-runtime")).await?;
    AccountsGear::default().init(&ctx("accounts")).await?;
    if with_models {
        ModelsGear.init(&ctx("models")).await?;
    }
    ChatGear.init(&ctx("chat")).await?;
    runtime.post_init(&ctx("pbac-runtime")).await?;
    ChatGear.post_init(&ctx("chat")).await?;

    let mut tasks = Vec::new();
    if store == Store::Registry {
        tasks.push(tokio::spawn(
            Arc::clone(&runtime).serve(cancel.child_token()),
        ));
    }

    Ok(Harness {
        pdp: hub.get::<PolicyRuntime>()?,
        sync: hub.get::<PolicySync>()?,
        changes: hub.get::<PolicyChanges>()?,
        registry: hub.get::<dyn PlatformTypesRegistryApi>()?,
        accounts: hub.get::<dyn AccountsClientV1>()?,
        chat: hub.get::<dyn ChatClientV1>()?,
        mock: mock_registry,
        manifest_dir,
        cancel,
        tasks,
        _registry_gear: registry_gear,
    })
}

/// An authenticated user of `tenant`.
///
/// # Errors
///
/// Never in practice: both required fields are set.
pub fn subject(user: UserId, tenant: TenantId) -> anyhow::Result<SecurityContext> {
    Ok(SecurityContext::builder()
        .subject_id(user.0)
        .subject_tenant_id(tenant.0)
        .subject_type("user")
        .build()?)
}

/// A fresh read that includes the document and its store version.
fn full_read() -> ReadOptions {
    ReadOptions::new()
        .with_fresh(true)
        .with_projection(Projection::Select(FieldSelection::with(&[
            EntityField::Content,
            EntityField::Origin,
        ])))
}

fn publisher() -> anyhow::Result<PublisherContext> {
    Ok(PublisherContext {
        name: "pbac-demo".to_owned(),
        version: env!("CARGO_PKG_VERSION").parse()?,
    })
}

/// Why the registry refused to admit an instance.
#[derive(Debug, thiserror::Error)]
pub enum PublishError {
    /// Admission refused the document (schema, ownership, ...).
    #[error("refused by types-registry: {reason}: {message}")]
    Refused {
        /// Registry reason code, e.g. `invalid_value`.
        reason: String,
        /// Registry message.
        message: String,
    },
    /// Anything else.
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Creates the immutable candidate `id` with `document` and waits until
/// types-registry has admitted it. This is what a policy author or a
/// control plane does.
///
/// # Errors
///
/// [`PublishError::Refused`] with the registry's reason when admission
/// refuses the document.
pub async fn publish(
    registry: &dyn PlatformTypesRegistryApi,
    id: &str,
    document: Value,
) -> Result<(), PublishError> {
    let gts_id = GtsId::try_new(id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let ctx = PlatformSecurityContext::outbound_marker();
    let request = RegisterEntitiesRequest {
        items: vec![RegisterItem {
            gts_id,
            content: document.clone(),
            expected_resource_version: None,
            skip_compatibility_check: false,
        }],
        dry_run: false,
        publisher: publisher()?,
    };
    let operation = registry
        .register_entities(&ctx, IdempotencyKey::generate(), request)
        .await
        .map_err(anyhow::Error::from)?;
    let Operation::Registration(done) =
        wait_for_operation(registry, &ctx, Operation::Registration(operation)).await?
    else {
        return Err(anyhow::anyhow!("unexpected operation kind").into());
    };
    match done.items.first().map(|item| &item.outcome) {
        Some(RegistrationOutcome::Succeeded { .. } | RegistrationOutcome::Unchanged { .. }) => {
            Ok(())
        }
        Some(RegistrationOutcome::Failed { error }) => {
            // An identical retry is safe even if the first acknowledgment was lost.
            if read_instance(registry, id)
                .await
                .is_ok_and(|current| current == document)
            {
                return Ok(());
            }
            let failure = AdmissionFailure::from_canonical(error)
                .ok_or_else(|| anyhow::anyhow!("{error}"))?;
            Err(PublishError::Refused {
                reason: failure.reason.to_string(),
                message: failure.message,
            })
        }
        _ => Err(anyhow::anyhow!("incomplete registration for {id}").into()),
    }
}

async fn wait_for_operation(
    registry: &dyn PlatformTypesRegistryApi,
    ctx: &PlatformSecurityContext,
    mut operation: Operation,
) -> anyhow::Result<Operation> {
    tokio::time::timeout(Duration::from_secs(5), async {
        while operation.status() != OperationStatus::Completed {
            tokio::time::sleep(Duration::from_millis(10)).await;
            operation = registry
                .get_operation(ctx, operation.operation_id())
                .await?;
        }
        Ok(operation)
    })
    .await?
}

/// The current content and store version of type `id`.
///
/// # Errors
///
/// The type cannot be read.
pub async fn read_type(
    registry: &dyn PlatformTypesRegistryApi,
    id: &str,
) -> anyhow::Result<(Value, u64)> {
    let type_id = gts::gts::GtsTypeId::try_new(id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let entity = registry
        .get_type_schema(
            &PlatformSecurityContext::outbound_marker(),
            &type_id,
            full_read(),
        )
        .await?;
    let Some(types_registry_sdk::Origin::Managed {
        resource_version, ..
    }) = entity.origin
    else {
        anyhow::bail!("type {id} is not managed");
    };
    let content = entity
        .content
        .ok_or_else(|| anyhow::anyhow!("type {id} has no content"))?;
    Ok((content, resource_version))
}

/// Publishes `content` as the next revision of the existing entity `id`
/// (what a fact owner's new release does) and waits for admission. Returns
/// the new store version.
///
/// # Errors
///
/// [`PublishError::Refused`] when admission refuses the revision, e.g. as
/// not backward compatible.
pub async fn revise(
    registry: &dyn PlatformTypesRegistryApi,
    id: &str,
    content: Value,
) -> Result<u64, PublishError> {
    let (_, version) = read_type(registry, id).await?;
    let ctx = PlatformSecurityContext::outbound_marker();
    let request = RegisterEntitiesRequest {
        items: vec![RegisterItem {
            gts_id: GtsId::try_new(id).map_err(|e| anyhow::anyhow!("{e}"))?,
            content,
            expected_resource_version: Some(version),
            skip_compatibility_check: false,
        }],
        dry_run: false,
        publisher: publisher()?,
    };
    let operation = registry
        .register_entities(&ctx, IdempotencyKey::generate(), request)
        .await
        .map_err(anyhow::Error::from)?;
    let Operation::Registration(done) =
        wait_for_operation(registry, &ctx, Operation::Registration(operation)).await?
    else {
        return Err(anyhow::anyhow!("unexpected operation kind").into());
    };
    match done.items.first().map(|item| &item.outcome) {
        Some(RegistrationOutcome::Succeeded { resource_version }) => Ok(*resource_version),
        Some(RegistrationOutcome::Failed { error }) => Err(refusal(error)),
        _ => Err(anyhow::anyhow!("incomplete registration for {id}").into()),
    }
}

fn refusal(error: &toolkit_canonical_errors::CanonicalError) -> PublishError {
    AdmissionFailure::from_canonical(error).map_or_else(
        || PublishError::Other(anyhow::anyhow!("{error}")),
        |failure| PublishError::Refused {
            reason: failure.reason.to_string(),
            message: failure.message,
        },
    )
}

/// Asks types-registry whether type `id` could be deleted, without deleting
/// it (`dry_run`). `Ok(())` means it could.
///
/// # Errors
///
/// [`PublishError::Refused`] with the registry's reason, e.g. a type other
/// types still reference.
pub async fn delete_dry_run(
    registry: &dyn PlatformTypesRegistryApi,
    id: &str,
) -> Result<(), PublishError> {
    let (_, version) = read_type(registry, id).await?;
    let ctx = PlatformSecurityContext::outbound_marker();
    let operation = registry
        .delete_entities(
            &ctx,
            IdempotencyKey::generate(),
            DeleteEntitiesRequest {
                items: vec![DeleteItem {
                    key: EntityKey::GtsId(GtsId::try_new(id).map_err(|e| anyhow::anyhow!("{e}"))?),
                    expected_resource_version: version,
                }],
                dry_run: true,
                publisher: publisher()?,
            },
        )
        .await
        .map_err(anyhow::Error::from)?;
    let Operation::Deletion(done) =
        wait_for_operation(registry, &ctx, Operation::Deletion(operation)).await?
    else {
        return Err(anyhow::anyhow!("unexpected operation kind").into());
    };
    match done.items.first().map(|item| &item.outcome) {
        Some(DeletionOutcome::Failed { error }) => Err(refusal(error)),
        Some(_) => Ok(()),
        None => Err(anyhow::anyhow!("dry run of {id} did not complete").into()),
    }
}

/// The stored document of instance `id`.
///
/// # Errors
///
/// The instance cannot be read.
pub async fn read_instance(
    registry: &dyn PlatformTypesRegistryApi,
    id: &str,
) -> anyhow::Result<Value> {
    let id = GtsInstanceId::try_new(id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let instance = registry
        .get_instance(
            &PlatformSecurityContext::outbound_marker(),
            &id,
            full_read(),
        )
        .await?;
    instance
        .content
        .ok_or_else(|| anyhow::anyhow!("instance {id} has no content"))
}

/// Deletes instance `id` and waits until the deletion is committed.
///
/// # Errors
///
/// The instance cannot be read or deleted.
pub async fn delete_instance(
    registry: &dyn PlatformTypesRegistryApi,
    id: &str,
) -> anyhow::Result<()> {
    let ctx = PlatformSecurityContext::outbound_marker();
    let instance_id = GtsInstanceId::try_new(id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let instance = registry
        .get_instance(&ctx, &instance_id, full_read())
        .await?;
    let Some(types_registry_sdk::Origin::Managed {
        resource_version, ..
    }) = instance.origin
    else {
        anyhow::bail!("instance {id} is not managed");
    };
    let gts_id = GtsId::try_new(id).map_err(|e| anyhow::anyhow!("{e}"))?;
    let operation = Operation::Deletion(
        registry
            .delete_entities(
                &ctx,
                IdempotencyKey::generate(),
                DeleteEntitiesRequest {
                    items: vec![DeleteItem {
                        key: EntityKey::GtsId(gts_id),
                        expected_resource_version: resource_version,
                    }],
                    dry_run: false,
                    publisher: publisher()?,
                },
            )
            .await?,
    );
    let operation = wait_for_operation(registry, &ctx, operation).await?;
    let Operation::Deletion(deletion) = operation else {
        anyhow::bail!("unexpected operation kind");
    };
    match deletion.items.first().map(|item| &item.outcome) {
        Some(DeletionOutcome::Succeeded { .. }) => Ok(()),
        Some(DeletionOutcome::Failed { error }) => {
            Err(anyhow::anyhow!("deletion refused: {error}"))
        }
        _ => Err(anyhow::anyhow!("deletion of {id} did not complete")),
    }
}

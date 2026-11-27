//! Boots types-registry and the four demo gears in-process (no HTTP, an
//! in-memory `SQLite` for the registry) and walks through the scenario.
//!
//! The gears are driven in the order `HostRuntime` uses. `HostRuntime`
//! itself is not used because types-registry declares the `rest`
//! capability, which would require a REST host gear.

#![forbid(unsafe_code)]

use std::time::Duration;

use pbac_demo::harness::{Harness, Store, demo_config};
use pbac_demo::scenario;
use tracing_subscriber::EnvFilter;

const PROVIDER_LATENCY_MS: u64 = 20;
const EVENT_DELAY: Duration = Duration::from_millis(300);
const RECONCILE_MS: u64 = 1_000;
const BENCH_ITERATIONS: usize = 10_000;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--contracts") {
        // The fact and contract types this binary links, as types-registry
        // receives them.
        let catalog = pbac::gts::linked_catalog()?;
        let mut documents = serde_json::Map::new();
        for entry in toolkit_gts::inventory::iter::<toolkit_gts::InventoryTypeSchema> {
            if catalog.facts.contains_key(entry.type_id)
                || catalog.contracts.contains_key(entry.type_id)
            {
                documents.insert(
                    entry.type_id.to_owned(),
                    serde_json::from_str(&(entry.schema_fn)())?,
                );
            }
        }
        println!("{}", serde_json::to_string_pretty(&documents)?);
        return Ok(());
    }
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("warn,pbac_runtime=info,models=info")),
        )
        .with_target(false)
        .init();

    let event_delay_ms = u64::try_from(EVENT_DELAY.as_millis())?;
    let harness = Harness::boot(
        demo_config(PROVIDER_LATENCY_MS, event_delay_ms, RECONCILE_MS),
        Store::Registry,
    )
    .await?;
    println!("gears up: types-registry, pbac-runtime, accounts, models, chat");
    for active in harness.pdp.active() {
        println!(
            "  {} -> {}@v{}",
            active.contract, active.implementation, active.version
        );
    }

    scenario::run(&harness, EVENT_DELAY).await?;
    scenario::bench(&harness, BENCH_ITERATIONS).await?;
    println!("\nfact cache:\n{}", harness.pdp.stats());
    harness.shutdown().await
}

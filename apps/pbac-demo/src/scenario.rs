//! The walkthrough printed by `cargo run -p pbac-demo`.

use std::future::IntoFuture;
use std::time::{Duration, Instant};

use accounts::seed::{ALICE, BOB, CAROL, TENANT_ACME};
use accounts_sdk::{OpenSession, Role};
use chat_sdk::SendMessage;
use models::seed::{LITE, PRO};
use models_sdk::{USE_MODEL_DEFAULT, UseModel, UseModelDecision};
use pbac::{CheckOptions, Consistency, FactSource, PdpError, Policy, Verdict};
use pbac_runtime::PolicyChange;
use serde_json::{Value, json};

use crate::harness::{Harness, PublishError, delete_instance, publish, read_instance, subject};

/// Implementation ids used by the demo. Like every GTS id here, they are
/// examples.
pub const STRICT_IMPL: &str =
    "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.pbac_demo._.strict.v1";
/// An implementation that reads a fact the contract does not declare.
pub const BILLING_IMPL: &str =
    "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.pbac_demo._.billing.v1";
/// An implementation document with a field the schema does not allow.
pub const MALFORMED_IMPL: &str =
    "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.pbac_demo._.malformed.v1";
/// Stand-in for the topic types-registry events would come on (an example).
pub const REGISTRY_TOPIC: &str = "gts.cf.core.events.topic.v1~cf.types_registry._.entities.v1";

/// `models.use_model` that caps every grant at `cap` tokens.
#[must_use]
pub fn capped_use_model(cap: u32) -> String {
    include_str!("../../../gears/models/models-sdk/policies/use_model.rego").replace(
        "input.facts.model.max_output_tokens])",
        &format!("input.facts.model.max_output_tokens, {cap}])"),
    )
}

/// Reads a fact the `UseModel` contract does not declare.
pub const UNDECLARED_FACT_REGO: &str = r#"package models.use_model

import rego.v1

decision := {"allow": input.facts.billing.paid}
"#;

/// A new implementation document based on `template` (an existing
/// instance's document): same contract fields, new id, Rego and priority.
#[must_use]
pub fn implementation(template: &Value, id: &str, rego: &str, priority: i32) -> Value {
    let mut document = template.clone();
    document["id"] = json!(id);
    document["rego"] = json!(rego);
    document["priority"] = json!(priority);
    document
}

/// Polls `condition` every 20ms for up to 5s.
///
/// # Errors
///
/// The condition did not hold in time.
pub async fn wait_until(what: &str, condition: impl Fn() -> bool) -> anyhow::Result<()> {
    for _ in 0..250 {
        if condition() {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    anyhow::bail!("timed out waiting for: {what}")
}

/// The implementation `contract` currently enforces.
#[must_use]
pub fn active_impl(h: &Harness, contract: &str) -> Option<(String, u64)> {
    h.pdp
        .active()
        .into_iter()
        .find(|a| a.contract == contract)
        .map(|a| (a.implementation, a.version))
}

fn short(id: &str) -> &str {
    id.rsplit('~').next().unwrap_or(id)
}

fn section(n: u8, title: &str) {
    println!("\n== {n}. {title} ==");
}

fn decision(verdict: &Verdict<UseModelDecision>) -> String {
    let d = &verdict.decision;
    if d.allow {
        format!(
            "ALLOW (max_output_tokens={})",
            d.max_output_tokens.unwrap_or(0)
        )
    } else {
        format!("DENY [{}]", d.reasons.join(", "))
    }
}

/// Walks through every step. `event_delay` must match the accounts config.
///
/// # Errors
///
/// Any unexpected failure of a step.
pub async fn run(h: &Harness, event_delay: Duration) -> anyhow::Result<()> {
    cold_then_warm(h).await?;
    hot_path_through_chat(h).await?;
    single_flight(h).await?;
    push_and_token(h, event_delay).await?;
    live_fact(h).await?;
    caller_tightening(h).await?;
    implementation_lifecycle(h).await?;
    Ok(())
}

async fn cold_then_warm(h: &Harness) -> anyhow::Result<()> {
    section(1, "A cold call fetches; a warm .local() call does not");
    let alice = subject(ALICE, TENANT_ACME)?;
    let req = UseModel {
        model_id: PRO.into(),
        requested_tokens: 2_000,
    };
    let v = h.pdp.evaluate(&alice, &req).await?;
    println!(
        "evaluate(alice, use {PRO}).await   -> {}\n{}",
        decision(&v),
        v.evidence
    );
    let v = h.pdp.evaluate(&alice, &req).local()?;
    println!(
        "evaluate(alice, use {PRO}).local() -> {}\n{}",
        decision(&v),
        v.evidence
    );
    Ok(())
}

async fn hot_path_through_chat(h: &Harness) -> anyhow::Result<()> {
    section(2, "Hot path inside a domain call: chat.send_message x1000");
    let alice = subject(ALICE, TENANT_ACME)?;
    let session = h.chat.open_session(&alice).await?;
    let before = h.pdp.stats().provider_calls();
    let started = Instant::now();
    for i in 0..1_000 {
        h.chat
            .send_message(
                &alice,
                SendMessage {
                    session,
                    model: LITE.into(),
                    prompt: format!("message {i}"),
                    max_tokens: 256,
                },
            )
            .await?;
    }
    println!(
        "1000 messages in {}ms; provider calls: {}",
        started.elapsed().as_millis(),
        h.pdp.stats().provider_calls().saturating_sub(before)
    );
    Ok(())
}

async fn single_flight(h: &Harness) -> anyhow::Result<()> {
    section(
        3,
        "Single-flight: 1000 concurrent cold checks, one provider call",
    );
    let carol = subject(CAROL, TENANT_ACME)?;
    let req = UseModel {
        model_id: LITE.into(),
        requested_tokens: 100,
    };
    let before = h.pdp.stats().fact("accounts.user_profile");
    let results =
        futures::future::join_all((0..1_000).map(|_| h.pdp.evaluate(&carol, &req).into_future()))
            .await;
    let (mut fetched, mut joined) = (0, 0);
    for result in results {
        let verdict = result?;
        match verdict
            .evidence
            .facts
            .iter()
            .find(|f| f.alias == "user")
            .map(|f| f.source)
        {
            Some(FactSource::Fetch) => fetched += 1,
            Some(FactSource::Join) => joined += 1,
            Some(FactSource::Cache | FactSource::Push) | None => {}
        }
    }
    let after = h.pdp.stats().fact("accounts.user_profile");
    println!(
        "accounts.user_profile provider calls: {} (fetched by {fetched} check, joined by {joined})",
        after.provider_calls.saturating_sub(before.provider_calls)
    );
    let contexts = accounts::seed::load_users()
        .map(|user| subject(user, TENANT_ACME))
        .collect::<Result<Vec<_>, _>>()?;
    let started = Instant::now();
    let before = h.pdp.stats().fact("accounts.user_profile");
    futures::future::try_join_all(
        contexts
            .iter()
            .map(|ctx| h.pdp.check(ctx, &req).into_future()),
    )
    .await?;
    let after = h.pdp.stats().fact("accounts.user_profile");
    println!(
        "{} distinct cold users: {}us, {} provider calls for {} keys",
        contexts.len(),
        started.elapsed().as_micros(),
        after.provider_calls - before.provider_calls,
        after.provider_keys - before.provider_keys
    );
    Ok(())
}

async fn push_and_token(h: &Harness, event_delay: Duration) -> anyhow::Result<()> {
    section(4, "A role change: event push vs read-your-writes token");
    let alice = subject(ALICE, TENANT_ACME)?;
    let req = UseModel {
        model_id: PRO.into(),
        requested_tokens: 500,
    };
    let settle = event_delay + Duration::from_millis(50);

    let token = h
        .accounts
        .revoke_role(
            &subject(accounts::seed::ADMIN, TENANT_ACME)?,
            ALICE,
            Role::Developer,
        )
        .await?;
    println!(
        "revoke_role(alice, developer) -> token {token}; the change event takes {}ms to arrive",
        event_delay.as_millis()
    );
    let v = h.pdp.evaluate(&alice, &req).local()?;
    println!(
        "  .local() at once           -> {}   <- stale: event in flight",
        decision(&v)
    );
    tokio::time::sleep(settle).await;
    let v = h.pdp.evaluate(&alice, &req).await?;
    println!(
        "  .await after the event   -> {}   <- invalidated and re-read\n{}",
        decision(&v),
        v.evidence
    );

    let token = h
        .accounts
        .grant_role(
            &subject(accounts::seed::ADMIN, TENANT_ACME)?,
            ALICE,
            Role::Developer,
        )
        .await?;
    println!("grant_role(alice, developer) -> token {token}");
    let v = h.pdp.evaluate(&alice, &req).local()?;
    println!(
        "  .local() at once                 -> {}   <- stale again",
        decision(&v)
    );
    let v = h.pdp.evaluate(&alice, &req).at_least(&token).await?;
    println!(
        "  .at_least(token).await at once   -> {}   <- reads its own write\n{}",
        decision(&v),
        v.evidence
    );
    tokio::time::sleep(settle).await;
    Ok(())
}

async fn live_fact(h: &Harness) -> anyhow::Result<()> {
    section(5, "A strong fact is read live on every check");
    let bob = subject(BOB, TENANT_ACME)?;
    let before = h.pdp.stats().fact("accounts.user_lockout").provider_calls;

    h.chat.open_session(&bob).await?;
    println!("open_session(bob)             -> ok");
    h.accounts
        .set_locked(&subject(accounts::seed::ADMIN, TENANT_ACME)?, BOB, true)
        .await?;
    match h.chat.open_session(&bob).await {
        Ok(_) => println!("open_session(bob) after lock -> ok (UNEXPECTED)"),
        Err(err) => println!("open_session(bob) after lock -> {err}"),
    }
    let v = h.pdp.evaluate(&bob, &OpenSession).await?;
    println!(
        "evaluate(bob, open_session)   -> allow={} [{}]\n{}",
        v.decision.allow,
        v.decision.reasons.join(", "),
        v.evidence
    );
    h.accounts
        .set_locked(&subject(accounts::seed::ADMIN, TENANT_ACME)?, BOB, false)
        .await?;
    println!(
        "accounts.user_lockout provider calls: {} (one per check, never cached)",
        h.pdp
            .stats()
            .fact("accounts.user_lockout")
            .provider_calls
            .saturating_sub(before)
    );
    println!(
        "check(&bob, &OpenSession).local() does not compile: OpenSession is not `local` \
         (libs/pbac/tests/ui/local_needs_local_policy.rs)"
    );
    Ok(())
}

async fn caller_tightening(h: &Harness) -> anyhow::Result<()> {
    section(6, "Callers may tighten freshness, never loosen it");
    let alice = subject(ALICE, TENANT_ACME)?;
    let req = UseModel {
        model_id: LITE.into(),
        requested_tokens: 100,
    };
    let one_ms = Consistency::BoundedStaleness(Duration::from_millis(1));
    tokio::time::sleep(Duration::from_millis(5)).await;

    match h
        .pdp
        .evaluate(&alice, &req)
        .with_options(&CheckOptions::new().consistency(one_ms))
        .local()
    {
        Ok(v) => println!(
            ".consistency(max_age=1ms).local() -> {} (UNEXPECTED)",
            decision(&v)
        ),
        Err(PdpError::NotLocallySatisfiable(miss)) => {
            println!(".consistency(max_age=1ms).local() -> {miss}");
        }
        Err(err) => return Err(err.into()),
    }
    let v = h.pdp.evaluate(&alice, &req).consistency(one_ms).await?;
    println!(
        ".consistency(max_age=1ms).await -> {}\n{}",
        decision(&v),
        v.evidence
    );

    let loose =
        CheckOptions::new().consistency(Consistency::BoundedStaleness(Duration::from_secs(3_600)));
    let v = h.pdp.evaluate(&alice, &req).with_options(&loose).local()?;
    println!(
        "asking for max_age=1h keeps the providers' bounds:\n{}",
        v.evidence
    );
    Ok(())
}

async fn implementation_lifecycle(h: &Harness) -> anyhow::Result<()> {
    section(
        7,
        "Policy implementations are GTS instances in types-registry",
    );
    let contract = UseModel::CONTRACT;
    let alice = subject(ALICE, TENANT_ACME)?;
    let req = UseModel {
        model_id: PRO.into(),
        requested_tokens: 2_000,
    };
    let current = || active_impl(h, contract).unwrap_or_default();
    let (impl_id, version) = current();
    println!(
        "contract {}: active {}@v{version}",
        short_contract(contract),
        short(&impl_id)
    );

    let template = read_instance(&*h.registry, USE_MODEL_DEFAULT).await?;

    // b. A document that breaks the contract's schema never gets in.
    let mut malformed = implementation(&template, MALFORMED_IMPL, &capped_use_model(1), 99);
    malformed["owner"] = json!("nobody");
    match publish(&*h.registry, MALFORMED_IMPL, malformed).await {
        Err(PublishError::Refused { reason, .. }) => {
            println!("unknown field in the document   -> refused by types-registry ({reason})");
        }
        Err(other) => return Err(other.into()),
        Ok(()) => println!("unknown field in the document   -> admitted (UNEXPECTED)"),
    }

    // c. A higher-priority implementation takes over on a change notice.
    publish(
        &*h.registry,
        STRICT_IMPL,
        implementation(&template, STRICT_IMPL, &capped_use_model(256), 10),
    )
    .await?;
    h.pin(contract, STRICT_IMPL, &capped_use_model(256)).await?;
    anyhow::ensure!(
        h.changes
            .notify(PolicyChange::entity(STRICT_IMPL).at(REGISTRY_TOPIC, 0, 1)),
        "policy sync loop is not running"
    );
    wait_until("strict implementation active", || {
        current().0 == STRICT_IMPL
    })
    .await?;
    let v = h.pdp.evaluate(&alice, &req).local()?;
    println!(
        "strict.v1 operator pin + notice  -> active {}; {}",
        short(&current().0),
        decision(&v)
    );

    // d. At-least-once delivery: a redelivered notice changes nothing.
    let notice = PolicyChange::entity(STRICT_IMPL).at(REGISTRY_TOPIC, 0, 5);
    h.sync.handle(&notice).await?;
    let duplicate = h.sync.handle(&notice).await?;
    let unpositioned = h.sync.handle(&PolicyChange::entity(STRICT_IMPL)).await?;
    println!("same notice delivered twice     -> {duplicate}");
    println!("notice without a position       -> {unpositioned}   <- ETag says nothing changed");

    // e. The registry cannot read Rego; the runtime refuses what breaks the contract.
    publish(
        &*h.registry,
        BILLING_IMPL,
        implementation(&template, BILLING_IMPL, UNDECLARED_FACT_REGO, 20),
    )
    .await?;
    let report = h
        .sync
        .handle(&PolicyChange::entity(BILLING_IMPL).at(REGISTRY_TOPIC, 0, 6))
        .await?;
    println!("billing.v1 priority 20          -> admitted by the registry; runtime: {report}");
    for rejection in h.sync.rejected().await {
        println!(
            "    rejected {}@v{}: {}",
            short(&rejection.instance),
            rejection.version,
            rejection.reason
        );
    }
    println!("    still active: {}", short(&current().0));

    // Operator rollback reselects the original pinned bytes.
    h.pin(
        contract,
        USE_MODEL_DEFAULT,
        template["rego"]
            .as_str()
            .ok_or_else(|| anyhow::anyhow!("missing default Rego"))?,
    )
    .await?;
    h.sync.reconcile_fresh().await?;
    delete_instance(&*h.registry, STRICT_IMPL).await?;
    delete_instance(&*h.registry, BILLING_IMPL).await?;
    let v = h.pdp.evaluate(&alice, &req).local()?;
    println!(
        "operator rollback      -> active {}; {}",
        short(&current().0),
        decision(&v)
    );
    println!("sync totals: {}", sync_stats(h));
    Ok(())
}

fn short_contract(contract: &str) -> &str {
    contract
        .trim_end_matches('~')
        .rsplit('~')
        .next()
        .unwrap_or(contract)
}

fn sync_stats(h: &Harness) -> String {
    let s = h.sync.stats();
    format!(
        "reconciles={} refreshes={} notices={} duplicate_notices={}",
        s.reconciles, s.refreshes, s.notices, s.duplicate_notices
    )
}

fn summary(samples: &mut [Duration]) -> String {
    samples.sort_unstable();
    let Some(last) = samples.len().checked_sub(1) else {
        return "no samples".to_owned();
    };
    let at = |pct: usize| samples[(samples.len() * pct).div_euclid(100).min(last)].as_micros();
    format!(
        "p50 {}us  p99 {}us  max {}us",
        at(50),
        at(99),
        samples[last].as_micros()
    )
}

/// Times warm decisions.
///
/// # Errors
///
/// Any failed check.
pub async fn bench(h: &Harness, iterations: usize) -> anyhow::Result<()> {
    section(8, "Latency of a warm decision");
    let alice = subject(ALICE, TENANT_ACME)?;
    let req = UseModel {
        model_id: LITE.into(),
        requested_tokens: 100,
    };
    h.pdp.prefetch(&alice, &req).await?;

    let mut local = Vec::with_capacity(iterations);
    let mut eval = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let started = Instant::now();
        let v = h.pdp.evaluate(&alice, &req).local()?;
        local.push(started.elapsed());
        eval.push(v.evidence.eval_time);
    }
    let mut checked = Vec::with_capacity(iterations);
    for _ in 0..iterations {
        let started = Instant::now();
        let verdict = h.pdp.evaluate(&alice, &req).await?;
        checked.push(started.elapsed());
        anyhow::ensure!(verdict.is_allowed(), "benchmark request was denied");
    }
    println!(".local() x{iterations}:   {}", summary(&mut local));
    println!("  of which Rego eval:  {}", summary(&mut eval));
    println!(".await x{iterations}:    {}", summary(&mut checked));
    if cfg!(debug_assertions) {
        println!("(debug build: run `cargo run --release -p pbac-demo` for real numbers)");
    }
    Ok(())
}

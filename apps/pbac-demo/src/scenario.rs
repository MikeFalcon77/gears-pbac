//! The walkthrough printed by `cargo run -p pbac-demo`.

use std::future::IntoFuture;
use std::time::{Duration, Instant};

use accounts::seed::{ALICE, BOB, CAROL, TENANT_ACME};
use accounts_sdk::{OpenSession, Role};
use chat_sdk::SendMessage;
use models::seed::{LITE, PRO};
use models_sdk::{USE_MODEL_DEFAULT, USE_MODEL_V2_DEFAULT, UseModel, UseModelDecision, UseModelV2};
use pbac::verify::{Catalog, Options};
use pbac::{CheckOptions, Consistency, FactSource, PdpError, Policy, Verdict};
use pbac_runtime::PolicyChange;
use serde_json::{Value, json};

use crate::harness::{
    Harness, PublishError, delete_dry_run, delete_instance, publish, read_instance, read_type,
    revise, subject,
};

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
/// The accounts profile fact, first major.
pub const USER_PROFILE_V1: &str = "gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~";
/// Its second major (`roles` renamed to `role_ids`).
pub const USER_PROFILE_V2: &str = "gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v2~";
/// An implementation reading a misspelled top-level fact field.
pub const TYPO_IMPL: &str =
    "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.pbac_demo._.typo.v1";
/// An implementation reading a misspelled nested fact field.
pub const NESTED_TYPO_IMPL: &str =
    "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.pbac_demo._.nested_typo.v1";
/// A capped implementation of the v2 contract.
pub const STRICT_V2_IMPL: &str =
    "gts.cf.pbac._.policy.v1~cf.models._.use_model.v2~cf.pbac_demo._.strict.v1";
/// Stand-in for the topic types-registry events would come on (an example).
pub const REGISTRY_TOPIC: &str = "gts.cf.core.events.topic.v1~cf.types_registry._.entities.v1";

/// `models.use_model` that caps every grant at `cap` tokens.
#[must_use]
pub fn capped_use_model(cap: u32) -> String {
    include_str!("../../../gears/models/models-sdk/policies/use_model.rego").replace(
        "input.facts.model.limits.max_output_tokens])",
        &format!("input.facts.model.limits.max_output_tokens, {cap}])"),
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
    compatible_fact_revision(h).await?;
    incompatible_fact_revision(h).await?;
    second_major(h).await?;
    typos_never_activate(h).await?;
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
    let live_before = h.pdp.stats().fact("accounts.user_lockout").provider_calls;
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
    let calls = h.pdp.stats().provider_calls().saturating_sub(before);
    let live = h
        .pdp
        .stats()
        .fact("accounts.user_lockout")
        .provider_calls
        .saturating_sub(live_before);
    println!(
        "1000 messages in {}ms; provider calls: {calls} (live lockout guard: {live}, cached facts: {})",
        started.elapsed().as_millis(),
        calls.saturating_sub(live)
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
            first_finding(&rejection.reason)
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

/// The runtime's catalog (from types-registry) plus the active
/// implementations, which is what `pbac-check` reads.
async fn catalog_with_active(h: &Harness) -> anyhow::Result<Catalog> {
    let mut catalog = (*h.pdp.catalog()).clone();
    for active in h.pdp.active() {
        let document = read_instance(&*h.registry, &active.implementation).await?;
        catalog.insert(&active.implementation, &document)?;
    }
    Ok(catalog)
}

fn who(implementations: &std::collections::BTreeSet<String>) -> String {
    if implementations.is_empty() {
        return "nobody".to_owned();
    }
    implementations
        .iter()
        .map(|i| label(i))
        .collect::<Vec<_>>()
        .join(", ")
}

async fn compatible_fact_revision(h: &Harness) -> anyhow::Result<()> {
    section(
        8,
        "accounts adds an optional field: a compatible revision of a fact",
    );
    let (mut document, version) = read_type(&*h.registry, USER_PROFILE_V1).await?;
    document["allOf"][1]["properties"]["display_name"] =
        json!({"type": ["string", "null"], "description": "Shown in UIs."});
    let revised = revise(&*h.registry, USER_PROFILE_V1, document).await?;
    println!(
        "user_profile.v1~ + display_name   -> admitted by types-registry: revision {version} -> {revised}, same id"
    );
    let report = h
        .sync
        .handle(&PolicyChange::entity(USER_PROFILE_V1).at(REGISTRY_TOPIC, 0, 7))
        .await?;
    println!("change notice for the fact type -> runtime: {report}");
    for health in h.sync.health().await {
        println!(
            "    {:<8} {}",
            health.degraded.map_or("ok", |_| "DEGRADED"),
            label(&health.implementation)
        );
    }
    let readers = pbac::verify::readers(
        &catalog_with_active(h).await?,
        USER_PROFILE_V1,
        &Options::default(),
    );
    println!("readers of user_profile.v1~:");
    for (field, implementations) in &readers.fields {
        println!("    {field:<13} <- {}", who(implementations));
    }
    Ok(())
}

async fn incompatible_fact_revision(h: &Harness) -> anyhow::Result<()> {
    section(
        9,
        "Renaming `roles` in place: impact report, then admission refuses",
    );
    let (current, _) = read_type(&*h.registry, USER_PROFILE_V1).await?;
    let mut renamed = current.clone();
    let own = &mut renamed["allOf"][1];
    if let Some(properties) = own["properties"].as_object_mut()
        && let Some(roles) = properties.remove("roles")
    {
        properties.insert("role_ids".to_owned(), roles);
    }
    own["required"] = json!(["tenant_id", "role_ids"]);
    let proposed = own.clone();
    println!("pbac-check impact (in accounts' CI), with the proposed schema:");
    for impact in pbac::verify::impact(
        &catalog_with_active(h).await?,
        USER_PROFILE_V1,
        proposed,
        &Options::default(),
    ) {
        let first = impact.report.errors().next().map(ToString::to_string);
        println!(
            "    {:<6} {:<21} {}",
            if impact.breaks() { "BREAKS" } else { "ok" },
            label(&impact.implementation),
            first.unwrap_or_default()
        );
    }
    match revise(&*h.registry, USER_PROFILE_V1, renamed).await {
        Err(PublishError::Refused { reason, message }) => {
            let detail = message.split(": ").last().unwrap_or(&message);
            println!(
                "publishing it anyway            -> refused by types-registry ({reason}): {detail}"
            );
        }
        Err(other) => return Err(other.into()),
        Ok(_) => println!("publishing it anyway            -> admitted (UNEXPECTED)"),
    }
    Ok(())
}

async fn second_major(h: &Harness) -> anyhow::Result<()> {
    section(
        10,
        "An incompatible change is a new major: user_profile.v2~ next to v1",
    );
    let alice = subject(ALICE, TENANT_ACME)?;
    let (v1, v2) = (
        UseModel {
            model_id: PRO.into(),
            requested_tokens: 2_000,
        },
        UseModelV2 {
            model_id: PRO.into(),
            requested_tokens: 2_000,
        },
    );
    let old = h.pdp.evaluate(&alice, &v1).await?;
    let new = h.pdp.evaluate(&alice, &v2).await?;
    println!(
        "use_model.v1~ (reads user_profile.v1~) -> {}",
        decision(&old)
    );
    println!(
        "use_model.v2~ (reads user_profile.v2~) -> {}",
        decision(&new)
    );
    println!(
        "accounts serves both majors: v1 provider calls {}, v2 provider calls {}",
        h.pdp.stats().fact("accounts.user_profile").provider_calls,
        h.pdp
            .stats()
            .fact("accounts.user_profile.v2")
            .provider_calls
    );

    // The operator switches use_model.v2~ to a new implementation.
    let template = read_instance(&*h.registry, USE_MODEL_V2_DEFAULT).await?;
    let rego = template["rego"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing v2 Rego"))?
        .replace(
            "input.facts.model.limits.max_output_tokens])",
            "input.facts.model.limits.max_output_tokens, 512])",
        );
    publish(
        &*h.registry,
        STRICT_V2_IMPL,
        implementation(&template, STRICT_V2_IMPL, &rego, 0),
    )
    .await?;
    h.pin(UseModelV2::CONTRACT, STRICT_V2_IMPL, &rego).await?;
    h.sync.reconcile_fresh().await?;
    let new = h.pdp.evaluate(&alice, &v2).await?;
    println!(
        "manifest pins use_model.v2~ -> {}: {}",
        short(&active_impl(h, UseModelV2::CONTRACT).unwrap_or_default().0),
        decision(&new)
    );

    match delete_dry_run(&*h.registry, USER_PROFILE_V1).await {
        Err(PublishError::Refused { reason, .. }) => println!(
            "delete user_profile.v1~ (dry run) -> refused ({reason}): use_model.v1~ and open_session.v1~ still $ref it"
        ),
        Err(other) => return Err(other.into()),
        Ok(()) => println!("delete user_profile.v1~ (dry run) -> allowed (UNEXPECTED)"),
    }
    match delete_dry_run(&*h.registry, USER_PROFILE_V2).await {
        Err(PublishError::Refused { reason, .. }) => {
            println!("delete user_profile.v2~ (dry run) -> refused ({reason})");
        }
        Err(other) => return Err(other.into()),
        Ok(()) => println!("delete user_profile.v2~ (dry run) -> allowed (UNEXPECTED)"),
    }
    Ok(())
}

async fn typos_never_activate(h: &Harness) -> anyhow::Result<()> {
    section(11, "A misspelled fact field never activates, at any depth");
    let template = read_instance(&*h.registry, USE_MODEL_DEFAULT).await?;
    let rego = template["rego"]
        .as_str()
        .ok_or_else(|| anyhow::anyhow!("missing default Rego"))?
        .to_owned();
    for (id, from, to, sequence) in [
        (
            TYPO_IMPL,
            "input.facts.user.roles",
            "input.facts.user.rolez",
            8,
        ),
        (
            NESTED_TYPO_IMPL,
            "limits.max_output_tokens",
            "limits.max_output_tokenz",
            9,
        ),
    ] {
        publish(
            &*h.registry,
            id,
            implementation(&template, id, &rego.replace(from, to), 0),
        )
        .await?;
        h.sync
            .handle(&PolicyChange::entity(id).at(REGISTRY_TOPIC, 0, sequence))
            .await?;
        let rejection = h
            .sync
            .rejected()
            .await
            .into_iter()
            .find(|r| r.instance == id)
            .map_or_else(|| "accepted (UNEXPECTED)".to_owned(), |r| r.reason);
        println!(
            "{:<30} -> refused: {}",
            label(id),
            first_finding(&rejection)
        );
        delete_instance(&*h.registry, id).await?;
    }
    println!(
        "still active: {}",
        short(&active_impl(h, UseModel::CONTRACT).unwrap_or_default().0)
    );
    Ok(())
}

/// `use_model/default` for an implementation id.
fn label(implementation: &str) -> String {
    let name = |segment: &str| {
        let parts: Vec<&str> = segment.split('.').collect();
        match parts.as_slice() {
            [_, _, _, name, "v1"] => (*name).to_owned(),
            [_, _, _, name, major] => format!("{name}.{major}"),
            _ => segment.to_owned(),
        }
    };
    let mut parts = implementation.rsplit('~');
    let own = parts.next().map(name).unwrap_or_default();
    let contract = parts.next().map(name).unwrap_or_default();
    format!("{contract}/{own}")
}

/// The first finding of a rejection reason, and how many more there are.
fn first_finding(reason: &str) -> String {
    let body = reason
        .split_once(" is refused: ")
        .map_or(reason, |(_, rest)| rest);
    let mut findings = body.split(" | ");
    let first = findings.next().unwrap_or(body).to_owned();
    match findings.count() {
        0 => first,
        more => format!("{first} (+{more} more)"),
    }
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
    section(12, "Latency of a warm decision");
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

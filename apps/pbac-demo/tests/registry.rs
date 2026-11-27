//! Policy implementations as GTS instances in the real types-registry
//! (in-memory `SQLite`), on a real clock.

#![allow(clippy::unwrap_used)]

use accounts::seed::{ALICE, TENANT_ACME};
use models::seed::PRO;
use models_sdk::{USE_MODEL_DEFAULT, UseModel};
use pbac::Policy;
use pbac_demo::harness::{
    Harness, PublishError, Store, boot, delete_instance, demo_config, publish, read_instance,
    subject,
};
use pbac_demo::scenario::{
    BILLING_IMPL, MALFORMED_IMPL, REGISTRY_TOPIC, STRICT_IMPL, UNDECLARED_FACT_REGO, active_impl,
    capped_use_model, implementation, wait_until,
};
use pbac_runtime::PolicyChange;
use serde_json::{Value, json};

async fn boot_registry(reconcile_ms: u64) -> Harness {
    Harness::boot(demo_config(1, 0, reconcile_ms), Store::Registry)
        .await
        .unwrap()
}

// Simulate out-of-band registry changes by an administrative writer.
async fn replace_in_registry(h: &Harness, id: &str, document: Value) -> bool {
    use types_registry_sdk::{PlatformTypesRegistryApiExt, PublisherContext, ReconcileOptions};
    h.registry
        .reconcile_entities_and_await(
            &toolkit_security::PlatformSecurityContext::outbound_marker(),
            &PublisherContext {
                name: "pbac-demo".into(),
                version: env!("CARGO_PKG_VERSION").parse().unwrap(),
            },
            &[(gts::GtsId::try_new(id).unwrap(), document)],
            &ReconcileOptions::default(),
            &tokio_util::sync::CancellationToken::new(),
        )
        .await
        .is_ok()
}

async fn template(h: &Harness) -> Value {
    read_instance(&*h.registry, USE_MODEL_DEFAULT)
        .await
        .unwrap()
}

fn active(h: &Harness) -> (String, u64) {
    active_impl(h, UseModel::CONTRACT).unwrap()
}

/// `max_output_tokens` granted to Alice for 2000 requested tokens of PRO.
fn granted(h: &Harness) -> Option<u32> {
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let req = UseModel {
        model_id: PRO.into(),
        requested_tokens: 2_000,
    };
    h.pdp
        .evaluate(&alice, &req)
        .local()
        .unwrap()
        .decision
        .max_output_tokens
}

async fn warm(h: &Harness) {
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let req = UseModel {
        model_id: PRO.into(),
        requested_tokens: 2_000,
    };
    h.pdp.prefetch(&alice, &req).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn defaults_are_loaded_from_the_registry_at_startup() {
    let h = boot_registry(3_600_000).await;
    let (implementation, version) = active(&h);
    assert_eq!(implementation, USE_MODEL_DEFAULT);
    assert!(version >= 1);
    warm(&h).await;
    assert_eq!(granted(&h), Some(2_000));
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn chat_caps_a_model_grant_at_the_requested_tokens() {
    let h = boot_registry(3_600_000).await;
    let base = template(&h).await;
    let rego = base["rego"].as_str().unwrap().replace(
        "min([input.resource.properties.requested_tokens, input.facts.model.limits.max_output_tokens])",
        "input.facts.model.limits.max_output_tokens",
    );
    publish(
        &*h.registry,
        STRICT_IMPL,
        implementation(&base, STRICT_IMPL, &rego, 10),
    )
    .await
    .unwrap();
    h.pin(UseModel::CONTRACT, STRICT_IMPL, &rego).await.unwrap();
    h.sync.reconcile_fresh().await.unwrap();
    warm(&h).await;

    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let permit = h
        .pdp
        .check(
            &alice,
            &UseModel {
                model_id: PRO.into(),
                requested_tokens: 10,
            },
        )
        .await
        .unwrap();
    assert!(permit.max_output_tokens.unwrap() > 10);
    let reply = h
        .chat
        .send_message(
            &alice,
            chat_sdk::SendMessage {
                session: h.chat.open_session(&alice).await.unwrap(),
                model: PRO.into(),
                prompt: "hello".into(),
                max_tokens: 10,
            },
        )
        .await
        .unwrap();
    assert_eq!(reply.tokens_granted, 10);
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_instance_is_refused_by_the_registry() {
    let h = boot_registry(3_600_000).await;
    let mut document = implementation(
        &template(&h).await,
        MALFORMED_IMPL,
        &capped_use_model(1),
        99,
    );
    document["owner"] = json!("nobody");
    let err = publish(&*h.registry, MALFORMED_IMPL, document)
        .await
        .unwrap_err();
    assert!(
        matches!(&err, PublishError::Refused { reason, .. } if reason == "invalid_value"),
        "{err}"
    );
    assert_eq!(active(&h).0, USE_MODEL_DEFAULT);
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn operator_pin_takes_over_on_notice() {
    let h = boot_registry(3_600_000).await;
    warm(&h).await;
    let doc = implementation(&template(&h).await, STRICT_IMPL, &capped_use_model(256), 10);
    publish(&*h.registry, STRICT_IMPL, doc).await.unwrap();
    assert_eq!(
        active(&h).0,
        USE_MODEL_DEFAULT,
        "nothing changes before a notice"
    );

    h.sync.refresh(STRICT_IMPL).await.unwrap();
    assert_eq!(active(&h).0, USE_MODEL_DEFAULT);
    h.pin(UseModel::CONTRACT, STRICT_IMPL, &capped_use_model(256))
        .await
        .unwrap();
    assert!(h.changes.notify(PolicyChange::entity(STRICT_IMPL)));
    wait_until("strict active", || active(&h).0 == STRICT_IMPL)
        .await
        .unwrap();
    assert_eq!(granted(&h), Some(256));
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_notice_is_a_noop() {
    let h = boot_registry(3_600_000).await;
    let doc = implementation(&template(&h).await, STRICT_IMPL, &capped_use_model(256), 10);
    publish(&*h.registry, STRICT_IMPL, doc).await.unwrap();

    h.pin(UseModel::CONTRACT, STRICT_IMPL, &capped_use_model(256))
        .await
        .unwrap();
    let notice = PolicyChange::entity(STRICT_IMPL).at(REGISTRY_TOPIC, 0, 41);
    let first = h.sync.handle(&notice).await.unwrap();
    assert_eq!((first.applied, first.activated), (1, 1));

    let again = h.sync.handle(&notice).await.unwrap();
    assert_eq!(again.duplicate, 1, "same position: skipped");

    let unpositioned = h
        .sync
        .handle(&PolicyChange::entity(STRICT_IMPL))
        .await
        .unwrap();
    assert!(
        unpositioned.unchanged >= 1,
        "no position: the ETag says nothing changed"
    );
    assert_eq!(unpositioned.applied, 0);

    let gap = h
        .sync
        .handle(&PolicyChange::entity(STRICT_IMPL).at(REGISTRY_TOPIC, 0, 45))
        .await
        .unwrap();
    assert!(gap.unchanged >= 2, "a gap triggers a full reconcile: {gap}");
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_implementation_is_rejected_and_last_good_version_kept() {
    let h = boot_registry(3_600_000).await;
    warm(&h).await;
    let template = template(&h).await;

    // A new instance that reads an undeclared fact never becomes active.
    let billing = implementation(&template, BILLING_IMPL, UNDECLARED_FACT_REGO, 20);
    publish(&*h.registry, BILLING_IMPL, billing).await.unwrap();
    let report = h.sync.refresh(BILLING_IMPL).await.unwrap();
    assert_eq!(report.rejected, 1);
    assert_eq!(active(&h).0, USE_MODEL_DEFAULT);

    // A bad new version of the active instance leaves the old version active.
    let good = implementation(&template, STRICT_IMPL, &capped_use_model(256), 10);
    publish(&*h.registry, STRICT_IMPL, good).await.unwrap();
    h.pin(UseModel::CONTRACT, STRICT_IMPL, &capped_use_model(256))
        .await
        .unwrap();
    h.sync.refresh(STRICT_IMPL).await.unwrap();
    let (implementation_id, good_version) = active(&h);
    assert_eq!(implementation_id, STRICT_IMPL);

    let broken = implementation(
        &template,
        STRICT_IMPL,
        "package models.use_model\ndecision := {",
        10,
    );
    assert!(
        publish(&*h.registry, STRICT_IMPL, broken.clone())
            .await
            .is_err()
    );
    assert!(replace_in_registry(&h, STRICT_IMPL, broken).await);
    h.sync.refresh(STRICT_IMPL).await.unwrap();
    let admin =
        std::sync::Arc::new(pbac::PolicyAdmin::new(pbac::RuntimeConfig::default()).unwrap());
    let cold = pbac_runtime::PolicySync::new(
        h.registry.clone(),
        admin.clone(),
        std::time::Duration::from_secs(5),
        h.manifest_path(),
    );
    cold.reconcile_fresh().await.unwrap();
    assert_eq!(admin.runtime().active(), h.pdp.active());
    assert_eq!(
        active(&h),
        (STRICT_IMPL.to_owned(), good_version),
        "last good version kept"
    );
    assert_eq!(granted(&h), Some(256));

    let rejected = h.sync.rejected().await;
    let instances: Vec<_> = rejected.iter().map(|r| r.instance.as_str()).collect();
    assert_eq!(instances, [BILLING_IMPL, STRICT_IMPL]);
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn metadata_update_does_not_activate_unpinned_candidate() {
    let h = boot_registry(3_600_000).await;
    let template = template(&h).await;
    let rego = capped_use_model(256);
    publish(
        &*h.registry,
        STRICT_IMPL,
        implementation(&template, STRICT_IMPL, &rego, 10),
    )
    .await
    .unwrap();
    h.sync.refresh(STRICT_IMPL).await.unwrap();
    assert!(
        replace_in_registry(
            &h,
            STRICT_IMPL,
            implementation(&template, STRICT_IMPL, &rego, -5)
        )
        .await
    );
    let report = h.sync.refresh(STRICT_IMPL).await.unwrap();
    assert_eq!(report.applied, 0);
    assert_eq!(
        active(&h).0,
        USE_MODEL_DEFAULT,
        "priority -5 loses to the default"
    );
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn lost_notice_is_caught_by_reconcile() {
    let h = boot_registry(200).await;
    let doc = implementation(&template(&h).await, STRICT_IMPL, &capped_use_model(128), 10);
    publish(&*h.registry, STRICT_IMPL, doc).await.unwrap();
    h.pin(UseModel::CONTRACT, STRICT_IMPL, &capped_use_model(128))
        .await
        .unwrap();
    // No notice at all.
    wait_until("reconcile activates strict", || active(&h).0 == STRICT_IMPL)
        .await
        .unwrap();
    assert!(h.sync.stats().reconciles >= 2);
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_pinned_artifact_requires_explicit_rollback() {
    let h = boot_registry(3_600_000).await;
    warm(&h).await;
    let doc = implementation(&template(&h).await, STRICT_IMPL, &capped_use_model(256), 10);
    publish(&*h.registry, STRICT_IMPL, doc).await.unwrap();
    h.pin(UseModel::CONTRACT, STRICT_IMPL, &capped_use_model(256))
        .await
        .unwrap();
    h.sync.refresh(STRICT_IMPL).await.unwrap();
    assert_eq!(active(&h).0, STRICT_IMPL);

    delete_instance(&*h.registry, STRICT_IMPL).await.unwrap();
    assert!(h.sync.reconcile_fresh().await.is_err());
    assert_eq!(granted(&h), Some(256));
    h.pin(
        UseModel::CONTRACT,
        USE_MODEL_DEFAULT,
        template(&h).await["rego"].as_str().unwrap(),
    )
    .await
    .unwrap();
    assert!(h.changes.notify(PolicyChange::entity(STRICT_IMPL)));
    wait_until("default active again", || active(&h).0 == USE_MODEL_DEFAULT)
        .await
        .unwrap();
    assert_eq!(granted(&h), Some(2_000));
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn contract_without_implementation_fails_startup() {
    let err = boot(demo_config(1, 0, 3_600_000), Store::EmptyMock, true)
        .await
        .err()
        .unwrap();
    let message = err.to_string();
    assert!(
        message.contains("has no active implementation"),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_flood_of_notices_is_absorbed_by_reconciles() {
    // notify() never blocks a publisher; overflow becomes a full reconcile.
    let h = boot_registry(3_600_000).await;
    let before = h.sync.stats().reconciles;
    for _ in 0..5_000 {
        assert!(h.changes.notify(PolicyChange::everything()));
    }
    wait_until("the loop reconciled", || h.sync.stats().reconciles > before)
        .await
        .unwrap();
    assert!(
        h.sync.stats().notices < 5_000,
        "some notices were coalesced"
    );
    assert_eq!(active(&h).0, USE_MODEL_DEFAULT);
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn equal_priorities_do_not_select_a_candidate() {
    let h = boot_registry(3_600_000).await;
    let template = template(&h).await;
    let alpha = "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.pbac_demo._.alpha.v1";
    let zeta = "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.pbac_demo._.zeta.v1";
    for id in [zeta, alpha] {
        publish(
            &*h.registry,
            id,
            implementation(&template, id, &capped_use_model(64), 7),
        )
        .await
        .unwrap();
    }
    h.sync.reconcile_all().await.unwrap();
    assert_eq!(active(&h).0, USE_MODEL_DEFAULT);
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_misspelled_fact_field_is_rejected() {
    let h = boot_registry(3_600_000).await;
    let rego =
        capped_use_model(64).replace("input.facts.model.enabled", "input.facts.model.enbled");
    let doc = implementation(&template(&h).await, STRICT_IMPL, &rego, 10);
    publish(&*h.registry, STRICT_IMPL, doc).await.unwrap();
    let report = h.sync.refresh(STRICT_IMPL).await.unwrap();
    assert_eq!(report.rejected, 1);
    let rejected = h.sync.rejected().await;
    assert!(
        rejected[0].reason.contains("enbled"),
        "{}",
        rejected[0].reason
    );
    assert_eq!(active(&h).0, USE_MODEL_DEFAULT);
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_decision_and_missing_obligation_are_rejected_before_activation() {
    let h = boot_registry(3_600_000).await;
    for (i, rego) in [
        "package test\ndecision := 1",
        "package test\ndecision := {\"allow\": true}",
    ]
    .into_iter()
    .enumerate()
    {
        let id = STRICT_IMPL.replace("strict.", &format!("invalid{i}."));
        let doc = implementation(&template(&h).await, &id, rego, 10);
        publish(&*h.registry, &id, doc).await.unwrap();
        assert_eq!(h.sync.refresh(&id).await.unwrap().rejected, 1);
        assert_eq!(active(&h).0, USE_MODEL_DEFAULT);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_second_pin_prevents_partial_commit() {
    let h = boot_registry(3_600_000).await;
    let before = h.pdp.active();
    let rego = capped_use_model(256);
    publish(
        &*h.registry,
        STRICT_IMPL,
        implementation(&template(&h).await, STRICT_IMPL, &rego, 10),
    )
    .await
    .unwrap();
    h.pin(UseModel::CONTRACT, STRICT_IMPL, &rego).await.unwrap();
    let path = h.manifest_path();
    let mut manifest: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    manifest[accounts_sdk::OpenSession::CONTRACT]["snapshot"]["rego"] = json!("incorrect bytes");
    std::fs::write(path, serde_json::to_vec(&manifest).unwrap()).unwrap();
    assert!(h.sync.reconcile_fresh().await.is_err());
    assert_eq!(h.pdp.active(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicate_manifest_keys_fail_without_changing_active_set() {
    let h = boot_registry(3_600_000).await;
    let before = h.pdp.active();
    let path = h.manifest_path();
    let original: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let key = UseModel::CONTRACT;
    let prefix = format!("{{\"{key}\":{},", original[key]);
    let malformed = original.to_string().replacen('{', &prefix, 1);
    std::fs::write(path, malformed).unwrap();
    assert!(h.sync.reconcile_fresh().await.is_err());
    assert_eq!(h.pdp.active(), before);
}

#[tokio::test(flavor = "multi_thread")]
async fn extra_pin_refuses_update_and_good_manifest_clears_status() {
    let h = boot_registry(3_600_000).await;
    let path = h.manifest_path();
    let original = std::fs::read(&path).unwrap();
    let mut wrong: Value = serde_json::from_slice(&original).unwrap();
    wrong["extra"] = wrong[UseModel::CONTRACT].clone();
    let before = h.pdp.active();
    std::fs::write(&path, serde_json::to_vec(&wrong).unwrap()).unwrap();
    assert!(h.sync.reconcile_fresh().await.is_err());
    assert!(h.sync.last_rejection().is_some());
    assert_eq!(h.pdp.active(), before);
    std::fs::write(&path, original).unwrap();
    h.sync.reconcile_fresh().await.unwrap();
    assert!(h.sync.last_rejection().is_none());
}

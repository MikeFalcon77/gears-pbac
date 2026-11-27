//! Facts as GTS types: what happens to policies when a fact changes.
//! Registry tests use the real types-registry (in-memory `SQLite`, real
//! clock); the `degraded` and mismatch tests use the mock, which accepts
//! anything, to put the runtime in states admission would prevent.

#![allow(clippy::unwrap_used)]

use accounts::seed::{ALICE, TENANT_ACME};
use models::seed::PRO;
use models_sdk::{UseModel, UseModelV2};
use pbac::Policy;
use pbac_demo::harness::{
    Harness, PublishError, Store, boot_with, delete_dry_run, demo_config, read_type, revise,
    subject,
};
use pbac_demo::scenario::{REGISTRY_TOPIC, USER_PROFILE_V1, implementation};
use pbac_runtime::PolicyChange;
use serde_json::{Value, json};

async fn boot_registry() -> Harness {
    Harness::boot(demo_config(1, 0, 3_600_000), Store::Registry)
        .await
        .unwrap()
}

/// The profile fact with `roles` renamed to `role_ids`.
fn renamed(mut document: Value) -> Value {
    let own = &mut document["allOf"][1];
    let roles = own["properties"]
        .as_object_mut()
        .unwrap()
        .remove("roles")
        .unwrap();
    own["properties"]["role_ids"] = roles;
    own["required"] = json!(["tenant_id", "role_ids"]);
    document
}

fn linked_profile() -> Value {
    serde_json::from_str(&pbac::gts::fact_type_schema_text::<accounts_sdk::UserProfile>()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_compatible_revision_keeps_every_implementation() {
    let h = boot_registry().await;
    let (mut document, _) = read_type(&*h.registry, USER_PROFILE_V1).await.unwrap();
    document["allOf"][1]["properties"]["display_name"] = json!({"type": ["string", "null"]});
    assert_eq!(
        revise(&*h.registry, USER_PROFILE_V1, document)
            .await
            .unwrap(),
        2
    );
    let report = h
        .sync
        .handle(&PolicyChange::entity(USER_PROFILE_V1).at(REGISTRY_TOPIC, 0, 1))
        .await
        .unwrap();
    // open_session and use_model.v1 read the profile; use_model.v2 does not.
    assert_eq!((report.reverified, report.degraded), (2, 0));
    assert!(h.sync.health().await.iter().all(|c| c.degraded.is_none()));
    assert!(
        h.pdp.catalog().facts[USER_PROFILE_V1].value["properties"]
            .get("display_name")
            .is_some()
    );
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let req = UseModel {
        model_id: PRO.into(),
        requested_tokens: 100,
    };
    assert!(h.pdp.check(&alice, &req).await.is_ok());
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn admission_refuses_an_incompatible_revision() {
    let h = boot_registry().await;
    let (document, version) = read_type(&*h.registry, USER_PROFILE_V1).await.unwrap();
    match revise(&*h.registry, USER_PROFILE_V1, renamed(document)).await {
        Err(PublishError::Refused { reason, .. }) => {
            assert_eq!(reason, "incompatible_with_baseline");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(
        read_type(&*h.registry, USER_PROFILE_V1).await.unwrap().1,
        version
    );
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn a_referenced_fact_cannot_be_deleted() {
    let h = boot_registry().await;
    match delete_dry_run(&*h.registry, USER_PROFILE_V1).await {
        Err(PublishError::Refused { reason, .. }) => {
            assert_eq!(reason, "has_registered_dependents");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn both_majors_serve_side_by_side() {
    let h = boot_registry().await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let v1 = h
        .pdp
        .check(
            &alice,
            &UseModel {
                model_id: PRO.into(),
                requested_tokens: 300,
            },
        )
        .await
        .unwrap();
    let v2 = h
        .pdp
        .check(
            &alice,
            &UseModelV2 {
                model_id: PRO.into(),
                requested_tokens: 300,
            },
        )
        .await
        .unwrap();
    assert_eq!(v1.max_output_tokens, v2.max_output_tokens);
    let facts: Vec<_> = v2.evidence().facts.iter().map(|f| f.fact.clone()).collect();
    assert!(
        facts.contains(&"accounts.user_profile.v2".to_owned()),
        "{facts:?}"
    );
    assert_eq!(
        h.pdp
            .stats()
            .fact("accounts.user_profile.v2")
            .provider_calls,
        1
    );
    h.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn an_incompatible_schema_degrades_readers_and_decisions_go_on() {
    let h = Harness::boot(demo_config(1, 0, 3_600_000), Store::Mock)
        .await
        .unwrap();
    // Admission would refuse this; the mock does not.
    h.mock
        .as_ref()
        .unwrap()
        .seed(USER_PROFILE_V1, renamed(linked_profile()));
    let report = h
        .sync
        .handle(&PolicyChange::entity(USER_PROFILE_V1))
        .await
        .unwrap();
    assert_eq!((report.reverified, report.degraded), (2, 2));
    let health = h.sync.health().await;
    let degraded: Vec<_> = health
        .iter()
        .filter_map(|c| c.degraded.as_ref().map(|d| (c.contract.as_str(), d)))
        .collect();
    assert_eq!(degraded.len(), 2, "{health:?}");
    assert!(
        degraded
            .iter()
            .all(|(_, d)| d.reason.contains("no field `roles`"))
    );
    assert_eq!(h.sync.stats().degradations, 2);

    // Still enforced: this data still has `roles`, so it is still allowed.
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let req = UseModel {
        model_id: PRO.into(),
        requested_tokens: 100,
    };
    assert!(h.pdp.check(&alice, &req).await.is_ok());

    // Restoring the schema clears the status.
    h.mock
        .as_ref()
        .unwrap()
        .seed(USER_PROFILE_V1, linked_profile());
    let report = h
        .sync
        .handle(&PolicyChange::entity(USER_PROFILE_V1))
        .await
        .unwrap();
    assert_eq!((report.reverified, report.degraded), (2, 0));
    assert!(h.sync.health().await.iter().all(|c| c.degraded.is_none()));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_sdk_out_of_step_with_the_registry_fails_startup() {
    let err = boot_with(demo_config(1, 0, 3_600_000), Store::Mock, true, |mock| {
        let mut contract: Value =
            serde_json::from_str(&pbac::gts::contract_type_schema_text::<UseModel>()).unwrap();
        contract["x-gts-traits"]["local"] = json!(false);
        mock.seed(UseModel::CONTRACT, contract);
    })
    .await
    .err()
    .unwrap();
    let message = err.to_string();
    assert!(
        message.contains("differs from the registry") && message.contains("local"),
        "{message}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_implementation_is_retried_after_the_fact_revision_it_needs() {
    let h = Harness::boot(demo_config(1, 0, 3_600_000), Store::Mock)
        .await
        .unwrap();
    let mock = h.mock.as_ref().unwrap();
    // Reads `display_name` before the fact has it.
    let id = "gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.pbac_demo._.named.v1";
    let template = mock.content(models_sdk::USE_MODEL_DEFAULT).unwrap();
    let rego = format!(
        "{}\nreasons contains \"unnamed\" if not input.facts.user.display_name\n",
        template["rego"].as_str().unwrap()
    );
    mock.seed(id, implementation(&template, id, &rego, 0));
    assert_eq!(
        h.sync
            .handle(&PolicyChange::entity(id))
            .await
            .unwrap()
            .rejected,
        1
    );
    assert!(h.sync.rejected().await[0].reason.contains("display_name"));

    // accounts publishes revision 2 with the field; the candidate gets in.
    let mut profile = linked_profile();
    profile["allOf"][1]["properties"]["display_name"] = json!({"type": ["string", "null"]});
    mock.seed(USER_PROFILE_V1, profile);
    let report = h
        .sync
        .handle(&PolicyChange::entity(USER_PROFILE_V1))
        .await
        .unwrap();
    assert_eq!(report.applied, 1, "{report}");
    assert!(h.sync.rejected().await.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_running_process_keeps_its_schemas_when_the_registry_contract_drifts() {
    let h = Harness::boot(demo_config(1, 0, 3_600_000), Store::Mock)
        .await
        .unwrap();
    let mut contract: Value =
        serde_json::from_str(&pbac::gts::contract_type_schema_text::<UseModel>()).unwrap();
    contract["x-gts-traits"]["local"] = json!(false);
    h.mock.as_ref().unwrap().seed(UseModel::CONTRACT, contract);
    // Sync goes on; the drift is reported and survives a successful select.
    h.sync
        .handle(&PolicyChange::entity(UseModel::CONTRACT))
        .await
        .unwrap();
    h.sync.reconcile_fresh().await.unwrap();
    let mismatch = h.sync.schema_mismatch().unwrap();
    assert!(mismatch.reason.contains("local"), "{}", mismatch.reason);
    assert!(h.sync.last_rejection().is_none());
    assert_eq!(h.sync.stats().schema_mismatches, 2);
    assert!(h.pdp.catalog().contracts[UseModel::CONTRACT].local);
}

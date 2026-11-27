//! Fact behaviour as assertions. Gears are booted by hand (as `HostRuntime`
//! would) against the mock registry on a paused tokio clock, so TTLs can be
//! crossed instantly. Policy implementation lifecycle tests, which need the
//! real registry and a real clock, are in `registry.rs`.

#![allow(clippy::unwrap_used)]

use std::future::IntoFuture;
use std::time::Duration;

use accounts::seed::{ALICE, BOB, CAROL, MALLORY, TENANT_ACME};
use accounts_sdk::{OpenSession, Role};
use chat_sdk::{SendMessage, SessionId};
use models::seed::{LEGACY, LITE, PRO};
use models_sdk::UseModel;
use pbac::{
    CheckOptions, Consistency, FactSource, MissReason, PdpError, Revision, SecurityContext,
};
use pbac_demo::harness::{Harness, Store, demo_config, subject};

const PROVIDER_LATENCY_MS: u64 = 5;

async fn boot(event_delay_ms: u64) -> Harness {
    Harness::boot(
        demo_config(PROVIDER_LATENCY_MS, event_delay_ms, 3_600_000),
        Store::Mock,
    )
    .await
    .unwrap()
}

fn use_model(model: &str, tokens: u32) -> UseModel {
    UseModel {
        model_id: model.into(),
        requested_tokens: tokens,
    }
}

fn message(session: SessionId, model: &str, max_tokens: u32) -> SendMessage {
    SendMessage {
        session,
        model: model.into(),
        prompt: "hi".to_owned(),
        max_tokens,
    }
}

fn source_of(evidence: &pbac::Evidence, alias: &str) -> FactSource {
    evidence
        .facts
        .iter()
        .find(|f| f.alias == alias)
        .unwrap()
        .source
}

#[tokio::test(start_paused = true)]
async fn warm_send_reads_only_lockout() {
    let h = boot(0).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let session = h.chat.open_session(&alice).await.unwrap();

    let before = h.pdp.stats().provider_calls();
    for _ in 0..100 {
        let reply = h
            .chat
            .send_message(&alice, message(session, LITE, 64))
            .await
            .unwrap();

        assert_eq!(reply.tokens_granted, 64);
    }
    assert_eq!(h.pdp.stats().provider_calls(), before + 100);
}

#[tokio::test(start_paused = true)]
async fn decisions_follow_the_facts() {
    let h = boot(0).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let bob = subject(BOB, TENANT_ACME).unwrap();
    // Mallory's token claims Acme; the directory says Globex.
    let mallory = subject(MALLORY, TENANT_ACME).unwrap();

    let v = h
        .pdp
        .evaluate(&alice, &use_model(PRO, 10_000))
        .await
        .unwrap();
    assert_eq!(
        v.decision.max_output_tokens,
        Some(8_192),
        "capped by the model card"
    );

    let v = h.pdp.evaluate(&bob, &use_model(PRO, 10)).await.unwrap();
    assert_eq!(v.decision.reasons, ["role_not_allowed"]);

    let v = h
        .pdp
        .evaluate(&alice, &use_model(LEGACY, 10))
        .await
        .unwrap();
    assert!(v.decision.reasons.contains(&"model_disabled".to_owned()));

    let v = h
        .pdp
        .evaluate(&mallory, &use_model(LITE, 10))
        .await
        .unwrap();
    assert_eq!(v.decision.reasons, ["foreign_tenant"]);

    let err = h
        .pdp
        .evaluate(&SecurityContext::anonymous(), &use_model(LITE, 10))
        .await
        .unwrap_err();
    assert!(matches!(err, PdpError::AnonymousSubject));
}

#[tokio::test(start_paused = true)]
async fn concurrent_cold_checks_share_one_provider_call() {
    let h = boot(0).await;
    let carol = subject(CAROL, TENANT_ACME).unwrap();
    let req = use_model(LITE, 10);

    let results =
        futures::future::join_all((0..1_000).map(|_| h.pdp.evaluate(&carol, &req).into_future()))
            .await;
    assert!(
        results
            .iter()
            .all(|r| r.as_ref().is_ok_and(pbac::Verdict::is_allowed))
    );

    let stats = h.pdp.stats().fact("accounts.user_profile");
    assert_eq!(stats.provider_calls, 1);
    assert_eq!(stats.joins, 999);
}

#[tokio::test(start_paused = true)]
async fn expired_fact_makes_the_hot_path_resolve_once_visibly() {
    let h = boot(0).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let session = h.chat.open_session(&alice).await.unwrap();

    tokio::time::advance(Duration::from_secs(31)).await;

    let miss = h
        .pdp
        .evaluate(&alice, &use_model(LITE, 10))
        .local()
        .unwrap_err();
    let miss = miss.as_miss().unwrap();
    assert_eq!(miss.alias, "user");
    assert!(
        matches!(miss.reason, MissReason::TooOld { max_age, .. } if max_age == Duration::from_secs(30))
    );

    let first = h
        .chat
        .send_message(&alice, message(session, LITE, 10))
        .await
        .unwrap();
    let second = h
        .chat
        .send_message(&alice, message(session, LITE, 10))
        .await
        .unwrap();
    assert_eq!(first.tokens_granted, 10);
    assert_eq!(second.tokens_granted, 10);
}

#[tokio::test(start_paused = true)]
async fn revoked_role_is_pushed_without_waiting_for_the_ttl() {
    let h = boot(0).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let req = use_model(PRO, 10);
    assert!(h.pdp.evaluate(&alice, &req).await.unwrap().is_allowed());

    h.accounts
        .revoke_role(
            &subject(accounts::seed::ADMIN, TENANT_ACME).unwrap(),
            ALICE,
            Role::Developer,
        )
        .await
        .unwrap();

    assert!(h.pdp.evaluate(&alice, &req).local().is_err());
    let v = h.pdp.evaluate(&alice, &req).await.unwrap();
    assert_eq!(v.decision.reasons, ["role_not_allowed"]);
    assert_eq!(source_of(&v.evidence, "user"), FactSource::Fetch);
}

#[tokio::test(start_paused = true)]
async fn token_reads_its_own_write_before_the_event_arrives() {
    // The change event never arrives during the test.
    let h = boot(3_600_000).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let req = use_model(PRO, 10);
    assert!(h.pdp.evaluate(&alice, &req).await.unwrap().is_allowed());

    let token = h
        .accounts
        .revoke_role(
            &subject(accounts::seed::ADMIN, TENANT_ACME).unwrap(),
            ALICE,
            Role::Developer,
        )
        .await
        .unwrap();
    assert_eq!(token.get("accounts"), Some(Revision::new(2)));

    // The window event invalidation alone leaves open.
    assert!(h.pdp.evaluate(&alice, &req).local().unwrap().is_allowed());
    let miss = h
        .pdp
        .evaluate(&alice, &req)
        .with_options(&CheckOptions::new().at_least(&token))
        .local()
        .unwrap_err();
    assert!(matches!(
        miss.as_miss().unwrap().reason,
        MissReason::BelowRevision { .. }
    ));

    let v = h.pdp.evaluate(&alice, &req).at_least(&token).await.unwrap();
    assert_eq!(v.decision.reasons, ["role_not_allowed"]);
    let user = v.evidence.facts.iter().find(|f| f.alias == "user").unwrap();
    assert_eq!(user.source, FactSource::Fetch);
    assert_eq!(user.revision, Revision::new(2));
}

#[tokio::test(start_paused = true)]
async fn strong_fact_is_read_live_on_every_check() {
    let h = boot(0).await;
    let bob = subject(BOB, TENANT_ACME).unwrap();
    let lockout = || h.pdp.stats().fact("accounts.user_lockout").provider_calls;

    h.chat.open_session(&bob).await.unwrap();
    h.chat.open_session(&bob).await.unwrap();
    assert_eq!(lockout(), 2);

    h.accounts
        .set_locked(
            &subject(accounts::seed::ADMIN, TENANT_ACME).unwrap(),
            BOB,
            true,
        )
        .await
        .unwrap();
    assert!(h.chat.open_session(&bob).await.is_err());

    let v = h.pdp.evaluate(&bob, &OpenSession).await.unwrap();
    assert_eq!(v.decision.reasons, ["locked_out"]);
    assert_eq!(source_of(&v.evidence, "lockout"), FactSource::Fetch);
    assert_eq!(lockout(), 4);
}

#[tokio::test(start_paused = true)]
async fn callers_tighten_but_never_loosen() {
    let h = boot(0).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let req = use_model(LITE, 10);
    h.pdp.prefetch(&alice, &req).await.unwrap();
    tokio::time::advance(Duration::from_secs(5)).await;

    let tight =
        CheckOptions::new().consistency(Consistency::BoundedStaleness(Duration::from_secs(1)));
    let err = h
        .pdp
        .evaluate(&alice, &req)
        .with_options(&tight)
        .local()
        .unwrap_err();
    assert!(matches!(
        err.as_miss().unwrap().reason,
        MissReason::TooOld { max_age, .. } if max_age == Duration::from_secs(1)
    ));

    let loose =
        CheckOptions::new().consistency(Consistency::BoundedStaleness(Duration::from_secs(3_600)));
    let v = h
        .pdp
        .evaluate(&alice, &req)
        .with_options(&loose)
        .local()
        .unwrap();
    let user = v.evidence.facts.iter().find(|f| f.alias == "user").unwrap();
    assert_eq!(user.requirement.max_age(), Some(Duration::from_secs(30)));

    tokio::time::advance(Duration::from_secs(30)).await;
    let err = h
        .pdp
        .evaluate(&alice, &req)
        .with_options(&loose)
        .local()
        .unwrap_err();
    assert!(matches!(
        err.as_miss().unwrap().reason,
        MissReason::TooOld { max_age, .. } if max_age == Duration::from_secs(30)
    ));
}

#[tokio::test(start_paused = true)]
async fn a_policy_without_its_fact_provider_refuses_to_start() {
    let err = pbac_demo::harness::boot(
        demo_config(PROVIDER_LATENCY_MS, 0, 3_600_000),
        Store::Mock,
        false,
    )
    .await
    .err()
    .unwrap();
    let message = err.to_string();
    assert!(message.contains("cf.models._.use_model.v1~"), "{message}");
    assert!(message.contains("models.model_card"), "{message}");
}

#[tokio::test(start_paused = true)]
async fn a_token_from_one_users_write_works_for_another_users_check() {
    let h = boot(3_600_000).await;
    let bob = subject(BOB, TENANT_ACME).unwrap();
    let req = use_model(LITE, 10);
    h.pdp.prefetch(&bob, &req).await.unwrap();

    let token = h
        .accounts
        .revoke_role(
            &subject(accounts::seed::ADMIN, TENANT_ACME).unwrap(),
            ALICE,
            Role::Developer,
        )
        .await
        .unwrap();
    // Bob's cached profile predates the token: it must be re-read, and the
    // re-read (at the source's current revision) satisfies it.
    let v = h.pdp.evaluate(&bob, &req).at_least(&token).await.unwrap();
    assert!(v.is_allowed());
    let user = v.evidence.facts.iter().find(|f| f.alias == "user").unwrap();
    assert_eq!(user.source, FactSource::Fetch);
    assert!(user.revision >= token.get("accounts").unwrap());
    // And now a local check with the same token is satisfied from cache.
    assert!(
        h.pdp
            .evaluate(&bob, &req)
            .with_options(&CheckOptions::new().at_least(&token))
            .local()
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn a_failing_registry_changes_nothing() {
    use toolkit_canonical_errors::CanonicalError;
    use types_registry_sdk::testing_platform::{Call, Fault};

    let h = boot(0).await;
    let before = h.pdp.active();
    let mock = h.mock.clone().unwrap();

    mock.inject(Fault::on(Call::BatchGet).fail(CanonicalError::internal("registry down").create()));
    assert!(h.sync.reconcile_all().await.is_err());
    assert_eq!(h.pdp.active(), before);

    mock.inject(Fault::on(Call::List).delay(Duration::from_secs(60)));
    let err = h.sync.reconcile_all().await.unwrap_err();
    assert!(matches!(err, pbac_runtime::SyncError::Timeout(_)), "{err}");
    assert_eq!(h.pdp.active(), before);

    let alice = subject(ALICE, TENANT_ACME).unwrap();
    assert!(
        h.pdp
            .evaluate(&alice, &use_model(LITE, 10))
            .await
            .unwrap()
            .is_allowed()
    );
}

#[tokio::test(start_paused = true)]
async fn a_notice_with_an_invalid_id_does_not_wedge_the_stream() {
    let h = boot(0).await;
    let notice = pbac_runtime::PolicyChange::entity("not a gts id").at("topic", 0, 7);
    let report = h.sync.handle(&notice).await.unwrap();
    assert_eq!(report.duplicate, 0);
    let again = h.sync.handle(&notice).await.unwrap();
    assert_eq!(again.duplicate, 1, "the position was committed");
}

#[tokio::test(start_paused = true)]
async fn with_options_adds_to_earlier_demands() {
    let h = boot(3_600_000).await;
    let bob = subject(BOB, TENANT_ACME).unwrap();
    let req = use_model(LITE, 10);
    h.pdp.prefetch(&bob, &req).await.unwrap();
    let token = h
        .accounts
        .revoke_role(
            &subject(accounts::seed::ADMIN, TENANT_ACME).unwrap(),
            ALICE,
            Role::Developer,
        )
        .await
        .unwrap();

    let v = h
        .pdp
        .evaluate(&bob, &req)
        .at_least(&token)
        .with_options(
            &CheckOptions::new()
                .consistency(Consistency::BoundedStaleness(Duration::from_secs(10))),
        )
        .await
        .unwrap();
    let user = v.evidence.facts.iter().find(|f| f.alias == "user").unwrap();
    assert_eq!(
        user.requirement.min_revision(),
        token.get("accounts"),
        "token kept"
    );
    assert_eq!(user.requirement.max_age(), Some(Duration::from_secs(10)));
}

#[tokio::test(start_paused = true)]
async fn check_enforces_and_evaluate_reports() {
    let h = boot(0).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let bob = subject(BOB, TENANT_ACME).unwrap();
    let carol = subject(CAROL, TENANT_ACME).unwrap();

    // Permitted: the permit dereferences to the typed decision.
    let permit = h.pdp.check(&alice, &use_model(PRO, 10_000)).await.unwrap();
    assert_eq!(permit.max_output_tokens, Some(8_192));
    assert_eq!(
        permit.evidence().provider_waits(),
        1,
        "Alice's profile was cold"
    );

    // Denied: an error that says the policy said no, with its reasons.
    let err = h.pdp.check(&bob, &use_model(PRO, 10)).await.unwrap_err();
    assert!(err.is_denied());
    let pbac::CheckError::Denied(denied) = err else {
        panic!("expected a denial");
    };
    assert_eq!(denied.reasons, ["role_not_allowed"]);

    // The same request through `evaluate`: a value, not an error.
    let verdict = h.pdp.evaluate(&bob, &use_model(PRO, 10)).await.unwrap();
    assert!(!verdict.is_allowed());

    // `.local()` on a cold cache: undecided, with the miss, and no I/O.
    let calls = || h.pdp.stats().provider_calls();
    let before = calls();
    let err = h
        .pdp
        .check(&carol, &use_model(LITE, 10))
        .local()
        .unwrap_err();
    assert!(!err.is_denied());
    assert_eq!(err.as_miss().unwrap().alias, "user");
    assert_eq!(calls(), before);
}

#[tokio::test(start_paused = true)]
async fn check_covers_every_outcome_on_both_terminals() {
    let h = boot(0).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let bob = subject(BOB, TENANT_ACME).unwrap();
    let pro = use_model(PRO, 10);

    // Undecided through `.await`: no decision for an anonymous caller.
    let err = h
        .pdp
        .check(&SecurityContext::anonymous(), &pro)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        pbac::CheckError::Undecided(PdpError::AnonymousSubject)
    ));

    // Denied through `.local()`, once Bob's facts are cached.
    h.pdp.prefetch(&bob, &pro).await.unwrap();
    let err = h.pdp.check(&bob, &pro).local().unwrap_err();
    assert!(err.is_denied());

    // Modifiers on `check`: a 1 ms bound forces a fresh read.
    h.pdp.check(&alice, &pro).await.unwrap();
    tokio::time::advance(Duration::from_millis(5)).await;
    let permit = h
        .pdp
        .check(&alice, &pro)
        .consistency(Consistency::BoundedStaleness(Duration::from_millis(1)))
        .await
        .unwrap();
    assert_eq!(source_of(permit.evidence(), "user"), FactSource::Fetch);
}

#[tokio::test(start_paused = true)]
async fn chat_maps_outcomes_to_canonical_errors() {
    let h = boot(0).await;
    let bob = subject(BOB, TENANT_ACME).unwrap();
    let session = h.chat.open_session(&bob).await.unwrap();

    let denied = h
        .chat
        .send_message(&bob, message(session, PRO, 10))
        .await
        .unwrap_err();
    assert!(
        denied.to_string().starts_with("permission_denied"),
        "{denied}"
    );

    let unknown = h
        .chat
        .send_message(&bob, message(session, "no-such-model", 10))
        .await
        .unwrap_err();
    assert!(unknown.to_string().starts_with("not_found"), "{unknown}");
}

#[tokio::test(start_paused = true)]
async fn lockout_stops_an_open_session_and_admin_authority_is_tenant_scoped() {
    let h = boot(0).await;
    let admin = subject(accounts::seed::ADMIN, TENANT_ACME).unwrap();
    let bob = subject(BOB, TENANT_ACME).unwrap();
    let session = h.chat.open_session(&bob).await.unwrap();
    assert!(h.accounts.grant_role(&bob, BOB, Role::Admin).await.is_err());
    assert!(
        h.accounts
            .revoke_role(&admin, MALLORY, Role::Developer)
            .await
            .is_err()
    );
    let token = h.accounts.set_locked(&admin, BOB, true).await.unwrap();
    assert_eq!(token.get("accounts"), Some(Revision::new(2)));
    assert!(
        h.chat
            .send_message(&bob, message(session, LITE, 10))
            .await
            .unwrap_err()
            .to_string()
            .contains("permission_denied")
    );
    assert!(
        h.accounts
            .set_locked(&admin, accounts::seed::ADMIN, true)
            .await
            .is_err()
    );
    assert!(
        h.accounts
            .revoke_role(&admin, accounts::seed::ADMIN, Role::Admin)
            .await
            .is_err()
    );
    h.accounts
        .grant_role(&admin, ALICE, Role::Admin)
        .await
        .unwrap();
    h.accounts
        .set_locked(&admin, accounts::seed::ADMIN, true)
        .await
        .unwrap();
    assert!(h.accounts.set_locked(&admin, BOB, false).await.is_err());
}

#[tokio::test(start_paused = true)]
async fn cached_model_expiring_while_profile_is_read_fails_closed() {
    let h = boot(0).await;
    let carol = subject(CAROL, TENANT_ACME).unwrap();
    tokio::time::advance(Duration::from_millis(4)).await;
    let err = h
        .pdp
        .check(&carol, &use_model(LITE, 10))
        .consistency(Consistency::BoundedStaleness(Duration::from_millis(6)))
        .await
        .unwrap_err();
    let miss = err.as_miss().unwrap();
    assert_eq!(miss.alias, "model");
    assert!(matches!(miss.reason, MissReason::TooOld { .. }));
}

#[tokio::test(start_paused = true)]
async fn unavailable_live_guard_refuses_send_even_with_warm_model_facts() {
    let h = boot(0).await;
    let bob = subject(BOB, TENANT_ACME).unwrap();
    let session = h.chat.open_session(&bob).await.unwrap();
    let reads = futures::future::join_all(
        (0..256).map(|_| h.pdp.evaluate(&bob, &OpenSession).into_future()),
    );
    let send = h.chat.send_message(&bob, message(session, LITE, 10));
    let (checked, reply) = tokio::join!(biased; reads, send);
    assert!(checked.iter().all(Result::is_ok));
    let error = reply.unwrap_err();
    assert!(error.to_string().starts_with("service_unavailable"));
    assert_eq!(error.retry_after_seconds(), Some(1));
}

#[tokio::test(start_paused = true)]
async fn accounts_hides_foreign_and_unknown_targets() {
    let h = boot(0).await;
    let admin = subject(accounts::seed::ADMIN, TENANT_ACME).unwrap();
    let missing = accounts_sdk::UserId(uuid::Uuid::from_u128(0x1234_5678));
    for id in [MALLORY, missing] {
        let err = h
            .accounts
            .grant_role(&admin, id, Role::Member)
            .await
            .unwrap_err();
        assert!(err.to_string().starts_with("not_found"));
    }
    let err = h
        .chat
        .open_session(&subject(missing, TENANT_ACME).unwrap())
        .await
        .unwrap_err();
    assert!(err.to_string().starts_with("permission_denied"));
}

#[tokio::test(start_paused = true)]
async fn session_open_uses_one_live_lockout_read() {
    let h = boot(0).await;
    let alice = subject(ALICE, TENANT_ACME).unwrap();
    let before = h.pdp.stats().fact("accounts.user_lockout").provider_calls;
    h.chat.open_session(&alice).await.unwrap();
    assert_eq!(
        h.pdp.stats().fact("accounts.user_lockout").provider_calls,
        before + 1
    );
}

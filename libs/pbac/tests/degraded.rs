//! A fact changes shape under a running implementation: the runtime's
//! re-check refuses it, and decisions on the new data deny instead of
//! failing open or erroring. Also: a linked contract that disagrees with
//! the registry is refused.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use async_trait::async_trait;
use pbac::{
    CheckError, FactProvider, Implementation, Policy, PolicyAdmin, ProviderError, Requirement,
    Revision, RuntimeConfig, SecurityContext, Versioned, WiringError,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

/// v1 has `roles`; the owner's next build sends `role_ids` instead.
#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, pbac::Fact)]
#[fact(id = "cf.t._.profile.v1", key = uuid::Uuid, max_staleness = "60s")]
struct Profile {
    #[serde(skip_serializing_if = "Option::is_none")]
    roles: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role_ids: Option<Vec<String>>,
}

#[derive(Serialize, schemars::JsonSchema, pbac::Policy)]
#[policy(
    contract = "cf.t._.administer.v1",
    action = "administer",
    resource = "t.tenant",
    examples = "tests/degraded/examples.json",
    local
)]
#[policy(fact(profile = Profile, key = subject))]
struct Administer;

pbac::implementation! {
    const DEFAULT = "gts.cf.pbac._.policy.v1~cf.t._.administer.v1~cf.t._.default.v1",
    contract: "gts.cf.pbac._.policy.v1~cf.t._.administer.v1~",
    rego: include_str!("degraded/administer.rego"),
    tests: "package t.administer_test\n\nimport rego.v1\n\ntest_member if not data.t.administer.decision.allow with input as {\"facts\": {\"profile\": {\"roles\": []}}}\n",
}

struct Source {
    renamed: AtomicBool,
}

#[async_trait]
impl FactProvider<Profile> for Source {
    async fn fetch(
        &self,
        keys: &[uuid::Uuid],
        _: &Requirement,
    ) -> Result<Vec<(uuid::Uuid, Versioned<Profile>)>, ProviderError> {
        let roles = Some(vec!["admin".to_owned()]);
        let (profile, revision) = if self.renamed.load(Ordering::SeqCst) {
            (
                Profile {
                    roles: None,
                    role_ids: roles,
                },
                2,
            )
        } else {
            (
                Profile {
                    roles,
                    role_ids: None,
                },
                1,
            )
        };
        Ok(keys
            .iter()
            .map(|k| (*k, Versioned::new(profile.clone(), Revision::new(revision))))
            .collect())
    }
}

fn admin() -> SecurityContext {
    SecurityContext::builder()
        .subject_id(uuid::Uuid::from_u128(1))
        .subject_tenant_id(uuid::Uuid::from_u128(9))
        .subject_type("user")
        .build()
        .unwrap()
}

#[tokio::test]
async fn a_renamed_field_degrades_the_implementation_and_checks_fail_closed() {
    let admin_handle = PolicyAdmin::new(RuntimeConfig::default()).unwrap();
    let runtime = admin_handle.runtime();
    let source = Arc::new(Source {
        renamed: AtomicBool::new(false),
    });
    let sink = runtime
        .register_provider::<Profile>(source.clone())
        .unwrap();
    let implementation = Implementation {
        instance: DEFAULT.to_owned(),
        version: 1,
        rego: include_str!("degraded/administer.rego").to_owned(),
        entrypoint: "decision".to_owned(),
        tests: None,
    };
    let prepared = Arc::new(
        runtime
            .prepare(Administer::CONTRACT, &implementation)
            .unwrap(),
    );
    admin_handle.commit(vec![Arc::clone(&prepared)]);
    runtime.validate().unwrap();
    let ctx = admin();
    assert!(runtime.check(&ctx, &Administer).await.is_ok());

    // The registry now says `roles` is gone (an incompatible change slipped
    // through, e.g. a skipped compatibility check).
    let mut catalog = (*runtime.catalog()).clone();
    let fact = catalog
        .facts
        .get_mut(<Profile as pbac::Fact>::TYPE_ID)
        .unwrap();
    fact.value = json!({"type": "object", "properties": {"role_ids": {"type": "array", "items": {"type": "string"}}},
                        "additionalProperties": false});
    admin_handle.install_catalog(catalog.clone()).unwrap();
    let refused = runtime.reverify(&prepared, &catalog).unwrap_err();
    assert!(
        refused.to_string().contains("no field `roles`"),
        "{refused}"
    );

    // The implementation stays active; once the data really has the new
    // shape, the allow-list Rego denies.
    source.renamed.store(true, Ordering::SeqCst);
    sink.invalidate(uuid::Uuid::from_u128(1));
    match runtime.check(&ctx, &Administer).await {
        Err(CheckError::Denied(denied)) => assert_eq!(denied.reasons, ["not_admin"]),
        other => panic!("expected a deny, got {other:?}"),
    }
}

#[test]
fn a_linked_contract_that_disagrees_with_the_registry_is_refused() {
    let admin_handle = PolicyAdmin::new(RuntimeConfig::default()).unwrap();
    let mut catalog = (*admin_handle.runtime().catalog()).clone();
    catalog
        .contracts
        .get_mut(Administer::CONTRACT)
        .unwrap()
        .local = false;
    let err = admin_handle.install_catalog(catalog).unwrap_err();
    assert!(
        matches!(&err, WiringError::ContractMismatch { message, .. } if message.contains("local")),
        "{err}"
    );
}

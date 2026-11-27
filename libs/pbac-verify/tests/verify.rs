//! V1–V6 on a small catalog: one fact with a nested object and a list, one
//! live fact, one contract.

#![allow(clippy::unwrap_used)]

use std::time::Duration;

use pbac_verify::{
    Catalog, Check, ContractSpec, FactBinding, FactSpec, Freshness, ImplementationDoc, Options,
    Severity, catalog, impact, readers, verify,
};
use serde_json::{Value, json};

const CARD: &str = "gts.cf.pbac._.fact.v1~cf.t._.card.v1~";
const LOCK: &str = "gts.cf.pbac._.fact.v1~cf.t._.lock.v1~";
const CONTRACT: &str = "gts.cf.pbac._.policy.v1~cf.t._.use.v1~";
const IMPL: &str = "gts.cf.pbac._.policy.v1~cf.t._.use.v1~cf.t._.default.v1";

const REGO: &str = r#"package t.use

import rego.v1

allowed if {
	input.facts.card.enabled == true
	some role in input.facts.card.roles
	role == "dev"
	input.facts.card.limits.max_tokens > 0
}

decision := {"allow": true} if allowed

else := {"allow": false}
"#;

fn card_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "enabled": {"type": "boolean"},
            "roles": {"type": "array", "items": {"type": "string"}},
            "limits": {"type": "object", "properties": {"max_tokens": {"type": "integer"}},
                       "required": ["max_tokens"], "additionalProperties": false},
            "nick": {"type": "string"}
        },
        "required": ["enabled", "roles", "limits"],
        "additionalProperties": false
    })
}

fn catalog(local: bool, with_lock: bool) -> Catalog {
    let mut c = Catalog::default();
    let fact = |id: &str, value: Value, freshness| FactSpec {
        id: id.to_owned(),
        value,
        key: json!({"type": "string"}),
        freshness,
    };
    for spec in [
        fact(
            CARD,
            card_schema(),
            Freshness::MaxStaleness(Duration::from_secs(30)),
        ),
        fact(
            LOCK,
            json!({"type": "object", "properties": {"locked": {"type": "boolean"}}, "additionalProperties": false}),
            Freshness::Strong,
        ),
    ] {
        c.insert(&spec.id, &catalog::fact_document(&spec, "f"))
            .unwrap();
    }
    let mut facts = vec![FactBinding {
        alias: "card".into(),
        fact: CARD.into(),
        key: "resource.properties.card_id".into(),
        demand: None,
    }];
    if with_lock {
        facts.push(FactBinding {
            alias: "lock".into(),
            fact: LOCK.into(),
            key: "subject.id".into(),
            demand: None,
        });
    }
    let base = json!({
        "subject": {"type": "user", "id": "u", "properties": {"tenant_id": "t"}},
        "action": {"name": "use"},
        "resource": {"type": "t.card", "id": "c", "properties": {"card_id": "c"}},
        "facts": {"card": {"enabled": true, "roles": ["dev"], "limits": {"max_tokens": 5}}, "lock": {"locked": false}}
    });
    let examples = json!([
        {"name": "allow", "input": base, "allow": true},
        {"name": "disabled", "patch": {"facts.card.enabled": false}, "allow": false}
    ]);
    let contract = ContractSpec {
        id: CONTRACT.into(),
        action: "use".into(),
        resource_type: "t.card".into(),
        local,
        request: json!({"type": "object", "properties": {"card_id": {"type": "string"}}}),
        decision: json!({"type": "object", "properties": {"allow": {"type": "boolean"}}, "required": ["allow"]}),
        facts,
        examples: Vec::new(),
    };
    c.insert(
        CONTRACT,
        &catalog::contract_document(&contract, "c", &examples),
    )
    .unwrap();
    c
}

fn implementation(rego: &str, tests: Option<&str>) -> ImplementationDoc {
    ImplementationDoc {
        id: IMPL.into(),
        contract: CONTRACT.into(),
        rego: rego.into(),
        entrypoint: "decision".into(),
        tests: tests.map(str::to_owned),
    }
}

fn errors(catalog: &Catalog, rego: &str, tests: Option<&str>) -> Vec<(Check, String)> {
    let report = verify(
        catalog,
        &implementation(rego, tests),
        &Options::default(),
        None,
    )
    .unwrap()
    .report;
    report
        .errors()
        .map(|f| (f.check, f.message.clone()))
        .collect()
}

#[test]
fn a_sound_implementation_passes_and_reports_reads() {
    let c = catalog(true, false);
    let report = verify(&c, &implementation(REGO, None), &Options::default(), None)
        .unwrap()
        .report;
    assert!(report.is_ok(), "{report}");
    let reads: Vec<_> = report.reads.iter().map(|r| r.path.as_str()).collect();
    assert_eq!(reads, ["enabled", "limits.max_tokens", "roles"]);
    assert!(report.coverage.is_some());
}

#[test]
fn v1_catches_misspelled_fields_at_any_depth_with_a_hint() {
    let c = catalog(true, false);
    for (typo, hint) in [
        ("input.facts.card.enabled", "input.facts.card.enabld"),
        ("limits.max_tokens", "limits.max_tokenz"),
    ] {
        let rego = REGO.replace(typo, hint);
        let found = errors(&c, &rego, None);
        assert!(
            found
                .iter()
                .any(|(check, m)| *check == Check::Paths && m.contains("did you mean")),
            "{found:?}"
        );
    }
    let found = errors(
        &c,
        &REGO.replace("input.facts.card", "input.facts.cart"),
        None,
    );
    assert!(
        found.iter().any(|(_, m)| m.contains("did you mean `card`")),
        "{found:?}"
    );
    let found = errors(
        &c,
        &REGO.replace("== true", "== input.resource.properties.cardid"),
        None,
    );
    assert!(
        found.iter().any(|(_, m)| m.contains("card_id")),
        "{found:?}"
    );
}

#[test]
fn v2_refuses_a_decision_that_contradicts_an_example() {
    let c = catalog(true, false);
    let rego = REGO.replace("input.facts.card.enabled == true", "true");
    let found = errors(&c, &rego, None);
    assert!(
        found
            .iter()
            .any(|(check, m)| *check == Check::Examples && m.contains("disabled")),
        "{found:?}"
    );
}

#[test]
fn v3_runs_the_implementation_tests() {
    let c = catalog(true, false);
    let tests = r"package t.use_test

import rego.v1
import data.t.use

test_passes if not use.decision.allow with input as {}
test_fails if use.decision.allow with input as {}
";
    let report = verify(
        &c,
        &implementation(REGO, Some(tests)),
        &Options::default(),
        None,
    )
    .unwrap()
    .report;
    assert_eq!(report.tests_run, 2);
    let failed: Vec<_> = report
        .errors()
        .filter(|f| f.check == Check::Tests)
        .collect();
    assert_eq!(failed.len(), 1, "{report}");
    assert!(failed[0].message.contains("test_fails"));
}

#[test]
fn v4_refuses_an_undefined_decision_on_generated_values() {
    let c = catalog(true, false);
    // No `else`: a fact value without the allow conditions leaves it undefined.
    let rego = REGO.replace(
        "\nelse := {\"allow\": false}\n",
        "\ndecision := {\"allow\": false} if not allowed\n",
    );
    assert!(errors(&c, &rego, None).is_empty());
    let rego = REGO.replace(
        "\nelse := {\"allow\": false}\n",
        "\ndecision := {\"allow\": false} if input.facts.card.nick == \"x\"\n",
    );
    let found = errors(&c, &rego, None);
    assert!(
        found
            .iter()
            .any(|(check, m)| *check == Check::Generated && m.contains("undefined")),
        "{found:?}"
    );
}

#[test]
fn v5_coverage_warns_or_fails_by_threshold() {
    let c = catalog(true, false);
    let rego = format!("{REGO}\nunused if input.facts.card.nick == \"never\"\n");
    let doc = implementation(&rego, None);
    let report = verify(&c, &doc, &Options::default(), None).unwrap().report;
    assert!(report.is_ok(), "{report}");
    assert!(
        report
            .warnings()
            .any(|w| w.check == Check::Coverage && w.message.contains("never evaluated")),
        "{report}"
    );
    let strict = Options {
        min_coverage: Some(100),
        ..Options::default()
    };
    let report = verify(&c, &doc, &strict, None).unwrap().report;
    assert!(
        report
            .errors()
            .any(|f| f.check == Check::Coverage && f.severity == Severity::Error),
        "{report}"
    );
}

#[test]
fn v6_a_local_contract_cannot_read_a_live_fact() {
    let rego = REGO.replace(
        "allowed if {",
        "allowed if {\n\tinput.facts.lock.locked == false",
    );
    let found = errors(&catalog(true, true), &rego, None);
    assert!(
        found
            .iter()
            .any(|(check, m)| *check == Check::Local && m.contains("strong")),
        "{found:?}"
    );
    assert!(errors(&catalog(false, true), &rego, None).is_empty());
}

#[test]
fn impact_and_readers_follow_the_fact() {
    let mut c = catalog(true, false);
    c.insert(
        IMPL,
        &catalog::implementation_document(&implementation(REGO, None)),
    )
    .unwrap();

    let who = readers(&c, CARD, &Options::default());
    assert_eq!(who.fields["roles"].len(), 1);
    assert_eq!(
        who.fields["limits"].len(),
        1,
        "a child read counts for the parent"
    );
    assert!(who.fields["nick"].is_empty(), "nobody reads `nick`");

    // Adding an optional field breaks nobody.
    let mut added = card_schema();
    added["properties"]["display"] = json!({"type": "string"});
    assert!(
        impact(&c, CARD, added, &Options::default())
            .iter()
            .all(|i| !i.breaks())
    );

    // Renaming `roles` breaks the reader, and says where.
    let mut renamed = card_schema();
    let roles = renamed["properties"]
        .as_object_mut()
        .unwrap()
        .remove("roles")
        .unwrap();
    renamed["properties"]["role_ids"] = roles;
    renamed["required"] = json!(["enabled", "role_ids", "limits"]);
    let broken = impact(&c, CARD, renamed, &Options::default());
    assert_eq!(broken.len(), 1);
    assert!(broken[0].breaks());
    assert!(broken[0].report.summary().contains("roles"));
}

#[test]
fn v4_refuses_rego_that_allows_when_a_read_field_is_missing() {
    let c = catalog(false, false);
    // `enabled` is required; a negated test allows when it is renamed away.
    let rego = REGO.replace(
        "input.facts.card.enabled == true",
        "not input.facts.card.enabled == false",
    );
    let found = errors(&c, &rego, None);
    assert!(
        found
            .iter()
            .any(|(check, m)| *check == Check::Generated && m.contains("facts.card.enabled")),
        "{found:?}"
    );
    // An optional field the allow example does not have is not required.
    let rego = REGO.replace(
        "input.facts.card.enabled == true",
        "input.facts.card.enabled == true\n\tnot input.facts.card.nick == \"banned\"",
    );
    let report = verify(&c, &implementation(&rego, None), &Options::default(), None)
        .unwrap()
        .report;
    assert!(report.is_ok(), "{report}");
}

#[test]
fn v1_warns_when_a_fact_is_read_through_a_variable() {
    let c = catalog(false, false);
    let rego = REGO.replace(
        "\tsome role in input.facts.card.roles",
        "\tcard := input.facts.card\n\tsome role in card.roles",
    );
    let report = verify(&c, &implementation(&rego, None), &Options::default(), None)
        .unwrap()
        .report;
    assert!(
        report
            .warnings()
            .any(|w| w.check == Check::Paths && w.message.contains("whole value")),
        "{report}"
    );
}

#[test]
fn a_key_of_the_wrong_json_type_is_refused() {
    let mut c = catalog(false, false);
    c.facts.get_mut(CARD).unwrap().key = json!({"type": "integer"});
    let found = errors(&c, REGO, None);
    assert!(
        found.iter().any(|(check, m)| *check == Check::Contract
            && m.contains("is string, but the fact's key is integer")),
        "{found:?}"
    );
}

#[test]
fn an_unresolved_reference_hides_nothing() {
    let mut c = catalog(false, false);
    c.facts.get_mut(CARD).unwrap().value["properties"]["limits"] =
        json!({"$ref": "#/definitions/Limits"});
    let found = errors(&c, REGO, None);
    assert!(
        found
            .iter()
            .any(|(check, m)| *check == Check::Paths && m.contains("max_tokens")),
        "{found:?}"
    );
}

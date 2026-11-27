package models.use_model_v2_test

import rego.v1

import data.models.use_model_v2 as use_model

ok := {
	"subject": {"properties": {"tenant_id": "t"}},
	"resource": {"properties": {"model_id": "pro", "requested_tokens": 100}},
	"facts": {
		"user": {"tenant_id": "t", "role_ids": ["developer"]},
		"model": {"enabled": true, "allowed_roles": ["developer"], "limits": {"max_output_tokens": 64}},
	},
}

test_the_grant_is_the_smaller_ceiling if {
	d := use_model.decision with input as ok
	d.allow
	d.max_output_tokens == 64
}

test_a_role_outside_the_card_is_refused if {
	d := use_model.decision with input as object.union(ok, {"facts": {"user": {"role_ids": ["member"]}}})
	not d.allow
	"role_not_allowed" in d.reasons
}

test_a_disabled_model_is_refused if {
	d := use_model.decision with input as object.union(ok, {"facts": {"model": {"enabled": false}}})
	not d.allow
	"model_disabled" in d.reasons
}

test_a_foreign_tenant_is_refused if {
	d := use_model.decision with input as object.union(ok, {"facts": {"user": {"tenant_id": "x"}}})
	not d.allow
	"foreign_tenant" in d.reasons
}

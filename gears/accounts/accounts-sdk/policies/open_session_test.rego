package accounts.open_session_test

import rego.v1

import data.accounts.open_session

ok := {
	"subject": {"type": "user", "id": "u", "properties": {"tenant_id": "t"}},
	"facts": {"user": {"tenant_id": "t", "roles": ["member"]}, "lockout": {"locked": false}},
}

test_a_member_may_open if {
	open_session.decision.allow with input as ok
}

test_lockout_is_reported if {
	d := open_session.decision with input as object.union(ok, {"facts": {"lockout": {"locked": true}}})
	not d.allow
	"locked_out" in d.reasons
}

test_a_missing_lockout_denies if {
	d := open_session.decision with input as object.remove(ok, ["facts"])
	not d.allow
	"locked_out" in d.reasons
}

test_every_reason_is_listed if {
	d := open_session.decision with input as {
		"subject": {"properties": {"tenant_id": "t"}},
		"facts": {"user": {"tenant_id": "x", "roles": []}, "lockout": {"locked": true}},
	}
	d.reasons == {"locked_out", "foreign_tenant", "no_role"}
}

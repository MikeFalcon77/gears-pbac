package accounts.open_session

import rego.v1

# Owned by the accounts gear. Reads:
#   input.facts.user     accounts.user_profile (cached, <= 30s)
#   input.facts.lockout  accounts.user_lockout (always live)
#
# Allow-list: every condition must hold explicitly, so a missing or renamed
# field denies instead of allowing.

allowed if {
	input.facts.lockout.locked == false
	input.facts.user.tenant_id == input.subject.properties.tenant_id
	count(input.facts.user.roles) > 0
}

reasons contains "locked_out" if not input.facts.lockout.locked == false

reasons contains "foreign_tenant" if {
	not input.facts.user.tenant_id == input.subject.properties.tenant_id
}

reasons contains "no_role" if not count(input.facts.user.roles) > 0

decision := {"allow": true, "reasons": []} if {
	allowed
} else := {"allow": false, "reasons": reasons}

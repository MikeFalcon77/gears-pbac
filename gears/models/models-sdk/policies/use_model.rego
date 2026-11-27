package models.use_model

import rego.v1

# Owned by the models gear. Reads:
#   input.facts.user   accounts.user_profile (owned by accounts, cached <= 30s)
#   input.facts.model  models.model_card     (owned by models,   cached <= 60s)
#
# Allow-list: every condition must hold explicitly, so a missing or renamed
# field denies instead of allowing.

allowed if {
	input.facts.model.enabled == true
	input.facts.user.tenant_id == input.subject.properties.tenant_id
	role_allowed
}

role_allowed if {
	some role in input.facts.user.roles
	role in input.facts.model.allowed_roles
}

reasons contains "model_disabled" if not input.facts.model.enabled == true

reasons contains "foreign_tenant" if {
	not input.facts.user.tenant_id == input.subject.properties.tenant_id
}

reasons contains "role_not_allowed" if not role_allowed

decision := {
	"allow": true,
	"max_output_tokens": min([input.resource.properties.requested_tokens, input.facts.model.max_output_tokens]),
} if {
	allowed
} else := {"allow": false, "reasons": reasons}

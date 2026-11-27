package models.use_model_v2

import rego.v1

# Owned by the models gear. Reads:
#   input.facts.user   gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v2~ (owned by accounts, cached <= 30s)
#   input.facts.model  gts.cf.pbac._.fact.v1~cf.models._.model_card.v1~     (owned by models,   cached <= 60s)
#
# Allow-list: every condition must hold explicitly, so a missing or renamed
# field denies instead of allowing.

allowed if {
	input.facts.model.enabled == true
	input.facts.user.tenant_id == input.subject.properties.tenant_id
	role_allowed
}

role_allowed if {
	some role in input.facts.user.role_ids
	role in input.facts.model.allowed_roles
}

reasons contains "model_disabled" if not input.facts.model.enabled == true

reasons contains "foreign_tenant" if {
	not input.facts.user.tenant_id == input.subject.properties.tenant_id
}

reasons contains "role_not_allowed" if not role_allowed

decision := {
	"allow": true,
	"max_output_tokens": min([input.resource.properties.requested_tokens, input.facts.model.limits.max_output_tokens]),
} if {
	allowed
} else := {"allow": false, "reasons": reasons}

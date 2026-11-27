package t.administer

import rego.v1

decision := {"allow": true} if {
	"admin" in input.facts.profile.roles
} else := {"allow": false, "reasons": ["not_admin"]}

// A request field named `subject` would shadow the security-context key.
use pbac::Policy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, pbac::Fact)]
#[fact(source = "ui", name = "profile", key = uuid::Uuid, max_staleness = "5s")]
struct Profile {
    admin: bool,
}

#[derive(Serialize, Policy)]
#[policy(contract = "gts.cf.pbac._.policy.v1~cf.ui._.amb.v1~", action = "a", resource = "r")]
#[policy(fact(profile: Profile = subject))]
struct Ambiguous {
    subject: String,
}

fn main() {}

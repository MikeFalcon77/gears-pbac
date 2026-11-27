// A request field named `subject` would shadow the security-context key.
use pbac::Policy;
use serde::Serialize;

#[derive(Serialize, schemars::JsonSchema, Policy)]
#[policy(contract = "cf.ui._.amb.v1", action = "a", resource = "r", examples = "tests/ui/examples.json")]
#[policy(fact(profile = "cf.ui._.profile.v1", key = subject))]
struct Ambiguous {
    subject: String,
}

fn main() {}

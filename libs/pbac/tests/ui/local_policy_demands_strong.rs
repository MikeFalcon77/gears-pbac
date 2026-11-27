// A `local` policy cannot tighten a cacheable fact to `strong` either.
use pbac::Policy;
use serde::Serialize;

#[derive(Serialize, schemars::JsonSchema, Policy)]
#[policy(contract = "cf.ui._.admin.v1", action = "administer", resource = "ui.tenant", examples = "tests/ui/examples.json", local)]
#[policy(fact(profile = "cf.ui._.profile.v1", key = subject, consistency = strong))]
struct Administer;

fn main() {}

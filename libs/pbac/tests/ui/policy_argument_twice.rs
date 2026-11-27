// A repeated argument is an error, not a silent override.
use pbac::Policy;
use serde::Serialize;

#[derive(Serialize, schemars::JsonSchema, Policy)]
#[policy(contract = "cf.ui._.twice.v1", action = "a", resource = "r", examples = "tests/ui/examples.json")]
#[policy(action = "b")]
struct Twice;

fn main() {}

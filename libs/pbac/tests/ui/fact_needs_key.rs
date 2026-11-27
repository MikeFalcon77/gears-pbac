// A fact of another gear, named by GTS id, still needs to say where its key comes from.
use pbac::Policy;
use serde::Serialize;

#[derive(Serialize, schemars::JsonSchema, Policy)]
#[policy(contract = "cf.ui._.read.v1", action = "read", resource = "ui.doc", examples = "tests/ui/examples.json")]
#[policy(fact(user = "cf.accounts._.user_profile.v1"))]
struct Read;

fn main() {}

// Claiming `local` while declaring an own live fact is a compile error
// (trybuild builds in target/tests/trybuild/pbac, hence the examples path.)
// (a foreign live fact, named by id, is refused at load time: V6).
use pbac::Policy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, pbac::Fact)]
#[fact(id = "cf.ui._.lockout.v1", key = uuid::Uuid, strong)]
struct Lockout {
    locked: bool,
}

#[derive(Serialize, schemars::JsonSchema, Policy)]
#[policy(contract = "cf.ui._.open.v1", action = "open", resource = "ui.session", examples = "../../../../libs/pbac/tests/ui/examples.json", local)]
#[policy(fact(lockout = Lockout, key = subject))]
struct Open;

fn main() {}

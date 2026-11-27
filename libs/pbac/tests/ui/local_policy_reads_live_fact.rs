// Claiming `local` while declaring a live fact is a compile error.
use pbac::Policy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, pbac::Fact)]
#[fact(source = "ui", name = "lockout", key = uuid::Uuid, strong)]
struct Lockout {
    locked: bool,
}

#[derive(Serialize, Policy)]
#[policy(
    contract = "gts.cf.pbac._.policy.v1~cf.ui._.open.v1~",
    document = examples, action = "open",
    resource = "ui.session",
    local
)]
#[policy(fact(lockout: Lockout = subject))]
struct Open;

fn main() {}

fn examples() -> pbac::ContractDocument { unreachable!() }

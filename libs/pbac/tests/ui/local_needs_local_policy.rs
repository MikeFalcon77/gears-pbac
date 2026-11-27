// A policy that reads a live (`strong`) fact is not `local`, so the
// I/O-free `.local()` terminal refuses it at compile time.
use pbac::{Policy, PolicyRuntime, RuntimeConfig, SecurityContext};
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
    resource = "ui.session"
)]
#[policy(fact(lockout: Lockout = subject))]
struct Open;

fn main() {
    let runtime = PolicyRuntime::new(RuntimeConfig::default()).unwrap();
    let ctx = SecurityContext::anonymous();
    let _ = runtime.check(&ctx, &Open).local();
}

fn examples() -> pbac::ContractDocument { unreachable!() }

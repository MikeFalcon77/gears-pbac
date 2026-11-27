// A policy that reads a live (`strong`) fact is not `local`, so the
// (trybuild builds in target/tests/trybuild/pbac, hence the examples path.)
// I/O-free `.local()` terminal refuses it at compile time.
use pbac::{Policy, PolicyRuntime, RuntimeConfig, SecurityContext};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, pbac::Fact)]
#[fact(id = "cf.ui._.lockout.v1", key = uuid::Uuid, strong)]
struct Lockout {
    locked: bool,
}

#[derive(Serialize, schemars::JsonSchema, Policy)]
#[policy(contract = "cf.ui._.open.v1", action = "open", resource = "ui.session", examples = "../../../../libs/pbac/tests/ui/examples.json")]
#[policy(fact(lockout = Lockout, key = subject))]
struct Open;

fn main() {
    let runtime = PolicyRuntime::new(RuntimeConfig::default()).unwrap();
    let ctx = SecurityContext::anonymous();
    let _ = runtime.check(&ctx, &Open).local();
}

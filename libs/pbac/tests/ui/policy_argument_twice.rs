// A repeated argument is an error, not a silent override.
use pbac::Policy;
use serde::Serialize;

#[derive(Serialize, Policy)]
#[policy(contract = "gts.cf.pbac._.policy.v1~cf.ui._.twice.v1~", action = "a", resource = "r")]
#[policy(action = "b")]
struct Twice;

fn main() {}

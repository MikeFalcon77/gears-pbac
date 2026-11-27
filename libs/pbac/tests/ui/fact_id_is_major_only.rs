// Facts are major-only: a compatible change is a new revision of `v1`, not `v1.1`.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, pbac::Fact)]
#[fact(id = "cf.ui._.profile.v1.1", key = u32, max_staleness = "5s")]
struct Profile {
    admin: bool,
}

fn main() {}

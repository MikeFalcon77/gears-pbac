// Every fact states how fresh it must be: cacheable for a bound, or live.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, pbac::Fact)]
#[fact(id = "cf.ui._.profile.v1", key = u32)]
struct Profile {
    admin: bool,
}

fn main() {}

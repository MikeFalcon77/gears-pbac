// Every fact states how fresh it must be: cacheable for a bound, or live.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, pbac::Fact)]
#[fact(source = "ui", name = "profile", key = u32)]
struct Profile {
    admin: bool,
}

fn main() {}

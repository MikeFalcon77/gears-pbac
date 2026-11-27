// A `local` policy cannot tighten a cacheable fact to `strong` either.
use pbac::Policy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, pbac::Fact)]
#[fact(source = "ui", name = "profile", key = uuid::Uuid, max_staleness = "30s")]
struct Profile {
    admin: bool,
}

#[derive(Serialize, Policy)]
#[policy(
    contract = "gts.cf.pbac._.policy.v1~cf.ui._.admin.v1~",
    document = examples, action = "administer",
    resource = "ui.tenant",
    local
)]
#[policy(fact(profile: Profile = subject, consistency = strong))]
struct Administer;

fn main() {}

fn examples() -> pbac::ContractDocument { unreachable!() }

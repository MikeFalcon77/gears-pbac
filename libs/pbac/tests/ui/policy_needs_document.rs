#[derive(serde::Serialize, pbac::Policy)]
#[policy(contract = "gts.cf.pbac._.policy.v1~cf.ui._.example.v1~", action = "read", resource = "doc")]
struct MissingDocument;

fn main() {}

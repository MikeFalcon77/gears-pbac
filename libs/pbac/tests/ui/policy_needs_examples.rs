// Every contract ships allow/deny examples that each implementation must reproduce.
#[derive(serde::Serialize, schemars::JsonSchema, pbac::Policy)]
#[policy(contract = "cf.ui._.example.v1", action = "read", resource = "doc")]
struct MissingExamples;

fn main() {}

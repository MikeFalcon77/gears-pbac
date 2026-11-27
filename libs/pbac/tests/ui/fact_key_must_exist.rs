// A fact key comes from `subject`, `tenant` or a field of the request.
use pbac::Policy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema, pbac::Fact)]
#[fact(id = "cf.ui._.doc.v1", key = String, max_staleness = "5s")]
struct Doc {
    owner: String,
}

#[derive(Serialize, schemars::JsonSchema, Policy)]
#[policy(contract = "cf.ui._.read.v1", action = "read", resource = "ui.doc", examples = "tests/ui/examples.json")]
#[policy(fact(doc = Doc, key = document_id))]
struct Read {
    doc_id: String,
}

fn main() {}

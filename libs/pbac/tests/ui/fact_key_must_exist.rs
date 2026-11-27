// A fact key comes from `subject`, `tenant` or a field of the request.
use pbac::Policy;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, pbac::Fact)]
#[fact(source = "ui", name = "doc", key = String, max_staleness = "5s")]
struct Doc {
    owner: String,
}

#[derive(Serialize, Policy)]
#[policy(
    contract = "gts.cf.pbac._.policy.v1~cf.ui._.read.v1~",
    document = examples, action = "read",
    resource = "ui.doc"
)]
#[policy(fact(doc: Doc = document_id))]
struct Read {
    doc_id: String,
}

fn main() {}

fn examples() -> pbac::ContractDocument { unreachable!() }

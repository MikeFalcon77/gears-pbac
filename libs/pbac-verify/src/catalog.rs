//! What types-registry holds for PBAC, read back from GTS documents: fact
//! types, policy contracts that reference them by id, and implementations.
//!
//! The same module builds those documents, so the layout the SDK derives
//! publish and the layout the runtime and the CLI read are one definition.
//!
//! ```text
//! gts.cf.pbac._.fact.v1~                                       abstract base of every fact
//! gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~          a fact: value schema + traits {key, consistency}
//! gts.cf.pbac._.policy.v1~                                     base of every contract
//! gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~             a contract: $defs {request, decision, facts → $ref}
//! gts.cf.pbac._.policy.v1~cf.models._.use_model.v1~cf.models._.default.v1   an implementation
//! ```

use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde_json::{Map, Value, json};

/// Abstract base type of every fact.
pub const FACT_BASE: &str = "gts.cf.pbac._.fact.v1~";
/// Base type of every policy contract.
pub const POLICY_BASE: &str = "gts.cf.pbac._.policy.v1~";
/// JSON Schema dialect of every document built here.
pub const DIALECT: &str = "http://json-schema.org/draft-07/schema#";
/// `$ref` scheme of a GTS id.
pub const GTS_REF: &str = "gts://";

/// How fresh a fact value must be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Read live on every check.
    Strong,
    /// Cacheable for at most this long.
    MaxStaleness(Duration),
}

impl Freshness {
    /// Parses `strong` or a duration such as `500ms`, `30s`, `5m`, `1h`.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        if text == "strong" {
            return Some(Self::Strong);
        }
        let split = text.find(|c: char| !c.is_ascii_digit())?;
        let (number, unit) = text.split_at(split);
        let n: u64 = number.parse().ok()?;
        let millis = match unit {
            "ms" => n,
            "s" => n.checked_mul(1_000)?,
            "m" => n.checked_mul(60_000)?,
            "h" => n.checked_mul(3_600_000)?,
            _ => return None,
        };
        Some(Self::MaxStaleness(Duration::from_millis(millis)))
    }

    /// Whether every read must go to the source.
    #[must_use]
    pub const fn is_strong(self) -> bool {
        matches!(self, Self::Strong)
    }
}

impl fmt::Display for Freshness {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Strong => f.write_str("strong"),
            Self::MaxStaleness(d) if d.as_millis() % 1_000 == 0 => write!(f, "{}s", d.as_secs()),
            Self::MaxStaleness(d) => write!(f, "{}ms", d.as_millis()),
        }
    }
}

/// A fact type: the schema of its value, of its key, and its freshness.
#[derive(Debug, Clone, PartialEq)]
pub struct FactSpec {
    /// GTS type id.
    pub id: String,
    /// JSON Schema of the value.
    pub value: Value,
    /// JSON Schema of the key.
    pub key: Value,
    /// The loosest freshness the owner allows.
    pub freshness: Freshness,
}

impl FactSpec {
    /// `<package>.<name>`, with `.v<major>` from major 2 on.
    #[must_use]
    pub fn name(&self) -> String {
        fact_name(&self.id)
    }
}

/// `accounts.user_profile` for `gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~`,
/// `accounts.user_profile.v2` for its second major.
#[must_use]
pub fn fact_name(type_id: &str) -> String {
    let Some(segment) = own_segment(type_id) else {
        return type_id.to_owned();
    };
    let parts: Vec<&str> = segment.split('.').collect();
    match parts.as_slice() {
        [_, package, _, name, "v1", ..] => format!("{package}.{name}"),
        [_, package, _, name, major, ..] => format!("{package}.{name}.{major}"),
        _ => type_id.to_owned(),
    }
}

/// The package of a fact's own segment, which scopes its revisions.
#[must_use]
pub fn fact_source(type_id: &str) -> String {
    own_segment(type_id)
        .and_then(|s| s.split('.').nth(1))
        .unwrap_or(type_id)
        .to_owned()
}

/// The last type segment of a type id, without `~`.
fn own_segment(type_id: &str) -> Option<&str> {
    type_id.trim_end_matches('~').rsplit('~').next()
}

/// One fact a contract reads, as `input.facts.<alias>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FactBinding {
    /// `input.facts.<alias>`.
    pub alias: String,
    /// GTS type id of the fact.
    pub fact: String,
    /// Dotted path into the input the key is read from, e.g. `subject.id`.
    pub key: String,
    /// The contract's own demand on top of the fact's freshness.
    pub demand: Option<Freshness>,
}

/// A complete input with the decision it must produce.
#[derive(Debug, Clone, PartialEq)]
pub struct Example {
    /// Label.
    pub name: String,
    /// The evaluation input.
    pub input: Value,
    /// Whether it must be allowed.
    pub allow: bool,
}

/// A policy contract: request, decision, facts and examples.
#[derive(Debug, Clone, PartialEq)]
pub struct ContractSpec {
    /// GTS type id.
    pub id: String,
    /// AuthZEN `action.name`.
    pub action: String,
    /// AuthZEN `resource.type`.
    pub resource_type: String,
    /// Whether it promises never to need I/O.
    pub local: bool,
    /// JSON Schema of `input.resource.properties`.
    pub request: Value,
    /// JSON Schema of the entrypoint's value.
    pub decision: Value,
    /// Facts, sorted by alias.
    pub facts: Vec<FactBinding>,
    /// Examples every implementation must reproduce.
    pub examples: Vec<Example>,
}

impl ContractSpec {
    /// The binding of `alias`.
    #[must_use]
    pub fn fact(&self, alias: &str) -> Option<&FactBinding> {
        self.facts.iter().find(|f| f.alias == alias)
    }
}

/// An implementation: Rego for one contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImplementationDoc {
    /// GTS instance id.
    pub id: String,
    /// GTS type id of its contract.
    pub contract: String,
    /// Rego source.
    pub rego: String,
    /// Rule the decision is read from.
    pub entrypoint: String,
    /// Rego test module (`test_*` rules), if any.
    pub tests: Option<String>,
}

/// A document that is not a valid PBAC fact, contract or implementation.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("`{id}`: {message}")]
pub struct CatalogError {
    /// GTS id.
    pub id: String,
    /// What is wrong.
    pub message: String,
}

/// What a document turned out to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A fact type.
    Fact,
    /// A contract type.
    Contract,
    /// An implementation instance.
    Implementation,
}

/// Facts, contracts and implementations by id.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Catalog {
    /// Fact types.
    pub facts: BTreeMap<String, FactSpec>,
    /// Contract types.
    pub contracts: BTreeMap<String, ContractSpec>,
    /// Implementations.
    pub implementations: BTreeMap<String, ImplementationDoc>,
}

impl Catalog {
    /// Reads `content` as the GTS entity `id`. Ids outside the PBAC bases
    /// (and the bases themselves) are ignored.
    ///
    /// # Errors
    ///
    /// The document is under a PBAC base but malformed.
    pub fn insert(&mut self, id: &str, content: &Value) -> Result<Option<Kind>, CatalogError> {
        let error = |message: String| CatalogError {
            id: id.to_owned(),
            message,
        };
        if let Some(rest) = id.strip_prefix(FACT_BASE) {
            if rest.is_empty() {
                return Ok(None);
            }
            let fact = parse_fact(id, content).map_err(error)?;
            self.facts.insert(id.to_owned(), fact);
            return Ok(Some(Kind::Fact));
        }
        let Some(rest) = id.strip_prefix(POLICY_BASE) else {
            return Ok(None);
        };
        if rest.is_empty() {
            return Ok(None);
        }
        if id.ends_with('~') {
            let contract = parse_contract(id, content).map_err(error)?;
            self.contracts.insert(id.to_owned(), contract);
            Ok(Some(Kind::Contract))
        } else {
            let implementation = parse_implementation(id, content).map_err(error)?;
            self.implementations.insert(id.to_owned(), implementation);
            Ok(Some(Kind::Implementation))
        }
    }

    /// Implementations of contracts that read `fact`, sorted by id.
    #[must_use]
    pub fn readers_of(&self, fact: &str) -> Vec<&ImplementationDoc> {
        self.implementations
            .values()
            .filter(|i| {
                self.contracts
                    .get(&i.contract)
                    .is_some_and(|c| c.facts.iter().any(|f| f.fact == fact))
            })
            .collect()
    }

    /// Contracts that read `fact`, sorted by id.
    #[must_use]
    pub fn contracts_reading(&self, fact: &str) -> Vec<&ContractSpec> {
        self.contracts
            .values()
            .filter(|c| c.facts.iter().any(|f| f.fact == fact))
            .collect()
    }
}

fn str_field<'a>(value: &'a Value, key: &str) -> Result<&'a str, String> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing string `{key}`"))
}

fn traits(content: &Value) -> Result<&Map<String, Value>, String> {
    content
        .get("x-gts-traits")
        .and_then(Value::as_object)
        .ok_or_else(|| "missing `x-gts-traits`".to_owned())
}

/// The value schema of a fact document: its own `allOf` branch, without
/// the base reference.
fn fact_value(content: &Value) -> Value {
    let base = format!("{GTS_REF}{FACT_BASE}");
    content
        .get("allOf")
        .and_then(Value::as_array)
        .and_then(|branches| {
            branches
                .iter()
                .find(|b| b.get("$ref").and_then(Value::as_str) != Some(base.as_str()))
        })
        .cloned()
        .unwrap_or_else(|| {
            let mut own = content.clone();
            if let Some(object) = own.as_object_mut() {
                for key in ["$id", "$schema", "x-gts-traits", "description"] {
                    object.remove(key);
                }
            }
            own
        })
}

fn parse_fact(id: &str, content: &Value) -> Result<FactSpec, String> {
    if !id.ends_with('~') || id.matches('~').count() != 2 {
        return Err("a fact is a type derived directly from the fact base".into());
    }
    let traits = traits(content)?;
    let key = traits.get("key").cloned().ok_or("missing trait `key`")?;
    let consistency = traits
        .get("consistency")
        .and_then(Value::as_str)
        .ok_or("missing trait `consistency`")?;
    let freshness = Freshness::parse(consistency)
        .ok_or_else(|| format!("bad trait `consistency`: `{consistency}`"))?;
    Ok(FactSpec {
        id: id.to_owned(),
        value: fact_value(content),
        key,
        freshness,
    })
}

fn parse_contract(id: &str, content: &Value) -> Result<ContractSpec, String> {
    let traits = traits(content)?;
    let defs = content
        .get("$defs")
        .and_then(Value::as_object)
        .ok_or("missing `$defs`")?;
    let def = |name: &str| {
        defs.get(name)
            .cloned()
            .ok_or_else(|| format!("missing `$defs.{name}`"))
    };
    let keys = traits
        .get("fact_keys")
        .and_then(Value::as_object)
        .ok_or("missing trait `fact_keys`")?;
    let demands = traits.get("fact_consistency").and_then(Value::as_object);
    let mut facts = Vec::new();
    if let Some(properties) = defs
        .get("facts")
        .and_then(|f| f.get("properties"))
        .and_then(Value::as_object)
    {
        for (alias, schema) in properties {
            let fact = schema
                .get("$ref")
                .and_then(Value::as_str)
                .and_then(|r| r.strip_prefix(GTS_REF))
                .ok_or_else(|| format!("fact `{alias}` is not a `$ref` to a fact type"))?;
            let key = keys
                .get(alias)
                .and_then(Value::as_str)
                .ok_or_else(|| format!("fact `{alias}` has no key path"))?;
            let demand = match demands.and_then(|d| d.get(alias)).and_then(Value::as_str) {
                None => None,
                Some(text) => Some(
                    Freshness::parse(text)
                        .ok_or_else(|| format!("bad consistency of `{alias}`: `{text}`"))?,
                ),
            };
            facts.push(FactBinding {
                alias: alias.clone(),
                fact: fact.to_owned(),
                key: key.to_owned(),
                demand,
            });
        }
    }
    facts.sort_by(|a, b| a.alias.cmp(&b.alias));
    Ok(ContractSpec {
        id: id.to_owned(),
        action: str_field(&Value::Object(traits.clone()), "action")?.to_owned(),
        resource_type: str_field(&Value::Object(traits.clone()), "resource_type")?.to_owned(),
        local: traits
            .get("local")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        request: def("request")?,
        decision: def("decision")?,
        facts,
        examples: examples(traits.get("examples").unwrap_or(&Value::Null))?,
    })
}

/// Expands authored examples: the first one with an `input` is the base, a
/// later one may give a `patch` of dotted paths to values instead.
///
/// # Errors
///
/// An example is not an object, has neither `input` nor `patch`, or patches
/// before any base exists.
pub fn examples(authored: &Value) -> Result<Vec<Example>, String> {
    let Some(items) = authored.as_array() else {
        return Ok(Vec::new());
    };
    let mut base: Option<Value> = None;
    let mut out = Vec::with_capacity(items.len());
    for (n, item) in items.iter().enumerate() {
        let name = item
            .get("name")
            .and_then(Value::as_str)
            .map_or_else(|| format!("#{n}"), str::to_owned);
        let allow = item
            .get("allow")
            .and_then(Value::as_bool)
            .ok_or_else(|| format!("example `{name}` has no boolean `allow`"))?;
        let input = if let Some(input) = item.get("input") {
            base.get_or_insert_with(|| input.clone());
            input.clone()
        } else if let Some(patch) = item.get("patch").and_then(Value::as_object) {
            let mut input = base
                .clone()
                .ok_or_else(|| format!("example `{name}` patches before any `input`"))?;
            for (path, value) in patch {
                set_path(&mut input, path, value.clone());
            }
            input
        } else {
            return Err(format!("example `{name}` has neither `input` nor `patch`"));
        };
        out.push(Example { name, input, allow });
    }
    Ok(out)
}

/// Sets the dotted `path` in `target`, creating objects on the way.
pub fn set_path(target: &mut Value, path: &str, value: Value) {
    let mut node = target;
    let mut segments = path.split('.').peekable();
    while let Some(segment) = segments.next() {
        if !node.is_object() {
            *node = Value::Object(Map::new());
        }
        let Some(object) = node.as_object_mut() else {
            return;
        };
        if segments.peek().is_none() {
            object.insert(segment.to_owned(), value);
            return;
        }
        node = object
            .entry(segment.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
    }
}

/// The value at the dotted `path` of `target`, mutably.
pub fn get_path_mut<'a>(target: &'a mut Value, path: &str) -> Option<&'a mut Value> {
    path.split('.')
        .try_fold(target, |node, segment| node.get_mut(segment))
}

/// The value at the dotted `path` of `source`.
#[must_use]
pub fn get_path<'a>(source: &'a Value, path: &str) -> Option<&'a Value> {
    path.split('.')
        .try_fold(source, |node, segment| node.get(segment))
}

fn parse_implementation(id: &str, content: &Value) -> Result<ImplementationDoc, String> {
    let end = id.rfind('~').ok_or("not a GTS instance id")?;
    Ok(ImplementationDoc {
        id: id.to_owned(),
        contract: id[..=end].to_owned(),
        rego: str_field(content, "rego")?.to_owned(),
        entrypoint: str_field(content, "entrypoint")?.to_owned(),
        tests: content
            .get("tests")
            .and_then(Value::as_str)
            .map(str::to_owned),
    })
}

/// The GTS type document of a fact.
#[must_use]
pub fn fact_document(fact: &FactSpec, description: &str) -> Value {
    json!({
        "$id": format!("{GTS_REF}{}", fact.id),
        "$schema": DIALECT,
        "description": description,
        "type": "object",
        "allOf": [{"$ref": format!("{GTS_REF}{FACT_BASE}")}, fact.value],
        "x-gts-traits": {"key": fact.key, "consistency": fact.freshness.to_string()},
    })
}

/// The GTS type document of a contract. `examples` is the authored form
/// (see [`examples`]); it is kept as written.
#[must_use]
pub fn contract_document(contract: &ContractSpec, description: &str, examples: &Value) -> Value {
    let mut facts = Map::new();
    let mut keys = Map::new();
    let mut demands = Map::new();
    for binding in &contract.facts {
        facts.insert(
            binding.alias.clone(),
            json!({"$ref": format!("{GTS_REF}{}", binding.fact)}),
        );
        keys.insert(binding.alias.clone(), json!(binding.key));
        if let Some(demand) = binding.demand {
            demands.insert(binding.alias.clone(), json!(demand.to_string()));
        }
    }
    let aliases: Vec<&String> = facts.keys().collect();
    json!({
        "$id": format!("{GTS_REF}{}", contract.id),
        "$schema": DIALECT,
        "description": description,
        "type": "object",
        "allOf": [
            {"$ref": format!("{GTS_REF}{POLICY_BASE}")},
            {"type": "object", "properties": {"contract": {
                "type": "object", "additionalProperties": false, "properties": {}, "required": []
            }}}
        ],
        "$defs": {
            "request": contract.request,
            "decision": contract.decision,
            "facts": {
                "type": "object",
                "properties": facts,
                "required": aliases,
                "additionalProperties": false
            }
        },
        "x-gts-traits": {
            "action": contract.action,
            "resource_type": contract.resource_type,
            "local": contract.local,
            "fact_keys": keys,
            "fact_consistency": demands,
            "examples": examples
        }
    })
}

/// The GTS instance document of an implementation.
#[must_use]
pub fn implementation_document(implementation: &ImplementationDoc) -> Value {
    let mut document = json!({
        "id": implementation.id,
        "rego": implementation.rego,
        "entrypoint": implementation.entrypoint,
        "priority": 0,
        "contract": {},
    });
    if let Some(tests) = &implementation.tests {
        document["tests"] = json!(tests);
    }
    document
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::json;

    use super::{
        Catalog, ContractSpec, FactBinding, FactSpec, Freshness, Kind, contract_document,
        fact_document, fact_name,
    };

    #[test]
    fn freshness_round_trips() {
        for text in ["strong", "30s", "500ms", "60s"] {
            assert_eq!(Freshness::parse(text).unwrap().to_string(), text);
        }
        assert_eq!(
            Freshness::parse("5m"),
            Some(Freshness::MaxStaleness(Duration::from_secs(300)))
        );
        assert_eq!(Freshness::parse("5 s"), None);
        assert_eq!(Freshness::parse("s"), None);
    }

    #[test]
    fn names_keep_v1_short() {
        assert_eq!(
            fact_name("gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v1~"),
            "accounts.user_profile"
        );
        assert_eq!(
            fact_name("gts.cf.pbac._.fact.v1~cf.accounts._.user_profile.v2~"),
            "accounts.user_profile.v2"
        );
    }

    #[test]
    fn documents_round_trip() {
        let fact = FactSpec {
            id: "gts.cf.pbac._.fact.v1~cf.t._.f.v1~".into(),
            value: json!({"type": "object", "properties": {"a": {"type": "string"}}, "additionalProperties": false}),
            key: json!({"type": "string"}),
            freshness: Freshness::MaxStaleness(Duration::from_secs(30)),
        };
        let contract = ContractSpec {
            id: "gts.cf.pbac._.policy.v1~cf.t._.c.v1~".into(),
            action: "read".into(),
            resource_type: "t.doc".into(),
            local: true,
            request: json!({"type": "object"}),
            decision: json!({"type": "object"}),
            facts: vec![
                FactBinding {
                    alias: "a".into(),
                    fact: fact.id.clone(),
                    key: "resource.properties.id".into(),
                    demand: Some(Freshness::Strong),
                },
                FactBinding {
                    alias: "z".into(),
                    fact: fact.id.clone(),
                    key: "subject.id".into(),
                    demand: None,
                },
            ],
            examples: Vec::new(),
        };
        let mut catalog = Catalog::default();
        assert_eq!(
            catalog
                .insert(&fact.id, &fact_document(&fact, "f"))
                .unwrap(),
            Some(Kind::Fact)
        );
        assert_eq!(
            catalog
                .insert(&contract.id, &contract_document(&contract, "c", &json!([])))
                .unwrap(),
            Some(Kind::Contract)
        );
        assert_eq!(catalog.facts[&fact.id], fact);
        assert_eq!(catalog.contracts[&contract.id], contract);
    }

    #[test]
    fn patches_apply_to_the_first_input() {
        let examples = super::examples(&json!([
            {"name": "allow", "input": {"facts": {"m": {"on": true}}}, "allow": true},
            {"name": "off", "patch": {"facts.m.on": false}, "allow": false}
        ]))
        .unwrap();
        assert_eq!(examples[1].input, json!({"facts": {"m": {"on": false}}}));
        assert!(super::examples(&json!([{"name": "x", "patch": {}, "allow": true}])).is_err());
    }
}

//! Walks JSON Schemas the way a Rego path walks a document: resolves dotted
//! paths, lists the fields a schema declares and builds sample values.
//!
//! Handles `$ref` to fact types (`gts://…`), `allOf` / `anyOf` / `oneOf`,
//! `properties`, `additionalProperties`, `items` and type unions. Local
//! `#/…` references are not followed: the derives inline every subschema.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use serde_json::{Map, Value, json};

use crate::catalog::{FactSpec, GTS_REF};

/// Stands for a `$ref` this walker cannot follow (a local `#/…` reference,
/// a fact missing from the catalog): nothing under it is assumed to exist.
static UNRESOLVED: LazyLock<Value> =
    LazyLock::new(|| json!({"type": "object", "properties": {}, "additionalProperties": false}));

/// Recursion bound; deeper schemas are treated as open.
const MAX_DEPTH: usize = 32;

/// Resolves `gts://` references to fact value schemas.
#[derive(Debug, Clone, Copy)]
pub struct Resolver<'a> {
    facts: &'a BTreeMap<String, FactSpec>,
}

/// Why a path does not exist in a schema.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathError {
    /// The prefix that does exist.
    pub found: String,
    /// The segment that does not.
    pub missing: String,
    /// What the schema has at that level instead.
    pub known: Vec<String>,
    /// The closest known name, if any is close.
    pub suggestion: Option<String>,
}

impl std::fmt::Display for PathError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let at = if self.found.is_empty() {
            String::new()
        } else {
            format!(" under `{}`", self.found)
        };
        write!(f, "no field `{}`{at}", self.missing)?;
        if let Some(suggestion) = &self.suggestion {
            write!(f, "; did you mean `{suggestion}`?")?;
        } else if !self.known.is_empty() {
            write!(f, "; known: {}", self.known.join(", "))?;
        } else {
            f.write_str("; it has no fields")?;
        }
        Ok(())
    }
}

/// What a schema says about one member name.
enum Member<'s> {
    /// Declared: the schemas the member must match.
    Declared(Vec<&'s Value>),
    /// Not declared, but undeclared members are allowed.
    Open,
    /// Not allowed; these are the declared names.
    Absent(BTreeSet<String>),
}

impl<'a> Resolver<'a> {
    /// A resolver over `facts`.
    #[must_use]
    pub const fn new(facts: &'a BTreeMap<String, FactSpec>) -> Self {
        Self { facts }
    }

    /// The schemas `schema` stands for after following `$ref` and `allOf`
    /// (an intersection) and `anyOf` / `oneOf` (a union).
    fn expand<'s>(self, schema: &'s Value, depth: usize, out: &mut Vec<&'s Value>)
    where
        'a: 's,
    {
        if depth > MAX_DEPTH {
            return;
        }
        if let Some(reference) = schema.get("$ref").and_then(Value::as_str) {
            match reference
                .strip_prefix(GTS_REF)
                .and_then(|target| self.facts.get(target))
            {
                Some(fact) => self.expand(&fact.value, depth + 1, out),
                None => out.push(&UNRESOLVED),
            }
        }
        out.push(schema);
        for keyword in ["allOf", "anyOf", "oneOf"] {
            if let Some(branches) = schema.get(keyword).and_then(Value::as_array) {
                for branch in branches {
                    self.expand(branch, depth + 1, out);
                }
            }
        }
    }

    fn member<'s>(self, schema: &'s Value, name: &str, depth: usize) -> Member<'s>
    where
        'a: 's,
    {
        let mut nodes = Vec::new();
        self.expand(schema, depth, &mut nodes);
        let mut declared = Vec::new();
        let mut known = BTreeSet::new();
        let mut open = false;
        let mut constrained = false;
        for node in nodes {
            match node {
                Value::Bool(true) => open = true,
                Value::Object(object) => {
                    let properties = object.get("properties").and_then(Value::as_object);
                    if let Some(properties) = properties {
                        constrained = true;
                        known.extend(properties.keys().cloned());
                        if let Some(child) = properties.get(name) {
                            declared.push(child);
                        }
                    }
                    if let Some(items) = object.get("items")
                        && name.parse::<usize>().is_ok()
                    {
                        declared.push(items);
                    }
                    match object.get("additionalProperties") {
                        Some(Value::Bool(false)) => constrained = true,
                        Some(extra @ Value::Object(_)) => declared.push(extra),
                        Some(_) => open = true,
                        None => open |= is_open_object(object),
                    }
                }
                _ => {}
            }
        }
        if !declared.is_empty() {
            Member::Declared(declared)
        } else if open && !constrained {
            Member::Open
        } else {
            Member::Absent(known)
        }
    }

    /// Checks that `path` (dotted, relative to `schema`) can exist.
    ///
    /// # Errors
    ///
    /// The first segment the schema does not declare, with a suggestion.
    pub fn resolve(self, schema: &Value, path: &str) -> Result<(), PathError> {
        let mut current: Vec<&Value> = vec![schema];
        let mut found = Vec::new();
        for segment in path.split('.').filter(|s| !s.is_empty()) {
            let mut next = Vec::new();
            let mut known = BTreeSet::new();
            let mut open = false;
            for node in &current {
                match self.member(node, segment, 0) {
                    Member::Declared(children) => next.extend(children),
                    Member::Open => open = true,
                    Member::Absent(names) => known.extend(names),
                }
            }
            if next.is_empty() {
                if open {
                    return Ok(());
                }
                let known: Vec<String> = known.into_iter().collect();
                return Err(PathError {
                    found: found.join("."),
                    missing: segment.to_owned(),
                    known: known.clone(),
                    suggestion: closest(segment, &known),
                });
            }
            found.push(segment);
            current = next;
        }
        Ok(())
    }

    /// The schemas reached by `path`, or `None` where it leaves them.
    fn walk<'s>(self, schema: &'s Value, path: &str) -> Option<Vec<&'s Value>>
    where
        'a: 's,
    {
        let mut current: Vec<&Value> = vec![schema];
        for segment in path.split('.').filter(|s| !s.is_empty()) {
            let mut next = Vec::new();
            for node in &current {
                if let Member::Declared(children) = self.member(node, segment, 0) {
                    next.extend(children);
                }
            }
            if next.is_empty() {
                return None;
            }
            current = next;
        }
        Some(current)
    }

    /// Whether every segment of `path` is a required property on the way.
    #[must_use]
    pub fn required(self, schema: &Value, path: &str) -> bool {
        let mut current: Vec<&Value> = vec![schema];
        for segment in path.split('.').filter(|s| !s.is_empty()) {
            let mut nodes = Vec::new();
            for node in &current {
                self.expand(node, 0, &mut nodes);
            }
            let required = nodes.iter().any(|n| {
                n.get("required")
                    .and_then(Value::as_array)
                    .is_some_and(|r| r.iter().any(|v| v.as_str() == Some(segment)))
            });
            if !required {
                return false;
            }
            let Some(next) = self.walk_one(&current, segment) else {
                return false;
            };
            current = next;
        }
        true
    }

    fn walk_one<'s>(self, current: &[&'s Value], segment: &str) -> Option<Vec<&'s Value>>
    where
        'a: 's,
    {
        let mut next = Vec::new();
        for node in current {
            if let Member::Declared(children) = self.member(node, segment, 0) {
                next.extend(children);
            }
        }
        (!next.is_empty()).then_some(next)
    }

    /// The JSON types the value at `path` may have, when the schema says.
    #[must_use]
    pub fn types_at(self, schema: &Value, path: &str) -> Option<BTreeSet<String>> {
        let mut nodes = Vec::new();
        for node in self.walk(schema, path)? {
            self.expand(node, 0, &mut nodes);
        }
        let mut types = BTreeSet::new();
        for node in nodes {
            match node.get("type") {
                Some(Value::String(t)) => {
                    types.insert(t.clone());
                }
                Some(Value::Array(list)) => {
                    types.extend(list.iter().filter_map(Value::as_str).map(str::to_owned));
                }
                _ => {}
            }
        }
        (!types.is_empty()).then_some(types)
    }

    /// Every field path `schema` declares, nested ones included
    /// (`limits`, `limits.max_output_tokens`).
    #[must_use]
    pub fn fields(self, schema: &Value) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        self.collect_fields(schema, "", 0, &mut out);
        out
    }

    fn collect_fields(
        self,
        schema: &Value,
        prefix: &str,
        depth: usize,
        out: &mut BTreeSet<String>,
    ) {
        if depth > MAX_DEPTH {
            return;
        }
        let mut nodes = Vec::new();
        self.expand(schema, depth, &mut nodes);
        for node in nodes {
            if let Some(properties) = node.get("properties").and_then(Value::as_object) {
                for (name, child) in properties {
                    let path = if prefix.is_empty() {
                        name.clone()
                    } else {
                        format!("{prefix}.{name}")
                    };
                    self.collect_fields(child, &path, depth + 1, out);
                    out.insert(path);
                }
            }
        }
    }

    /// A value `schema` accepts: with only the required fields (`Sample::Min`)
    /// or with every declared field (`Sample::Max`).
    #[must_use]
    pub fn sample(self, schema: &Value, mode: Sample) -> Value {
        self.sample_at(schema, mode, 0)
    }

    fn sample_at(self, schema: &Value, mode: Sample, depth: usize) -> Value {
        if depth > MAX_DEPTH {
            return Value::Null;
        }
        if let Some(target) = schema
            .get("$ref")
            .and_then(Value::as_str)
            .and_then(|r| r.strip_prefix(GTS_REF))
        {
            return self
                .facts
                .get(target)
                .map_or(Value::Null, |f| self.sample_at(&f.value, mode, depth + 1));
        }
        let Some(object) = schema.as_object() else {
            return Value::Null;
        };
        if let Some(value) = object.get("const") {
            return value.clone();
        }
        if let Some(values) = object.get("enum").and_then(Value::as_array) {
            let pick = match mode {
                Sample::Min => values.first(),
                Sample::Max => values.iter().rfind(|v| !v.is_null()),
            };
            return pick.cloned().unwrap_or(Value::Null);
        }
        if let Some(branches) = object.get("allOf").and_then(Value::as_array) {
            let mut merged = Value::Null;
            for branch in branches {
                merge(&mut merged, self.sample_at(branch, mode, depth + 1));
            }
            let own = self.sample_own(object, mode, depth);
            merge(&mut merged, own);
            return merged;
        }
        for keyword in ["anyOf", "oneOf"] {
            if let Some(branches) = object.get(keyword).and_then(Value::as_array) {
                let branch = branches
                    .iter()
                    .find(|b| b.get("type").and_then(Value::as_str) != Some("null"))
                    .or_else(|| branches.first());
                return branch.map_or(Value::Null, |b| self.sample_at(b, mode, depth + 1));
            }
        }
        self.sample_own(object, mode, depth)
    }

    fn sample_own(self, object: &Map<String, Value>, mode: Sample, depth: usize) -> Value {
        let kind = match object.get("type") {
            Some(Value::String(kind)) => kind.as_str(),
            Some(Value::Array(kinds)) => kinds
                .iter()
                .filter_map(Value::as_str)
                .find(|k| *k != "null")
                .unwrap_or("null"),
            _ if object.contains_key("properties") => "object",
            _ => return Value::Null,
        };
        match kind {
            "object" => {
                let required: BTreeSet<&str> = object
                    .get("required")
                    .and_then(Value::as_array)
                    .map(|r| r.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();
                let mut out = Map::new();
                if let Some(properties) = object.get("properties").and_then(Value::as_object) {
                    for (name, child) in properties {
                        if mode == Sample::Max || required.contains(name.as_str()) {
                            out.insert(name.clone(), self.sample_at(child, mode, depth + 1));
                        }
                    }
                }
                Value::Object(out)
            }
            "array" => match (mode, object.get("items")) {
                (Sample::Max, Some(items)) => json!([self.sample_at(items, mode, depth + 1)]),
                _ => json!([]),
            },
            "string" => sample_string(object, mode),
            "integer" | "number" => {
                let bound = match mode {
                    Sample::Min => object.get("minimum"),
                    Sample::Max => object.get("maximum"),
                };
                bound.cloned().unwrap_or_else(|| match mode {
                    Sample::Min => json!(0),
                    Sample::Max => json!(1),
                })
            }
            "boolean" => json!(mode == Sample::Max),
            _ => Value::Null,
        }
    }
}

/// Which sample [`Resolver::sample`] builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Sample {
    /// Required fields only; empty arrays, zero, `false`.
    Min,
    /// Every declared field; one-element arrays.
    Max,
}

fn sample_string(object: &Map<String, Value>, mode: Sample) -> Value {
    let text = match object.get("format").and_then(Value::as_str) {
        Some("uuid") => "00000000-0000-0000-0000-000000000000",
        Some("date-time") => "1970-01-01T00:00:00Z",
        Some("date") => "1970-01-01",
        _ if mode == Sample::Min => "",
        _ => "x",
    };
    json!(text)
}

fn merge(into: &mut Value, from: Value) {
    match (into, from) {
        (Value::Object(target), Value::Object(source)) => {
            for (key, value) in source {
                merge(target.entry(key).or_insert(Value::Null), value);
            }
        }
        (slot, value) if !value.is_null() => *slot = value,
        _ => {}
    }
}

/// An object schema with no `properties` and no `additionalProperties`
/// accepts any member.
fn is_open_object(object: &Map<String, Value>) -> bool {
    !object.contains_key("properties")
        && !object.contains_key("$ref")
        && !object.contains_key("items")
        && !matches!(object.get("type"), Some(Value::String(t)) if t != "object")
}

/// Closes every object level that declares `properties` and says nothing
/// about undeclared ones: GTS can only evolve a closed level compatibly
/// (adding an optional field to an open level narrows what it accepts).
pub fn close_objects(schema: &mut Value) {
    match schema {
        Value::Object(object) => {
            if object.contains_key("properties") && !object.contains_key("additionalProperties") {
                object.insert("additionalProperties".to_owned(), Value::Bool(false));
            }
            for value in object.values_mut() {
                close_objects(value);
            }
        }
        Value::Array(items) => items.iter_mut().for_each(close_objects),
        _ => {}
    }
}

/// The closest of `candidates` to `word`, if it is a plausible typo.
#[must_use]
pub fn closest(word: &str, candidates: &[String]) -> Option<String> {
    let limit = word.chars().count().div_euclid(3).max(2);
    candidates
        .iter()
        .map(|c| (edit_distance(word, c), c))
        .filter(|(d, _)| *d <= limit)
        .min()
        .map(|(_, c)| c.clone())
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = (above + 1)
                .min(row[j] + 1)
                .min(diagonal + usize::from(ca != *cb));
            diagonal = above;
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::time::Duration;

    use serde_json::json;

    use super::{Resolver, Sample, close_objects};
    use crate::catalog::{FactSpec, Freshness};

    fn facts() -> BTreeMap<String, FactSpec> {
        let mut value = json!({
            "type": "object",
            "properties": {
                "roles": {"type": "array", "items": {"type": "string", "enum": ["member", "admin"]}},
                "limits": {"type": "object", "properties": {"max_output_tokens": {"type": "integer", "minimum": 0}},
                           "required": ["max_output_tokens"]},
                "nick": {"type": ["string", "null"]}
            },
            "required": ["roles", "limits"]
        });
        close_objects(&mut value);
        let fact = FactSpec {
            id: "gts.cf.pbac._.fact.v1~cf.t._.p.v1~".into(),
            value,
            key: json!({"type": "string"}),
            freshness: Freshness::MaxStaleness(Duration::from_secs(1)),
        };
        BTreeMap::from([(fact.id.clone(), fact)])
    }

    #[test]
    fn nested_paths_resolve_through_refs() {
        let facts = facts();
        let resolver = Resolver::new(&facts);
        let schema = json!({"$ref": "gts://gts.cf.pbac._.fact.v1~cf.t._.p.v1~"});
        resolver.resolve(&schema, "roles").unwrap();
        resolver
            .resolve(&schema, "limits.max_output_tokens")
            .unwrap();
        resolver.resolve(&schema, "roles.0").unwrap();
        let err = resolver
            .resolve(&schema, "limits.max_output_tokenz")
            .unwrap_err();
        assert_eq!(err.found, "limits");
        assert_eq!(err.suggestion.as_deref(), Some("max_output_tokens"));
        let err = resolver.resolve(&schema, "rolez").unwrap_err();
        assert_eq!(err.suggestion.as_deref(), Some("roles"));
        assert!(err.to_string().contains("did you mean `roles`"));
        assert!(
            resolver.resolve(&schema, "roles.name").is_err(),
            "arrays have no fields"
        );
    }

    #[test]
    fn open_levels_accept_anything() {
        let facts = BTreeMap::new();
        let resolver = Resolver::new(&facts);
        resolver
            .resolve(&json!({"type": "object"}), "anything.at.all")
            .unwrap();
        resolver.resolve(&json!(true), "x").unwrap();
        assert!(
            resolver
                .resolve(&json!({"type": "object", "properties": {"a": {}}, "additionalProperties": false}), "b")
                .is_err()
        );
    }

    #[test]
    fn fields_and_samples() {
        let facts = facts();
        let resolver = Resolver::new(&facts);
        let schema = &facts["gts.cf.pbac._.fact.v1~cf.t._.p.v1~"].value;
        assert_eq!(
            resolver.fields(schema).into_iter().collect::<Vec<_>>(),
            ["limits", "limits.max_output_tokens", "nick", "roles"]
        );
        assert_eq!(
            resolver.sample(schema, Sample::Min),
            json!({"roles": [], "limits": {"max_output_tokens": 0}})
        );
        assert_eq!(
            resolver.sample(schema, Sample::Max),
            json!({"roles": ["admin"], "limits": {"max_output_tokens": 1}, "nick": "x"})
        );
    }
}

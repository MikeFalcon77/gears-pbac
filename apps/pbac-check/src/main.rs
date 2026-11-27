//! `pbac-check`: the checks the runtime runs before activating a policy,
//! for CI.
//!
//! ```text
//! pbac-check verify  --contract <id> --rego <file> [--tests <file>] [--entrypoint decision]
//! pbac-check impact  --fact <id> --schema <file>      # in the fact owner's CI
//! pbac-check readers --fact <id>                      # who reads which field
//! pbac-check export                                   # registry snapshot of the linked SDKs
//! pbac-check manifest                                 # operator manifest pinning the linked defaults
//!
//! common: [--snapshot <file>] [--min-coverage <percent>]
//! ```
//!
//! The registry is the GTS documents of the SDKs linked into this binary,
//! overlaid with `--snapshot` (a JSON object of GTS id to document, as
//! `export` prints it, e.g. taken from a deployed types-registry). Exit
//! status 1 means something is refused.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use anyhow::{Context, bail};
use pbac_verify::{Catalog, ImplementationDoc, Options, Severity};
use serde_json::{Value, json};

/// Forces the linker to keep the SDKs, whose GTS declarations are the
/// default registry content.
fn link_sdks() -> [&'static str; 2] {
    [
        models_sdk::USE_MODEL_DEFAULT,
        accounts_sdk::OPEN_SESSION_DEFAULT,
    ]
}

struct Args {
    command: String,
    flags: BTreeMap<String, String>,
}

impl Args {
    fn parse() -> anyhow::Result<Self> {
        let mut raw = std::env::args().skip(1);
        let command = raw.next().unwrap_or_else(|| "help".to_owned());
        let mut flags = BTreeMap::new();
        while let Some(flag) = raw.next() {
            let name = flag
                .strip_prefix("--")
                .with_context(|| format!("expected a `--flag`, got `{flag}`"))?;
            let value = raw
                .next()
                .with_context(|| format!("`--{name}` needs a value"))?;
            flags.insert(name.to_owned(), value);
        }
        Ok(Self { command, flags })
    }

    fn get(&self, name: &str) -> Option<&str> {
        self.flags.get(name).map(String::as_str)
    }

    fn require(&self, name: &str) -> anyhow::Result<&str> {
        self.get(name)
            .with_context(|| format!("`{}` needs `--{name}`", self.command))
    }

    fn read(&self, name: &str) -> anyhow::Result<String> {
        let path = self.require(name)?;
        std::fs::read_to_string(path).with_context(|| format!("reading `{path}`"))
    }

    fn options(&self) -> anyhow::Result<Options> {
        Ok(Options {
            min_coverage: self
                .get("min-coverage")
                .map(str::parse)
                .transpose()
                .context("`--min-coverage` is a percentage")?,
            ..Options::default()
        })
    }
}

/// PBAC documents of the linked SDKs, by GTS id.
fn linked_documents() -> anyhow::Result<BTreeMap<String, Value>> {
    let ours = |id: &str| {
        id.starts_with(pbac::gts::FACT_BASE_TYPE) || id.starts_with(pbac::gts::POLICY_BASE_TYPE)
    };
    let mut documents = BTreeMap::new();
    for entry in toolkit_gts::inventory::iter::<toolkit_gts::InventoryTypeSchema> {
        if ours(entry.type_id) {
            documents.insert(
                entry.type_id.to_owned(),
                serde_json::from_str(&(entry.schema_fn)())?,
            );
        }
    }
    for entry in toolkit_gts::inventory::iter::<toolkit_gts::InventoryInstance> {
        if ours(entry.instance_id) {
            documents.insert(entry.instance_id.to_owned(), (entry.payload_fn)());
        }
    }
    Ok(documents)
}

fn documents(args: &Args) -> anyhow::Result<BTreeMap<String, Value>> {
    let mut documents = linked_documents()?;
    if args.get("snapshot").is_some() {
        let snapshot: BTreeMap<String, Value> =
            serde_json::from_str(&args.read("snapshot")?).context("the snapshot")?;
        documents.extend(snapshot);
    }
    Ok(documents)
}

fn catalog(args: &Args) -> anyhow::Result<Catalog> {
    let mut catalog = Catalog::default();
    for (id, content) in documents(args)? {
        catalog.insert(&id, &content)?;
    }
    Ok(catalog)
}

fn short(id: &str) -> String {
    let parts: Vec<&str> = id.trim_end_matches('~').rsplit('~').take(2).collect();
    match parts.as_slice() {
        [own, contract] => format!("{}/{}", name_of(contract), name_of(own)),
        _ => id.to_owned(),
    }
}

fn name_of(segment: &str) -> &str {
    segment.split('.').nth(3).unwrap_or(segment)
}

fn verify_command(args: &Args) -> anyhow::Result<bool> {
    let catalog = catalog(args)?;
    let contract = args.require("contract")?.to_owned();
    let tests = match args.get("tests") {
        Some(_) => Some(args.read("tests")?),
        None => None,
    };
    let implementation = ImplementationDoc {
        id: format!("{contract}cf.pbac_check._.candidate.v1"),
        contract,
        rego: args.read("rego")?,
        entrypoint: args.get("entrypoint").unwrap_or("decision").to_owned(),
        tests,
    };
    let verified = pbac_verify::verify(&catalog, &implementation, &args.options()?, None)?;
    print!("{}", verified.report);
    let ok = verified.report.is_ok();
    println!("{}", if ok { "OK" } else { "REFUSED" });
    Ok(ok)
}

/// A fact schema file: a whole fact type document or just its value schema.
fn proposed_value(text: &str) -> anyhow::Result<Value> {
    let document: Value = serde_json::from_str(text).context("the schema file")?;
    if document.get("x-gts-traits").is_none() {
        return Ok(document);
    }
    let mut probe = Catalog::default();
    let id = format!("{}cf.pbac_check._.proposed.v1~", pbac::gts::FACT_BASE_TYPE);
    probe.insert(&id, &document)?;
    probe
        .facts
        .remove(&id)
        .map(|f| f.value)
        .context("not a fact document")
}

fn impact_command(args: &Args) -> anyhow::Result<bool> {
    let catalog = catalog(args)?;
    let fact = args.require("fact")?;
    let Some(current) = catalog.facts.get(fact) else {
        bail!("fact `{fact}` is not in the registry");
    };
    let proposed = proposed_value(&args.read("schema")?)?;
    println!("fact {fact}");
    let (verdict, reasons) = gts::check_backward_compatibility(&current.value, &proposed);
    println!(
        "  as a revision of the same id: {verdict}{}",
        match verdict {
            gts::CompatibilityVerdict::Compatible => String::new(),
            _ => format!(
                " ({}); types-registry refuses it, publish a new major",
                reasons.join("; ")
            ),
        }
    );
    let impacts = pbac_verify::impact(&catalog, fact, proposed, &args.options()?);
    println!("  implementations that read it: {}", impacts.len());
    let mut ok = true;
    for impact in &impacts {
        let label = if impact.breaks() { "BREAKS" } else { "ok" };
        println!("  {label:<7}{}", short(&impact.implementation));
        for finding in impact
            .report
            .findings
            .iter()
            .filter(|f| f.severity == Severity::Error)
        {
            println!("           {finding}");
        }
        ok &= !impact.breaks();
    }
    Ok(ok && verdict.is_compatible())
}

fn readers_command(args: &Args) -> anyhow::Result<bool> {
    let catalog = catalog(args)?;
    let fact = args.require("fact")?;
    if !catalog.facts.contains_key(fact) {
        bail!("fact `{fact}` is not in the registry");
    }
    let readers = pbac_verify::readers(&catalog, fact, &args.options()?);
    println!("fact {fact}");
    let width = readers.fields.keys().map(String::len).max().unwrap_or(0);
    for (field, who) in &readers.fields {
        let who = if who.is_empty() {
            "nobody".to_owned()
        } else {
            who.iter().map(|i| short(i)).collect::<Vec<_>>().join(", ")
        };
        println!("  {field:<width$}  <- {who}");
    }
    if !readers.whole.is_empty() {
        let whole: Vec<String> = readers.whole.iter().map(|i| short(i)).collect();
        println!("  (whole value) <- {}", whole.join(", "));
    }
    for (implementation, reason) in &readers.unreadable {
        println!("  ? {}: {reason}", short(implementation));
    }
    Ok(true)
}

fn manifest_command(args: &Args) -> anyhow::Result<bool> {
    let catalog = catalog(args)?;
    let mut manifest = serde_json::Map::new();
    let contracts: BTreeSet<&String> = catalog
        .implementations
        .values()
        .map(|i| &i.contract)
        .collect();
    for contract in contracts {
        let Some(chosen) = catalog
            .implementations
            .values()
            .filter(|i| &i.contract == contract)
            .find(|i| i.id.ends_with("._.default.v1"))
        else {
            continue;
        };
        manifest.insert(
            contract.clone(),
            json!({
                "instance": chosen.id,
                "sha256": pbac::policy_digest(&chosen.entrypoint, &chosen.rego),
                "snapshot": {"entrypoint": chosen.entrypoint, "rego": chosen.rego, "resource_version": 1}
            }),
        );
    }
    println!("{}", serde_json::to_string_pretty(&manifest)?);
    Ok(true)
}

fn run() -> anyhow::Result<bool> {
    let args = Args::parse()?;
    match args.command.as_str() {
        "verify" => verify_command(&args),
        "impact" => impact_command(&args),
        "readers" => readers_command(&args),
        "export" => {
            println!("{}", serde_json::to_string_pretty(&documents(&args)?)?);
            Ok(true)
        }
        "manifest" => manifest_command(&args),
        _ => {
            println!(
                "pbac-check verify|impact|readers|export|manifest (see the crate docs)\n\
                 linked: {}",
                link_sdks().join(", ")
            );
            Ok(args.command == "help")
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(error) => {
            eprintln!("error: {error:#}");
            ExitCode::from(2)
        }
    }
}

use std::collections::BTreeSet;

use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::{Data, DeriveInput, Fields, Ident, LitStr, Token, Type};

use crate::duration::parse_millis;
use crate::fact::{FACT_BASE, parse_segment};

/// The GTS id of the contract base type.
const POLICY_BASE: &str = "gts.cf.pbac._.policy.v1~";

enum KeySource {
    Subject,
    Tenant,
    Field(Ident),
}

impl KeySource {
    fn path(&self) -> String {
        match self {
            Self::Subject => "subject.id".to_owned(),
            Self::Tenant => "subject.properties.tenant_id".to_owned(),
            Self::Field(field) => format!("resource.properties.{field}"),
        }
    }
}

enum ConsistencySpec {
    Strong(Span),
    MaxStaleness(u64),
}

/// Another gear's fact by GTS segment, or an own fact by Rust type.
enum FactRef {
    Id(LitStr),
    Type(Box<Type>),
}

struct FactSpec {
    alias: Ident,
    fact: FactRef,
    key: Option<KeySource>,
    consistency: Option<ConsistencySpec>,
}

impl Parse for FactSpec {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let alias: Ident = input.parse()?;
        input.parse::<Token![=]>()?;
        let fact = if input.peek(LitStr) {
            let id: LitStr = input.parse()?;
            parse_segment(&id, "fact")?;
            FactRef::Id(id)
        } else {
            FactRef::Type(Box::new(input.parse()?))
        };
        let mut spec = Self {
            alias,
            fact,
            key: None,
            consistency: None,
        };
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let option: Ident = input.parse()?;
            input.parse::<Token![=]>()?;
            if option == "key" {
                if spec.key.is_some() {
                    return Err(syn::Error::new(option.span(), "`key` is given twice"));
                }
                let key: Ident = input.parse()?;
                spec.key = Some(if key == "subject" {
                    KeySource::Subject
                } else if key == "tenant" {
                    KeySource::Tenant
                } else {
                    KeySource::Field(key)
                });
            } else if option == "consistency" {
                if spec.consistency.is_some() {
                    return Err(syn::Error::new(
                        option.span(),
                        "`consistency` is given twice",
                    ));
                }
                spec.consistency = Some(if input.peek(LitStr) {
                    ConsistencySpec::MaxStaleness(parse_millis(&input.parse::<LitStr>()?)?)
                } else {
                    let mode: Ident = input.parse()?;
                    if mode != "strong" {
                        return Err(syn::Error::new(
                            mode.span(),
                            "expected `strong` or a duration such as \"5s\"",
                        ));
                    }
                    ConsistencySpec::Strong(mode.span())
                });
            } else {
                return Err(syn::Error::new(
                    option.span(),
                    "expected `key = subject | tenant | <field>` or `consistency = ...`",
                ));
            }
        }
        Ok(spec)
    }
}

#[derive(Default)]
struct Args {
    contract: Option<LitStr>,
    action: Option<LitStr>,
    resource: Option<LitStr>,
    decision: Option<Type>,
    examples: Option<LitStr>,
    description: Option<LitStr>,
    guard: Option<syn::Path>,
    local: bool,
    facts: Vec<FactSpec>,
}

fn set<T>(
    slot: &mut Option<T>,
    value: T,
    meta: &syn::meta::ParseNestedMeta<'_>,
) -> syn::Result<()> {
    if slot.replace(value).is_some() {
        return Err(meta.error("this `policy` argument is given twice"));
    }
    Ok(())
}

fn parse_args(input: &DeriveInput) -> syn::Result<Args> {
    let mut args = Args::default();
    for attr in input.attrs.iter().filter(|a| a.path().is_ident("policy")) {
        attr.parse_nested_meta(|meta| {
            let path = &meta.path;
            if path.is_ident("contract") {
                let id: LitStr = meta.value()?.parse()?;
                parse_segment(&id, "contract")?;
                set(&mut args.contract, id, &meta)
            } else if path.is_ident("action") {
                set(&mut args.action, meta.value()?.parse()?, &meta)
            } else if path.is_ident("resource") {
                set(&mut args.resource, meta.value()?.parse()?, &meta)
            } else if path.is_ident("decision") {
                set(&mut args.decision, meta.value()?.parse()?, &meta)
            } else if path.is_ident("examples") {
                set(&mut args.examples, meta.value()?.parse()?, &meta)
            } else if path.is_ident("description") {
                set(&mut args.description, meta.value()?.parse()?, &meta)
            } else if path.is_ident("guard") {
                set(&mut args.guard, meta.value()?.parse()?, &meta)
            } else if path.is_ident("local") {
                if args.local {
                    return Err(meta.error("this `policy` argument is given twice"));
                }
                args.local = true;
                Ok(())
            } else if path.is_ident("fact") {
                let content;
                syn::parenthesized!(content in meta.input);
                args.facts.push(content.parse()?);
                Ok(())
            } else {
                Err(meta.error(
                    "unknown `policy` argument; expected `contract`, `action`, `resource`, \
                     `decision`, `examples`, `description`, `guard`, `local` or `fact(...)`",
                ))
            }
        })?;
    }
    Ok(args)
}

/// Named fields of the struct, and the one marked `#[policy(resource_id)]`.
fn inspect_fields(input: &DeriveInput) -> syn::Result<(BTreeSet<String>, Option<Ident>)> {
    let Data::Struct(data) = &input.data else {
        return Err(syn::Error::new_spanned(
            &input.ident,
            "a policy request must be a struct",
        ));
    };
    let mut names = BTreeSet::new();
    let mut resource_id: Option<Ident> = None;
    if let Fields::Named(fields) = &data.fields {
        for field in &fields.named {
            let Some(ident) = &field.ident else { continue };
            names.insert(ident.to_string());
            for attr in field.attrs.iter().filter(|a| a.path().is_ident("policy")) {
                attr.parse_nested_meta(|meta| {
                    if !meta.path.is_ident("resource_id") {
                        return Err(meta.error("expected `resource_id`"));
                    }
                    if resource_id.is_some() {
                        return Err(meta.error("only one field can be the `resource_id`"));
                    }
                    resource_id = Some(ident.clone());
                    Ok(())
                })?;
            }
        }
    }
    Ok((names, resource_id))
}

fn validate(args: &Args, ident: &Ident, fields: &BTreeSet<String>) -> syn::Result<()> {
    let mut aliases = BTreeSet::new();
    for fact in &args.facts {
        if !aliases.insert(fact.alias.to_string()) {
            return Err(syn::Error::new(fact.alias.span(), "duplicate fact alias"));
        }
        let Some(key) = &fact.key else {
            return Err(syn::Error::new(
                fact.alias.span(),
                format!(
                    "fact `{}` needs `key = subject | tenant | <field>`: where its key comes from",
                    fact.alias
                ),
            ));
        };
        let reserved = match key {
            KeySource::Subject => Some("subject"),
            KeySource::Tenant => Some("tenant"),
            KeySource::Field(_) => None,
        };
        if let Some(reserved) = reserved
            && fields.contains(reserved)
        {
            return Err(syn::Error::new(
                fact.alias.span(),
                format!(
                    "`{ident}` has a field named `{reserved}`, which is ambiguous with the \
                     security-context key `{reserved}`; rename the field"
                ),
            ));
        }
        if let KeySource::Field(field) = key
            && !fields.contains(&field.to_string())
        {
            return Err(syn::Error::new(
                field.span(),
                format!("`{field}` is neither `subject`, `tenant` nor a named field of `{ident}`"),
            ));
        }
        if args.local
            && let Some(ConsistencySpec::Strong(span)) = &fact.consistency
        {
            return Err(syn::Error::new(
                *span,
                "a `local` policy cannot demand `strong` consistency: it would always need I/O",
            ));
        }
    }
    Ok(())
}

/// Reads the examples file at expansion time, so a malformed one is a
/// compile error, and returns its path for `include_str!`.
fn examples_path(lit: &LitStr) -> syn::Result<String> {
    let dir = std::env::var("CARGO_MANIFEST_DIR")
        .map_err(|_| syn::Error::new(lit.span(), "CARGO_MANIFEST_DIR is not set"))?;
    let path = std::path::Path::new(&dir).join(lit.value());
    let text = std::fs::read_to_string(&path).map_err(|e| {
        syn::Error::new(lit.span(), format!("cannot read `{}`: {e}", path.display()))
    })?;
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(serde_json::Value::Array(_)) => {}
        Ok(_) => {
            return Err(syn::Error::new(
                lit.span(),
                "the examples file must be a JSON array",
            ));
        }
        Err(e) => {
            return Err(syn::Error::new(
                lit.span(),
                format!("the examples file is not JSON: {e}"),
            ));
        }
    }
    Ok(path.display().to_string())
}

fn consistency_tokens(spec: Option<&ConsistencySpec>) -> TokenStream {
    match spec {
        None => quote!(::core::option::Option::None),
        Some(ConsistencySpec::Strong(_)) => {
            quote!(::core::option::Option::Some(::pbac::Consistency::Strong))
        }
        Some(ConsistencySpec::MaxStaleness(ms)) => quote! {
            ::core::option::Option::Some(::pbac::Consistency::BoundedStaleness(
                ::core::time::Duration::from_millis(#ms)
            ))
        },
    }
}

/// Compile-time checks for facts named by Rust type: the key converts to the
/// fact's key type, and a `local` policy reads only cacheable facts.
fn typed_checks(args: &Args, ident: &Ident) -> TokenStream {
    let keys = args.facts.iter().filter_map(|fact| {
        let FactRef::Type(ty) = &fact.fact else {
            return None;
        };
        let key = match fact.key.as_ref()? {
            KeySource::Subject => quote!(ctx.subject_id()),
            KeySource::Tenant => quote!(ctx.subject_tenant_id()),
            KeySource::Field(field) => quote!(::core::clone::Clone::clone(&request.#field)),
        };
        Some(quote! {
            let _: <#ty as ::pbac::Fact>::Key = ::core::convert::Into::into(#key);
        })
    });
    let cached = args.local.then(|| {
        let tys = args.facts.iter().filter_map(|f| match &f.fact {
            FactRef::Type(ty) => Some(ty),
            FactRef::Id(_) => None,
        });
        let span = ident.span();
        quote::quote_spanned! {span=>
            impl ::pbac::LocalPolicy for #ident {}
            const _: () = {
                const fn assert_cached<T: ::pbac::CachedFact>() {}
                #( assert_cached::<#tys>(); )*
            };
        }
    });
    quote! {
        const _: () = {
            #[allow(dead_code, clippy::used_underscore_binding)]
            fn keys(ctx: &::pbac::__private::SecurityContext, request: &#ident) {
                #(#keys)*
            }
        };
        #cached
    }
}

pub fn expand(input: &DeriveInput) -> syn::Result<TokenStream> {
    let ident = &input.ident;
    if !input.generics.params.is_empty() {
        return Err(syn::Error::new_spanned(
            &input.generics,
            "generic policies are not supported",
        ));
    }
    let args = parse_args(input)?;
    let (fields, resource_id_field) = inspect_fields(input)?;
    validate(&args, ident, &fields)?;

    let missing =
        |what: &str| syn::Error::new_spanned(ident, format!("`#[policy(...)]` needs `{what}`"));
    let segment = args
        .contract
        .as_ref()
        .ok_or_else(|| missing("contract = \"vendor.package._.name.v1\""))?;
    let contract = format!("{POLICY_BASE}{}~", segment.value());
    let action = args
        .action
        .as_ref()
        .ok_or_else(|| missing("action = \"...\""))?;
    let resource = args
        .resource
        .as_ref()
        .ok_or_else(|| missing("resource = \"...\""))?;
    let examples = args
        .examples
        .as_ref()
        .ok_or_else(|| missing("examples = \"policies/<name>.examples.json\""))?;
    let examples = examples_path(examples)?;
    let description = args.description.as_ref().map_or_else(
        || format!("Policy contract {}", segment.value()),
        LitStr::value,
    );
    let decision = args
        .decision
        .as_ref()
        .map_or_else(|| quote!(::pbac::Decision), |ty| quote!(#ty));
    let decls = args.facts.iter().map(|fact| {
        let alias = fact.alias.to_string();
        let id = match &fact.fact {
            FactRef::Id(id) => {
                let full = format!("{FACT_BASE}{}~", id.value());
                quote!(#full)
            }
            FactRef::Type(ty) => quote!(<#ty as ::pbac::Fact>::TYPE_ID),
        };
        let key = fact.key.as_ref().map(KeySource::path).unwrap_or_default();
        let consistency = consistency_tokens(fact.consistency.as_ref());
        quote!(::pbac::FactDecl { alias: #alias, fact: #id, key: #key, consistency: #consistency })
    });

    let resource_id_fn = resource_id_field.map(|field| {
        quote! {
            fn resource_id(&self) -> ::core::option::Option<::std::string::String> {
                ::core::option::Option::Some(::std::string::ToString::to_string(&self.#field))
            }
        }
    });
    let guard = args.guard.as_ref().map(|path| quote! {
        fn constrain_permit(input: &::pbac::__private::Value, decision: &mut Self::Decision) { #path(input, decision); }
    });
    let local = args.local;
    let checks = typed_checks(&args, ident);
    Ok(quote! {
        impl ::pbac::Policy for #ident {
            type Decision = #decision;
            const CONTRACT: &'static str = #contract;
            const ACTION: &'static str = #action;
            const RESOURCE_TYPE: &'static str = #resource;
            const LOCAL: bool = #local;
            const DECLARED_FACTS: &'static [::pbac::FactDecl] = &[#(#decls),*];
            const EXAMPLES: &'static str = ::core::include_str!(#examples);
            const DESCRIPTION: &'static str = #description;
            #guard
            #resource_id_fn
        }

        #checks

        ::pbac::__private::inventory::submit! {
            ::pbac::PolicyDescriptor::of::<#ident>()
        }

        ::pbac::__private::toolkit_gts::inventory::submit! {
            ::pbac::__private::toolkit_gts::InventoryTypeSchema {
                type_id: #contract,
                schema_fn: ::pbac::gts::contract_type_schema_text::<#ident>,
            }
        }
    })
}

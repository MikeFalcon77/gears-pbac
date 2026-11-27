use std::collections::BTreeSet;

use proc_macro2::{Span, TokenStream};
use quote::quote;
use syn::parse::{Parse, ParseStream};
use syn::{Data, DeriveInput, Fields, Ident, LitStr, Token, Type};

use crate::duration::parse_millis;

enum KeySource {
    Subject,
    Tenant,
    Field(Ident),
}

enum ConsistencySpec {
    Strong(Span),
    MaxStaleness(u64),
}

struct FactSpec {
    alias: Ident,
    ty: Type,
    key: KeySource,
    consistency: Option<ConsistencySpec>,
}

impl Parse for FactSpec {
    fn parse(input: ParseStream<'_>) -> syn::Result<Self> {
        let alias: Ident = input.parse()?;
        input.parse::<Token![:]>()?;
        let ty: Type = input.parse()?;
        input.parse::<Token![=]>()?;
        let key_ident: Ident = input.parse()?;
        let key = if key_ident == "subject" {
            KeySource::Subject
        } else if key_ident == "tenant" {
            KeySource::Tenant
        } else {
            KeySource::Field(key_ident)
        };

        let mut consistency: Option<ConsistencySpec> = None;
        while input.peek(Token![,]) {
            input.parse::<Token![,]>()?;
            if input.is_empty() {
                break;
            }
            let option: Ident = input.parse()?;
            if option != "consistency" {
                return Err(syn::Error::new(
                    option.span(),
                    "expected `consistency = ...`",
                ));
            }
            input.parse::<Token![=]>()?;
            if consistency.is_some() {
                return Err(syn::Error::new(
                    option.span(),
                    "`consistency` is given twice",
                ));
            }
            consistency = Some(if input.peek(LitStr) {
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
        }
        Ok(Self {
            alias,
            ty,
            key,
            consistency,
        })
    }
}

/// `contract = SomeContractV1` (a GTS type) or `contract = "gts.…~"`.
enum ContractRef {
    Type(Box<Type>),
    Id(LitStr),
}

#[derive(Default)]
struct Args {
    contract: Option<ContractRef>,
    action: Option<LitStr>,
    resource: Option<LitStr>,
    decision: Option<Type>,
    document: Option<syn::Path>,
    guard: Option<syn::Path>,
    local: bool,
    facts: Vec<FactSpec>,
}

fn parse_args(input: &DeriveInput) -> syn::Result<Args> {
    let mut args = Args::default();
    for attr in input.attrs.iter().filter(|a| a.path().is_ident("policy")) {
        attr.parse_nested_meta(|meta| {
            let path = &meta.path;
            let duplicate = || meta.error("this `policy` argument is given twice");
            if path.is_ident("contract") {
                if args.contract.is_some() {
                    return Err(duplicate());
                }
                let value = meta.value()?;
                args.contract = Some(if value.peek(LitStr) {
                    let id: LitStr = value.parse()?;
                    if !id.value().ends_with('~') {
                        return Err(syn::Error::new(
                            id.span(),
                            "a contract id is a GTS type id and ends with `~`",
                        ));
                    }
                    ContractRef::Id(id)
                } else {
                    ContractRef::Type(Box::new(value.parse()?))
                });
            } else if path.is_ident("action") {
                if args.action.replace(meta.value()?.parse()?).is_some() {
                    return Err(duplicate());
                }
            } else if path.is_ident("resource") {
                if args.resource.replace(meta.value()?.parse()?).is_some() {
                    return Err(duplicate());
                }
            } else if path.is_ident("decision") {
                if args.decision.replace(meta.value()?.parse()?).is_some() {
                    return Err(duplicate());
                }
            } else if path.is_ident("document") {
                if args.document.replace(meta.value()?.parse()?).is_some() {
                    return Err(duplicate());
                }
            } else if path.is_ident("guard") {
                if args.guard.replace(meta.value()?.parse()?).is_some() {
                    return Err(duplicate());
                }
            } else if path.is_ident("local") {
                if args.local {
                    return Err(duplicate());
                }
                args.local = true;
            } else if path.is_ident("fact") {
                let content;
                syn::parenthesized!(content in meta.input);
                args.facts.push(content.parse()?);
            } else {
                return Err(meta.error(
                    "unknown `policy` argument; expected `contract`, `action`, `resource`, \
                     `decision`, `document`, `guard`, `local` or `fact(...)`",
                ));
            }
            Ok(())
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
        let reserved = match fact.key {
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
        if let KeySource::Field(field) = &fact.key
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
    let contract = match args.contract.as_ref() {
        Some(ContractRef::Type(ty)) => {
            quote!(<#ty as ::pbac::__private::gts::GtsSchema>::TYPE_ID)
        }
        Some(ContractRef::Id(id)) => quote!(#id),
        None => return Err(missing("contract = SomeContractV1")),
    };
    let action = args
        .action
        .as_ref()
        .ok_or_else(|| missing("action = \"...\""))?;
    let resource = args
        .resource
        .as_ref()
        .ok_or_else(|| missing("resource = \"...\""))?;
    let decision = args
        .decision
        .as_ref()
        .map_or_else(|| quote!(::pbac::Decision), |ty| quote!(#ty));
    let decls = args.facts.iter().map(|fact| {
        let alias = fact.alias.to_string();
        let ty = &fact.ty;
        let consistency = match &fact.consistency {
            None => quote!(::core::option::Option::None),
            Some(ConsistencySpec::Strong(_)) => {
                quote!(::core::option::Option::Some(::pbac::Consistency::Strong))
            }
            Some(ConsistencySpec::MaxStaleness(ms)) => quote! {
                ::core::option::Option::Some(::pbac::Consistency::BoundedStaleness(
                    ::core::time::Duration::from_millis(#ms)
                ))
            },
        };
        quote!(::pbac::FactDecl::of::<#ty>(#alias, #consistency))
    });

    let needs = args.facts.iter().map(|fact| {
        let alias = fact.alias.to_string();
        let ty = &fact.ty;
        let key = match &fact.key {
            KeySource::Subject => quote!(::core::convert::Into::into(ctx.subject_id())),
            KeySource::Tenant => quote!(::core::convert::Into::into(ctx.subject_tenant_id())),
            KeySource::Field(field) => quote! {
                ::core::convert::Into::into(::core::clone::Clone::clone(&self.#field))
            },
        };
        quote!(need.fact::<#ty>(#alias, #key);)
    });

    let resource_id_fn = resource_id_field.map(|field| {
        quote! {
            fn resource_id(&self) -> ::core::option::Option<::std::string::String> {
                ::core::option::Option::Some(::std::string::ToString::to_string(&self.#field))
            }
        }
    });

    let local = args.local;
    let local_impl = local.then(|| {
        let tys = args.facts.iter().map(|f| &f.ty);
        let span = ident.span();
        quote::quote_spanned! {span=>
            impl ::pbac::LocalPolicy for #ident {}
            const _: () = {
                const fn assert_cached<T: ::pbac::CachedFact>() {}
                #( assert_cached::<#tys>(); )*
            };
        }
    });

    let document = args
        .document
        .ok_or_else(|| missing("document = contract_document"))?;
    let guard = args.guard.map(|path| quote! {
        fn constrain_permit(input: &::pbac::__private::Value, decision: &mut Self::Decision) { #path(input, decision); }
    });
    Ok(quote! {
        impl ::pbac::Policy for #ident {
            type Decision = #decision;
            const CONTRACT: &'static str = #contract;
            const ACTION: &'static str = #action;
            const RESOURCE_TYPE: &'static str = #resource;
            const DECLARED_FACTS: &'static [::pbac::FactDecl] = &[#(#decls),*];

            fn contract_document() -> ::pbac::ContractDocument { #document() }
            #guard
            #resource_id_fn

            #[allow(unused_variables)]
            fn facts(&self, ctx: &::pbac::__private::SecurityContext, need: &mut ::pbac::FactNeeds) {
                #(#needs)*
            }
        }

        #local_impl

        ::pbac::__private::inventory::submit! {
            ::pbac::PolicyDescriptor::of::<#ident>(#local)
        }
    })
}
